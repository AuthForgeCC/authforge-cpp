// Shared session scenarios.
//
// Runs every scenario of session_scenario_vectors.json (generated in the Node
// SDK, copied unmodified into every SDK repo): login, background checks, lost
// responses, the clocks, session renewal, a client without an app secret, and
// the kill switch and "sign out everywhere" (refusals the server signs).
// Implements the file's
// `conventions`: a fake AuthForge server on 127.0.0.1 (a real socket, the real
// libcurl transport) answers with sessions signed by the scenario key, the
// client's two clocks are test hooks, its timer never starts, and each tick is
// run synchronously. Built with -DAUTHFORGE_BUILD_TESTS=ON and run through
// ctest.
//
// Includes the implementation file for the private JSON reader, like the
// other vector tests.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "../authforge_offline.cpp"

#include <sodium.h>

#include <array>
#include <atomic>
#include <cctype>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

namespace authforge {

// Befriended by AuthForgeClient (see authforge_sdk.h). Each test executable
// defines its own copy; they are never linked together.
struct HeartbeatTestAccess {
  // This test needs clients with an HWID of their own. A machine without a
  // usable device ID (a container without a network and without
  // /etc/machine-id) would give them none (hwid_override_required), so the
  // fallback fingerprint gets a network address here. A machine whose OS
  // machine id can be read never uses it.
  static void GiveFallbackAnAddress() {
    AuthForgeClient::HwidHooks().macAddress = []() { return std::string("0242ac110002"); };
  }
  static void SetSleep(AuthForgeClient &client, std::function<void(std::chrono::seconds)> sleep) {
    client.sleep_ = std::move(sleep);
  }
  static void SetClocks(AuthForgeClient &client, std::function<long long()> wall, std::function<long long()> mono) {
    client.wallClock_ = std::move(wall);
    client.monoClock_ = std::move(mono);
  }
  static void DisableTimer(AuthForgeClient &client) { client.heartbeatTimerEnabled_ = false; }
  static bool Tick(AuthForgeClient &client) { return client.HeartbeatTick(); }
};

} // namespace authforge

namespace {

using authforge::AuthForgeClient;
using authforge::AuthForgeError;
using authforge::JsonNode;
using Access = authforge::HeartbeatTestAccess;

int g_failures = 0;

void Check(bool condition, const std::string &message) {
  if (!condition) {
    ++g_failures;
    std::cerr << "FAIL: " << message << "\n";
  }
}

std::string ReadFile(const std::string &path) {
  std::ifstream in(path, std::ios::in | std::ios::binary);
  if (!in) {
    throw std::runtime_error("cannot open " + path);
  }
  std::ostringstream buffer;
  buffer << in.rdbuf();
  return buffer.str();
}

const JsonNode &Member(const JsonNode &node, const std::string &key) {
  const JsonNode *member = node.Get(key);
  if (member == nullptr) {
    throw std::runtime_error("vectors: missing " + key);
  }
  return *member;
}

std::string Str(const JsonNode &node, const std::string &key) { return Member(node, key).stringValue; }
long long Num(const JsonNode &node, const std::string &key) {
  return static_cast<long long>(Member(node, key).numberValue);
}

std::string Base64(const std::string &bytes, int variant) {
  std::string out(sodium_base64_encoded_len(bytes.size(), variant), '\0');
  sodium_bin2base64(out.data(), out.size(), reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(),
                    variant);
  out.pop_back(); // the encoded length counts the terminating NUL
  return out;
}

std::string JsonString(const std::string &value) {
  std::string out = "\"";
  for (const unsigned char c : value) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(static_cast<char>(c));
    } else if (c < 0x20) {
      char escaped[8];
      std::snprintf(escaped, sizeof(escaped), "\\u%04x", c);
      out += escaped;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  return out + "\"";
}

// Unix seconds as ISO 8601 UTC with milliseconds (2030-03-17T17:46:40.000Z).
std::string IsoUtc(long long seconds) {
  long long days = seconds / 86400;
  long long rest = seconds % 86400;
  if (rest < 0) {
    rest += 86400;
    --days;
  }
  // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
  days += 719468;
  const long long era = (days >= 0 ? days : days - 146096) / 146097;
  const long long dayOfEra = days - era * 146097;
  const long long yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365;
  const long long dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
  const long long monthIndex = (5 * dayOfYear + 2) / 153;
  const long long day = dayOfYear - (153 * monthIndex + 2) / 5 + 1;
  const long long month = monthIndex < 10 ? monthIndex + 3 : monthIndex - 9;
  const long long year = yearOfEra + era * 400 + (month <= 2 ? 1 : 0);
  char text[48];
  std::snprintf(text, sizeof(text), "%04lld-%02lld-%02lldT%02lld:%02lld:%02lld.000Z", year, month, day, rest / 3600,
                (rest % 3600) / 60, rest % 60);
  return text;
}

// The app signing key, from the scenario file's seed.
class Signer {
public:
  explicit Signer(const std::string &seedBase64) {
    std::array<unsigned char, crypto_sign_SEEDBYTES> seed{};
    std::size_t length = 0;
    if (sodium_base642bin(seed.data(), seed.size(), seedBase64.data(), seedBase64.size(), nullptr, &length, nullptr,
                          sodium_base64_VARIANT_ORIGINAL) != 0 ||
        length != seed.size()) {
      throw std::runtime_error("vectors: signingSeed is not a 32-byte base64 seed");
    }
    crypto_sign_seed_keypair(publicKey_.data(), secretKey_.data(), seed.data());
  }

  std::string PublicKey() const {
    return Base64(std::string(reinterpret_cast<const char *>(publicKey_.data()), publicKey_.size()),
                  sodium_base64_VARIANT_ORIGINAL);
  }

  // Over the UTF-8 bytes of the base64 payload string.
  std::string Sign(const std::string &payloadBase64) const {
    std::array<unsigned char, crypto_sign_BYTES> signature{};
    crypto_sign_detached(signature.data(), nullptr, reinterpret_cast<const unsigned char *>(payloadBase64.data()),
                         payloadBase64.size(), secretKey_.data());
    return Base64(std::string(reinterpret_cast<const char *>(signature.data()), signature.size()),
                  sodium_base64_VARIANT_ORIGINAL);
  }

private:
  std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> publicKey_{};
  std::array<unsigned char, crypto_sign_SECRETKEYBYTES> secretKey_{};
};

struct App {
  std::string appId;
  std::string appSecret;
  std::string licenseKey;
  std::string keyId;
};

#ifdef _WIN32
using SocketHandle = SOCKET;
const SocketHandle kNoSocket = INVALID_SOCKET;
void CloseSocket(SocketHandle handle) { closesocket(handle); }
#else
using SocketHandle = int;
const SocketHandle kNoSocket = -1;
void CloseSocket(SocketHandle handle) { close(handle); }
#endif

class Socket {
public:
  explicit Socket(SocketHandle handle = kNoSocket) : handle_(handle) {}
  ~Socket() {
    if (handle_ != kNoSocket) {
      CloseSocket(handle_);
    }
  }
  Socket(const Socket &) = delete;
  Socket &operator=(const Socket &) = delete;
  Socket(Socket &&other) noexcept : handle_(other.handle_) { other.handle_ = kNoSocket; }
  Socket &operator=(Socket &&other) noexcept {
    if (this != &other) {
      if (handle_ != kNoSocket) {
        CloseSocket(handle_);
      }
      handle_ = other.handle_;
      other.handle_ = kNoSocket;
    }
    return *this;
  }

  bool Valid() const { return handle_ != kNoSocket; }
  SocketHandle Get() const { return handle_; }

private:
  SocketHandle handle_;
};

bool WaitReadable(SocketHandle handle, long milliseconds) {
  fd_set readable;
  FD_ZERO(&readable);
  FD_SET(handle, &readable);
  timeval timeout{};
  timeout.tv_sec = milliseconds / 1000;
  timeout.tv_usec = (milliseconds % 1000) * 1000;
  // The first argument is ignored by Winsock.
  return select(static_cast<int>(handle) + 1, &readable, nullptr, nullptr, &timeout) > 0;
}

std::size_t ContentLength(const std::string &head) {
  std::string lowered = head;
  for (char &c : lowered) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  const std::string name = "\r\ncontent-length:";
  std::size_t pos = lowered.find(name);
  if (pos == std::string::npos) {
    return 0;
  }
  pos += name.size();
  while (pos < lowered.size() && lowered[pos] == ' ') {
    ++pos;
  }
  std::size_t length = 0;
  while (pos < lowered.size() && lowered[pos] >= '0' && lowered[pos] <= '9' && length < (1u << 20)) {
    length = length * 10 + static_cast<std::size_t>(lowered[pos] - '0');
    ++pos;
  }
  return length;
}

struct Recorded {
  std::string path;
  std::string body;
  // The sessionToken of the last success response sent before this request.
  std::string tokenBefore;
};

// The fake AuthForge server of the conventions: POST /auth/validate,
// /auth/heartbeat and /auth/renew answered from the current step's
// responses, one connection per request, Connection: close.
class ScenarioServer {
public:
  ScenarioServer(const Signer &signer, App app, std::shared_ptr<std::atomic<long long>> clock)
      : signer_(signer), app_(std::move(app)), clock_(std::move(clock)) {
    Socket listener(socket(AF_INET, SOCK_STREAM, 0));
    if (!listener.Valid()) {
      return;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (bind(listener.Get(), reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0 ||
        listen(listener.Get(), 8) != 0) {
      return;
    }
    sockaddr_in bound{};
    socklen_t boundSize = sizeof(bound);
    if (getsockname(listener.Get(), reinterpret_cast<sockaddr *>(&bound), &boundSize) != 0) {
      return;
    }
    port_ = ntohs(bound.sin_port);
    listener_ = std::move(listener);
    thread_ = std::thread([this]() { Serve(); });
  }

  ~ScenarioServer() {
    stop_ = true;
    if (thread_.joinable()) {
      thread_.join();
    }
  }

  ScenarioServer(const ScenarioServer &) = delete;
  ScenarioServer &operator=(const ScenarioServer &) = delete;

  bool Ready() const { return port_ != 0; }
  std::string BaseUrl() const { return "http://127.0.0.1:" + std::to_string(port_); }

  // The responses of the next step, in order.
  void Script(std::vector<JsonNode> responses) {
    std::lock_guard<std::mutex> guard(mutex_);
    responses_ = std::move(responses);
    next_ = 0;
    unanswered_ = 0;
    requests_.clear();
  }

  // The step's requests, how many found no response, how many responses
  // were left over.
  std::vector<Recorded> Requests() {
    std::lock_guard<std::mutex> guard(mutex_);
    return requests_;
  }
  std::size_t Unanswered() {
    std::lock_guard<std::mutex> guard(mutex_);
    return unanswered_;
  }
  std::size_t Leftover() {
    std::lock_guard<std::mutex> guard(mutex_);
    return responses_.size() - next_;
  }
  // Scripted responses the server could not build (an unknown kind or forge).
  std::vector<std::string> Problems() {
    std::lock_guard<std::mutex> guard(mutex_);
    return problems_;
  }

private:
  void Serve() {
    while (!stop_) {
      if (!WaitReadable(listener_.Get(), 50)) {
        continue;
      }
      Socket connection(accept(listener_.Get(), nullptr, nullptr));
      if (connection.Valid()) {
        Handle(connection);
      }
    }
  }

  void Handle(const Socket &connection) {
    std::string request;
    std::size_t headEnd = std::string::npos;
    std::size_t bodyLength = 0;
    std::array<char, 4096> buffer{};
    while (headEnd == std::string::npos || request.size() < headEnd + 4 + bodyLength) {
      if (request.size() > (1u << 21) || !WaitReadable(connection.Get(), 5000)) {
        return;
      }
      const auto received = recv(connection.Get(), buffer.data(), static_cast<int>(buffer.size()), 0);
      if (received <= 0) {
        return;
      }
      request.append(buffer.data(), static_cast<std::size_t>(received));
      if (headEnd == std::string::npos) {
        headEnd = request.find("\r\n\r\n");
        if (headEnd != std::string::npos) {
          bodyLength = ContentLength(request.substr(0, headEnd));
        }
      }
    }
    // "POST /auth/validate HTTP/1.1"
    const std::size_t pathStart = request.find(' ') + 1;
    const std::string path = request.substr(pathStart, request.find(' ', pathStart) - pathStart);
    const std::string body = request.substr(headEnd + 4, bodyLength);

    std::optional<JsonNode> entry;
    {
      std::lock_guard<std::mutex> guard(mutex_);
      requests_.push_back(Recorded{path, body, lastToken_});
      if (next_ < responses_.size()) {
        entry = responses_[next_++];
      } else {
        ++unanswered_;
      }
    }

    int status = 500;
    std::string answer = "{\"status\":\"failed\",\"error\":\"system_error\"}";
    if (entry.has_value()) {
      try {
        const std::string kind = Str(*entry, "kind");
        if (kind == "drop") {
          return; // read the whole request, closed without an answer
        }
        if (kind == "error") {
          const std::string failed = "{\"status\":\"failed\",\"error\":" + JsonString(Str(*entry, "error")) + "}";
          status = static_cast<int>(Num(*entry, "status"));
          answer = failed;
        } else if (kind == "refusal") {
          const std::string refused = Refusal(*entry, body);
          status = static_cast<int>(Num(*entry, "status"));
          answer = refused;
        } else if (kind == "success") {
          answer = Success(*entry, body);
          status = 200;
        } else {
          throw std::runtime_error("unknown response kind " + kind);
        }
      } catch (const std::exception &exc) {
        // Answered 500 system_error; the step fails on the recorded problem.
        std::lock_guard<std::mutex> guard(mutex_);
        problems_.push_back(exc.what());
      }
    }
    const std::string response = "HTTP/1.1 " + std::to_string(status) + (status == 200 ? " OK" : " Error") +
                                 "\r\nContent-Type: application/json\r\nContent-Length: " +
                                 std::to_string(answer.size()) + "\r\nConnection: close\r\n\r\n" + answer;
    std::size_t sent = 0;
    while (sent < response.size()) {
      const auto written =
          send(connection.Get(), response.data() + sent, static_cast<int>(response.size() - sent), 0);
      if (written <= 0) {
        break;
      }
      sent += static_cast<std::size_t>(written);
    }
  }

  std::string Success(const JsonNode &entry, const std::string &requestBody) {
    const JsonNode request = authforge::JsonReader(requestBody).ParseDocument();
    const JsonNode *nonce = request.Get("nonce");
    const JsonNode *hwid = request.Get("hwid");
    const std::string requestNonce = nonce != nullptr ? nonce->stringValue : "";
    const std::string requestHwid = hwid != nullptr ? hwid->stringValue : "";
    const long long now = clock_->load();
    const long long expiresIn = now + Num(entry, "lifetimeSeconds");

    std::uint64_t n = 0;
    {
      std::lock_guard<std::mutex> guard(mutex_);
      n = ++successes_;
    }
    const std::string tokenBody = "{\"appId\":" + JsonString(app_.appId) + ",\"licenseKey\":" +
                                  JsonString(app_.licenseKey) + ",\"hwid\":" + JsonString(requestHwid) +
                                  ",\"exp\":" + std::to_string(expiresIn) + ",\"n\":" + std::to_string(n) + "}";
    const std::string token = Base64(tokenBody, sodium_base64_VARIANT_URLSAFE_NO_PADDING) + ".scenario";

    std::string payload = "{\"sessionToken\":" + JsonString(token) + ",\"timestamp\":" + JsonString(IsoUtc(now)) +
                          ",\"expiresIn\":" + std::to_string(expiresIn) +
                          ",\"sessionExpiresAt\":" + JsonString(IsoUtc(expiresIn)) +
                          ",\"nonce\":" + JsonString(requestNonce) + ",\"requestId\":" +
                          JsonString("scenario-request-" + std::to_string(n)) + ",\"hwid\":" +
                          JsonString(requestHwid) + ",\"licenseKey\":" + JsonString(app_.licenseKey) +
                          ",\"licenseExpiresAt\":null,\"maxHwidSlots\":1,\"hwidCount\":1";
    for (const char *variables : {"updatesUntil", "appVariables", "licenseVariables"}) {
      if (const JsonNode *listed = entry.Get(variables); listed != nullptr) {
        payload += ",\"" + std::string(variables) + "\":" + listed->raw;
      }
    }
    payload += "}";
    const std::string payloadBase64 = Base64(payload, sodium_base64_VARIANT_ORIGINAL);
    {
      std::lock_guard<std::mutex> guard(mutex_);
      lastToken_ = token;
    }
    return "{\"status\":\"success\",\"payload\":" + JsonString(payloadBase64) +
           ",\"signature\":" + JsonString(signer_.Sign(payloadBase64)) + ",\"keyId\":" + JsonString(app_.keyId) + "}";
  }

  // The conventions' `refusal`: a failed answer with a part the server signed.
  // The payload is {status:'failed', error:<signedError>, message, appId,
  // licenseKey, hwid, nonce, timestamp, requestId} in that order, the message
  // left out when the entry has none. forge 'message': the payload is signed,
  // then sent with another message under the signature of the original.
  // forge 'nonce': the payload names another nonce and is signed correctly.
  // A refusal does not count as a success response.
  std::string Refusal(const JsonNode &entry, const std::string &requestBody) {
    const JsonNode request = authforge::JsonReader(requestBody).ParseDocument();
    const JsonNode *nonce = request.Get("nonce");
    const JsonNode *hwid = request.Get("hwid");
    const std::string requestNonce = nonce != nullptr ? nonce->stringValue : "";
    const std::string requestHwid = hwid != nullptr ? hwid->stringValue : "";
    const JsonNode *forge = entry.Get("forge");
    const std::string forged = forge != nullptr ? forge->stringValue : "";
    if (!forged.empty() && forged != "message" && forged != "nonce") {
      throw std::runtime_error("unknown forge " + forged);
    }
    const JsonNode *message = entry.Get("message");
    const std::string signedError = Str(entry, "signedError");
    const std::string timestamp = IsoUtc(clock_->load());
    std::size_t requestNumber = 0;
    {
      std::lock_guard<std::mutex> guard(mutex_);
      requestNumber = requests_.size();
    }
    const auto payloadWith = [&](const std::string *text) {
      return "{\"status\":\"failed\",\"error\":" + JsonString(signedError) + ",\"sessionToken\":\"\"" +
             (text != nullptr ? ",\"message\":" + JsonString(*text) : std::string()) + ",\"appId\":" +
             JsonString(app_.appId) + ",\"licenseKey\":" + JsonString(app_.licenseKey) + ",\"hwid\":" +
             JsonString(requestHwid) + ",\"nonce\":" +
             JsonString(forged == "nonce" ? std::string("0123456789abcdeffedcba9876543210") : requestNonce) +
             ",\"timestamp\":" + JsonString(timestamp) + ",\"requestId\":" +
             JsonString("scenario-refusal-" + std::to_string(requestNumber)) + "}";
    };
    const std::string signedPayload =
        Base64(payloadWith(message != nullptr ? &message->stringValue : nullptr), sodium_base64_VARIANT_ORIGINAL);
    std::string sentPayload = signedPayload;
    if (forged == "message") {
      const std::string changed = "Install the update from attacker.example.";
      sentPayload = Base64(payloadWith(&changed), sodium_base64_VARIANT_ORIGINAL);
    }
    return "{\"status\":\"failed\",\"error\":" + JsonString(Str(entry, "error")) + ",\"payload\":" +
           JsonString(sentPayload) + ",\"signature\":" + JsonString(signer_.Sign(signedPayload)) + ",\"keyId\":" +
           JsonString(app_.keyId) + "}";
  }

  const Signer &signer_;
  const App app_;
  std::shared_ptr<std::atomic<long long>> clock_;
  Socket listener_;
  unsigned short port_ = 0;
  std::atomic<bool> stop_{false};
  std::thread thread_;
  std::mutex mutex_;
  std::vector<JsonNode> responses_;
  std::size_t next_ = 0;
  std::size_t unanswered_ = 0;
  std::vector<Recorded> requests_;
  std::vector<std::string> problems_;
  std::string lastToken_;
  std::uint64_t successes_ = 0;
};

// True when the JSON object `body` has the key, whatever its value: a key
// sent with an empty string or null is present. This is what a request spec's
// `absent` list is checked with.
bool BodyHasKey(const JsonNode &body, const std::string &key) { return body.Get(key) != nullptr; }

// The SDK's variables JSON against the expectation (null: none or empty).
void CheckVariables(const std::string &label, const std::optional<std::string> &json, const JsonNode &expected) {
  JsonNode got;
  if (json.has_value()) {
    try {
      got = authforge::JsonReader(*json).ParseDocument();
    } catch (const std::exception &) {
      Check(false, label + ": not JSON (" + *json + ")");
      return;
    }
  } else {
    got.kind = JsonNode::Kind::Object;
  }
  if (expected.kind == JsonNode::Kind::Null) {
    Check(got.kind == JsonNode::Kind::Object && got.object.empty(),
          label + ": none expected (got " + json.value_or("none") + ")");
    return;
  }
  bool same = got.kind == JsonNode::Kind::Object && got.object.size() == expected.object.size();
  for (const auto &entry : expected.object) {
    const JsonNode *value = got.Get(entry.first);
    same = same && value != nullptr && value->kind == JsonNode::Kind::String &&
           value->stringValue == entry.second.stringValue;
  }
  Check(same, label + ": expected " + expected.raw + " (got " + json.value_or("none") + ")");
}

void RunScenario(const JsonNode &root, const JsonNode &scenario, const Signer &signer) {
  const std::string name = Str(scenario, "name");
  const JsonNode &appNode = Member(root, "app");
  const App app{Str(appNode, "appId"), Str(appNode, "appSecret"), Str(appNode, "licenseKey"), Str(root, "keyId")};
  const JsonNode &config = Member(scenario, "config");
  const JsonNode &clockStart = Member(root, "clockStart");

  auto wall = std::make_shared<std::atomic<long long>>(Num(clockStart, "wall"));
  auto mono = std::make_shared<std::atomic<long long>>(Num(clockStart, "monotonic"));
  auto serverClock = std::make_shared<std::atomic<long long>>(Num(clockStart, "wall"));

  ScenarioServer server(signer, app, serverClock);
  if (!server.Ready()) {
    Check(false, name + ": could not listen on 127.0.0.1");
    return;
  }

  // withoutAppSecret: the client gets no app secret (the empty string is how
  // this SDK takes "none").
  const JsonNode *withoutAppSecret = config.Get("withoutAppSecret");
  const bool noAppSecret = withoutAppSecret != nullptr && withoutAppSecret->boolValue;

  auto failures = std::make_shared<std::vector<std::string>>();
  // what() of each failure the callback received, next to its code.
  auto failureTexts = std::make_shared<std::vector<std::string>>();
  // killSwitchMessage() of each failure the callback received; std::nullopt
  // for one that is not an AuthForgeError.
  auto failureKillSwitchMessages = std::make_shared<std::vector<std::optional<std::string>>>();
  auto client = std::make_unique<AuthForgeClient>(
      app.appId, noAppSecret ? std::string() : app.appSecret, Str(root, "publicKey"),
      Member(config, "onlineHeartbeat").boolValue ? authforge::OnlineHeartbeat::On : authforge::OnlineHeartbeat::Off,
      static_cast<int>(Num(config, "heartbeatInterval")), server.BaseUrl(),
      [failures, failureTexts, failureKillSwitchMessages](const std::string &, const std::exception *exc) {
        const auto *error = dynamic_cast<const AuthForgeError *>(exc);
        failures->push_back(error != nullptr ? error->code() : (exc != nullptr ? exc->what() : "?"));
        failureTexts->push_back(exc != nullptr ? exc->what() : "");
        failureKillSwitchMessages->push_back(error != nullptr ? std::optional<std::string>(error->killSwitchMessage())
                                                               : std::nullopt);
      },
      10, 0, "");
  client->SetAutoRenew(Member(config, "autoRenew").boolValue);
  Access::DisableTimer(*client);
  Access::SetClocks(*client, [wall]() { return wall->load(); }, [mono]() { return mono->load(); });
  Access::SetSleep(*client, [](std::chrono::seconds) {});

  std::optional<std::string> scenarioHwid;
  std::optional<std::string> scenarioHwidSource;
  std::unordered_set<std::string> seenNonces;
  for (const JsonNode &step : Member(scenario, "steps").array) {
    const std::string label = name + " / " + Str(step, "name");
    const JsonNode &advance = Member(step, "advance");
    *wall += Num(advance, "wall");
    *mono += Num(advance, "monotonic");
    *serverClock += Num(advance, "server");
    server.Script(Member(step, "responses").array);
    failures->clear();
    failureTexts->clear();
    failureKillSwitchMessages->clear();

    const std::string action = Str(step, "action");
    bool loggedIn = false;
    if (action == "login") {
      loggedIn = client->Login(app.licenseKey);
    } else if (action == "tick") {
      Access::Tick(*client);
    } else if (action != "none") {
      throw std::runtime_error("vectors: unknown action " + action);
    }

    const JsonNode &expect = Member(step, "expect");
    const std::vector<Recorded> requests = server.Requests();
    const std::vector<JsonNode> &wanted = Member(expect, "requests").array;
    Check(requests.size() == wanted.size(), label + ": " + std::to_string(wanted.size()) + " request(s) (got " +
                                                std::to_string(requests.size()) + ")");
    Check(server.Unanswered() == 0, label + ": a request found no scripted response");
    Check(server.Leftover() == 0, label + ": scripted responses left over");
    for (const std::string &problem : server.Problems()) {
      Check(false, label + ": the fake server could not build a response: " + problem);
    }
    for (std::size_t i = 0; i < requests.size(); ++i) {
      const std::string at = label + ": request " + std::to_string(i + 1);
      JsonNode body;
      try {
        body = authforge::JsonReader(requests[i].body).ParseDocument();
      } catch (const std::exception &) {
        Check(false, at + ": body is not JSON");
        continue;
      }
      const JsonNode *sentHwid = body.Get("hwid");
      if (!scenarioHwid.has_value() && sentHwid != nullptr) {
        scenarioHwid = sentHwid->stringValue;
      }
      if (i < wanted.size()) {
        const JsonNode &want = wanted[i];
        Check(requests[i].path == Str(want, "path"), at + ": path " + Str(want, "path") + " (got " + requests[i].path + ")");
        for (const auto &field : Member(want, "fields").object) {
          const JsonNode *got = body.Get(field.first);
          if (got == nullptr || got->kind != JsonNode::Kind::String) {
            Check(false, at + ": " + field.first + " is not a string in the body");
            continue;
          }
          const std::string &value = got->stringValue;
          const std::string &rule = field.second.stringValue;
          if (rule == "$appId") {
            Check(value == app.appId, at + ": appId");
          } else if (rule == "$appSecret") {
            Check(value == app.appSecret, at + ": appSecret");
          } else if (rule == "$licenseKey") {
            Check(value == app.licenseKey, at + ": licenseKey");
          } else if (rule == "$hwid") {
            Check(scenarioHwid.has_value() && value == *scenarioHwid, at + ": hwid is the scenario's first");
          } else if (rule == "$hwidSource") {
            // One of the three words, and the same in every request of the
            // scenario that carries it.
            if (!scenarioHwidSource.has_value()) {
              scenarioHwidSource = value;
            }
            Check(value == "machine-id" || value == "legacy" || value == "override",
                  at + ": hwidSource is machine-id, legacy or override (got " + value + ")");
            Check(value == *scenarioHwidSource, at + ": hwidSource is the scenario's first");
          } else if (rule == "$nonce") {
            Check(value.size() >= 8 && value.size() <= 128, at + ": nonce of 8 to 128 characters");
            Check(seenNonces.count(value) == 0, at + ": nonce not sent before in the scenario (" + value + ")");
          } else if (rule == "$token") {
            Check(!requests[i].tokenBefore.empty() && value == requests[i].tokenBefore,
                  at + ": sessionToken is the last one the server sent");
          } else {
            Check(value == rule, at + ": " + field.first + " is " + rule);
          }
        }
        for (const JsonNode &absent : Member(want, "absent").array) {
          Check(!BodyHasKey(body, absent.stringValue),
                at + ": no " + absent.stringValue + " key in the body (got " + requests[i].body + ")");
        }
      }
      if (const JsonNode *nonce = body.Get("nonce"); nonce != nullptr) {
        seenNonces.insert(nonce->stringValue);
      }
    }

    if (const JsonNode *login = expect.Get("login"); login != nullptr) {
      if (login->kind == JsonNode::Kind::Bool) {
        Check(loggedIn == login->boolValue, label + ": login " + (login->boolValue ? "succeeds" : "fails"));
      } else {
        const std::string code = Str(*login, "error");
        const auto last = client->GetLastFailure();
        Check(!loggedIn && last.has_value() && last->code == code,
              label + ": login fails with " + code + " (got " + (last.has_value() ? last->code : "no failure") + ")");
        Check(!failures->empty() && failures->back() == code, label + ": the callback received " + code);
        // message: the failure's text, as GetLastFailure() and what() of the
        // error the callback received report it, contains this text.
        if (const JsonNode *message = login->Get("message"); message != nullptr) {
          const std::string &text = message->stringValue;
          const std::string recorded = last.has_value() ? last->message : std::string();
          Check(!text.empty() && recorded.find(text) != std::string::npos,
                label + ": GetLastFailure()->message contains the expected text (got " + recorded + ")");
          const std::string received = failureTexts->empty() ? std::string() : failureTexts->back();
          Check(received.find(text) != std::string::npos,
                label + ": what() of the callback's error contains the expected text (got " + received + ")");
        }
      }
    }
    const bool authenticated = Member(expect, "authenticated").boolValue;
    Check(client->IsAuthenticated() == authenticated,
          label + ": isAuthenticated() " + (authenticated ? "true" : "false"));
    if (const JsonNode *variables = expect.Get("appVariables"); variables != nullptr) {
      CheckVariables(label + ": appVariables", client->GetAppVariablesJson(), *variables);
    }
    if (const JsonNode *variables = expect.Get("licenseVariables"); variables != nullptr) {
      CheckVariables(label + ": licenseVariables", client->GetLicenseVariablesJson(), *variables);
    }
    if (const JsonNode *window = expect.Get("updatesUntil"); window != nullptr) {
      // null: the SDK reports no update window.
      const std::optional<std::string> want =
          window->kind == JsonNode::Kind::Null ? std::nullopt : std::optional<std::string>(window->stringValue);
      const std::optional<std::string> got = client->GetUpdatesUntil();
      Check(got == want, label + ": updatesUntil " + want.value_or("none") + " (got " + got.value_or("none") + ")");
      std::optional<std::string> inSession;
      if (const std::optional<std::string> session = client->GetSessionDataJson(); session.has_value()) {
        const JsonNode data = authforge::JsonReader(*session).ParseDocument();
        if (const JsonNode *member = data.Get("updatesUntil");
            member != nullptr && member->kind == JsonNode::Kind::String) {
          inSession = member->stringValue;
        }
      }
      Check(inSession == want,
            label + ": updatesUntil in the session data " + want.value_or("none") + " (got " +
                inSession.value_or("none") + ")");
    }
    if (const JsonNode *codes = expect.Get("failures"); codes != nullptr) {
      std::vector<std::string> want;
      for (const JsonNode &code : codes->array) {
        want.push_back(code.stringValue);
      }
      std::string got;
      for (const std::string &code : *failures) {
        got += (got.empty() ? "" : ",") + code;
      }
      Check(*failures == want, label + ": failures " + codes->raw + " (got [" + got + "])");
    }
    // killSwitchMessage: the kill switch message of the failure the step
    // reported, on the error the callback received last (on a login step, the
    // login's failure) and in GetLastFailure(). null: that failure carries
    // none, which this SDK reports as the empty string.
    if (const JsonNode *wantMessage = expect.Get("killSwitchMessage"); wantMessage != nullptr) {
      const std::string want = wantMessage->kind == JsonNode::Kind::Null ? std::string() : wantMessage->stringValue;
      Check(wantMessage->kind == JsonNode::Kind::Null || !want.empty(),
            label + ": the expected killSwitchMessage is null or a non-empty string");
      const bool reported = !failureKillSwitchMessages->empty() && failureKillSwitchMessages->back().has_value();
      Check(reported, label + ": the step reported a failure that is an AuthForgeError");
      if (reported) {
        const std::string &got = *failureKillSwitchMessages->back();
        Check(got == want, label + ": killSwitchMessage() of the callback's error is \"" + want + "\" (got \"" + got + "\")");
      }
      const auto last = client->GetLastFailure();
      Check(last.has_value() && last->killSwitchMessage == want,
            label + ": GetLastFailure()->killSwitchMessage is \"" + want + "\" (got \"" +
                (last.has_value() ? last->killSwitchMessage : std::string("no failure")) + "\")");
    }
  }
  client.reset();
}

void SetEnvironment(const char *name, const char *value) {
#ifdef _WIN32
  _putenv_s(name, value);
#else
  setenv(name, value, 1);
#endif
}

} // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    std::cerr << "usage: session_scenarios_test <session_scenario_vectors.json>\n";
    return 2;
  }
  authforge::HeartbeatTestAccess::GiveFallbackAnAddress();
#ifndef _WIN32
  // A peer that hangs up early must not kill the test with SIGPIPE.
  std::signal(SIGPIPE, SIG_IGN);
#endif
  // Keep libcurl from sending the loopback requests to a configured proxy.
  SetEnvironment("NO_PROXY", "127.0.0.1");
  SetEnvironment("no_proxy", "127.0.0.1");
#ifdef _WIN32
  WSADATA winsock;
  if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
    std::cerr << "FAIL: WSAStartup\n";
    return 1;
  }
#endif

  try {
    if (sodium_init() < 0) {
      throw std::runtime_error("sodium_init failed");
    }
    const JsonNode root = authforge::JsonReader(ReadFile(argv[1])).ParseDocument();
    Check(Num(root, "version") == 2, "vectors version is 2");
    Check(Str(root, "algorithm") == "ed25519", "vectors algorithm is ed25519");
    const Signer signer(Str(root, "signingSeed"));
    Check(signer.PublicKey() == Str(root, "publicKey"), "the signing seed gives the file's public key");
    Check(IsoUtc(1900000000) == "2030-03-17T17:46:40.000Z", "ISO 8601 timestamps as in the conventions");
    // The `absent` check sees a key that is sent with an empty or null value.
    Check(BodyHasKey(authforge::JsonReader("{\"appId\":\"a\",\"appSecret\":\"\"}").ParseDocument(), "appSecret"),
          "absent check: an empty appSecret is a key in the body");
    Check(BodyHasKey(authforge::JsonReader("{\"appId\":\"a\",\"appSecret\":null}").ParseDocument(), "appSecret"),
          "absent check: a null appSecret is a key in the body");
    Check(!BodyHasKey(authforge::JsonReader("{\"appId\":\"a\",\"note\":\"appSecret\"}").ParseDocument(), "appSecret"),
          "absent check: a body without the key has none");

    std::size_t count = 0;
    bool ranNoAppSecret = false;
    bool ranKillSwitch = false;
    bool ranKillSwitchDefaultMode = false;
    for (const JsonNode &scenario : Member(root, "scenarios").array) {
      RunScenario(root, scenario, signer);
      ranNoAppSecret = ranNoAppSecret || Str(scenario, "name") == "no_app_secret";
      ranKillSwitch = ranKillSwitch || Str(scenario, "name") == "kill_switch_and_sign_out";
      ranKillSwitchDefaultMode = ranKillSwitchDefaultMode || Str(scenario, "name") == "kill_switch_in_the_default_mode";
      ++count;
    }
    Check(count == 8, "eight scenarios (got " + std::to_string(count) + ")");
    Check(ranNoAppSecret, "the no_app_secret scenario is in the file");
    Check(ranKillSwitch && ranKillSwitchDefaultMode, "the two kill switch scenarios are in the file");
    std::cout << "ran " << count << " session scenarios\n";
  } catch (const std::exception &exc) {
    std::cerr << "FAIL: exception: " << exc.what() << "\n";
    ++g_failures;
  }

#ifdef _WIN32
  WSACleanup();
#endif
  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "session scenarios: all checks passed\n";
  return 0;
}
