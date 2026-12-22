// Signed refusals against the shared vectors.
//
// Runs every case of signed_failure_vectors.json (from the AuthForge server's
// tests, copied unmodified into every SDK repo): the kill switch and "sign out
// everywhere", which the server signs, and the answers that only look like
// them. Each case is read three ways: its signature alone, the SDK's reader
// of a signed refusal with the error it becomes, and ValidateLicense()
// through the real libcurl transport against a server on 127.0.0.1 that
// answers with the case's response. Built with -DAUTHFORGE_BUILD_TESTS=ON
// and run through ctest.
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

#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace authforge {

// Befriended by AuthForgeClient (see authforge_sdk.h). Each test executable
// defines its own copy; they are never linked together.
struct HeartbeatTestAccess {
  using SignedFailure = AuthForgeClient::SignedFailure;

  static void SetSleep(AuthForgeClient &client, std::function<void(std::chrono::seconds)> sleep) {
    client.sleep_ = std::move(sleep);
  }
  static void SetNonce(AuthForgeClient &client, const std::string &nonce) {
    client.nonce_ = [nonce]() { return nonce; };
  }
  // True when `signature` is a signature over `payload` by one of the
  // client's public keys.
  static bool Verifies(const AuthForgeClient &client, const std::string &payload, const std::string &signature) {
    try {
      client.VerifySignature(payload, signature);
      return true;
    } catch (...) {
      return false;
    }
  }
  static AuthForgeClient::RefusedRequest Request(const AuthForgeClient &client,
                                                 const std::optional<std::string> &licenseKey,
                                                 const std::optional<std::string> &nonce) {
    return AuthForgeClient::RefusedRequest{licenseKey, client.hwid_, nonce};
  }
  static SignedFailure ReadSignedFailure(const AuthForgeClient &client, const std::string &responseJson,
                                         const std::optional<std::string> &licenseKey,
                                         const std::optional<std::string> &nonce) {
    return client.ReadSignedFailure(responseJson, Request(client, licenseKey, nonce));
  }
  static AuthForgeError FailureFrom(const AuthForgeClient &client, const std::string &responseJson,
                                    const std::optional<std::string> &licenseKey,
                                    const std::optional<std::string> &nonce) {
    return client.FailureFrom(responseJson, Request(client, licenseKey, nonce));
  }
};

} // namespace authforge

namespace {

using authforge::AuthForgeClient;
using authforge::AuthForgeError;
using authforge::JsonNode;
using Access = authforge::HeartbeatTestAccess;
using Kind = Access::SignedFailure::Kind;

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

// A member that must be a string.
std::string Str(const JsonNode &node, const std::string &key) {
  const JsonNode &member = Member(node, key);
  if (member.kind != JsonNode::Kind::String) {
    throw std::runtime_error("vectors: " + key + " is not a string");
  }
  return member.stringValue;
}

// A string member, or std::nullopt when the object does not have it.
std::optional<std::string> OptionalStr(const JsonNode &node, const std::string &key) {
  const JsonNode *member = node.Get(key);
  if (member == nullptr) {
    return std::nullopt;
  }
  if (member->kind != JsonNode::Kind::String) {
    throw std::runtime_error("vectors: " + key + " is not a string");
  }
  return member->stringValue;
}

bool Flag(const JsonNode &node, const std::string &key) {
  const JsonNode &member = Member(node, key);
  if (member.kind != JsonNode::Kind::Bool) {
    throw std::runtime_error("vectors: " + key + " is not true or false");
  }
  return member.boolValue;
}

std::string KindName(Kind kind) {
  switch (kind) {
  case Kind::Unsigned:
    return "unsigned";
  case Kind::Accepted:
    return "accepted";
  case Kind::Rejected:
    return "rejected";
  }
  return "?";
}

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
};

// Answers every request on 127.0.0.1:<ephemeral port> with the HTTP status
// and the JSON body it was last given, and keeps the path and the body of
// each request. One connection per request, Connection: close.
class RefusingServer {
public:
  RefusingServer() {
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

  ~RefusingServer() {
    stop_ = true;
    if (thread_.joinable()) {
      thread_.join();
    }
  }

  RefusingServer(const RefusingServer &) = delete;
  RefusingServer &operator=(const RefusingServer &) = delete;

  bool Ready() const { return port_ != 0; }
  std::string BaseUrl() const { return "http://127.0.0.1:" + std::to_string(port_); }

  void Answer(int status, const std::string &body) {
    std::lock_guard<std::mutex> guard(mutex_);
    status_ = status;
    body_ = body;
    requests_.clear();
  }

  std::vector<Recorded> Requests() {
    std::lock_guard<std::mutex> guard(mutex_);
    return requests_;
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

    int status = 500;
    std::string answer;
    {
      std::lock_guard<std::mutex> guard(mutex_);
      requests_.push_back(Recorded{path, request.substr(headEnd + 4, bodyLength)});
      status = status_;
      answer = body_;
    }
    const std::string response = "HTTP/1.1 " + std::to_string(status) + " Refused\r\nContent-Type: application/json"
                                 "\r\nContent-Length: " + std::to_string(answer.size()) +
                                 "\r\nConnection: close\r\n\r\n" + answer;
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

  Socket listener_;
  unsigned short port_ = 0;
  std::atomic<bool> stop_{false};
  std::thread thread_;
  std::mutex mutex_;
  int status_ = 500;
  std::string body_ = "{\"status\":\"failed\",\"error\":\"system_error\"}";
  std::vector<Recorded> requests_;
};

// The nonce a case without one is sent with: the SDK sends a nonce with every
// request.
constexpr const char *kFillerNonce = "00000000000000000000000000000000";

void RunCase(const JsonNode &root, const JsonNode &vector, RefusingServer &server) {
  const std::string id = Str(vector, "id");
  const JsonNode &request = Member(vector, "request");
  const JsonNode &response = Member(vector, "response");
  const std::string appId = Str(request, "appId");
  const std::string licenseKey = Str(request, "licenseKey");
  const std::string hwid = Str(request, "hwid");
  const std::optional<std::string> nonce = OptionalStr(request, "nonce");
  const std::string unsignedCode = Str(response, "error");
  const bool shouldVerify = Flag(vector, "shouldVerify");
  const bool shouldAccept = Flag(vector, "shouldAccept");
  const bool hasPayload = response.Get("payload") != nullptr;
  // The answer as the file writes it.
  const std::string &responseJson = response.raw;

  std::string expectedCode;
  std::string expectedMessage;
  if (shouldAccept) {
    const JsonNode &expect = Member(vector, "expect");
    expectedCode = Str(expect, "error");
    expectedMessage = OptionalStr(expect, "message").value_or("");
  }

  auto reported = std::make_shared<int>(0);
  AuthForgeClient client(
      appId, "", Str(root, "publicKey"), authforge::OnlineHeartbeat::Off, 900, server.BaseUrl(),
      [reported](const std::string &, const std::exception *) { ++*reported; }, 10, 0, hwid);
  Access::SetSleep(client, [](std::chrono::seconds) {});
  Check(client.GetHwid() == hwid, id + ": the client's device ID is the case's");

  // 1. The signature alone.
  {
    const JsonNode *payload = response.Get("payload");
    const JsonNode *signature = response.Get("signature");
    const bool verifies = payload != nullptr && payload->kind == JsonNode::Kind::String && signature != nullptr &&
                          signature->kind == JsonNode::Kind::String &&
                          Access::Verifies(client, payload->stringValue, signature->stringValue);
    Check(verifies == shouldVerify, id + ": the signature " + (shouldVerify ? "verifies" : "does not verify"));
  }

  // 2. The reader, and the error its result becomes.
  {
    const Access::SignedFailure read = Access::ReadSignedFailure(client, responseJson, licenseKey, nonce);
    const AuthForgeError failure = Access::FailureFrom(client, responseJson, licenseKey, nonce);
    Check((read.kind == Kind::Accepted) == shouldAccept,
          id + ": " + (shouldAccept ? "accepted" : "not accepted") + " (got " + KindName(read.kind) + ")");
    if (shouldAccept) {
      Check(read.code == expectedCode, id + ": the signed code is " + expectedCode + " (got " + read.code + ")");
      Check(read.message == expectedMessage, id + ": the signed message (got \"" + read.message + "\")");
      Check(failure.code() == expectedCode, id + ": reported as " + expectedCode + " (got " + failure.code() + ")");
      Check(failure.isFatal(), id + ": definitive");
      Check(failure.killSwitchMessage() == expectedMessage,
            id + ": killSwitchMessage() (got \"" + failure.killSwitchMessage() + "\")");
      const std::string what = expectedMessage.empty() ? expectedCode : expectedCode + ": " + expectedMessage;
      Check(failure.what() == what, id + ": what() is \"" + what + "\" (got \"" + failure.what() + "\")");
    } else if (!hasPayload) {
      // No signed part: the unsigned code, as before 3.2.0.
      Check(read.kind == Kind::Unsigned, id + ": no signed part (got " + KindName(read.kind) + ")");
      Check(failure.code() == unsignedCode, id + ": reported as " + unsignedCode + " (got " + failure.code() + ")");
      Check(failure.killSwitchMessage().empty(), id + ": no kill switch message");
    } else {
      // A signed part that is not this request's refusal: a transient
      // failure, never the kill switch and never the unsigned code.
      Check(read.kind == Kind::Rejected, id + ": rejected (got " + KindName(read.kind) + ")");
      Check(read.code.empty() && read.message.empty(), id + ": nothing is taken from a rejected payload");
      Check(failure.code() == "unexpected_response", id + ": unexpected_response (got " + failure.code() + ")");
      Check(failure.isTransient(), id + ": transient");
      Check(failure.killSwitchMessage().empty(), id + ": no kill switch message");
      Check(std::string(failure.what()).rfind("unexpected_response: ", 0) == 0,
            id + ": what() says why (got \"" + failure.what() + "\")");
    }
  }

  // 3. ValidateLicense() against a server that answers with the case's
  // response. The SDK sends a nonce with every request, so the case without
  // one is sent with a nonce and must then be refused as not this request's.
  {
    const std::string sentNonce = nonce.value_or(kFillerNonce);
    Access::SetNonce(client, sentNonce);
    server.Answer(unsignedCode == "session_expired" ? 401 : 403, responseJson);
    const authforge::ValidateLicenseResult result = client.ValidateLicense(licenseKey);

    const std::vector<Recorded> requests = server.Requests();
    Check(requests.size() == 1 && requests.front().path == "/auth/validate",
          id + ": one request to /auth/validate (got " + std::to_string(requests.size()) + ")");
    if (requests.size() == 1) {
      const JsonNode body = authforge::JsonReader(requests.front().body).ParseDocument();
      Check(OptionalStr(body, "nonce") == sentNonce, id + ": the request carried the case's nonce");
      Check(OptionalStr(body, "licenseKey") == licenseKey, id + ": the request carried the case's license key");
      Check(OptionalStr(body, "hwid") == hwid, id + ": the request carried the case's device ID");
      Check(OptionalStr(body, "appId") == appId, id + ": the request carried the case's app ID");
      Check(body.Get("sessionToken") == nullptr, id + ": a validate-only call sends no sessionToken");
    }

    const bool accepted = shouldAccept && nonce.has_value();
    const std::string wantCode = accepted ? expectedCode : (hasPayload ? "unexpected_response" : unsignedCode);
    const std::string wantMessage = accepted ? expectedMessage : "";
    Check(!result.valid, id + ": ValidateLicense is not valid");
    Check(result.errorCode == wantCode, id + ": ValidateLicense errorCode " + wantCode + " (got " + result.errorCode + ")");
    Check(result.killSwitchMessage == wantMessage,
          id + ": ValidateLicense killSwitchMessage (got \"" + result.killSwitchMessage + "\")");
    if (accepted) {
      const std::string what = wantMessage.empty() ? wantCode : wantCode + ": " + wantMessage;
      Check(result.errorMessage == what, id + ": ValidateLicense errorMessage (got \"" + result.errorMessage + "\")");
      Check(!authforge::IsTransientErrorCode(result.errorCode), id + ": ValidateLicense reports a definitive code");
    } else if (hasPayload) {
      Check(authforge::IsTransientErrorCode(result.errorCode), id + ": ValidateLicense reports a transient code");
    }
    Check(result.sessionToken.empty() && result.sessionDataJson.empty(), id + ": nothing of a session is reported");
    // ValidateLicense reports through its result alone.
    Check(*reported == 0 && !client.GetLastFailure().has_value(), id + ": ValidateLicense never calls onFailure");
    Check(!client.IsAuthenticated(), id + ": no session");
  }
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
    std::cerr << "usage: signed_failure_vectors_test <signed_failure_vectors.json>\n";
    return 2;
  }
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
    const JsonNode root = authforge::JsonReader(ReadFile(argv[1])).ParseDocument();
    Check(Str(root, "algorithm") == "ed25519", "vectors algorithm is ed25519");
    const std::vector<JsonNode> &cases = Member(root, "cases").array;
    Check(cases.size() == 11, "eleven cases (got " + std::to_string(cases.size()) + ")");

    std::size_t accepted = 0;
    std::size_t withoutNonce = 0;
    std::size_t unsignedCases = 0;
    {
      RefusingServer server;
      if (!server.Ready()) {
        throw std::runtime_error("could not listen on 127.0.0.1");
      }
      for (const JsonNode &vector : cases) {
        RunCase(root, vector, server);
        accepted += Flag(vector, "shouldAccept") ? 1 : 0;
        withoutNonce += Member(vector, "request").Get("nonce") == nullptr ? 1 : 0;
        unsignedCases += Member(vector, "response").Get("payload") == nullptr ? 1 : 0;
      }
    }
    // The file has cases of every kind, so no branch above ran on nothing.
    Check(accepted == 4, "four cases are accepted (got " + std::to_string(accepted) + ")");
    Check(withoutNonce == 1, "one case has a request without a nonce (got " + std::to_string(withoutNonce) + ")");
    Check(unsignedCases == 1, "one case has no signed part (got " + std::to_string(unsignedCases) + ")");
    std::cout << "ran " << cases.size() << " signed failure cases\n";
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
  std::cout << "signed failure vectors: all checks passed\n";
  return 0;
}
