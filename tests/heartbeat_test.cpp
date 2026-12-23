// Heartbeat failure contract test.
//
// Drives the private HeartbeatTick / heartbeat thread through a fake transport
// and a recording sleep: every definitive code clears the session and stops
// check-ins, everything else is transient and keeps the session, and the
// onFailure callback can call Logout()/IsAuthenticated() or destroy the
// client without deadlocking. Built with -DAUTHFORGE_BUILD_TESTS=ON and run
// through ctest.
//
// Including the implementation file gives the test the SDK's private JSON
// reader for the vector fixture (see offline_vectors_test.cpp).
#include "../authforge_offline.cpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace authforge {

// Befriended by AuthForgeClient (see authforge_sdk.h).
struct HeartbeatTestAccess {
  using Response = AuthForgeClient::HttpResponse;
  using Transport = std::function<Response(const std::string &, const std::string &, long)>;

  static void SetTransport(AuthForgeClient &client, Transport transport) { client.transport_ = std::move(transport); }
  static void SetSleep(AuthForgeClient &client, std::function<void(std::chrono::seconds)> sleep) {
    client.sleep_ = std::move(sleep);
  }
  static void SetNonce(AuthForgeClient &client, const std::string &nonce) {
    client.nonce_ = [nonce]() { return nonce; };
  }
  // Hands out `nonces` in order, then repeats the last one.
  static void SetNonces(AuthForgeClient &client, std::vector<std::string> nonces) {
    auto queue = std::make_shared<std::vector<std::string>>(std::move(nonces));
    auto next = std::make_shared<std::size_t>(0);
    client.nonce_ = [queue, next]() {
      const std::string nonce = (*queue)[(std::min)(*next, queue->size() - 1)];
      ++*next;
      return nonce;
    };
  }
  static void SetClocks(AuthForgeClient &client, std::function<long long()> wall, std::function<long long()> mono) {
    client.wallClock_ = std::move(wall);
    client.monoClock_ = std::move(mono);
  }
  static void SetInterval(AuthForgeClient &client, int seconds) { client.heartbeatInterval_ = seconds; }
  static void ClearOnFailure(AuthForgeClient &client) { client.onFailure_ = nullptr; }
  static void SetExit(AuthForgeClient &client, std::function<void(int)> exit) { client.exit_ = std::move(exit); }
  // A session as Login leaves it, issued now by the client's clocks and
  // lasting until `expiresIn`.
  static void SeedSession(AuthForgeClient &client,
                          const std::string &sessionToken,
                          long long expiresIn,
                          const std::string &rawPayloadB64 = "",
                          const std::string &signature = "") {
    std::lock_guard<std::mutex> guard(client.lock_);
    ++client.sessionGeneration_;
    client.authenticated_ = true;
    client.sessionKind_ = SessionKind::Online;
    client.licenseKey_ = "KEY-SEED";
    client.sessionToken_ = sessionToken;
    client.sessionExpiresIn_ = expiresIn;
    const long long wall = client.wallClock_();
    client.sessionClock_ = AuthForgeClient::SessionClock{expiresIn - wall, wall, client.monoClock_()};
    client.rawPayloadB64_ = rawPayloadB64;
    client.signature_ = signature;
  }
  static long long SecondsLeft(const AuthForgeClient &client) {
    std::lock_guard<std::mutex> guard(client.lock_);
    return client.SecondsLeftLocked();
  }
  static bool Tick(AuthForgeClient &client) { return client.HeartbeatTick(); }
  static void Start(AuthForgeClient &client) { client.StartHeartbeatOnce(); }
  static std::string SessionToken(const AuthForgeClient &client) {
    std::lock_guard<std::mutex> guard(client.lock_);
    return client.sessionToken_;
  }
  static std::optional<long long> SessionExpiresIn(const AuthForgeClient &client) {
    std::lock_guard<std::mutex> guard(client.lock_);
    return client.sessionExpiresIn_;
  }
  // True when `code` is in the client's list of known server codes.
  static bool KnownServerError(const AuthForgeClient &client, const std::string &code) {
    return client.knownServerErrors_.count(code) != 0;
  }
  // The body of a renewal of `sessionToken` ("" when the client holds none).
  static std::string RenewalBody(const AuthForgeClient &client, const std::string &licenseKey,
                                 const std::string &nonce, const std::string &sessionToken) {
    return client.BuildValidateBody(licenseKey, nonce, sessionToken);
  }
};

} // namespace authforge

namespace {

using authforge::AuthForgeClient;
using authforge::AuthForgeError;
using Access = authforge::HeartbeatTestAccess;
using Response = Access::Response;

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

std::string Str(const authforge::JsonNode *node) {
  return node != nullptr && node->kind == authforge::JsonNode::Kind::String ? node->stringValue : std::string();
}

struct Vector {
  std::string payload;
  std::string signature;
};

Vector FindVector(const authforge::JsonNode &root, const std::string &id) {
  const authforge::JsonNode *cases = root.Get("cases");
  if (cases != nullptr) {
    for (const auto &node : cases->array) {
      if (Str(node.Get("id")) == id) {
        return {Str(node.Get("payload")), Str(node.Get("signature"))};
      }
    }
  }
  throw std::runtime_error("vector not found: " + id);
}

Response Http(long status, const std::string &body) {
  Response response;
  response.transportOk = true;
  response.status = status;
  response.body = body;
  return response;
}

Response Failed(long status, const std::string &code) {
  return Http(status, "{\"status\":\"failed\",\"error\":\"" + code + "\"}");
}

Response Signed(const Vector &vector) {
  return Http(200, "{\"status\":\"ok\",\"payload\":\"" + vector.payload + "\",\"signature\":\"" + vector.signature +
                       "\",\"keyId\":\"kid-test\"}");
}

Response TransportDown(bool timedOut) {
  Response response;
  response.transportOk = false;
  response.timedOut = timedOut;
  response.transportError = timedOut ? "Timeout was reached" : "Couldn't connect to server";
  return response;
}

struct FakeServer {
  std::mutex mutex;
  std::vector<Response> script;
  std::vector<std::string> urls;
  std::vector<std::string> bodies;
  std::function<void()> onRequest;

  int Requests() {
    std::lock_guard<std::mutex> guard(mutex);
    return static_cast<int>(urls.size());
  }

  // The request paths, in order ("/auth/heartbeat", ...).
  std::vector<std::string> Paths() {
    std::lock_guard<std::mutex> guard(mutex);
    std::vector<std::string> paths;
    for (const std::string &url : urls) {
      const std::size_t start = url.find("/auth/");
      paths.push_back(start == std::string::npos ? url : url.substr(start));
    }
    return paths;
  }
};

// Wall (Unix seconds) and monotonic clocks the test moves by hand.
struct FakeClock {
  std::atomic<long long> wall{1900000000};
  std::atomic<long long> mono{1000};

  void Advance(long long wallSeconds, long long monoSeconds) {
    wall += wallSeconds;
    mono += monoSeconds;
  }
};

struct Record {
  std::string reason;
  std::string what;
  std::string code;
  bool typed = false;
  bool transient = false;
};

struct Recorder {
  std::mutex mutex;
  std::vector<Record> records;
  std::vector<int> sleeps;
  std::function<void()> hook;

  std::vector<Record> Records() {
    std::lock_guard<std::mutex> guard(mutex);
    return records;
  }
};

constexpr const char *kPublicKey = "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=";
constexpr const char *kHeartbeatNonce = "nonce-heartbeat-001";

long long Now() { return static_cast<long long>(std::time(nullptr)); }

struct Harness {
  std::shared_ptr<FakeServer> server = std::make_shared<FakeServer>();
  std::shared_ptr<Recorder> recorder = std::make_shared<Recorder>();
  std::shared_ptr<FakeClock> clock = std::make_shared<FakeClock>();
  std::unique_ptr<AuthForgeClient> client;

  // Renewal is off unless asked for: most sections pin the check-in contract
  // that holds without it. std::nullopt keeps the SDK default.
  explicit Harness(authforge::OnlineHeartbeat mode = authforge::OnlineHeartbeat::On,
                   std::optional<bool> autoRenew = false,
                   const std::string &appSecret = "secret-test",
                   int ttlSeconds = 0) {
    client.reset(Create(mode, server, recorder, autoRenew, appSecret, ttlSeconds));
  }

  // The client reads `clock` from now on; seed after this.
  void UseFakeClock() {
    auto shared = clock;
    Access::SetClocks(*client, [shared]() { return shared->wall.load(); }, [shared]() { return shared->mono.load(); });
  }

  static AuthForgeClient *Create(authforge::OnlineHeartbeat mode,
                                 const std::shared_ptr<FakeServer> &server,
                                 const std::shared_ptr<Recorder> &recorder,
                                 std::optional<bool> autoRenew = false,
                                 const std::string &appSecret = "secret-test",
                                 int ttlSeconds = 0) {
    auto *created = new AuthForgeClient(
        "app-test",
        appSecret,
        kPublicKey,
        mode,
        900,
        "http://127.0.0.1:9",
        [recorder](const std::string &reason, const std::exception *exc) {
          Record record;
          record.reason = reason;
          if (exc != nullptr) {
            record.what = exc->what();
          }
          if (const auto *error = dynamic_cast<const AuthForgeError *>(exc)) {
            record.typed = true;
            record.code = error->code();
            record.transient = error->isTransient();
          }
          std::function<void()> hook;
          {
            std::lock_guard<std::mutex> guard(recorder->mutex);
            recorder->records.push_back(record);
            hook = recorder->hook;
          }
          if (hook) {
            hook();
          }
        },
        15,
        ttlSeconds,
        "hwid-test");
    if (autoRenew.has_value()) {
      created->SetAutoRenew(*autoRenew);
    }
    Access::SetTransport(*created, [server](const std::string &url, const std::string &body, long) {
      std::function<void()> onRequest;
      Response response;
      {
        std::lock_guard<std::mutex> guard(server->mutex);
        server->urls.push_back(url);
        server->bodies.push_back(body);
        const std::size_t index = (std::min)(server->urls.size(), server->script.size()) - 1;
        response = server->script.at(index);
        onRequest = server->onRequest;
      }
      if (onRequest) {
        onRequest();
      }
      return response;
    });
    Access::SetSleep(*created, [recorder](std::chrono::seconds delay) {
      std::lock_guard<std::mutex> guard(recorder->mutex);
      recorder->sleeps.push_back(static_cast<int>(delay.count()));
    });
    Access::SetNonce(*created, kHeartbeatNonce);
    return created;
  }

  void Script(std::vector<Response> responses) {
    std::lock_guard<std::mutex> guard(server->mutex);
    server->script = std::move(responses);
  }

  void Seed(long long expiresIn = 0) {
    Access::SeedSession(*client, "session.seed.token", expiresIn == 0 ? Now() + 3600 : expiresIn);
  }

  // A session issued now by the fake clock, lasting `lifetime` seconds.
  void SeedFor(long long lifetime, const std::string &rawPayloadB64 = "", const std::string &signature = "") {
    Access::SeedSession(*client, "session.seed.token", clock->wall.load() + lifetime, rawPayloadB64, signature);
  }

  std::vector<std::string> Bodies() {
    std::lock_guard<std::mutex> guard(server->mutex);
    return server->bodies;
  }

  std::vector<int> Sleeps() {
    std::lock_guard<std::mutex> guard(recorder->mutex);
    return recorder->sleeps;
  }
};

std::string Join(const std::vector<int> &values) {
  std::string out;
  for (const int value : values) {
    out += (out.empty() ? "" : ",") + std::to_string(value);
  }
  return "[" + out + "]";
}

struct Expectation {
  std::string code;
  bool fatal = false;
  int requests = 1;
  std::vector<int> sleeps;
  std::string whatPrefix;
};

void ExpectTick(const std::string &label, std::vector<Response> script, const Expectation &want) {
  Harness h;
  h.Script(std::move(script));
  h.Seed();
  const bool keepRunning = Access::Tick(*h.client);
  const auto records = h.recorder->Records();
  Check(keepRunning == !want.fatal, label + ": tick returns " + (want.fatal ? "false" : "true"));
  Check(records.size() == 1, label + ": onFailure called once (got " + std::to_string(records.size()) + ")");
  if (!records.empty()) {
    const Record &r = records.front();
    Check(r.reason == "heartbeat_failed", label + ": reason heartbeat_failed");
    Check(r.typed, label + ": exception is AuthForgeError");
    Check(r.code == want.code, label + ": code " + want.code + " (got " + r.code + ")");
    Check(r.transient == !want.fatal, label + ": transient flag");
    if (want.whatPrefix.empty()) {
      Check(r.what == want.code, label + ": what() == code (got " + r.what + ")");
    } else {
      Check(r.what.rfind(want.whatPrefix, 0) == 0, label + ": what() starts with " + want.whatPrefix + " (got " + r.what + ")");
    }
  }
  Check(h.client->IsAuthenticated() == !want.fatal,
        label + ": IsAuthenticated " + (want.fatal ? "false" : "true"));
  if (want.fatal) {
    Check(h.client->GetSessionKind() == authforge::SessionKind::None, label + ": session kind cleared");
  }
  Check(h.server->Requests() == want.requests,
        label + ": " + std::to_string(want.requests) + " request(s) (got " + std::to_string(h.server->Requests()) + ")");
  Check(h.Sleeps() == want.sleeps, label + ": sleeps " + Join(want.sleeps) + " (got " + Join(h.Sleeps()) + ")");
}

// what() of an app_secret_required failure, on every surface that has a text.
const std::string kAppSecretRequiredMessage =
    "app_secret_required: this app requires its app secret and the request sent none. Give the client the app "
    "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

// The keys of a JSON request body in the order they were sent, joined with
// commas ("appId,licenseKey,hwid,nonce"); "<not JSON>" for anything else.
std::string BodyKeys(const std::string &body) {
  try {
    const authforge::JsonNode node = authforge::JsonReader(body).ParseDocument();
    if (node.kind != authforge::JsonNode::Kind::Object) {
      return "<not JSON>";
    }
    std::string keys;
    for (const auto &entry : node.object) {
      keys += (keys.empty() ? "" : ",") + entry.first;
    }
    return keys;
  } catch (const std::exception &) {
    return "<not JSON>";
  }
}

// What a login, a validate-only call, a renewal and an offline activation say
// about the HWID they carry, as the last member of the body. The clients of
// these tests are given their HWID (hwidOverride), so it is "override";
// hwid_vectors_test covers the other sources.
const std::string kHwidReport = ",\"hwidSource\":\"override\"";

// The app's own version: the last member before the HWID report in the
// bodies of Login, ValidateLicense, a renewal and ActivateOffline, and
// nowhere else. Without one, TestOptionalAppSecret pins the bodies byte for
// byte. A renewal also shows the session it renews, after the nonce.
void TestAppVersion(const Vector &validateSuccess) {
  const std::string nonce = "nonce-validate-001";
  const std::string key = "{\"appId\":\"app-test\",\"appSecret\":\"secret-test\",\"licenseKey\":\"KEY-0000\","
                          "\"hwid\":\"hwid-test\",\"nonce\":\"" + nonce + "\"";
  struct Case {
    std::string version;
    std::string member;
  };
  for (const Case &c : {Case{"  2.4.1-beta.2+build.7 ", ",\"appVersion\":\"2.4.1-beta.2+build.7\""},
                        Case{"a\"b\\c", ",\"appVersion\":\"a\\\"b\\\\c\""}, Case{"", ""}, Case{"   ", ""}}) {
    for (const int ttl : {0, 7200}) {
      const std::string label = "app version \"" + c.version + "\", ttl " + std::to_string(ttl);
      Harness h(authforge::OnlineHeartbeat::On, true, "secret-test", ttl);
      Access::SetNonce(*h.client, nonce);
      h.client->SetAppVersion(c.version);
      h.Script({Signed(validateSuccess), Signed(validateSuccess), Failed(401, "session_expired"), Signed(validateSuccess),
                Failed(401, "invalid_key"), Http(200, "{\"status\":\"ok\"}")});
      Check(h.client->Login("KEY-0000"), label + ": Login succeeds");
      Check(h.client->ValidateLicense("KEY-0000").valid, label + ": ValidateLicense succeeds");
      Check(Access::Tick(*h.client) && h.client->IsAuthenticated(), label + ": the renewal succeeds");
      try {
        h.client->ActivateOffline("KEY-0000");
        Check(false, label + ": ActivateOffline is refused");
      } catch (const AuthForgeError &error) {
        Check(error.code() == "invalid_key", label + ": ActivateOffline is refused (got " + error.code() + ")");
      }
      h.client->Logout();
      Check(h.client->SelfBan("KEY-0000"), label + ": SelfBan succeeds");

      const auto bodies = h.Bodies();
      if (bodies.size() != 6) {
        Check(false, label + ": six requests (got " + std::to_string(bodies.size()) + ")");
        continue;
      }
      const std::string tail = std::string(ttl > 0 ? ",\"ttlSeconds\":7200" : "") + c.member + kHwidReport + "}";
      const std::string session = key + tail;
      Check(bodies[0] == session, label + ": Login body (got " + bodies[0] + ")");
      Check(bodies[1] == session, label + ": ValidateLicense body (got " + bodies[1] + ")");
      Check(bodies[3] == key + ",\"sessionToken\":\"session.validate.token\"" + tail,
            label + ": renewal body (got " + bodies[3] + ")");
      Check(bodies[4] == key + c.member + kHwidReport + "}", label + ": ActivateOffline body (got " + bodies[4] + ")");
      Check(bodies[2].find("appVersion") == std::string::npos, label + ": not in a check-in (got " + bodies[2] + ")");
      Check(bodies[5].find("appVersion") == std::string::npos, label + ": not in a self-ban (got " + bodies[5] + ")");
      // Nor the HWID report: a check-in and a self-ban carry the HWID alone.
      Check(bodies[2].find("hwidSource") == std::string::npos, label + ": no HWID report in a check-in (got " + bodies[2] + ")");
      Check(bodies[5].find("hwidSource") == std::string::npos, label + ": no HWID report in a self-ban (got " + bodies[5] + ")");
    }
  }
}

// The app secret is optional. A client created with "" (the one way this SDK
// takes "no secret") makes every online call and sends no appSecret key; a
// client with a secret sends exactly the bodies it sent before, and since
// 3.2.0 a renewal also shows the session it renews. An app that
// requires its secret answers app_secret_required: definitive, never retried,
// with a message that says what to change.
void TestOptionalAppSecret(const Vector &validateSuccess) {
  using Paths = std::vector<std::string>;
  const std::string nonce = "nonce-validate-001";

  // Login, ValidateLicense, a check-in answered session_expired and the
  // renewal after it, and SelfBan before a session, against a server that
  // admits everything. Each body is compared as a whole, so a key that is
  // sent empty or null, a missing key and a changed order all fail.
  for (const bool withSecret : {false, true}) {
    const std::string label = withSecret ? "with an app secret" : "without an app secret";
    const std::string secretField = withSecret ? "\"appSecret\":\"secret-test\"," : "";
    const std::string keyBody = "{\"appId\":\"app-test\"," + secretField +
                                "\"licenseKey\":\"KEY-0000\",\"hwid\":\"hwid-test\",\"nonce\":\"" + nonce + "\"";
    const std::string keyOnly = withSecret ? "appId,appSecret,licenseKey,hwid,nonce" : "appId,licenseKey,hwid,nonce";

    Harness h(authforge::OnlineHeartbeat::On, true, withSecret ? "secret-test" : "");
    Access::SetNonce(*h.client, nonce);
    h.Script({Signed(validateSuccess), Signed(validateSuccess), Failed(401, "session_expired"), Signed(validateSuccess),
              Http(200, "{\"status\":\"ok\"}"), Http(200, "{\"status\":\"ok\"}")});
    Check(h.client->Login("KEY-0000"), label + ": Login succeeds");
    Check(h.client->ValidateLicense("KEY-0000").valid, label + ": ValidateLicense succeeds");
    Check(Access::Tick(*h.client) && h.client->IsAuthenticated(), label + ": the renewal succeeds");
    // With a session, SelfBan sends the session token and never the secret.
    Check(h.client->SelfBan(), label + ": SelfBan with a session succeeds");
    h.client->Logout();
    Check(h.client->SelfBan("KEY-0000"), label + ": SelfBan before a session succeeds");
    Check(h.recorder->Records().empty() && !h.client->GetLastFailure().has_value(), label + ": nothing reported");
    Check(h.server->Paths() == Paths{"/auth/validate", "/auth/validate", "/auth/heartbeat", "/auth/renew",
                                     "/auth/selfban", "/auth/selfban"},
          label + ": validate, validate, check-in, renewal, self-ban, self-ban");

    const auto bodies = h.Bodies();
    if (bodies.size() != 6) {
      Check(false, label + ": six requests (got " + std::to_string(bodies.size()) + ")");
      continue;
    }
    Check(bodies[0] == keyBody + kHwidReport + "}", label + ": Login body (got " + bodies[0] + ")");
    Check(bodies[1] == keyBody + kHwidReport + "}", label + ": ValidateLicense body (got " + bodies[1] + ")");
    // The renewal shows the session the login stored (the vector's token).
    Check(bodies[3] == keyBody + ",\"sessionToken\":\"session.validate.token\"" + kHwidReport + "}",
          label + ": renewal body (got " + bodies[3] + ")");
    Check(bodies[5] == keyBody + ",\"revokeLicense\":false,\"blacklistHwid\":true,\"blacklistIp\":false}",
          label + ": SelfBan body before a session (got " + bodies[5] + ")");
    for (const std::size_t index : {std::size_t{0}, std::size_t{1}}) {
      Check(BodyKeys(bodies[index]) == keyOnly + ",hwidSource",
            label + ": request " + std::to_string(index + 1) + " keys are " + keyOnly + ",hwidSource (got " +
                BodyKeys(bodies[index]) + ")");
    }
    Check(BodyKeys(bodies[3]) == keyOnly + ",sessionToken,hwidSource",
          label + ": renewal keys are " + keyOnly + ",sessionToken,hwidSource (got " + BodyKeys(bodies[3]) + ")");
    Check(BodyKeys(bodies[5]) == keyOnly + ",revokeLicense,blacklistHwid,blacklistIp",
          label + ": SelfBan keys before a session (got " + BodyKeys(bodies[5]) + ")");
    // A check-in and a self-ban with a session never carried the secret.
    Check(BodyKeys(bodies[2]) == "appId,sessionToken,nonce,hwid",
          label + ": check-in keys (got " + BodyKeys(bodies[2]) + ")");
    Check(BodyKeys(bodies[4]) == "appId,sessionToken,hwid,revokeLicense,blacklistHwid,blacklistIp",
          label + ": SelfBan keys with a session (got " + BodyKeys(bodies[4]) + ")");
    if (!withSecret) {
      for (std::size_t i = 0; i < bodies.size(); ++i) {
        Check(bodies[i].find("appSecret") == std::string::npos,
              label + ": request " + std::to_string(i + 1) + " does not mention appSecret (got " + bodies[i] + ")");
      }
    }
  }

  // ttlSeconds still follows the nonce, with and without a secret.
  for (const bool withSecret : {false, true}) {
    const std::string label = withSecret ? "ttlSeconds with an app secret" : "ttlSeconds without an app secret";
    Harness h(authforge::OnlineHeartbeat::On, true, withSecret ? "secret-test" : "", 7200);
    Access::SetNonce(*h.client, nonce);
    h.Script({Signed(validateSuccess)});
    Check(h.client->Login("KEY-0000"), label + ": Login succeeds");
    const auto bodies = h.Bodies();
    const std::string secretField = withSecret ? "\"appSecret\":\"secret-test\"," : "";
    const std::string want = "{\"appId\":\"app-test\"," + secretField +
                             "\"licenseKey\":\"KEY-0000\",\"hwid\":\"hwid-test\",\"nonce\":\"" + nonce +
                             "\",\"ttlSeconds\":7200" + kHwidReport + "}";
    Check(bodies.size() == 1 && bodies[0] == want, label + ": body (got " + (bodies.empty() ? "" : bodies[0]) + ")");
  }

  // The rotation-aware constructor takes "" the same way.
  {
    auto bodies = std::make_shared<std::vector<std::string>>();
    AuthForgeClient client("app-test", "", std::vector<std::string>{kPublicKey}, authforge::OnlineHeartbeat::Off, 900,
                           "http://127.0.0.1:9", nullptr, 15, 0, "hwid-test");
    Access::SetTransport(client, [bodies](const std::string &, const std::string &body, long) {
      bodies->push_back(body);
      return Failed(401, "invalid_key");
    });
    Access::SetNonce(client, nonce);
    Check(!client.Login("KEY-0000"), "key list constructor without an app secret: Login refused by the fake server");
    const auto last = client.GetLastFailure();
    Check(last.has_value() && last->code == "invalid_key", "key list constructor without an app secret: invalid_key");
    Check(bodies->size() == 1 && BodyKeys(bodies->front()) == "appId,licenseKey,hwid,nonce,hwidSource",
          "key list constructor without an app secret: no appSecret key (got " +
              (bodies->empty() ? std::string() : bodies->front()) + ")");
  }

  // Arguments are still checked first, and in the same order.
  {
    Harness h(authforge::OnlineHeartbeat::On, true, "");
    bool threw = false;
    try {
      h.client->Login("");
    } catch (const std::invalid_argument &exc) {
      threw = std::string(exc.what()) == "license_key must be a non-empty string";
    }
    Check(threw, "without an app secret: Login(\"\") throws std::invalid_argument for the key");
    Check(h.client->ValidateLicense("").errorCode == "missing_license_key",
          "without an app secret: ValidateLicense(\"\") is missing_license_key");
    std::string thrown;
    try {
      h.client->SelfBan();
    } catch (const std::invalid_argument &exc) {
      thrown = exc.what();
    }
    Check(thrown == "missing_license_key", "without an app secret: SelfBan() with no key is missing_license_key");
    Check(h.server->Requests() == 0, "without an app secret: argument errors send nothing");
  }

  // app_secret_required is a known code and a definitive one.
  {
    Harness h(authforge::OnlineHeartbeat::On, true, "");
    Check(Access::KnownServerError(*h.client, "app_secret_required"), "app_secret_required is a known server code");
    Check(!authforge::IsTransientErrorCode("app_secret_required"), "app_secret_required is definitive");
    const AuthForgeError bare("app_secret_required");
    Check(bare.isFatal() && !bare.isTransient(), "AuthForgeError(app_secret_required) isFatal");
    Check(kAppSecretRequiredMessage.rfind("app_secret_required: ", 0) == 0, "the message starts with the code");
    // Known codes are also read from `status` when the answer has no `error`.
    h.Script({Http(401, "{\"status\":\"app_secret_required\"}")});
    Check(!h.client->Login("KEY-0000"), "app_secret_required in status: Login returns false");
    const auto last = h.client->GetLastFailure();
    Check(last.has_value() && last->code == "app_secret_required" && last->message == kAppSecretRequiredMessage,
          "app_secret_required in status: read as the known code");
  }

  // Login: one request, the bare code, the message, not retried.
  for (const long status : {401L, 200L}) {
    const std::string label = "login app_secret_required (" + std::to_string(status) + ")";
    Harness h(authforge::OnlineHeartbeat::On, true, "");
    h.Script({Failed(status, "app_secret_required")});
    Check(!h.client->Login("KEY-0000"), label + ": Login returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1, label + ": onFailure called once (got " + std::to_string(records.size()) + ")");
    if (!records.empty()) {
      const Record &r = records.front();
      Check(r.reason == "login_failed" && r.typed, label + ": login_failed with an AuthForgeError");
      Check(r.code == "app_secret_required", label + ": code() is app_secret_required (got " + r.code + ")");
      Check(!r.transient, label + ": definitive");
      Check(r.what == kAppSecretRequiredMessage, label + ": what() says what to change (got " + r.what + ")");
    }
    const auto last = h.client->GetLastFailure();
    Check(last.has_value() && last->reason == "login_failed" && last->code == "app_secret_required" &&
              last->message == kAppSecretRequiredMessage,
          label + ": GetLastFailure() is login_failed / app_secret_required with the message");
    Check(h.server->Requests() == 1, label + ": one request (got " + std::to_string(h.server->Requests()) + ")");
    Check(h.Sleeps().empty(), label + ": no retry delay (got " + Join(h.Sleeps()) + ")");
    Check(!h.client->IsAuthenticated(), label + ": not authenticated");
    Check(BodyKeys(h.Bodies().front()) == "appId,licenseKey,hwid,nonce,hwidSource",
          label + ": the request had no appSecret key");
  }
  {
    // Without onFailure: false, nothing on stderr, no exit, and
    // GetLastFailure() says what to change.
    Harness h(authforge::OnlineHeartbeat::On, true, "");
    Access::ClearOnFailure(*h.client);
    auto exits = std::make_shared<std::vector<int>>();
    Access::SetExit(*h.client, [exits](int code) { exits->push_back(code); });
    h.Script({Failed(401, "app_secret_required")});
    std::ostringstream captured;
    std::streambuf *previous = std::cerr.rdbuf(captured.rdbuf());
    const bool loggedIn = h.client->Login("KEY-0000");
    std::cerr.rdbuf(previous);
    Check(!loggedIn && exits->empty() && captured.str().empty(),
          "login app_secret_required, no callback: false, no exit, nothing on stderr");
    const auto last = h.client->GetLastFailure();
    Check(last.has_value() && last->code == "app_secret_required" && last->message == kAppSecretRequiredMessage,
          "login app_secret_required, no callback: GetLastFailure() has the code and the message");
  }

  // ValidateLicense: the bare code, one request, nothing reported.
  {
    Harness h(authforge::OnlineHeartbeat::On, true, "");
    h.Script({Failed(401, "app_secret_required")});
    const authforge::ValidateLicenseResult result = h.client->ValidateLicense("KEY-0000");
    Check(!result.valid && result.errorCode == "app_secret_required",
          "ValidateLicense app_secret_required: errorCode is the bare code (got " + result.errorCode + ")");
    Check(result.errorMessage == kAppSecretRequiredMessage,
          "ValidateLicense app_secret_required: errorMessage says what to change (got " + result.errorMessage + ")");
    Check(h.server->Requests() == 1 && h.Sleeps().empty(), "ValidateLicense app_secret_required: one request");
    Check(h.recorder->Records().empty() && !h.client->GetLastFailure().has_value(),
          "ValidateLicense app_secret_required: onFailure not called, no last failure");
    Check(BodyKeys(h.Bodies().front()) == "appId,licenseKey,hwid,nonce,hwidSource",
          "ValidateLicense app_secret_required: the request had no appSecret key");
  }

  // SelfBan before a session throws it.
  {
    Harness h(authforge::OnlineHeartbeat::On, true, "");
    h.Script({Failed(401, "app_secret_required")});
    std::string code;
    std::string what;
    bool fatal = false;
    try {
      h.client->SelfBan("KEY-0000");
    } catch (const AuthForgeError &error) {
      code = error.code();
      what = error.what();
      fatal = error.isFatal();
    }
    Check(code == "app_secret_required" && fatal,
          "selfban app_secret_required: AuthForgeError(app_secret_required), definitive (got " + code + ")");
    Check(what == kAppSecretRequiredMessage, "selfban app_secret_required: what() says what to change (got " + what + ")");
    Check(h.server->Requests() == 1 && h.Sleeps().empty(), "selfban app_secret_required: one request, not retried");
    Check(h.recorder->Records().empty() && !h.client->GetLastFailure().has_value(),
          "selfban app_secret_required: onFailure not called");
  }

  // A renewal answered app_secret_required ends the session with that code,
  // like hwid_mismatch does, and nothing is sent afterwards.
  for (const bool online : {true, false}) {
    const std::string label = online ? "online renew app_secret_required" : "default renew app_secret_required";
    Harness h(online ? authforge::OnlineHeartbeat::On : authforge::OnlineHeartbeat::Off, true, "");
    h.UseFakeClock();
    if (online) {
      h.SeedFor(3600);
      h.Script({Failed(401, "session_expired"), Failed(401, "app_secret_required")});
    } else {
      h.SeedFor(3600, validateSuccess.payload, validateSuccess.signature);
      h.clock->Advance(3700, 3700);
      h.Script({Failed(401, "app_secret_required")});
    }
    const Paths wantPaths = online ? Paths{"/auth/heartbeat", "/auth/renew"} : Paths{"/auth/renew"};
    Check(!Access::Tick(*h.client), label + ": tick stops");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].reason == "heartbeat_failed" && records[0].typed &&
              records[0].code == "app_secret_required" && !records[0].transient &&
              records[0].what == kAppSecretRequiredMessage,
          label + ": heartbeat_failed / app_secret_required, definitive, with the message");
    const auto last = h.client->GetLastFailure();
    Check(last.has_value() && last->reason == "heartbeat_failed" && last->code == "app_secret_required" &&
              last->message == kAppSecretRequiredMessage,
          label + ": GetLastFailure() has the code and the message");
    Check(h.server->Paths() == wantPaths && h.Sleeps().empty(), label + ": one renewal, not retried");
    // The session it renews is the only key a renewal adds to a login's.
    Check(BodyKeys(h.Bodies().back()) == "appId,licenseKey,hwid,nonce,sessionToken,hwidSource",
          label + ": the renewal had no appSecret key (got " + h.Bodies().back() + ")");
    Check(!h.client->IsAuthenticated() && h.client->GetSessionKind() == authforge::SessionKind::None,
          label + ": session ended");
    h.clock->Advance(900, 900);
    Check(Access::Tick(*h.client), label + ": the next tick has nothing to check");
    Check(h.server->Paths() == wantPaths && h.recorder->Records().size() == 1,
          label + ": nothing is sent or reported after the session ended");
  }
  {
    // Without onFailure the stderr line prints the code, not the sentence.
    Harness h(authforge::OnlineHeartbeat::On, true, "");
    Access::ClearOnFailure(*h.client);
    h.UseFakeClock();
    h.SeedFor(3600);
    h.Script({Failed(401, "session_expired"), Failed(401, "app_secret_required")});
    std::ostringstream captured;
    std::streambuf *previous = std::cerr.rdbuf(captured.rdbuf());
    const bool keepRunning = Access::Tick(*h.client);
    std::cerr.rdbuf(previous);
    Check(!keepRunning && !h.client->IsAuthenticated(), "renew app_secret_required, no callback: session ended");
    Check(captured.str() == "AuthForge: session ended (app_secret_required)\n",
          "renew app_secret_required, no callback: stderr prints the code (got \"" + captured.str() + "\")");
    const auto last = h.client->GetLastFailure();
    Check(last.has_value() && last->code == "app_secret_required" && last->message == kAppSecretRequiredMessage,
          "renew app_secret_required, no callback: GetLastFailure() has the code and the message");
  }

  // A check-in answered with it is the same definitive failure.
  ExpectTick("check-in app_secret_required", {Failed(401, "app_secret_required")},
             {"app_secret_required", true, 1, {}, kAppSecretRequiredMessage});

  // Only this code gets a sentence: another definitive code is still bare.
  {
    Harness h(authforge::OnlineHeartbeat::On, true, "");
    h.Script({Failed(401, "invalid_app")});
    Check(!h.client->Login("KEY-0000"), "invalid_app without an app secret: Login returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "invalid_app" && records[0].what == "invalid_app",
          "invalid_app without an app secret: what() == code");
  }
}

template <typename Fn>
bool FinishesWithin(Fn fn, std::chrono::seconds timeout, const std::string &label) {
  auto future = std::async(std::launch::async, std::move(fn));
  if (future.wait_for(timeout) != std::future_status::ready) {
    std::cerr << "FAIL: " << label << ": did not finish within " << timeout.count() << "s (deadlock?)\n";
    std::_Exit(1);
  }
  future.get();
  return true;
}

template <typename Pred>
bool WaitUntil(Pred pred, std::chrono::milliseconds timeout) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return pred();
}

// The body of a rate_limited answer. Each argument is the JSON text of one of
// the fields the server explains the limit with ("\"license\"", "20", "37");
// an empty argument leaves the field out.
std::string RateLimitBody(const std::string &limit, const std::string &perMinute, const std::string &retryAfter) {
  return "{\"status\":\"failed\",\"error\":\"rate_limited\"" + (limit.empty() ? "" : ",\"limit\":" + limit) +
         (perMinute.empty() ? "" : ",\"limitPerMinute\":" + perMinute) +
         (retryAfter.empty() ? "" : ",\"retryAfter\":" + retryAfter) + "}";
}

// A rate limit that persists, as Login() and ValidateLicense() report it: the
// message is `want`; the code, the class, the three attempts and the 2 s and
// 5 s waits are those of the bare code.
void ExpectRateLimitMessage(const std::string &label, const std::string &body, const std::string &want) {
  Harness h;
  h.Script({Http(429, body)});
  Check(!h.client->Login("KEY-0000"), label + ": Login returns false");
  const auto records = h.recorder->Records();
  Check(records.size() == 1, label + ": onFailure called once (got " + std::to_string(records.size()) + ")");
  if (!records.empty()) {
    const Record &r = records.front();
    Check(r.reason == "login_failed" && r.typed, label + ": login_failed with an AuthForgeError");
    Check(r.code == "rate_limited", label + ": code() is rate_limited (got " + r.code + ")");
    Check(r.transient, label + ": transient");
    Check(r.what == want, label + ": what() (got " + r.what + ")");
  }
  const auto last = h.client->GetLastFailure();
  Check(last.has_value() && last->reason == "login_failed" && last->code == "rate_limited" && last->message == want,
        label + ": GetLastFailure() is login_failed / rate_limited with the message");
  Check(h.server->Requests() == 3, label + ": three attempts (got " + std::to_string(h.server->Requests()) + ")");
  Check(h.Sleeps() == std::vector<int>{2, 5}, label + ": waits 2 s, then 5 s (got " + Join(h.Sleeps()) + ")");
  Check(!h.client->IsAuthenticated(), label + ": not authenticated");

  Harness v;
  v.Script({Http(429, body)});
  const authforge::ValidateLicenseResult result = v.client->ValidateLicense("KEY-0000");
  Check(!result.valid && result.errorCode == "rate_limited",
        label + ": ValidateLicense errorCode is rate_limited (got " + result.errorCode + ")");
  Check(result.errorMessage == want, label + ": ValidateLicense errorMessage (got " + result.errorMessage + ")");
  Check(v.server->Requests() == 3 && v.Sleeps() == std::vector<int>{2, 5} && v.recorder->Records().empty(),
        label + ": ValidateLicense makes three attempts, waits 2 s and 5 s, calls nothing");
}

// The server's explanation of a rate limit (limit, limitPerMinute, retryAfter)
// reaches the developer as the failure's message and changes nothing else.
void TestRateLimitExplanation(const Vector &validateSuccess) {
  const std::string license20 = "rate_limited: this license was checked more than 20 times in the last minute";
  const std::string retry37 = "rate_limited: retry in 37 seconds";
  const std::string full = license20 + "; retry in 37 seconds";

  // Each limit, with the retry part.
  ExpectRateLimitMessage("explained license",
                         "{\"status\":\"failed\",\"error\":\"rate_limited\",\"limit\":\"license\","
                         "\"limitPerMinute\":20,\"retryAfter\":37}",
                         "rate_limited: this license was checked more than 20 times in the last minute; retry in 37 "
                         "seconds");
  ExpectRateLimitMessage("explained seat, 1 second", RateLimitBody("\"seat\"", "20", "1"),
                         "rate_limited: this device checked this license more than 20 times in the last minute; retry "
                         "in 1 second");
  ExpectRateLimitMessage("explained device", RateLimitBody("\"device\"", "6", "60"),
                         "rate_limited: this device checked this license more than 6 times in the last minute; retry "
                         "in 60 seconds");
  ExpectRateLimitMessage("explained shared_license", RateLimitBody("\"shared_license\"", "300", "12"),
                         "rate_limited: this license was checked more than 300 times in the last minute across all "
                         "its devices; retry in 12 seconds");
  ExpectRateLimitMessage("explained ip", RateLimitBody("\"ip\"", "30", "5"),
                         "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 "
                         "seconds");
  ExpectRateLimitMessage("explained, smallest numbers", RateLimitBody("\"license\"", "1", "2"),
                         "rate_limited: this license was checked more than 1 times in the last minute; retry in 2 "
                         "seconds");
  ExpectRateLimitMessage("explained, largest numbers", RateLimitBody("\"ip\"", "100000", "60"),
                         "rate_limited: this IP address sent more than 100000 requests in the last minute; retry in "
                         "60 seconds");

  // The fields are found whatever their order and spacing. "limit" is not
  // taken from "limitPerMinute" when that one comes first.
  ExpectRateLimitMessage("limitPerMinute before limit",
                         "{\"status\":\"failed\",\"error\":\"rate_limited\",\"limitPerMinute\":20,\"retryAfter\":37,"
                         "\"limit\":\"license\"}",
                         full);
  ExpectRateLimitMessage("spaced body",
                         "{ \"status\" : \"failed\", \"error\" : \"rate_limited\", \"limit\" : \"license\", "
                         "\"limitPerMinute\" : 20, \"retryAfter\" : 37 }",
                         full);

  // An older server: the bare code, as before.
  ExpectRateLimitMessage("bare", "{\"status\":\"failed\",\"error\":\"rate_limited\"}", "rate_limited");

  // The limit part needs a known limit name and a whole limitPerMinute from 1
  // to 100000, written as a JSON number.
  ExpectRateLimitMessage("no retryAfter", RateLimitBody("\"license\"", "20", ""), license20);
  for (const char *limit : {"\"galaxy\"", "\"License\"", "\" license\"", "\"license \"", "\"\"", "\"licence\"",
                            "\"ip,license\"", "license", "true", "null", "20", "[\"license\"]", ""}) {
    ExpectRateLimitMessage(std::string("limit ") + limit, RateLimitBody(limit, "20", "37"), retry37);
  }
  for (const char *perMinute : {"\"20\"", "20.5", "20.0", "0", "-20", "+20", "true", "null", "100001", "1000000",
                                "99999999999999999999", "2e1", "020", "2 0", "0x14", "[20]", "{\"n\":20}", ""}) {
    ExpectRateLimitMessage(std::string("limitPerMinute ") + perMinute, RateLimitBody("\"license\"", perMinute, "37"),
                           retry37);
  }

  // The retry part needs a whole retryAfter from 1 to 60, written as a JSON
  // number.
  for (const char *retryAfter : {"0", "61", "3600", "\"37\"", "37.5", "37.0", "-37", "+37", "true", "null", "3e1",
                                 "037", "3 7", "99999999999999999999", "[37]"}) {
    ExpectRateLimitMessage(std::string("retryAfter ") + retryAfter, RateLimitBody("\"license\"", "20", retryAfter),
                           license20);
  }

  // Neither part: the bare code.
  ExpectRateLimitMessage("nothing usable", RateLimitBody("\"galaxy\"", "20", "0"), "rate_limited");
  ExpectRateLimitMessage("limit alone", RateLimitBody("\"license\"", "", ""), "rate_limited");
  ExpectRateLimitMessage("limitPerMinute alone", RateLimitBody("", "20", ""), "rate_limited");

  // Text from the answer is never copied into the failure.
  for (const std::string &hostile :
       {RateLimitBody("\"<script>alert(1)</script>\"", "20", "37"),
        RateLimitBody("\"license\"", "\"<script>alert(1)</script>\"", "37"),
        std::string("{\"status\":\"failed\",\"error\":\"rate_limited\",\"limit\":\"license\","
                    "\"limitPerMinute\":20<script>alert(1)</script>,\"retryAfter\":37}")}) {
    ExpectRateLimitMessage("hostile text", hostile, retry37);
    Harness h;
    Access::ClearOnFailure(*h.client);
    h.Script({Http(429, hostile)});
    Check(!h.client->Login("KEY-0000"), "hostile text: Login returns false");
    const auto last = h.client->GetLastFailure();
    const authforge::ValidateLicenseResult result = h.client->ValidateLicense("KEY-0000");
    const std::string shown = (last.has_value() ? last->reason + last->code + last->message : std::string()) +
                              result.errorCode + result.errorMessage;
    Check(last.has_value() && shown.find("script") == std::string::npos && shown.find('<') == std::string::npos,
          "hostile text: nothing of it in the failure (got " + shown + ")");
  }
  {
    Harness h;
    h.Script({Http(429, RateLimitBody("\"license\"", "20", "37<script>"))});
    Check(!h.client->Login("KEY-0000"), "hostile retryAfter: Login returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "rate_limited" && records[0].what == license20,
          "hostile retryAfter: left out");
  }

  // Only a rate_limited answer is explained: another code that carries the
  // fields is reported as before.
  const std::string fields = ",\"limit\":\"license\",\"limitPerMinute\":20,\"retryAfter\":37}";
  {
    Harness h;
    h.Script({Http(429, "{\"status\":\"failed\",\"error\":\"no_credits\"" + fields)});
    Check(!h.client->Login("KEY-0000"), "no_credits with the fields: Login returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "no_credits" && records[0].what == "no_credits",
          "no_credits with the fields: what() == code");
    Check(h.server->Requests() == 1 && h.Sleeps().empty(), "no_credits with the fields: not retried");
    const authforge::ValidateLicenseResult result = h.client->ValidateLicense("KEY-0000");
    Check(result.errorCode == "no_credits" && result.errorMessage == "no_credits",
          "no_credits with the fields: ValidateLicense reports the code");
  }

  // The API gateway's own 429 has no error code. It is retried like a rate
  // limit and reported as before: unknown_error from Login, ValidateLicense
  // and SelfBan, unexpected_response from a check-in. The fields are not
  // read from it.
  for (const std::string &body : {std::string("{\"message\":\"Too Many Requests\"}"),
                                  "{\"message\":\"Too Many Requests\"" + fields}) {
    Harness h;
    h.Script({Http(429, body)});
    Check(!h.client->Login("KEY-0000"), "gateway 429: Login returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].reason == "login_failed" && records[0].code == "unknown_error" &&
              records[0].what == "unknown_error" && records[0].transient,
          "gateway 429: login_failed / unknown_error, what() == code");
    Check(h.server->Requests() == 3 && h.Sleeps() == std::vector<int>{2, 5},
          "gateway 429: three attempts, waits 2 s and 5 s");

    Harness v;
    v.Script({Http(429, body)});
    const authforge::ValidateLicenseResult result = v.client->ValidateLicense("KEY-0000");
    Check(!result.valid && result.errorCode == "unknown_error" && result.errorMessage == "unknown_error",
          "gateway 429: ValidateLicense unknown_error (got " + result.errorCode + ")");

    Harness b;
    b.Script({Http(429, body)});
    std::string code;
    std::string what;
    try {
      b.client->SelfBan("KEY-0000");
    } catch (const AuthForgeError &error) {
      code = error.code();
      what = error.what();
    }
    Check(code == "unknown_error" && what == "unknown_error", "gateway 429: SelfBan throws unknown_error (got " + code + ")");
    Check(b.server->Requests() == 3 && b.Sleeps() == std::vector<int>{2, 5}, "gateway 429: SelfBan retried the same way");

    ExpectTick("gateway 429 check-in", {Http(429, body)}, {"unexpected_response", false, 3, {2, 5}, "unexpected_response"});
  }

  // The retries are not timed by retryAfter, and the message comes from the
  // answer to the last attempt.
  {
    Harness h;
    h.Script({Http(429, RateLimitBody("\"license\"", "20", "60")), Http(429, RateLimitBody("\"ip\"", "30", "45")),
              Http(429, RateLimitBody("\"device\"", "6", "59"))});
    Check(!h.client->Login("KEY-0000"), "last attempt: Login returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "rate_limited" &&
              records[0].what == "rate_limited: this device checked this license more than 6 times in the last "
                                 "minute; retry in 59 seconds",
          "last attempt: the message is the third answer's");
    Check(h.server->Requests() == 3 && h.Sleeps() == std::vector<int>{2, 5},
          "last attempt: waits 2 s, then 5 s, whatever retryAfter says (got " + Join(h.Sleeps()) + ")");

    Harness s;
    Access::SetNonce(*s.client, "nonce-validate-001");
    s.Script({Http(429, RateLimitBody("\"license\"", "20", "60")), Signed(validateSuccess)});
    Check(s.client->Login("KEY-0000") && s.recorder->Records().empty() && !s.client->GetLastFailure().has_value(),
          "rate limit, then success: Login succeeds and reports nothing");
    Check(s.Sleeps() == std::vector<int>{2}, "rate limit, then success: one 2 s wait (got " + Join(s.Sleeps()) + ")");
  }

  // A check-in, with and without onFailure: transient, the session is kept,
  // and the stderr line prints the code.
  const std::string checkIn = "rate_limited: this device checked this license more than 6 times in the last minute; "
                              "retry in 41 seconds";
  {
    Harness h;
    h.Script({Http(429, RateLimitBody("\"device\"", "6", "41"))});
    h.Seed();
    Check(Access::Tick(*h.client), "explained check-in: tick keeps running");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].reason == "heartbeat_failed" && records[0].typed &&
              records[0].code == "rate_limited" && records[0].transient && records[0].what == checkIn,
          "explained check-in: heartbeat_failed / rate_limited, transient, with the message");
    Check(h.client->IsAuthenticated(), "explained check-in: session kept");
    Check(h.server->Requests() == 3 && h.Sleeps() == std::vector<int>{2, 5},
          "explained check-in: three attempts, waits 2 s and 5 s");

    Harness n;
    Access::ClearOnFailure(*n.client);
    n.Script({Http(429, RateLimitBody("\"device\"", "6", "41"))});
    n.Seed();
    std::ostringstream captured;
    std::streambuf *previous = std::cerr.rdbuf(captured.rdbuf());
    const bool keepRunning = Access::Tick(*n.client);
    std::cerr.rdbuf(previous);
    Check(keepRunning && n.client->IsAuthenticated(), "explained check-in, no callback: session kept");
    Check(captured.str() == "AuthForge: background check failed (rate_limited); retrying next interval\n",
          "explained check-in, no callback: stderr prints the code (got \"" + captured.str() + "\")");
    const auto last = n.client->GetLastFailure();
    Check(last.has_value() && last->reason == "heartbeat_failed" && last->code == "rate_limited" &&
              last->message == checkIn,
          "explained check-in, no callback: GetLastFailure() has the code and the message");
  }

  // A renewal.
  {
    Harness h(authforge::OnlineHeartbeat::On, true);
    h.UseFakeClock();
    h.SeedFor(3600);
    h.Script({Failed(401, "session_expired"), Http(429, RateLimitBody("\"ip\"", "30", "9"))});
    Check(Access::Tick(*h.client), "explained renewal: tick keeps running");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].reason == "heartbeat_failed" && records[0].code == "rate_limited" &&
              records[0].transient &&
              records[0].what == "rate_limited: this IP address sent more than 30 requests in the last minute; retry "
                                 "in 9 seconds",
          "explained renewal: heartbeat_failed / rate_limited, transient, with the message");
    Check(h.server->Paths() ==
              std::vector<std::string>{"/auth/heartbeat", "/auth/renew", "/auth/renew", "/auth/renew"},
          "explained renewal: one check-in, three renewal attempts");
    Check(h.Sleeps() == std::vector<int>{2, 5} && h.client->IsAuthenticated(),
          "explained renewal: waits 2 s and 5 s, session kept");
  }

  // SelfBan throws it.
  for (const bool explained : {true, false}) {
    const std::string label = explained ? "explained selfban" : "bare selfban";
    Harness h;
    h.Script({Http(429, explained ? RateLimitBody("\"license\"", "20", "37") : RateLimitBody("", "", ""))});
    std::string code;
    std::string what;
    bool transient = false;
    try {
      h.client->SelfBan("KEY-0000");
    } catch (const AuthForgeError &error) {
      code = error.code();
      what = error.what();
      transient = error.isTransient();
    }
    Check(code == "rate_limited" && transient, label + ": AuthForgeError(rate_limited), transient (got " + code + ")");
    Check(what == (explained ? full : std::string("rate_limited")), label + ": what() (got " + what + ")");
    Check(h.server->Requests() == 3 && h.Sleeps() == std::vector<int>{2, 5},
          label + ": three attempts, waits 2 s and 5 s");
    Check(h.recorder->Records().empty() && !h.client->GetLastFailure().has_value(), label + ": onFailure not called");
  }
}

} // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    std::cerr << "usage: heartbeat_test <test_vectors.json>\n";
    return 2;
  }
  const std::string json = ReadFile(argv[1]);
  const authforge::JsonNode root = authforge::JsonReader(json).ParseDocument();
  const Vector heartbeatSuccess = FindVector(root, "heartbeat_success");
  const Vector validateSuccess = FindVector(root, "validate_success");
  const Vector tampered = FindVector(root, "tampered_payload");

  // 1. Classification helper.
  {
    for (const char *code : {"revoked", "expired", "hwid_mismatch", "blocked", "session_expired",
                             "malformed_request", "app_disabled", "invalid_app", "app_secret_required",
                             "signature_mismatch", "kill_switch", "signed_out"}) {
      Check(!authforge::IsTransientErrorCode(code), std::string(code) + " is definitive");
      Check(AuthForgeError(code).isFatal(), std::string(code) + " AuthForgeError isFatal");
    }
    for (const char *code : {"http_error_403", "http_error_500", "invalid_json_response", "response_not_json_object",
                             "network_error", "timeout", "rate_limited", "system_error", "no_credits",
                             "demo_quota_exceeded", "app_burn_cap_reached", "bad_request", "invalid_key",
                             "replay_detected", "revoke_requires_session", "unexpected_response", "unknown_error",
                             "missing_session_token", "nonce_mismatch", "brand_new_code"}) {
      Check(authforge::IsTransientErrorCode(code), std::string(code) + " is transient");
      Check(AuthForgeError(code).isTransient(), std::string(code) + " AuthForgeError isTransient");
    }
    const AuthForgeError withMessage("network_error", "url_error: boom");
    Check(withMessage.code() == "network_error" && std::string(withMessage.what()) == "url_error: boom",
          "AuthForgeError keeps code and message");
    Check(withMessage.killSwitchMessage().empty() && AuthForgeError("kill_switch").killSwitchMessage().empty(),
          "AuthForgeError has no kill switch message unless it is given one");
    const AuthForgeError killed("kill_switch", "kill_switch: Closed.", "Closed.");
    Check(killed.code() == "kill_switch" && std::string(killed.what()) == "kill_switch: Closed." &&
              killed.killSwitchMessage() == "Closed." && killed.isFatal(),
          "AuthForgeError keeps the kill switch message");
    const AuthForgeError copied(killed);
    Check(copied.killSwitchMessage() == "Closed." && copied.code() == "kill_switch",
          "a copy of an AuthForgeError keeps the kill switch message");
    // The two codes are known server codes; they are reported only from a
    // signed refusal (tests/signed_response_test.cpp).
    {
      Harness h;
      Check(Access::KnownServerError(*h.client, "kill_switch") && Access::KnownServerError(*h.client, "signed_out"),
            "kill_switch and signed_out are known server codes");
      // A renewal names the session it renews; without one the key is left
      // out, never sent empty.
      const std::string with = Access::RenewalBody(*h.client, "KEY-0000", "nonce-1", "tok.en");
      const std::string without = Access::RenewalBody(*h.client, "KEY-0000", "nonce-1", "");
      Check(with == "{\"appId\":\"app-test\",\"appSecret\":\"secret-test\",\"licenseKey\":\"KEY-0000\","
                    "\"hwid\":\"hwid-test\",\"nonce\":\"nonce-1\",\"sessionToken\":\"tok.en\"" + kHwidReport + "}",
            "renewal body with a session token (got " + with + ")");
      Check(without == "{\"appId\":\"app-test\",\"appSecret\":\"secret-test\",\"licenseKey\":\"KEY-0000\","
                       "\"hwid\":\"hwid-test\",\"nonce\":\"nonce-1\"" + kHwidReport + "}",
            "renewal body without a session token has no sessionToken key (got " + without + ")");
    }
  }

  // 2. Definitive codes, as non-2xx and as a 200 failed body.
  const std::vector<std::pair<std::string, long>> definitive = {
      {"revoked", 410}, {"expired", 410}, {"hwid_mismatch", 403}, {"blocked", 403},
      {"app_disabled", 403}, {"session_expired", 401}, {"invalid_app", 401}, {"malformed_request", 400},
  };
  for (const auto &entry : definitive) {
    ExpectTick(entry.first + " (" + std::to_string(entry.second) + ")", {Failed(entry.second, entry.first)},
               {entry.first, true, 1, {}, ""});
    ExpectTick(entry.first + " (200)", {Failed(200, entry.first)}, {entry.first, true, 1, {}, ""});
  }

  // 3. A tampered success response is definitive.
  ExpectTick("signature_mismatch", {Signed({heartbeatSuccess.payload, tampered.signature})},
             {"signature_mismatch", true, 1, {}, ""});

  // 4. Transient server codes keep the session.
  ExpectTick("rate_limited", {Failed(429, "rate_limited")}, {"rate_limited", false, 3, {2, 5}, ""});
  ExpectTick("rate_limited (200)", {Failed(200, "rate_limited")}, {"rate_limited", false, 3, {2, 5}, ""});
  ExpectTick("system_error", {Failed(500, "system_error")}, {"system_error", false, 1, {}, ""});
  ExpectTick("server_error", {Failed(500, "server_error")}, {"server_error", false, 1, {}, ""});
  for (const char *code : {"no_credits", "demo_quota_exceeded", "app_burn_cap_reached"}) {
    ExpectTick(std::string(code) + " (429)", {Failed(429, code)}, {code, false, 1, {}, ""});
  }
  ExpectTick("bad_request", {Failed(400, "bad_request")}, {"bad_request", false, 1, {}, ""});
  ExpectTick("invalid_key", {Failed(401, "invalid_key")}, {"invalid_key", false, 1, {}, ""});
  ExpectTick("unknown code passthrough", {Failed(403, "Brand_New_Code")}, {"brand_new_code", false, 1, {}, ""});
  ExpectTick("rate limit then revoked", {Failed(429, "rate_limited"), Failed(403, "revoked")},
             {"revoked", true, 2, {2}, ""});

  // 5. Non-JSON and non-object bodies.
  ExpectTick("non-JSON 403", {Http(403, "<html>Forbidden</html>")}, {"http_error_403", false, 1, {}, ""});
  ExpectTick("non-JSON 500", {Http(500, "Internal Server Error")}, {"http_error_500", false, 1, {}, ""});
  ExpectTick("non-JSON 502", {Http(502, "<html>Bad Gateway</html>")}, {"http_error_502", false, 1, {}, ""});
  ExpectTick("empty 503", {Http(503, "")}, {"http_error_503", false, 1, {}, ""});
  ExpectTick("empty 200", {Http(200, "")}, {"invalid_json_response", false, 1, {}, ""});
  ExpectTick("non-object JSON 200", {Http(200, "[\"revoked\"]")}, {"response_not_json_object", false, 1, {}, ""});
  ExpectTick("non-object JSON 403", {Http(403, "[\"revoked\"]")}, {"http_error_403", false, 1, {}, ""});

  // 6. Malformed failure bodies are unexpected_response, never a verdict.
  for (const long status : {200L, 403L}) {
    const std::string suffix = " (" + std::to_string(status) + ")";
    ExpectTick("error without status" + suffix, {Http(status, "{\"error\":\"revoked\"}")},
               {"unexpected_response", false, 1, {}, "unexpected_response"});
    ExpectTick("status is the code" + suffix, {Http(status, "{\"status\":\"revoked\"}")},
               {"unexpected_response", false, 1, {}, "unexpected_response"});
    ExpectTick("failed without error" + suffix, {Http(status, "{\"status\":\"failed\"}")},
               {"unexpected_response", false, 1, {}, "unexpected_response"});
  }
  ExpectTick("429 without error code is retried", {Http(429, "{\"status\":\"failed\"}")},
             {"unexpected_response", false, 3, {2, 5}, "unexpected_response"});

  // 7. Transport failures: one retry, one callback.
  ExpectTick("network error", {TransportDown(false)}, {"network_error", false, 2, {2}, "url_error: "});
  ExpectTick("timeout", {TransportDown(true)}, {"timeout", false, 2, {2}, "url_error: "});
  {
    // A transfer that failed after the server started answering is not sent
    // again: the server has handled it.
    Response cut = TransportDown(false);
    cut.responseStarted = true;
    ExpectTick("cut mid-answer", {cut}, {"network_error", false, 1, {}, "url_error: "});
  }

  // 7b. Every attempt carries a fresh nonce (the transport retry and the
  // rate-limit retries), and the answer is checked against the nonce of the
  // attempt that produced it.
  {
    const auto nonceOf = [](const std::string &body) {
      const std::string marker = "\"nonce\":\"";
      const std::size_t start = body.find(marker);
      return start == std::string::npos ? std::string()
                                        : body.substr(start + marker.size(), body.find('"', start + marker.size()) -
                                                                                 start - marker.size());
    };
    Harness h;
    Access::SetNonces(*h.client, {"nonce-attempt-1", "nonce-validate-001"});
    h.Script({TransportDown(false), Signed(validateSuccess)});
    Check(h.client->Login("KEY-0000"), "lost validate answer: login succeeds on the retry");
    const auto bodies = h.Bodies();
    Check(bodies.size() == 2 && nonceOf(bodies[0]) == "nonce-attempt-1" && nonceOf(bodies[1]) == "nonce-validate-001",
          "lost validate answer: the retry carries a fresh nonce");
    Check(h.Sleeps() == std::vector<int>{2}, "lost validate answer: one 2 s delay");

    Harness r;
    Access::SetNonces(*r.client, {"nonce-rate-1", "nonce-rate-2", kHeartbeatNonce});
    r.Script({Failed(429, "rate_limited"), Failed(429, "rate_limited"), Signed(heartbeatSuccess)});
    r.Seed();
    Check(Access::Tick(*r.client) && r.recorder->Records().empty(), "rate-limited check-in: third attempt succeeds");
    const auto rateBodies = r.Bodies();
    Check(rateBodies.size() == 3 && nonceOf(rateBodies[0]) == "nonce-rate-1" &&
              nonceOf(rateBodies[1]) == "nonce-rate-2" && nonceOf(rateBodies[2]) == kHeartbeatNonce,
          "rate-limited check-in: a fresh nonce per attempt");

    // An answer signed for an earlier attempt's nonce is refused.
    Harness s;
    Access::SetNonces(*s.client, {"nonce-validate-001", "nonce-attempt-2"});
    s.Script({TransportDown(true), Signed(validateSuccess)});
    Check(!s.client->Login("KEY-0000"), "stale nonce: the first attempt's answer is refused on the retry");
    const auto records = s.recorder->Records();
    Check(records.size() == 1 && records[0].code == "nonce_mismatch", "stale nonce: nonce_mismatch");
  }

  // 8. TTL promotion: a transient failure past the signed TTL is session_expired.
  {
    Harness h;
    h.Script({Http(502, "Bad Gateway")});
    h.Seed(Now() - 5);
    Check(!Access::Tick(*h.client), "ttl promotion: tick returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "session_expired" && !records[0].transient,
          "ttl promotion: session_expired");
    Check(!h.client->IsAuthenticated(), "ttl promotion: logged out");
  }

  // 9. Success after a transient failure refreshes the session.
  {
    Harness h;
    h.Script({Http(503, "Service Unavailable"), Signed(heartbeatSuccess)});
    h.Seed();
    Check(Access::Tick(*h.client), "transient then success: first tick keeps running");
    Check(h.client->IsAuthenticated(), "transient then success: still authenticated");
    Check(Access::Tick(*h.client), "transient then success: second tick ok");
    Check(h.recorder->Records().size() == 1, "transient then success: one callback");
    Check(Access::SessionToken(*h.client) == "session.heartbeat.token", "heartbeat_success refreshes session token");
    const auto expiresIn = Access::SessionExpiresIn(*h.client);
    Check(expiresIn.has_value() && *expiresIn == 1900000300, "heartbeat_success refreshes expiresIn");
  }

  // 9b. Variables from login survive check-ins: heartbeat_success, like the
  // real check-in payload, carries no appVariables / licenseVariables.
  {
    Harness h;
    Access::SetNonce(*h.client, "nonce-validate-001");
    h.Script({Signed(validateSuccess)});
    Check(h.client->Login("KEY-0000"), "variables: login with validate_success");
    Check(h.client->GetAppVariablesJson().value_or("") == "{\"tier\":\"pro\"}", "variables: app variables after login");
    Check(h.client->GetLicenseVariablesJson().value_or("") == "{\"region\":\"us-east-1\"}",
          "variables: license variables after login");

    Access::SetNonce(*h.client, kHeartbeatNonce);
    h.Script({Signed(heartbeatSuccess)});
    for (int round = 1; round <= 2; ++round) {
      const std::string label = "variables: check-in " + std::to_string(round);
      Check(Access::Tick(*h.client), label + " ok");
      Check(Access::SessionToken(*h.client) == "session.heartbeat.token", label + " refreshed the session");
      Check(h.client->GetAppVariablesJson().value_or("") == "{\"tier\":\"pro\"}", label + " keeps app variables");
      Check(h.client->GetLicenseVariablesJson().value_or("") == "{\"region\":\"us-east-1\"}",
            label + " keeps license variables");
    }
    Check(h.recorder->Records().empty(), "variables: no callback");
    h.client->Logout();
    Check(!h.client->GetAppVariablesJson().has_value() && !h.client->GetLicenseVariablesJson().has_value(),
          "variables: cleared by logout");
  }

  // 10. Grace period (no online check-ins).
  {
    Harness h(authforge::OnlineHeartbeat::Off);
    Access::SeedSession(*h.client, "session.validate.token", Now() + 3600, validateSuccess.payload,
                        validateSuccess.signature);
    Check(Access::Tick(*h.client), "grace period: valid session keeps running");
    Check(h.recorder->Records().empty(), "grace period: no callback while valid");
    Check(h.server->Requests() == 0, "grace period: no network");

    Access::SeedSession(*h.client, "session.validate.token", Now() - 1, validateSuccess.payload,
                        validateSuccess.signature);
    Check(!Access::Tick(*h.client), "grace expiry: tick returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "session_expired" && records[0].what == "session_expired" &&
              !records[0].transient,
          "grace expiry: session_expired is definitive");
    Check(!h.client->IsAuthenticated(), "grace expiry: logged out");
  }
  {
    Harness h(authforge::OnlineHeartbeat::Off);
    Access::SeedSession(*h.client, "session.validate.token", Now() + 3600, validateSuccess.payload,
                        heartbeatSuccess.signature);
    Check(!Access::Tick(*h.client), "grace period tampered signature: tick returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "signature_mismatch", "grace period: signature_mismatch");
  }

  // 10b. Without onFailure nothing exits: a transient failure warns on stderr
  // and keeps checking in; a definitive one (including TTL promotion) ends
  // the session with one stderr line. SetExitOnFailure(true) restores 2.0.1:
  // exit(1) for the definitive one, the same warning for the transient one.
  for (const bool exitOnFailure : {false, true}) {
    struct NoCallbackCase {
      std::string label;
      Response reply;
      long long expiresIn;
      bool fatal;
      std::string code;
    };
    const std::string suffix = exitOnFailure ? " (exit opt-in)" : "";
    const std::string warning = "AuthForge: background check failed (system_error); retrying next interval\n";
    const std::vector<NoCallbackCase> cases = {
        {"no callback transient", Failed(503, "system_error"), Now() + 3600, false, "system_error"},
        {"no callback revoked", Failed(403, "revoked"), Now() + 3600, true, "revoked"},
        {"no callback ttl promotion", Failed(503, "system_error"), Now() - 5, true, "session_expired"},
    };
    for (const auto &c : cases) {
      const std::string label = c.label + suffix;
      Harness h;
      Access::ClearOnFailure(*h.client);
      h.client->SetExitOnFailure(exitOnFailure);
      auto exits = std::make_shared<std::vector<int>>();
      Access::SetExit(*h.client, [exits](int code) { exits->push_back(code); });
      h.Script({c.reply});
      h.Seed(c.expiresIn);
      std::ostringstream captured;
      std::streambuf *previous = std::cerr.rdbuf(captured.rdbuf());
      const bool keepRunning = Access::Tick(*h.client);
      std::cerr.rdbuf(previous);
      const bool exits1 = c.fatal && exitOnFailure;
      std::string wantStderr = c.fatal ? "AuthForge: session ended (" + c.code + ")\n" : warning;
      if (exits1) {
        wantStderr.clear();
      }
      Check(keepRunning == !c.fatal, label + ": tick returns " + (c.fatal ? "false" : "true"));
      Check(*exits == (exits1 ? std::vector<int>{1} : std::vector<int>{}), label + ": exit(1) only with the opt-in");
      Check(captured.str() == wantStderr, label + ": stderr (got \"" + captured.str() + "\")");
      Check(h.client->IsAuthenticated() == !c.fatal, label + ": IsAuthenticated " + (c.fatal ? "false" : "true"));
      const auto last = h.client->GetLastFailure();
      Check(last.has_value() && last->reason == "heartbeat_failed" && last->code == c.code,
            label + ": GetLastFailure() records heartbeat_failed / " + c.code);
    }

    // Login without onFailure: false and nothing on stderr; exit(1) only with
    // the opt-in. GetLastFailure() says why; a successful Login clears it and
    // Logout does not.
    Harness h;
    Access::ClearOnFailure(*h.client);
    h.client->SetExitOnFailure(exitOnFailure);
    auto exits = std::make_shared<std::vector<int>>();
    Access::SetExit(*h.client, [exits](int code) { exits->push_back(code); });
    h.Script({Failed(401, "invalid_key")});
    std::ostringstream captured;
    std::streambuf *previous = std::cerr.rdbuf(captured.rdbuf());
    const bool loggedIn = h.client->Login("KEY-0000");
    std::cerr.rdbuf(previous);
    Check(!loggedIn, "no callback login" + suffix + ": returns false");
    Check(*exits == (exitOnFailure ? std::vector<int>{1} : std::vector<int>{}),
          "no callback login" + suffix + ": exit(1) only with the opt-in");
    Check(captured.str().empty(), "no callback login" + suffix + ": nothing on stderr");
    const auto last = h.client->GetLastFailure();
    Check(last.has_value() && last->reason == "login_failed" && last->code == "invalid_key" &&
              last->message == "invalid_key",
          "no callback login" + suffix + ": GetLastFailure() is login_failed / invalid_key");
    Access::SetNonce(*h.client, "nonce-validate-001");
    h.Script({Signed(validateSuccess)});
    Check(h.client->Login("KEY-0000") && !h.client->GetLastFailure().has_value(),
          "no callback login" + suffix + ": a successful Login clears the last failure");
    h.Script({Failed(401, "invalid_key")});
    Check(!h.client->Login("KEY-0000"), "no callback login" + suffix + ": second failure");
    h.client->Logout();
    Check(h.client->GetLastFailure().has_value(), "no callback login" + suffix + ": Logout keeps the last failure");
  }
  // A throwing onFailure is ignored by default and exits with the opt-in.
  for (const bool exitOnFailure : {false, true}) {
    const std::string label = exitOnFailure ? "throwing callback (exit opt-in)" : "throwing callback";
    Harness h;
    h.client->SetExitOnFailure(exitOnFailure);
    auto exits = std::make_shared<std::vector<int>>();
    Access::SetExit(*h.client, [exits](int code) { exits->push_back(code); });
    h.recorder->hook = []() { throw std::runtime_error("callback failed"); };
    h.Script({Failed(401, "invalid_key")});
    Check(!h.client->Login("KEY-0000"), label + ": Login returns false");
    h.Script({Failed(500, "system_error")});
    h.Seed();
    Check(Access::Tick(*h.client), label + ": transient tick keeps running");
    Check(*exits == (exitOnFailure ? std::vector<int>{1, 1} : std::vector<int>{}), label + ": exits");
    Check(h.recorder->Records().size() == 2, label + ": callback ran twice");
  }

  // 11. Login and ValidateLicense get clean codes for non-2xx JSON bodies.
  {
    Harness h;
    h.Script({Failed(401, "invalid_key")});
    Check(!h.client->Login("KEY-0000"), "login invalid_key: returns false");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].reason == "login_failed", "login invalid_key: login_failed");
    Check(!records.empty() && records[0].what == "invalid_key" && records[0].code == "invalid_key",
          "login invalid_key: what() == invalid_key");
    Check(h.server->Requests() == 1, "login invalid_key: not retried");
    Check(!h.client->IsAuthenticated(), "login invalid_key: not authenticated");

    h.Script({Failed(403, "revoked")});
    Check(h.client->ValidateLicense("KEY-0000").errorCode == "revoked", "ValidateLicense 403 revoked -> revoked");
    h.Script({Http(500, "<html>oops</html>")});
    Check(h.client->ValidateLicense("KEY-0000").errorCode == "http_error_500", "ValidateLicense non-JSON 500");
  }
  // A request that got no answer: errorCode is the code, errorMessage
  // what the connection reported.
  for (const bool timedOut : {false, true}) {
    const std::string code = timedOut ? "timeout" : "network_error";
    Harness h;
    h.Script({TransportDown(timedOut)});
    const authforge::ValidateLicenseResult result = h.client->ValidateLicense("KEY-0000");
    Check(!result.valid && result.errorCode == code,
          "ValidateLicense " + code + ": errorCode is the code (got " + result.errorCode + ")");
    Check(result.errorMessage.rfind("url_error: ", 0) == 0 && result.errorMessage.size() > 11,
          "ValidateLicense " + code + ": errorMessage says what happened (got " + result.errorMessage + ")");
    Check(authforge::IsTransientErrorCode(result.errorCode), "ValidateLicense " + code + ": transient");
    Check(h.server->Requests() == 2 && h.Sleeps() == std::vector<int>{2}, "ValidateLicense " + code + ": one retry");
    Check(h.recorder->Records().empty(), "ValidateLicense " + code + ": onFailure is not called");
  }
  {
    Harness h;
    Access::SetNonce(*h.client, "nonce-validate-001");
    h.Script({Signed(validateSuccess)});
    Check(h.client->Login("KEY-0000"), "login success via fake transport");
    Check(h.client->IsAuthenticated(), "login success: authenticated");
    Check(h.recorder->Records().empty(), "login success: no callback");
  }

  // 11b. The app secret is optional: a client without one sends no appSecret
  // key, one with a secret sends it as before, and app_secret_required is a
  // definitive answer whose message says what to change.
  TestOptionalAppSecret(validateSuccess);
  TestAppVersion(validateSuccess);

  // 12. The callback may call Logout() and IsAuthenticated() without deadlock.
  for (const bool fatal : {false, true}) {
    const std::string label = fatal ? "fatal callback" : "transient callback";
    Harness h;
    h.Script({fatal ? Failed(403, "revoked") : Http(500, "oops")});
    h.Seed();
    auto sawAuthenticated = std::make_shared<std::optional<bool>>();
    AuthForgeClient *client = h.client.get();
    h.recorder->hook = [client, sawAuthenticated]() {
      *sawAuthenticated = client->IsAuthenticated();
      client->Logout();
      (void)client->IsAuthenticated();
    };
    bool tickResult = true;
    FinishesWithin([&]() { tickResult = Access::Tick(*h.client); }, std::chrono::seconds(10), label);
    Check(sawAuthenticated->has_value(), label + ": hook ran");
    Check(sawAuthenticated->value_or(!fatal) == !fatal,
          label + ": IsAuthenticated inside callback is " + (fatal ? "false" : "true"));
    Check(!h.client->IsAuthenticated(), label + ": logged out after callback Logout");
    Check(tickResult == !fatal, label + ": tick result");
  }

  // 13. Real heartbeat thread: the callback destroys the client.
  for (const bool fatal : {false, true}) {
    const std::string label = fatal ? "destroy in fatal callback" : "destroy in transient callback";
    auto server = std::make_shared<FakeServer>();
    auto recorder = std::make_shared<Recorder>();
    server->script = {fatal ? Failed(403, "revoked") : Http(502, "Bad Gateway")};
    auto holder = std::make_shared<std::atomic<AuthForgeClient *>>(
        Harness::Create(authforge::OnlineHeartbeat::On, server, recorder));
    auto done = std::make_shared<std::promise<void>>();
    auto doneFuture = done->get_future();
    recorder->hook = [holder, done]() {
      AuthForgeClient *client = holder->exchange(nullptr);
      if (client != nullptr) {
        delete client;
        done->set_value();
      }
    };
    AuthForgeClient *client = holder->load();
    Access::SetInterval(*client, 1);
    Access::SeedSession(*client, "session.seed.token", Now() + 3600);
    Access::Start(*client);
    const bool finished = doneFuture.wait_for(std::chrono::seconds(15)) == std::future_status::ready;
    Check(finished, label + ": callback ran and deleted the client");
    if (!finished) {
      std::cerr << "FAIL: " << label << ": heartbeat thread never reported\n";
      std::_Exit(1);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    Check(recorder->Records().size() == 1, label + ": exactly one callback");
    Check(server->Requests() == 1, label + ": no further check-ins after destruction");
  }

  // 13b. Real heartbeat thread: Login() from the fatal callback restarts
  // check-ins on a new thread (the old one detaches itself).
  {
    const std::string label = "login from fatal callback";
    Harness h;
    Access::SetNonce(*h.client, "nonce-validate-001");
    Access::SetInterval(*h.client, 1);
    h.Script({Failed(403, "revoked"), Signed(validateSuccess)});
    auto loggedIn = std::make_shared<std::promise<bool>>();
    auto loggedInFuture = loggedIn->get_future();
    AuthForgeClient *client = h.client.get();
    h.recorder->hook = [client, loggedIn]() {
      const bool ok = client->Login("KEY-0000");
      loggedIn->set_value(ok);
    };
    h.Seed();
    Access::Start(*h.client);
    const bool finished = loggedInFuture.wait_for(std::chrono::seconds(15)) == std::future_status::ready;
    Check(finished && loggedInFuture.get(), label + ": Login inside callback succeeds");
    if (!finished) {
      std::cerr << "FAIL: " << label << ": callback never ran\n";
      std::_Exit(1);
    }
    Check(WaitUntil([&]() { return h.server->Requests() >= 3; }, std::chrono::milliseconds(5000)),
          label + ": new heartbeat thread checks in");
    Check(h.client->IsAuthenticated(), label + ": authenticated after re-login");
    Check(h.recorder->Records().size() == 1, label + ": one callback");
    FinishesWithin([&]() { h.client.reset(); }, std::chrono::seconds(5), label + ": destructor");
  }

  // 14. Logout during an in-flight heartbeat; the late response can't
  // resurrect the session (success) or report a stale failure (revoked).
  for (const bool lateSuccess : {true, false}) {
    const std::string label = lateSuccess ? "logout in flight (late success)" : "logout in flight (late revoked)";
    Harness h;
    h.Script({lateSuccess ? Signed(heartbeatSuccess) : Failed(403, "revoked")});
    auto entered = std::make_shared<std::promise<void>>();
    auto enteredFuture = entered->get_future();
    auto release = std::make_shared<std::promise<void>>();
    std::shared_future<void> releaseFuture = release->get_future().share();
    auto returned = std::make_shared<std::atomic<bool>>(false);
    h.server->onRequest = [entered, releaseFuture, returned]() {
      entered->set_value();
      releaseFuture.wait();
      returned->store(true);
    };
    Access::SetInterval(*h.client, 1);
    h.Seed();
    Access::Start(*h.client);
    const bool inFlight = enteredFuture.wait_for(std::chrono::seconds(15)) == std::future_status::ready;
    Check(inFlight, label + ": heartbeat request started");
    if (!inFlight) {
      std::cerr << "FAIL: " << label << ": heartbeat never started\n";
      std::_Exit(1);
    }
    FinishesWithin([&]() { h.client->Logout(); }, std::chrono::seconds(5), label + ": Logout");
    Check(!h.client->IsAuthenticated(), label + ": logged out while in flight");
    release->set_value();
    Check(WaitUntil([&]() { return returned->load(); }, std::chrono::milliseconds(5000)), label + ": response returned");
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    Check(!h.client->IsAuthenticated(), label + ": still logged out after late response");
    Check(Access::SessionToken(*h.client).empty(), label + ": session token stays cleared");
    Check(!h.client->GetSessionDataJson().has_value(), label + ": session data stays cleared");
    Check(h.recorder->Records().empty(), label + ": no callback for the stale response");

    // Re-login restarts the thread (joining the old one) and check-ins
    // resume for the new session.
    {
      std::lock_guard<std::mutex> guard(h.server->mutex);
      h.server->onRequest = nullptr;
    }
    h.Script({Http(500, "oops")});
    h.Seed();
    FinishesWithin([&]() { Access::Start(*h.client); }, std::chrono::seconds(5), label + ": restart");
    Check(WaitUntil([&]() { return !h.recorder->Records().empty(); }, std::chrono::milliseconds(5000)),
          label + ": restarted thread checks in");
    Check(h.client->IsAuthenticated(), label + ": restarted session survives transient failure");
  }

  // 15. Destroying a client with a running heartbeat thread joins promptly.
  {
    Harness h;
    Access::SetInterval(*h.client, 900);
    h.Seed();
    Access::Start(*h.client);
    FinishesWithin([&]() { h.client.reset(); }, std::chrono::seconds(5), "destructor interrupts the interval wait");
  }

  // 16. Renewal (autoRenew on) with the clocks under test control. Seeded
  // sessions last 3600 s; the interval is 900 s, so the default mode's
  // refresh window is max(3600 / 5, 2 * 900) = 1800 s.
  const std::string renewed = "session.validate.token";
  using Paths = std::vector<std::string>;
  {
    // Online: a check-in answered session_expired renews in the same tick;
    // the renewal's variables replace the (absent) old ones.
    Harness h(authforge::OnlineHeartbeat::On, true);
    h.UseFakeClock();
    h.SeedFor(3600);
    Access::SetNonces(*h.client, {kHeartbeatNonce, "nonce-validate-001"});
    h.Script({Failed(401, "session_expired"), Signed(validateSuccess)});
    Check(Access::Tick(*h.client), "online renew: tick ok");
    Check(h.server->Paths() == Paths{"/auth/heartbeat", "/auth/renew"}, "online renew: check-in, then renewal");
    Check(h.recorder->Records().empty(), "online renew: nothing reported");
    Check(Access::SessionToken(*h.client) == renewed, "online renew: renewed token stored");
    Check(h.client->GetAppVariablesJson().value_or("") == "{\"tier\":\"pro\"}", "online renew: variables from renewal");
    Check(h.client->IsAuthenticated(), "online renew: authenticated");
    const auto bodies = h.Bodies();
    Check(bodies.size() == 2 && bodies[1].find("\"appSecret\":\"secret-test\"") != std::string::npos &&
              bodies[1].find("\"licenseKey\":\"KEY-SEED\"") != std::string::npos &&
              bodies[1].find("\"hwid\":\"hwid-test\"") != std::string::npos &&
              bodies[1].find("\"nonce\":\"nonce-validate-001\"") != std::string::npos &&
              // The session being renewed: the token the check-in before it showed.
              bodies[1].find("\"sessionToken\":\"session.seed.token\"") != std::string::npos &&
              bodies[0].find("\"sessionToken\":\"session.seed.token\"") != std::string::npos &&
              bodies[1].find("ttlSeconds") == std::string::npos,
          "online renew: renewal body (got " + (bodies.size() == 2 ? bodies[1] : std::string()) + ")");
  }
  {
    // Online: a transient check-in failure once the lifetime has run out
    // renews before it becomes session_expired.
    Harness h(authforge::OnlineHeartbeat::On, true);
    h.UseFakeClock();
    h.SeedFor(3600);
    h.clock->Advance(3700, 3700);
    Access::SetNonces(*h.client, {kHeartbeatNonce, "nonce-validate-001"});
    h.Script({Http(503, "Service Unavailable"), Signed(validateSuccess)});
    Check(Access::Tick(*h.client), "online lapsed renew: tick ok");
    Check(h.server->Paths() == Paths{"/auth/heartbeat", "/auth/renew"}, "online lapsed renew: check-in, then renewal");
    Check(h.recorder->Records().empty() && h.client->IsAuthenticated(), "online lapsed renew: silent, authenticated");
  }
  {
    // Online: a transient renewal failure keeps a live session and is
    // reported like a transient check-in failure.
    Harness h(authforge::OnlineHeartbeat::On, true);
    h.UseFakeClock();
    h.SeedFor(3600);
    h.Script({Failed(401, "session_expired"), Failed(500, "system_error")});
    Check(Access::Tick(*h.client), "online renew transient: tick keeps running");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].reason == "heartbeat_failed" && records[0].code == "system_error" &&
              records[0].transient,
          "online renew transient: reported as a transient check-in failure");
    Check(h.client->IsAuthenticated(), "online renew transient: session kept");
  }
  {
    // Online: the same once the lifetime has run out ends the session.
    Harness h(authforge::OnlineHeartbeat::On, true);
    h.UseFakeClock();
    h.SeedFor(3600);
    h.clock->Advance(3700, 3700);
    h.Script({Http(503, "Service Unavailable"), Failed(500, "system_error")});
    Check(!Access::Tick(*h.client), "online renew lapsed transient: tick stops");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "session_expired" && !records[0].transient,
          "online renew lapsed transient: session_expired reported");
    Check(h.client->GetSessionKind() == authforge::SessionKind::None, "online renew lapsed transient: session ended");
  }
  {
    // Online: a definitive renewal answer ends the session with that code.
    Harness h(authforge::OnlineHeartbeat::On, true);
    h.UseFakeClock();
    h.SeedFor(3600);
    h.Script({Failed(401, "session_expired"), Failed(403, "hwid_mismatch")});
    Check(!Access::Tick(*h.client), "online renew refused: tick stops");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "hwid_mismatch", "online renew refused: hwid_mismatch reported");
    Check(!h.client->IsAuthenticated(), "online renew refused: logged out");
  }
  {
    // A Logout() while the renewal is in flight discards its answer.
    Harness h(authforge::OnlineHeartbeat::On, true);
    h.UseFakeClock();
    h.SeedFor(3600);
    Access::SetNonces(*h.client, {kHeartbeatNonce, "nonce-validate-001"});
    h.Script({Failed(401, "session_expired"), Signed(validateSuccess)});
    AuthForgeClient *client = h.client.get();
    auto requests = std::make_shared<int>(0);
    h.server->onRequest = [client, requests]() {
      if (++*requests == 2) {
        client->Logout();
      }
    };
    Check(Access::Tick(*h.client), "renew during logout: tick ok");
    Check(!h.client->IsAuthenticated() && Access::SessionToken(*h.client).empty(),
          "renew during logout: the late renewal does not bring the session back");
    Check(h.recorder->Records().empty(), "renew during logout: nothing reported");
  }
  {
    // Default mode: nothing early, one check-in in the window (variables and
    // session kept on success), silent on a transient failure.
    Harness h(authforge::OnlineHeartbeat::Off, true);
    h.UseFakeClock();
    h.SeedFor(3600, validateSuccess.payload, validateSuccess.signature);
    Check(Access::Tick(*h.client) && h.server->Requests() == 0, "default refresh: nothing before the window");
    h.clock->Advance(1900, 1900);
    h.Script({Failed(500, "system_error")});
    Check(Access::Tick(*h.client), "default refresh transient: tick ok");
    Check(h.server->Paths() == Paths{"/auth/heartbeat"}, "default refresh transient: one check-in");
    Check(h.recorder->Records().empty() && h.client->IsAuthenticated(),
          "default refresh transient: not reported, session kept");
    h.Script({Signed(heartbeatSuccess)});
    Check(Access::Tick(*h.client), "default refresh: tick ok");
    Check(Access::SessionToken(*h.client) == "session.heartbeat.token", "default refresh: session refreshed");
    Check(Access::SecondsLeft(*h.client) > 3600, "default refresh: lifetime from the refreshed session");
    Check(Access::Tick(*h.client) && h.server->Requests() == 2, "default refresh: not due again");
  }
  {
    // Default mode: a definitive check-in answer ends the session; one
    // answered session_expired renews instead.
    Harness h(authforge::OnlineHeartbeat::Off, true);
    h.UseFakeClock();
    h.SeedFor(3600, validateSuccess.payload, validateSuccess.signature);
    h.clock->Advance(1900, 1900);
    h.Script({Failed(410, "revoked")});
    Check(!Access::Tick(*h.client), "default refresh revoked: tick stops");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "revoked", "default refresh revoked: reported");
    Check(!h.client->IsAuthenticated(), "default refresh revoked: logged out");

    Harness r(authforge::OnlineHeartbeat::Off, true);
    r.UseFakeClock();
    r.SeedFor(3600, validateSuccess.payload, validateSuccess.signature);
    r.clock->Advance(1900, 1900);
    Access::SetNonces(*r.client, {kHeartbeatNonce, "nonce-validate-001"});
    r.Script({Failed(401, "session_expired"), Signed(validateSuccess)});
    Check(Access::Tick(*r.client), "default refresh session_expired: tick ok");
    Check(r.server->Paths() == Paths{"/auth/heartbeat", "/auth/renew"}, "default refresh session_expired: renews");
    Check(Access::SessionToken(*r.client) == renewed && r.recorder->Records().empty(),
          "default refresh session_expired: renewed silently");
  }
  {
    // Default mode, renewal on by default: a session past its end is not
    // authenticated before any tick, and the next tick renews it.
    Harness h(authforge::OnlineHeartbeat::Off, std::nullopt);
    h.UseFakeClock();
    h.SeedFor(3600, validateSuccess.payload, validateSuccess.signature);
    h.clock->Advance(3700, 0); // asleep: only the wall clock moved
    Check(!h.client->IsAuthenticated(), "default renew: expired before any tick");
    Check(h.client->GetSessionKind() == authforge::SessionKind::Online && h.recorder->Records().empty(),
          "default renew: IsAuthenticated ends nothing and reports nothing");
    Access::SetNonce(*h.client, "nonce-validate-001");
    h.Script({Signed(validateSuccess)});
    Check(Access::Tick(*h.client), "default renew: tick ok");
    Check(h.server->Paths() == Paths{"/auth/renew"}, "default renew: renewal only, no check-in");
    Check(h.client->IsAuthenticated() && Access::SessionToken(*h.client) == renewed, "default renew: renewed");
    Check(h.client->GetLicenseVariablesJson().value_or("") == "{\"region\":\"us-east-1\"}",
          "default renew: license variables from the renewal");
  }
  for (const bool definitive : {false, true}) {
    // Default mode: a failed renewal of a session that has run out ends it.
    const std::string label = definitive ? "default renew refused" : "default renew transient";
    Harness h(authforge::OnlineHeartbeat::Off, true);
    h.UseFakeClock();
    h.SeedFor(3600, validateSuccess.payload, validateSuccess.signature);
    h.clock->Advance(3700, 3700);
    h.Script({definitive ? Failed(403, "hwid_mismatch") : Failed(500, "system_error")});
    Check(!Access::Tick(*h.client), label + ": tick stops");
    const auto records = h.recorder->Records();
    const std::string want = definitive ? "hwid_mismatch" : "session_expired";
    Check(records.size() == 1 && records[0].code == want, label + ": " + want + " reported");
    Check(h.server->Paths() == Paths{"/auth/renew"}, label + ": one renewal");
    Check(h.client->GetSessionKind() == authforge::SessionKind::None, label + ": session ended");
  }
  {
    // Renewal off: the clocks decide. Setting the wall clock back does not
    // stretch the session (the monotonic clock still counts); the tick
    // reports session_expired without a request.
    Harness h(authforge::OnlineHeartbeat::Off, false);
    h.UseFakeClock();
    h.SeedFor(3600, validateSuccess.payload, validateSuccess.signature);
    h.clock->Advance(-86400, 3000);
    Check(h.client->IsAuthenticated() && Access::SecondsLeft(*h.client) == 600, "clock set back: 600 s left");
    Check(Access::Tick(*h.client) && h.server->Requests() == 0, "renewal off: no request inside the lifetime");
    h.clock->Advance(0, 700);
    Check(!h.client->IsAuthenticated(), "clock set back: monotonic clock ends the session");
    Check(!Access::Tick(*h.client), "renewal off: expired tick stops");
    const auto records = h.recorder->Records();
    Check(records.size() == 1 && records[0].code == "session_expired" && h.server->Requests() == 0,
          "renewal off: session_expired reported, no request");
  }
  {
    // A wall clock moved forward (or a sleep) counts too.
    Harness h(authforge::OnlineHeartbeat::On, false);
    h.UseFakeClock();
    h.SeedFor(3600);
    h.clock->Advance(3599, 10);
    Check(h.client->IsAuthenticated(), "wall forward: 1 s left");
    h.clock->Advance(1, 0);
    Check(!h.client->IsAuthenticated(), "wall forward: expired at the end of the lifetime");
  }

  // 17. heartbeatInterval of at least half the session TTL warns once at
  // construction (ttlSeconds clamped to 3600..604800, 86400 when unset).
  {
    struct WarnCase {
      int interval;
      int ttlSeconds;
      std::string warning;
    };
    const std::vector<WarnCase> cases = {
        {43199, 0, ""},
        {43200, 0, "AuthForge: heartbeatInterval 43200s is at least half the session TTL 86400s; sessions may lapse "
                   "between background checks\n"},
        {1799, 3600, ""},
        {1800, 100, "AuthForge: heartbeatInterval 1800s is at least half the session TTL 3600s; sessions may lapse "
                    "between background checks\n"},
        {302400, 999999, "AuthForge: heartbeatInterval 302400s is at least half the session TTL 604800s; sessions may "
                         "lapse between background checks\n"},
    };
    for (const auto &c : cases) {
      std::ostringstream captured;
      std::streambuf *previous = std::cerr.rdbuf(captured.rdbuf());
      {
        AuthForgeClient client("app-test", "secret-test", kPublicKey, authforge::OnlineHeartbeat::Off, c.interval,
                               "http://127.0.0.1:9", nullptr, 15, c.ttlSeconds, "hwid-test");
      }
      std::cerr.rdbuf(previous);
      Check(captured.str() == c.warning, "interval warning " + std::to_string(c.interval) + "/" +
                                             std::to_string(c.ttlSeconds) + " (got \"" + captured.str() + "\")");
    }
  }

  // 18. A rate_limited answer that says which limit was hit.
  TestRateLimitExplanation(validateSuccess);

  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "heartbeat contract: all checks passed\n";
  return 0;
}
