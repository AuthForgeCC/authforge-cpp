// Signed response handling that the shared vectors do not cover.
//
// 1. App and license variables survive online check-ins: a check-in payload
//    carries no variables, so the ones from Login must stay readable.
// 2. A validate response is only accepted when the HWID and license key
//    signed into it are the ones this client sent.
//
// Payloads are signed here with a throwaway Ed25519 key and served through a
// fake transport, so no shared vector file is involved. Built with
// -DAUTHFORGE_BUILD_TESTS=ON and run through ctest.
#include "authforge_sdk.h"

#include <sodium.h>

#include <array>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace authforge {

// Befriended by AuthForgeClient (see authforge_sdk.h). tests/heartbeat_test.cpp
// defines its own copy; the two are never linked into the same executable.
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
  static bool Tick(AuthForgeClient &client) { return client.HeartbeatTick(); }
  static std::string SessionToken(const AuthForgeClient &client) {
    std::lock_guard<std::mutex> guard(client.lock_);
    return client.sessionToken_;
  }
  // Both clocks fixed at `wall` (Unix seconds) and 1000.
  static void FixClocks(AuthForgeClient &client, long long wall) {
    client.wallClock_ = [wall]() { return wall; };
    client.monoClock_ = []() { return 1000LL; };
  }
  static long long SecondsLeft(const AuthForgeClient &client) {
    std::lock_guard<std::mutex> guard(client.lock_);
    return client.SecondsLeftLocked();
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

constexpr const char *kNonce = "nonce-local-001";
constexpr const char *kHwid = "hwid-local";
constexpr const char *kLicenseKey = "KEY-LOCAL-0001";
constexpr const char *kBindingMessage = "signature_mismatch: signed response is for a different device or license";

std::string Base64(const unsigned char *data, std::size_t size) {
  std::string out(sodium_base64_encoded_len(size, sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(out.data(), out.size(), data, size, sodium_base64_VARIANT_ORIGINAL);
  // The encoded length counts the terminating NUL.
  out.pop_back();
  return out;
}

// Stands in for the app signing key the server holds.
class Signer {
public:
  Signer() { crypto_sign_keypair(publicKey_.data(), secretKey_.data()); }

  std::string PublicKey() const { return Base64(publicKey_.data(), publicKey_.size()); }

  // A success response shaped like the server's: the signature covers the
  // UTF-8 bytes of the base64 payload string.
  Response Respond(const std::string &payloadJson) const {
    const std::string payload =
        Base64(reinterpret_cast<const unsigned char *>(payloadJson.data()), payloadJson.size());
    std::array<unsigned char, crypto_sign_BYTES> signature{};
    crypto_sign_detached(signature.data(), nullptr, reinterpret_cast<const unsigned char *>(payload.data()),
                         payload.size(), secretKey_.data());
    Response response;
    response.transportOk = true;
    response.status = 200;
    response.body = "{\"status\":\"success\",\"payload\":\"" + payload + "\",\"signature\":\"" +
                    Base64(signature.data(), signature.size()) + "\",\"keyId\":\"kid-local\"}";
    return response;
  }

  // The same answer with other unsigned text before the payload, for example
  // "\"error\":\"app_disabled\"," as a refusal carries it.
  Response RespondWith(const std::string &unsignedMembers, const std::string &payloadJson) const {
    Response response = Respond(payloadJson);
    response.body.insert(std::string("{\"status\":\"success\",").size(), unsignedMembers);
    return response;
  }

private:
  std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> publicKey_{};
  std::array<unsigned char, crypto_sign_SECRETKEYBYTES> secretKey_{};
};

std::string Base64Url(const std::string &text) {
  std::string out(sodium_base64_encoded_len(text.size(), sodium_base64_VARIANT_URLSAFE_NO_PADDING), '\0');
  sodium_bin2base64(out.data(), out.size(), reinterpret_cast<const unsigned char *>(text.data()), text.size(),
                    sodium_base64_VARIANT_URLSAFE_NO_PADDING);
  out.pop_back();
  return out;
}

// Payload with the members every signed response has, in the server's order.
// `members` is appended after the nonce (",\"hwid\":..."); `leading` goes
// before sessionToken ("\"appVariables\":{...},").
std::string Payload(const std::string &sessionToken, const std::string &members = "", const std::string &leading = "") {
  return "{" + leading + "\"sessionToken\":\"" + sessionToken +
         "\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"expiresIn\":1900000000,\"nonce\":\"" + kNonce + "\"" +
         members + "}";
}

std::string Bound(const std::string &hwidJson, const std::string &licenseKeyJson) {
  return ",\"requestId\":\"req-local-001\",\"hwid\":" + hwidJson + ",\"licenseKey\":" + licenseKeyJson;
}

std::string Quoted(const std::string &value) { return "\"" + value + "\""; }

struct Failure {
  std::string reason;
  std::string what;
  std::string code;
  bool fatal = false;
};

struct Wire {
  std::mutex mutex;
  Response reply;
  std::vector<std::string> urls;
  std::vector<std::string> bodies;
};

struct Session {
  std::shared_ptr<Wire> wire = std::make_shared<Wire>();
  std::shared_ptr<std::vector<Failure>> failures = std::make_shared<std::vector<Failure>>();
  std::unique_ptr<AuthForgeClient> client;

  explicit Session(const Signer &signer, const std::string &hwidOverride = kHwid) {
    auto recorded = failures;
    client = std::make_unique<AuthForgeClient>(
        "app-local",
        "secret-local",
        signer.PublicKey(),
        authforge::OnlineHeartbeat::On,
        900,
        "http://127.0.0.1:9",
        [recorded](const std::string &reason, const std::exception *exc) {
          Failure failure;
          failure.reason = reason;
          if (exc != nullptr) {
            failure.what = exc->what();
          }
          if (const auto *error = dynamic_cast<const AuthForgeError *>(exc)) {
            failure.code = error->code();
            failure.fatal = error->isFatal();
          }
          recorded->push_back(failure);
        },
        15,
        0,
        hwidOverride);
    auto shared = wire;
    Access::SetTransport(*client, [shared](const std::string &url, const std::string &body, long) {
      std::lock_guard<std::mutex> guard(shared->mutex);
      shared->urls.push_back(url);
      shared->bodies.push_back(body);
      return shared->reply;
    });
    Access::SetSleep(*client, [](std::chrono::seconds) {});
    Access::SetNonce(*client, kNonce);
  }

  void Reply(const Response &response) {
    std::lock_guard<std::mutex> guard(wire->mutex);
    wire->reply = response;
  }

  std::string LastUrl() {
    std::lock_guard<std::mutex> guard(wire->mutex);
    return wire->urls.empty() ? std::string() : wire->urls.back();
  }

  std::string LastBody() {
    std::lock_guard<std::mutex> guard(wire->mutex);
    return wire->bodies.empty() ? std::string() : wire->bodies.back();
  }
};

bool EndsWith(const std::string &value, const std::string &suffix) {
  return value.size() >= suffix.size() && value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string Shown(const std::optional<std::string> &value) { return value.has_value() ? *value : "<none>"; }

// Login and ValidateLicense must both accept the payload.
void ExpectAccepted(const std::string &label, const Signer &signer, const std::string &payloadJson,
                    const std::string &licenseKey = kLicenseKey, const std::string &hwidOverride = kHwid) {
  Session s(signer, hwidOverride);
  s.Reply(signer.Respond(payloadJson));
  const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(licenseKey);
  Check(validated.valid, label + ": ValidateLicense valid (got " + validated.errorCode + ")");
  Check(s.client->Login(licenseKey), label + ": Login succeeds");
  Check(s.client->IsAuthenticated(), label + ": authenticated");
  Check(s.failures->empty(), label + ": no onFailure");
}

// Login and ValidateLicense must both reject the payload the way a bad
// signature is rejected.
void ExpectRejected(const std::string &label, const Signer &signer, const std::string &payloadJson,
                    const std::string &licenseKey = kLicenseKey, const std::string &hwidOverride = kHwid) {
  Session s(signer, hwidOverride);
  s.Reply(signer.Respond(payloadJson));
  const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(licenseKey);
  Check(!validated.valid, label + ": ValidateLicense not valid");
  // errorCode is the bare code, as for any other signature failure; the
  // explanation is on the exception Login() reports.
  Check(validated.errorCode == "signature_mismatch",
        label + ": ValidateLicense errorCode (got " + validated.errorCode + ")");
  Check(validated.sessionToken.empty() && validated.sessionDataJson.empty(),
        label + ": ValidateLicense exposes nothing from the rejected payload");
  Check(!s.client->Login(licenseKey), label + ": Login fails");
  Check(!s.client->IsAuthenticated(), label + ": not authenticated");
  Check(!s.client->GetSessionDataJson().has_value(), label + ": no session data stored");
  Check(s.failures->size() == 1, label + ": onFailure called once (got " + std::to_string(s.failures->size()) + ")");
  if (!s.failures->empty()) {
    const Failure &failure = s.failures->front();
    Check(failure.reason == "login_failed", label + ": reason login_failed");
    Check(failure.code == "signature_mismatch", label + ": code signature_mismatch (got " + failure.code + ")");
    Check(failure.fatal, label + ": definitive");
    Check(failure.what == kBindingMessage, label + ": what() (got " + failure.what + ")");
  }
}

void TestVariablesSurviveCheckIns(const Signer &signer) {
  const std::string variables =
      ",\"appVariables\":{\"tier\":\"pro\"},\"licenseVariables\":{\"plan\":\"team\",\"seats\":5}";
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));

  Session s(signer);
  s.Reply(signer.Respond(Payload("session.login.token", bound + variables)));
  Check(s.client->Login(kLicenseKey), "variables: login succeeds");
  Check(EndsWith(s.LastUrl(), "/auth/validate"), "variables: login used /auth/validate");
  Check(Shown(s.client->GetAppVariablesJson()) == "{\"tier\":\"pro\"}", "variables: app variables after login");
  Check(Shown(s.client->GetLicenseVariablesJson()) == "{\"plan\":\"team\",\"seats\":5}",
        "variables: license variables after login");

  // The real check-in payload: a refreshed session, no variables, no binding.
  s.Reply(signer.Respond(Payload("session.checkin.token")));
  for (int round = 1; round <= 2; ++round) {
    const std::string label = "variables: check-in " + std::to_string(round);
    Check(Access::Tick(*s.client), label + " ok");
    Check(EndsWith(s.LastUrl(), "/auth/heartbeat"), label + " used /auth/heartbeat");
    Check(Access::SessionToken(*s.client) == "session.checkin.token", label + " refreshed the session token");
    Check(Shown(s.client->GetAppVariablesJson()) == "{\"tier\":\"pro\"}",
          label + " keeps app variables (got " + Shown(s.client->GetAppVariablesJson()) + ")");
    Check(Shown(s.client->GetLicenseVariablesJson()) == "{\"plan\":\"team\",\"seats\":5}",
          label + " keeps license variables (got " + Shown(s.client->GetLicenseVariablesJson()) + ")");
  }
  Check(s.failures->empty(), "variables: no onFailure across check-ins");
  Check(s.client->IsAuthenticated(), "variables: still authenticated");

  // A check-in that does bring variables replaces only what it brings.
  s.Reply(signer.Respond(Payload("session.checkin.token", ",\"licenseVariables\":{\"plan\":\"solo\"}")));
  Check(Access::Tick(*s.client), "variables: check-in with license variables ok");
  Check(Shown(s.client->GetLicenseVariablesJson()) == "{\"plan\":\"solo\"}",
        "variables: check-in replaces license variables it carries");
  Check(Shown(s.client->GetAppVariablesJson()) == "{\"tier\":\"pro\"}",
        "variables: check-in leaves app variables it does not carry");

  // A new login without variables clears the old ones; a check-in afterwards
  // does not bring them back.
  s.Reply(signer.Respond(Payload("session.relogin.token", bound)));
  Check(s.client->Login(kLicenseKey), "variables: second login succeeds");
  Check(!s.client->GetAppVariablesJson().has_value(), "variables: login without app variables clears them");
  Check(!s.client->GetLicenseVariablesJson().has_value(), "variables: login without license variables clears them");
  s.Reply(signer.Respond(Payload("session.checkin.token")));
  Check(Access::Tick(*s.client), "variables: check-in after variable-less login ok");
  Check(!s.client->GetAppVariablesJson().has_value() && !s.client->GetLicenseVariablesJson().has_value(),
        "variables: still none after check-in");

  // Logout still clears them.
  s.Reply(signer.Respond(Payload("session.login.token", bound + variables)));
  Check(s.client->Login(kLicenseKey), "variables: third login succeeds");
  Check(s.client->GetAppVariablesJson().has_value(), "variables: present before logout");
  s.client->Logout();
  Check(!s.client->GetAppVariablesJson().has_value() && !s.client->GetLicenseVariablesJson().has_value(),
        "variables: cleared by logout");
}

void TestResponseBinding(const Signer &signer) {
  // The request carries exactly the values the response is compared with.
  {
    Session s(signer);
    s.Reply(signer.Respond(Payload("session.login.token", Bound(Quoted(kHwid), Quoted(kLicenseKey)))));
    Check(s.client->Login(kLicenseKey), "binding: matching response accepted");
    const std::string body = s.LastBody();
    Check(body.find("\"hwid\":\"" + std::string(kHwid) + "\"") != std::string::npos, "binding: request sends the HWID");
    Check(body.find("\"licenseKey\":\"" + std::string(kLicenseKey) + "\"") != std::string::npos,
          "binding: request sends the license key");
  }

  ExpectAccepted("binding: matching hwid and licenseKey", signer,
                 Payload("session.login.token", Bound(Quoted(kHwid), Quoted(kLicenseKey))));

  ExpectRejected("binding: other hwid", signer,
                 Payload("session.login.token", Bound(Quoted("hwid-of-the-buyer"), Quoted(kLicenseKey))));
  ExpectRejected("binding: other licenseKey", signer,
                 Payload("session.login.token", Bound(Quoted(kHwid), Quoted("KEY-OF-THE-BUYER"))));
  ExpectRejected("binding: other hwid and licenseKey", signer,
                 Payload("session.login.token", Bound(Quoted("hwid-of-the-buyer"), Quoted("KEY-OF-THE-BUYER"))));

  // Exact comparison: no trimming, no case folding, no prefix match.
  ExpectRejected("binding: hwid differs in case", signer,
                 Payload("session.login.token", Bound(Quoted("HWID-LOCAL"), Quoted(kLicenseKey))));
  ExpectRejected("binding: hwid with trailing space", signer,
                 Payload("session.login.token", Bound(Quoted(std::string(kHwid) + " "), Quoted(kLicenseKey))));
  ExpectRejected("binding: licenseKey is a prefix", signer,
                 Payload("session.login.token", Bound(Quoted(kHwid), Quoted("KEY-LOCAL"))));
  ExpectRejected("binding: empty hwid", signer, Payload("session.login.token", Bound(Quoted(""), Quoted(kLicenseKey))));

  // Payloads without the members (older servers) and members that are not
  // strings are not enforced.
  ExpectAccepted("binding: no hwid, no licenseKey", signer, Payload("session.login.token"));
  ExpectAccepted("binding: only licenseKey present", signer,
                 Payload("session.login.token", ",\"licenseKey\":" + Quoted(kLicenseKey)));
  ExpectRejected("binding: only hwid present and wrong", signer,
                 Payload("session.login.token", ",\"hwid\":\"hwid-of-the-buyer\""));
  ExpectAccepted("binding: members are not strings", signer,
                 Payload("session.login.token", Bound("12345", "null")));

  // Only top-level members count. Variables may use the same names.
  ExpectAccepted("binding: same names inside variables", signer,
                 Payload("session.login.token",
                         Bound(Quoted(kHwid), Quoted(kLicenseKey)) +
                             ",\"licenseVariables\":{\"hwid\":\"note\",\"licenseKey\":\"note\"}"));
  ExpectAccepted("binding: names only inside variables", signer,
                 Payload("session.login.token", ",\"appVariables\":{\"hwid\":\"note\",\"licenseKey\":\"note\"}"));
  ExpectRejected("binding: matching values inside variables do not hide a top-level mismatch", signer,
                 Payload("session.login.token", Bound(Quoted("hwid-of-the-buyer"), Quoted(kLicenseKey)),
                         "\"appVariables\":{\"hwid\":\"" + std::string(kHwid) + "\",\"list\":[\"}\",{\"a\":\"]\"}]},"));

  // An HWID override is what the client sends, so it is what must come back.
  ExpectAccepted("binding: override echoed", signer,
                 Payload("session.login.token", Bound(Quoted("tg:424242"), Quoted(kLicenseKey))), kLicenseKey,
                 "tg:424242");
  ExpectRejected("binding: override not echoed", signer,
                 Payload("session.login.token", Bound(Quoted("tg:111111"), Quoted(kLicenseKey))), kLicenseKey,
                 "tg:424242");

  // Without an override the derived HWID is compared.
  {
    AuthForgeClient probe("app-local", "secret-local", signer.PublicKey());
    const std::string derived = probe.GetHwid();
    Check(!derived.empty(), "binding: derived HWID available");
    ExpectAccepted("binding: derived HWID echoed", signer,
                   Payload("session.login.token", Bound(Quoted(derived), Quoted(kLicenseKey))), kLicenseKey, "");
    ExpectRejected("binding: derived HWID not echoed", signer,
                   Payload("session.login.token", Bound(Quoted(kHwid), Quoted(kLicenseKey))), kLicenseKey, "");
  }

  // Values that need JSON escaping still compare byte for byte, whichever
  // escape form the server chose.
  {
    const std::string key = "K\"E\\Y/\t\xC3\xA9\xF0\x9F\x98\x80"; // K"E\Y/<tab>e-acute, U+1F600
    ExpectAccepted("binding: escaped licenseKey, short escapes", signer,
                   Payload("session.login.token",
                           Bound(Quoted(kHwid), "\"K\\\"E\\\\Y/\\t\xC3\xA9\xF0\x9F\x98\x80\"")),
                   key);
    ExpectAccepted("binding: escaped licenseKey, unicode escapes", signer,
                   Payload("session.login.token",
                           Bound(Quoted(kHwid), "\"K\\u0022E\\u005cY\\/\\u0009\\u00E9\\ud83d\\ude00\"")),
                   key);
    ExpectRejected("binding: escaped licenseKey differs", signer,
                   Payload("session.login.token",
                           Bound(Quoted(kHwid), "\"K\\\"E\\\\Y/\\t\xC3\xA9\xF0\x9F\x98\x81\"")),
                   key);
    // A lone surrogate cannot equal anything this client sent.
    ExpectRejected("binding: undecodable hwid", signer,
                   Payload("session.login.token", Bound("\"\\ud800\"", Quoted(kLicenseKey))));
  }

  // A rejected response leaves an existing session alone.
  {
    Session s(signer);
    s.Reply(signer.Respond(Payload("session.first.token", Bound(Quoted(kHwid), Quoted(kLicenseKey)))));
    Check(s.client->Login(kLicenseKey), "binding: first login succeeds");
    s.Reply(signer.Respond(Payload("session.other.token", Bound(Quoted("hwid-of-the-buyer"), Quoted(kLicenseKey)))));
    Check(!s.client->Login(kLicenseKey), "binding: relayed second login fails");
    Check(Access::SessionToken(*s.client) == "session.first.token", "binding: first session untouched");
  }

  // Check-in responses without the members (older servers) keep working
  // after a bound login.
  {
    Session s(signer);
    s.Reply(signer.Respond(Payload("session.login.token", Bound(Quoted(kHwid), Quoted(kLicenseKey)))));
    Check(s.client->Login(kLicenseKey), "binding: login before check-in");
    s.Reply(signer.Respond(Payload("session.checkin.token")));
    Check(Access::Tick(*s.client), "binding: check-in without the members accepted");
    Check(s.client->IsAuthenticated() && s.failures->empty(), "binding: session kept after check-in");
  }

  // A check-in response that names them must name the session's device and
  // license; another one ends the session as a definitive signature_mismatch.
  {
    struct CheckInCase {
      std::string label;
      std::string members;
      bool accepted;
    };
    const std::vector<CheckInCase> cases = {
        {"check-in: matching hwid and licenseKey", Bound(Quoted(kHwid), Quoted(kLicenseKey)), true},
        {"check-in: other hwid", Bound(Quoted("hwid-of-the-buyer"), Quoted(kLicenseKey)), false},
        {"check-in: other licenseKey", Bound(Quoted(kHwid), Quoted("KEY-OF-THE-BUYER")), false},
        {"check-in: only hwid, other", ",\"hwid\":\"hwid-of-the-buyer\"", false},
        {"check-in: only licenseKey, matching", ",\"licenseKey\":" + Quoted(kLicenseKey), true},
    };
    for (const CheckInCase &c : cases) {
      Session s(signer);
      s.Reply(signer.Respond(Payload("session.login.token", Bound(Quoted(kHwid), Quoted(kLicenseKey)))));
      Check(s.client->Login(kLicenseKey), c.label + ": login");
      s.Reply(signer.Respond(Payload("session.checkin.token", c.members)));
      const bool keepRunning = Access::Tick(*s.client);
      Check(keepRunning == c.accepted, c.label + ": tick returns " + (c.accepted ? "true" : "false"));
      Check(s.client->IsAuthenticated() == c.accepted, c.label + ": authenticated " + (c.accepted ? "true" : "false"));
      if (c.accepted) {
        Check(s.failures->empty() && Access::SessionToken(*s.client) == "session.checkin.token",
              c.label + ": applied, nothing reported");
      } else {
        Check(s.failures->size() == 1 && s.failures->front().reason == "heartbeat_failed" &&
                  s.failures->front().code == "signature_mismatch" && s.failures->front().fatal &&
                  s.failures->front().what == kBindingMessage,
              c.label + ": heartbeat_failed / signature_mismatch, definitive");
      }
    }
  }
}

// http:// is accepted only for a server on this machine.
void TestBaseUrlRule(const Signer &signer) {
  const auto accepted = [&signer](const std::string &url) {
    try {
      AuthForgeClient client("app-local", "secret-local", signer.PublicKey(), authforge::OnlineHeartbeat::Off, 900,
                             url);
      return true;
    } catch (const std::invalid_argument &) {
      return false;
    }
  };
  for (const std::string url : {"https://auth.authforge.cc", "https://example.com/", "http://127.0.0.1:9",
                                "http://127.0.0.1", "http://localhost:8080/", "HTTP://LOCALHOST", "http://[::1]:1234",
                                "http://[::1]/", "http://localhost/api?x=1"}) {
    Check(accepted(url), "base url: " + url + " accepted");
  }
  for (const std::string url :
       {"http://auth.authforge.cc", "HTTP://auth.authforge.cc/", "http://127.0.0.1.example.com",
        "http://localhost.example.com:8080", "http://10.0.0.1", "http://[::2]:80", "http://[::1]evil.example.com",
        "http://127.0.0.1@evil.example.com", "http://user@localhost", "http://evil.example.com#@127.0.0.1"}) {
    Check(!accepted(url), "base url: " + url + " refused");
  }
}

// The session lifetime comes from the signed times, not from the local clock:
// expiry (lowered to licenseExpiresAt) minus timestamp.
void TestSignedLifetime(const Signer &signer) {
  constexpr long long kIssued = 1796083200; // 2026-12-01T00:00:00Z
  const std::string iso = "\"2026-12-01T00:00:00.000Z\"";
  const auto payload = [](const std::string &timestampMember, long long expiresIn, const std::string &extra = "") {
    return "{\"sessionToken\":\"session.lifetime.token\"" + timestampMember +
           ",\"expiresIn\":" + std::to_string(expiresIn) + ",\"nonce\":\"" + kNonce + "\"" + extra + "}";
  };
  struct Case {
    std::string label;
    std::string payloadJson;
    long long wall;
    long long wantLeft; // 0: refused with session_expired
  };
  const std::vector<Case> cases = {
      {"ISO timestamp, local clock far ahead", payload(",\"timestamp\":" + iso, kIssued + 3600), 1900000000, 3600},
      {"numeric timestamp", payload(",\"timestamp\":" + std::to_string(kIssued), kIssued + 3600), kIssued - 500, 3600},
      {"no timestamp: local clock", payload("", kIssued + 3600), kIssued + 100, 3500},
      {"unusable timestamp: local clock", payload(",\"timestamp\":\"yesterday\"", kIssued + 3600), kIssued + 100, 3500},
      {"licenseExpiresAt lowers the end",
       payload(",\"timestamp\":" + iso, kIssued + 3600, ",\"licenseExpiresAt\":\"2026-12-01T00:30:00.000Z\""), kIssued,
       1800},
      {"licenseExpiresAt null", payload(",\"timestamp\":" + iso, kIssued + 3600, ",\"licenseExpiresAt\":null"), kIssued,
       3600},
      {"licenseExpiresAt after the session", payload(",\"timestamp\":" + iso, kIssued + 3600,
                                                     ",\"licenseExpiresAt\":\"2027-01-01T00:00:00.000Z\""),
       kIssued, 3600},
      {"no lifetime left", payload(",\"timestamp\":" + iso, kIssued), kIssued, 0},
      {"expiry before the timestamp", payload(",\"timestamp\":" + iso, kIssued - 60), kIssued, 0},
      {"license expired before the timestamp",
       payload(",\"timestamp\":" + iso, kIssued + 3600, ",\"licenseExpiresAt\":\"2026-11-30T00:00:00.000Z\""), kIssued,
       0},
  };
  for (const Case &c : cases) {
    const std::string label = "lifetime: " + c.label;
    Session s(signer);
    Access::FixClocks(*s.client, c.wall);
    s.Reply(signer.Respond(c.payloadJson));
    const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(kLicenseKey);
    const bool loggedIn = s.client->Login(kLicenseKey);
    if (c.wantLeft > 0) {
      Check(validated.valid, label + ": ValidateLicense valid (got " + validated.errorCode + ")");
      Check(loggedIn && s.failures->empty(), label + ": Login succeeds");
      Check(Access::SecondsLeft(*s.client) == c.wantLeft,
            label + ": " + std::to_string(c.wantLeft) + " s left (got " + std::to_string(Access::SecondsLeft(*s.client)) + ")");
    } else {
      Check(!validated.valid && validated.errorCode == "session_expired",
            label + ": ValidateLicense session_expired (got " + validated.errorCode + ")");
      Check(!loggedIn && !s.client->IsAuthenticated(), label + ": Login refused");
      Check(s.failures->size() == 1 && s.failures->front().code == "session_expired" && s.failures->front().fatal,
            label + ": login_failed with the definitive session_expired");
    }
  }

  // A check-in answer with no lifetime left is session_expired too: with
  // renewal off it ends the session.
  {
    Session s(signer);
    s.client->SetAutoRenew(false);
    Access::FixClocks(*s.client, kIssued);
    s.Reply(signer.Respond(payload(",\"timestamp\":" + iso, kIssued + 3600, Bound(Quoted(kHwid), Quoted(kLicenseKey)))));
    Check(s.client->Login(kLicenseKey), "lifetime: login before the check-in");
    s.Reply(signer.Respond(payload(",\"timestamp\":" + iso, kIssued)));
    Check(!Access::Tick(*s.client), "lifetime: check-in without lifetime stops the checks");
    Check(s.failures->size() == 1 && s.failures->front().reason == "heartbeat_failed" &&
              s.failures->front().code == "session_expired",
          "lifetime: check-in without lifetime reported as session_expired");
    Check(!s.client->IsAuthenticated(), "lifetime: session ended");
  }
}

// SelfBan throws instead of going through onFailure (and never exits).
void TestSelfBanThrows(const Signer &signer) {
  Session s(signer);
  Response refused;
  refused.transportOk = true;
  refused.status = 403;
  refused.body = "{\"status\":\"failed\",\"error\":\"revoked\"}";
  s.Reply(refused);
  std::string code;
  try {
    s.client->SelfBan(kLicenseKey);
  } catch (const AuthForgeError &error) {
    code = error.code();
  }
  Check(code == "revoked", "selfban: a refusal throws AuthForgeError(revoked) (got " + code + ")");
  Check(EndsWith(s.LastUrl(), "/auth/selfban"), "selfban: request sent");

  Response down;
  down.transportOk = false;
  down.transportError = "Couldn't connect to server";
  s.Reply(down);
  code.clear();
  try {
    s.client->SelfBan(kLicenseKey);
  } catch (const AuthForgeError &error) {
    code = error.code();
  }
  Check(code == "network_error", "selfban: a transport failure throws AuthForgeError(network_error) (got " + code + ")");

  Response accepted;
  accepted.transportOk = true;
  accepted.status = 200;
  accepted.body = "{\"status\":\"ok\"}";
  s.Reply(accepted);
  Check(s.client->SelfBan(kLicenseKey), "selfban: success returns true");
  const std::string selfBanBody = s.LastBody();
  Check(selfBanBody.find("\"blacklistIp\":false") != std::string::npos &&
            selfBanBody.find("\"blacklistHwid\":true") != std::string::npos,
        "selfban: blacklistIp is false by default (body " + selfBanBody + ")");
  Check(s.client->SelfBan(kLicenseKey, "", true, true, true), "selfban: blacklistIp true on request");
  Check(s.LastBody().find("\"blacklistIp\":true") != std::string::npos, "selfban: blacklistIp true is sent");
  Check(s.failures->empty() && !s.client->GetLastFailure().has_value(), "selfban: never reported through onFailure");

  Session bare(signer);
  std::string thrown;
  try {
    bare.client->SelfBan();
  } catch (const std::invalid_argument &error) {
    thrown = error.what();
  }
  Check(thrown == "missing_license_key", "selfban: no key and no session throws invalid_argument (got " + thrown + ")");
}

// updatesUntil, the end of the license's update window, is reported when the
// signed payload has one as a non-empty string, and only then. Nothing is
// decided from it.
void TestUpdatesUntil(const Signer &signer) {
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));
  const auto window = [](const std::string &json) { return ",\"updatesUntil\":" + json; };

  Session s(signer);
  Check(!s.client->GetUpdatesUntil().has_value(), "update window: none before a login");

  // No window on the license.
  s.Reply(signer.Respond(Payload("session.login.token", bound)));
  authforge::ValidateLicenseResult validated = s.client->ValidateLicense(kLicenseKey);
  Check(validated.valid && !validated.updatesUntil.has_value(),
        "update window: ValidateLicense reports none for a license without one (got " +
            Shown(validated.updatesUntil) + ")");

  s.Reply(signer.Respond(Payload("session.login.token", bound + window("\"2027-03-01T00:00:00.000Z\""))));
  validated = s.client->ValidateLicense(kLicenseKey);
  Check(validated.valid && Shown(validated.updatesUntil) == "2027-03-01T00:00:00.000Z",
        "update window: ValidateLicense reports it (got " + Shown(validated.updatesUntil) + ")");
  // ValidateLicense starts no session, so the client itself reports nothing.
  Check(!s.client->GetUpdatesUntil().has_value(), "update window: ValidateLicense leaves the client without one");

  // A window that ended long ago: the license validates and logs in as any other.
  s.Reply(signer.Respond(Payload("session.login.token", bound + window("\"2020-01-01T00:00:00.000Z\""))));
  validated = s.client->ValidateLicense(kLicenseKey);
  Check(validated.valid && Shown(validated.updatesUntil) == "2020-01-01T00:00:00.000Z",
        "update window: an ended window validates (got " + validated.errorCode + ")");
  Check(s.client->Login(kLicenseKey), "update window: an ended window logs in");
  Check(s.client->IsAuthenticated(), "update window: authenticated with an ended window");
  Check(Shown(s.client->GetUpdatesUntil()) == "2020-01-01T00:00:00.000Z",
        "update window: the client reports the login's date (got " + Shown(s.client->GetUpdatesUntil()) + ")");

  // A check-in is the latest signed payload: its date replaces the login's.
  s.Reply(signer.Respond(Payload("session.checkin.token", window("\"2028-03-01T00:00:00.000Z\""))));
  Check(Access::Tick(*s.client), "update window: check-in with a later date ok");
  Check(Shown(s.client->GetUpdatesUntil()) == "2028-03-01T00:00:00.000Z",
        "update window: the check-in's date replaces the login's (got " + Shown(s.client->GetUpdatesUntil()) + ")");
  s.Reply(signer.Respond(Payload("session.checkin.token")));
  Check(Access::Tick(*s.client), "update window: check-in without a date ok");
  Check(!s.client->GetUpdatesUntil().has_value(),
        "update window: a check-in without a date leaves none (got " + Shown(s.client->GetUpdatesUntil()) + ")");
  Check(s.client->IsAuthenticated(), "update window: still authenticated");

  // Anything but a non-empty string is no window.
  for (const char *bad : {"\"\"", "null", "1803340800", "{\"date\":\"2027-03-01\"}"}) {
    const std::string label = std::string("update window: ") + bad;
    s.Reply(signer.Respond(Payload("session.login.token", bound + window(bad))));
    validated = s.client->ValidateLicense(kLicenseKey);
    Check(validated.valid && !validated.updatesUntil.has_value(),
          label + " is no window for ValidateLicense (got " + Shown(validated.updatesUntil) + ")");
    Check(s.client->Login(kLicenseKey), label + ": Login succeeds");
    Check(!s.client->GetUpdatesUntil().has_value(),
          label + " is no window for the client (got " + Shown(s.client->GetUpdatesUntil()) + ")");
  }

  // A variable that happens to be called updatesUntil is not the license's
  // window, also when it comes first in the payload.
  s.Reply(signer.Respond(Payload("session.login.token", bound,
                                 "\"licenseVariables\":{\"updatesUntil\":\"2031-01-01T00:00:00.000Z\"},")));
  validated = s.client->ValidateLicense(kLicenseKey);
  Check(validated.valid && !validated.updatesUntil.has_value(),
        "update window: a variable of the same name is not the window (got " + Shown(validated.updatesUntil) + ")");
  Check(s.client->Login(kLicenseKey), "update window: login with such a variable succeeds");
  Check(!s.client->GetUpdatesUntil().has_value(), "update window: the client does not report the variable");

  Check(s.failures->empty(), "update window: no onFailure");

  s.Reply(signer.Respond(Payload("session.login.token", bound + window("\"2027-03-01T00:00:00.000Z\""))));
  Check(s.client->Login(kLicenseKey), "update window: last login succeeds");
  Check(s.client->GetUpdatesUntil().has_value(), "update window: present before logout");
  s.client->Logout();
  Check(!s.client->GetUpdatesUntil().has_value(), "update window: cleared by logout");
}

std::string Shown(const std::optional<int> &value) { return value.has_value() ? std::to_string(*value) : "<none>"; }

// What ValidateLicense() reports from the signed payload is the payload's own
// member, never a variable, a label or a device ID that carries the member's
// name, wherever it stands in the payload.
void TestValidateFieldsAreTheSignedMembers(const Signer &signer) {
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));
  const std::string fields = ",\"sessionExpiresAt\":\"2030-03-17T17:46:40.000Z\",\"licenseExpiresAt\":"
                             "\"2032-01-01T00:00:00.000Z\",\"maxHwidSlots\":3,\"hwidCount\":2,"
                             "\"licenseLabel\":\"Studio seat\"";
  // Seller variables named like the five members, with values of their own.
  const std::string decoys = "{\"sessionExpiresAt\":\"decoy\",\"licenseExpiresAt\":\"decoy\",\"maxHwidSlots\":77,"
                             "\"hwidCount\":78,\"licenseLabel\":\"decoy\"}";
  // Text values that are a member's name, each followed by another member.
  const std::string names = "{\"a\":\"sessionExpiresAt\",\"b\":\"licenseExpiresAt\",\"c\":\"maxHwidSlots\","
                            "\"d\":\"hwidCount\",\"e\":\"licenseLabel\",\"f\":\"licenseVariables\",\"g\":79}";

  const auto validate = [&](const std::string &members, const std::string &leading) {
    Session s(signer);
    s.Reply(signer.Respond(Payload("session.login.token", bound + members, leading)));
    return s.client->ValidateLicense(kLicenseKey);
  };

  for (const auto &[where, members, leading] : std::vector<std::array<std::string, 3>>{
           {"no variables", fields, ""},
           {"app variables first", fields, "\"appVariables\":" + decoys + ","},
           {"license variables first", fields, "\"licenseVariables\":" + decoys + ","},
           {"values that are names first", fields, "\"appVariables\":" + names + ","},
           {"variables last", fields + ",\"appVariables\":" + decoys + ",\"licenseVariables\":" + decoys, ""},
       }) {
    const std::string label = "signed members, " + where;
    const authforge::ValidateLicenseResult v = validate(members, leading);
    Check(v.valid, label + ": valid (got " + v.errorCode + ")");
    Check(Shown(v.sessionExpiresAt) == "2030-03-17T17:46:40.000Z",
          label + ": sessionExpiresAt (got " + Shown(v.sessionExpiresAt) + ")");
    Check(v.licenseExpirationKnown && v.licenseExpiresAt == "2032-01-01T00:00:00.000Z",
          label + ": licenseExpiresAt (got " + v.licenseExpiresAt + ")");
    Check(v.maxHwidSlots == std::optional<int>(3), label + ": maxHwidSlots (got " + Shown(v.maxHwidSlots) + ")");
    Check(v.hwidCount == std::optional<int>(2), label + ": hwidCount (got " + Shown(v.hwidCount) + ")");
    Check(Shown(v.licenseLabel) == "Studio seat", label + ": licenseLabel (got " + Shown(v.licenseLabel) + ")");
  }

  // Members the payload does not have are not taken from a variable. The
  // server leaves licenseLabel out for a license without a label, so this
  // one needs no unusual order.
  for (const std::string &variables : {decoys, names}) {
    const authforge::ValidateLicenseResult v =
        validate(",\"appVariables\":" + variables + ",\"licenseVariables\":" + variables, "");
    const std::string label = "signed members, absent ones";
    Check(v.valid, label + ": valid (got " + v.errorCode + ")");
    Check(!v.sessionExpiresAt.has_value(), label + ": no sessionExpiresAt (got " + Shown(v.sessionExpiresAt) + ")");
    Check(!v.licenseExpirationKnown && v.licenseExpiresAt.empty(),
          label + ": no licenseExpiresAt (got " + v.licenseExpiresAt + ")");
    Check(!v.maxHwidSlots.has_value(), label + ": no maxHwidSlots (got " + Shown(v.maxHwidSlots) + ")");
    Check(!v.hwidCount.has_value(), label + ": no hwidCount (got " + Shown(v.hwidCount) + ")");
    Check(!v.licenseLabel.has_value(), label + ": no licenseLabel (got " + Shown(v.licenseLabel) + ")");
  }

  // A lifetime license: known, without a date. A null is not a text.
  {
    const authforge::ValidateLicenseResult v = validate(
        ",\"licenseExpiresAt\":null,\"sessionExpiresAt\":null,\"licenseLabel\":null,\"maxHwidSlots\":null", "");
    Check(v.valid && v.licenseExpirationKnown && v.licenseExpiresAt.empty(),
          "signed members: a null licenseExpiresAt is a lifetime license");
    Check(!v.sessionExpiresAt.has_value() && !v.licenseLabel.has_value() && !v.maxHwidSlots.has_value(),
          "signed members: null is no value (got " + Shown(v.sessionExpiresAt) + ", " + Shown(v.licenseLabel) + ", " +
              Shown(v.maxHwidSlots) + ")");
  }

  // The variables themselves: a text that is the name of a variable map, or a
  // device ID that is, does not hide the map.
  {
    const std::string licenseVars = "{\"plan\":\"gold\"}";
    const std::string appVars = "{\"next\":\"licenseVariables\",\"tier\":\"pro\"}";
    Session s(signer, "appVariables");
    s.Reply(signer.Respond(Payload("session.login.token", Bound(Quoted("appVariables"), Quoted(kLicenseKey)) +
                                                              ",\"appVariables\":" + appVars +
                                                              ",\"licenseVariables\":" + licenseVars)));
    const authforge::ValidateLicenseResult v = s.client->ValidateLicense(kLicenseKey);
    Check(v.appVariablesJson == appVars && v.licenseVariablesJson == licenseVars,
          "signed members: ValidateLicense variables (got " + v.appVariablesJson + " and " + v.licenseVariablesJson + ")");
    Check(s.client->Login(kLicenseKey), "signed members: Login succeeds");
    Check(Shown(s.client->GetAppVariablesJson()) == appVars && Shown(s.client->GetLicenseVariablesJson()) == licenseVars,
          "signed members: the client's variables (got " + Shown(s.client->GetAppVariablesJson()) + " and " +
              Shown(s.client->GetLicenseVariablesJson()) + ")");
  }
}

// The kill switch's signed refusal as the server writes it
// (public-auth/signed-failure.ts) for a request that named this license key,
// device ID and nonce.
std::string KillSwitchPayload(const std::string &licenseKey, const std::string &hwid) {
  return "{\"status\":\"failed\",\"error\":\"kill_switch\",\"message\":\"This version has been withdrawn.\","
         "\"appId\":\"app-local\",\"licenseKey\":\"" + licenseKey + "\",\"hwid\":\"" + hwid + "\",\"nonce\":\"" +
         kNonce + "\",\"timestamp\":\"2026-12-15T12:00:00.000Z\","
         "\"requestId\":\"00000000-0000-4000-8000-000000000001\"}";
}

// Login and ValidateLicense must both refuse the answer with `code`, as a
// failure that says nothing about the license.
void ExpectNoSession(const std::string &label, const Signer &signer, const Response &reply, const std::string &code,
                     const std::string &licenseKey = kLicenseKey, const std::string &hwidOverride = kHwid) {
  Session s(signer, hwidOverride);
  s.Reply(reply);
  const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(licenseKey);
  Check(!validated.valid, label + ": ValidateLicense not valid");
  Check(validated.errorCode == code, label + ": ValidateLicense errorCode " + code + " (got " + validated.errorCode + ")");
  Check(validated.sessionToken.empty() && validated.sessionDataJson.empty() && validated.expiresIn == 0,
        label + ": ValidateLicense exposes nothing from the refused payload");
  Check(!s.client->Login(licenseKey), label + ": Login fails");
  Check(!s.client->IsAuthenticated(), label + ": not authenticated");
  Check(!s.client->GetSessionDataJson().has_value(), label + ": no session data stored");
  Check(Access::SessionToken(*s.client).empty(), label + ": no session token stored");
  Check(s.failures->size() == 1, label + ": onFailure called once (got " + std::to_string(s.failures->size()) + ")");
  if (!s.failures->empty()) {
    const Failure &failure = s.failures->front();
    Check(failure.reason == "login_failed", label + ": reason login_failed");
    Check(failure.code == code, label + ": code " + code + " (got " + failure.code + ")");
    Check(!failure.fatal, label + ": not a verdict on the license");
  }
}

// FIX-10 (AuthForge issue #221). A signed refusal is never a session, whatever
// the unsigned status beside it says, and the session's own members are read
// as members: a license key or a device ID that spells a member's name is
// not taken for it.
void TestSignedRefusalIsNeverASession(const Signer &signer) {
  const std::string refusal = "\"error\":\"app_disabled\",";

  // The refusal with its unsigned status changed to success.
  ExpectNoSession("refusal as success", signer, signer.RespondWith(refusal, KillSwitchPayload(kLicenseKey, kHwid)),
                  "unexpected_response");
  ExpectNoSession("refusal as success, error removed", signer, signer.Respond(KillSwitchPayload(kLicenseKey, kHwid)),
                  "unexpected_response");

  // The case of the issue: the license key is the text sessionToken and the
  // device ID has the form of a session token with an expiry of its own.
  // Signature, nonce, device and key all match; a search for "sessionToken"
  // in the payload's text finds the key's value and takes the device ID for
  // the token.
  const std::string tokenShaped = Base64Url("{\"exp\":4102444800}") + ".x";
  ExpectNoSession("refusal as success, key sessionToken", signer,
                  signer.RespondWith(refusal, KillSwitchPayload("sessionToken", tokenShaped)), "unexpected_response",
                  "sessionToken", tokenShaped);

  // The same payload without the signed status: only reading the members as
  // members refuses it.
  const std::string noStatus = "{\"appId\":\"app-local\",\"licenseKey\":\"sessionToken\",\"hwid\":\"" + tokenShaped +
                               "\",\"nonce\":\"" + kNonce + "\",\"timestamp\":\"2026-12-15T12:00:00.000Z\"}";
  ExpectNoSession("no sessionToken member, key sessionToken", signer, signer.Respond(noStatus), "missing_sessionToken",
                  "sessionToken", tokenShaped);

  // expiresIn: a token without an expiry of its own, a key that spells
  // expiresIn and a device ID that is a number.
  const std::string noExpiry = std::string("{\"sessionToken\":\"opaque\",\"licenseKey\":\"expiresIn\",") +
                               "\"hwid\":\"4102444800\",\"nonce\":\"" + kNonce + "\"}";
  ExpectNoSession("no expiresIn member, key expiresIn", signer, signer.Respond(noExpiry), "missing_expiresIn",
                  "expiresIn", "4102444800");

  // The expiry inside the token is its own member too: a claim whose value
  // spells exp does not hide it.
  {
    const std::string token =
        Base64Url("{\"appId\":\"app-local\",\"hwid\":\"exp\",\"ttl\":7200,\"exp\":1900000000}") + ".sig";
    Session s(signer, "exp");
    s.Reply(signer.Respond("{\"sessionToken\":\"" + token +
                           "\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"hwid\":\"exp\",\"licenseKey\":\"" +
                           kLicenseKey + "\",\"nonce\":\"" + kNonce + "\"}"));
    const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(kLicenseKey);
    Check(validated.valid && validated.expiresIn == 1900000000,
          "device ID exp: ValidateLicense reads the token's expiry (got " + validated.errorCode + ", " +
              std::to_string(validated.expiresIn) + ")");
    Check(s.client->Login(kLicenseKey) && s.failures->empty(), "device ID exp: Login succeeds");
  }

  // The nonce is its own member: a device ID that spells nonce, which the
  // server writes before it, does not make every check-in a nonce_mismatch.
  {
    Session s(signer, "nonce");
    const std::string named = ",\"hwid\":\"nonce\",\"licenseKey\":\"" + std::string(kLicenseKey) + "\"";
    const auto payload = [&named](const std::string &token) {
      return "{\"sessionToken\":\"" + token + "\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"expiresIn\":1900000000" +
             named + ",\"nonce\":\"" + kNonce + "\"}";
    };
    s.Reply(signer.Respond(payload("session.login.token")));
    Check(s.client->Login(kLicenseKey), "device ID nonce: Login succeeds");
    s.Reply(signer.Respond(payload("session.checkin.token")));
    Check(Access::Tick(*s.client) && s.failures->empty(), "device ID nonce: check-in accepted");
    Check(Access::SessionToken(*s.client) == "session.checkin.token", "device ID nonce: check-in stored");
  }

  // A payload without a nonce, or with another one, is still refused.
  ExpectNoSession("no nonce member", signer,
                  signer.Respond("{\"sessionToken\":\"session.login.token\",\"expiresIn\":1900000000}"),
                  "nonce_mismatch");
  ExpectNoSession("nonce only inside a variable", signer,
                  signer.Respond(std::string("{\"sessionToken\":\"session.login.token\",\"expiresIn\":1900000000,") +
                                 "\"appVariables\":{\"nonce\":\"" + kNonce + "\"}}"),
                  "nonce_mismatch");

  // A check-in and a renewal answered with the refusal as a success keep the
  // session they have: the answer is not a verdict, and nothing is stored
  // from it.
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));
  {
    Session s(signer);
    s.Reply(signer.Respond(Payload("session.login.token", bound)));
    Check(s.client->Login(kLicenseKey), "check-in: login succeeds");
    s.Reply(signer.RespondWith(refusal, KillSwitchPayload(kLicenseKey, kHwid)));
    Check(Access::Tick(*s.client), "check-in: refusal as success keeps the checks running");
    Check(EndsWith(s.LastUrl(), "/auth/heartbeat"), "check-in: used /auth/heartbeat");
    Check(s.client->IsAuthenticated(), "check-in: still authenticated");
    Check(Access::SessionToken(*s.client) == "session.login.token", "check-in: session token unchanged");
    Check(s.failures->size() == 1 && s.failures->front().reason == "heartbeat_failed" &&
              s.failures->front().code == "unexpected_response" && !s.failures->front().fatal,
          "check-in: reported once as the transient unexpected_response");
  }
  {
    Session s(signer);
    s.Reply(signer.Respond(Payload("session.login.token", bound)));
    Check(s.client->Login(kLicenseKey), "renewal: login succeeds");
    const Response expired = []() {
      Response response;
      response.transportOk = true;
      response.status = 401;
      response.body = "{\"status\":\"failed\",\"error\":\"session_expired\"}";
      return response;
    }();
    const Response forged = signer.RespondWith(refusal, KillSwitchPayload(kLicenseKey, kHwid));
    auto wire = s.wire;
    Access::SetTransport(*s.client, [wire, expired, forged](const std::string &url, const std::string &body, long) {
      std::lock_guard<std::mutex> guard(wire->mutex);
      wire->urls.push_back(url);
      wire->bodies.push_back(body);
      return EndsWith(url, "/auth/renew") ? forged : expired;
    });
    Check(Access::Tick(*s.client), "renewal: refusal as success keeps the checks running");
    Check(EndsWith(s.LastUrl(), "/auth/renew"), "renewal: the check-in's session_expired led to /auth/renew");
    Check(s.client->IsAuthenticated(), "renewal: still authenticated");
    Check(Access::SessionToken(*s.client) == "session.login.token", "renewal: session token unchanged");
    Check(s.failures->size() == 1 && s.failures->front().reason == "heartbeat_failed" &&
              s.failures->front().code == "unexpected_response" && !s.failures->front().fatal,
          "renewal: reported once as the transient unexpected_response");
  }
}
} // namespace

int main() {
  if (sodium_init() < 0) {
    std::cerr << "sodium_init failed\n";
    return 2;
  }
  const Signer signer;

  TestVariablesSurviveCheckIns(signer);
  TestUpdatesUntil(signer);
  TestValidateFieldsAreTheSignedMembers(signer);
  TestResponseBinding(signer);
  TestSignedLifetime(signer);
  TestSignedRefusalIsNeverASession(signer);
  TestSelfBanThrows(signer);
  TestBaseUrlRule(signer);

  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "signed response handling: all checks passed\n";
  return 0;
}
