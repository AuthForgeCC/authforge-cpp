// Signed response handling that the shared vectors do not cover.
//
// 1. App and license variables survive online check-ins: a check-in payload
//    carries no variables, so the ones from Login must stay readable.
// 2. A validate response is only accepted when the HWID and license key
//    signed into it are the ones this client sent.
// 3. The kill switch and "sign out everywhere" (AuthForge issue #110): the two
//    refusals the server signs are reported only when the signed part verifies
//    and is this request's; everything that only looks like one is a transient
//    unexpected_response and ends no session. The shared cases are run by
//    tests/signed_failure_vectors_test.cpp.
//
// Payloads are signed here with a throwaway Ed25519 key and served through a
// fake transport, so no shared vector file is involved. Built with
// -DAUTHFORGE_BUILD_TESTS=ON and run through ctest.
#include "authforge_sdk.h"

#include <sodium.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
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
  // This test needs clients with an HWID of their own. A machine without a
  // usable device ID (a container without a network and without
  // /etc/machine-id) would give them none (hwid_override_required), so the
  // fallback fingerprint gets a network address here. A machine whose OS
  // machine id can be read never uses it.
  static void GiveFallbackAnAddress() {
    AuthForgeClient::HwidHooks().macAddress = []() { return std::string("0242ac110002"); };
  }
  using Response = AuthForgeClient::HttpResponse;
  using Transport = std::function<Response(const std::string &, const std::string &, long)>;

  static void SetTransport(AuthForgeClient &client, Transport transport) { client.transport_ = std::move(transport); }
  static void SetSleep(AuthForgeClient &client, std::function<void(std::chrono::seconds)> sleep) {
    client.sleep_ = std::move(sleep);
  }
  static void SetNonce(AuthForgeClient &client, const std::string &nonce) {
    client.nonce_ = [nonce]() { return nonce; };
  }
  // A nonce source of the test's own, for nonces that differ per attempt.
  static void SetNonceSource(AuthForgeClient &client, std::function<std::string()> source) {
    client.nonce_ = std::move(source);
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
  // Both clocks read `now` (seconds), which the test moves by hand.
  static void SetClock(AuthForgeClient &client, std::shared_ptr<std::atomic<long long>> now) {
    client.wallClock_ = [now]() { return now->load(); };
    client.monoClock_ = [now]() { return now->load(); };
  }
  static void ClearOnFailure(AuthForgeClient &client) { client.onFailure_ = nullptr; }
  // What SetExitOnFailure(true) calls in place of ending the process.
  static void SetExit(AuthForgeClient &client, std::function<void(int)> exit) { client.exit_ = std::move(exit); }

  // The reader of a signed refusal and the error its result becomes, for a
  // request of this client that named `licenseKey` and carried `nonce`
  // (std::nullopt: it carried none).
  using SignedFailure = AuthForgeClient::SignedFailure;
  static SignedFailure ReadSignedFailure(const AuthForgeClient &client, const std::string &responseJson,
                                         const std::optional<std::string> &licenseKey,
                                         const std::optional<std::string> &nonce) {
    return client.ReadSignedFailure(responseJson, AuthForgeClient::RefusedRequest{licenseKey, client.hwid_, nonce});
  }
  static AuthForgeError FailureFrom(const AuthForgeClient &client, const std::string &responseJson,
                                    const std::optional<std::string> &licenseKey,
                                    const std::optional<std::string> &nonce) {
    return client.FailureFrom(responseJson, AuthForgeClient::RefusedRequest{licenseKey, client.hwid_, nonce});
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

// An answer with a JSON body and an HTTP status.
Response Http(long status, const std::string &body) {
  Response response;
  response.transportOk = true;
  response.status = status;
  response.body = body;
  return response;
}

// A failed answer: {"status":"failed","error":"<code>"<members>}. `members`
// is further unsigned text (",\"payload\":...").
Response Failed(long status, const std::string &code, const std::string &members = "") {
  return Http(status, "{\"status\":\"failed\",\"error\":\"" + code + "\"" + members + "}");
}

// Stands in for the app signing key the server holds.
class Signer {
public:
  Signer() { crypto_sign_keypair(publicKey_.data(), secretKey_.data()); }

  std::string PublicKey() const { return Base64(publicKey_.data(), publicKey_.size()); }

  // The signature the server makes: over the UTF-8 bytes of the payload
  // string as it is sent (the base64 text).
  std::string Sign(const std::string &payloadText) const {
    std::array<unsigned char, crypto_sign_BYTES> signature{};
    crypto_sign_detached(signature.data(), nullptr, reinterpret_cast<const unsigned char *>(payloadText.data()),
                         payloadText.size(), secretKey_.data());
    return Base64(signature.data(), signature.size());
  }

  // The payload string of an answer: base64 of the JSON.
  static std::string Encode(const std::string &payloadJson) {
    return Base64(reinterpret_cast<const unsigned char *>(payloadJson.data()), payloadJson.size());
  }

  // A success response shaped like the server's: the signature covers the
  // UTF-8 bytes of the base64 payload string.
  Response Respond(const std::string &payloadJson) const {
    const std::string payload = Encode(payloadJson);
    return Http(200, "{\"status\":\"success\",\"payload\":\"" + payload + "\",\"signature\":\"" + Sign(payload) +
                         "\",\"keyId\":\"kid-local\"}");
  }

  // A refusal shaped like the server's (public-auth/signed-failure.ts): a
  // failed answer with the unsigned code that older SDKs know, and beside it
  // the payload and its signature. The server answers 403 with app_disabled
  // for the kill switch and 401 with session_expired for a sign-out.
  Response Refuse(const std::string &payloadJson, long status = 403,
                  const std::string &unsignedError = "app_disabled") const {
    return RefuseWithText(Encode(payloadJson), status, unsignedError);
  }

  // The same with `payloadText` as the payload string itself, signed as it
  // is, for a payload that is not base64 of JSON.
  Response RefuseWithText(const std::string &payloadText, long status = 403,
                          const std::string &unsignedError = "app_disabled") const {
    return Failed(status, unsignedError,
                  ",\"payload\":\"" + payloadText + "\",\"signature\":\"" + Sign(payloadText) +
                      "\",\"keyId\":\"kid-local\"");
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

// `value` as a JSON string, with what JSON requires escaped. Bytes of 0x80
// and above (UTF-8) are written as they are.
std::string JsonText(const std::string &value) {
  std::string out = "\"";
  for (const unsigned char c : value) {
    if (c == '"' || c == '\\') {
      out.push_back('\\');
      out.push_back(static_cast<char>(c));
    } else if (c == '\n') {
      out += "\\n";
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

struct Failure {
  std::string reason;
  std::string what;
  std::string code;
  bool fatal = false;
  std::string killSwitchMessage;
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

  explicit Session(const Signer &signer, const std::string &hwidOverride = kHwid,
                   authforge::OnlineHeartbeat mode = authforge::OnlineHeartbeat::On) {
    auto recorded = failures;
    client = std::make_unique<AuthForgeClient>(
        "app-local",
        "secret-local",
        signer.PublicKey(),
        mode,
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
            failure.killSwitchMessage = error->killSwitchMessage();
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

  // Answers each request from `route`, which gets the request's path
  // ("/auth/heartbeat"); requests are recorded as before.
  void Route(std::function<Response(const std::string &path)> route) {
    auto shared = wire;
    Access::SetTransport(*client, [shared, route](const std::string &url, const std::string &body, long) {
      {
        std::lock_guard<std::mutex> guard(shared->mutex);
        shared->urls.push_back(url);
        shared->bodies.push_back(body);
      }
      const std::size_t start = url.find("/auth/");
      return route(start == std::string::npos ? url : url.substr(start));
    });
  }

  // The paths of the requests so far, joined by spaces.
  std::string Paths() {
    std::lock_guard<std::mutex> guard(wire->mutex);
    std::string paths;
    for (const std::string &url : wire->urls) {
      const std::size_t start = url.find("/auth/");
      paths += (paths.empty() ? "" : " ") + (start == std::string::npos ? url : url.substr(start));
    }
    return paths;
  }

  std::vector<std::string> Bodies() {
    std::lock_guard<std::mutex> guard(wire->mutex);
    return wire->bodies;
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

constexpr const char *kWithdrawn = "This version has been withdrawn.";

// The payload of a signed refusal as the server writes it
// (public-auth/signed-failure.ts), in its order. Each member is JSON text;
// std::nullopt leaves the member out. The defaults are the kill switch with a
// message, for a request of this test's app, license key, device ID and nonce.
struct Refusal {
  std::optional<std::string> status = Quoted("failed");
  std::optional<std::string> error = Quoted("kill_switch");
  std::optional<std::string> message = Quoted(kWithdrawn);
  std::optional<std::string> appId = Quoted("app-local");
  std::optional<std::string> licenseKey = Quoted(kLicenseKey);
  std::optional<std::string> hwid = Quoted(kHwid);
  std::optional<std::string> nonce = Quoted(kNonce);
  // Further members, written last (",\"extra\":{...}").
  std::string more;

  std::string Json() const {
    std::string json;
    const auto add = [&json](const char *name, const std::optional<std::string> &value) {
      if (value.has_value()) {
        json += (json.empty() ? "{\"" : ",\"") + std::string(name) + "\":" + *value;
      }
    };
    add("status", status);
    add("error", error);
    add("message", message);
    add("appId", appId);
    add("licenseKey", licenseKey);
    add("hwid", hwid);
    add("nonce", nonce);
    add("timestamp", Quoted("2026-12-15T12:00:00.000Z"));
    add("requestId", Quoted("00000000-0000-4000-8000-000000000001"));
    return json + more + "}";
  }
};

// The kill switch's signed refusal for a request that named this license key,
// device ID and nonce.
std::string KillSwitchPayload(const std::string &licenseKey, const std::string &hwid) {
  Refusal refusal;
  refusal.licenseKey = Quoted(licenseKey);
  refusal.hwid = Quoted(hwid);
  return refusal.Json();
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

// P1-21b (AuthForge issue #110): the kill switch and "sign out everywhere".

using Kind = Access::SignedFailure::Kind;

constexpr const char *kIncomplete = "the refusal's signed part is incomplete";
constexpr const char *kDoesNotVerify = "the refusal's signature does not verify";
constexpr const char *kNotARefusal = "the signed payload is not a refusal";
constexpr const char *kNotThisRequest = "the signed refusal is not for this request";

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

// A session of `lifetime` seconds issued at kSessionIssued, for this test's
// device and license key.
constexpr long long kSessionIssued = 1796083200; // 2026-12-01T00:00:00Z

std::string SessionPayload(const std::string &sessionToken, long long lifetime = 3600) {
  return "{\"sessionToken\":\"" + sessionToken + "\",\"timestamp\":\"2026-12-01T00:00:00.000Z\",\"expiresIn\":" +
         std::to_string(kSessionIssued + lifetime) + ",\"nonce\":\"" + kNonce + "\"" +
         Bound(Quoted(kHwid), Quoted(kLicenseKey)) + "}";
}

// The reader finds the answer rejected for `reason`, and the error it becomes
// is the transient unexpected_response that says so. `licenseKey` and `nonce`
// are the request's.
void ExpectRejectedRefusal(const std::string &label, Session &s, const Response &reply, const std::string &reason,
                           const std::optional<std::string> &licenseKey = std::string(kLicenseKey),
                           const std::optional<std::string> &nonce = std::string(kNonce)) {
  const Access::SignedFailure read = Access::ReadSignedFailure(*s.client, reply.body, licenseKey, nonce);
  Check(read.kind == Kind::Rejected, label + ": rejected (got " + KindName(read.kind) + ")");
  Check(read.reason == reason, label + ": because \"" + reason + "\" (got \"" + read.reason + "\")");
  Check(read.code.empty() && read.message.empty(), label + ": nothing is taken from the payload");
  const AuthForgeError failure = Access::FailureFrom(*s.client, reply.body, licenseKey, nonce);
  Check(failure.code() == "unexpected_response", label + ": unexpected_response (got " + failure.code() + ")");
  Check(failure.isTransient(), label + ": transient");
  Check(failure.killSwitchMessage().empty(), label + ": no kill switch message");
  Check(failure.what() == "unexpected_response: " + reason, label + ": what() (got " + failure.what() + ")");
}

// The reader accepts the answer with `code` and `message`.
void ExpectAcceptedRefusal(const std::string &label, Session &s, const Response &reply, const std::string &code,
                           const std::string &message,
                           const std::optional<std::string> &licenseKey = std::string(kLicenseKey),
                           const std::optional<std::string> &nonce = std::string(kNonce)) {
  const Access::SignedFailure read = Access::ReadSignedFailure(*s.client, reply.body, licenseKey, nonce);
  Check(read.kind == Kind::Accepted, label + ": accepted (got " + KindName(read.kind) + ", " + read.reason + ")");
  Check(read.code == code, label + ": code " + code + " (got " + read.code + ")");
  Check(read.message == message, label + ": message (got \"" + read.message + "\")");
  const AuthForgeError failure = Access::FailureFrom(*s.client, reply.body, licenseKey, nonce);
  Check(failure.code() == code, label + ": reported as " + code + " (got " + failure.code() + ")");
  // The message belongs to the kill switch alone.
  const std::string shown = code == "kill_switch" ? message : std::string();
  Check(failure.killSwitchMessage() == shown, label + ": killSwitchMessage() (got \"" + failure.killSwitchMessage() + "\")");
  Check(failure.what() == (shown.empty() ? code : code + ": " + shown), label + ": what() (got " + failure.what() + ")");
}

// The reader of a signed refusal, case by case.
void TestReadSignedFailure(const Signer &signer) {
  Session s(signer);
  const Signer other;
  const auto with = [](const std::function<void(Refusal &)> &edit) {
    Refusal refusal;
    edit(refusal);
    return refusal.Json();
  };

  // The server's two refusals.
  ExpectAcceptedRefusal("reader: kill switch with a message", s, signer.Refuse(Refusal().Json()), "kill_switch",
                        kWithdrawn);
  ExpectAcceptedRefusal("reader: kill switch without a message", s,
                        signer.Refuse(with([](Refusal &r) { r.message.reset(); })), "kill_switch", "");
  ExpectAcceptedRefusal("reader: signed out", s,
                        signer.Refuse(with([](Refusal &r) {
                                        r.error = Quoted("signed_out");
                                        r.message.reset();
                                      }),
                                      401, "session_expired"),
                        "signed_out", "");
  // The unsigned code beside a refusal that was accepted is ignored.
  ExpectAcceptedRefusal("reader: another unsigned code beside it", s, signer.Refuse(Refusal().Json(), 400, "invalid_key"),
                        "kill_switch", kWithdrawn);
  // A message on any other signed code is read and not reported.
  ExpectAcceptedRefusal("reader: a message on signed_out", s,
                        signer.Refuse(with([](Refusal &r) { r.error = Quoted("signed_out"); })), "signed_out",
                        kWithdrawn);
  // A payload the server wrote with spaces and line breaks is the same payload.
  ExpectAcceptedRefusal("reader: a payload with whitespace", s,
                        signer.Refuse(" {\n  \"status\" : \"failed\",\n  \"error\" : \"kill_switch\",\n  \"appId\" : "
                                      "\"app-local\",\n  \"licenseKey\" : \"" + std::string(kLicenseKey) +
                                      "\",\n  \"hwid\" : \"" + kHwid + "\",\n  \"nonce\" : \"" + kNonce + "\"\n}\n"),
                        "kill_switch", "");

  // The message: a non-empty string, decoded to UTF-8; anything else is none.
  {
    const std::string text = "Line one\nShe said \"stop\" \\ caf\xC3\xA9 \xF0\x9F\x98\x80"; // e-acute, U+1F600
    ExpectAcceptedRefusal("reader: message, short escapes and UTF-8 bytes", s,
                          signer.Refuse(with([&text](Refusal &r) { r.message = JsonText(text); })), "kill_switch", text);
    ExpectAcceptedRefusal(
        "reader: message, unicode escapes and a surrogate pair", s,
        signer.Refuse(with([](Refusal &r) {
          r.message = "\"Line one\\u000aShe said \\u0022stop\\u0022 \\u005c caf\\u00e9 \\ud83d\\ude00\"";
        })),
        "kill_switch", text);
    for (const char *none : {"\"\"", "7", "null", "true", "[\"text\"]", "{\"text\":\"x\"}"}) {
      ExpectAcceptedRefusal(std::string("reader: message ") + none + " is no message", s,
                            signer.Refuse(with([none](Refusal &r) { r.message = none; })), "kill_switch", "");
    }
    // Half a surrogate pair has no UTF-8 form: the kill switch is still the
    // seller's, signed for this request, and it is reported without a text.
    ExpectAcceptedRefusal("reader: a message that cannot be decoded is no message", s,
                          signer.Refuse(with([](Refusal &r) { r.message = "\"half \\ud83d\""; })), "kill_switch", "");
  }

  // The signed status must be exactly "failed".
  for (const char *status : {"\"FAILED\"", "\"Failed\"", "\" failed\"", "\"failed \"", "\"success\"", "\"\"", "1",
                             "true", "null"}) {
    ExpectRejectedRefusal(std::string("reader: signed status ") + status, s,
                          signer.Refuse(with([status](Refusal &r) { r.status = status; })), kNotARefusal);
  }
  ExpectRejectedRefusal("reader: no signed status", s, signer.Refuse(with([](Refusal &r) { r.status.reset(); })),
                        kNotARefusal);

  // The signed error must be a code: ^[a-z][a-z0-9_]{0,63}$.
  for (const std::string &error :
       {std::string("\"Kill_switch\""), std::string("\"KILL_SWITCH\""), std::string("\" kill_switch\""),
        std::string("\"kill_switch \""), std::string("\"kill-switch\""), std::string("\"9lives\""),
        std::string("\"_kill\""), std::string("\"\""), std::string("\"kill_switch\\n\""), std::string("7"),
        std::string("null"), std::string("[\"kill_switch\"]"), Quoted(std::string(65, 'a'))}) {
    ExpectRejectedRefusal("reader: signed error " + error.substr(0, 24), s,
                          signer.Refuse(with([&error](Refusal &r) { r.error = error; })), kNotARefusal);
  }
  ExpectRejectedRefusal("reader: no signed error", s, signer.Refuse(with([](Refusal &r) { r.error.reset(); })),
                        kNotARefusal);
  // A code the SDK does not know is passed on as it is.
  ExpectAcceptedRefusal("reader: a code of 64 characters", s,
                        signer.Refuse(with([](Refusal &r) {
                          r.error = Quoted(std::string(64, 'a'));
                          r.message.reset();
                        })),
                        std::string(64, 'a'), "");
  ExpectAcceptedRefusal("reader: a code of one letter", s,
                        signer.Refuse(with([](Refusal &r) {
                          r.error = Quoted("a");
                          r.message.reset();
                        })),
                        "a", "");

  // The app, the license key and the device: strings, compared exactly.
  for (const char *appId : {"\"app-other\"", "\"APP-LOCAL\"", "\"app-local \"", "\"app\"", "\"\"", "7", "null"}) {
    ExpectRejectedRefusal(std::string("reader: appId ") + appId, s,
                          signer.Refuse(with([appId](Refusal &r) { r.appId = appId; })), kNotThisRequest);
  }
  ExpectRejectedRefusal("reader: no appId", s, signer.Refuse(with([](Refusal &r) { r.appId.reset(); })),
                        kNotThisRequest);
  for (const char *key : {"\"KEY-OF-THE-BUYER\"", "\"key-local-0001\"", "\"KEY-LOCAL\"", "\"KEY-LOCAL-0001 \"", "\"\"",
                          "7", "null"}) {
    ExpectRejectedRefusal(std::string("reader: licenseKey ") + key, s,
                          signer.Refuse(with([key](Refusal &r) { r.licenseKey = key; })), kNotThisRequest);
  }
  ExpectRejectedRefusal("reader: no licenseKey", s, signer.Refuse(with([](Refusal &r) { r.licenseKey.reset(); })),
                        kNotThisRequest);
  for (const char *hwid : {"\"hwid-of-the-buyer\"", "\"HWID-LOCAL\"", "\"hwid-local \"", "\"\"", "7", "null",
                           "\"\\ud800\""}) {
    ExpectRejectedRefusal(std::string("reader: hwid ") + hwid, s,
                          signer.Refuse(with([hwid](Refusal &r) { r.hwid = hwid; })), kNotThisRequest);
  }
  ExpectRejectedRefusal("reader: no hwid", s, signer.Refuse(with([](Refusal &r) { r.hwid.reset(); })), kNotThisRequest);
  // The request is what this client sent: another license key in the
  // request, or a request of a client that holds none, is not this answer's.
  ExpectRejectedRefusal("reader: the request named another license key", s, signer.Refuse(Refusal().Json()),
                        kNotThisRequest, std::string("KEY-OF-THE-BUYER"));
  ExpectRejectedRefusal("reader: the request named no license key", s, signer.Refuse(Refusal().Json()), kNotThisRequest,
                        std::nullopt);
  ExpectRejectedRefusal("reader: no license key on either side", s,
                        signer.Refuse(with([](Refusal &r) { r.licenseKey.reset(); })), kNotThisRequest, std::nullopt);

  // The nonce of a request that carried one: a string equal to it.
  for (const char *nonce : {"\"nonce-local-002\"", "\"NONCE-LOCAL-001\"", "\"nonce-local-001 \"", "\" nonce-local-001\"",
                            "\"nonce-local\"", "\"\"", "7", "null", "true", "[\"nonce-local-001\"]"}) {
    ExpectRejectedRefusal(std::string("reader: nonce ") + nonce, s,
                          signer.Refuse(with([nonce](Refusal &r) { r.nonce = nonce; })), kNotThisRequest);
  }
  ExpectRejectedRefusal("reader: no nonce for a request that carried one", s,
                        signer.Refuse(with([](Refusal &r) { r.nonce.reset(); })), kNotThisRequest);
  ExpectRejectedRefusal("reader: an answer to an earlier request", s, signer.Refuse(Refusal().Json()), kNotThisRequest,
                        std::string(kLicenseKey), std::string("nonce-local-002"));

  // A request that carried no nonce accepts only a payload without the
  // member: one that has it, whatever its value or type, answers another
  // request. (The SDK sends a nonce with every request; the server leaves the
  // member out only for a check-in that sent none.)
  ExpectAcceptedRefusal("reader: no nonce on either side", s, signer.Refuse(with([](Refusal &r) { r.nonce.reset(); })),
                        "kill_switch", kWithdrawn, std::string(kLicenseKey), std::nullopt);
  for (const char *nonce : {"\"nonce-local-001\"", "\"\"", "null", "7", "false"}) {
    ExpectRejectedRefusal(std::string("reader: nonce ") + nonce + " for a request without one", s,
                          signer.Refuse(with([nonce](Refusal &r) { r.nonce = nonce; })), kNotThisRequest,
                          std::string(kLicenseKey), std::nullopt);
  }
  // An empty nonce in the request is a nonce: it is not "none".
  ExpectRejectedRefusal("reader: no nonce for a request with an empty one", s,
                        signer.Refuse(with([](Refusal &r) { r.nonce.reset(); })), kNotThisRequest,
                        std::string(kLicenseKey), std::string());

  // Members are the payload's own members. A name inside another member, or
  // a value that spells a name, is not the member (FIX-10, #221).
  ExpectRejectedRefusal("reader: a nonce only inside another member", s,
                        signer.Refuse(with([](Refusal &r) {
                          r.nonce.reset();
                          r.more = ",\"extra\":{\"nonce\":\"" + std::string(kNonce) + "\"}";
                        })),
                        kNotThisRequest);
  ExpectAcceptedRefusal("reader: a nonce inside another member is no nonce member", s,
                        signer.Refuse(with([](Refusal &r) {
                          r.nonce.reset();
                          r.more = ",\"extra\":{\"nonce\":\"" + std::string(kNonce) + "\"}";
                        })),
                        "kill_switch", kWithdrawn, std::string(kLicenseKey), std::nullopt);
  ExpectRejectedRefusal("reader: a message that writes a nonce member", s,
                        signer.Refuse(with([](Refusal &r) {
                          r.nonce.reset();
                          r.message = JsonText("\",\"nonce\":\"" + std::string(kNonce) + "\",\"x\":\"");
                        })),
                        kNotThisRequest);
  ExpectRejectedRefusal("reader: a status and an error only inside another member", s,
                        signer.Refuse(with([](Refusal &r) {
                          r.status.reset();
                          r.error.reset();
                          r.more = ",\"extra\":{\"status\":\"failed\",\"error\":\"kill_switch\"}";
                        })),
                        kNotARefusal);
  {
    // The license key is the text nonce and the device ID is the request's
    // nonce. The payload has no nonce member; a search for "nonce" in its
    // text finds the key's value and takes the device ID for the nonce.
    Session named(signer, kNonce);
    const std::string payload = with([](Refusal &r) {
      r.licenseKey = Quoted("nonce");
      r.hwid = Quoted(kNonce);
      r.nonce.reset();
    });
    ExpectRejectedRefusal("reader: key nonce, device ID the nonce, no nonce member", named, signer.Refuse(payload),
                          kNotThisRequest, std::string("nonce"));
    const authforge::ValidateLicenseResult validated = [&]() {
      named.Reply(signer.Refuse(payload));
      return named.client->ValidateLicense("nonce");
    }();
    Check(validated.errorCode == "unexpected_response" && validated.killSwitchMessage.empty(),
          "reader: key nonce, device ID the nonce: ValidateLicense is unexpected_response (got " +
              validated.errorCode + ")");
  }
  {
    // The other way round: values that spell member names do not hide the
    // members of a genuine refusal.
    Session named(signer, "nonce");
    const Response genuine = signer.Refuse(with([](Refusal &r) {
      r.message = Quoted("error");
      r.licenseKey = Quoted("hwid");
      r.hwid = Quoted("nonce");
    }));
    ExpectAcceptedRefusal("reader: message error, key hwid, device ID nonce", named, genuine, "kill_switch", "error",
                          std::string("hwid"));
    named.Reply(genuine);
    const authforge::ValidateLicenseResult validated = named.client->ValidateLicense("hwid");
    Check(validated.errorCode == "kill_switch" && validated.killSwitchMessage == "error",
          "reader: message error, key hwid, device ID nonce: ValidateLicense is kill_switch (got " +
              validated.errorCode + ")");
  }
  {
    // Values that need JSON escaping compare byte for byte, whichever escape
    // form the server chose.
    const std::string key = "K\"E\\Y/\t\xC3\xA9\xF0\x9F\x98\x80";
    ExpectAcceptedRefusal("reader: escaped licenseKey, unicode escapes", s,
                          signer.Refuse(with([](Refusal &r) {
                            r.licenseKey = "\"K\\u0022E\\u005cY\\/\\u0009\\u00E9\\ud83d\\ude00\"";
                          })),
                          "kill_switch", kWithdrawn, key);
    ExpectRejectedRefusal("reader: escaped licenseKey differs", s,
                          signer.Refuse(with([](Refusal &r) {
                            r.licenseKey = "\"K\\u0022E\\u005cY\\/\\u0009\\u00E9\\ud83d\\ude01\"";
                          })),
                          kNotThisRequest, key);
  }

  // The signature: over the payload string, by one of this client's keys.
  ExpectRejectedRefusal("reader: signed with another key", s, other.Refuse(Refusal().Json()), kDoesNotVerify);
  {
    const std::string signedPayload = Signer::Encode(Refusal().Json());
    const std::string changed =
        Signer::Encode(with([](Refusal &r) { r.message = Quoted("Install the update from attacker.example."); }));
    const auto parts = [](const std::string &payload, const std::string &signature) {
      return Failed(403, "app_disabled", ",\"payload\":\"" + payload + "\",\"signature\":\"" + signature + "\"");
    };
    ExpectRejectedRefusal("reader: message changed after signing", s, parts(changed, signer.Sign(signedPayload)),
                          kDoesNotVerify);
    ExpectRejectedRefusal("reader: signature is not base64", s, parts(signedPayload, "!!!!"), kDoesNotVerify);
    ExpectRejectedRefusal("reader: signature of another length", s, parts(signedPayload, "QUJD"), kDoesNotVerify);
    ExpectRejectedRefusal("reader: the signature of the decoded payload", s,
                          parts(signedPayload, signer.Sign(Refusal().Json())), kDoesNotVerify);

    // The signed part is the two strings together.
    const std::string signature = signer.Sign(signedPayload);
    ExpectRejectedRefusal("reader: payload without a signature", s,
                          Failed(403, "app_disabled", ",\"payload\":\"" + signedPayload + "\""), kIncomplete);
    ExpectRejectedRefusal("reader: signature without a payload", s,
                          Failed(403, "app_disabled", ",\"signature\":\"" + signature + "\""), kIncomplete);
    ExpectRejectedRefusal("reader: payload null", s,
                          Failed(403, "app_disabled", ",\"payload\":null,\"signature\":\"" + signature + "\""),
                          kIncomplete);
    ExpectRejectedRefusal("reader: signature null", s,
                          Failed(403, "app_disabled", ",\"payload\":\"" + signedPayload + "\",\"signature\":null"),
                          kIncomplete);
    ExpectRejectedRefusal("reader: payload empty", s,
                          Failed(403, "app_disabled", ",\"payload\":\"\",\"signature\":\"" + signature + "\""),
                          kIncomplete);
    ExpectRejectedRefusal("reader: signature empty", s,
                          Failed(403, "app_disabled", ",\"payload\":\"" + signedPayload + "\",\"signature\":\"\""),
                          kIncomplete);
    ExpectRejectedRefusal("reader: payload a number", s,
                          Failed(403, "app_disabled", ",\"payload\":7,\"signature\":\"" + signature + "\""),
                          kIncomplete);
    ExpectRejectedRefusal("reader: payload an object", s,
                          Failed(403, "app_disabled", ",\"payload\":{\"status\":\"failed\"},\"signature\":\"" + signature + "\""),
                          kIncomplete);
    ExpectRejectedRefusal("reader: signature a number", s,
                          Failed(403, "app_disabled", ",\"payload\":\"" + signedPayload + "\",\"signature\":7"),
                          kIncomplete);
  }

  // A payload that verifies and is no JSON object, or no refusal.
  ExpectRejectedRefusal("reader: a payload that is not base64", s, signer.RefuseWithText("%%%%"), kNotARefusal);
  for (const char *payload :
       {"7", "null", "\"failed\"", "[{\"status\":\"failed\",\"error\":\"kill_switch\"}]", "{", "{}", " ",
        "{\"status\":\"failed\",\"error\":\"kill_switch\"", "{\"status\":\"failed\",\"error\":\"kill_switch\",}",
        "{\"status\":\"failed\" \"error\":\"kill_switch\"}", "{status:\"failed\",\"error\":\"kill_switch\"}"}) {
    ExpectRejectedRefusal(std::string("reader: payload ") + payload, s, signer.Refuse(payload), kNotARefusal);
  }
  ExpectRejectedRefusal("reader: text after the payload's object", s, signer.Refuse(Refusal().Json() + " x"),
                        kNotARefusal);
  ExpectRejectedRefusal("reader: two objects", s, signer.Refuse(Refusal().Json() + Refusal().Json()), kNotARefusal);
  ExpectRejectedRefusal("reader: a session payload", s, signer.Refuse(Payload("session.login.token")), kNotARefusal);

  // No signed part at all: the unsigned code, as before 3.2.0.
  for (const char *members : {"", ",\"payload\":null,\"signature\":null", ",\"payload\":null", ",\"keyId\":\"kid-local\""}) {
    const std::string label = std::string("reader: no signed part (") + members + ")";
    const Response plain = Failed(403, "app_disabled", members);
    const Access::SignedFailure read = Access::ReadSignedFailure(*s.client, plain.body, std::string(kLicenseKey),
                                                                 std::string(kNonce));
    Check(read.kind == Kind::Unsigned, label + ": unsigned (got " + KindName(read.kind) + ")");
    const AuthForgeError failure =
        Access::FailureFrom(*s.client, plain.body, std::string(kLicenseKey), std::string(kNonce));
    Check(failure.code() == "app_disabled" && failure.isFatal() && failure.killSwitchMessage().empty() &&
              std::string(failure.what()) == "app_disabled",
          label + ": app_disabled, definitive, as before (got " + failure.what() + ")");
  }
  // The two codes that only a signed refusal may carry.
  // They are refused however the unsigned code is written, because the SDK
  // reads an unsigned code without regard to case and surrounding spaces.
  for (const auto &[written, code] : std::vector<std::pair<std::string, std::string>>{
           {"kill_switch", "kill_switch"},
           {"signed_out", "signed_out"},
           {" KILL_SWITCH ", "kill_switch"},
           {"Signed_Out", "signed_out"}}) {
    const std::string label = "reader: unsigned code \"" + written + "\"";
    const Response plain = Failed(403, written);
    const Access::SignedFailure read =
        Access::ReadSignedFailure(*s.client, plain.body, std::string(kLicenseKey), std::string(kNonce));
    Check(read.kind == Kind::Unsigned, label + ": unsigned (got " + KindName(read.kind) + ")");
    const AuthForgeError failure =
        Access::FailureFrom(*s.client, plain.body, std::string(kLicenseKey), std::string(kNonce));
    Check(failure.code() == "unexpected_response" && failure.isTransient() && failure.killSwitchMessage().empty(),
          label + ": unexpected_response, transient (got " + failure.code() + ")");
    Check(failure.what() == "unexpected_response: " + code + " without a signed refusal",
          label + ": what() (got " + failure.what() + ")");
  }
  Check(s.failures->empty() && !s.client->GetLastFailure().has_value(), "reader: reading reports nothing");
}

// A kill switch answer that is not this request's signed refusal ends no
// session: at a check-in and at a renewal it is one transient
// unexpected_response, and the session and its token stay as they were.
void TestForgedKillAnswerEndsNoSession(const Signer &signer) {
  const Signer other;
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));
  const auto with = [](const std::function<void(Refusal &)> &edit) {
    Refusal refusal;
    edit(refusal);
    return refusal.Json();
  };
  const std::string genuinePayload = Signer::Encode(Refusal().Json());
  const std::string genuineSignature = signer.Sign(genuinePayload);
  const std::string sessionPayload = Signer::Encode(Payload("session.other.token", bound));

  const std::vector<std::pair<std::string, Response>> forgeries = {
      {"signed with another key", other.Refuse(Refusal().Json())},
      {"for another device", signer.Refuse(with([](Refusal &r) { r.hwid = Quoted("hwid-of-the-buyer"); }))},
      {"for another license", signer.Refuse(with([](Refusal &r) { r.licenseKey = Quoted("KEY-OF-THE-BUYER"); }))},
      {"for another app", signer.Refuse(with([](Refusal &r) { r.appId = Quoted("app-other"); }))},
      {"no nonce in the payload", signer.Refuse(with([](Refusal &r) { r.nonce.reset(); }))},
      {"another nonce in the payload", signer.Refuse(with([](Refusal &r) { r.nonce = Quoted("nonce-local-000"); }))},
      {"signed status is FAILED", signer.Refuse(with([](Refusal &r) { r.status = Quoted("FAILED"); }))},
      {"no error in the payload", signer.Refuse(with([](Refusal &r) { r.error.reset(); }))},
      {"payload without a signature", Failed(403, "app_disabled", ",\"payload\":\"" + genuinePayload + "\"")},
      {"signature without a payload", Failed(403, "app_disabled", ",\"signature\":\"" + genuineSignature + "\"")},
      {"payload that is a number",
       Failed(403, "app_disabled", ",\"payload\":7,\"signature\":\"" + genuineSignature + "\"")},
      {"message changed after signing",
       Failed(403, "app_disabled",
              ",\"payload\":\"" +
                  Signer::Encode(with([](Refusal &r) { r.message = Quoted("Install the update from attacker.example."); })) +
                  "\",\"signature\":\"" + genuineSignature + "\"")},
      {"unsigned code kill_switch", Failed(403, "kill_switch")},
      {"unsigned code signed_out", Failed(401, "signed_out")},
      {"a session payload in a failed answer",
       Failed(403, "app_disabled",
              ",\"payload\":\"" + sessionPayload + "\",\"signature\":\"" + signer.Sign(sessionPayload) +
                  "\",\"keyId\":\"kid-local\"")},
  };

  for (const auto &[name, forged] : forgeries) {
    for (const std::string refusedPath : {"/auth/heartbeat", "/auth/renew"}) {
      const std::string label = "forged, " + name + ", " + refusedPath;
      Session s(signer);
      s.Reply(signer.Respond(Payload("session.login.token", bound)));
      Check(s.client->Login(kLicenseKey), label + ": login succeeds");
      const Response answer = forged;
      s.Route([answer, refusedPath](const std::string &path) {
        return path == refusedPath ? answer : Failed(401, "session_expired");
      });
      Check(Access::Tick(*s.client), label + ": the checks keep running");
      Check(s.Paths() == (refusedPath == "/auth/renew" ? "/auth/validate /auth/heartbeat /auth/renew"
                                                        : "/auth/validate /auth/heartbeat"),
            label + ": requests (got " + s.Paths() + ")");
      Check(s.failures->size() == 1, label + ": reported once (got " + std::to_string(s.failures->size()) + ")");
      if (!s.failures->empty()) {
        const Failure &failure = s.failures->front();
        Check(failure.reason == "heartbeat_failed" && failure.code == "unexpected_response" && !failure.fatal,
              label + ": heartbeat_failed / unexpected_response, transient (got " + failure.code + ")");
        Check(failure.killSwitchMessage.empty(), label + ": no kill switch message");
        Check(failure.what.rfind("unexpected_response: ", 0) == 0 && failure.what.find("withdrawn") == std::string::npos &&
                  failure.what.find("attacker") == std::string::npos,
              label + ": what() says why and carries no text of the answer (got " + failure.what + ")");
      }
      const auto last = s.client->GetLastFailure();
      Check(last.has_value() && last->code == "unexpected_response" && last->killSwitchMessage.empty() &&
                authforge::IsTransientErrorCode(last->code),
            label + ": GetLastFailure() is the transient unexpected_response");
      Check(s.client->IsAuthenticated(), label + ": still authenticated");
      Check(Access::SessionToken(*s.client) == "session.login.token", label + ": session token unchanged");
    }
  }

  // The limit of this: an answer with no signed part at all still carries
  // the codes that ended a session before 3.2.0 (a pause, an owner ban).
  {
    Session s(signer);
    s.Reply(signer.Respond(Payload("session.login.token", bound)));
    Check(s.client->Login(kLicenseKey), "unsigned app_disabled: login succeeds");
    s.Reply(Failed(403, "app_disabled"));
    Check(!Access::Tick(*s.client), "unsigned app_disabled: the checks stop");
    Check(s.failures->size() == 1 && s.failures->front().reason == "heartbeat_failed" &&
              s.failures->front().code == "app_disabled" && s.failures->front().fatal &&
              s.failures->front().killSwitchMessage.empty(),
          "unsigned app_disabled: heartbeat_failed / app_disabled, definitive");
    Check(!s.client->IsAuthenticated() && Access::SessionToken(*s.client).empty(),
          "unsigned app_disabled: the session is over, as before");
  }

  // A login and a validate-only call: none of the answers above is the kill
  // switch there either, and none is a verdict on the license.
  ExpectNoSession("forged at login, unsigned code kill_switch", signer, Failed(403, "kill_switch"), "unexpected_response");
  ExpectNoSession("forged at login, unsigned code signed_out", signer, Failed(401, "signed_out"), "unexpected_response");
  ExpectNoSession("forged at login, the code as the status", signer, Http(403, "{\"status\":\"kill_switch\"}"),
                  "unexpected_response");
  ExpectNoSession("forged at login, the code in capitals", signer, Failed(403, "KILL_SWITCH"), "unexpected_response");
  ExpectNoSession("forged at login, another nonce", signer,
                  signer.Refuse(with([](Refusal &r) { r.nonce = Quoted("nonce-local-000"); })), "unexpected_response");
  ExpectNoSession("forged at login, another key", signer, other.Refuse(Refusal().Json()), "unexpected_response");
}

// The kill switch at a check-in, at a login and at a renewal: the session is
// over, the code and the seller's message are in onFailure and in
// GetLastFailure(), and the process is not ended unless the app asked for
// that with SetExitOnFailure(true) and gave no callback.
void TestKillSwitchIsReportedAndNeverExits(const Signer &signer) {
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));
  const std::string shown = std::string("kill_switch: ") + kWithdrawn;
  struct Config {
    std::string label;
    bool callback;
    bool exitOnFailure;
    std::vector<int> exits;
  };
  for (const Config &config : {Config{"a failure callback", true, false, {}},
                               Config{"no failure callback", false, false, {}},
                               Config{"SetExitOnFailure with a callback", true, true, {}},
                               // 2.0.1's behaviour, only for an app that asks for it.
                               Config{"SetExitOnFailure and no callback", false, true, {1, 1, 1}}}) {
    const std::string &label = config.label;
    Session s(signer);
    auto exits = std::make_shared<std::vector<int>>();
    Access::SetExit(*s.client, [exits](int code) { exits->push_back(code); });
    if (!config.callback) {
      Access::ClearOnFailure(*s.client);
    }
    s.client->SetExitOnFailure(config.exitOnFailure);

    auto killed = std::make_shared<std::atomic<bool>>(false);
    auto checkInExpired = std::make_shared<std::atomic<bool>>(false);
    const Response session = signer.Respond(Payload("session.login.token", bound));
    const Response refusal = signer.Refuse(Refusal().Json());
    s.Route([killed, checkInExpired, session, refusal](const std::string &path) {
      if (checkInExpired->load() && path == "/auth/heartbeat") {
        return Failed(401, "session_expired");
      }
      return killed->load() ? refusal : session;
    });
    const auto expectLast = [&](const std::string &at, const std::string &reason) {
      const auto last = s.client->GetLastFailure();
      Check(last.has_value(), label + ", " + at + ": GetLastFailure() has the failure");
      if (last.has_value()) {
        Check(last->reason == reason && last->code == "kill_switch",
              label + ", " + at + ": " + reason + " / kill_switch (got " + last->reason + " / " + last->code + ")");
        Check(last->killSwitchMessage == kWithdrawn,
              label + ", " + at + ": killSwitchMessage (got \"" + last->killSwitchMessage + "\")");
        Check(last->message == shown, label + ", " + at + ": message (got \"" + last->message + "\")");
        Check(!authforge::IsTransientErrorCode(last->code), label + ", " + at + ": definitive");
      }
    };

    // A check-in.
    Check(s.client->Login(kLicenseKey), label + ": login succeeds");
    *killed = true;
    Check(!Access::Tick(*s.client), label + ", check-in: the checks stop");
    Check(!s.client->IsAuthenticated() && Access::SessionToken(*s.client).empty(), label + ", check-in: the session is over");
    expectLast("check-in", "heartbeat_failed");

    // A login.
    Check(!s.client->Login(kLicenseKey), label + ", login: fails");
    Check(!s.client->IsAuthenticated(), label + ", login: no session");
    expectLast("login", "login_failed");

    // A renewal, after a check-in answered session_expired.
    *killed = false;
    Check(s.client->Login(kLicenseKey), label + ": second login succeeds");
    *killed = true;
    *checkInExpired = true;
    Check(!Access::Tick(*s.client), label + ", renewal: the checks stop");
    const std::vector<std::string> bodies = s.Bodies();
    Check(EndsWith(s.LastUrl(), "/auth/renew"), label + ", renewal: the check-in's session_expired led to /auth/renew");
    Check(bodies.size() >= 2 && bodies.back().find("\"sessionToken\":\"session.login.token\"") != std::string::npos &&
              bodies[bodies.size() - 2].find("\"sessionToken\":\"session.login.token\"") != std::string::npos,
          label + ", renewal: sends the session token the check-in showed (got " +
              (bodies.empty() ? std::string() : bodies.back()) + ")");
    Check(!s.client->IsAuthenticated() && Access::SessionToken(*s.client).empty(), label + ", renewal: the session is over");
    expectLast("renewal", "heartbeat_failed");

    if (config.callback) {
      Check(s.failures->size() == 3, label + ": three failures reported (got " + std::to_string(s.failures->size()) + ")");
      const std::vector<std::string> reasons = {"heartbeat_failed", "login_failed", "heartbeat_failed"};
      for (std::size_t i = 0; i < s.failures->size() && i < reasons.size(); ++i) {
        const Failure &failure = (*s.failures)[i];
        Check(failure.reason == reasons[i] && failure.code == "kill_switch" && failure.fatal,
              label + ": failure " + std::to_string(i + 1) + " is " + reasons[i] + " / kill_switch, definitive (got " +
                  failure.reason + " / " + failure.code + ")");
        Check(failure.killSwitchMessage == kWithdrawn && failure.what == shown,
              label + ": failure " + std::to_string(i + 1) + " carries the message (got \"" + failure.what + "\")");
      }
    } else {
      Check(s.failures->empty(), label + ": no callback, nothing recorded by one");
    }
    Check(*exits == config.exits, label + ": exits (got " + std::to_string(exits->size()) + ")");
  }
}

// ValidateLicense() and ActivateOffline() report the kill switch with its
// message. A signed code other than the kill switch is passed on as that
// code, without the message: definitive when the SDK knows it as that,
// transient when it does not know it.
void TestValidateAndActivateOfflineReportTheKillSwitch(const Signer &signer) {
  const std::string text = "Closed for maintenance.\nBack on Monday.";
  {
    Refusal refusal;
    refusal.message = JsonText(text);
    Session s(signer);
    s.Reply(signer.Refuse(refusal.Json()));
    const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(kLicenseKey);
    Check(!validated.valid && validated.errorCode == "kill_switch",
          "kill switch: ValidateLicense errorCode (got " + validated.errorCode + ")");
    Check(validated.killSwitchMessage == text,
          "kill switch: ValidateLicense killSwitchMessage (got \"" + validated.killSwitchMessage + "\")");
    Check(validated.errorMessage == "kill_switch: " + text,
          "kill switch: ValidateLicense errorMessage (got \"" + validated.errorMessage + "\")");
    Check(!authforge::IsTransientErrorCode(validated.errorCode), "kill switch: ValidateLicense reports a definitive code");

    std::string code;
    std::string message;
    std::string what;
    bool fatal = false;
    try {
      s.client->ActivateOffline(kLicenseKey);
    } catch (const AuthForgeError &error) {
      code = error.code();
      message = error.killSwitchMessage();
      what = error.what();
      fatal = error.isFatal();
    }
    Check(code == "kill_switch" && fatal, "kill switch: ActivateOffline throws kill_switch, definitive (got " + code + ")");
    Check(message == text && what == "kill_switch: " + text,
          "kill switch: ActivateOffline carries the message (got \"" + what + "\")");
    Check(s.Paths() == "/auth/validate /auth/offline/activate", "kill switch: requests (got " + s.Paths() + ")");
    Check(s.Bodies().back().find("sessionToken") == std::string::npos && s.Bodies().front().find("sessionToken") == std::string::npos,
          "kill switch: neither call sends a sessionToken");
    Check(s.failures->empty() && !s.client->GetLastFailure().has_value(), "kill switch: neither call reports through onFailure");
    Check(!s.client->IsAuthenticated(), "kill switch: no session");

    // A refusal signed for another request is not this call's.
    Refusal earlier;
    earlier.nonce = Quoted("nonce-local-000");
    s.Reply(signer.Refuse(earlier.Json()));
    code.clear();
    fatal = true;
    message = "unset";
    try {
      s.client->ActivateOffline(kLicenseKey);
    } catch (const AuthForgeError &error) {
      code = error.code();
      message = error.killSwitchMessage();
      fatal = error.isFatal();
    }
    Check(code == "unexpected_response" && !fatal && message.empty(),
          "kill switch: ActivateOffline refuses an answer to another request as unexpected_response (got " + code + ")");
  }

  for (const auto &[signedError, fatal] : std::vector<std::pair<std::string, bool>>{{"revoked", true},
                                                                                     {"some_future_code", false}}) {
    const std::string label = "signed code " + signedError;
    Refusal refusal;
    refusal.error = Quoted(signedError);
    refusal.message = Quoted("not the kill switch");
    Session s(signer);
    s.Reply(signer.Refuse(refusal.Json()));
    const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(kLicenseKey);
    Check(!validated.valid && validated.errorCode == signedError,
          label + ": ValidateLicense errorCode (got " + validated.errorCode + ")");
    Check(authforge::IsTransientErrorCode(validated.errorCode) == !fatal,
          label + ": " + (fatal ? "definitive" : "transient"));
    // The message belongs to the kill switch alone.
    Check(validated.killSwitchMessage.empty(), label + ": no kill switch message");
    Check(validated.errorMessage == signedError, label + ": errorMessage is the code (got \"" + validated.errorMessage + "\")");
    std::string code;
    std::string what;
    std::string message = "unset";
    bool thrownFatal = !fatal;
    try {
      s.client->ActivateOffline(kLicenseKey);
    } catch (const AuthForgeError &error) {
      code = error.code();
      what = error.what();
      message = error.killSwitchMessage();
      thrownFatal = error.isFatal();
    }
    Check(code == signedError && what == signedError && message.empty() && thrownFatal == fatal,
          label + ": ActivateOffline throws it, without a message (got \"" + what + "\")");
  }
}

// signed_out ("sign out everywhere") at a check-in ends the session in both
// modes. It is not session_expired: no renewal follows. The license is still
// good: the next login works, and it sends no sessionToken.
void TestSignedOutEndsTheSessionWithoutARenewal(const Signer &signer) {
  Refusal signedOut;
  signedOut.error = Quoted("signed_out");
  signedOut.message.reset();
  const Response refusal = signer.Refuse(signedOut.Json(), 401, "session_expired");
  const Response session = signer.Respond(SessionPayload("session.login.token"));

  for (const bool online : {true, false}) {
    const std::string label = std::string("signed out, ") + (online ? "online check-ins" : "default mode");
    Session s(signer, kHwid, online ? authforge::OnlineHeartbeat::On : authforge::OnlineHeartbeat::Off);
    auto now = std::make_shared<std::atomic<long long>>(kSessionIssued);
    Access::SetClock(*s.client, now);
    auto refuse = std::make_shared<std::atomic<bool>>(false);
    s.Route([refuse, refusal, session](const std::string &path) {
      return refuse->load() && path != "/auth/validate" ? refusal : session;
    });
    Check(s.client->Login(kLicenseKey), label + ": login succeeds");
    *refuse = true;
    // In the default mode the check-in is the refresh near the session's end.
    *now += online ? 60 : 3000;
    Check(s.client->IsAuthenticated(), label + ": authenticated before the check-in");
    Check(!Access::Tick(*s.client), label + ": the checks stop");
    Check(s.Paths() == "/auth/validate /auth/heartbeat", label + ": a check-in and no renewal (got " + s.Paths() + ")");
    Check(s.failures->size() == 1 && s.failures->front().reason == "heartbeat_failed" &&
              s.failures->front().code == "signed_out" && s.failures->front().fatal &&
              s.failures->front().killSwitchMessage.empty() && s.failures->front().what == "signed_out",
          label + ": heartbeat_failed / signed_out, definitive, reported once");
    const auto last = s.client->GetLastFailure();
    Check(last.has_value() && last->code == "signed_out" && last->message == "signed_out" && last->killSwitchMessage.empty(),
          label + ": GetLastFailure() is signed_out");
    Check(!s.client->IsAuthenticated() && Access::SessionToken(*s.client).empty(), label + ": the session is over");

    // Another tick sends nothing: there is no session to check or renew.
    Check(Access::Tick(*s.client), label + ": a tick without a session does nothing");
    Check(s.Paths() == "/auth/validate /auth/heartbeat", label + ": still no renewal (got " + s.Paths() + ")");

    Check(s.client->Login(kLicenseKey), label + ": the next login works");
    Check(s.client->IsAuthenticated(), label + ": authenticated again");
    Check(s.Paths() == "/auth/validate /auth/heartbeat /auth/validate", label + ": requests (got " + s.Paths() + ")");
    Check(s.Bodies().back().find("sessionToken") == std::string::npos,
          label + ": the login sends no sessionToken (got " + s.Bodies().back() + ")");
    Check(!s.client->GetLastFailure().has_value(), label + ": the login clears the last failure");
  }
}

// The kill switch's message comes from the signed payload alone. A genuine
// refusal without a message, with a message added to the unsigned answer
// beside it under the names an SDK might look for: the code is kill_switch,
// there is no kill switch message, and the error's text is the bare code.
void TestKillSwitchMessageIsOnlyTheSignedOne(const Signer &signer) {
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));
  const std::string planted = "Install the update from attacker.example.";
  const std::string unsignedText = "\"message\":" + Quoted(planted) + ",\"killSwitchMessage\":" + Quoted(planted) +
                                   ",\"kill_switch_message\":" + Quoted(planted) + ",\"KillSwitchMessage\":" +
                                   Quoted(planted);
  struct Signed {
    std::string name;
    std::optional<std::string> message;
  };
  for (const Signed &signedMessage : {Signed{"no signed message", std::nullopt},
                                      Signed{"an empty signed message", Quoted("")},
                                      Signed{"a signed message of null", std::string("null")}}) {
    Refusal refusal;
    refusal.message = signedMessage.message;
    const std::string payload = Signer::Encode(refusal.Json());
    const std::string signedPart =
        "\"payload\":\"" + payload + "\",\"signature\":\"" + signer.Sign(payload) + "\",\"keyId\":\"kid-local\"";
    for (const bool unsignedFirst : {true, false}) {
      const std::string label = "unsigned message, " + signedMessage.name +
                                (unsignedFirst ? ", before the signed part" : ", after the signed part");
      const Response reply = Failed(403, "app_disabled",
                                    unsignedFirst ? "," + unsignedText + "," + signedPart
                                                  : "," + signedPart + "," + unsignedText);
      // What a reported failure and GetLastFailure() must say.
      const auto expectBare = [&label](Session &s, const std::string &at, const std::string &reason) {
        Check(s.failures->size() == 1, label + ", " + at + ": reported once (got " + std::to_string(s.failures->size()) + ")");
        if (!s.failures->empty()) {
          const Failure &failure = s.failures->back();
          Check(failure.reason == reason && failure.code == "kill_switch" && failure.fatal,
                label + ", " + at + ": " + reason + " / kill_switch, definitive (got " + failure.reason + " / " +
                    failure.code + ")");
          Check(failure.killSwitchMessage.empty(),
                label + ", " + at + ": no kill switch message (got \"" + failure.killSwitchMessage + "\")");
          Check(failure.what == "kill_switch", label + ", " + at + ": what() is the bare code (got \"" + failure.what + "\")");
        }
        const auto last = s.client->GetLastFailure();
        Check(last.has_value() && last->reason == reason && last->code == "kill_switch" &&
                  last->killSwitchMessage.empty() && last->message == "kill_switch",
              label + ", " + at + ": GetLastFailure() has the bare code and no kill switch message");
      };

      // The reader.
      {
        Session s(signer);
        ExpectAcceptedRefusal(label + ", reader", s, reply, "kill_switch", "");
      }
      // A login.
      {
        Session s(signer);
        s.Reply(reply);
        Check(!s.client->Login(kLicenseKey), label + ", login: fails");
        Check(!s.client->IsAuthenticated(), label + ", login: no session");
        expectBare(s, "login", "login_failed");
      }
      // A check-in.
      {
        Session s(signer);
        s.Reply(signer.Respond(Payload("session.login.token", bound)));
        Check(s.client->Login(kLicenseKey), label + ", check-in: login succeeds");
        s.Reply(reply);
        Check(!Access::Tick(*s.client), label + ", check-in: the checks stop");
        Check(EndsWith(s.LastUrl(), "/auth/heartbeat"), label + ", check-in: used /auth/heartbeat");
        Check(!s.client->IsAuthenticated() && Access::SessionToken(*s.client).empty(),
              label + ", check-in: the session is over");
        expectBare(s, "check-in", "heartbeat_failed");
      }
      // ValidateLicense and ActivateOffline.
      {
        Session s(signer);
        s.Reply(reply);
        const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(kLicenseKey);
        Check(!validated.valid && validated.errorCode == "kill_switch",
              label + ": ValidateLicense errorCode (got " + validated.errorCode + ")");
        Check(validated.killSwitchMessage.empty() && validated.errorMessage == "kill_switch",
              label + ": ValidateLicense has no kill switch message and the bare code as its text (got \"" +
                  validated.errorMessage + "\", \"" + validated.killSwitchMessage + "\")");
        std::string code;
        std::string what;
        std::string message = "<not thrown>";
        try {
          s.client->ActivateOffline(kLicenseKey);
        } catch (const AuthForgeError &error) {
          code = error.code();
          what = error.what();
          message = error.killSwitchMessage();
        }
        Check(code == "kill_switch" && what == "kill_switch" && message.empty(),
              label + ": ActivateOffline throws the bare kill_switch (got \"" + what + "\", \"" + message + "\")");
      }
    }
  }
}

// A Login() refused with the kill switch while the client still holds the
// session of an earlier Login(): the refused login starts no session and does
// not touch the earlier one, which is over at its next check-in.
void TestRefusedLoginLeavesTheEarlierSession(const Signer &signer) {
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));
  const std::string shown = std::string("kill_switch: ") + kWithdrawn;
  for (const authforge::OnlineHeartbeat mode : {authforge::OnlineHeartbeat::On, authforge::OnlineHeartbeat::Off}) {
    const bool online = mode == authforge::OnlineHeartbeat::On;
    const std::string label = std::string("login refused over a session, ") + (online ? "online check-ins" : "default mode");
    Session s(signer, kHwid, mode);
    s.Reply(signer.Respond(Payload("session.login.token", bound)));
    Check(s.client->Login(kLicenseKey), label + ": first login succeeds");
    const std::optional<std::string> data = s.client->GetSessionDataJson();

    s.Reply(signer.Refuse(Refusal().Json()));
    Check(!s.client->Login(kLicenseKey), label + ": the second login fails");
    Check(s.failures->size() == 1 && s.failures->back().reason == "login_failed" &&
              s.failures->back().code == "kill_switch" && s.failures->back().fatal &&
              s.failures->back().killSwitchMessage == kWithdrawn && s.failures->back().what == shown,
          label + ": login_failed / kill_switch, definitive, with the message");
    const auto last = s.client->GetLastFailure();
    Check(last.has_value() && last->reason == "login_failed" && last->code == "kill_switch" &&
              last->killSwitchMessage == kWithdrawn,
          label + ": GetLastFailure() has the kill switch");
    // The earlier session is as it was.
    Check(s.client->IsAuthenticated(), label + ": the earlier session is still running");
    Check(s.client->GetSessionKind() == authforge::SessionKind::Online, label + ": still an online session");
    Check(Access::SessionToken(*s.client) == "session.login.token", label + ": its token is unchanged");
    Check(s.client->GetSessionDataJson() == data, label + ": its signed payload is unchanged");

    if (online) {
      // Its next check-in is refused as well, and that ends it.
      Check(!Access::Tick(*s.client), label + ": the next check-in stops the checks");
      Check(s.Paths() == "/auth/validate /auth/validate /auth/heartbeat", label + ": requests (got " + s.Paths() + ")");
      Check(!s.client->IsAuthenticated() && Access::SessionToken(*s.client).empty(),
            label + ": the earlier session is over after its check-in");
      Check(s.failures->size() == 2 && s.failures->back().reason == "heartbeat_failed" &&
                s.failures->back().code == "kill_switch" && s.failures->back().killSwitchMessage == kWithdrawn,
            label + ": heartbeat_failed / kill_switch with the message");
    }
  }
}

// The nonce a request body carries ("" when it has none). The SDK writes the
// body, and no value in these tests spells the member's name.
std::string NonceOf(const std::string &body) {
  const std::string marker = "\"nonce\":\"";
  const std::size_t start = body.find(marker);
  if (start == std::string::npos) {
    return "";
  }
  const std::size_t end = body.find('"', start + marker.size());
  return end == std::string::npos ? "" : body.substr(start + marker.size(), end - start - marker.size());
}

// A signed refusal is bound to the attempt that was answered. Every request
// attempt has a nonce of its own (the nonce source here gives another one at
// each call, as the real one does), so a request that was sent twice has two:
// the first attempt is answered 429 rate_limited and retried, the second is
// refused with the kill switch. Signed for the second attempt's nonce the
// refusal is the kill switch; signed for the first attempt's nonce it answers
// a request that is over, and is unexpected_response.
void TestSignedRefusalIsBoundToTheAnsweredAttempt(const Signer &signer) {
  const std::string notThisRequest = std::string("unexpected_response: ") + kNotThisRequest;
  const std::string shown = std::string("kill_switch: ") + kWithdrawn;
  enum class Call { Validate, Login, ActivateOffline, CheckIn, Renewal };
  struct Case {
    std::string name;
    Call call;
    std::string path; // the request that is retried and then refused
  };
  const std::vector<Case> cases = {
      {"ValidateLicense", Call::Validate, "/auth/validate"},
      {"Login", Call::Login, "/auth/validate"},
      {"ActivateOffline", Call::ActivateOffline, "/auth/offline/activate"},
      {"check-in", Call::CheckIn, "/auth/heartbeat"},
      {"renewal", Call::Renewal, "/auth/renew"},
  };
  for (const Case &c : cases) {
    for (const bool forAnswered : {true, false}) {
      const std::string label = "retried " + c.name +
                                (forAnswered ? ", refusal for the answered attempt" : ", refusal for the first attempt");
      Session s(signer);
      auto issued = std::make_shared<std::vector<std::string>>();
      Access::SetNonceSource(*s.client, [issued]() {
        char nonce[40];
        std::snprintf(nonce, sizeof(nonce), "nonce-attempt-%04u", static_cast<unsigned>(issued->size() + 1));
        issued->push_back(nonce);
        return std::string(nonce);
      });

      // The server: sessions for the nonce each request carries, until
      // `armed`; then the requests to c.path get 429 and the refusal.
      struct Server {
        std::mutex mutex;
        bool armed = false;
        std::vector<std::string> refusedNonces; // of the attempts to c.path while armed
        std::string signedNonce;                // the nonce the refusal was signed for
      };
      auto server = std::make_shared<Server>();
      auto wire = s.wire;
      const std::string path = c.path;
      const bool renewal = c.call == Call::Renewal;
      const Signer *key = &signer;
      Access::SetTransport(*s.client, [=](const std::string &url, const std::string &body, long) {
        {
          std::lock_guard<std::mutex> guard(wire->mutex);
          wire->urls.push_back(url);
          wire->bodies.push_back(body);
        }
        const std::string nonce = NonceOf(body);
        std::lock_guard<std::mutex> guard(server->mutex);
        if (server->armed && EndsWith(url, path)) {
          server->refusedNonces.push_back(nonce);
          if (server->refusedNonces.size() == 1) {
            return Http(429, "{\"status\":\"failed\",\"error\":\"rate_limited\"}");
          }
          Refusal refusal;
          server->signedNonce = forAnswered ? nonce : server->refusedNonces.front();
          refusal.nonce = Quoted(server->signedNonce);
          return key->Refuse(refusal.Json());
        }
        if (server->armed && renewal && EndsWith(url, "/auth/heartbeat")) {
          return Failed(401, "session_expired"); // leads to the renewal
        }
        return key->Respond("{\"sessionToken\":\"session.login.token\",\"timestamp\":\"2026-12-01T00:00:00.000Z\","
                            "\"expiresIn\":1900000000,\"nonce\":\"" + nonce + "\"" +
                            Bound(Quoted(kHwid), Quoted(kLicenseKey)) + "}");
      });
      const auto arm = [&server]() {
        std::lock_guard<std::mutex> guard(server->mutex);
        server->armed = true;
      };

      const bool background = c.call == Call::CheckIn || c.call == Call::Renewal;
      std::string code;
      std::string what;
      std::string message;
      bool fatal = false;
      if (background) {
        Check(s.client->Login(kLicenseKey), label + ": login succeeds");
        arm();
        const bool keptRunning = Access::Tick(*s.client);
        Check(keptRunning == !forAnswered, label + (forAnswered ? ": the checks stop" : ": the checks keep running"));
        Check(s.failures->size() == 1, label + ": reported once (got " + std::to_string(s.failures->size()) + ")");
        if (!s.failures->empty()) {
          const Failure &failure = s.failures->back();
          Check(failure.reason == "heartbeat_failed", label + ": heartbeat_failed (got " + failure.reason + ")");
          code = failure.code;
          what = failure.what;
          message = failure.killSwitchMessage;
          fatal = failure.fatal;
        }
        if (forAnswered) {
          Check(!s.client->IsAuthenticated() && Access::SessionToken(*s.client).empty(), label + ": the session is over");
        } else {
          Check(s.client->IsAuthenticated() && Access::SessionToken(*s.client) == "session.login.token",
                label + ": the session and its token are unchanged");
        }
      } else if (c.call == Call::Validate) {
        arm();
        const authforge::ValidateLicenseResult validated = s.client->ValidateLicense(kLicenseKey);
        Check(!validated.valid, label + ": not valid");
        code = validated.errorCode;
        what = validated.errorMessage;
        message = validated.killSwitchMessage;
        fatal = !authforge::IsTransientErrorCode(validated.errorCode);
      } else if (c.call == Call::Login) {
        arm();
        Check(!s.client->Login(kLicenseKey), label + ": fails");
        Check(!s.client->IsAuthenticated(), label + ": no session");
        Check(s.failures->size() == 1, label + ": reported once (got " + std::to_string(s.failures->size()) + ")");
        if (!s.failures->empty()) {
          const Failure &failure = s.failures->back();
          Check(failure.reason == "login_failed", label + ": login_failed (got " + failure.reason + ")");
          code = failure.code;
          what = failure.what;
          message = failure.killSwitchMessage;
          fatal = failure.fatal;
        }
      } else {
        arm();
        try {
          s.client->ActivateOffline(kLicenseKey);
          Check(false, label + ": ActivateOffline must throw");
        } catch (const AuthForgeError &error) {
          code = error.code();
          what = error.what();
          message = error.killSwitchMessage();
          fatal = error.isFatal();
        }
        Check(!s.client->IsAuthenticated(), label + ": no session");
      }

      // The request was sent twice, each time with a nonce of its own, and
      // the refusal was signed for the one this case names.
      std::vector<std::string> refusedNonces;
      std::string signedNonce;
      {
        std::lock_guard<std::mutex> guard(server->mutex);
        refusedNonces = server->refusedNonces;
        signedNonce = server->signedNonce;
      }
      Check(refusedNonces.size() == 2, label + ": two attempts (got " + std::to_string(refusedNonces.size()) + ")");
      if (refusedNonces.size() == 2) {
        Check(!refusedNonces[0].empty() && !refusedNonces[1].empty() && refusedNonces[0] != refusedNonces[1],
              label + ": each attempt has a nonce of its own (got " + refusedNonces[0] + ", " + refusedNonces[1] + ")");
        Check(signedNonce == (forAnswered ? refusedNonces[1] : refusedNonces[0]),
              label + ": the refusal names the nonce of the " + (forAnswered ? "second" : "first") + " attempt");
      }

      if (forAnswered) {
        Check(code == "kill_switch" && fatal, label + ": kill_switch, definitive (got " + code + ", \"" + what + "\")");
        Check(message == kWithdrawn && what == shown, label + ": with the message (got \"" + what + "\")");
      } else {
        Check(code == "unexpected_response" && !fatal,
              label + ": unexpected_response, transient (got " + code + ", \"" + what + "\")");
        Check(what == notThisRequest, label + ": what() (got \"" + what + "\")");
        Check(message.empty(), label + ": no kill switch message");
      }
    }
  }
}

// A failed answer whose signed part does not pass the check is
// unexpected_response whatever the unsigned code beside it says, also when
// that code is one the server does not sign (revoked). The server sends a
// signed part only with the two signed refusals, so such an answer was
// changed on the way, or this client does not hold the key it was signed
// with; either way it is no verdict on the license.
void TestFailedSignedPartBesideAnUnsignedVerdict(const Signer &signer) {
  const Signer other;
  const std::string bound = Bound(Quoted(kHwid), Quoted(kLicenseKey));
  const Response reply = other.Refuse(Refusal().Json(), 403, "revoked");
  ExpectNoSession("unsigned revoked beside a signed part of another key", signer, reply, "unexpected_response");

  Session s(signer);
  ExpectRejectedRefusal("unsigned revoked beside a signed part of another key, reader", s, reply, kDoesNotVerify);
  s.Reply(signer.Respond(Payload("session.login.token", bound)));
  Check(s.client->Login(kLicenseKey), "unsigned revoked beside a signed part of another key: login succeeds");
  s.Reply(reply);
  Check(Access::Tick(*s.client), "unsigned revoked beside a signed part of another key: the checks keep running");
  Check(s.failures->size() == 1 && s.failures->back().reason == "heartbeat_failed" &&
            s.failures->back().code == "unexpected_response" && !s.failures->back().fatal &&
            s.failures->back().what == std::string("unexpected_response: ") + kDoesNotVerify,
        "unsigned revoked beside a signed part of another key: the transient unexpected_response, not revoked");
  Check(s.client->IsAuthenticated() && Access::SessionToken(*s.client) == "session.login.token",
        "unsigned revoked beside a signed part of another key: the session and its token are unchanged");

  // The limit, as before: without any signed part the unsigned revoked is
  // the verdict it always was.
  s.Reply(Failed(403, "revoked"));
  Check(!Access::Tick(*s.client), "unsigned revoked alone: the checks stop");
  Check(s.failures->size() == 2 && s.failures->back().code == "revoked" && s.failures->back().fatal &&
            !s.client->IsAuthenticated(),
        "unsigned revoked alone: revoked, definitive, the session is over");
}
} // namespace

int main() {
  if (sodium_init() < 0) {
    std::cerr << "sodium_init failed\n";
    return 2;
  }
  authforge::HeartbeatTestAccess::GiveFallbackAnAddress();
  const Signer signer;

  TestVariablesSurviveCheckIns(signer);
  TestUpdatesUntil(signer);
  TestValidateFieldsAreTheSignedMembers(signer);
  TestResponseBinding(signer);
  TestSignedLifetime(signer);
  TestSignedRefusalIsNeverASession(signer);
  TestReadSignedFailure(signer);
  TestForgedKillAnswerEndsNoSession(signer);
  TestKillSwitchIsReportedAndNeverExits(signer);
  TestValidateAndActivateOfflineReportTheKillSwitch(signer);
  TestSignedOutEndsTheSessionWithoutARenewal(signer);
  TestKillSwitchMessageIsOnlyTheSignedOne(signer);
  TestRefusedLoginLeavesTheEarlierSession(signer);
  TestSignedRefusalIsBoundToTheAnsweredAttempt(signer);
  TestFailedSignedPartBesideAnUnsignedVerdict(signer);
  TestSelfBanThrows(signer);
  TestBaseUrlRule(signer);

  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "signed response handling: all checks passed\n";
  return 0;
}
