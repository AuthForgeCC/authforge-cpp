// Conformance test for self-serve offline activation (ActivateOffline).
//
// Runs every case in self_serve_activation_vectors.json against a fake
// transport that answers with the case's response, with the local HWID set to
// config.hwid through the HWID override, and checks every `expect` field plus
// the request itself. Also covers: an existing file at `path` survives every
// failure, a client without an app secret sends the request without the
// appSecret key, the app_secret_required answer, write failures, and that the
// activation request carries the same HWID as Login. Built with
// -DAUTHFORGE_BUILD_TESTS=ON and run through ctest.
//
// Including the implementation file gives the test the SDK's private JSON
// reader for the vector fixture (see offline_vectors_test.cpp).
#include "../authforge_offline.cpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace authforge {

// Befriended by AuthForgeClient (see authforge_sdk.h).
struct SelfServeActivationTestAccess {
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
  static void SetExit(AuthForgeClient &client, std::function<void(int)> exit) { client.exit_ = std::move(exit); }
  static bool HeartbeatStarted(const AuthForgeClient &client) {
    std::lock_guard<std::mutex> guard(client.lock_);
    return client.heartbeatStarted_ || client.heartbeatThread_.joinable();
  }
};

} // namespace authforge

namespace {

namespace fs = std::filesystem;
using authforge::AuthForgeClient;
using authforge::AuthForgeError;
using authforge::JsonNode;
using authforge::JsonReader;
using Access = authforge::SelfServeActivationTestAccess;
using Response = Access::Response;

int g_failures = 0;

void Check(bool condition, const std::string &message) {
  if (!condition) {
    ++g_failures;
    std::cerr << "FAIL: " << message << "\n";
  }
}

std::string ReadFile(const fs::path &path) {
  std::ifstream in(path, std::ios::in | std::ios::binary);
  if (!in) {
    throw std::runtime_error("cannot open " + path.string());
  }
  std::ostringstream buffer;
  buffer << in.rdbuf();
  return buffer.str();
}

void WriteFile(const fs::path &path, const std::string &contents) {
  fs::create_directories(path.parent_path());
  std::ofstream out(path, std::ios::out | std::ios::binary | std::ios::trunc);
  out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
}

std::string Str(const JsonNode *node) {
  return node != nullptr && node->kind == JsonNode::Kind::String ? node->stringValue : std::string();
}

const JsonNode &Need(const JsonNode &parent, const std::string &key) {
  const JsonNode *node = parent.Get(key);
  if (node == nullptr) {
    throw std::runtime_error("vector field missing: " + key);
  }
  return *node;
}

bool IsHex32(const std::string &value) {
  return value.size() == 32 && std::all_of(value.begin(), value.end(), [](char c) {
           return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
         });
}

// True when `actualJson` is an object with exactly the string entries of
// `expected`.
bool SameStringMap(const JsonNode &expected, const std::optional<std::string> &actualJson) {
  if (!actualJson.has_value()) {
    return expected.object.empty();
  }
  JsonNode actual;
  try {
    actual = JsonReader(*actualJson).ParseDocument();
  } catch (...) {
    return false;
  }
  if (actual.kind != JsonNode::Kind::Object || actual.object.size() != expected.object.size()) {
    return false;
  }
  for (const auto &entry : expected.object) {
    const JsonNode *value = actual.Get(entry.first);
    if (value == nullptr || value->kind != entry.second.kind || value->raw != entry.second.raw) {
      return false;
    }
  }
  return true;
}

std::vector<std::string> ListDir(const fs::path &dir) {
  std::vector<std::string> names;
  std::error_code ec;
  if (!fs::exists(dir, ec)) {
    return names;
  }
  for (const auto &entry : fs::directory_iterator(dir)) {
    names.push_back(entry.path().filename().string());
  }
  std::sort(names.begin(), names.end());
  return names;
}

struct Config {
  std::string appId;
  std::string appSecret;
  std::string publicKey;
  std::string licenseKey;
  std::string hwid;
  std::string path;
  std::vector<std::string> bodyFields;
};

struct Request {
  std::string url;
  std::string body;
};

struct Harness {
  std::shared_ptr<std::vector<Request>> requests = std::make_shared<std::vector<Request>>();
  std::shared_ptr<std::vector<int>> sleeps = std::make_shared<std::vector<int>>();
  std::shared_ptr<std::vector<std::string>> failures = std::make_shared<std::vector<std::string>>();
  std::shared_ptr<std::vector<int>> exits = std::make_shared<std::vector<int>>();
  std::shared_ptr<std::vector<Response>> script = std::make_shared<std::vector<Response>>();
  std::unique_ptr<AuthForgeClient> client;

  Harness(const Config &config, const std::string &appSecret, const std::string &hwidOverride) {
    auto failures = this->failures;
    client = std::make_unique<AuthForgeClient>(
        config.appId,
        appSecret,
        config.publicKey,
        authforge::OnlineHeartbeat::Off,
        900,
        "http://127.0.0.1:9",
        [failures](const std::string &reason, const std::exception *) { failures->push_back(reason); },
        15,
        0,
        hwidOverride);
    auto requests = this->requests;
    auto script = this->script;
    Access::SetTransport(*client, [requests, script](const std::string &url, const std::string &body, long) {
      requests->push_back({url, body});
      if (script->empty()) {
        Response down;
        down.transportError = "no scripted response";
        return down;
      }
      const std::size_t index = (std::min)(requests->size(), script->size()) - 1;
      return script->at(index);
    });
    auto sleeps = this->sleeps;
    Access::SetSleep(*client, [sleeps](std::chrono::seconds delay) { sleeps->push_back(static_cast<int>(delay.count())); });
    auto exits = this->exits;
    Access::SetExit(*client, [exits](int code) { exits->push_back(code); });
  }
};

Response Http(long status, const std::string &body) {
  Response response;
  response.transportOk = true;
  response.status = status;
  response.body = body;
  return response;
}

// Asserts the request matches the vector contract: POST (the transport seam
// is the SDK's POST transport) to /auth/offline/activate with exactly the
// listed body fields.
void CheckRequest(const std::string &label, const Config &config, const Request &request, const std::string &clientHwid) {
  Check(request.url == "http://127.0.0.1:9/auth/offline/activate", label + ": request URL (got " + request.url + ")");
  JsonNode body;
  try {
    body = JsonReader(request.body).ParseDocument();
  } catch (...) {
    Check(false, label + ": request body is JSON (got " + request.body + ")");
    return;
  }
  Check(body.kind == JsonNode::Kind::Object, label + ": request body is an object");
  std::vector<std::string> keys;
  for (const auto &entry : body.object) {
    keys.push_back(entry.first);
    Check(entry.second.kind == JsonNode::Kind::String, label + ": body field " + entry.first + " is a string");
  }
  std::vector<std::string> want = config.bodyFields;
  std::sort(keys.begin(), keys.end());
  std::sort(want.begin(), want.end());
  Check(keys == want, label + ": body has exactly the vectors' bodyFields (got " + request.body + ")");
  // The vector client is given its HWID, so the report says "override".
  Check(Str(body.Get("hwidSource")) == "override", label + ": body hwidSource is override");
  Check(Str(body.Get("appId")) == config.appId, label + ": body appId");
  Check(Str(body.Get("appSecret")) == config.appSecret, label + ": body appSecret");
  Check(Str(body.Get("licenseKey")) == config.licenseKey, label + ": body licenseKey");
  Check(Str(body.Get("hwid")) == config.hwid, label + ": body hwid == config.hwid");
  Check(Str(body.Get("hwid")) == clientHwid, label + ": body hwid == GetHwid()");
  Check(IsHex32(Str(body.Get("nonce"))), label + ": body nonce is a fresh 32-hex nonce (got " + Str(body.Get("nonce")) + ")");
}

// The keys of a JSON request body in the order they were sent, joined with
// commas; "<not JSON>" for anything else.
std::string BodyKeys(const std::string &body) {
  try {
    const JsonNode node = JsonReader(body).ParseDocument();
    if (node.kind != JsonNode::Kind::Object) {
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

std::string BodyField(const std::string &body, const std::string &key) {
  try {
    return Str(JsonReader(body).ParseDocument().Get(key));
  } catch (...) {
    return "";
  }
}

void RunCase(const Config &config, const JsonNode &testCase, const fs::path &root, bool preexisting) {
  const std::string name = Str(testCase.Get("name"));
  const std::string label = name + (preexisting ? " (existing file)" : "");
  const JsonNode &response = Need(testCase, "response");
  const JsonNode &expect = Need(testCase, "expect");
  const std::string outcome = Str(expect.Get("outcome"));
  const bool writesFile = Need(expect, "writesFile").boolValue;

  const fs::path dir = root / (name + (preexisting ? "-existing" : "-fresh"));
  const fs::path target = dir / "nested" / "dir" / "license.authforge";
  const std::string oldContents = "OLD FILE CONTENTS\r\nkeep me\n";
  if (preexisting) {
    WriteFile(target, oldContents);
  }

  Harness h(config, config.appSecret, config.hwid);
  h.script->push_back(Http(static_cast<long>(Need(response, "status").numberValue), Need(response, "body").raw));

  std::optional<authforge::OfflineActivationResult> result;
  std::optional<AuthForgeError> error;
  std::string otherException;
  try {
    result = h.client->ActivateOffline(config.licenseKey, target.string());
  } catch (const AuthForgeError &exc) {
    error = exc;
  } catch (const std::exception &exc) {
    otherException = exc.what();
  }

  Check(otherException.empty(), label + ": no exception other than AuthForgeError (got " + otherException + ")");
  Check(h.exits->empty(), label + ": never exits");
  Check(h.failures->empty(), label + ": onFailure not called");
  Check(!Access::HeartbeatStarted(*h.client), label + ": no heartbeat");

  Check(!h.requests->empty(), label + ": request sent");
  for (std::size_t i = 0; i < h.requests->size(); ++i) {
    CheckRequest(label + " request " + std::to_string(i + 1), config, (*h.requests)[i], h.client->GetHwid());
  }

  if (outcome == "activated") {
    Check(result.has_value() && !error.has_value(),
          label + ": activates (got " + (error ? error->code() + " / " + error->what() : std::string("?")) + ")");
    const std::string fileWritten = Str(expect.Get("fileWritten"));
    Check(writesFile, label + ": vector says writesFile");
    std::string onDisk;
    try {
      onDisk = ReadFile(target);
    } catch (...) {
    }
    Check(onDisk == fileWritten, label + ": file written byte-for-byte");
    if (result) {
      Check(result->file == fileWritten, label + ": result.file == fileWritten");
      Check(result->replay == Need(expect, "replay").boolValue, label + ": replay");
      Check(result->fileName == Str(Need(response, "body").Get("fileName")), label + ": fileName");
      Check(result->jti == Str(Need(response, "body").Get("jti")), label + ": jti");
    }
    Check(ListDir(target.parent_path()) == std::vector<std::string>{"license.authforge"},
          label + ": no temp files left behind");
    Check(h.client->IsAuthenticated(), label + ": authenticated");
    Check(Str(expect.Get("sessionKind")) == "offline" && h.client->GetSessionKind() == authforge::SessionKind::Offline,
          label + ": session kind offline");
    Check(SameStringMap(Need(expect, "licenseVariables"), h.client->GetLicenseVariablesJson()),
          label + ": license variables");
    Check(SameStringMap(Need(expect, "appVariables"), h.client->GetAppVariablesJson()), label + ": app variables");
    const auto offline = h.client->GetOfflineLicense();
    Check(offline.has_value() && offline->licenseKey == config.licenseKey && offline->appId == config.appId &&
              !offline->expiresAt.has_value(),
          label + ": offline license accessor populated (lifetime)");
    Check(h.requests->size() == 1 && h.sleeps->empty(), label + ": one request, no retries");

    // The written file works with LoginFromFile on a client with no secret.
    // It makes no request; a closed local port keeps it that way whatever is
    // called on it.
    std::vector<std::string> offlineFailures;
    AuthForgeClient offlineClient(
        config.appId, "", config.publicKey, authforge::OnlineHeartbeat::Off, 900,
        "http://127.0.0.1:9",
        [&offlineFailures](const std::string &reason, const std::exception *) { offlineFailures.push_back(reason); },
        15, 0, config.hwid);
    Check(offlineClient.LoginFromFile(target.string()) && offlineFailures.empty(),
          label + ": written file passes LoginFromFile");
    return;
  }

  // Error outcome.
  Check(!writesFile, label + ": vector says no write");
  Check(!result.has_value() && error.has_value(), label + ": fails with AuthForgeError");
  if (error) {
    const std::string code = Str(expect.Get("errorCode"));
    const bool fatal = Need(expect, "fatal").boolValue;
    Check(error->code() == code, label + ": code " + code + " (got " + error->code() + ")");
    Check(error->isFatal() == fatal, label + ": isFatal " + (fatal ? "true" : "false"));
    Check(error->isTransient() == !fatal, label + ": isTransient " + (fatal ? "false" : "true"));
    Check(authforge::IsTransientErrorCode(code) == !fatal, label + ": IsTransientErrorCode");
    const std::string detail = Str(expect.Get("detail"));
    const std::string what = error->what();
    if (!detail.empty()) {
      Check(what.find(detail) != std::string::npos, label + ": message carries " + detail + " (got " + what + ")");
    }
    if (code != "offline_file_rejected" && code != "unexpected_response") {
      Check(what == code, label + ": what() == code for server codes (got " + what + ")");
    }
    if (code == "rate_limited") {
      Check(h.requests->size() == 3, label + ": rate_limited retried like Login (3 attempts)");
      Check(*h.sleeps == std::vector<int>({2, 5}), label + ": retry delays 2s, 5s");
      std::vector<std::string> nonces;
      for (const auto &request : *h.requests) {
        nonces.push_back(BodyField(request.body, "nonce"));
      }
      std::sort(nonces.begin(), nonces.end());
      Check(std::unique(nonces.begin(), nonces.end()) == nonces.end(), label + ": fresh nonce per retry");
    } else {
      Check(h.requests->size() == 1 && h.sleeps->empty(), label + ": one request, no retries");
    }
  }
  if (preexisting) {
    std::string onDisk;
    try {
      onDisk = ReadFile(target);
    } catch (...) {
    }
    Check(onDisk == oldContents, label + ": existing file untouched");
    Check(ListDir(target.parent_path()) == std::vector<std::string>{"license.authforge"},
          label + ": no temp files left behind");
  } else {
    Check(!fs::exists(target), label + ": file not created");
    Check(ListDir(target.parent_path()).empty(), label + ": nothing written");
  }
  Check(!h.client->IsAuthenticated(), label + ": not authenticated");
  Check(h.client->GetSessionKind() == authforge::SessionKind::None, label + ": session kind none");
  Check(!h.client->GetOfflineLicense().has_value(), label + ": no offline license");
  Check(!h.client->GetLicenseVariablesJson().has_value(), label + ": no variables");
}

fs::path MakeTempRoot() {
  std::random_device rd;
  std::ostringstream name;
  name << "authforge-ssa-test-" << std::hex << rd() << rd();
  const fs::path root = fs::temp_directory_path() / name.str();
  fs::create_directories(root);
  return root;
}

} // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    std::cerr << "usage: self_serve_activation_test <self_serve_activation_vectors.json>\n";
    return 2;
  }
  authforge::SelfServeActivationTestAccess::GiveFallbackAnAddress();
  const std::string json = ReadFile(argv[1]);
  const JsonNode root = JsonReader(json).ParseDocument();
  Check(Str(root.Get("format")) == "authforge-self-serve-activation", "vector format");

  const JsonNode &configNode = Need(root, "config");
  const JsonNode &requestNode = Need(root, "request");
  Config config;
  config.appId = Str(configNode.Get("appId"));
  config.appSecret = Str(configNode.Get("appSecret"));
  config.publicKey = Str(configNode.Get("publicKey"));
  config.licenseKey = Str(configNode.Get("licenseKey"));
  config.hwid = Str(configNode.Get("hwid"));
  Check(Str(requestNode.Get("method")) == "POST", "vector request method is POST");
  Check(Str(requestNode.Get("path")) == "/auth/offline/activate", "vector request path");
  for (const auto &field : Need(requestNode, "bodyFields").array) {
    config.bodyFields.push_back(field.stringValue);
  }

  const fs::path tempRoot = MakeTempRoot();

  // 1. Every vector case, with and without an existing file at path.
  const JsonNode &cases = Need(root, "cases");
  Check(!cases.array.empty(), "vector cases present");
  for (const auto &testCase : cases.array) {
    RunCase(config, testCase, tempRoot, false);
    RunCase(config, testCase, tempRoot, true);
  }

  const JsonNode *activated = nullptr;
  for (const auto &testCase : cases.array) {
    if (Str(testCase.Get("name")) == "activated_new_machine") {
      activated = &testCase;
    }
  }
  Check(activated != nullptr, "activated_new_machine case present");
  const std::string successBody = activated != nullptr ? Need(Need(*activated, "response"), "body").raw : "";
  const std::string successFile = activated != nullptr ? Str(Need(*activated, "expect").Get("fileWritten")) : "";

  // 2. No app secret: the request is sent without an appSecret key, and an
  // app that does not require its secret activates the machine as usual.
  {
    Harness h(config, "", config.hwid);
    h.script->push_back(Http(201, successBody));
    const fs::path target = tempRoot / "no-secret" / "license.authforge";
    std::string failure;
    try {
      const auto result = h.client->ActivateOffline(config.licenseKey, target.string());
      Check(result.file == successFile, "no app secret: result.file is the verified file");
    } catch (const std::exception &exc) {
      failure = exc.what();
    }
    Check(failure.empty(), "no app secret: activates (got " + failure + ")");
    Check(h.requests->size() == 1 && h.sleeps->empty(), "no app secret: one request, no retries");
    if (!h.requests->empty()) {
      const Request &request = h.requests->front();
      Check(request.url == "http://127.0.0.1:9/auth/offline/activate", "no app secret: request URL (got " + request.url + ")");
      Check(BodyKeys(request.body) == "appId,licenseKey,hwid,nonce,hwidSource",
            "no app secret: body is appId, licenseKey, hwid, nonce, hwidSource (got " + request.body + ")");
      Check(request.body.find("appSecret") == std::string::npos, "no app secret: the body does not mention appSecret");
      Check(BodyField(request.body, "appId") == config.appId && BodyField(request.body, "licenseKey") == config.licenseKey &&
                BodyField(request.body, "hwid") == config.hwid && IsHex32(BodyField(request.body, "nonce")),
            "no app secret: the other fields are as with a secret");
    }
    std::string onDisk;
    try {
      onDisk = ReadFile(target);
    } catch (...) {
    }
    Check(onDisk == successFile, "no app secret: file written byte-for-byte");
    Check(h.client->IsAuthenticated() && h.client->GetSessionKind() == authforge::SessionKind::Offline,
          "no app secret: offline session");
    Check(h.exits->empty() && h.failures->empty(), "no app secret: no exit, no onFailure");
  }

  // 2b. With an app secret the body is what it always was, in this order.
  {
    Harness h(config, config.appSecret, config.hwid);
    h.script->push_back(Http(201, successBody));
    try {
      h.client->ActivateOffline(config.licenseKey);
    } catch (const std::exception &exc) {
      Check(false, std::string("with an app secret: activates (got ") + exc.what() + ")");
    }
    Check(h.requests->size() == 1 &&
              BodyKeys(h.requests->front().body) == "appId,appSecret,licenseKey,hwid,nonce,hwidSource",
          "with an app secret: body is appId, appSecret, licenseKey, hwid, nonce, hwidSource (got " +
              (h.requests->empty() ? std::string() : h.requests->front().body) + ")");
    Check(!h.requests->empty() && BodyField(h.requests->front().body, "appSecret") == config.appSecret,
          "with an app secret: the secret is sent");
  }

  // 2c. An app that requires its app secret answers app_secret_required:
  // definitive, not retried, nothing written, and what() says what to change.
  for (const bool preexisting : {false, true}) {
    const std::string label = preexisting ? "app_secret_required (existing file)" : "app_secret_required";
    const std::string message =
        "app_secret_required: this app requires its app secret and the request sent none. Give the client the app "
        "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";
    Harness h(config, "", config.hwid);
    h.script->push_back(Http(401, "{\"status\":\"failed\",\"error\":\"app_secret_required\"}"));
    const fs::path target =
        tempRoot / (preexisting ? "secret-required-existing" : "secret-required") / "license.authforge";
    const std::string oldContents = "OLD FILE CONTENTS\r\nkeep me\n";
    if (preexisting) {
      WriteFile(target, oldContents);
    }
    std::string code;
    std::string what;
    bool fatal = false;
    try {
      h.client->ActivateOffline(config.licenseKey, target.string());
    } catch (const AuthForgeError &exc) {
      code = exc.code();
      what = exc.what();
      fatal = exc.isFatal();
    } catch (...) {
      code = "other";
    }
    Check(code == "app_secret_required" && fatal, label + ": AuthForgeError(app_secret_required), definitive (got " + code + ")");
    Check(what == message, label + ": what() says what to change (got " + what + ")");
    Check(h.requests->size() == 1 && h.sleeps->empty(), label + ": one request, not retried");
    Check(!h.requests->empty() && BodyKeys(h.requests->front().body) == "appId,licenseKey,hwid,nonce,hwidSource",
          label + ": the request had no appSecret key");
    if (preexisting) {
      std::string onDisk;
      try {
        onDisk = ReadFile(target);
      } catch (...) {
      }
      Check(onDisk == oldContents, label + ": existing file untouched");
    } else {
      Check(!fs::exists(target.parent_path()), label + ": nothing written");
    }
    Check(!h.client->IsAuthenticated() && h.client->GetSessionKind() == authforge::SessionKind::None,
          label + ": not authenticated");
    Check(h.exits->empty() && h.failures->empty() && !h.client->GetLastFailure().has_value(),
          label + ": no exit, no onFailure");
  }

  // 2d. The license key is still checked first on a client without a secret.
  {
    Harness h(config, "", config.hwid);
    h.script->push_back(Http(201, successBody));
    std::string thrown;
    try {
      h.client->ActivateOffline("", "");
    } catch (const std::invalid_argument &exc) {
      thrown = exc.what();
    } catch (...) {
    }
    Check(thrown == "license_key must be a non-empty string" && h.requests->empty(),
          "no app secret, empty license key: std::invalid_argument for the key, no request");
  }

  // 3. Empty license key: fails fast, no request.
  {
    Harness h(config, config.appSecret, config.hwid);
    h.script->push_back(Http(201, successBody));
    bool threw = false;
    try {
      h.client->ActivateOffline("", "");
    } catch (const std::invalid_argument &) {
      threw = true;
    } catch (...) {
    }
    Check(threw && h.requests->empty(), "empty license key: std::invalid_argument, no request");
  }

  // 4. No path: nothing written, still authenticated, file returned.
  {
    Harness h(config, config.appSecret, config.hwid);
    h.script->push_back(Http(201, successBody));
    const fs::path cwdBefore = fs::current_path();
    const auto before = ListDir(cwdBefore);
    try {
      const auto result = h.client->ActivateOffline(config.licenseKey);
      Check(result.file == successFile, "no path: result.file is the verified file");
    } catch (const std::exception &exc) {
      Check(false, std::string("no path: activates (got ") + exc.what() + ")");
    }
    Check(ListDir(cwdBefore) == before, "no path: nothing written to the working directory");
    Check(h.client->IsAuthenticated() && h.client->GetSessionKind() == authforge::SessionKind::Offline,
          "no path: offline session");
  }

  // 5. Write failure (the parent "directory" is a regular file): file_write_failed,
  // not authenticated.
  {
    Harness h(config, config.appSecret, config.hwid);
    h.script->push_back(Http(201, successBody));
    const fs::path blocker = tempRoot / "write-failure" / "blocker";
    WriteFile(blocker, "not a directory");
    std::string code;
    try {
      h.client->ActivateOffline(config.licenseKey, (blocker / "license.authforge").string());
    } catch (const AuthForgeError &exc) {
      code = exc.code();
    } catch (...) {
      code = "other";
    }
    Check(code == "file_write_failed", "write failure: file_write_failed (got " + code + ")");
    Check(ReadFile(blocker) == "not a directory", "write failure: blocker untouched");
    Check(!h.client->IsAuthenticated(), "write failure: not authenticated");
  }

  // 6. The same client can activate after a refusal.
  {
    Harness h(config, config.appSecret, config.hwid);
    h.script->push_back(Http(403, "{\"status\":\"failed\",\"error\":\"offline_activation_disabled\"}"));
    try {
      h.client->ActivateOffline(config.licenseKey);
    } catch (const AuthForgeError &) {
    }
    Check(!h.client->IsAuthenticated(), "retry: unauthenticated after refusal");
    h.requests->clear();
    h.script->clear();
    h.script->push_back(Http(200, successBody));
    try {
      h.client->ActivateOffline(config.licenseKey);
    } catch (...) {
    }
    Check(h.client->IsAuthenticated(), "retry: authenticated after a later success");
  }

  // 7. Malformed failure bodies are unexpected_response (transient).
  {
    Harness h(config, config.appSecret, config.hwid);
    h.script->push_back(Http(502, "{\"message\":\"Bad Gateway\"}"));
    std::string code;
    bool transient = false;
    try {
      h.client->ActivateOffline(config.licenseKey);
    } catch (const AuthForgeError &exc) {
      code = exc.code();
      transient = exc.isTransient();
    }
    Check(code == "unexpected_response" && transient, "JSON body without status: unexpected_response (got " + code + ")");
  }

  // 7b. A rate_limited answer that says which limit was hit: the message says
  // so, and the code, the class and the retries stay those of the bare code
  // (the error_rate_limited vector). The API gateway's own 429, which has no
  // error code, stays unexpected_response.
  {
    struct RateLimitCase {
      std::string label;
      std::string body;
      std::string code;
      std::string what;
    };
    const std::vector<RateLimitCase> rateLimitCases = {
        {"explained rate limit",
         "{\"status\":\"failed\",\"error\":\"rate_limited\",\"limit\":\"ip\",\"limitPerMinute\":30,\"retryAfter\":60}",
         "rate_limited",
         "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 60 seconds"},
        {"rate limit with unusable fields",
         "{\"status\":\"failed\",\"error\":\"rate_limited\",\"limit\":\"galaxy\",\"limitPerMinute\":\"30\","
         "\"retryAfter\":61}",
         "rate_limited", "rate_limited"},
        {"gateway 429", "{\"message\":\"Too Many Requests\"}", "unexpected_response",
         "unexpected_response: status=<missing> error=<missing>"},
    };
    for (const RateLimitCase &c : rateLimitCases) {
      Harness h(config, config.appSecret, config.hwid);
      h.script->push_back(Http(429, c.body));
      const fs::path target = tempRoot / "rate-limit" / "license.authforge";
      std::string code;
      std::string what;
      bool transient = false;
      try {
        h.client->ActivateOffline(config.licenseKey, target.string());
      } catch (const AuthForgeError &exc) {
        code = exc.code();
        what = exc.what();
        transient = exc.isTransient();
      } catch (...) {
        code = "other";
      }
      Check(code == c.code && transient, c.label + ": " + c.code + ", transient (got " + code + ")");
      Check(what == c.what, c.label + ": what() (got " + what + ")");
      Check(h.requests->size() == 3 && *h.sleeps == std::vector<int>({2, 5}),
            c.label + ": three attempts, waits 2 s and 5 s");
      Check(!fs::exists(target) && !h.client->IsAuthenticated(), c.label + ": nothing written, not authenticated");
      Check(h.failures->empty() && h.exits->empty(), c.label + ": no onFailure, no exit");
    }
  }

  // 8. The activation request carries exactly the HWID Login sends, both with
  // the HWID override and with the computed machine fingerprint.
  for (const bool useOverride : {true, false}) {
    const std::string label = useOverride ? "hwid parity (override)" : "hwid parity (computed)";
    Harness h(config, config.appSecret, useOverride ? config.hwid : "");
    h.script->push_back(Http(401, "{\"status\":\"failed\",\"error\":\"invalid_key\"}"));
    Check(!h.client->Login(config.licenseKey), label + ": login refused by the fake server");
    std::string activateCode;
    try {
      h.client->ActivateOffline(config.licenseKey);
    } catch (const AuthForgeError &exc) {
      activateCode = exc.code();
    }
    Check(activateCode == "invalid_key", label + ": activation refused by the fake server");
    Check(h.requests->size() == 2, label + ": two requests");
    if (h.requests->size() == 2) {
      const std::string loginHwid = BodyField((*h.requests)[0].body, "hwid");
      const std::string activateHwid = BodyField((*h.requests)[1].body, "hwid");
      Check((*h.requests)[0].url == "http://127.0.0.1:9/auth/validate", label + ": first request is login");
      Check(!loginHwid.empty() && loginHwid == activateHwid && activateHwid == h.client->GetHwid(),
            label + ": activation hwid == login hwid == GetHwid()");
    }
    Check(h.exits->empty(), label + ": no exit (onFailure set)");
  }

  // 9. Classification of the new codes.
  for (const char *code : {"offline_activation_disabled", "offline_activation_requires_perpetual",
                           "offline_activation_requires_seats", "offline_activation_limit_reached",
                           "offline_file_rejected", "app_secret_required"}) {
    Check(!authforge::IsTransientErrorCode(code), std::string(code) + " is definitive");
  }
  for (const char *code : {"unexpected_response", "file_write_failed", "no_credits", "rate_limited", "invalid_key"}) {
    Check(authforge::IsTransientErrorCode(code), std::string(code) + " is transient");
  }

  std::error_code ec;
  fs::remove_all(tempRoot, ec);

  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "self-serve activation vectors: " << cases.array.size() << " cases, all checks passed\n";
  return 0;
}
