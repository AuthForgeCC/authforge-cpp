// The messages of the app's owner and the minimum version.
//
// Runs every case of app_messages_vectors.json (made in the platform
// repository, copied unmodified into every SDK repo) and the SDK's own rules:
// a show-once message is delivered once across restarts, any other once per
// client; a file the SDK did not write is never overwritten; nothing is ever
// blocked. The transport and the clocks are fake and the background thread is
// off. Built with -DAUTHFORGE_BUILD_TESTS=ON and run through ctest.
//
// Includes the implementation file for the private JSON reader, like the
// other vector tests.
#include "../authforge_offline.cpp"

#include <array>
#include <atomic>
#include <clocale>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace authforge {

// Befriended by AuthForgeClient (see authforge_sdk.h). Each test executable
// defines its own copy; they are never linked together.
struct HeartbeatTestAccess {
  using Response = AuthForgeClient::HttpResponse;

  static void Prepare(AuthForgeClient &client, std::function<Response(const std::string &)> answer,
                      const std::string &nonce, std::shared_ptr<std::atomic<long long>> wall,
                      std::shared_ptr<std::atomic<long long>> mono) {
    client.transport_ = [answer](const std::string &url, const std::string &, long) {
      return answer(url.substr(url.find("/auth/")));
    };
    client.nonce_ = [nonce]() { return nonce; };
    client.wallClock_ = [wall]() { return wall->load(); };
    client.monoClock_ = [mono]() { return mono->load(); };
    client.heartbeatTimerEnabled_ = false;
  }
  static bool Tick(AuthForgeClient &client) { return client.HeartbeatTick(); }
};

} // namespace authforge

namespace {

namespace fs = std::filesystem;
using authforge::AppMessage;
using authforge::AuthForgeClient;
using authforge::JsonNode;
using authforge::UpdateCheck;
using Access = authforge::HeartbeatTestAccess;

int g_failures = 0;

void Check(bool condition, const std::string &message) {
  if (!condition) {
    ++g_failures;
    std::cerr << "FAIL: " << message << "\n";
  }
}

void CheckText(const std::string &actual, const std::string &expected, const std::string &message) {
  Check(actual == expected, message + ": expected " + expected + ", got " + actual);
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

void WriteFile(const fs::path &path, const std::string &content) {
  fs::create_directories(path.parent_path());
  std::ofstream(path, std::ios::out | std::ios::binary | std::ios::trunc) << content;
}

const JsonNode &Member(const JsonNode &node, const std::string &key) {
  const JsonNode *member = node.Get(key);
  if (member == nullptr) {
    throw std::runtime_error("vectors: missing " + key);
  }
  return *member;
}

std::string Str(const JsonNode &node, const std::string &key) { return Member(node, key).stringValue; }

long long Seconds(const std::string &iso) { return *authforge::ParseIso8601Ms(iso) / 1000; }

std::string Base64(const unsigned char *data, std::size_t size) {
  std::string out(sodium_base64_encoded_len(size, sodium_base64_VARIANT_ORIGINAL), '\0');
  sodium_bin2base64(out.data(), out.size(), data, size, sodium_base64_VARIANT_ORIGINAL);
  out.pop_back(); // the encoded length counts the terminating NUL
  return out;
}

Access::Response Http(long status, const std::string &body) {
  Access::Response response;
  response.transportOk = true;
  response.status = status;
  response.body = body;
  return response;
}

// std::cerr collected while it lives.
class Stderr {
public:
  Stderr() : previous_(std::cerr.rdbuf(text_.rdbuf())) {}
  ~Stderr() { std::cerr.rdbuf(previous_); }
  Stderr(const Stderr &) = delete;
  Stderr &operator=(const Stderr &) = delete;
  std::string Text() const { return text_.str(); }

private:
  std::ostringstream text_;
  std::streambuf *previous_;
};

constexpr const char *kLicenseKey = "AF-MSGS-0000-0001";
constexpr const char *kNonce = "0123456789abcdeffedcba9876543210";
constexpr const char *kIssuedAt = "2030-03-17T17:46:40.000Z";
constexpr const char *kLaterIssuedAt = "2030-03-17T18:46:41.000Z"; // one hour and a second later
constexpr const char *kOnce = R"({"id":"msg_1","title":"Once","body":"b","severity":"warning","showOnce":true})";
constexpr const char *kEach = R"({"id":"msg_2","title":"Each start","body":"","severity":"info"})";

// The app as its owner sees it: what the server signs into each answer, and
// Start(), which makes a client as a start of the app does.
struct App {
  std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> publicKey{};
  std::array<unsigned char, crypto_sign_SECRETKEYBYTES> secretKey{};
  std::shared_ptr<std::atomic<long long>> wall = std::make_shared<std::atomic<long long>>(Seconds(kIssuedAt));
  std::shared_ptr<std::atomic<long long>> mono = std::make_shared<std::atomic<long long>>(1000);
  std::string issuedAt = kIssuedAt;
  bool sessionExpired = false;
  std::string fields; // extra members of the signed payload, each after a comma
  std::vector<std::string> paths;
  std::vector<std::string> received;
  std::optional<std::string> statePath = ""; // "" for no file, std::nullopt for the default one
  int requests = 0;

  App() {
    const std::array<unsigned char, crypto_sign_SEEDBYTES> seed{7};
    crypto_sign_seed_keypair(publicKey.data(), secretKey.data(), seed.data());
  }

  void Send(const std::vector<std::string> &messages) {
    fields.clear();
    for (const std::string &message : messages) {
      fields += (fields.empty() ? ",\"appMessages\":[" : ",") + message;
    }
    fields += fields.empty() ? "" : "]";
  }

  Access::Response Answer(const std::string &path) {
    paths.push_back(path);
    if (path == "/auth/heartbeat" && sessionExpired) {
      return Http(401, R"({"status":"failed","error":"session_expired"})");
    }
    const std::string payload = "{\"sessionToken\":\"token-" + std::to_string(++requests) + "\",\"timestamp\":\"" +
                                issuedAt + "\",\"expiresIn\":" + std::to_string(Seconds(issuedAt) + 3600) +
                                ",\"nonce\":\"" + kNonce + "\",\"hwid\":\"hwid-test\",\"licenseKey\":\"" + kLicenseKey +
                                "\"" + fields + "}";
    const std::string encoded = Base64(reinterpret_cast<const unsigned char *>(payload.data()), payload.size());
    std::array<unsigned char, crypto_sign_BYTES> signature{};
    crypto_sign_detached(signature.data(), nullptr, reinterpret_cast<const unsigned char *>(encoded.data()),
                         encoded.size(), secretKey.data());
    return Http(200, "{\"status\":\"ok\",\"payload\":\"" + encoded + "\",\"signature\":\"" +
                         Base64(signature.data(), signature.size()) + "\"}");
  }

  std::unique_ptr<AuthForgeClient> Start(std::function<void(const AppMessage &)> onMessage = nullptr) {
    auto client = std::make_unique<AuthForgeClient>(
        "app-test", "", Base64(publicKey.data(), publicKey.size()), authforge::OnlineHeartbeat::On, 900,
        "http://127.0.0.1:9", [](const std::string &reason, const std::exception *) {
          Check(false, "onFailure was called: " + reason);
        }, 15, 0, "hwid-test");
    Access::Prepare(*client, [this](const std::string &path) { return Answer(path); }, kNonce, wall, mono);
    client->SetOnMessage(onMessage ? std::move(onMessage)
                                   : [this](const AppMessage &message) { received.push_back(message.id); });
    if (statePath.has_value()) {
      client->SetMessageStatePath(*statePath);
    }
    return client;
  }

  std::unique_ptr<AuthForgeClient> Login(std::function<void(const AppMessage &)> onMessage = nullptr) {
    auto client = Start(std::move(onMessage));
    Check(client->Login(kLicenseKey), "login");
    return client;
  }
};

std::string Join(const std::vector<std::string> &values) {
  std::string out;
  for (const std::string &value : values) {
    out += (out.empty() ? "" : " ") + value;
  }
  return out;
}

std::string Ids(const std::vector<AppMessage> &messages) {
  std::vector<std::string> ids;
  for (const AppMessage &message : messages) {
    ids.push_back(message.id);
  }
  return Join(ids);
}

// One line per message with every field, for a comparison with the vectors.
std::string Describe(const std::string &id, const std::string &title, const std::string &body,
                     const std::string &severity, const std::string &link, bool showOnce, const std::string &endsAt) {
  return id + "|" + title + "|" + body + "|" + severity + "|" + link + "|" + (showOnce ? "once" : "") + "|" + endsAt +
         "\n";
}

std::string Describe(const std::vector<AppMessage> &messages) {
  std::string out;
  for (const AppMessage &m : messages) {
    out += Describe(m.id, m.title, m.body, m.severity, m.link.value_or(""), m.showOnce, m.endsAt.value_or(""));
  }
  return out;
}

const JsonNode &Case(const JsonNode &vectors, const std::string &id) {
  for (const JsonNode &node : Member(vectors, "cases").array) {
    if (Str(node, "id") == id) {
      return node;
    }
  }
  throw std::runtime_error("vectors: no case " + id);
}

// A client of the vectors' app whose requests are answered with `answers`.
std::unique_ptr<AuthForgeClient> VectorClient(const JsonNode &vectors, std::vector<std::string> answers,
                                              std::shared_ptr<std::atomic<long long>> wall) {
  auto client = std::make_unique<AuthForgeClient>("test-app", "", Str(vectors, "publicKey"),
                                                  authforge::OnlineHeartbeat::On, 900, "http://127.0.0.1:9",
                                                  [](const std::string &, const std::exception *) {}, 15, 0, "testhwid");
  auto next = std::make_shared<std::size_t>(0);
  Access::Prepare(
      *client, [answers, next](const std::string &) { return Http(200, answers.at((*next)++)); }, kNonce, wall,
      std::make_shared<std::atomic<long long>>(1000));
  client->SetMessageStatePath("");
  return client;
}

void VectorCases(const JsonNode &vectors) {
  Check(Member(vectors, "cases").array.size() == 10, "10 vector cases");
  const JsonNode &login = Case(vectors, "validate_with_messages_and_versions");
  for (const JsonNode &c : Member(vectors, "cases").array) {
    const std::string id = Str(c, "id");
    const std::string surface = Str(c, "surface");
    const bool shouldVerify = Member(c, "shouldVerify").boolValue;
    auto wall = std::make_shared<std::atomic<long long>>(Seconds(Str(vectors, "serverNow")));
    std::vector<std::string> answers;
    if (surface == "check-in") {
      answers.push_back(Member(login, "response").raw);
    }
    if (surface != "offline-file") {
      answers.push_back(Member(c, "response").raw);
    }
    auto client = VectorClient(vectors, answers, wall);
    std::vector<std::string> received;
    client->SetOnMessage([&received](const AppMessage &m) { received.push_back(m.id); });
    if (surface == "offline-file") {
      Check(client->LoginFromFile(Str(c, "file")), id + ": offline login");
      auto second = VectorClient(vectors, {R"({"status":"success","file":)" + Member(c, "file").raw + "}"}, wall);
      std::vector<std::string> activated;
      second->SetOnMessage([&activated](const AppMessage &m) { activated.push_back(m.id); });
      second->ActivateOffline("TEST-KEY0-0000-0001");
      CheckText(Join(activated), Join(received), id + ": delivered by the activation");
    } else if (surface == "check-in") {
      Check(client->Login("TEST-KEY0-0000-0001"), id + ": login");
      Check(client->GetAppMessages().size() == 2, id + ": two messages after the login");
      Check(Access::Tick(*client) && client->IsAuthenticated(), id + ": check-in");
    } else {
      Check(client->Login("TEST-KEY0-0000-0001") == shouldVerify, id + ": login result");
    }
    if (!shouldVerify) {
      Check(client->GetAppMessages().empty() && received.empty() && !client->GetMinAppVersion().has_value(),
            id + ": nothing is reported from an answer that does not verify");
      continue;
    }
    if (c.Get("clientNow") != nullptr) {
      *wall = Seconds(Str(c, "clientNow"));
    }
    const JsonNode &expect = Member(c, "expect");
    std::vector<std::string> delivered;
    for (const JsonNode &m : Member(Member(surface == "check-in" ? login : c, "expect"), "appMessages").array) {
      delivered.push_back(Str(m, "id"));
    }
    CheckText(Join(received), Join(delivered), id + ": delivered");
    std::string expected;
    for (const JsonNode &m : Member(expect, "appMessages").array) {
      const auto text = [&m](const char *key) { return m.Get(key) != nullptr ? m.Get(key)->stringValue : ""; };
      bool current = true;
      if (const JsonNode *ids = expect.Get("currentIds")) {
        current = false;
        for (const JsonNode &currentId : ids->array) {
          current = current || currentId.stringValue == text("id");
        }
      }
      if (current) {
        expected += Describe(text("id"), text("title"), text("body"), text("severity"), text("link"),
                             m.Get("showOnce") != nullptr && m.Get("showOnce")->boolValue, text("endsAt"));
      }
    }
    CheckText(Describe(client->GetAppMessages()), expected, id + ": messages");
    CheckText(client->GetMinAppVersion().value_or(""), Str(expect, "minAppVersion"), id + ": minimum version");
    CheckText(client->GetLatestAppVersion().value_or(""), Str(expect, "latestAppVersion"), id + ": latest version");
  }
}

void Versions(const JsonNode &vectors) {
  App app;
  // `minimum` is the JSON text of the signed member.
  const auto required = [&app](const std::string &minimum, const std::string &own) {
    app.fields = ",\"minAppVersion\":" + minimum;
    auto client = app.Start();
    client->SetAppVersion(own);
    Check(client->IsUpdateRequired() == UpdateCheck::Unknown, "unknown before a login");
    Check(client->Login(kLicenseKey), "login");
    const UpdateCheck result = client->IsUpdateRequired();
    // Only reported: the session goes on.
    Check(client->IsAuthenticated() && !client->GetLastFailure().has_value(), "the session goes on");
    client->Logout();
    Check(client->IsUpdateRequired() == UpdateCheck::Unknown, "unknown after a logout");
    return result;
  };
  const JsonNode &versions = Member(vectors, "versions");
  for (const JsonNode &version : Member(versions, "valid").array) {
    Check(required(version.raw, version.stringValue) == UpdateCheck::No, "valid: " + version.stringValue);
  }
  for (const JsonNode &version : Member(versions, "invalid").array) {
    // As a minimum it counts as none. As the app's own it cannot be compared,
    // except that SetAppVersion trims what is around it.
    Check(required(version.raw, "0") == UpdateCheck::No, "invalid minimum: " + version.raw);
    if (authforge::TrimCopy(version.stringValue) == version.stringValue) {
      Check(required("\"1\"", version.stringValue) == UpdateCheck::Unknown, "invalid own: " + version.raw);
    }
  }
  for (const JsonNode &row : Member(versions, "compare").array) {
    const JsonNode &left = row.array.at(0);
    const JsonNode &right = row.array.at(1);
    const double order = row.array.at(2).numberValue;
    Check(required(right.raw, left.stringValue) == (order < 0 ? UpdateCheck::Yes : UpdateCheck::No),
          left.raw + " below " + right.raw);
    Check(required(left.raw, right.stringValue) == (order > 0 ? UpdateCheck::Yes : UpdateCheck::No),
          right.raw + " below " + left.raw);
  }
  for (const JsonNode &row : Member(versions, "updateRequiredAtMin_2_1_0").array) {
    const JsonNode &expected = row.array.at(1);
    Check(required("\"2.1.0\"", row.array.at(0).stringValue) ==
              (expected.kind != JsonNode::Kind::Bool ? UpdateCheck::Unknown
               : expected.boolValue                  ? UpdateCheck::Yes
                                                     : UpdateCheck::No),
          "update required for " + row.array.at(0).stringValue);
  }
  // The latest version is compared in the same way, apart from the minimum.
  app.fields = ",\"minAppVersion\":\"2.1.0\",\"latestAppVersion\":\"2.4\"";
  const auto available = [&app](const std::string &own) {
    auto client = app.Start();
    client->SetAppVersion(own);
    Check(client->IsUpdateAvailable() == UpdateCheck::Unknown, "unknown before a login");
    Check(client->Login(kLicenseKey), "login");
    Check(client->IsUpdateRequired() == (own == "2.4.1-beta" ? UpdateCheck::Unknown : UpdateCheck::No), "not required");
    return client->IsUpdateAvailable();
  };
  Check(available("2.3.9") == UpdateCheck::Yes, "a newer version exists");
  Check(available("2.4.0") == UpdateCheck::No, "at the latest version");
  Check(available("2.4.1-beta") == UpdateCheck::Unknown, "a version that cannot be compared");
  app.fields = ",\"minAppVersion\":\"2.x\",\"latestAppVersion\":3";
  auto client = app.Login();
  Check(!client->GetMinAppVersion().has_value() && !client->GetLatestAppVersion().has_value(), "odd versions");
  Check(client->IsUpdateRequired() == UpdateCheck::No, "no minimum version");
  Check(client->IsUpdateAvailable() == UpdateCheck::No, "no latest version");
}

void ShowOnceAcrossRestarts(const fs::path &folder) {
  App app;
  const fs::path file = folder / "new folder" / "messages.json";
  app.statePath = file.string();
  app.Send({kOnce, kEach});
  for (int start = 0; start < 3; ++start) {
    auto client = app.Login();
    Check(Access::Tick(*client) && Access::Tick(*client), "check-ins");
    // The getter lists what is current, delivered or not.
    CheckText(Ids(client->GetAppMessages()), "msg_1 msg_2", "current messages");
  }
  CheckText(Join(app.received), "msg_1 msg_2 msg_2 msg_2", "delivered in three starts");
  CheckText(ReadFile(file), "{\"shownMessages\":[\"msg_1\"]}\n", "state file");
  int files = 0;
  for (const auto &entry : fs::directory_iterator(file.parent_path())) {
    (void)entry;
    ++files;
  }
  Check(files == 1, "no temp file is left");
}

void SetEnvironment(const std::string &name, const fs::path &value) {
#ifdef _WIN32
  _wputenv_s(std::wstring(name.begin(), name.end()).c_str(), value.c_str());
#else
  setenv(name.c_str(), value.c_str(), 1);
#endif
}

void DefaultFile(const fs::path &home) {
  // The app's id is "app-test"; the name is the start of its SHA-256.
  const std::string name = "54fb6baab260fe5ac51abf65dfe9e747.json";
#if defined(_WIN32)
  SetEnvironment("LOCALAPPDATA", home);
  const fs::path file = home / "AuthForge" / "messages" / name;
#elif defined(__APPLE__)
  SetEnvironment("HOME", home);
  const fs::path file = home / "Library" / "Application Support" / "AuthForge" / "messages" / name;
#else
  SetEnvironment("HOME", home);
  SetEnvironment("XDG_STATE_HOME", "");
  const fs::path file = home / ".local" / "state" / "authforge" / "messages" / name;
#endif
  App app;
  app.statePath = std::nullopt;
  app.Send({kOnce});
  app.Login();
  app.Login();
  CheckText(Join(app.received), "msg_1", "once across restarts with the default file");
  CheckText(ReadFile(file), "{\"shownMessages\":[\"msg_1\"]}\n", "the default file");
#ifdef _WIN32
  SetEnvironment("LOCALAPPDATA", "");
#else
  SetEnvironment("HOME", "");
#endif
  const Stderr captured;
  app.Login();
  CheckText(Join(app.received), "msg_1 msg_1", "once per start without a data folder");
  CheckText(captured.Text(), "", "no warning without a data folder");
}

// The user's folder may have letters that the system's code page lacks, and
// the app may have chosen another encoding for narrow text.
void DefaultFiles(const fs::path &folder) {
  const fs::path base = fs::absolute(folder);
  const std::string before = std::setlocale(LC_ALL, nullptr);
  for (const char *locale : {"C", ".UTF-8", "C.UTF-8"}) {
    if (std::setlocale(LC_ALL, locale) == nullptr) {
      continue;
    }
    DefaultFile(base / locale / "home");
#ifdef _WIN32
    DefaultFile(base / locale / L"Jos\u00e9");
    DefaultFile(base / locale / L"\u0412\u043b\u0430\u0434\u0438\u043c\u0438\u0440 \u65e5\u672c");
#else
    DefaultFile(base / locale / "Jos\xc3\xa9 \xd0\x92\xd0\xbb");
#endif
  }
  std::setlocale(LC_ALL, before.c_str());
}

void NoPathNoFile(const fs::path &folder) {
  App app;
  app.Send({kOnce});
  for (int start = 0; start < 2; ++start) {
    Check(Access::Tick(*app.Login()), "check-in");
  }
  CheckText(Join(app.received), "msg_1 msg_1", "once per start without a state file");
  app.statePath = (folder / "never" / "messages.json").string();
  auto client = app.Start();
  client->SetOnMessage(nullptr);
  Check(client->Login(kLicenseKey), "login");
  Check(!fs::exists(folder / "never"), "no file without a callback");
}

void CheckInsAndRenewal() {
  App app;
  auto client = app.Login();
  Check(client->GetAppMessages().empty(), "no messages at first");
  app.Send({kEach});
  app.fields += ",\"minAppVersion\":\"2.0\",\"latestAppVersion\":\"3\"";
  Check(Access::Tick(*client), "check-in");
  CheckText(client->GetMinAppVersion().value_or("") + " " + client->GetLatestAppVersion().value_or(""), "2.0 3",
            "versions from a check-in");
  // Edited: the getter has the new text, and it is not delivered again.
  app.Send({R"({"id":"msg_2","title":"Edited","body":"","severity":"info"})"});
  Check(Access::Tick(*client), "check-in");
  CheckText(client->GetAppMessages().at(0).title, "Edited", "edited message");
  app.Send({});
  Check(Access::Tick(*client), "check-in");
  Check(client->GetAppMessages().empty() && !client->GetMinAppVersion().has_value(), "removed messages");
  CheckText(Join(app.received), "msg_2", "delivered by check-ins");
  app.Send({kOnce});
  app.sessionExpired = true;
  app.issuedAt = kLaterIssuedAt;
  *app.wall += 3601;
  *app.mono += 3601;
  Check(Access::Tick(*client), "renewal");
  CheckText(app.paths.back(), "/auth/renew", "last request");
  CheckText(Join(app.received), "msg_2 msg_1", "delivered by the renewal");
}

void Callbacks(const fs::path &folder) {
  App app;
  const fs::path file = folder / "callbacks" / "messages.json";
  app.statePath = file.string();
  app.Send({kOnce, kEach});
  {
    const Stderr warnings;
    auto client = app.Start([&app](const AppMessage &message) {
      app.received.push_back(message.id);
      if (message.showOnce) {
        throw std::runtime_error("no window yet");
      }
      throw 5;
    });
    client->SetExitOnFailure(true);
    Check(client->Login(kLicenseKey) && Access::Tick(*client) && client->IsAuthenticated(),
          "a callback that throws ends nothing");
    CheckText(warnings.Text(), "AuthForge: onMessage threw no window yet\nAuthForge: onMessage threw an exception\n",
              "warnings");
  }
  Check(!fs::exists(file), "a message whose callback threw is not remembered");
  auto next = app.Login();
  CheckText(Join(app.received), "msg_1 msg_2 msg_1 msg_2", "delivered again at the next start");
  CheckText(ReadFile(file), "{\"shownMessages\":[\"msg_1\"]}\n", "state file");

  // The callback may call the client and end the session.
  std::vector<std::string> seen;
  App other;
  other.Send({kOnce, kEach});
  std::unique_ptr<AuthForgeClient> client;
  client = other.Start([&](const AppMessage &message) {
    seen.push_back(message.id + (client->IsAuthenticated() ? "+" : "-") +
                   std::to_string(client->GetAppMessages().size()));
    client->Logout();
  });
  Check(client->Login(kLicenseKey), "login");
  CheckText(Join(seen), "msg_1+2 msg_2-0", "a callback that logs out");

  // It may destroy the client during a background check: nothing more is
  // delivered, and what was shown is remembered.
  App gone;
  const fs::path goneFile = folder / "gone" / "messages.json";
  gone.statePath = goneFile.string();
  seen.clear();
  client = gone.Login([&](const AppMessage &message) {
    seen.push_back(message.id);
    client.reset();
  });
  gone.Send({kOnce, kEach});
  Check(Access::Tick(*client), "check-in");
  Check(client == nullptr, "the client is gone");
  CheckText(Join(seen), "msg_1", "delivered before the client was destroyed");
  CheckText(ReadFile(goneFile), "{\"shownMessages\":[\"msg_1\"]}\n", "state file after the client is gone");
}

void ForeignFiles(const fs::path &folder) {
  const fs::path file = folder / "foreign" / "messages.json";
  App app;
  app.statePath = file.string();
  app.Send({kOnce, R"({"id":"msg_3","title":"t","body":"","severity":"info","showOnce":true})"});
  for (const std::string content :
       {"{\"theme\":\"dark\"}", "[1]", "null", "not json", "{\"shownMessages\":\"msg_1\"}", "{\"shownMessages\":[\"a\""}) {
    WriteFile(file, content);
    app.received.clear();
    const Stderr warnings;
    app.Login();
    CheckText(Join(app.received), "msg_1 msg_3", "delivered with the file " + content);
    CheckText(ReadFile(file), content, "a file that is not the SDK's is left as it is");
    const std::string text = warnings.Text();
    Check(text.find("cannot use the message state file") != std::string::npos &&
              text.find('\n') == text.size() - 1,
          "one warning, got: " + text);
  }

  // A folder where the file should be.
  app.statePath = file.parent_path().string();
  app.received.clear();
  {
    const Stderr warnings;
    app.Login();
    Check(warnings.Text().find("cannot use the message state file") != std::string::npos, "a folder is reported");
  }
  CheckText(Join(app.received), "msg_1 msg_3", "delivered when the path is a folder");
  Check(fs::is_regular_file(file), "the folder and its file are still there");
  app.statePath = file.string();

  // What others wrote is kept, up to the limit.
  std::string kept;
  std::string old;
  for (int i = 0; i < 500; ++i) {
    old += (i == 0 ? "\"old_" : ",\"old_") + std::to_string(i) + "\"";
    if (i >= 2) {
      kept += "\"old_" + std::to_string(i) + "\",";
    }
  }
  WriteFile(file, "{\"shownMessages\": [" + old + "] }");
  app.Login();
  CheckText(ReadFile(file), "{\"shownMessages\":[" + kept + "\"msg_1\",\"msg_3\"]}\n", "bounded state file");
  WriteFile(file, "");
  app.Login();
  CheckText(ReadFile(file), "{\"shownMessages\":[\"msg_1\",\"msg_3\"]}\n", "an empty file is a new one");
}

void EndsAtAndOddEntries() {
  App app;
  app.Send({R"({"id":"msg_2","title":"t","body":"","severity":"info","endsAt":"2030-03-17T17:56:40.000Z"})"});
  // A local clock three years ahead does not hide the message.
  *app.wall += 3LL * 365 * 86400;
  auto client = app.Login();
  CheckText(Join(app.received), "msg_2", "delivered with a wrong local clock");
  *app.mono += 599;
  Check(client->GetAppMessages().size() == 1, "current until its end");
  *app.mono += 1;
  Check(client->GetAppMessages().empty(), "not current at its end");

  app.Send({"\"text\"", "null", R"({"id":"msg_x"})", R"({"id":"","title":"t"})", R"({"title":"t"})",
            R"({"id":5,"title":"t"})", R"([{"id":"msg_y","title":"t"}])",
            R"({"nested":{"id":"msg_z","title":"t"}})",
            R"x({"id":"msg_a","title":"t","link":"javascript:alert(1)","showOnce":"true","endsAt":"soon","body":7})x"});
  Check(Access::Tick(*client), "check-in");
  CheckText(Describe(client->GetAppMessages()), "msg_a|t||info|||soon\n", "odd entries");
  app.fields = ",\"appMessages\":{\"id\":\"msg_b\",\"title\":\"t\"},\"appVariables\":{\"appMessages\":[" +
               std::string(kEach) + "],\"minAppVersion\":\"9\"}";
  Check(Access::Tick(*client), "check-in");
  Check(client->GetAppMessages().empty() && !client->GetMinAppVersion().has_value(),
        "a variable that carries the name is not the member");

  app.received.clear();
  app.Send({kEach});
  auto validator = app.Start();
  Check(validator->ValidateLicense(kLicenseKey).valid, "validate only");
  Check(app.received.empty() && validator->GetAppMessages().empty(), "validate only delivers nothing");
}

} // namespace

int main(int argc, char **argv) {
  if (argc != 3 || sodium_init() < 0) {
    std::cerr << "usage: messages_test <app_messages_vectors.json> <work folder>\n";
    return 2;
  }
  try {
    const std::string text = ReadFile(argv[1]);
    const JsonNode vectors = authforge::JsonReader(text).ParseDocument();
    const fs::path folder(argv[2]);
    fs::remove_all(folder);
    VectorCases(vectors);
    Versions(vectors);
    ShowOnceAcrossRestarts(folder);
    DefaultFiles(folder / "default");
    NoPathNoFile(folder);
    CheckInsAndRenewal();
    Callbacks(folder);
    ForeignFiles(folder);
    EndsAtAndOddEntries();
    fs::remove_all(folder);
  } catch (const std::exception &error) {
    std::cerr << "FAIL: " << error.what() << "\n";
    return 1;
  }
  if (g_failures != 0) {
    std::cerr << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "all message checks passed\n";
  return 0;
}
