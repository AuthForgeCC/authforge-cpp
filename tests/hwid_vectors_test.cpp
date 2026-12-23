// Conformance test for HWID v2.
//
// Runs every case in hwid_vectors.json (hwid, normalize, ioreg, regQuery)
// through the SDK helpers, and on macOS checks the live HWID against the real
// ioreg output. The "report" section and the tests after it cover a client
// whose machine id cannot be read in the constructor: the read at the first
// use of the HWID, the fallback, and what a request says about its HWID.
// Built with -DAUTHFORGE_BUILD_TESTS=ON and run through ctest.
//
// The SDK keeps its JSON reader private; including the implementation file
// here gives the test access to it for reading the vector fixture without
// adding a JSON dependency.
#include "../authforge_offline.cpp"

#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace authforge {

// Befriended by AuthForgeClient (see authforge_sdk.h) so the test can reach
// the private HWID v2 helpers.
struct HwidTestAccess {
  static std::string HwidFromMachineId(const std::string &appId, const std::string &machineId) {
    return AuthForgeClient::HwidFromMachineId(appId, machineId);
  }
  static std::optional<std::string> NormalizeMachineId(const std::string &raw) {
    return AuthForgeClient::NormalizeMachineId(raw);
  }
  static std::optional<std::string> ParseIoregPlatformUuid(const std::string &output) {
    return AuthForgeClient::ParseIoregPlatformUuid(output);
  }
  static std::optional<std::string> ParseRegQueryMachineGuid(const std::string &output) {
    return AuthForgeClient::ParseRegQueryMachineGuid(output);
  }
  using MachineIdRead = AuthForgeClient::MachineIdRead;
  using Fields = std::vector<std::pair<std::string, std::string>>;
  using Response = AuthForgeClient::HttpResponse;
  static MachineIdRead ReadOsMachineId(bool late) { return AuthForgeClient::ReadOsMachineId(late); }
  // The stand-ins for the read of the machine id and for the network address
  // of the legacy fingerprint. Set before a client is created.
  static void SetMachineIdReader(std::function<MachineIdRead(bool late)> reader) {
    AuthForgeClient::HwidHooks().readMachineId = std::move(reader);
  }
  static void SetMacAddress(std::function<std::string()> mac) { AuthForgeClient::HwidHooks().macAddress = std::move(mac); }
  static void SetDiskSerial(std::function<std::string()> disk) { AuthForgeClient::HwidHooks().diskSerial = std::move(disk); }
  static void ClearHooks() { AuthForgeClient::HwidHooks() = AuthForgeClient::HwidTestHooks(); }
  static Fields HwidReportFields(const std::string &source, const std::string &read, const std::string &reason,
                                 const std::string &address) {
    return AuthForgeClient::HwidReportFields(source, read, reason, address);
  }
  static const std::vector<std::string> &HwidReportWords(const std::string &list) {
    return AuthForgeClient::HwidReportWords(list);
  }
  static Fields HwidReport(const AuthForgeClient &client) { return client.HwidReport(); }
  static bool Settled(const AuthForgeClient &client) { return client.hwidSettled_.load(); }
  // What the legacy fingerprint is the SHA-256 of, with `mac` as its
  // network address and `disk` as its disk serial: the three inputs of
  // 3.2.0 in their order.
  static std::string LegacyMaterial(const AuthForgeClient &client, const std::string &mac, const std::string &disk) {
    return "mac:" + mac + "|cpu:" + client.SafeCpuInfo() + "|disk:" + disk;
  }
  static std::string RealMacAddress(const AuthForgeClient &client) { return client.SafeMacAddress(); }
  static std::string RealDiskSerial(const AuthForgeClient &client) { return client.SafeDiskSerial(); }
  static void SetTransport(AuthForgeClient &client,
                           std::function<Response(const std::string &, const std::string &, long)> transport) {
    client.transport_ = std::move(transport);
  }
  static void SetSleep(AuthForgeClient &client) {
    client.sleep_ = [](std::chrono::seconds) {};
  }
  static std::string RunLegacyCommand(const std::string &program, const std::vector<std::string> &args,
                                      std::chrono::milliseconds limit) {
    return AuthForgeClient::RunLegacyCommand(program, args, limit);
  }
  static std::string LegacyCommandOutput(const std::string &raw, bool started, bool exitedZero) {
    return AuthForgeClient::LegacyCommandOutput(raw, started, exitedZero);
  }
};

} // namespace authforge

namespace {

using authforge::HwidTestAccess;
using authforge::JsonNode;

int g_failures = 0;

// Written with fprintf: some tests below hold std::cerr to read what the
// SDK writes to it.
void Check(bool condition, const std::string &message) {
  if (!condition) {
    ++g_failures;
    std::fprintf(stderr, "FAIL: %s\n", message.c_str());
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

std::string Str(const JsonNode *node) {
  return node != nullptr && node->kind == JsonNode::Kind::String ? node->stringValue : std::string();
}

// JSON string -> value, JSON null (or missing) -> std::nullopt.
std::optional<std::string> OptStr(const JsonNode *node) {
  if (node == nullptr || node->kind == JsonNode::Kind::Null) {
    return std::nullopt;
  }
  return Str(node);
}

std::string Show(const std::optional<std::string> &value) {
  return value.has_value() ? "\"" + *value + "\"" : std::string("null");
}

const JsonNode &Array(const JsonNode &root, const std::string &key) {
  const JsonNode *node = root.Get(key);
  if (node == nullptr || node->kind != JsonNode::Kind::Array || node->array.empty()) {
    throw std::runtime_error("vectors missing non-empty array: " + key);
  }
  return *node;
}

// 2.0.1's RunCommand and the whitespace helper it used, verbatim: the legacy
// fingerprint went through the shell and fgets.
std::string OldJoinAndCompactWhitespace(const std::string &input) {
  std::string out;
  out.reserve(input.size());
  bool inSpace = false;
  for (unsigned char ch : input) {
    if (std::isspace(ch) != 0) {
      inSpace = true;
      continue;
    }
    if (inSpace && !out.empty()) {
      out.push_back(' ');
    }
    inSpace = false;
    out.push_back(static_cast<char>(ch));
  }
  return out;
}

std::string OldRunCommand(const std::string &command) {
#ifdef _WIN32
  const std::string wrapped = command + " 2>NUL";
  FILE *pipe = _popen(wrapped.c_str(), "r");
#else
  const std::string wrapped = command + " 2>/dev/null";
  FILE *pipe = popen(wrapped.c_str(), "r");
#endif
  if (pipe == nullptr) {
    return "unavailable";
  }

  std::string output;
  std::array<char, 256> buffer{};
  while (std::fgets(buffer.data(), static_cast<int>(buffer.size()), pipe) != nullptr) {
    output += buffer.data();
  }

#ifdef _WIN32
  const int rc = _pclose(pipe);
#else
  const int rc = pclose(pipe);
#endif
  if (rc != 0 && output.empty()) {
    return "unavailable";
  }

  const std::string compact = OldJoinAndCompactWhitespace(output);
  if (compact.empty()) {
    return "empty";
  }
  return compact.substr(0, std::min<std::size_t>(compact.size(), 256));
}

std::string Hex(const std::string &bytes) {
  if (bytes.empty()) {
    return "-";
  }
  static const char *digits = "0123456789abcdef";
  std::string out;
  for (unsigned char ch : bytes) {
    out.push_back(digits[ch >> 4]);
    out.push_back(digits[ch & 0x0f]);
  }
  return out;
}

// The legacy runner (no shell, a deadline) derives exactly what 2.0.1's
// shell-based runner derived from the same output, so legacy HWIDs do not
// change.
void TestLegacyCommandRunner(const std::string &helper) {
  struct Case {
    std::string name;
    std::string bytes;
    int status;
    long repeat;
    std::optional<std::string> expect; // checked on every platform when set
  };
  const std::string nul(1, '\0');
  const std::vector<Case> cases = {
      {"wmic-like", "SerialNumber  \r\r\nABC123  \r\r\n\r\r\n", 0, 1, std::string("SerialNumber ABC123")},
      {"lone cr", "A\r\nB\rC\n", 0, 1, std::string("A B C")},
      {"ctrl-z", "AB\x1A" "CD\n", 0, 1, std::nullopt},
      {"nul in a line", "AB" + nul + "CD\nEF" + nul + "GH", 0, 1, std::string("ABEF")},
      {"fgets piece boundary", std::string(253, 'a') + nul + "CB\n", 0, 1, std::string(253, 'a') + "B"},
      {"utf-16 output", std::string("S\0N\0\r\0\n\0" "1\0", 10), 0, 1, std::string("S")},
      {"only whitespace", "\r\n\r\n  \t\n", 0, 1, std::string("empty")},
      {"no output", "", 0, 1, std::string("empty")},
      {"no output, status 3", "", 3, 1, std::string("unavailable")},
      {"output, status 3", "hello\n", 3, 1, std::string("hello")},
      {"long output", "0123456789 ", 0, 20000, std::nullopt},
      {"crlf across buffers", "x\r\n", 0, 3000, std::nullopt},
  };
  for (const Case &c : cases) {
    const std::vector<std::string> args = {Hex(c.bytes), std::to_string(c.status), std::to_string(c.repeat)};
    std::string command = "\"" + helper + "\"";
    for (const std::string &arg : args) {
      command += " " + arg;
    }
    const std::string before = OldRunCommand(command);
    const std::string now = HwidTestAccess::RunLegacyCommand(helper, args, std::chrono::seconds(10));
    Check(now == before, "legacy runner/" + c.name + ": got \"" + now + "\", 2.0.1 got \"" + before + "\"");
    if (c.expect.has_value()) {
      Check(now == *c.expect, "legacy runner/" + c.name + ": got \"" + now + "\", want \"" + *c.expect + "\"");
    }
  }
#ifdef _WIN32
  Check(HwidTestAccess::LegacyCommandOutput("AB\x1A" "CD", true, true) == "AB", "legacy output: Ctrl+Z ends the stream on Windows");
#else
  Check(HwidTestAccess::LegacyCommandOutput("AB\x1A" "CD", true, true) == "AB\x1A" "CD", "legacy output: Ctrl+Z is a byte elsewhere");
#endif
  Check(HwidTestAccess::LegacyCommandOutput("serial", false, false) == "unavailable", "legacy output: not started");

  // A program that is not there, and one that outlives the deadline.
  Check(HwidTestAccess::RunLegacyCommand(helper + "-missing", {}, std::chrono::seconds(10)) == "unavailable",
        "legacy runner: a missing program is unavailable");
  const auto started = std::chrono::steady_clock::now();
  const std::string slow =
      HwidTestAccess::RunLegacyCommand(helper, {Hex("serial\n"), "0", "1", "8"}, std::chrono::seconds(1));
  const auto took = std::chrono::steady_clock::now() - started;
  Check(slow == "unavailable", "legacy runner: past the deadline is unavailable (got \"" + slow + "\")");
  Check(took < std::chrono::seconds(5), "legacy runner: the deadline stops the program");
}

// ---------------------------------------------------------------------------
// The HWID of a client whose machine id cannot be read in the constructor,
// and what a request says about its HWID
// ---------------------------------------------------------------------------

using MachineIdRead = HwidTestAccess::MachineIdRead;
using Fields = HwidTestAccess::Fields;

const char *const kReportAppId = "device-report-app";
const char *const kReportPublicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const char *const kFakeMachineId = "0123456789abcdef0123456789abcdef";
const char *const kFakeMac = "aabbccddeeff";
const char *const kFakeDisk = "FAKE-SERIAL-0001";
const char *const kWarningStart = "AuthForge: could not read the OS machine id (";

// SHA-256 as lowercase hex, from OpenSSL and not from the SDK.
std::string Sha256HexOf(const std::string &input) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(reinterpret_cast<const unsigned char *>(input.data()), input.size(), digest);
  return Hex(std::string(reinterpret_cast<const char *>(digest), sizeof(digest)));
}

// Holds std::cerr while it lives.
class CerrCapture {
public:
  CerrCapture() : old_(std::cerr.rdbuf(buffer_.rdbuf())) {}
  ~CerrCapture() { std::cerr.rdbuf(old_); }
  CerrCapture(const CerrCapture &) = delete;
  CerrCapture &operator=(const CerrCapture &) = delete;
  std::string Text() const { return buffer_.str(); }
  // How many fallback warnings were written.
  int Warnings() const {
    const std::string text = buffer_.str();
    int count = 0;
    for (std::size_t at = text.find(kWarningStart); at != std::string::npos; at = text.find(kWarningStart, at + 1)) {
      ++count;
    }
    return count;
  }

private:
  std::ostringstream buffer_;
  std::streambuf *old_;
};

MachineIdRead GotId(int attempt = 1) {
  MachineIdRead read;
  read.id = std::string(kFakeMachineId);
  read.attempt = attempt;
  return read;
}

MachineIdRead NoId(const std::string &code) {
  MachineIdRead read;
  read.reason = "test: " + code;
  read.code = code;
  return read;
}

// A pretend machine: what the read in the constructor gives, what the read
// at the first use gives, and the network address of its legacy fingerprint
// (its disk serial is kFakeDisk). Counts the reads. The hooks are cleared
// when it goes.
class FakeMachine {
public:
  FakeMachine(MachineIdRead construction, MachineIdRead late, std::string mac = kFakeMac)
      : mac_(std::move(mac)) {
    auto early = early_;
    auto lateCalls = late_;
    auto delay = delay_;
    HwidTestAccess::SetMachineIdReader([construction, late, early, lateCalls, delay](bool isLate) {
      if (isLate) {
        ++*lateCalls;
        if (delay->count() > 0) {
          std::this_thread::sleep_for(*delay);
        }
        return late;
      }
      ++*early;
      return construction;
    });
    const std::string macCopy = mac_;
    HwidTestAccess::SetMacAddress([macCopy]() { return macCopy; });
    HwidTestAccess::SetDiskSerial([]() { return std::string(kFakeDisk); });
  }
  ~FakeMachine() { HwidTestAccess::ClearHooks(); }
  FakeMachine(const FakeMachine &) = delete;
  FakeMachine &operator=(const FakeMachine &) = delete;

  int ConstructionReads() const { return early_->load(); }
  int LateReads() const { return late_->load(); }
  void SlowLateRead(std::chrono::milliseconds delay) { *delay_ = delay; }
  const std::string &Mac() const { return mac_; }

private:
  std::string mac_;
  std::shared_ptr<std::atomic<int>> early_ = std::make_shared<std::atomic<int>>(0);
  std::shared_ptr<std::atomic<int>> late_ = std::make_shared<std::atomic<int>>(0);
  std::shared_ptr<std::chrono::milliseconds> delay_ = std::make_shared<std::chrono::milliseconds>(0);
};

std::unique_ptr<authforge::AuthForgeClient> ReportClient(const std::string &override = "") {
  return std::make_unique<authforge::AuthForgeClient>(
      kReportAppId, "", kReportPublicKey, authforge::OnlineHeartbeat::Off, 900, "http://127.0.0.1:9", nullptr, 15, 0,
      override);
}

std::string ShowFields(const Fields &fields) {
  std::string out = "{";
  for (const auto &field : fields) {
    out += (out.size() > 1 ? "," : "") + field.first + "=" + field.second;
  }
  return out + "}";
}

Fields FieldsOf(const JsonNode &object) {
  Fields fields;
  for (const auto &entry : object.object) {
    fields.emplace_back(entry.first, entry.second.stringValue);
  }
  return fields;
}

std::vector<std::string> Strings(const JsonNode &array) {
  std::vector<std::string> out;
  for (const JsonNode &item : array.array) {
    out.push_back(item.stringValue);
  }
  return out;
}

const JsonNode &Need(const JsonNode &node, const std::string &key) {
  const JsonNode *found = node.Get(key);
  if (found == nullptr) {
    throw std::runtime_error("vectors: missing " + key);
  }
  return *found;
}

// One read of a case: {"result":"id","attempt":n} or {"result":"<reason word>"}.
MachineIdRead ReadOf(const JsonNode &read) {
  const std::string result = Str(read.Get("result"));
  if (result == "id") {
    const JsonNode *attempt = read.Get("attempt");
    return GotId(attempt != nullptr ? static_cast<int>(attempt->numberValue) : 1);
  }
  return NoId(result);
}

// The HWID a legacy client must have: 3.2.0's fingerprint, worked out here.
std::string LegacyHwid(const authforge::AuthForgeClient &client, const std::string &mac,
                       const std::string &disk = kFakeDisk) {
  return HwidTestAccess::HwidFromMachineId(
      kReportAppId, "legacy:" + Sha256HexOf(HwidTestAccess::LegacyMaterial(client, mac, disk)));
}

// hwid_vectors.json, "report": the word lists, what each state sends, and
// every case from the constructor to the first use of the HWID.
std::size_t TestReportVectors(const JsonNode &root) {
  const JsonNode &report = Need(root, "report");
  for (const char *list : {"sources", "reads", "fallbackReasons", "fallbackAddresses"}) {
    Check(HwidTestAccess::HwidReportWords(list) == Strings(Need(report, list)),
          std::string("report: the SDK's ") + list + " are the vectors'");
  }
  const std::vector<std::string> fieldNames = Strings(Need(report, "fields"));
  Check(fieldNames == std::vector<std::string>{"hwidSource", "hwidRead", "hwidFallbackReason", "hwidFallbackAddress"},
        "report: the four field names");

  std::size_t total = 0;
  for (const JsonNode &c : Need(report, "cases").array) {
    const std::string name = "report/" + Str(c.Get("name"));
    const JsonNode &expect = Need(c, "expect");
    const std::string source = Str(expect.Get("source"));
    const Fields want = FieldsOf(Need(c, "fields"));
    Fields direct;
    try {
      direct = HwidTestAccess::HwidReportFields(source, Str(expect.Get("read")), Str(expect.Get("reason")),
                                                Str(expect.Get("address")));
    } catch (const std::exception &exc) {
      Check(false, name + ": HwidReportFields threw " + exc.what());
    }
    Check(direct == want, name + ": HwidReportFields gives " + ShowFields(direct) + ", want " + ShowFields(want));
    for (const auto &field : want) {
      Check(std::find(fieldNames.begin(), fieldNames.end(), field.first) != fieldNames.end(),
            name + ": " + field.first + " is one of the four fields");
    }

    // The same case through a client on a pretend machine.
    const JsonNode &construction = Need(c, "construction");
    const JsonNode &late = Need(c, "late");
    const bool override = Need(c, "override").boolValue;
    const bool readsAtConstruction = construction.kind != JsonNode::Kind::Null;
    const bool readsLate = late.kind != JsonNode::Kind::Null;
    const std::string mac = Str(c.Get("address")) == "none" ? "mac-unavailable" : kFakeMac;
    FakeMachine machine(readsAtConstruction ? ReadOf(construction) : NoId("error"),
                        readsLate ? ReadOf(late) : NoId("error"), mac);
    CerrCapture stderrText;
    const auto client = ReportClient(override ? "seat-7" : "");
    Check(stderrText.Text().empty(), name + ": nothing is written in the constructor (got " + stderrText.Text() + ")");
    Check(machine.ConstructionReads() == (readsAtConstruction ? 1 : 0), name + ": reads in the constructor");
    Check(machine.LateReads() == 0, name + ": no late read before the HWID is needed");
    const Fields sent = HwidTestAccess::HwidReport(*client);
    Check(sent == want, name + ": a client sends " + ShowFields(sent) + ", want " + ShowFields(want));
    Check(client->GetHwidSource() == source, name + ": GetHwidSource() is " + source);
    Check(machine.LateReads() == (readsLate ? 1 : 0), name + ": late reads");
    const int warnings = static_cast<int>(Need(expect, "warnings").numberValue);
    Check(stderrText.Warnings() == warnings, name + ": " + std::to_string(warnings) + " warning(s) (got " +
                                                 stderrText.Text() + ")");
    std::string wantHwid = "seat-7";
    if (source == "machine-id") {
      wantHwid = HwidTestAccess::HwidFromMachineId(kReportAppId, kFakeMachineId);
    } else if (source == "legacy") {
      wantHwid = LegacyHwid(*client, mac);
    }
    Check(client->GetHwid() == wantHwid, name + ": the HWID (got " + client->GetHwid() + ")");
    // Settled: nothing is read or written again.
    client->GetHwid();
    HwidTestAccess::HwidReport(*client);
    client->CreateActivationRequest();
    Check(machine.ConstructionReads() == (readsAtConstruction ? 1 : 0) && machine.LateReads() == (readsLate ? 1 : 0),
          name + ": a settled HWID is never read again");
    Check(stderrText.Warnings() == warnings, name + ": no further warning");
    ++total;
  }
  return total;
}

HwidTestAccess::Response FailedAnswer() {
  HwidTestAccess::Response response;
  response.transportOk = true;
  response.status = 401;
  response.body = "{\"status\":\"failed\",\"error\":\"invalid_key\"}";
  return response;
}

// Records the request bodies of a client and refuses every request.
std::shared_ptr<std::vector<std::pair<std::string, std::string>>> RecordRequests(authforge::AuthForgeClient &client) {
  auto requests = std::make_shared<std::vector<std::pair<std::string, std::string>>>();
  HwidTestAccess::SetTransport(client, [requests](const std::string &url, const std::string &body, long) {
    requests->emplace_back(url, body);
    return FailedAnswer();
  });
  HwidTestAccess::SetSleep(client);
  return requests;
}

bool EndsWith(const std::string &text, const std::string &tail) {
  return text.size() >= tail.size() && text.compare(text.size() - tail.size(), tail.size(), tail) == 0;
}

// Every call that returns, embeds, compares or sends the HWID settles it:
// one late read, with the machine id when that read works.
void TestFirstUseSettles() {
  const std::string armored = "-----BEGIN AUTHFORGE LICENSE-----\nnot a file\n";
  struct Use {
    std::string name;
    std::function<void(authforge::AuthForgeClient &)> call;
  };
  const std::vector<Use> uses = {
      {"GetHwid", [](authforge::AuthForgeClient &c) { c.GetHwid(); }},
      {"GetHwidSource", [](authforge::AuthForgeClient &c) { c.GetHwidSource(); }},
      {"CreateActivationRequest", [](authforge::AuthForgeClient &c) { c.CreateActivationRequest(); }},
      {"VerifyLicenseFile", [armored](authforge::AuthForgeClient &c) { c.VerifyLicenseFile(armored); }},
      {"LoginFromFile", [armored](authforge::AuthForgeClient &c) { c.LoginFromFile(armored); }},
      {"Login", [](authforge::AuthForgeClient &c) { c.Login("KEY-0000"); }},
      {"ValidateLicense", [](authforge::AuthForgeClient &c) { c.ValidateLicense("KEY-0000"); }},
      {"ActivateOffline",
       [](authforge::AuthForgeClient &c) {
         try {
           c.ActivateOffline("KEY-0000");
         } catch (const std::exception &) {
         }
       }},
      {"SelfBan",
       [](authforge::AuthForgeClient &c) {
         try {
           c.SelfBan("KEY-0000");
         } catch (const std::exception &) {
         }
       }},
  };
  for (const Use &use : uses) {
    const std::string label = "first use/" + use.name;
    FakeMachine machine(NoId("timeout"), GotId());
    CerrCapture stderrText;
    const auto client = ReportClient();
    const auto requests = RecordRequests(*client);
    Check(!HwidTestAccess::Settled(*client), label + ": undecided after the constructor");
    Check(machine.ConstructionReads() == 1 && machine.LateReads() == 0, label + ": one read in the constructor");
    use.call(*client);
    Check(HwidTestAccess::Settled(*client), label + ": decided by the call");
    Check(machine.LateReads() == 1, label + ": one late read (got " + std::to_string(machine.LateReads()) + ")");
    Check(client->GetHwidSource() == "machine-id", label + ": the machine id is used");
    Check(client->GetHwid() == HwidTestAccess::HwidFromMachineId(kReportAppId, kFakeMachineId), label + ": the HWID");
    Check(HwidTestAccess::HwidReport(*client) == Fields{{"hwidSource", "machine-id"}, {"hwidRead", "late"}},
          label + ": reported as a late read");
    for (const auto &request : *requests) {
      Check(request.second.find("\"hwid\":\"" + client->GetHwid() + "\"") != std::string::npos,
            label + ": the request carries the settled HWID (got " + request.second + ")");
    }
    use.call(*client);
    Check(machine.ConstructionReads() == 1 && machine.LateReads() == 1, label + ": never read again");
    Check(stderrText.Warnings() == 0, label + ": no warning (got " + stderrText.Text() + ")");
  }
}

// The report is the last thing in the body of a login, a validate-only call
// and an offline activation, and a self-ban carries none of it. (A renewal
// and a check-in need a session: heartbeat_test and the session scenarios
// cover them.)
void TestReportInRequests() {
  struct State {
    std::string name;
    MachineIdRead construction;
    MachineIdRead late;
    std::string mac;
    std::string override;
    std::string members;
  };
  const std::vector<State> states = {
      {"first read", GotId(1), NoId("error"), kFakeMac, "", "\"hwidSource\":\"machine-id\",\"hwidRead\":\"first\""},
      {"retry", GotId(2), NoId("error"), kFakeMac, "", "\"hwidSource\":\"machine-id\",\"hwidRead\":\"retry\""},
      {"late read", NoId("failed"), GotId(1), kFakeMac, "", "\"hwidSource\":\"machine-id\",\"hwidRead\":\"late\""},
      {"fallback", NoId("no-file"), NoId("bad-file"), kFakeMac, "",
       "\"hwidSource\":\"legacy\",\"hwidFallbackReason\":\"bad-file\",\"hwidFallbackAddress\":\"found\""},
      {"fallback, no address", NoId("registry"), NoId("registry"), "mac-unavailable", "",
       "\"hwidSource\":\"legacy\",\"hwidFallbackReason\":\"registry\",\"hwidFallbackAddress\":\"none\""},
      {"fallback, zero address", NoId("timeout"), NoId("timeout"), "000000000000", "",
       "\"hwidSource\":\"legacy\",\"hwidFallbackReason\":\"timeout\",\"hwidFallbackAddress\":\"none\""},
      {"override", NoId("error"), NoId("error"), kFakeMac, "seat-7", "\"hwidSource\":\"override\""},
  };
  for (const State &state : states) {
    for (const std::string version : {"", "1.2.3"}) {
      const std::string label = "requests/" + state.name + (version.empty() ? "" : ", with appVersion");
      FakeMachine machine(state.construction, state.late, state.mac);
      CerrCapture stderrText;
      const auto client = ReportClient(state.override);
      const auto requests = RecordRequests(*client);
      client->SetAppVersion(version);
      client->Login("KEY-0000");
      client->ValidateLicense("KEY-0000");
      try {
        client->ActivateOffline("KEY-0000");
        Check(false, label + ": ActivateOffline is refused");
      } catch (const std::exception &) {
      }
      try {
        client->SelfBan("KEY-0000");
      } catch (const std::exception &) {
      }
      if (requests->size() != 4) {
        Check(false, label + ": four requests (got " + std::to_string(requests->size()) + ")");
        continue;
      }
      const std::string hwid = "\"hwid\":\"" + client->GetHwid() + "\"";
      for (std::size_t i = 0; i < 3; ++i) {
        const std::string &body = (*requests)[i].second;
        Check(EndsWith(body, "," + state.members + "}"), label + ": request " + std::to_string(i + 1) +
                                                           " ends with the report (got " + body + ")");
        if (!version.empty()) {
          Check(body.find("\"appVersion\":\"1.2.3\"," + state.members + "}") != std::string::npos,
                label + ": the report follows appVersion (got " + body + ")");
        }
        Check(body.find(hwid) != std::string::npos, label + ": request " + std::to_string(i + 1) + " carries the HWID");
        // Exactly the members of the state: no word of another state.
        std::size_t members = 0;
        for (std::size_t at = body.find("\"hwid"); at != std::string::npos; at = body.find("\"hwid", at + 1)) {
          ++members;
        }
        const std::size_t wantMembers = 1 + static_cast<std::size_t>(std::count(state.members.begin(), state.members.end(), ':'));
        Check(members == wantMembers, label + ": request " + std::to_string(i + 1) + " has " +
                                          std::to_string(wantMembers) + " hwid members (got " + body + ")");
      }
      Check((*requests)[0].first == "http://127.0.0.1:9/auth/validate" &&
                (*requests)[1].first == "http://127.0.0.1:9/auth/validate" &&
                (*requests)[2].first == "http://127.0.0.1:9/auth/offline/activate" &&
                (*requests)[3].first == "http://127.0.0.1:9/auth/selfban",
            label + ": validate, validate, offline activate, selfban");
      const std::string &selfBan = (*requests)[3].second;
      Check(selfBan.find(hwid) != std::string::npos, label + ": the self-ban carries the same HWID");
      for (const char *field : {"hwidSource", "hwidRead", "hwidFallbackReason", "hwidFallbackAddress"}) {
        Check(selfBan.find(field) == std::string::npos,
              label + ": the self-ban carries no " + field + " (got " + selfBan + ")");
      }
      const int wantWarnings = state.members.find("legacy") != std::string::npos ? 1 : 0;
      Check(stderrText.Warnings() == wantWarnings, label + ": warnings (got " + stderrText.Text() + ")");
    }
  }
}

// A fallback: nothing in the constructor, one warning with the reason of the
// late read at the first use, the fingerprint of 3.2.0, and a reference from
// GetHwid() that stays valid and unchanged.
void TestFallback() {
  FakeMachine machine(NoId("timeout"), NoId("failed"));
  CerrCapture stderrText;
  const auto client = ReportClient();
  Check(stderrText.Text().empty(), "fallback: nothing is written in the constructor");
  Check(!HwidTestAccess::Settled(*client), "fallback: undecided after the constructor");
  const std::string *reference = &client->GetHwid();
  const char *bytes = reference->data();
  const std::string copy = *reference;
  Check(stderrText.Text() ==
            "AuthForge: could not read the OS machine id (test: failed); using the legacy fingerprint as the HWID\n",
        "fallback: one warning, with the reason of the late read (got " + stderrText.Text() + ")");
  Check(copy == LegacyHwid(*client, kFakeMac), "fallback: the HWID is sha256 of 3.2.0's fingerprint (got " + copy + ")");
  Check(client->GetHwidSource() == "legacy", "fallback: GetHwidSource() is legacy");
  Check(HwidTestAccess::HwidReport(*client) ==
            Fields{{"hwidSource", "legacy"}, {"hwidFallbackReason", "failed"}, {"hwidFallbackAddress", "found"}},
        "fallback: the report names the late read's reason");
  client->CreateActivationRequest();
  client->VerifyLicenseFile("-----BEGIN AUTHFORGE LICENSE-----\nnot a file\n");
  const auto requests = RecordRequests(*client);
  client->Login("KEY-0000");
  Check(&client->GetHwid() == reference && reference->data() == bytes && *reference == copy,
        "fallback: the reference from GetHwid() stays valid and unchanged");
  Check(machine.ConstructionReads() == 1 && machine.LateReads() == 1, "fallback: one read each");
  Check(stderrText.Warnings() == 1, "fallback: the warning is written once");

  // Without the stand-ins for the address and the disk, the fingerprint is
  // this machine's own.
  HwidTestAccess::SetMacAddress(nullptr);
  HwidTestAccess::SetDiskSerial(nullptr);
  const auto real = ReportClient();
  const std::string realHwid = real->GetHwid();
#if !defined(__APPLE__)
  // Not on macOS: the disk input there is the start of a profiler's report,
  // and this check would need it to read the same twice in a row.
  Check(realHwid == LegacyHwid(*real, HwidTestAccess::RealMacAddress(*real), HwidTestAccess::RealDiskSerial(*real)),
        "fallback: with the machine's own inputs the HWID is 3.2.0's");
#endif
  Check(realHwid.size() == 64 && real->GetHwidSource() == "legacy", "fallback: a legacy HWID from the machine's own inputs");
  const std::string realMac = HwidTestAccess::RealMacAddress(*real);
  const bool realNone = realMac == "mac-unavailable" || realMac.find_first_not_of('0') == std::string::npos;
  Check(HwidTestAccess::HwidReport(*real).back() ==
            std::pair<std::string, std::string>{"hwidFallbackAddress", realNone ? "none" : "found"},
        "fallback: hwidFallbackAddress follows the machine's own address");
}

// Only a word of the fixed lists is ever sent.
void TestReportWordsOnly() {
  {
    FakeMachine machine(NoId("timeout"), NoId("/etc/machine-id: permission denied for user name"));
    CerrCapture stderrText;
    const auto client = ReportClient();
    Check(HwidTestAccess::HwidReport(*client) ==
              Fields{{"hwidSource", "legacy"}, {"hwidFallbackReason", "error"}, {"hwidFallbackAddress", "found"}},
          "words only: a reason outside the list is reported as error");
    const auto requests = RecordRequests(*client);
    client->Login("KEY-0000");
    Check(requests->size() == 1 && (*requests)[0].second.find("permission denied") == std::string::npos &&
              (*requests)[0].second.find("\"hwidFallbackReason\":\"error\"") != std::string::npos,
          "words only: the text of the reason is not in the request");
  }
  struct Bad {
    std::string source, read, reason, address;
  };
  for (const Bad &bad : {Bad{"guess", "", "", ""}, Bad{"", "", "", ""}, Bad{"machine-id", "second", "", ""},
                         Bad{"machine-id", "", "", ""}, Bad{"legacy", "", "C:\\Users\\name", "found"},
                         Bad{"legacy", "", "timeout", "aa:bb:cc:dd:ee:ff"}, Bad{"legacy", "", "", "found"},
                         Bad{"legacy", "", "timeout", ""}}) {
    bool threw = false;
    try {
      HwidTestAccess::HwidReportFields(bad.source, bad.read, bad.reason, bad.address);
    } catch (const std::invalid_argument &) {
      threw = true;
    }
    Check(threw, "words only: HwidReportFields refuses " + bad.source + "/" + bad.read + "/" + bad.reason + "/" +
                     bad.address);
  }
  // A member of another state is never added.
  Check(HwidTestAccess::HwidReportFields("override", "late", "timeout", "found") == Fields{{"hwidSource", "override"}},
        "words only: an override reports its source alone");
  Check(HwidTestAccess::HwidReportFields("machine-id", "late", "timeout", "found") ==
            Fields{{"hwidSource", "machine-id"}, {"hwidRead", "late"}},
        "words only: a machine id reports no fallback member");
}

// Many threads need the HWID of an undecided client at once: one late read,
// one warning, one HWID.
void TestConcurrentFirstUse() {
  for (const bool fallback : {false, true}) {
    const std::string label = std::string("concurrent first use/") + (fallback ? "fallback" : "late read");
    FakeMachine machine(NoId("timeout"), fallback ? NoId("timeout") : GotId());
    machine.SlowLateRead(std::chrono::milliseconds(100));
    CerrCapture stderrText;
    const auto client = ReportClient();
    const int count = 16;
    std::vector<std::string> seen(count);
    std::vector<std::string> sources(count);
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    for (int i = 0; i < count; ++i) {
      threads.emplace_back([&, i]() {
        while (!go.load()) {
          std::this_thread::yield();
        }
        if (i % 2 == 0) {
          seen[i] = client->GetHwid();
          sources[i] = client->GetHwidSource();
        } else {
          sources[i] = client->GetHwidSource();
          seen[i] = client->CreateActivationRequest().empty() ? "" : client->GetHwid();
        }
      });
    }
    go.store(true);
    for (std::thread &thread : threads) {
      thread.join();
    }
    Check(machine.LateReads() == 1, label + ": one late read (got " + std::to_string(machine.LateReads()) + ")");
    Check(stderrText.Warnings() == (fallback ? 1 : 0), label + ": warnings (got " + stderrText.Text() + ")");
    for (int i = 0; i < count; ++i) {
      Check(!seen[i].empty() && seen[i] == seen[0], label + ": every thread saw the same HWID");
      Check(sources[i] == (fallback ? "legacy" : "machine-id"), label + ": every thread saw the same source");
    }
  }
}

// An override reads nothing, at any time.
void TestOverrideReadsNothing() {
  FakeMachine machine(GotId(), GotId());
  CerrCapture stderrText;
  const auto client = ReportClient("  seat-7  ");
  Check(HwidTestAccess::Settled(*client), "override: decided in the constructor");
  Check(client->GetHwid() == "seat-7" && client->GetHwidSource() == "override", "override: used as given, trimmed");
  Check(HwidTestAccess::HwidReport(*client) == Fields{{"hwidSource", "override"}}, "override: reported as override");
  Check(machine.ConstructionReads() == 0 && machine.LateReads() == 0, "override: the machine id is never read");
  Check(stderrText.Text().empty(), "override: nothing is written");
}

// The real read on this machine, both ways, and a real client.
void TestLiveRead() {
  HwidTestAccess::ClearHooks();
  const MachineIdRead first = HwidTestAccess::ReadOsMachineId(false);
  const MachineIdRead late = HwidTestAccess::ReadOsMachineId(true);
  Check(first.id == late.id, "live: the read in the constructor and the late read give the same id");
  const std::vector<std::string> &reasons = HwidTestAccess::HwidReportWords("fallbackReasons");
  CerrCapture stderrText;
  const auto client = ReportClient();
  Check(stderrText.Text().empty(), "live: nothing is written in the constructor");
  const Fields report = HwidTestAccess::HwidReport(*client);
  if (first.id.has_value()) {
    Check(first.reason.empty() && first.code.empty(), "live: a read that worked has no reason");
    Check(first.attempt == 1 || first.attempt == 2, "live: attempt is 1 or 2");
    Check(report == Fields{{"hwidSource", "machine-id"}, {"hwidRead", first.attempt == 2 ? "retry" : "first"}},
          "live: reported as machine-id (got " + ShowFields(report) + ")");
    Check(stderrText.Warnings() == 0, "live: no warning");
  } else {
    Check(!first.reason.empty() && std::find(reasons.begin(), reasons.end(), first.code) != reasons.end(),
          "live: a failed read has a reason and a word of the list (got " + first.code + ")");
    Check(report.size() == 3 && report[0] == std::pair<std::string, std::string>{"hwidSource", "legacy"} &&
              report[1] == std::pair<std::string, std::string>{"hwidFallbackReason", late.code},
          "live: reported as legacy with the late read's reason (got " + ShowFields(report) + ")");
    Check(stderrText.Warnings() == 1, "live: one warning at the first use (got " + stderrText.Text() + ")");
  }
  std::cout << "HWID report on this machine: " << ShowFields(report) << "\n";
}

#if defined(__APPLE__)
std::string RealIoregOutput() {
  FILE *pipe = popen("/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null", "r");
  if (pipe == nullptr) {
    return "";
  }
  std::string output;
  std::array<char, 4096> buffer{};
  std::size_t n = 0;
  while ((n = std::fread(buffer.data(), 1, buffer.size(), pipe)) > 0) {
    output.append(buffer.data(), n);
  }
  pclose(pipe);
  return output;
}
#endif

} // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    std::cerr << "usage: hwid_vectors_test <hwid_vectors.json>\n";
    return 2;
  }

  try {
    const std::string json = ReadFile(argv[1]);
    const JsonNode root = authforge::JsonReader(json).ParseDocument();
    Check(root.Get("version") != nullptr && root.Get("version")->numberValue == 3, "vectors version is 3");
    Check(Str(root.Get("prefix")) == "authforge-hwid-v2|", "vectors prefix");

    std::size_t total = 0;
    for (const auto &c : Array(root, "hwid").array) {
      const std::string name = Str(c.Get("name"));
      const std::string got = HwidTestAccess::HwidFromMachineId(Str(c.Get("appId")), Str(c.Get("machineId")));
      Check(got == Str(c.Get("hwid")), "hwid/" + name + ": got " + got);
      ++total;
    }
    for (const auto &c : Array(root, "normalize").array) {
      const std::string name = Str(c.Get("name"));
      const std::optional<std::string> got = HwidTestAccess::NormalizeMachineId(Str(c.Get("raw")));
      const std::optional<std::string> expect = OptStr(c.Get("expect"));
      Check(got == expect, "normalize/" + name + ": got " + Show(got) + ", want " + Show(expect));
      ++total;
    }
    for (const auto &c : Array(root, "ioreg").array) {
      const std::string name = Str(c.Get("name"));
      const std::optional<std::string> got = HwidTestAccess::ParseIoregPlatformUuid(Str(c.Get("output")));
      const std::optional<std::string> expect = OptStr(c.Get("expect"));
      Check(got == expect, "ioreg/" + name + ": got " + Show(got) + ", want " + Show(expect));
      ++total;
    }
    for (const auto &c : Array(root, "regQuery").array) {
      const std::string name = Str(c.Get("name"));
      const std::optional<std::string> got = HwidTestAccess::ParseRegQueryMachineGuid(Str(c.Get("output")));
      const std::optional<std::string> expect = OptStr(c.Get("expect"));
      Check(got == expect, "regQuery/" + name + ": got " + Show(got) + ", want " + Show(expect));
      ++total;
    }
    std::cout << "checked " << total << " HWID vector cases\n";

    const std::size_t reportCases = TestReportVectors(root);
    std::cout << "checked " << reportCases << " HWID report cases\n";
    TestFirstUseSettles();
    TestReportInRequests();
    TestFallback();
    TestReportWordsOnly();
    TestConcurrentFirstUse();
    TestOverrideReadsNothing();
    TestLiveRead();

    // Any 32-byte key is accepted by the constructor; no network is used.
    const std::string appId = "hwid-live-test-app";
    const std::string publicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const auto makeClient = [&](const std::string &override) {
      return std::make_unique<authforge::AuthForgeClient>(
          appId, "", publicKey, authforge::OnlineHeartbeat::Off, 900, "http://127.0.0.1:9", nullptr, 15, 0, override);
    };

    // hwidOverride is still sent verbatim (trimmed).
    const auto overridden = makeClient("  my-override  ");
    Check(overridden->GetHwid() == "my-override", "hwidOverride is used verbatim");
    Check(overridden->GetHwidSource() == "override", "GetHwidSource() is override");

    const auto client = makeClient("");
    const std::string first = client->GetHwid();
    const std::string second = makeClient("")->GetHwid();
    Check(first.size() == 64, "HWID is 64 hex chars");
    Check(first == second, "HWID is stable across clients");

    // Reinstall safety (P1-23): a reinstalled app constructs a fresh client,
    // possibly started from another working directory. It must send the same
    // HWID, or the reinstall takes a second seat.
    {
      namespace fs = std::filesystem;
      const fs::path original = fs::current_path();
      const fs::path elsewhere =
          fs::temp_directory_path() /
          ("authforge-reinstall-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
      fs::create_directories(elsewhere);
      fs::current_path(elsewhere);
      std::string fromElsewhere;
      std::string sourceElsewhere;
      try {
        const auto moved = makeClient("");
        fromElsewhere = moved->GetHwid();
        sourceElsewhere = moved->GetHwidSource();
      } catch (...) {
        fs::current_path(original);
        fs::remove_all(elsewhere);
        throw;
      }
      fs::current_path(original);
      fs::remove_all(elsewhere);
      Check(fromElsewhere == first, "HWID is the same from another working directory (reinstall)");
      Check(sourceElsewhere == client->GetHwidSource(), "HWID source is the same from another working directory");
    }

    const HwidTestAccess::MachineIdRead osRead = HwidTestAccess::ReadOsMachineId(false);
    const std::optional<std::string> &osMachineId = osRead.id;
    const std::string &reason = osRead.reason;
    const std::string source = client->GetHwidSource();
    std::cout << "HWID source on this machine: " << source << (reason.empty() ? "" : " (" + reason + ")") << "\n";
    if (osMachineId.has_value()) {
      Check(source == "machine-id", "GetHwidSource() is machine-id when the OS machine id can be read");
      Check(first == HwidTestAccess::HwidFromMachineId(appId, *osMachineId), "HWID comes from the OS machine id");
    } else {
      Check(source == "legacy" && !reason.empty(), "GetHwidSource() is legacy, with a reason, without a machine id");
    }
#if defined(_WIN32) || defined(__APPLE__)
    // MachineGuid and IOPlatformUUID are always there.
    Check(osMachineId.has_value(), "the OS machine id can be read here (" + reason + ")");
#endif

    if (argc > 2) {
      TestLegacyCommandRunner(argv[2]);
    } else {
      Check(false, "legacy runner: helper path argument missing");
    }

#if defined(__APPLE__)
    const std::optional<std::string> raw = HwidTestAccess::ParseIoregPlatformUuid(RealIoregOutput());
    Check(raw.has_value(), "live: ioreg reports IOPlatformUUID");
    const std::optional<std::string> machineId = raw.has_value() ? HwidTestAccess::NormalizeMachineId(*raw) : std::nullopt;
    Check(machineId.has_value(), "live: IOPlatformUUID normalizes");
    if (machineId.has_value()) {
      const std::string expected = HwidTestAccess::HwidFromMachineId(appId, *machineId);
      Check(first == expected, "live: client HWID equals HwidFromMachineId(appId, IOPlatformUUID)");
    }
    std::cout << "macOS live HWID check ran\n";
#else
    std::cout << "macOS live HWID check skipped (not macOS)\n";
#endif
  } catch (const std::exception &exc) {
    std::cerr << "FAIL: exception: " << exc.what() << "\n";
    return 1;
  }

  if (g_failures != 0) {
    std::cerr << g_failures << " failure(s)\n";
    return 1;
  }
  std::cout << "hwid_vectors_test: all checks passed\n";
  return 0;
}
