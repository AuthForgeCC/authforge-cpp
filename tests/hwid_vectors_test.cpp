// Conformance test for HWID v2.
//
// Runs every case in hwid_vectors.json (hwid, normalize, ioreg, regQuery)
// through the SDK helpers, and on macOS checks the live HWID against the real
// ioreg output. The "report" section and the tests after it cover a client
// whose machine id cannot be read in the constructor: the read at the first
// use of the HWID, the fallback, and what a request says about its HWID.
// "macosDiskInput" pins the disk input of the legacy fingerprint on macOS,
// and "unusable" the machines that have no usable device ID
// (hwid_override_required).
// Built with -DAUTHFORGE_BUILD_TESTS=ON and run through ctest.
//
// The SDK keeps its JSON reader private; including the implementation file
// here gives the test access to it for reading the vector fixture without
// adding a JSON dependency.
//
// Before it, the system headers 3.2.0 read the network address and the
// processor with: the test holds its own copy of those readers
// (OldMacAddress, OldCpuInfo). On Windows winsock2.h has to come first.
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <intrin.h>
#endif

#include "../authforge_offline.cpp"

#if defined(__linux__) || defined(__APPLE__)
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/types.h>
#endif
#if defined(__APPLE__)
#include <net/if_dl.h>
#include <sys/sysctl.h>
#endif

#include <openssl/sha.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <streambuf>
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
  static void SetDiskTimedOut(std::function<bool()> timedOut) {
    AuthForgeClient::HwidHooks().diskTimedOut = std::move(timedOut);
  }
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
  static std::string RealCpuInfo(const AuthForgeClient &client) { return client.SafeCpuInfo(); }
  static std::string FirstLinkAddress(const std::vector<std::pair<bool, std::vector<unsigned char>>> &addresses) {
    std::vector<AuthForgeClient::LinkAddress> list;
    for (const auto &entry : addresses) {
      AuthForgeClient::LinkAddress address;
      address.loopback = entry.first;
      address.bytes = entry.second;
      list.push_back(address);
    }
    return AuthForgeClient::FirstLinkAddress(list);
  }
  static std::string LinuxMacAddressIn(const std::filesystem::path &netPath) {
    return AuthForgeClient::LinuxMacAddressIn(netPath);
  }
  static std::string LinuxCpuInfo(const std::string &cpuinfo) { return AuthForgeClient::LinuxCpuInfo(cpuinfo); }
  static std::string WindowsCpuInfo(const std::array<int, 4> &cpuid0, unsigned long processorType) {
    return AuthForgeClient::WindowsCpuInfo(cpuid0, processorType);
  }
  static void SetTransport(AuthForgeClient &client,
                           std::function<Response(const std::string &, const std::string &, long)> transport) {
    client.transport_ = std::move(transport);
  }
  static void SetSleep(AuthForgeClient &client) {
    client.sleep_ = [](std::chrono::seconds) {};
  }
  static std::string RunLegacyCommand(const std::string &program, const std::vector<std::string> &args,
                                      std::chrono::milliseconds limit, bool *timedOut = nullptr) {
    return AuthForgeClient::RunLegacyCommand(program, args, limit, timedOut);
  }
  static std::string LegacyCommandOutput(const std::string &raw, bool started, bool exitedZero) {
    return AuthForgeClient::LegacyCommandOutput(raw, started, exitedZero);
  }
  static std::string MacosDiskInput(const std::string &report) { return AuthForgeClient::MacosDiskInput(report); }
  static std::string RunMacosStorageReport(const std::string &program, const std::vector<std::string> &args,
                                           std::chrono::milliseconds limit, bool *timedOut = nullptr) {
    return AuthForgeClient::RunMacosStorageReport(program, args, limit, timedOut);
  }
  static bool IsUsableFallback(const std::string &mac, const std::string &disk) {
    return AuthForgeClient::IsUsableFallback(mac, disk);
  }
  static bool IsMissingDiskInput(const std::string &disk) { return AuthForgeClient::IsMissingDiskInput(disk); }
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
// at the first use gives, and the network address and the disk input of its
// legacy fingerprint. Counts the reads. The hooks are cleared when it goes.
class FakeMachine {
public:
  FakeMachine(MachineIdRead construction, MachineIdRead late, std::string mac = kFakeMac,
              std::string disk = kFakeDisk)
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
    HwidTestAccess::SetDiskSerial([disk]() { return disk; });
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

// The code of the AuthForgeError that `call` throws; a word in brackets when it
// throws something else or nothing.
std::string ThrownCode(const std::function<void()> &call, std::string *what = nullptr) {
  try {
    call();
  } catch (const authforge::AuthForgeError &error) {
    if (what != nullptr) {
      *what = error.what();
    }
    return error.isFatal() ? error.code() : "(transient) " + error.code();
  } catch (const std::exception &exc) {
    return std::string("(another exception) ") + exc.what();
  }
  return "(nothing thrown)";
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
  const std::string realMac = HwidTestAccess::RealMacAddress(*real);
  const std::string realDisk = HwidTestAccess::RealDiskSerial(*real);
  const bool realNone = realMac == "mac-unavailable" || realMac.find_first_not_of('0') == std::string::npos;
  if (realNone && (realDisk == "empty" || realDisk == "unavailable" || realDisk == "disk-unavailable")) {
    // A container without a network, for example: no fingerprint to use.
    Check(realHwid.empty() && real->GetHwidSource() == "unavailable",
          "fallback: without an address and a disk input of its own this machine has no HWID (got " + realHwid + ")");
    std::cout << "this machine has no usable fallback fingerprint (mac " << realMac << ", disk " << realDisk << ")\n";
    return;
  }
  // The inputs are read a second time here, so this also holds the disk
  // input to reading the same twice in a row (on macOS, where it used to
  // hold the free space, it now does).
  Check(realHwid == LegacyHwid(*real, realMac, realDisk), "fallback: the HWID is the fingerprint of the machine's own inputs");
  Check(realHwid.size() == 64 && real->GetHwidSource() == "legacy", "fallback: a legacy HWID from the machine's own inputs");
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
  if (client->GetHwidSource() == "unavailable") {
    // No machine id, no network address and no disk input (a container
    // without a network): this machine has no HWID.
    Check(!first.id.has_value() && client->GetHwid().empty(), "live: no machine id and no HWID");
    Check(ThrownCode([&]() { HwidTestAccess::HwidReport(*client); }) == "hwid_override_required", "live: no report");
    Check(stderrText.Warnings() == 0 && stderrText.Text().find("AuthForge: this machine has no usable device ID (") == 0,
          "live: the line that says to set hwidOverride (got " + stderrText.Text() + ")");
    std::cout << "HWID report on this machine: none (no usable device ID)\n";
    return;
  }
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

// ---------------------------------------------------------------------------
// The disk input of the legacy fingerprint on macOS, and a machine without a
// usable device ID
// ---------------------------------------------------------------------------

// hwid_vectors.json, "macosDiskInput": every report gives the expected disk
// input, through the pure function and through the process runner a Mac
// uses, on every OS.
std::size_t TestMacosDiskInput(const JsonNode &root, const std::string &helper) {
  const JsonNode &section = Need(root, "macosDiskInput");
  Check(Strings(Need(section, "command")) == std::vector<std::string>{"/usr/sbin/system_profiler", "SPStorageDataType"},
        "macos disk: the command of the vectors is the one the SDK runs");
  std::size_t total = 0;
  std::string dataVolume;
  std::string otherFreeSpace;
  for (const JsonNode &c : Need(section, "cases").array) {
    const std::string name = Str(c.Get("name"));
    const std::string report = Str(c.Get("report"));
    const std::string want = Str(c.Get("expected"));
    const std::string got = HwidTestAccess::MacosDiskInput(report);
    Check(got == want, "macos disk/" + name + ": got \"" + got + "\", want \"" + want + "\"");
    const std::string ran = HwidTestAccess::RunMacosStorageReport(helper, {report.empty() ? std::string("-") : Hex(report)},
                                                                  std::chrono::seconds(10));
    Check(ran == want, "macos disk/" + name + ": through the process runner got \"" + ran + "\", want \"" + want + "\"");
    if (name == "data_volume") {
      dataVolume = report;
    } else if (name == "data_volume_other_free_space") {
      otherFreeSpace = report;
    }
    ++total;
  }
  Check(!dataVolume.empty() && !otherFreeSpace.empty(), "macos disk: the two reports that differ in free space are there");

  // The command's failures are what they were: "unavailable" when it is not
  // there, runs past its deadline or fails without output; "empty" when it
  // prints nothing; and what it printed counts when it exits non-zero.
  Check(HwidTestAccess::RunMacosStorageReport(helper + "-missing", {}, std::chrono::seconds(10)) == "unavailable",
        "macos disk: a missing program is unavailable");
  Check(HwidTestAccess::RunMacosStorageReport(helper, {"-", "3"}, std::chrono::seconds(10)) == "unavailable",
        "macos disk: no output and a non-zero status is unavailable");
  Check(HwidTestAccess::RunMacosStorageReport(helper, {"-", "0"}, std::chrono::seconds(10)) == "empty",
        "macos disk: no output is empty");
  Check(HwidTestAccess::RunMacosStorageReport(helper, {Hex(dataVolume), "3"}, std::chrono::seconds(10)) ==
            "7b1d9c2e-3f4a-4b5c-8d6e-9f0a1b2c3d4e",
        "macos disk: a report with a non-zero status is read");
  const auto started = std::chrono::steady_clock::now();
  const std::string slow =
      HwidTestAccess::RunMacosStorageReport(helper, {Hex(dataVolume), "0", "1", "8"}, std::chrono::seconds(1));
  Check(slow == "unavailable", "macos disk: past the deadline is unavailable (got \"" + slow + "\")");
  Check(std::chrono::steady_clock::now() - started < std::chrono::seconds(5), "macos disk: the deadline stops the program");

  // Windows and Linux are untouched: their runner still gives the first 256
  // characters of the compacted output, as 2.0.1's did, whatever the output
  // is. (That value of a storage report holds the free space, which is why
  // macOS no longer uses it.)
  for (const std::string *report : {&dataVolume, &otherFreeSpace}) {
    const std::string cut = OldJoinAndCompactWhitespace(*report).substr(0, 256);
    const std::string now = HwidTestAccess::RunLegacyCommand(helper, {Hex(*report)}, std::chrono::seconds(10));
    Check(now == cut && cut.size() == 256 && cut.find("Free: ") != std::string::npos,
          "legacy runner: the first 256 characters of the compacted output (got \"" + now + "\")");
    Check(now == OldRunCommand("\"" + helper + "\" " + Hex(*report)), "legacy runner: as 2.0.1 read the same output");
  }
  Check(HwidTestAccess::RunLegacyCommand(helper, {Hex(dataVolume)}, std::chrono::seconds(10)) !=
            HwidTestAccess::RunLegacyCommand(helper, {Hex(otherFreeSpace)}, std::chrono::seconds(10)),
        "legacy runner: the old value of a storage report changes with the free space");
#if defined(_WIN32) || defined(__linux__)
  {
    // The machine's own disk input is the one 2.0.1's command line gave.
    HwidTestAccess::ClearHooks();
    const auto client = ReportClient("unused");
#if defined(_WIN32)
    const std::string before = OldRunCommand("wmic diskdrive get serialnumber");
#else
    const std::string before = OldRunCommand("lsblk -ndo SERIAL");
#endif
    const std::string now = HwidTestAccess::RealDiskSerial(*client);
    Check(now == before, "disk input: this machine's is 2.0.1's (got \"" + now + "\", 2.0.1 got \"" + before + "\")");
  }
#endif
#if defined(__APPLE__)
  {
    // This Mac's own disk input: the same on two runs of the profiler, and a
    // volume UUID (or one of the two words for a report without one).
    HwidTestAccess::ClearHooks();
    const auto client = ReportClient("unused");
    const std::string first = HwidTestAccess::RealDiskSerial(*client);
    const std::string second = HwidTestAccess::RealDiskSerial(*client);
    Check(first == second, "disk input: this Mac's reads the same twice (got \"" + first + "\" and \"" + second + "\")");
    const bool isUuid = HwidTestAccess::MacosDiskInput("Mount Point: /\nVolume UUID: " + first + "\n") == first;
    Check(isUuid || first == "empty" || first == "unavailable", "disk input: this Mac's is a volume UUID (got \"" + first + "\")");
    std::cout << "macOS disk input on this machine: " << first << "\n";
  }
#endif
  return total;
}

// Signs offline license files for kReportAppId with a key of its own.
class FileSigner {
public:
  FileSigner() {
    const std::array<unsigned char, crypto_sign_SEEDBYTES> seed{5};
    crypto_sign_seed_keypair(publicKey_.data(), secretKey_.data(), seed.data());
  }
  std::string PublicKey() const { return Base64(publicKey_.data(), publicKey_.size()); }
  // A file without an end, for the devices of `hwidPolicy` (a JSON object).
  std::string File(const std::string &hwidPolicy) const {
    const std::string payload =
        std::string("{\"v\":1,\"typ\":\"authforge-license\",\"appId\":\"") + kReportAppId +
        "\",\"licenseKey\":\"KEY-0000\",\"jti\":\"00000000-0000-4000-8000-000000000205\",\"kid\":\"kid-test-0001\","
        "\"issuedAt\":\"2026-09-11T11:00:00.000Z\",\"expiresAt\":null,\"hwid\":" +
        hwidPolicy + "}";
    const std::string encoded = Base64(reinterpret_cast<const unsigned char *>(payload.data()), payload.size());
    std::array<unsigned char, crypto_sign_BYTES> signature{};
    crypto_sign_detached(signature.data(), nullptr, reinterpret_cast<const unsigned char *>(encoded.data()),
                         encoded.size(), secretKey_.data());
    return std::string("-----BEGIN AUTHFORGE LICENSE-----\nVersion: 1\nApp-Id: ") + kReportAppId +
           "\nLicense: KEY-0000\nKey-Id: kid-test-0001\nExpires-At: never\n\n" + encoded +
           "\n-----END AUTHFORGE LICENSE-----\n-----BEGIN AUTHFORGE SIGNATURE-----\n" +
           Base64(signature.data(), signature.size()) + "\n-----END AUTHFORGE SIGNATURE-----\n";
  }

private:
  static std::string Base64(const unsigned char *data, std::size_t size) {
    std::string out(sodium_base64_encoded_len(size, sodium_base64_VARIANT_ORIGINAL), '\0');
    sodium_bin2base64(out.data(), out.size(), data, size, sodium_base64_VARIANT_ORIGINAL);
    out.resize(std::strlen(out.c_str()));
    return out;
  }
  std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> publicKey_{};
  std::array<unsigned char, crypto_sign_SECRETKEYBYTES> secretKey_{};
};

const char *const kOverrideDocs = "https://docs.authforge.cc/features/hwid-override";

// Why a pretend machine whose reads fail with `code` has no usable device ID,
// as the SDK words it.
std::string UnusableWhy(const std::string &code) {
  return "the OS machine id could not be read (test: " + code +
         ") and the fallback fingerprint has no network address and no disk serial, so it would be the same on every "
         "machine with this processor";
}

// hwid_vectors.json, "unusable": the code, the source, the disk inputs that
// count as missing, and every pair of a network address and a disk input,
// through the rule and through a client whose machine id cannot be read.
std::size_t TestUnusableVectors(const JsonNode &root) {
  const JsonNode &section = Need(root, "unusable");
  const std::string code = Str(section.Get("code"));
  const std::string source = Str(section.Get("source"));
  Check(code == "hwid_override_required" && source == "unavailable", "unusable: the code and the source of the vectors");
  const std::vector<std::string> missing = Strings(Need(section, "missingDiskInputs"));
  Check(missing == std::vector<std::string>{"empty", "unavailable", "disk-unavailable"}, "unusable: the missing disk inputs");
  for (const std::string &disk : missing) {
    Check(HwidTestAccess::IsMissingDiskInput(disk), "unusable: " + disk + " is a missing disk input");
  }
  std::size_t total = 0;
  std::size_t unusableCases = 0;
  for (const JsonNode &c : Need(section, "macDisk").array) {
    const std::string name = "unusable/" + Str(c.Get("name"));
    const std::string mac = Str(c.Get("mac"));
    const std::string disk = Str(c.Get("disk"));
    const JsonNode *usableNode = c.Get("usable");
    if (usableNode == nullptr || usableNode->kind != JsonNode::Kind::Bool) {
      throw std::runtime_error("vectors: " + name + " has no usable");
    }
    const bool usable = usableNode->boolValue;
    Check(HwidTestAccess::IsUsableFallback(mac, disk) == usable, name + ": the rule");

    FakeMachine machine(NoId("no-file"), NoId("no-file"), mac, disk);
    CerrCapture stderrText;
    const auto client = ReportClient();
    const auto requests = RecordRequests(*client);
    Check(!client->Login("KEY-0000"), name + ": the login fails (refused by the test's server, or not sent)");
    const std::optional<authforge::AuthForgeFailure> failure = client->GetLastFailure();
    if (usable) {
      // Byte for byte the fingerprint of 3.2.0, and the request goes out.
      const bool noAddress = mac == "mac-unavailable" || mac.find_first_not_of('0') == std::string::npos;
      Check(client->GetHwidSource() == "legacy", name + ": the source is legacy (got " + client->GetHwidSource() + ")");
      Check(client->GetHwid() == LegacyHwid(*client, mac, disk), name + ": the HWID is 3.2.0's fingerprint");
      Check(HwidTestAccess::HwidReport(*client) == Fields{{"hwidSource", "legacy"},
                                                         {"hwidFallbackReason", "no-file"},
                                                         {"hwidFallbackAddress", noAddress ? "none" : "found"}},
            name + ": the report");
      Check(requests->size() == 1 &&
                requests->front().second.find("\"hwid\":\"" + client->GetHwid() + "\"") != std::string::npos,
            name + ": one request, with the HWID");
      Check(failure.has_value() && failure->code == "invalid_key", name + ": the server's answer is the failure");
      Check(stderrText.Warnings() == 1 && stderrText.Text().find("no usable device ID") == std::string::npos,
            name + ": the fallback warning and nothing else (got " + stderrText.Text() + ")");
    } else {
      ++unusableCases;
      Check(client->GetHwidSource() == source, name + ": the source is " + source + " (got " + client->GetHwidSource() + ")");
      Check(client->GetHwid().empty(), name + ": no HWID (got " + client->GetHwid() + ")");
      Check(requests->empty(), name + ": no request is sent");
      Check(failure.has_value() && failure->code == code, name + ": the failure's code is " + code);
      Check(stderrText.Warnings() == 0 &&
                stderrText.Text() == "AuthForge: this machine has no usable device ID (" + UnusableWhy("no-file") +
                                         "); set hwidOverride. See " + kOverrideDocs + "\n",
            name + ": one line on stderr (got " + stderrText.Text() + ")");
    }
    Check(machine.ConstructionReads() == 1 && machine.LateReads() == 1, name + ": one read each");
    ++total;
  }
  Check(unusableCases == 6, "unusable: six cases of the vectors have no usable device ID");
  return total;
}

// Every call of a client without a usable device ID: what it returns or
// throws, and that nothing is sent.
void TestUnusableClient() {
  const std::string code = "hwid_override_required";
  const FileSigner signer;
  const std::string anyFile = signer.File("{\"mode\":\"any\"}");
  const std::string boundFile = signer.File("{\"mode\":\"bound\",\"hwids\":[\"seat-1\"]}");
  const auto makeClient = [&signer](std::vector<std::pair<std::string, std::string>> *failures,
                                    const std::string &override = "") {
    return std::make_unique<authforge::AuthForgeClient>(
        kReportAppId, "", signer.PublicKey(), authforge::OnlineHeartbeat::Off, 900, "http://127.0.0.1:9",
        [failures](const std::string &reason, const std::exception *exc) {
          const auto *error = dynamic_cast<const authforge::AuthForgeError *>(exc);
          failures->emplace_back(reason, error != nullptr ? error->code() : std::string("(not an AuthForgeError)"));
        },
        15, 0, override);
  };
  using Failures = std::vector<std::pair<std::string, std::string>>;

  // The files are good ones: a client whose HWID is the bound one takes both.
  {
    Failures failures;
    const auto seat = makeClient(&failures, "seat-1");
    Check(seat->VerifyLicenseFile(anyFile).ok && seat->VerifyLicenseFile(boundFile).ok, "unusable: the test's files verify");
    Check(seat->LoginFromFile(boundFile) && failures.empty(), "unusable: the bound file logs its device in");
  }

  FakeMachine machine(NoId("no-file"), NoId("no-file"), "mac-unavailable", "empty");
  CerrCapture stderrText;
  Failures failures;
  const auto client = makeClient(&failures);
  const auto requests = RecordRequests(*client);
  Check(stderrText.Text().empty() && !HwidTestAccess::Settled(*client), "unusable: nothing is decided or written in the constructor");

  const std::string line = "AuthForge: this machine has no usable device ID (" + UnusableWhy("no-file") +
                           "); set hwidOverride. See " + kOverrideDocs + "\n";
  const std::string message = code + ": this machine has no usable device ID: " + UnusableWhy("no-file") +
                              ". Set hwidOverride to an identifier you control. See " + kOverrideDocs;
  const std::string *reference = &client->GetHwid();
  Check(reference->empty(), "unusable: GetHwid() is empty (got " + *reference + ")");
  Check(stderrText.Text() == line, "unusable: one line on stderr at the first use (got " + stderrText.Text() + ")");
  Check(client->GetHwidSource() == "unavailable", "unusable: GetHwidSource() is unavailable");
  Check(!authforge::IsTransientErrorCode(code), "unusable: the code is definitive");

  // Login(): false, the code, the callback.
  Check(!client->Login("KEY-0000"), "unusable: Login() returns false");
  std::optional<authforge::AuthForgeFailure> failure = client->GetLastFailure();
  Check(failure.has_value() && failure->reason == "login_failed" && failure->code == code && failure->message == message,
        "unusable: Login()'s failure (got " + (failure.has_value() ? failure->message : std::string("none")) + ")");
  Check(failures == Failures{{"login_failed", code}}, "unusable: onFailure gets login_failed with the code");
  Check(!client->IsAuthenticated(), "unusable: no session after Login()");

  // ValidateLicense(): the failure with the code.
  const authforge::ValidateLicenseResult validated = client->ValidateLicense("KEY-0000");
  Check(!validated.valid && validated.errorCode == code && validated.errorMessage == message,
        "unusable: ValidateLicense() (got " + validated.errorCode + ")");

  // ActivateOffline(), SelfBan() and CreateActivationRequest() throw.
  std::string what;
  Check(ThrownCode([&]() { client->ActivateOffline("KEY-0000"); }, &what) == code && what == message,
        "unusable: ActivateOffline() throws the code (got " + what + ")");
  Check(ThrownCode([&]() { client->SelfBan("KEY-0000"); }) == code, "unusable: SelfBan() with a key throws the code");
  Check(ThrownCode([&]() { client->SelfBan("", "a-session-token"); }) == code,
        "unusable: SelfBan() with a session token throws the code");
  Check(ThrownCode([&]() { client->CreateActivationRequest(); }) == code, "unusable: CreateActivationRequest() throws the code");
  Check(ThrownCode([&]() { HwidTestAccess::HwidReport(*client); }) == code, "unusable: there is no report");

  // Files: one for any device is good, one bound to devices is not.
  Check(client->VerifyLicenseFile(anyFile).ok, "unusable: a file for any device verifies");
  const authforge::VerifyLicenseFileResult bound = client->VerifyLicenseFile(boundFile);
  Check(!bound.ok && bound.error == "hwid_mismatch", "unusable: a bound file is hwid_mismatch (got " + bound.error + ")");
  Check(!client->LoginFromFile(boundFile), "unusable: LoginFromFile() refuses a bound file");
  failure = client->GetLastFailure();
  Check(failure.has_value() && failure->reason == "offline_login_failed" && failure->code == code &&
            failure->message == message,
        "unusable: the bound file's failure is the code");
  Check(failures.size() == 2 && failures.back() == std::pair<std::string, std::string>{"offline_login_failed", code},
        "unusable: onFailure gets offline_login_failed with the code");
  Check(!client->IsAuthenticated(), "unusable: no session from a bound file");
  Check(client->LoginFromFile(anyFile), "unusable: LoginFromFile() takes a file for any device");
  Check(client->IsAuthenticated() && client->GetSessionKind() == authforge::SessionKind::Offline && failures.size() == 2,
        "unusable: an offline session from that file");
  Check(ThrownCode([&]() { client->SelfBan("KEY-0000"); }) == code, "unusable: SelfBan() still throws the code");

  Check(requests->empty(), "unusable: no request was sent (got " + std::to_string(requests->size()) + ")");
  Check(machine.ConstructionReads() == 1 && machine.LateReads() == 1, "unusable: one read each");
  Check(stderrText.Text() == line, "unusable: the line is written once");
  Check(&client->GetHwid() == reference && reference->empty(), "unusable: the reference from GetHwid() stays valid and empty");

  // With the real transport and a closed port: a request would end as
  // network_error after its retry. The code comes back at once.
  {
    Failures closedFailures;
    const auto closed = makeClient(&closedFailures);
    const auto started = std::chrono::steady_clock::now();
    Check(!closed->Login("KEY-0000") && closed->GetLastFailure().has_value() && closed->GetLastFailure()->code == code,
          "unusable: Login() against a closed port is the code, not network_error");
    Check(closed->ValidateLicense("KEY-0000").errorCode == code, "unusable: ValidateLicense() against a closed port");
    Check(ThrownCode([&]() { closed->ActivateOffline("KEY-0000"); }) == code, "unusable: ActivateOffline() against a closed port");
    Check(std::chrono::steady_clock::now() - started < std::chrono::seconds(1), "unusable: no connection is tried");
  }

  // An override is all it takes.
  {
    Failures overrideFailures;
    const auto overridden = makeClient(&overrideFailures, "container-17");
    const auto sent = RecordRequests(*overridden);
    overridden->Login("KEY-0000");
    Check(overridden->GetHwid() == "container-17" && overridden->GetHwidSource() == "override" && sent->size() == 1 &&
              sent->front().second.find("\"hwid\":\"container-17\"") != std::string::npos,
          "unusable: with hwidOverride the same machine sends its request");
    Check(machine.ConstructionReads() == 2 && machine.LateReads() == 2, "unusable: an override reads nothing");
  }
}

// Sixteen threads at the first use on a machine without a usable device ID:
// one late read, one line, and every thread sees no HWID.
void TestConcurrentUnusable() {
  FakeMachine machine(NoId("timeout"), NoId("timeout"), "000000000000", "unavailable");
  machine.SlowLateRead(std::chrono::milliseconds(100));
  CerrCapture stderrText;
  const auto client = ReportClient();
  const int count = 16;
  std::vector<std::string> seen(count, "unset");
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
        sources[i] = ThrownCode([&]() { client->CreateActivationRequest(); });
        seen[i] = client->GetHwid();
      }
    });
  }
  go.store(true);
  for (std::thread &thread : threads) {
    thread.join();
  }
  Check(machine.LateReads() == 1, "concurrent unusable: one late read (got " + std::to_string(machine.LateReads()) + ")");
  const std::string text = stderrText.Text();
  Check(text.find("no usable device ID") != std::string::npos &&
            text.find("no usable device ID") == text.rfind("no usable device ID") && stderrText.Warnings() == 0,
        "concurrent unusable: one line (got " + text + ")");
  for (int i = 0; i < count; ++i) {
    Check(seen[i].empty(), "concurrent unusable: every thread saw no HWID");
    Check(sources[i] == (i % 2 == 0 ? "unavailable" : "hwid_override_required"),
          "concurrent unusable: every thread saw the same state (got " + sources[i] + ")");
  }
}

// ---------------------------------------------------------------------------
// The line on stderr is written after the HWID is decided, the accessors
// never throw, a disk command that ran out of time decides nothing, and how
// the network address and the processor are read
// ---------------------------------------------------------------------------

// A stand-in for an app's own stderr writer that puts the device ID on each
// line: every write asks the client for its HWID and its source (not while
// it is already asking, so that a line written by that question ends the
// test with a failure and not with a full stack).
class AskingBuffer : public std::streambuf {
public:
  std::function<void()> ask;
  std::string text;

protected:
  int_type overflow(int_type ch) override {
    if (!traits_type::eq_int_type(ch, traits_type::eof())) {
      text.push_back(traits_type::to_char_type(ch));
      Ask();
    }
    return traits_type::not_eof(ch);
  }
  std::streamsize xsputn(const char *data, std::streamsize count) override {
    text.append(data, static_cast<std::size_t>(count));
    Ask();
    return count;
  }

private:
  void Ask() {
    if (ask && !asking_) {
      asking_ = true;
      ask();
      asking_ = false;
    }
  }
  bool asking_ = false;
};

// The first use of the HWID with such a writer on std::cerr, on another
// thread and with a deadline: a writer that waits for the lock the settling
// call holds would hang for ever.
void TestStderrWriterAsksForTheHwid() {
  struct Path {
    std::string name;
    std::string mac;
    std::string disk;
    bool diskTimedOut;
    std::string source;
    std::string line;
  };
  const std::string refusal = "AuthForge: this machine has no usable device ID (" + UnusableWhy("no-file") +
                              "); set hwidOverride. See " + kOverrideDocs + "\n";
  const std::string undecided =
      std::string("AuthForge: this machine has no usable device ID (the OS machine id could not be read (test: ") +
      "no-file), the fallback fingerprint has no network address, and the disk command did not answer in time; the " +
      "SDK reads again at the next call that needs the HWID); set hwidOverride. See " + kOverrideDocs + "\n";
  const std::vector<Path> paths = {
      {"fallback", kFakeMac, kFakeDisk, false, "legacy",
       "AuthForge: could not read the OS machine id (test: no-file); using the legacy fingerprint as the HWID\n"},
      {"refusal", "mac-unavailable", "empty", false, "unavailable", refusal},
      {"disk command out of time", "mac-unavailable", "unavailable", true, "unavailable", undecided},
  };
  for (const Path &path : paths) {
    const std::string label = "stderr writer/" + path.name;
    FakeMachine machine(NoId("no-file"), NoId("no-file"), path.mac, path.disk);
    const bool timedOut = path.diskTimedOut;
    HwidTestAccess::SetDiskTimedOut([timedOut]() { return timedOut; });
    // Shared with the thread: it keeps them when it hangs and is left behind.
    struct State {
      std::unique_ptr<authforge::AuthForgeClient> client;
      AskingBuffer buffer;
      std::vector<std::pair<std::string, std::string>> seen;
      // Whether the HWID was decided each time the writer had its answer.
      std::vector<bool> decidedWhenSeen;
      std::string hwid;
      std::string source;
      std::promise<void> done;
    };
    const auto state = std::make_shared<State>();
    state->client = ReportClient();
    State *raw = state.get();
    state->buffer.ask = [raw]() {
      raw->seen.emplace_back(raw->client->GetHwid(), raw->client->GetHwidSource());
      raw->decidedWhenSeen.push_back(HwidTestAccess::Settled(*raw->client));
    };
    std::future<void> done = state->done.get_future();
    std::streambuf *const before = std::cerr.rdbuf(&state->buffer);
    std::thread worker([state]() {
      state->hwid = state->client->GetHwid();
      state->source = state->client->GetHwidSource();
      state->done.set_value();
    });
    const bool finished = done.wait_for(std::chrono::seconds(10)) == std::future_status::ready;
    std::cerr.rdbuf(before);
    Check(finished, label + ": the first use returns while the writer asks for the HWID (it hangs)");
    if (!finished) {
      worker.detach();
      continue;
    }
    worker.join();
    const std::string expected =
        path.source == "legacy" ? LegacyHwid(*state->client, path.mac, path.disk) : std::string();
    Check(state->hwid == expected && state->source == path.source,
          label + ": GetHwid() and GetHwidSource() (got " + state->hwid + ", " + state->source + ")");
    Check(state->buffer.text == path.line, label + ": the line, once (got " + state->buffer.text + ")");
    Check(!state->seen.empty(), label + ": the writer asked");
    for (const auto &seen : state->seen) {
      Check(seen.first == expected && seen.second == path.source,
            label + ": the writer got the decided value (got " + seen.first + ", " + seen.second + ")");
    }
    Check(HwidTestAccess::Settled(*state->client) == !path.diskTimedOut, label + ": decided, or left open by a timeout");
    if (path.diskTimedOut) {
      // Nothing is decided, so the writer's two questions each read again:
      // they got in, past the lock of the call that wrote the line.
      Check(machine.LateReads() == 2 + 2 * static_cast<int>(state->seen.size()),
            label + ": the writer's questions read again (late reads: " + std::to_string(machine.LateReads()) + ")");
    } else {
      Check(std::find(state->decidedWhenSeen.begin(), state->decidedWhenSeen.end(), false) == state->decidedWhenSeen.end(),
            label + ": the HWID was decided before the line was written");
      Check(machine.LateReads() == 1, label + ": one late read (got " + std::to_string(machine.LateReads()) + ")");
    }
  }
}

// GetHwid() and GetHwidSource() are noexcept: when the settling throws they
// answer "" and "unavailable", decide nothing, and the next call tries again.
void TestAccessorsNeverThrow() {
  FakeMachine machine(NoId("no-file"), GotId());
  const auto throws = std::make_shared<std::atomic<int>>(2);
  const auto lateReads = std::make_shared<std::atomic<int>>(0);
  HwidTestAccess::SetMachineIdReader([throws, lateReads](bool late) -> MachineIdRead {
    if (!late) {
      return NoId("no-file");
    }
    ++*lateReads;
    if (throws->fetch_sub(1) > 0) {
      throw std::runtime_error("test: the read of the machine id threw");
    }
    return GotId();
  });
  CerrCapture stderrText;
  const auto client = ReportClient();
  const std::string *first = &client->GetHwid();
  Check(first->empty() && !HwidTestAccess::Settled(*client), "accessors: GetHwid() is empty when the settling threw");
  const std::string *source = &client->GetHwidSource();
  Check(*source == "unavailable" && !HwidTestAccess::Settled(*client),
        "accessors: GetHwidSource() is unavailable when the settling threw (got " + *source + ")");
  Check(lateReads->load() == 2, "accessors: each call tried again");
  const std::string &settled = client->GetHwid();
  Check(settled == HwidTestAccess::HwidFromMachineId(kReportAppId, kFakeMachineId) && HwidTestAccess::Settled(*client) &&
            client->GetHwidSource() == "machine-id" && lateReads->load() == 3,
        "accessors: the next call decides (got " + settled + ")");
  Check(first != &settled && first->empty() && *source == "unavailable",
        "accessors: what the earlier calls returned is not the client's own string and does not change");
  Check(stderrText.Text().empty(), "accessors: nothing is written (got " + stderrText.Text() + ")");

  // Every other call passes the exception on or reports it; none decides.
  *throws = 1000;
  const auto other = ReportClient();
  const auto requests = RecordRequests(*other);
  Check(!other->Login("KEY-0000") && requests->empty() && !HwidTestAccess::Settled(*other),
        "accessors: a Login() whose settling threw fails, sends nothing and decides nothing");
}

// A disk command that ran out of time is not a machine without a disk serial.
void TestDiskTimeout(const std::string &helper) {
  const std::string code = "hwid_override_required";
  const std::string why =
      "the OS machine id could not be read (test: no-file), the fallback fingerprint has no network address, and the "
      "disk command did not answer in time; the SDK reads again at the next call that needs the HWID";
  const std::string line = "AuthForge: this machine has no usable device ID (" + why + "); set hwidOverride. See " +
                           kOverrideDocs + "\n";
  const std::string message = code + ": this machine has no usable device ID: " + why +
                              ". Set hwidOverride to an identifier you control. See " + kOverrideDocs;
  // What the disk read gives, call after call; the last entry is repeated.
  struct DiskRead {
    std::string value;
    bool timedOut;
  };
  const auto script = [](std::vector<DiskRead> reads) {
    const auto at = std::make_shared<std::size_t>(0);
    const auto current = std::make_shared<DiskRead>();
    HwidTestAccess::SetDiskSerial([reads, at, current]() {
      *current = reads[(std::min)(*at, reads.size() - 1)];
      ++*at;
      return current->value;
    });
    HwidTestAccess::SetDiskTimedOut([current]() { return current->timedOut; });
    return at;
  };
  const FileSigner signer;
  const std::string boundFile = signer.File("{\"mode\":\"bound\",\"hwids\":[\"seat-1\"]}");
  const std::string anyFile = signer.File("{\"mode\":\"any\"}");
  const auto signedClient = [&signer]() {
    return std::make_unique<authforge::AuthForgeClient>(kReportAppId, "", signer.PublicKey(),
                                                        authforge::OnlineHeartbeat::Off, 900, "http://127.0.0.1:9");
  };

  {
    // Out of time for every call but the last: each call is refused and
    // reads again; then a serial gives the fingerprint 3.2.0 computed.
    const std::string label = "disk timeout/then a serial";
    FakeMachine machine(NoId("no-file"), NoId("no-file"), "mac-unavailable");
    const auto reads = script({{"unavailable", true}, {"unavailable", true}, {"unavailable", true},
                               {"unavailable", true}, {"unavailable", true}, {"unavailable", true},
                               {"WD-WCC4N0123456", false}});
    CerrCapture stderrText;
    const auto client = signedClient();
    const auto requests = RecordRequests(*client);
    const std::string *hwid = &client->GetHwid();
    Check(hwid->empty() && !HwidTestAccess::Settled(*client), label + ": GetHwid() is empty and nothing is decided");
    Check(stderrText.Text() == line, label + ": one line (got " + stderrText.Text() + ")");
    Check(client->GetHwidSource() == "unavailable" && !HwidTestAccess::Settled(*client), label + ": GetHwidSource()");
    Check(!client->Login("KEY-0000"), label + ": Login() fails");
    const std::optional<authforge::AuthForgeFailure> failure = client->GetLastFailure();
    Check(failure.has_value() && failure->code == code && failure->message == message,
          label + ": Login()'s failure (got " + (failure.has_value() ? failure->message : std::string("none")) + ")");
    const authforge::ValidateLicenseResult validated = client->ValidateLicense("KEY-0000");
    Check(!validated.valid && validated.errorCode == code && validated.errorMessage == message, label + ": ValidateLicense()");
    std::string what;
    Check(ThrownCode([&]() { client->CreateActivationRequest(); }, &what) == code && what == message,
          label + ": CreateActivationRequest() throws the code");
    const authforge::VerifyLicenseFileResult bound = client->VerifyLicenseFile(boundFile);
    Check(!bound.ok && bound.error == "hwid_mismatch", label + ": a bound file is hwid_mismatch (got " + bound.error + ")");
    Check(requests->empty() && !HwidTestAccess::Settled(*client), label + ": nothing sent, nothing decided");
    Check(*reads == 6 && machine.LateReads() == 6, label + ": each call read the machine id and the disk again");
    Check(stderrText.Text() == line, label + ": the line is written once per client (got " + stderrText.Text() + ")");
    // The seventh read gives a serial.
    Check(!client->Login("KEY-0000") && requests->size() == 1, label + ": the next Login() is sent");
    Check(HwidTestAccess::Settled(*client) && client->GetHwidSource() == "legacy" &&
              client->GetHwid() == LegacyHwid(*client, "mac-unavailable", "WD-WCC4N0123456"),
          label + ": decided on 3.2.0's fingerprint of that serial (got " + client->GetHwid() + ")");
    Check(requests->size() == 1 && requests->front().second.find("\"hwid\":\"" + client->GetHwid() + "\"") != std::string::npos &&
              requests->front().second.find("\"hwidFallbackAddress\":\"none\"") != std::string::npos,
          label + ": the request carries it");
    Check(hwid->empty() && hwid != &client->GetHwid(), label + ": the string an undecided call returned stays empty");
    Check(stderrText.Warnings() == 1 && *reads == 7, label + ": the fallback warning follows, and nothing is read again");
    client->GetHwid();
    client->Login("KEY-0000");
    Check(*reads == 7 && machine.LateReads() == 7, label + ": decided for the life of the client");
  }
  {
    // A bound file while the disk command is out of time: the code, not
    // "another device".
    const std::string label = "disk timeout/files";
    FakeMachine machine(NoId("no-file"), NoId("no-file"), "000000000000");
    script({{"unavailable", true}});
    CerrCapture stderrText;
    const auto client = signedClient();
    Check(!client->LoginFromFile(boundFile), label + ": LoginFromFile() refuses a bound file");
    const std::optional<authforge::AuthForgeFailure> failure = client->GetLastFailure();
    Check(failure.has_value() && failure->reason == "offline_login_failed" && failure->code == code &&
              failure->message == message,
          label + ": with the code (got " + (failure.has_value() ? failure->message : std::string("none")) + ")");
    Check(client->LoginFromFile(anyFile) && !HwidTestAccess::Settled(*client), label + ": a file for any device logs in");
  }
  {
    const std::string label = "disk timeout/then no output";
    FakeMachine machine(NoId("no-file"), NoId("no-file"), "mac-unavailable");
    script({{"unavailable", true}, {"empty", false}});
    CerrCapture stderrText;
    const auto client = ReportClient();
    Check(client->GetHwid().empty() && !HwidTestAccess::Settled(*client), label + ": undecided after the timeout");
    Check(client->GetHwid().empty() && HwidTestAccess::Settled(*client) && client->GetHwidSource() == "unavailable",
          label + ": decided as a machine without a usable device ID");
    Check(stderrText.Text() == line + "AuthForge: this machine has no usable device ID (" + UnusableWhy("no-file") +
                                   "); set hwidOverride. See " + kOverrideDocs + "\n",
          label + ": the two lines (got " + stderrText.Text() + ")");
  }
  {
    const std::string label = "disk timeout/then the machine id";
    FakeMachine machine(NoId("no-file"), NoId("no-file"), "mac-unavailable");
    script({{"unavailable", true}});
    const auto lates = std::make_shared<int>(0);
    HwidTestAccess::SetMachineIdReader([lates](bool late) { return late && ++*lates >= 2 ? GotId() : NoId("no-file"); });
    CerrCapture stderrText;
    const auto client = ReportClient();
    Check(client->GetHwidSource() == "unavailable" && !HwidTestAccess::Settled(*client), label + ": undecided first");
    Check(client->GetHwidSource() == "machine-id" &&
              client->GetHwid() == HwidTestAccess::HwidFromMachineId(kReportAppId, kFakeMachineId),
          label + ": the machine id is read first at the next call");
    Check(HwidTestAccess::HwidReport(*client) == Fields{{"hwidSource", "machine-id"}, {"hwidRead", "late"}}, label + ": reported as late");
  }
  {
    // With a network address the fingerprint is used at once, with the word
    // "unavailable" as its disk input: what 3.2.0 did.
    const std::string label = "disk timeout/with a network address";
    FakeMachine machine(NoId("no-file"), NoId("no-file"), kFakeMac);
    const auto reads = script({{"unavailable", true}});
    CerrCapture stderrText;
    const auto client = ReportClient();
    Check(client->GetHwid() == LegacyHwid(*client, kFakeMac, "unavailable") && HwidTestAccess::Settled(*client) &&
              client->GetHwidSource() == "legacy",
          label + ": 3.2.0's fingerprint at once (got " + client->GetHwid() + ")");
    client->GetHwid();
    Check(*reads == 1 && machine.LateReads() == 1 && stderrText.Warnings() == 1 &&
              stderrText.Text().find("no usable device ID") == std::string::npos,
          label + ": one read, the fallback warning only");
  }
  {
    // Not out of time: a command that is not there or printed nothing is a
    // missing disk input for good.
    const std::string label = "disk timeout/not a timeout";
    FakeMachine machine(NoId("no-file"), NoId("no-file"), "mac-unavailable", "unavailable");
    const auto client = ReportClient();
    CerrCapture stderrText;
    Check(client->GetHwid().empty() && HwidTestAccess::Settled(*client) && client->GetHwidSource() == "unavailable",
          label + ": decided at once");
  }

  // The command runners say when the deadline passed, and only then.
  for (const bool macos : {false, true}) {
    const std::string label = std::string("disk timeout/") + (macos ? "storage report runner" : "legacy runner");
    const auto run = [macos, &helper](const std::string &program, const std::vector<std::string> &args, int seconds,
                                      bool *timedOut) {
      return macos ? HwidTestAccess::RunMacosStorageReport(program, args, std::chrono::seconds(seconds), timedOut)
                   : HwidTestAccess::RunLegacyCommand(program, args, std::chrono::seconds(seconds), timedOut);
    };
    bool timedOut = false;
    Check(run(helper, {Hex("serial\n"), "0", "1", "8"}, 1, &timedOut) == "unavailable" && timedOut,
          label + ": past the deadline is unavailable and marked as out of time");
    timedOut = true;
    Check(run(helper + "-missing", {}, 10, &timedOut) == "unavailable" && !timedOut, label + ": a missing program is not");
    timedOut = true;
    Check(run(helper, {"-", "3"}, 10, &timedOut) == "unavailable" && !timedOut, label + ": a failed run is not");
    timedOut = true;
    Check(run(helper, {"-", "0"}, 10, &timedOut) == "empty" && !timedOut, label + ": no output is not");
    timedOut = true;
    run(helper, {Hex("serial\n"), "0"}, 10, &timedOut);
    Check(!timedOut, label + ": a run in time is not");
  }
}

// 3.2.0's readers of the network address and of the processor, verbatim
// (with its helpers), for the machine the test runs on.
std::string OldTrim(const std::string &value) {
  std::size_t start = 0;
  while (start < value.size() && std::isspace(static_cast<unsigned char>(value[start])) != 0) {
    ++start;
  }
  std::size_t end = value.size();
  while (end > start && std::isspace(static_cast<unsigned char>(value[end - 1])) != 0) {
    --end;
  }
  return value.substr(start, end - start);
}

std::string OldToLower(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return value;
}

std::string OldMacAddress() {
#ifdef _WIN32
  ULONG size = 0;
  if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, nullptr, &size) != ERROR_BUFFER_OVERFLOW) {
    return "mac-unavailable";
  }
  std::vector<unsigned char> buffer(size);
  auto *addresses = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buffer.data());
  const ULONG result = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, nullptr, addresses, &size);
  if (result != NO_ERROR) {
    return "mac-unavailable";
  }
  for (IP_ADAPTER_ADDRESSES *entry = addresses; entry != nullptr; entry = entry->Next) {
    if (entry->PhysicalAddressLength == 0) {
      continue;
    }
    std::ostringstream oss;
    for (ULONG i = 0; i < entry->PhysicalAddressLength; ++i) {
      oss << std::hex << std::nouppercase;
      oss.width(2);
      oss.fill('0');
      oss << static_cast<int>(entry->PhysicalAddress[i]);
    }
    const std::string mac = oss.str();
    if (!mac.empty()) {
      return mac;
    }
  }
  return "mac-unavailable";
#elif defined(__linux__)
  namespace fs = std::filesystem;
  const fs::path netPath("/sys/class/net");
  if (!fs::exists(netPath)) {
    return "mac-unavailable";
  }
  for (const auto &entry : fs::directory_iterator(netPath)) {
    const fs::path addressPath = entry.path() / "address";
    if (!fs::exists(addressPath)) {
      continue;
    }
    std::ifstream file(addressPath);
    std::string mac;
    std::getline(file, mac);
    mac = OldToLower(OldTrim(mac));
    mac.erase(std::remove(mac.begin(), mac.end(), ':'), mac.end());
    if (!mac.empty() && mac != "000000000000") {
      return mac;
    }
  }
  return "mac-unavailable";
#elif defined(__APPLE__)
  struct ifaddrs *ifaddr = nullptr;
  if (getifaddrs(&ifaddr) != 0 || ifaddr == nullptr) {
    return "mac-unavailable";
  }

  std::string mac = "mac-unavailable";
  for (struct ifaddrs *ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
    if (ifa->ifa_addr == nullptr || (ifa->ifa_flags & IFF_LOOPBACK) != 0) {
      continue;
    }
    if (ifa->ifa_addr->sa_family != AF_LINK) {
      continue;
    }
    auto *sdl = reinterpret_cast<sockaddr_dl *>(ifa->ifa_addr);
    const unsigned char *base = reinterpret_cast<const unsigned char *>(LLADDR(sdl));
    if (sdl->sdl_alen <= 0) {
      continue;
    }
    std::ostringstream oss;
    for (int i = 0; i < sdl->sdl_alen; ++i) {
      oss << std::hex << std::nouppercase;
      oss.width(2);
      oss.fill('0');
      oss << static_cast<int>(base[i]);
    }
    mac = oss.str();
    if (!mac.empty()) {
      break;
    }
  }
  freeifaddrs(ifaddr);
  return mac;
#else
  return "mac-unavailable";
#endif
}

std::string OldCpuInfo() {
#ifdef _WIN32
  char vendor[13] = {};
#if defined(_M_IX86) || defined(_M_X64)
  int cpuInfo[4] = {0, 0, 0, 0};
  __cpuid(cpuInfo, 0);
  std::memcpy(vendor + 0, &cpuInfo[1], 4);
  std::memcpy(vendor + 4, &cpuInfo[3], 4);
  std::memcpy(vendor + 8, &cpuInfo[2], 4);
#else
  std::memcpy(vendor, "unknown", 7);
#endif

  SYSTEM_INFO sysInfo;
  GetSystemInfo(&sysInfo);
  std::ostringstream oss;
  oss << vendor << "-" << static_cast<unsigned long>(sysInfo.dwProcessorType);
  return oss.str();
#elif defined(__linux__)
  std::ifstream cpuFile("/proc/cpuinfo");
  if (!cpuFile.is_open()) {
    return "cpu-unavailable";
  }
  std::string line;
  while (std::getline(cpuFile, line)) {
    if (line.rfind("model name", 0) == 0 || line.rfind("Hardware", 0) == 0 || line.rfind("Processor", 0) == 0) {
      const std::size_t pos = line.find(':');
      if (pos != std::string::npos) {
        return OldTrim(line.substr(pos + 1));
      }
    }
  }
  cpuFile.clear();
  cpuFile.seekg(0, std::ios::beg);
  std::ostringstream all;
  all << cpuFile.rdbuf();
  const std::string compact = OldJoinAndCompactWhitespace(all.str());
  return compact.empty() ? "cpu-unavailable" : compact.substr(0, std::min<std::size_t>(compact.size(), 256));
#elif defined(__APPLE__)
  std::array<char, 256> buffer{};
  std::size_t size = buffer.size();
  if (sysctlbyname("machdep.cpu.brand_string", buffer.data(), &size, nullptr, 0) == 0 && size > 1) {
    return std::string(buffer.data());
  }
  size = buffer.size();
  if (sysctlbyname("hw.model", buffer.data(), &size, nullptr, 0) == 0 && size > 1) {
    return std::string(buffer.data());
  }
  return "cpu-unavailable";
#else
  return "cpu-unavailable";
#endif
}

// A directory shaped like /sys/class/net: one folder per interface with an
// "address" file (no file when the text is "(none)").
using Interfaces = std::vector<std::pair<std::string, std::string>>;

class FakeNetFolder {
public:
  explicit FakeNetFolder(const Interfaces &interfaces)
      : path_(std::filesystem::temp_directory_path() /
              ("authforge-net-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
    std::filesystem::create_directories(path_);
    for (const auto &entry : interfaces) {
      std::filesystem::create_directories(path_ / entry.first);
      if (entry.second != "(none)") {
        std::ofstream file(path_ / entry.first / "address", std::ios::binary);
        file << entry.second;
      }
    }
  }
  ~FakeNetFolder() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }
  FakeNetFolder(const FakeNetFolder &) = delete;
  FakeNetFolder &operator=(const FakeNetFolder &) = delete;
  const std::filesystem::path &Path() const { return path_; }
  // The interface the directory lists first.
  std::string First() const {
    for (const auto &entry : std::filesystem::directory_iterator(path_)) {
      return entry.path().filename().string();
    }
    return "";
  }

private:
  std::filesystem::path path_;
};

// Callers that wait for the lock while a read ends undecided take that
// read's answer and start no disk command of their own: eight threads, one
// read. A call that begins after the read ended reads again.
void TestCallersWaitingForAnUndecidedRead() {
  const std::string label = "disk timeout/waiting callers";
  FakeMachine machine(NoId("no-file"), NoId("no-file"), "mac-unavailable");
  const int count = 8;
  const auto diskReads = std::make_shared<std::atomic<int>>(0);
  const auto started = std::make_shared<std::atomic<int>>(0);
  HwidTestAccess::SetDiskSerial([diskReads, started, count]() {
    if (diskReads->fetch_add(1) == 0) {
      // The slow disk command: it ends after every caller has begun its
      // call, with time for each of them to reach the lock.
      const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
      while (started->load() < count && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    return std::string("unavailable");
  });
  HwidTestAccess::SetDiskTimedOut([]() { return true; });
  CerrCapture stderrText;
  const auto client = ReportClient();
  std::vector<std::string> answers(count, "unset");
  std::vector<std::thread> threads;
  for (int i = 0; i < count; ++i) {
    threads.emplace_back([&, i]() {
      ++*started;
      // One call each: a second call would begin after the read ended.
      if (i % 3 == 0) {
        answers[i] = "hwid:" + client->GetHwid();
      } else if (i % 3 == 1) {
        answers[i] = "source:" + client->GetHwidSource();
      } else {
        std::string what;
        answers[i] = "error:" + ThrownCode([&]() { client->CreateActivationRequest(); }, &what) + "|" + what;
      }
    });
  }
  for (std::thread &thread : threads) {
    thread.join();
  }
  Check(diskReads->load() == 1 && machine.LateReads() == 1,
        label + ": one read of the machine id and one disk command for the eight callers (got " +
            std::to_string(machine.LateReads()) + " and " + std::to_string(diskReads->load()) + ")");
  const std::string refused = "error:hwid_override_required|hwid_override_required: this machine has no usable device ID: ";
  const std::string again = "the disk command did not answer in time; the SDK reads again at the next call that needs the HWID";
  for (int i = 0; i < count; ++i) {
    const bool same = i % 3 == 0   ? answers[i] == "hwid:"
                      : i % 3 == 1 ? answers[i] == "source:unavailable"
                                   : answers[i].rfind(refused, 0) == 0 && answers[i].find(again) != std::string::npos;
    Check(same, label + ": every caller has the answer of that read (got " + answers[i] + ")");
  }
  const std::string text = stderrText.Text();
  Check(!HwidTestAccess::Settled(*client) && text.find("no usable device ID") != std::string::npos &&
            text.find("no usable device ID") == text.rfind("no usable device ID"),
        label + ": nothing is decided, and the line is written once (got " + text + ")");
  // A call that begins after that read ended reads again.
  Check(client->GetHwid().empty() && diskReads->load() == 2 && machine.LateReads() == 2,
        label + ": a later call reads again (got " + std::to_string(diskReads->load()) + " disk reads)");
  Check(stderrText.Text() == text, label + ": and writes no second line");
}

// How the network address and the processor of the fingerprint are read:
// which one is taken, and its text. A change to any of this changes the
// HWID of every machine on the fallback.
void TestFingerprintInputs() {
  using Link = std::pair<bool, std::vector<unsigned char>>;
  // Windows and macOS: the first address that is not a loopback's and has bytes.
  Check(HwidTestAccess::FirstLinkAddress({}) == "mac-unavailable", "address: none listed is mac-unavailable");
  Check(HwidTestAccess::FirstLinkAddress({Link{false, {}}, Link{true, {1, 2, 3, 4, 5, 6}}}) == "mac-unavailable",
        "address: no bytes and loopback only is mac-unavailable");
  Check(HwidTestAccess::FirstLinkAddress({Link{false, {}},
                                         Link{true, {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}},
                                         Link{false, {0x00, 0x1A, 0x2B, 0xC3, 0xD4, 0x0F}},
                                         Link{false, {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}}}) == "001a2bc3d40f",
        "address: the first that is not a loopback's and has bytes, lower-case hex, two digits a byte, no separators");
  Check(HwidTestAccess::FirstLinkAddress({Link{false, {0, 0, 0, 0, 0, 0}}, Link{false, {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}}}) ==
            "000000000000",
        "address: a first address of zeros is taken as it is");
  Check(HwidTestAccess::FirstLinkAddress({Link{false, {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0}}}) == "00000000000000e0",
        "address: every byte of a longer address");
  Check(HwidTestAccess::FirstLinkAddress({Link{false, {0x02}}}) == "02", "address: a one-byte address");

  // Linux: the folder of interfaces.
  {
    const FakeNetFolder onlyLoopback(Interfaces{{"lo", "00:00:00:00:00:00\n"}});
    Check(HwidTestAccess::LinuxMacAddressIn(onlyLoopback.Path()) == "mac-unavailable",
          "linux address: only the loopback's zeros is mac-unavailable");
    const FakeNetFolder container(Interfaces{{"lo", "00:00:00:00:00:00\n"}, {"eth0", "02:42:AC:11:00:0f\n"}});
    Check(HwidTestAccess::LinuxMacAddressIn(container.Path()) == "0242ac11000f",
          "linux address: the loopback's zeros are passed over; lower case, no colons, no line end (got " +
              HwidTestAccess::LinuxMacAddressIn(container.Path()) + ")");
    const FakeNetFolder odd(Interfaces{{"bonding_masters", "(none)"}, {"tun0", ""}, {"sit0", "  \n"}, {"wlan0", " A4:B1:C2:D3:E4:F5 \r\n"}});
    Check(HwidTestAccess::LinuxMacAddressIn(odd.Path()) == "a4b1c2d3e4f5",
          "linux address: no file, an empty file and a blank one are passed over; the text is trimmed");
    const FakeNetFolder longer(Interfaces{{"ib0", "80:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:01\n"}});
    Check(HwidTestAccess::LinuxMacAddressIn(longer.Path()) == "8000000000000000000000000000000000000001",
          "linux address: a longer address whole");
    const FakeNetFolder zerosOfAnotherLength(Interfaces{{"tunl0", "00:00:00:00\n"}});
    Check(HwidTestAccess::LinuxMacAddressIn(zerosOfAnotherLength.Path()) == "00000000",
          "linux address: only twelve zeros are passed over");
    // Several real ones: the first the directory lists, which is not the
    // first by name on the file systems Linux uses (the test says which it
    // was, so a run shows whether the order could tell the two apart).
    std::vector<std::pair<std::string, std::string>> many;
    for (int i = 10; i < 42; ++i) {
      many.emplace_back("eth" + std::to_string(i), "02:00:00:00:00:" + std::to_string(i) + "\n");
    }
    const FakeNetFolder several(many);
    const std::string firstListed = several.First();
    Check(firstListed.size() == 5 && HwidTestAccess::LinuxMacAddressIn(several.Path()) == "0200000000" + firstListed.substr(3),
          "linux address: of several, the first the directory lists (" + firstListed + ", got " +
              HwidTestAccess::LinuxMacAddressIn(several.Path()) + ")");
    std::cout << "of 32 interfaces in a folder the directory lists " << firstListed << " first\n";
    Check(HwidTestAccess::LinuxMacAddressIn(several.Path() / "missing") == "mac-unavailable",
          "linux address: no such directory is mac-unavailable");
  }

  // Linux: the processor, from the text of /proc/cpuinfo.
  const std::string x86 = "processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 26\nmodel\t\t: 68\n"
                          "model name\t: AMD Ryzen 9 9950X3D 16-Core Processor  \nstepping\t: 0\n\n"
                          "processor\t: 1\nmodel name\t: Another Name\n";
  Check(HwidTestAccess::LinuxCpuInfo(x86) == "AMD Ryzen 9 9950X3D 16-Core Processor",
        "linux processor: the first \"model name\" line, trimmed; \"processor : 0\" is not one (got " +
            HwidTestAccess::LinuxCpuInfo(x86) + ")");
  Check(HwidTestAccess::LinuxCpuInfo("processor\t: 0\nBogoMIPS\t: 38.40\nHardware\t: BCM2835\nmodel name\t: ARMv7\n") == "BCM2835",
        "linux processor: \"Hardware\" counts, and the first of the three wins");
  Check(HwidTestAccess::LinuxCpuInfo("Processor\t: AArch64 Processor rev 4 (aarch64)\nHardware : Qualcomm\n") ==
            "AArch64 Processor rev 4 (aarch64)",
        "linux processor: \"Processor\" with a capital counts");
  Check(HwidTestAccess::LinuxCpuInfo("model name without a colon\nmodel name: a: b \n") == "a: b",
        "linux processor: a line without a colon is passed over; the value is everything after the first colon");
  Check(HwidTestAccess::LinuxCpuInfo("processor\t: 0\n  cpu MHz\t: 3000.000\n") == "processor : 0 cpu MHz : 3000.000",
        "linux processor: without such a line, the text with its white space compacted");
  Check(HwidTestAccess::LinuxCpuInfo(std::string(300, 'x') + "\n") == std::string(256, 'x'),
        "linux processor: at most 256 characters of it");
  Check(HwidTestAccess::LinuxCpuInfo("") == "cpu-unavailable" && HwidTestAccess::LinuxCpuInfo(" \n\t\n") == "cpu-unavailable",
        "linux processor: an empty text is cpu-unavailable");

  // Windows: the vendor of CPUID leaf 0 and the processor type.
  const auto registers = [](const char *vendor) {
    std::array<int, 4> cpuid0{};
    cpuid0[0] = 0x20;
    std::memcpy(&cpuid0[1], vendor + 0, 4);
    std::memcpy(&cpuid0[3], vendor + 4, 4);
    std::memcpy(&cpuid0[2], vendor + 8, 4);
    return cpuid0;
  };
  Check(HwidTestAccess::WindowsCpuInfo(registers("GenuineIntel"), 8664) == "GenuineIntel-8664",
        "windows processor: EBX, EDX, ECX, a hyphen and the type in decimal (got " +
            HwidTestAccess::WindowsCpuInfo(registers("GenuineIntel"), 8664) + ")");
  Check(HwidTestAccess::WindowsCpuInfo(registers("AuthenticAMD"), 586) == "AuthenticAMD-586", "windows processor: another vendor and type");

  // This machine: what the SDK reads is what 3.2.0's code reads.
  HwidTestAccess::ClearHooks();
  const auto client = ReportClient("unused");
  const std::string mac = HwidTestAccess::RealMacAddress(*client);
  const std::string cpu = HwidTestAccess::RealCpuInfo(*client);
  Check(mac == OldMacAddress(), "address: this machine's is what 3.2.0 read (got " + mac + ", 3.2.0 " + OldMacAddress() + ")");
  Check(cpu == OldCpuInfo(), "processor: this machine's is what 3.2.0 read (got " + cpu + ", 3.2.0 " + OldCpuInfo() + ")");
  Check(!cpu.empty() && cpu != "cpu-unavailable", "processor: this machine has one (got " + cpu + ")");
  // A run on a machine whose network address is known (a container started
  // with one, or with no network) says what the SDK has to read there.
  if (const char *expected = std::getenv("AUTHFORGE_TEST_EXPECT_MAC")) {
    Check(mac == expected, std::string("address: this machine's is the expected one (got ") + mac + ", expected " + expected + ")");
    if (mac == expected) {
      std::cout << "address on this machine is the expected " << expected << "\n";
    }
  }
  std::cout << "fingerprint inputs on this machine: address " << (mac == "mac-unavailable" ? mac : std::string("found"))
            << ", processor \"" << cpu << "\"\n";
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
    if (sodium_init() < 0) {
      throw std::runtime_error("sodium_init failed");
    }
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
    if (argc > 2) {
      const std::size_t diskCases = TestMacosDiskInput(root, argv[2]);
      std::cout << "checked " << diskCases << " macOS disk input cases\n";
    }
    const std::size_t unusableCases = TestUnusableVectors(root);
    std::cout << "checked " << unusableCases << " network address and disk input cases\n";
    TestUnusableClient();
    TestConcurrentUnusable();
    TestStderrWriterAsksForTheHwid();
    TestAccessorsNeverThrow();
    if (argc > 2) {
      TestDiskTimeout(argv[2]);
    }
    TestCallersWaitingForAnUndecidedRead();
    TestFingerprintInputs();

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
    // A machine without a usable device ID (a container without a network
    // and without /etc/machine-id) has none.
    const bool noDeviceId = client->GetHwidSource() == "unavailable";
    Check(noDeviceId ? first.empty() : first.size() == 64, "HWID is 64 hex chars, or empty without a usable device ID");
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
      Check((source == "legacy" || source == "unavailable") && !reason.empty(),
            "GetHwidSource() is legacy or unavailable, with a reason, without a machine id");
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
