// Conformance test for HWID v2.
//
// Runs every case in hwid_vectors.json (hwid, normalize, ioreg, regQuery)
// through the SDK helpers, and on macOS checks the live HWID against the real
// ioreg output. Built with -DAUTHFORGE_BUILD_TESTS=ON and run through ctest.
//
// The SDK keeps its JSON reader private; including the implementation file
// here gives the test access to it for reading the vector fixture without
// adding a JSON dependency.
#include "../authforge_offline.cpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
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
  static std::optional<std::string> ReadOsMachineId(std::string &reason) {
    return AuthForgeClient::ReadOsMachineId(reason);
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
    Check(root.Get("version") != nullptr && root.Get("version")->numberValue == 2, "vectors version is 2");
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

    std::string reason;
    const std::optional<std::string> osMachineId = HwidTestAccess::ReadOsMachineId(reason);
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
