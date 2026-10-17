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

#include <array>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>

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
    Check(makeClient("  my-override  ")->GetHwid() == "my-override", "hwidOverride is used verbatim");

    const std::string first = makeClient("")->GetHwid();
    const std::string second = makeClient("")->GetHwid();
    Check(first.size() == 64, "HWID is 64 hex chars");
    Check(first == second, "HWID is stable across clients");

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
