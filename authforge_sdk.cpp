#include "authforge_sdk.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <utility>

#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <sodium.h>

#ifdef _WIN32
#include <iphlpapi.h>
#include <intrin.h>
#include <winsock2.h>
#include <windows.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

#if defined(__linux__) || defined(__APPLE__)
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/types.h>
#endif

#if defined(__APPLE__)
#include <net/if_dl.h>
#include <sys/sysctl.h>
#endif

#if defined(__linux__) || defined(__APPLE__)
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
#endif

#ifdef _WIN32
#ifndef RRF_SUBKEY_WOW6464KEY
#define RRF_SUBKEY_WOW6464KEY 0x00010000
#endif
#endif

namespace authforge {

// A path for a message on stderr. In authforge_offline.cpp.
std::string PathText(const std::filesystem::path &path);

namespace {

std::string JoinAndCompactWhitespace(const std::string &input) {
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

bool StartsWithNoCase(const std::string &value, const std::string &lowerPrefix) {
  if (value.size() < lowerPrefix.size()) {
    return false;
  }
  for (std::size_t i = 0; i < lowerPrefix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(value[i])) != lowerPrefix[i]) {
      return false;
    }
  }
  return true;
}

// An http:// URL (any case) to this machine: host 127.0.0.1, [::1] or
// localhost, with or without a port. User info is refused, so that no URL
// parser can read another host out of it.
bool IsLoopbackHttpUrl(const std::string &url) {
  const std::string scheme = "http://";
  if (!StartsWithNoCase(url, scheme)) {
    return false;
  }
  const std::size_t authorityEnd = url.find_first_of("/?#", scheme.size());
  const std::string authority = url.substr(
      scheme.size(), authorityEnd == std::string::npos ? std::string::npos : authorityEnd - scheme.size());
  if (authority.find('@') != std::string::npos) {
    return false;
  }
  std::string host;
  if (!authority.empty() && authority.front() == '[') {
    const std::size_t close = authority.find(']');
    if (close == std::string::npos || (close + 1 < authority.size() && authority[close + 1] != ':')) {
      return false;
    }
    host = authority.substr(1, close - 1);
  } else {
    host = authority.substr(0, authority.find(':'));
  }
  for (char &ch : host) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return host == "127.0.0.1" || host == "::1" || host == "localhost";
}

bool IsJsonWhitespace(char c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

void SkipJsonWhitespace(const std::string &json, std::size_t &pos) {
  while (pos < json.size() && IsJsonWhitespace(json[pos])) {
    ++pos;
  }
}

bool ReadJsonHex4(const std::string &json, std::size_t pos, unsigned int &out) {
  if (pos > json.size() || json.size() - pos < 4) {
    return false;
  }
  unsigned int value = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    const char c = json[pos + i];
    value <<= 4;
    if (c >= '0' && c <= '9') {
      value |= static_cast<unsigned int>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      value |= static_cast<unsigned int>(c - 'a' + 10);
    } else if (c >= 'A' && c <= 'F') {
      value |= static_cast<unsigned int>(c - 'A' + 10);
    } else {
      return false;
    }
  }
  out = value;
  return true;
}

void AppendUtf8(std::string &out, unsigned int codepoint) {
  if (codepoint < 0x80) {
    out.push_back(static_cast<char>(codepoint));
  } else if (codepoint < 0x800) {
    out.push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
    out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
  } else if (codepoint < 0x10000) {
    out.push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
    out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
    out.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
  }
}

// Reads the JSON string whose opening quote is at json[pos] and leaves pos
// after the closing quote. Escapes are decoded to UTF-8 so the result can be
// compared byte for byte with a value this client sent. A surrogate that is
// not part of a pair is rejected: it has no UTF-8 form.
bool ReadJsonString(const std::string &json, std::size_t &pos, std::string &out) {
  out.clear();
  if (pos >= json.size() || json[pos] != '"') {
    return false;
  }
  ++pos;
  while (pos < json.size()) {
    const char c = json[pos++];
    if (c == '"') {
      return true;
    }
    if (c != '\\') {
      out.push_back(c);
      continue;
    }
    if (pos >= json.size()) {
      return false;
    }
    const char esc = json[pos++];
    switch (esc) {
    case '"':
      out.push_back('"');
      break;
    case '\\':
      out.push_back('\\');
      break;
    case '/':
      out.push_back('/');
      break;
    case 'b':
      out.push_back('\b');
      break;
    case 'f':
      out.push_back('\f');
      break;
    case 'n':
      out.push_back('\n');
      break;
    case 'r':
      out.push_back('\r');
      break;
    case 't':
      out.push_back('\t');
      break;
    case 'u': {
      unsigned int codepoint = 0;
      if (!ReadJsonHex4(json, pos, codepoint)) {
        return false;
      }
      pos += 4;
      if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
        unsigned int low = 0;
        if (json.compare(pos, 2, "\\u") != 0 || !ReadJsonHex4(json, pos + 2, low) || low < 0xDC00 || low > 0xDFFF) {
          return false;
        }
        pos += 6;
        codepoint = 0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00);
      } else if (codepoint >= 0xDC00 && codepoint <= 0xDFFF) {
        return false;
      }
      AppendUtf8(out, codepoint);
      break;
    }
    default:
      return false;
    }
  }
  return false;
}

// Steps over the JSON string whose opening quote is at json[pos] without
// decoding it.
bool SkipJsonString(const std::string &json, std::size_t &pos) {
  if (pos >= json.size() || json[pos] != '"') {
    return false;
  }
  ++pos;
  while (pos < json.size()) {
    const char c = json[pos++];
    if (c == '"') {
      return true;
    }
    if (c == '\\') {
      if (pos >= json.size()) {
        return false;
      }
      ++pos;
    }
  }
  return false;
}

// Steps over one JSON value of any type starting at json[pos].
bool SkipJsonValue(const std::string &json, std::size_t &pos) {
  if (pos >= json.size()) {
    return false;
  }
  if (json[pos] == '"') {
    return SkipJsonString(json, pos);
  }
  if (json[pos] == '{' || json[pos] == '[') {
    std::size_t depth = 0;
    while (pos < json.size()) {
      const char c = json[pos];
      if (c == '"') {
        if (!SkipJsonString(json, pos)) {
          return false;
        }
        continue;
      }
      ++pos;
      if (c == '{' || c == '[') {
        ++depth;
      } else if (c == '}' || c == ']') {
        --depth;
        if (depth == 0) {
          return true;
        }
      }
    }
    return false;
  }
  const std::size_t start = pos;
  while (pos < json.size() && json[pos] != ',' && json[pos] != '}' && json[pos] != ']' &&
         !IsJsonWhitespace(json[pos])) {
    ++pos;
  }
  return pos > start;
}

enum class JsonMemberState { Absent, NotString, String, Malformed };

// Looks up `key` among the direct members of a JSON object. A string value is
// decoded into `out`; any other value is left in `out` as its JSON text.
// Unlike a text search this never matches a key of a nested object (a
// license variable may legitimately be called "hwid").
JsonMemberState ReadTopLevelJsonMember(const std::string &json, const std::string &key, std::string &out) {
  out.clear();
  std::size_t pos = 0;
  SkipJsonWhitespace(json, pos);
  if (pos >= json.size() || json[pos] != '{') {
    return JsonMemberState::Malformed;
  }
  ++pos;
  SkipJsonWhitespace(json, pos);
  if (pos < json.size() && json[pos] == '}') {
    return JsonMemberState::Absent;
  }
  std::string name;
  while (true) {
    SkipJsonWhitespace(json, pos);
    if (!ReadJsonString(json, pos, name)) {
      return JsonMemberState::Malformed;
    }
    SkipJsonWhitespace(json, pos);
    if (pos >= json.size() || json[pos] != ':') {
      return JsonMemberState::Malformed;
    }
    ++pos;
    SkipJsonWhitespace(json, pos);
    if (name == key) {
      if (pos < json.size() && json[pos] == '"') {
        return ReadJsonString(json, pos, out) ? JsonMemberState::String : JsonMemberState::Malformed;
      }
      const std::size_t start = pos;
      if (!SkipJsonValue(json, pos)) {
        return JsonMemberState::Malformed;
      }
      out = json.substr(start, pos - start);
      return JsonMemberState::NotString;
    }
    if (!SkipJsonValue(json, pos)) {
      return JsonMemberState::Malformed;
    }
    SkipJsonWhitespace(json, pos);
    if (pos >= json.size()) {
      return JsonMemberState::Malformed;
    }
    if (json[pos] == '}') {
      return JsonMemberState::Absent;
    }
    if (json[pos] != ',') {
      return JsonMemberState::Malformed;
    }
    ++pos;
  }
}

// The next three read one direct member of a signed payload. A variable, a
// label or a device ID that carries the member's name is never taken for it.

// A non-empty JSON string, decoded.
std::optional<std::string> TopLevelText(const std::string &json, const std::string &key) {
  std::string value;
  if (ReadTopLevelJsonMember(json, key, value) == JsonMemberState::String && !value.empty()) {
    return value;
  }
  return std::nullopt;
}

// A whole number, also one written as a string.
std::optional<long long> TopLevelInt(const std::string &json, const std::string &key) {
  std::string text;
  const JsonMemberState state = ReadTopLevelJsonMember(json, key, text);
  if (state != JsonMemberState::String && state != JsonMemberState::NotString) {
    return std::nullopt;
  }
  try {
    std::size_t idx = 0;
    const long long parsed = std::stoll(text, &idx, 10);
    return idx == text.size() ? std::optional<long long>(parsed) : std::nullopt;
  } catch (...) {
    return std::nullopt;
  }
}

// A JSON object, as its JSON text.
std::optional<std::string> TopLevelObject(const std::string &json, const std::string &key) {
  std::string text;
  if (ReadTopLevelJsonMember(json, key, text) == JsonMemberState::NotString && text.front() == '{') {
    return text;
  }
  return std::nullopt;
}

// True when `json` is one JSON object and nothing else: its direct members
// are walked to the closing brace (each name decoded, each value stepped
// over) and only whitespace follows it. ReadTopLevelJsonMember stops at the
// member it was asked for and does not look at what comes after it.
bool IsJsonObjectText(const std::string &json) {
  std::size_t pos = 0;
  SkipJsonWhitespace(json, pos);
  if (pos >= json.size() || json[pos] != '{') {
    return false;
  }
  ++pos;
  SkipJsonWhitespace(json, pos);
  if (pos < json.size() && json[pos] == '}') {
    ++pos;
  } else {
    std::string name;
    while (true) {
      SkipJsonWhitespace(json, pos);
      if (!ReadJsonString(json, pos, name)) {
        return false;
      }
      SkipJsonWhitespace(json, pos);
      if (pos >= json.size() || json[pos] != ':') {
        return false;
      }
      ++pos;
      SkipJsonWhitespace(json, pos);
      if (!SkipJsonValue(json, pos)) {
        return false;
      }
      SkipJsonWhitespace(json, pos);
      if (pos >= json.size()) {
        return false;
      }
      if (json[pos] == '}') {
        ++pos;
        break;
      }
      if (json[pos] != ',') {
        return false;
      }
      ++pos;
    }
  }
  SkipJsonWhitespace(json, pos);
  return pos == json.size();
}

// The `updatesUntil` of a signed payload (a login, renewal or check-in answer,
// or an offline license file): the end of the license's update window as the
// server signed it, an ISO 8601 string. std::nullopt when the license has no
// window, which is also what a value that is not a non-empty string counts
// as. The SDK reports it and decides nothing from it: a license whose window
// has ended logs in like any other.
std::optional<std::string> UpdatesUntilFrom(const std::string &payloadJson) {
  return TopLevelText(payloadJson, "updatesUntil");
}

// True unless the signed payload names a different value for `key` than the
// one this client sent. A payload without the member (older servers) passes;
// one that cannot be read does not, so a value this reader cannot decode can
// never stand in for a match.
bool SignedMemberMatches(const std::string &payloadJson, const std::string &key, const std::string &sent) {
  std::string value;
  switch (ReadTopLevelJsonMember(payloadJson, key, value)) {
  case JsonMemberState::Absent:
  case JsonMemberState::NotString:
    return true;
  case JsonMemberState::String:
    return value == sent;
  case JsonMemberState::Malformed:
    return false;
  }
  return false;
}

// A JSON number of seconds; std::nullopt for anything else.
std::optional<long long> ParseJsonSeconds(const std::string &text) {
  if (text.empty() || !(text[0] == '-' || (text[0] >= '0' && text[0] <= '9'))) {
    return std::nullopt;
  }
  char *end = nullptr;
  const double value = std::strtod(text.c_str(), &end);
  if (end != text.c_str() + text.size() || !(value > -1e15 && value < 1e15)) {
    return std::nullopt;
  }
  return static_cast<long long>(std::floor(value));
}

// When a signed payload was issued, in Unix seconds: its `timestamp` (an ISO
// 8601 time or Unix seconds), or `wallNow` when absent or unusable.
long long SignedIssueTime(const std::string &payloadJson, long long wallNow) {
  std::string value;
  long long issued = wallNow;
  switch (ReadTopLevelJsonMember(payloadJson, "timestamp", value)) {
  case JsonMemberState::String:
    if (const std::optional<long long> ms = ParseIso8601Ms(value); ms.has_value()) {
      issued = *ms / 1000;
    }
    break;
  case JsonMemberState::NotString:
    if (const std::optional<long long> seconds = ParseJsonSeconds(value); seconds.has_value()) {
      issued = *seconds;
    }
    break;
  default:
    break;
  }
  return issued;
}

// Seconds a signed session lasts: from SignedIssueTime to `end` (the session
// expiry), lowered to the signed licenseExpiresAt when it is an ISO 8601
// time. Measured from the server's own two times, so a local clock that is
// off by a constant amount does not change it.
long long SignedSessionLifetime(const std::string &payloadJson, long long end, long long wallNow) {
  std::string value;
  if (ReadTopLevelJsonMember(payloadJson, "licenseExpiresAt", value) == JsonMemberState::String) {
    if (const std::optional<long long> ms = ParseIso8601Ms(value); ms.has_value()) {
      end = (std::min)(end, *ms / 1000);
    }
  }
  return end - SignedIssueTime(payloadJson, wallNow);
}

// The elements of a JSON array that is a direct member of `json`, each as its
// JSON text; std::nullopt when the member is absent or is not an array.
std::optional<std::vector<std::string>> TopLevelArray(const std::string &json, const std::string &key) {
  std::string text;
  if (ReadTopLevelJsonMember(json, key, text) != JsonMemberState::NotString || text.front() != '[') {
    return std::nullopt;
  }
  std::vector<std::string> elements;
  std::size_t pos = 1;
  SkipJsonWhitespace(text, pos);
  if (pos < text.size() && text[pos] == ']') {
    return elements;
  }
  while (true) {
    SkipJsonWhitespace(text, pos);
    const std::size_t start = pos;
    if (!SkipJsonValue(text, pos)) {
      return std::nullopt;
    }
    elements.push_back(text.substr(start, pos - start));
    SkipJsonWhitespace(text, pos);
    if (pos >= text.size() || (text[pos] != ',' && text[pos] != ']')) {
      return std::nullopt;
    }
    if (text[pos++] == ']') {
      return elements;
    }
  }
}

// An app version as four numbers; std::nullopt when it is not one to four
// whole numbers of at most nine digits joined by dots. A missing part counts
// as 0, so "2.4" equals "2.4.0".
std::optional<std::array<long, 4>> VersionNumbers(const std::string &version) {
  std::array<long, 4> numbers{};
  std::size_t part = 0;
  std::size_t digits = 0;
  for (const char c : version) {
    if (c >= '0' && c <= '9') {
      if (++digits > 9) {
        return std::nullopt;
      }
      numbers[part] = numbers[part] * 10 + (c - '0');
    } else if (c == '.' && digits > 0 && part < 3) {
      ++part;
      digits = 0;
    } else {
      return std::nullopt;
    }
  }
  return digits > 0 ? std::optional<std::array<long, 4>>(numbers) : std::nullopt;
}

// How many delivered show-once messages the state file remembers.
constexpr std::size_t kMessageStateLimit = 500;

// The message state file is not one the SDK wrote.
struct NotMessageState : std::runtime_error {
  NotMessageState() : std::runtime_error("not an AuthForge message state file") {}
};

// The ids in the message state file; none when there is no file yet. Throws
// when it cannot be read or is not a file the SDK wrote, so that another file
// is never overwritten.
std::vector<std::string> ReadMessageState(const std::filesystem::path &path) {
  std::ifstream in(path, std::ios::in | std::ios::binary);
  if (!in) {
    std::error_code ec;
    if (std::filesystem::exists(path, ec) || ec) {
      throw std::runtime_error("cannot read it");
    }
    return {};
  }
  std::ostringstream buffer;
  buffer << in.rdbuf();
  const std::string content = buffer.str();
  std::size_t pos = 0;
  SkipJsonWhitespace(content, pos);
  if (in.bad()) {
    throw std::runtime_error("cannot read it");
  }
  if (pos == content.size()) {
    return {};
  }
  const std::optional<std::vector<std::string>> shown = TopLevelArray(content, "shownMessages");
  if (!shown.has_value()) {
    throw NotMessageState();
  }
  std::vector<std::string> ids;
  for (const std::string &element : *shown) {
    std::string id;
    std::size_t start = 0;
    if (ReadJsonString(element, start, id)) {
      ids.push_back(id);
    }
  }
  return ids;
}

// A folder named by an environment variable; empty when it is not set.
std::filesystem::path EnvironmentFolder(const char *name) {
#ifdef _WIN32
#ifdef _MSC_VER
#pragma warning(suppress : 4996) // _wgetenv: the value is copied at once
#endif
  // The wide value: a user's name may have letters the code page lacks.
  const wchar_t *value = _wgetenv(std::wstring(name, name + std::strlen(name)).c_str());
  return value != nullptr ? std::filesystem::path(value) : std::filesystem::path();
#else
  const char *value = std::getenv(name);
  return value != nullptr ? std::filesystem::path(value) : std::filesystem::path();
#endif
}

// The message state file of an app that names none: one per app in the user's
// own data folder, the same for every AuthForge SDK. Empty when there is no
// such folder (a service without HOME).
std::filesystem::path DefaultMessageStatePath(const std::string &appId) {
#if defined(_WIN32)
  const std::filesystem::path base = EnvironmentFolder("LOCALAPPDATA");
  const char *folder = "AuthForge";
#elif defined(__APPLE__)
  const std::filesystem::path base = EnvironmentFolder("HOME") / "Library" / "Application Support";
  const char *folder = "AuthForge";
#else
  std::filesystem::path base = EnvironmentFolder("XDG_STATE_HOME");
  if (base.empty()) {
    base = EnvironmentFolder("HOME") / ".local" / "state";
  }
  const char *folder = "authforge";
#endif
  if (!base.is_absolute()) {
    return {};
  }
  unsigned char hash[crypto_hash_sha256_BYTES];
  crypto_hash_sha256(hash, reinterpret_cast<const unsigned char *>(appId.data()), appId.size());
  char name[33];
  sodium_bin2hex(name, sizeof(name), hash, 16);
  return base / folder / "messages" / (std::string(name) + ".json");
}

// One writer of a message state file at a time, for several clients in one
// process.
std::mutex &MessageStateMutex() {
  static std::mutex mutex;
  return mutex;
}

// Reads or writes the state file. Windows refuses access to a file that
// another copy of the app is replacing, so a failure is tried again for a
// tenth of a second; no longer once the file was reported unusable.
template <typename Action> auto TryMessageState(const std::atomic<bool> &warned, const Action &action) {
  for (int left = warned ? 0 : 4; left > 0; --left) {
    try {
      return action();
    } catch (const NotMessageState &) {
      throw;
    } catch (const std::exception &) {
      std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
  }
  return action();
}

// Says that show-once messages cannot be remembered, once per client (`warned`
// is the client's own flag).
void WarnMessageState(std::atomic<bool> &warned, const std::string &path, const std::exception &error) {
  if (!warned.exchange(true)) {
    std::cerr << "AuthForge: cannot use the message state file " << path << " (" << error.what()
              << "); show-once messages are shown again at the next start\n";
  }
}

// Tells the API which SDK and version made the request.
constexpr const char *kSdkIdentificationHeader = "X-AuthForge-SDK: authforge-cpp/" AUTHFORGE_SDK_VERSION;

// No AuthForge answer comes near this; a larger one is not read.
constexpr std::size_t kMaxResponseBytes = 1024 * 1024;

struct CurlBody {
  std::string data;
  bool tooLarge = false;
};

size_t CurlWriteCallback(char *ptr, size_t size, size_t nmemb, void *userdata) {
  if (userdata == nullptr) {
    return 0;
  }
  const size_t bytes = size * nmemb;
  auto *out = static_cast<CurlBody *>(userdata);
  if (bytes > kMaxResponseBytes - out->data.size()) {
    out->tooLarge = true;
    return 0; // ends the transfer with CURLE_WRITE_ERROR
  }
  out->data.append(ptr, bytes);
  return bytes;
}

// The stop flag of the background check whose own requests run on this
// thread: setting it (Logout(), a new Login(), the destructor) ends their
// retry delay and aborts their transfer, so nothing waits for them. Null on
// every other thread, and inside onFailure: a Login() there runs to the end.
thread_local const std::atomic<bool> *tlsAbortWhen = nullptr;

class AbortScope {
public:
  explicit AbortScope(const std::atomic<bool> *flag) noexcept : previous_(tlsAbortWhen) { tlsAbortWhen = flag; }
  ~AbortScope() { tlsAbortWhen = previous_; }
  AbortScope(const AbortScope &) = delete;
  AbortScope &operator=(const AbortScope &) = delete;

private:
  const std::atomic<bool> *previous_;
};

bool Stopping() noexcept { return tlsAbortWhen != nullptr && tlsAbortWhen->load(); }

int CurlAbortWhenStopped(void *clientp, curl_off_t, curl_off_t, curl_off_t, curl_off_t) {
  const auto *stop = static_cast<const std::atomic<bool> *>(clientp);
  return stop != nullptr && stop->load() ? 1 : 0;
}

bool EnsureCurlInit() {
  static const bool initialized = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
  return initialized;
}

// Server codes are snake_case tokens: ^[a-z][a-z0-9_]{0,63}$.
bool IsErrorCodeToken(const std::string &code) {
  if (code.empty() || code.size() > 64 || code.front() < 'a' || code.front() > 'z') {
    return false;
  }
  return std::all_of(code.begin(), code.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
  });
}

// The number `text` writes when it is a whole number from `min` to `max` in
// plain decimal digits: 1 to 6 of them, no leading zero, and nothing else (no
// sign, fraction, exponent or space). std::nullopt for anything else.
std::optional<int> WholeNumberInRange(const std::string &text, int min, int max) {
  if (text.empty() || text.size() > 6 || text.front() == '0') {
    return std::nullopt;
  }
  int number = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    number = number * 10 + (c - '0');
  }
  if (number < min || number > max) {
    return std::nullopt;
  }
  return number;
}

constexpr std::array<int, 2> kRateLimitRetryDelays = {2, 5};
constexpr int kNetworkRetryDelay = 2;

// what() for app_secret_required: the app requires its app secret and this
// client sent none. Final until the client is given the secret or the app's
// setting is changed, so the sentence names both.
constexpr const char *kAppSecretRequiredMessage =
    "app_secret_required: this app requires its app secret and the request sent none. Give the client the app "
    "secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

// hwid_override_required: the SDK's own code for a machine without a usable
// device ID, and where its message and its line on stderr send the developer.
constexpr const char *kHwidOverrideRequiredCode = "hwid_override_required";
constexpr const char *kHwidOverrideDocsUrl = "https://docs.authforge.cc/features/hwid-override";

// The stop flag of the background check thread this code runs on; null on
// every other thread.
thread_local const std::atomic<bool> *tlsHeartbeatStop = nullptr;

// The exit SetExitOnFailure(true) asks for. std::exit runs static
// destructors, which main() may still be using when the exit comes from the
// background thread; quick_exit skips them (macOS has no quick_exit).
void ExitForFailure(int code) {
  if (tlsHeartbeatStop != nullptr) {
#if defined(__APPLE__)
    std::_Exit(code);
#else
    std::quick_exit(code);
#endif
  }
  std::exit(code);
}

} // namespace

bool IsTransientErrorCode(const std::string &code) {
  static const std::unordered_set<std::string> kDefinitiveErrorCodes = {
      "revoked",
      "expired",
      "hwid_mismatch",
      "blocked",
      "session_expired",
      "malformed_request",
      "app_disabled",
      "invalid_app",
      "app_secret_required",
      // The kill switch and "sign out everywhere". Reported only from a
      // refusal the server signed for the request: see FailureFrom.
      "kill_switch",
      "signed_out",
      "offline_activation_disabled",
      "offline_activation_requires_perpetual",
      "offline_activation_requires_seats",
      "offline_activation_limit_reached",
      "signature_mismatch",
      "offline_file_rejected",
      // The SDK's own: no usable device ID and no hwidOverride. It stays
      // until the app passes one.
      "hwid_override_required",
  };
  return kDefinitiveErrorCodes.find(code) == kDefinitiveErrorCodes.end();
}

std::string RefreshNonceInBody(const std::string &bodyJson, const std::string &newNonce) {
  const std::string marker = "\"nonce\":\"";
  const std::size_t start = bodyJson.find(marker);
  if (start == std::string::npos) {
    return bodyJson;
  }
  const std::size_t valueStart = start + marker.size();
  const std::size_t valueEnd = bodyJson.find('"', valueStart);
  if (valueEnd == std::string::npos) {
    return bodyJson;
  }

  std::string refreshed = bodyJson;
  refreshed.replace(valueStart, valueEnd - valueStart, newNonce);
  return refreshed;
}

std::optional<std::string> ExtractNonceFromBody(const std::string &bodyJson) {
  const std::string marker = "\"nonce\":\"";
  const std::size_t start = bodyJson.find(marker);
  if (start == std::string::npos) {
    return std::nullopt;
  }
  const std::size_t valueStart = start + marker.size();
  const std::size_t valueEnd = bodyJson.find('"', valueStart);
  if (valueEnd == std::string::npos) {
    return std::nullopt;
  }
  return bodyJson.substr(valueStart, valueEnd - valueStart);
}

std::vector<std::string> AuthForgeClient::SplitCommaTrustList(const std::string &value) {
  // Honour the same comma-separated convention the other SDKs use. Lets
  // operators ship a rotation set through `AUTHFORGE_PUBLIC_KEY` without
  // touching call sites that still pass a single string.
  std::vector<std::string> out;
  std::string current;
  for (const char ch : value) {
    if (ch == ',') {
      const std::string trimmed = Trim(current);
      if (!trimmed.empty()) {
        out.push_back(trimmed);
      }
      current.clear();
    } else {
      current.push_back(ch);
    }
  }
  const std::string trimmed = Trim(current);
  if (!trimmed.empty()) {
    out.push_back(trimmed);
  }
  return out;
}

namespace {

// Maps the legacy heartbeatMode strings onto the OnlineHeartbeat policy while
// preserving the exact legacy validation: anything other than LOCAL or SERVER
// (case-insensitive) throws std::invalid_argument. LOCAL is the default grace
// period behavior (OnlineHeartbeat::Off); SERVER enables online check-ins
// (OnlineHeartbeat::On).
OnlineHeartbeat ParseLegacyHeartbeatMode(std::string heartbeatMode) {
  std::transform(heartbeatMode.begin(), heartbeatMode.end(), heartbeatMode.begin(),
                 [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  if (heartbeatMode == "SERVER") {
    return OnlineHeartbeat::On;
  }
  if (heartbeatMode == "LOCAL") {
    return OnlineHeartbeat::Off;
  }
  throw std::invalid_argument("heartbeat_mode must be LOCAL or SERVER");
}

} // namespace

AuthForgeClient::AuthForgeClient(
    std::string appId,
    std::string appSecret,
    std::string publicKey,
    OnlineHeartbeat onlineHeartbeat,
    int heartbeatInterval,
    std::string apiBaseUrl,
    std::function<void(const std::string &, const std::exception *)> onFailure,
    int requestTimeout,
    int ttlSeconds,
    std::string hwidOverride)
    : AuthForgeClient(
          std::move(appId),
          std::move(appSecret),
          SplitCommaTrustList(publicKey),
          onlineHeartbeat,
          heartbeatInterval,
          std::move(apiBaseUrl),
          std::move(onFailure),
          requestTimeout,
          ttlSeconds,
          std::move(hwidOverride)) {}

AuthForgeClient::AuthForgeClient(
    std::string appId,
    std::string appSecret,
    std::string publicKey,
    std::string heartbeatMode,
    int heartbeatInterval,
    std::string apiBaseUrl,
    std::function<void(const std::string &, const std::exception *)> onFailure,
    int requestTimeout,
    int ttlSeconds,
    std::string hwidOverride)
    : AuthForgeClient(
          std::move(appId),
          std::move(appSecret),
          SplitCommaTrustList(publicKey),
          ParseLegacyHeartbeatMode(std::move(heartbeatMode)),
          heartbeatInterval,
          std::move(apiBaseUrl),
          std::move(onFailure),
          requestTimeout,
          ttlSeconds,
          std::move(hwidOverride)) {}

AuthForgeClient::AuthForgeClient(
    std::string appId,
    std::string appSecret,
    std::vector<std::string> publicKeys,
    std::string heartbeatMode,
    int heartbeatInterval,
    std::string apiBaseUrl,
    std::function<void(const std::string &, const std::exception *)> onFailure,
    int requestTimeout,
    int ttlSeconds,
    std::string hwidOverride)
    : AuthForgeClient(
          std::move(appId),
          std::move(appSecret),
          std::move(publicKeys),
          ParseLegacyHeartbeatMode(std::move(heartbeatMode)),
          heartbeatInterval,
          std::move(apiBaseUrl),
          std::move(onFailure),
          requestTimeout,
          ttlSeconds,
          std::move(hwidOverride)) {}

AuthForgeClient::AuthForgeClient(
    std::string appId,
    std::string appSecret,
    std::vector<std::string> publicKeys,
    OnlineHeartbeat onlineHeartbeat,
    int heartbeatInterval,
    std::string apiBaseUrl,
    std::function<void(const std::string &, const std::exception *)> onFailure,
    int requestTimeout,
    int ttlSeconds,
    std::string hwidOverride)
    : appId_(std::move(appId)),
      appSecret_(std::move(appSecret)),
      publicKeys_(std::move(publicKeys)),
      onlineHeartbeat_(onlineHeartbeat == OnlineHeartbeat::On),
      heartbeatInterval_(heartbeatInterval),
      apiBaseUrl_(std::move(apiBaseUrl)),
      onFailure_(std::move(onFailure)),
      requestTimeout_(requestTimeout),
      ttlSeconds_(ttlSeconds > 0 ? ttlSeconds : 0),
      transport_(CurlPost),
      sleep_([this](std::chrono::seconds delay) {
        // A background check's retry delay ends as soon as the check is
        // stopped; any other caller sleeps the whole delay.
        const std::atomic<bool> *stop = tlsAbortWhen;
        if (stop == nullptr) {
          std::this_thread::sleep_for(delay);
          return;
        }
        std::unique_lock<std::mutex> guard(lock_);
        heartbeatCv_.wait_for(guard, delay, [stop]() { return stop->load(); });
      }),
      nonce_(GenerateNonceHex32),
      exit_(ExitForFailure),
      wallClock_([]() { return static_cast<long long>(std::time(nullptr)); }),
      monoClock_([]() {
        return static_cast<long long>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch())
                .count());
      }),
      heartbeatStarted_(false) {
  if (appId_.empty()) {
    throw std::invalid_argument("app_id must be a non-empty string");
  }
  // The app secret is optional. Empty: the client sends no app secret. That
  // is right for an app that does not require it (the app's setting in the
  // dashboard) and for offline-only clients (LoginFromFile). An app that
  // requires it answers such a request app_secret_required.
  // Drop blanks/duplicates while preserving caller order: the first slot is
  // treated as the *current* key by tools/diagnostics.
  std::vector<std::string> deduped;
  for (auto &key : publicKeys_) {
    const std::string trimmed = Trim(key);
    if (trimmed.empty()) continue;
    if (std::find(deduped.begin(), deduped.end(), trimmed) != deduped.end()) continue;
    deduped.push_back(trimmed);
  }
  publicKeys_ = std::move(deduped);
  if (publicKeys_.empty()) {
    throw std::invalid_argument("public_key must be a non-empty string");
  }

  if (heartbeatInterval_ < 10) {
    throw std::invalid_argument("heartbeat_interval must be >= 10");
  }
  while (!apiBaseUrl_.empty() && apiBaseUrl_.back() == '/') {
    apiBaseUrl_.pop_back();
  }
  // Over plain HTTP anyone on the path reads the app secret and license key;
  // it is only for a server on this machine (a test server, a local proxy).
  if (StartsWithNoCase(apiBaseUrl_, "http://") && !IsLoopbackHttpUrl(apiBaseUrl_)) {
    throw std::invalid_argument("api_base_url must use https:// (http:// only for 127.0.0.1, ::1 or localhost)");
  }
  if (sodium_init() < 0) {
    throw std::runtime_error("sodium_init_failed");
  }
  verifyPublicKeysBytes_.reserve(publicKeys_.size());
  for (const auto &key : publicKeys_) {
    auto decoded = DecodeBase64Any(key);
    if (decoded.size() != crypto_sign_PUBLICKEYBYTES) {
      throw std::invalid_argument("public_key must be 32 bytes (base64 Ed25519 raw key)");
    }
    verifyPublicKeysBytes_.push_back(std::move(decoded));
  }

  const std::string trimmedOverride = Trim(hwidOverride);
  if (!trimmedOverride.empty()) {
    hwid_ = trimmedOverride;
    hwidSource_ = "override";
    hwidSettled_.store(true, std::memory_order_release);
  } else if (const MachineIdRead read = ReadMachineId(false); read.id.has_value()) {
    hwid_ = HwidFromMachineId(appId_, *read.id);
    hwidSource_ = "machine-id";
    hwidRead_ = read.attempt >= 2 ? "retry" : "first";
    hwidSettled_.store(true, std::memory_order_release);
  }
  // Otherwise nothing is decided here. A machine id that cannot be read at
  // this moment (a slow start at logon) is read once more at the first use
  // of the HWID, and only then does the client fall back: see SettleHwid().

  // The server clamps the session TTL to 1h..7d (24h when not requested). A
  // background check at least half a TTL apart can miss the whole refresh
  // window; a warning instead of an error keeps existing apps starting.
  const int ttl = ttlSeconds_ > 0 ? std::clamp(ttlSeconds_, 3600, 604800) : 86400;
  if (2LL * heartbeatInterval_ >= ttl) {
    std::cerr << "AuthForge: heartbeatInterval " << heartbeatInterval_ << "s is at least half the session TTL " << ttl
              << "s; sessions may lapse between background checks\n";
  }
}

void AuthForgeClient::SetAutoRenew(bool enabled) noexcept {
  autoRenew_ = enabled;
}

void AuthForgeClient::SetExitOnFailure(bool enabled) noexcept {
  exitOnFailure_ = enabled;
}

void AuthForgeClient::SetAppVersion(const std::string &version) {
  std::lock_guard<std::mutex> guard(lock_);
  appVersion_ = Trim(version);
}

void AuthForgeClient::SetOnMessage(std::function<void(const AppMessage &)> onMessage) {
  std::lock_guard<std::mutex> guard(lock_);
  onMessage_ = std::move(onMessage);
}

void AuthForgeClient::SetMessageStatePath(const std::string &path) {
  std::lock_guard<std::mutex> guard(lock_);
  messageStatePath_ = path;
}

std::optional<AuthForgeFailure> AuthForgeClient::GetLastFailure() const {
  std::lock_guard<std::mutex> guard(lock_);
  return lastFailure_;
}

AuthForgeClient::~AuthForgeClient() {
  messageDelivery_->clientGone = true;
  // Loop because onFailure (running on the thread being joined) may call
  // Login() and start a replacement thread.
  while (true) {
    std::thread thread;
    {
      std::lock_guard<std::mutex> guard(lock_);
      ++sessionGeneration_;
      if (heartbeatControl_) {
        heartbeatControl_->stop = true;
      }
      thread = std::move(heartbeatThread_);
    }
    heartbeatCv_.notify_all();
    if (!thread.joinable()) {
      return;
    }
    if (thread.get_id() == std::this_thread::get_id()) {
      thread.detach();
      return;
    }
    thread.join();
  }
}

bool AuthForgeClient::Login(const std::string &licenseKey) {
  if (licenseKey.empty()) {
    throw std::invalid_argument("license_key must be a non-empty string");
  }

  try {
    ValidateAndStore(licenseKey);
    {
      std::lock_guard<std::mutex> guard(lock_);
      lastFailure_.reset();
    }
    StartHeartbeatOnce();
  } catch (const std::exception &exc) {
    Fail("login_failed", &exc);
    return false;
  } catch (...) {
    Fail("login_failed", nullptr);
    return false;
  }
  DeliverMessages();
  return true;
}

ValidateLicenseResult AuthForgeClient::ValidateLicense(const std::string &licenseKey) {
  ValidateLicenseResult result;
  if (licenseKey.empty()) {
    result.valid = false;
    result.errorCode = "missing_license_key";
    result.errorMessage = result.errorCode;
    return result;
  }

  try {
    const std::string nonce = nonce_();
    std::string usedNonce = nonce;
    const std::string response = PostJson("/auth/validate", BuildValidateBody(licenseKey, nonce), &usedNonce);
    // The key is passed so the response can be checked against it; nothing is
    // stored because persistToSession is false.
    ApplySignedResponse(response, usedNonce, licenseKey, SigningContext::Validate, false, &result);
    return result;
  } catch (const AuthForgeError &exc) {
    // The message can say more than the code (what the connection reported,
    // which rate limit was hit); errorCode is the bare code so callers can
    // match on it.
    result.valid = false;
    result.errorCode = exc.code();
    result.errorMessage = exc.what();
    result.killSwitchMessage = exc.killSwitchMessage();
    return result;
  } catch (const std::exception &exc) {
    // The text is a code when the SDK's own decoding threw (invalid_base64),
    // and a sentence when the standard library did.
    result.valid = false;
    result.errorMessage = exc.what();
    result.errorCode = IsErrorCodeToken(result.errorMessage) ? result.errorMessage : "unknown_error";
    return result;
  } catch (...) {
    result.valid = false;
    result.errorCode = "unknown_error";
    result.errorMessage = result.errorCode;
    return result;
  }
}

bool AuthForgeClient::SelfBan(
    const std::string &licenseKey,
    const std::string &sessionToken,
    bool revokeLicense,
    bool blacklistHwid,
    bool blacklistIp) {
  std::string resolvedSessionToken;
  std::string resolvedLicenseKey;
  SessionKind kind;
  {
    std::lock_guard<std::mutex> guard(lock_);
    kind = sessionKind_;
    resolvedSessionToken = Trim(sessionToken.empty() ? sessionToken_ : sessionToken);
    resolvedLicenseKey = Trim(licenseKey.empty() ? licenseKey_ : licenseKey);
  }

  // An offline session has no server session to revoke and no license key
  // the server should hear about: fail locally, no HTTP.
  if (kind == SessionKind::Offline && Trim(sessionToken).empty() && Trim(licenseKey).empty()) {
    throw std::invalid_argument("offline_session");
  }

  auto appendFlags = [](std::string body, bool revoke, bool hwidFlag, bool ipFlag) {
    if (body.size() < 2 || body.back() != '}') {
      return body;
    }
    body.pop_back();
    body += ",\"revokeLicense\":";
    body += revoke ? "true" : "false";
    body += ",\"blacklistHwid\":";
    body += hwidFlag ? "true" : "false";
    body += ",\"blacklistIp\":";
    body += ipFlag ? "true" : "false";
    body.push_back('}');
    return body;
  };

  std::string response;
  if (!resolvedSessionToken.empty()) {
    std::string body = BuildJsonBody({
        {"appId", appId_},
        {"sessionToken", resolvedSessionToken},
        {"hwid", RequireHwid()},
    });
    response = PostJson("/auth/selfban", appendFlags(body, revokeLicense, blacklistHwid, blacklistIp));
  } else {
    if (resolvedLicenseKey.empty()) {
      throw std::invalid_argument("missing_license_key");
    }
    const std::string body = BuildLicenseKeyBody(resolvedLicenseKey, nonce_());
    // Pre-session self-ban cannot revoke licenses.
    response = PostJson("/auth/selfban", appendFlags(body, false, blacklistHwid, blacklistIp));
  }

  JsonValue status;
  ExtractJsonValue(response, "status", status);
  if (!IsSuccessStatus(status)) {
    throw ServerFailure(response);
  }
  return true;
}

void AuthForgeClient::StartHeartbeatOnce() {
  while (true) {
    std::thread previous;
    {
      std::lock_guard<std::mutex> guard(lock_);
      if (heartbeatStarted_ || sessionKind_ == SessionKind::Offline || !heartbeatTimerEnabled_) {
        return;
      }
      if (!heartbeatThread_.joinable()) {
        auto control = std::make_shared<HeartbeatControl>();
        heartbeatControl_ = control;
        heartbeatStarted_ = true;
        heartbeatThread_ = std::thread([this, control]() { HeartbeatLoop(control); });
        return;
      }
      if (heartbeatControl_) {
        heartbeatControl_->stop = true;
      }
      previous = std::move(heartbeatThread_);
    }
    heartbeatCv_.notify_all();
    if (previous.get_id() == std::this_thread::get_id()) {
      previous.detach();
    } else {
      previous.join();
    }
  }
}

void AuthForgeClient::HeartbeatLoop(std::shared_ptr<HeartbeatControl> control) noexcept {
  // `control` outlives this thread's use of the flag.
  tlsHeartbeatStop = &control->stop;
  while (true) {
    {
      std::unique_lock<std::mutex> guard(lock_);
      heartbeatCv_.wait_for(guard, std::chrono::seconds(heartbeatInterval_),
                            [&control]() { return control->stop.load(); });
      if (control->stop) {
        return;
      }
    }
    bool keepRunning = true;
    {
      // The tick's own requests stop when the control does.
      const AbortScope scope(&control->stop);
      keepRunning = HeartbeatTick();
    }
    // onFailure may have destroyed the client: check the control before
    // touching any member again.
    if (control->stop || !keepRunning) {
      return;
    }
  }
}

std::optional<AuthForgeError> AuthForgeClient::CaptureFailure(const std::function<void()> &step) {
  try {
    step();
    return std::nullopt;
  } catch (const AuthForgeError &exc) {
    return exc;
  } catch (const std::exception &exc) {
    const std::string message = exc.what();
    const std::string code = ToLower(Trim(message.substr(0, message.find(':'))));
    return AuthForgeError(IsErrorCodeToken(code) ? code : "unknown_error", message);
  } catch (...) {
    return AuthForgeError("unknown_error");
  }
}

bool AuthForgeClient::HeartbeatTick() {
  std::uint64_t generation = 0;
  std::string rawPayloadB64;
  std::string signature;
  long long lifetime = 0;
  {
    std::lock_guard<std::mutex> guard(lock_);
    // Nothing to check without an online session (logged out, ended, or an
    // offline license file): no request, no callback.
    if (sessionKind_ != SessionKind::Online || !authenticated_ || sessionToken_.empty()) {
      return true;
    }
    generation = sessionGeneration_;
    rawPayloadB64 = rawPayloadB64_;
    signature = signature_;
    lifetime = sessionClock_.has_value() ? sessionClock_->lifetime : 0;
  }
  const bool autoRenew = autoRenew_.load();

  if (onlineHeartbeat_) {
    std::optional<AuthForgeError> failure = CaptureFailure([&]() { ServerHeartbeat(generation); });
    if (!failure.has_value()) {
      DeliverMessages();
      return true;
    }
    const std::optional<long long> left = SessionSecondsLeft(generation);
    if (!left.has_value()) {
      return true;
    }
    const bool lapsed = *left <= 0;
    // An expired or rotated-out token, or a lifetime that ran out while the
    // server could not be reached: renew instead of ending the session.
    if (autoRenew && (failure->code() == "session_expired" || (failure->isTransient() && lapsed))) {
      return RenewInTick(generation, true);
    }
    // A transient failure can't extend the session past its lifetime.
    if (failure->isTransient() && lapsed) {
      failure.emplace("session_expired");
    }
    return ReportTickFailure(generation, *failure);
  }

  // Default mode: the signed session is re-verified locally.
  if (const std::optional<AuthForgeError> failure =
          CaptureFailure([&]() { VerifyStoredSession(rawPayloadB64, signature); });
      failure.has_value()) {
    return ReportTickFailure(generation, *failure);
  }
  const std::optional<long long> left = SessionSecondsLeft(generation);
  if (!left.has_value()) {
    return true;
  }
  if (*left <= 0) {
    return autoRenew ? RenewInTick(generation, false)
                     : ReportTickFailure(generation, AuthForgeError("session_expired"));
  }
  // One check-in refreshes the session once at most a fifth of its lifetime
  // is left, and never later than two intervals before its end, so a failed
  // check-in is tried again before the session runs out.
  if (!autoRenew || *left > (std::max)(lifetime / 5, 2LL * heartbeatInterval_)) {
    return true;
  }
  const std::optional<AuthForgeError> failure = CaptureFailure([&]() { ServerHeartbeat(generation); });
  if (!failure.has_value()) {
    DeliverMessages();
    return true;
  }
  if (failure->code() == "session_expired") {
    return RenewInTick(generation, false);
  }
  // The default mode never reported a check-in failure, and an app may treat
  // any reported background failure as fatal: a transient failure waits for
  // the next tick.
  if (failure->isTransient()) {
    return true;
  }
  return ReportTickFailure(generation, *failure);
}

bool AuthForgeClient::RenewInTick(std::uint64_t generation, bool reportTransient) {
  const std::optional<AuthForgeError> failure = CaptureFailure([&]() { Renew(generation); });
  if (!failure.has_value()) {
    DeliverMessages();
    return true;
  }
  if (failure->isFatal()) {
    return ReportTickFailure(generation, *failure);
  }
  const std::optional<long long> left = SessionSecondsLeft(generation);
  if (!left.has_value()) {
    return true;
  }
  // A transient failure keeps the session while it lasts and the next tick
  // tries again. Online check-ins report it like a transient check-in
  // failure; the default mode does not report it.
  if (*left > 0) {
    return reportTransient ? ReportTickFailure(generation, *failure) : true;
  }
  return ReportTickFailure(generation, AuthForgeError("session_expired"));
}

bool AuthForgeClient::ReportTickFailure(std::uint64_t generation, const AuthForgeError &failure) {
  const bool fatal = failure.isFatal();
  if (fatal) {
    if (!EndSession(generation)) {
      return true;
    }
  } else {
    std::lock_guard<std::mutex> guard(lock_);
    if (sessionGeneration_ != generation) {
      return true;
    }
  }
  if (!onFailure_) {
    RecordFailure("heartbeat_failed", &failure);
    if (!fatal) {
      std::cerr << "AuthForge: background check failed (" << failure.code() << "); retrying next interval\n";
      return true;
    }
    if (exitOnFailure_) {
      exit_(1);
      return false;
    }
    std::cerr << "AuthForge: session ended (" << failure.code() << ")\n";
    return false;
  }
  Fail("heartbeat_failed", &failure);
  return !fatal;
}

void AuthForgeClient::RejectMalformedFailure(const std::string &responseJson) {
  JsonValue status;
  ExtractJsonValue(responseJson, "status", status);
  if (IsSuccessStatus(status)) {
    return;
  }
  JsonValue error;
  ExtractJsonValue(responseJson, "error", error);
  const bool failedStatus = status.exists && status.isString && ToLower(Trim(status.value)) == "failed";
  const bool hasError = error.exists && error.isString && !Trim(error.value).empty();
  if (!failedStatus || !hasError) {
    throw AuthForgeError(
        "unexpected_response",
        "unexpected_response: status=" + (status.exists ? status.value : std::string("<missing>")) +
            " error=" + (error.exists ? error.value : std::string("<missing>")));
  }
}

// Reads the signed part of a refusal (the server's
// public-auth/signed-failure.ts; the shared cases are in
// signed_failure_vectors.json). The server signs two refusals with the app's
// key, the kill switch and "sign out everywhere", the way it signs a session:
//
//   { "status": "failed", "error": "app_disabled" or "session_expired",
//     "payload": "<base64>", "signature": "<base64>", "keyId": "..." }
//
// and the payload is the JSON
//
//   { "status": "failed", "error": "kill_switch" or "signed_out",
//     "message": "...", "appId": "...", "licenseKey": "...", "hwid": "...",
//     "nonce": "...", "timestamp": "...", "requestId": "..." }
//
// Accepted means all of: the signature over the payload text verifies with
// one of this client's public keys; the payload is a JSON object whose own
// status is exactly "failed" and whose error is a code; its appId, licenseKey
// and hwid are strings equal to this client's app ID and to the request's
// values; its nonce is the request's (a request that sent none accepts only a
// payload that has no nonce member at all). Comparisons are exact: no
// trimming, no case folding. Nothing is taken from a payload before its
// signature has verified.
//
// The unsigned answer is read with the reader the rest of the unsigned answer
// is read with. The payload's members are read as its own direct members
// (ReadTopLevelJsonMember), never by searching its text for a name: it holds
// the license key, the device ID and the seller's message, and a value that
// spells a member's name must not be taken for the member (FIX-10, #221).
AuthForgeClient::SignedFailure AuthForgeClient::ReadSignedFailure(const std::string &responseJson,
                                                                  const RefusedRequest &request) const {
  const auto rejected = [](const char *reason) {
    SignedFailure result;
    result.kind = SignedFailure::Kind::Rejected;
    result.reason = reason;
    return result;
  };
  constexpr const char *kNotARefusal = "the signed payload is not a refusal";

  JsonValue payload;
  JsonValue signature;
  ExtractJsonValue(responseJson, "payload", payload);
  ExtractJsonValue(responseJson, "signature", signature);
  // A member that is not there and a JSON null both count as absent.
  const auto absent = [](const JsonValue &member) {
    return !member.exists || (!member.isString && member.value == "null");
  };
  if (absent(payload) && absent(signature)) {
    return SignedFailure{};
  }
  const auto text = [](const JsonValue &member) { return member.exists && member.isString && !member.value.empty(); };
  if (!text(payload) || !text(signature)) {
    return rejected("the refusal's signed part is incomplete");
  }

  // Over the UTF-8 bytes of the payload string as it was sent.
  try {
    VerifySignature(payload.value, signature.value);
  } catch (...) {
    return rejected("the refusal's signature does not verify");
  }

  std::string payloadJson;
  try {
    const std::vector<unsigned char> payloadBytes = DecodeBase64Any(payload.value);
    payloadJson.assign(payloadBytes.begin(), payloadBytes.end());
  } catch (...) {
    return rejected(kNotARefusal);
  }
  if (!IsJsonObjectText(payloadJson)) {
    return rejected(kNotARefusal);
  }
  std::string signedStatus;
  std::string code;
  if (ReadTopLevelJsonMember(payloadJson, "status", signedStatus) != JsonMemberState::String ||
      signedStatus != "failed" ||
      ReadTopLevelJsonMember(payloadJson, "error", code) != JsonMemberState::String || !IsErrorCodeToken(code)) {
    return rejected(kNotARefusal);
  }

  // A member that is missing, is not a string or cannot be decoded equals
  // nothing this client sent.
  const auto same = [&payloadJson](const char *key, const std::string &sent) {
    std::string value;
    return ReadTopLevelJsonMember(payloadJson, key, value) == JsonMemberState::String && value == sent;
  };
  bool nonceMatches = false;
  if (request.nonce.has_value()) {
    nonceMatches = same("nonce", *request.nonce);
  } else {
    // The request carried no nonce: only a payload without the member is its
    // answer. One with a nonce, whatever its value or type, answers another
    // request.
    std::string unused;
    nonceMatches = ReadTopLevelJsonMember(payloadJson, "nonce", unused) == JsonMemberState::Absent;
  }
  if (!same("appId", appId_) || !request.licenseKey.has_value() || !same("licenseKey", *request.licenseKey) ||
      !same("hwid", request.hwid) || !nonceMatches) {
    return rejected("the signed refusal is not for this request");
  }

  SignedFailure result;
  result.kind = SignedFailure::Kind::Accepted;
  result.code = code;
  // The seller's text when it is a non-empty string; anything else is no message.
  std::string message;
  if (ReadTopLevelJsonMember(payloadJson, "message", message) == JsonMemberState::String) {
    result.message = message;
  }
  return result;
}

// The one place a failed answer to Login, ValidateLicense, a renewal, a
// check-in or ActivateOffline becomes an error.
//
// - No signed part: the unsigned code, as in every release before 3.2.0
//   (ServerFailure, where kill_switch and signed_out are unexpected_response).
// - A signed part that verifies and is bound to this request: the code inside
//   it, and for the kill switch the seller's message. The unsigned code
//   beside it is ignored. A message on any other code is ignored.
// - A signed part that does not verify, was signed for another request,
//   device, license or app, or is no refusal: unexpected_response, a
//   transient code. It is treated as an answer that got damaged on the way,
//   so it ends no session, whatever the unsigned code beside it says.
AuthForgeError AuthForgeClient::FailureFrom(const std::string &responseJson, const RefusedRequest &request) const {
  const SignedFailure signedPart = ReadSignedFailure(responseJson, request);
  switch (signedPart.kind) {
  case SignedFailure::Kind::Accepted:
    if (signedPart.code == "kill_switch" && !signedPart.message.empty()) {
      return AuthForgeError(signedPart.code, signedPart.code + ": " + signedPart.message, signedPart.message);
    }
    return AuthForgeError(signedPart.code);
  case SignedFailure::Kind::Rejected:
    return AuthForgeError("unexpected_response", "unexpected_response: " + signedPart.reason);
  case SignedFailure::Kind::Unsigned:
    break;
  }
  return ServerFailure(responseJson);
}

void AuthForgeClient::ServerHeartbeat(std::uint64_t generation) {
  std::string sessionToken;
  std::optional<std::string> sessionLicenseKey;
  {
    std::lock_guard<std::mutex> guard(lock_);
    if (sessionGeneration_ != generation) {
      return;
    }
    sessionToken = sessionToken_;
    if (!licenseKey_.empty()) {
      sessionLicenseKey = licenseKey_;
    }
  }
  if (sessionToken.empty()) {
    throw AuthForgeError("missing_session_token");
  }

  const std::string nonce = nonce_();
  const std::string body = BuildJsonBody({
      {"appId", appId_},
      {"sessionToken", sessionToken},
      {"nonce", nonce},
      {"hwid", RequireHwid()},
  });
  std::string usedNonce = nonce;
  const std::string response = PostJson("/auth/heartbeat", body, &usedNonce);
  // A malformed failure body must not end the session.
  RejectMalformedFailure(response);
  ApplySignedResponse(response, usedNonce, sessionLicenseKey, SigningContext::Heartbeat, true, nullptr, generation);
}

// Starts the session again with the license key and this device, and the app
// secret when the client has one; the server never takes a new seat for it.
// The request also shows the session being renewed, expired or not, exactly
// as the client holds it: after "sign out everywhere" the server renews only
// for a device that shows a session issued since then. Checked as a login
// answer.
void AuthForgeClient::Renew(std::uint64_t generation) {
  std::string licenseKey;
  std::string sessionToken;
  {
    std::lock_guard<std::mutex> guard(lock_);
    if (sessionGeneration_ != generation) {
      return;
    }
    licenseKey = licenseKey_;
    sessionToken = sessionToken_;
  }
  if (licenseKey.empty()) {
    throw AuthForgeError("missing_license_key");
  }
  const std::string nonce = nonce_();
  std::string usedNonce = nonce;
  const std::string response =
      PostJson("/auth/renew", BuildValidateBody(licenseKey, nonce, sessionToken), &usedNonce);
  RejectMalformedFailure(response);
  ApplySignedResponse(response, usedNonce, licenseKey, SigningContext::Renew, true, nullptr, generation);
}

// Re-verifies the signed session that activation stored (no network).
void AuthForgeClient::VerifyStoredSession(const std::string &rawPayloadB64, const std::string &signature) const {
  if (rawPayloadB64.empty() || signature.empty()) {
    throw AuthForgeError("missing_local_verification_state");
  }
  VerifySignature(rawPayloadB64, signature);
}

std::optional<long long> AuthForgeClient::SessionSecondsLeft(std::uint64_t generation) const {
  std::lock_guard<std::mutex> guard(lock_);
  if (sessionGeneration_ != generation) {
    return std::nullopt;
  }
  return SecondsLeftLocked();
}

// elapsed = max(monotonic, wall) since the response arrived: setting the
// clock back does not stretch a session (the monotonic clock keeps counting)
// and time asleep still counts (the wall clock keeps counting while a
// monotonic clock may stop).
long long AuthForgeClient::SecondsLeftLocked() const {
  if (sessionClock_.has_value()) {
    const long long elapsed = (std::max)(monoClock_() - sessionClock_->monoAtReceipt,
                                         wallClock_() - sessionClock_->wallAtReceipt);
    return sessionClock_->lifetime - elapsed;
  }
  return sessionExpiresIn_.has_value() ? *sessionExpiresIn_ - wallClock_() : 0;
}

// The fields every request that names a license key starts with: validate,
// renewal, self-ban before a session and offline activation. A client
// without an app secret sends no appSecret key at all, never an empty one;
// with a secret the body is appId, appSecret, licenseKey, hwid, nonce.
std::string AuthForgeClient::BuildLicenseKeyBody(const std::string &licenseKey, const std::string &nonce) const {
  std::vector<std::pair<std::string, std::string>> fields;
  fields.emplace_back("appId", appId_);
  if (!appSecret_.empty()) {
    fields.emplace_back("appSecret", appSecret_);
  }
  fields.emplace_back("licenseKey", licenseKey);
  // Throws hwid_override_required on a machine without a usable device ID:
  // every request with a license key is built here, so none is sent.
  fields.emplace_back("hwid", RequireHwid());
  fields.emplace_back("nonce", nonce);
  return BuildJsonBody(fields);
}

std::string AuthForgeClient::BuildValidateBody(const std::string &licenseKey, const std::string &nonce,
                                               const std::string &sessionToken) const {
  std::string body = BuildLicenseKeyBody(licenseKey, nonce);
  // Only a renewal names a session, and only when the client holds one: the
  // key is left out otherwise, never sent empty.
  if (!sessionToken.empty() && body.size() >= 2 && body.back() == '}') {
    body.back() = ',';
    body += BuildJsonBody({{"sessionToken", sessionToken}}).substr(1);
  }
  // BuildJsonBody always emits string values; splice ttlSeconds in as a raw
  // integer when the caller requested a custom session lifetime.
  if (ttlSeconds_ > 0 && body.size() >= 2 && body.back() == '}') {
    body.pop_back();
    body += ",\"ttlSeconds\":" + std::to_string(ttlSeconds_) + "}";
  }
  return WithHwidReport(WithAppVersion(std::move(body)));
}

// Adds appVersion as the last member of a request body when the app gave its
// version; otherwise the body is returned as it is.
std::string AuthForgeClient::WithAppVersion(std::string body) const {
  std::string version;
  {
    std::lock_guard<std::mutex> guard(lock_);
    version = appVersion_;
  }
  if (!version.empty() && body.size() >= 2 && body.back() == '}') {
    body.back() = ',';
    body += BuildJsonBody({{"appVersion", version}}).substr(1);
  }
  return body;
}

// What the request says about the HWID it carries, after every member 3.2.0
// sent. The server records the words in the auth log and decides nothing
// from them.
std::string AuthForgeClient::WithHwidReport(std::string body) const {
  if (body.size() >= 2 && body.back() == '}') {
    body.back() = ',';
    body += BuildJsonBody(HwidReport()).substr(1);
  }
  return body;
}

void AuthForgeClient::ValidateAndStore(const std::string &licenseKey) {
  const std::string nonce = nonce_();
  std::string usedNonce = nonce;
  const std::string response = PostJson("/auth/validate", BuildValidateBody(licenseKey, nonce), &usedNonce);
  ApplySignedResponse(response, usedNonce, licenseKey, SigningContext::Validate);
}

void AuthForgeClient::ApplySignedResponse(
    const std::string &responseJson,
    const std::string &expectedNonce,
    const std::optional<std::string> &licenseKey,
    SigningContext context,
    bool persistToSession,
    ValidateLicenseResult *validateOnlyOut,
    std::optional<std::uint64_t> expectedGeneration) {
  JsonValue status;
  ExtractJsonValue(responseJson, "status", status);
  if (!IsSuccessStatus(status)) {
    // A refusal the server signed is bound to this request: this device, the
    // license key the request named (for a check-in, the session's) and the
    // nonce of the attempt that was answered.
    throw FailureFrom(responseJson, RefusedRequest{licenseKey, RequireHwid(), expectedNonce});
  }

  const std::optional<std::string> rawPayloadOpt = ExtractJsonString(responseJson, "payload");
  if (!rawPayloadOpt.has_value()) {
    throw AuthForgeError("missing_payload");
  }
  if (rawPayloadOpt->empty()) {
    throw AuthForgeError("empty_payload");
  }

  const std::optional<std::string> signatureOpt = ExtractJsonString(responseJson, "signature");
  if (!signatureOpt.has_value()) {
    throw AuthForgeError("missing_signature");
  }
  if (signatureOpt->empty()) {
    throw AuthForgeError("empty_signature");
  }

  const std::string rawPayloadB64 = *rawPayloadOpt;
  const std::string signature = *signatureOpt;

  std::vector<unsigned char> payloadBytes;
  try {
    payloadBytes = DecodeBase64Any(rawPayloadB64);
  } catch (...) {
    throw AuthForgeError("invalid_payload_json");
  }

  std::string payloadJson(payloadBytes.begin(), payloadBytes.end());
  const std::string payloadTrimmed = Trim(payloadJson);
  if (payloadTrimmed.empty() || payloadTrimmed.front() != '{' || payloadTrimmed.back() != '}') {
    throw AuthForgeError("payload_not_json_object");
  }
  payloadJson = payloadTrimmed;
  // The nonce, the session token and the two expiry times below are read as
  // direct members of the signed payload, never by searching its text for the
  // quoted name: the payload also holds the license key and the device ID of
  // the request, and a value that spells a member's name must not be taken
  // for the member. A payload without a nonce, or one that cannot be read,
  // matches no request.
  std::string receivedNonce;
  {
    std::string value;
    const JsonMemberState state = ReadTopLevelJsonMember(payloadJson, "nonce", value);
    if (state == JsonMemberState::String || state == JsonMemberState::NotString) {
      receivedNonce = Trim(value);
    }
  }
  if (receivedNonce != expectedNonce) {
    throw AuthForgeError("nonce_mismatch");
  }

  VerifySignature(rawPayloadB64, signature);

  // The server signs the HWID and license key of the request (for a
  // check-in, the session's) into the payload. Without this comparison a
  // proxy could answer every machine with the response issued for one
  // purchased license. Older servers omit both members.
  {
    const bool sameDevice = SignedMemberMatches(payloadJson, "hwid", RequireHwid());
    const bool sameLicense = !licenseKey.has_value() || SignedMemberMatches(payloadJson, "licenseKey", *licenseKey);
    if (!sameDevice || !sameLicense) {
      throw AuthForgeError("signature_mismatch",
                           "signature_mismatch: signed response is for a different device or license");
    }
  }

  // A refusal the server signed (the kill switch, a sign-out) says
  // "status":"failed" inside the payload. It is never a session, whatever the
  // unsigned status beside the payload says: that one can be changed on the
  // way. Not a verdict on the license either, so the code is a transient one.
  {
    std::string signedStatus;
    if (ReadTopLevelJsonMember(payloadJson, "status", signedStatus) == JsonMemberState::String &&
        ToLower(Trim(signedStatus)) == "failed") {
      throw AuthForgeError("unexpected_response",
                           "unexpected_response: the signed payload is a refusal, the answer says success");
    }
  }

  const std::string sessionToken = Trim(TopLevelText(payloadJson, "sessionToken").value_or(""));
  if (sessionToken.empty()) {
    throw AuthForgeError("missing_sessionToken");
  }

  std::optional<long long> expiresIn = ExtractExpiresInFromSessionToken(sessionToken);
  if (!expiresIn.has_value()) {
    expiresIn = TopLevelInt(payloadJson, "expiresIn");
  }
  if (!expiresIn.has_value()) {
    throw AuthForgeError("missing_expiresIn");
  }

  // Both clocks at receipt; the session's lifetime is counted from here.
  const long long wallAtReceipt = wallClock_();
  const long long monoAtReceipt = monoClock_();
  const long long lifetime = SignedSessionLifetime(payloadJson, *expiresIn, wallAtReceipt);
  if (lifetime <= 0) {
    throw AuthForgeError("session_expired");
  }

  if (validateOnlyOut != nullptr) {
    validateOnlyOut->valid = true;
    validateOnlyOut->errorCode.clear();
    validateOnlyOut->sessionToken = sessionToken;
    validateOnlyOut->expiresIn = *expiresIn;
    validateOnlyOut->sessionDataJson = payloadJson;
    validateOnlyOut->keyId.clear();
    if (const std::optional<std::string> keyIdOpt = ExtractJsonString(responseJson, "keyId"); keyIdOpt.has_value()) {
      validateOnlyOut->keyId = *keyIdOpt;
    }
    validateOnlyOut->appVariablesJson.clear();
    if (const std::optional<std::string> appVars = TopLevelObject(payloadJson, "appVariables"); appVars.has_value()) {
      validateOnlyOut->appVariablesJson = *appVars;
    }
    validateOnlyOut->licenseVariablesJson.clear();
    if (const std::optional<std::string> licenseVars = TopLevelObject(payloadJson, "licenseVariables"); licenseVars.has_value()) {
      validateOnlyOut->licenseVariablesJson = *licenseVars;
    }
    validateOnlyOut->sessionExpiresAt = TopLevelText(payloadJson, "sessionExpiresAt");
    // null is a lifetime license; the member is absent only from old servers.
    std::string licenseExpiresAt;
    const JsonMemberState expiry = ReadTopLevelJsonMember(payloadJson, "licenseExpiresAt", licenseExpiresAt);
    validateOnlyOut->licenseExpirationKnown = expiry == JsonMemberState::String || expiry == JsonMemberState::NotString;
    validateOnlyOut->licenseExpiresAt = expiry == JsonMemberState::String ? licenseExpiresAt : std::string();
    validateOnlyOut->updatesUntil = UpdatesUntilFrom(payloadJson);
    validateOnlyOut->maxHwidSlots.reset();
    if (const std::optional<long long> mh = TopLevelInt(payloadJson, "maxHwidSlots"); mh.has_value()) {
      validateOnlyOut->maxHwidSlots = static_cast<int>(*mh);
    }
    validateOnlyOut->hwidCount.reset();
    if (const std::optional<long long> hc = TopLevelInt(payloadJson, "hwidCount"); hc.has_value()) {
      validateOnlyOut->hwidCount = static_cast<int>(*hc);
    }
    validateOnlyOut->licenseLabel = TopLevelText(payloadJson, "licenseLabel");
  }

  if (!persistToSession) {
    return;
  }

  {
    std::lock_guard<std::mutex> guard(lock_);
    if (expectedGeneration.has_value()) {
      if (*expectedGeneration != sessionGeneration_) {
        return;
      }
    } else {
      ++sessionGeneration_;
    }
    if (licenseKey.has_value()) {
      licenseKey_ = *licenseKey;
    }
    sessionToken_ = sessionToken;
    sessionExpiresIn_ = *expiresIn;
    sessionClock_ = SessionClock{lifetime, wallAtReceipt, monoAtReceipt};
    lastNonce_ = expectedNonce;
    rawPayloadB64_ = rawPayloadB64;
    signature_ = signature;
    keyId_.clear();
    if (const std::optional<std::string> keyId = ExtractJsonString(responseJson, "keyId"); keyId.has_value()) {
      keyId_ = *keyId;
    }
    sessionDataJson_ = payloadJson;
    // Activation and renewal replace the variables (and clear them when the
    // server sends none). A check-in payload carries no variables, so the
    // stored ones stay unless it does bring replacements.
    const bool activation = context != SigningContext::Heartbeat;
    if (const std::optional<std::string> appVars = TopLevelObject(payloadJson, "appVariables"); appVars.has_value()) {
      appVariablesJson_ = *appVars;
    } else if (activation) {
      appVariablesJson_.clear();
    }
    if (const std::optional<std::string> licenseVars = TopLevelObject(payloadJson, "licenseVariables"); licenseVars.has_value()) {
      licenseVariablesJson_ = *licenseVars;
    } else if (activation) {
      licenseVariablesJson_.clear();
    }
    authenticated_ = true;
    sessionKind_ = SessionKind::Online;
  }
}

std::string AuthForgeClient::PostJson(const std::string &path, const std::string &bodyJson, std::string *usedNonce) const {
  const std::string url = apiBaseUrl_ + path;
  std::string mutableBody = bodyJson;
  std::string currentNonce = ExtractNonceFromBody(mutableBody).value_or("");
  // Every attempt carries a nonce of its own: the server may have recorded
  // the previous one (a lost answer to a processed request), and the answer
  // is checked against the nonce of the attempt that produced it.
  const auto freshNonce = [&]() {
    if (ExtractNonceFromBody(mutableBody).has_value()) {
      currentNonce = nonce_();
      mutableBody = RefreshNonceInBody(mutableBody, currentNonce);
    }
  };
  bool networkRetried = false;
  std::size_t rateAttempt = 0;

  while (true) {
    const HttpResponse response = transport_(url, mutableBody, static_cast<long>(requestTimeout_));
    if (!response.transportOk) {
      // Sent once more only when no HTTP response arrived (refused, reset,
      // closed before an answer, timeout); any answer is final.
      if (!networkRetried && !response.responseStarted && !Stopping()) {
        networkRetried = true;
        sleep_(std::chrono::seconds(kNetworkRetryDelay));
        freshNonce();
        continue;
      }
      throw AuthForgeError(response.timedOut ? "timeout" : "network_error", "url_error: " + response.transportError);
    }

    // JSON bodies are returned for any HTTP status so callers see the
    // server's error code; only non-JSON error pages become http_error_N.
    const std::string trimmed = Trim(response.body);
    if (trimmed.empty() || trimmed.front() != '{' || trimmed.back() != '}') {
      if (response.status >= 400) {
        throw AuthForgeError("http_error_" + std::to_string(response.status));
      }
      throw AuthForgeError(trimmed.empty() ? "invalid_json_response" : "response_not_json_object");
    }

    // no_credits / demo_quota_exceeded / app_burn_cap_reached also use HTTP
    // 429 but are not worth retrying; only retry a genuine rate limit.
    JsonValue errorValue;
    ExtractJsonValue(trimmed, "error", errorValue);
    const bool hasErrorCode = errorValue.exists && errorValue.isString && !Trim(errorValue.value).empty();
    const bool isRateLimited =
        ExtractServerError(trimmed) == "rate_limited" || (response.status == 429 && !hasErrorCode);
    if (isRateLimited && rateAttempt < kRateLimitRetryDelays.size() && !Stopping()) {
      sleep_(std::chrono::seconds(kRateLimitRetryDelays[rateAttempt]));
      freshNonce();
      ++rateAttempt;
      continue;
    }

    if (usedNonce != nullptr) {
      *usedNonce = currentNonce;
    }
    return trimmed;
  }
}

AuthForgeClient::HttpResponse AuthForgeClient::CurlPost(const std::string &url, const std::string &body, long timeoutSeconds) {
  HttpResponse response;
  if (Stopping()) {
    response.transportError = "stopped";
    return response;
  }
  if (!EnsureCurlInit()) {
    response.transportError = "curl_global_init_failed";
    return response;
  }
  CURL *curl = curl_easy_init();
  if (curl == nullptr) {
    response.transportError = "curl_easy_init_failed";
    return response;
  }

  CurlBody responseBody;
  struct curl_slist *headers = nullptr;
  for (const char *line : {"Content-Type: application/json", kSdkIdentificationHeader}) {
    // curl_slist_append returns null on failure and leaves the list as it was.
    struct curl_slist *appended = curl_slist_append(headers, line);
    if (appended == nullptr) {
      curl_slist_free_all(headers);
      curl_easy_cleanup(curl);
      response.transportError = "curl_slist_append_failed";
      return response;
    }
    headers = appended;
  }

  curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
  curl_easy_setopt(curl, CURLOPT_POST, 1L);
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
  curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeoutSeconds);
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, timeoutSeconds > 0 ? (std::min)(timeoutSeconds, 10L) : 10L);
  // No signals: timeouts must not raise SIGALRM in a threaded process.
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  // HTTPS only; plain HTTP to a server on this machine (the constructor
  // refuses any other http:// base URL). Redirects are not followed.
  const bool loopbackHttp = IsLoopbackHttpUrl(url);
#if LIBCURL_VERSION_NUM >= 0x075500
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, loopbackHttp ? "http,https" : "https");
#else
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS,
                   loopbackHttp ? static_cast<long>(CURLPROTO_HTTP | CURLPROTO_HTTPS) : static_cast<long>(CURLPROTO_HTTPS));
#endif
  curl_easy_setopt(curl, CURLOPT_MAXFILESIZE, static_cast<long>(kMaxResponseBytes));
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, CurlWriteCallback);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &responseBody);
  if (tlsAbortWhen != nullptr) {
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, CurlAbortWhenStopped);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, const_cast<std::atomic<bool> *>(tlsAbortWhen));
  }

  const CURLcode rc = curl_easy_perform(curl);
  long code = 0;
  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);

  curl_slist_free_all(headers);
  curl_easy_cleanup(curl);

  if (rc != CURLE_OK) {
    response.timedOut = rc == CURLE_OPERATION_TIMEDOUT;
    // A status code means the server had started to answer.
    response.responseStarted = code > 0;
    response.transportError = responseBody.tooLarge || rc == CURLE_FILESIZE_EXCEEDED
                                  ? "the answer is larger than 1 MiB"
                                  : curl_easy_strerror(rc);
    return response;
  }
  response.transportOk = true;
  response.status = code;
  response.body = std::move(responseBody.data);
  return response;
}

std::string AuthForgeClient::ExtractServerError(const std::string &responseJson) const {
  JsonValue errorValue;
  if (ExtractJsonValue(responseJson, "error", errorValue) && errorValue.exists) {
    const std::string candidate = ToLower(Trim(errorValue.value));
    if (knownServerErrors_.find(candidate) != knownServerErrors_.end()) {
      return candidate;
    }
    if (errorValue.isString && IsErrorCodeToken(candidate)) {
      return candidate;
    }
  }

  JsonValue statusValue;
  if (ExtractJsonValue(responseJson, "status", statusValue) && statusValue.exists) {
    const std::string candidate = ToLower(Trim(statusValue.value));
    if (knownServerErrors_.find(candidate) != knownServerErrors_.end()) {
      return candidate;
    }
  }

  return "unknown_error";
}

AuthForgeError AuthForgeClient::ServerFailure(const std::string &responseJson) const {
  const std::string code = ExtractServerError(responseJson);
  // The codes of the kill switch and of "sign out everywhere" end a session,
  // and the server sends them only inside a signed refusal, next to an
  // unsigned code that older SDKs know (app_disabled, session_expired). As
  // the unsigned code of an answer they are something anyone on the network
  // path can write, so they are not reported from here.
  if (code == "kill_switch" || code == "signed_out") {
    return AuthForgeError("unexpected_response", "unexpected_response: " + code + " without a signed refusal");
  }
  if (code == "rate_limited") {
    return AuthForgeError(code, RateLimitMessage(responseJson));
  }
  if (code == "app_secret_required") {
    return AuthForgeError(code, kAppSecretRequiredMessage);
  }
  return AuthForgeError(code);
}

// `limit`, `limitPerMinute` and `retryAfter` of a rate_limited answer are not
// signed: anyone on the network path can write them. They only choose the
// words below. Nothing is decided from them, nothing waits on retryAfter (the
// retries in PostJson stay as they are), and no text of the answer is copied:
// the message is these fixed sentences and two numbers checked to be plain
// whole numbers in range. Fields that are missing or not exactly as expected
// leave their part out; with neither part the message is the bare code, as
// for a server that sends none of them.
std::string AuthForgeClient::RateLimitMessage(const std::string &responseJson) {
  std::string limitPart;
  JsonValue limit;
  JsonValue perMinute;
  ExtractJsonValue(responseJson, "limit", limit);
  ExtractJsonValue(responseJson, "limitPerMinute", perMinute);
  if (limit.exists && limit.isString && perMinute.exists && !perMinute.isString) {
    if (const std::optional<int> allowed = WholeNumberInRange(perMinute.value, 1, 100000); allowed.has_value()) {
      const std::string count = std::to_string(*allowed);
      if (limit.value == "license") {
        limitPart = "this license was checked more than " + count + " times in the last minute";
      } else if (limit.value == "seat" || limit.value == "device") {
        limitPart = "this device checked this license more than " + count + " times in the last minute";
      } else if (limit.value == "shared_license") {
        limitPart = "this license was checked more than " + count + " times in the last minute across all its devices";
      } else if (limit.value == "ip") {
        limitPart = "this IP address sent more than " + count + " requests in the last minute";
      }
    }
  }

  std::string retryPart;
  JsonValue retryAfter;
  ExtractJsonValue(responseJson, "retryAfter", retryAfter);
  if (retryAfter.exists && !retryAfter.isString) {
    if (const std::optional<int> seconds = WholeNumberInRange(retryAfter.value, 1, 60); seconds.has_value()) {
      retryPart = *seconds == 1 ? "retry in 1 second" : "retry in " + std::to_string(*seconds) + " seconds";
    }
  }

  if (limitPart.empty() && retryPart.empty()) {
    return "rate_limited";
  }
  return "rate_limited: " + limitPart + (limitPart.empty() || retryPart.empty() ? "" : "; ") + retryPart;
}

void AuthForgeClient::RecordFailure(const std::string &reason, const std::exception *exc) noexcept {
  try {
    AuthForgeFailure failure;
    failure.reason = reason;
    failure.code = "unknown_error";
    if (exc != nullptr) {
      failure.message = exc->what();
      if (const auto *error = dynamic_cast<const AuthForgeError *>(exc)) {
        failure.code = error->code();
        failure.killSwitchMessage = error->killSwitchMessage();
      } else {
        // Plain exceptions carry the code first ("read_error: ...").
        const std::string token = ToLower(Trim(failure.message.substr(0, failure.message.find(':'))));
        if (IsErrorCodeToken(token)) {
          failure.code = token;
        }
      }
    }
    std::lock_guard<std::mutex> guard(lock_);
    lastFailure_ = std::move(failure);
  } catch (...) {
  }
}

void AuthForgeClient::Fail(const std::string &reason, const std::exception *exc, bool mayExit) noexcept {
  RecordFailure(reason, exc);
  // Read before the callback: it may destroy this client.
  const bool exitNow = mayExit && exitOnFailure_.load();
  std::function<void(int)> exitHook;
  try {
    if (exitNow) {
      exitHook = exit_;
    }
    if (onFailure_) {
      // Invoke a copy: the callback may destroy this client. Requests it
      // makes (a Login() after Logout()) are not the background check's.
      const auto callback = onFailure_;
      const AbortScope appCode(nullptr);
      callback(reason, exc);
      return;
    }
  } catch (...) {
    // A throwing callback is ignored unless the app asked to exit.
  }
  if (exitHook) {
    exitHook(1);
  }
}

void AuthForgeClient::Logout() {
  EndSession(std::nullopt);
}

bool AuthForgeClient::EndSession(std::optional<std::uint64_t> expectedGeneration) {
  {
    std::lock_guard<std::mutex> guard(lock_);
    if (expectedGeneration.has_value() && *expectedGeneration != sessionGeneration_) {
      return false;
    }
    ++sessionGeneration_;
    if (heartbeatControl_) {
      heartbeatControl_->stop = true;
    }
    heartbeatStarted_ = false;
    licenseKey_.clear();
    sessionToken_.clear();
    sessionExpiresIn_ = std::nullopt;
    sessionClock_.reset();
    lastNonce_.clear();
    rawPayloadB64_.clear();
    signature_.clear();
    keyId_.clear();
    sessionDataJson_.clear();
    appVariablesJson_.clear();
    licenseVariablesJson_.clear();
    authenticated_ = false;
    sessionKind_ = SessionKind::None;
    offlineLicense_.reset();
  }
  heartbeatCv_.notify_all();
  return true;
}

bool AuthForgeClient::IsAuthenticated() const {
  std::lock_guard<std::mutex> guard(lock_);
  switch (sessionKind_) {
  case SessionKind::Online:
    // Expired by the clock rule even before the next background check.
    return authenticated_ && !sessionToken_.empty() && SecondsLeftLocked() > 0;
  case SessionKind::Offline: {
    if (!authenticated_ || !offlineLicense_.has_value()) {
      return false;
    }
    // A dated file stops working when its expiresAt passes, not only at the
    // next LoginFromFile.
    if (!offlineLicense_->expiresAt.has_value()) {
      return true;
    }
    const std::optional<long long> expiresAtMs = ParseIso8601Ms(*offlineLicense_->expiresAt);
    return expiresAtMs.has_value() && wallClock_() * 1000 < *expiresAtMs;
  }
  case SessionKind::None:
    return false;
  }
  return false;
}

SessionKind AuthForgeClient::GetSessionKind() const {
  std::lock_guard<std::mutex> guard(lock_);
  return sessionKind_;
}

std::optional<std::string> AuthForgeClient::GetSessionDataJson() const {
  std::lock_guard<std::mutex> guard(lock_);
  if (sessionDataJson_.empty()) {
    return std::nullopt;
  }
  return sessionDataJson_;
}

std::optional<std::string> AuthForgeClient::GetAppVariablesJson() const {
  std::lock_guard<std::mutex> guard(lock_);
  if (appVariablesJson_.empty()) {
    return std::nullopt;
  }
  return appVariablesJson_;
}

std::optional<std::string> AuthForgeClient::GetLicenseVariablesJson() const {
  std::lock_guard<std::mutex> guard(lock_);
  if (licenseVariablesJson_.empty()) {
    return std::nullopt;
  }
  return licenseVariablesJson_;
}

std::optional<std::string> AuthForgeClient::GetUpdatesUntil() const {
  std::lock_guard<std::mutex> guard(lock_);
  if (sessionDataJson_.empty()) {
    return std::nullopt;
  }
  return UpdatesUntilFrom(sessionDataJson_);
}

std::vector<AppMessage> AuthForgeClient::GetAppMessages() const {
  std::lock_guard<std::mutex> guard(lock_);
  return CurrentMessagesLocked();
}

std::optional<std::string> AuthForgeClient::GetMinAppVersion() const { return SignedAppVersion("minAppVersion"); }

std::optional<std::string> AuthForgeClient::GetLatestAppVersion() const { return SignedAppVersion("latestAppVersion"); }

std::optional<std::string> AuthForgeClient::SignedAppVersion(const std::string &key) const {
  std::lock_guard<std::mutex> guard(lock_);
  const std::optional<std::string> version = TopLevelText(sessionDataJson_, key);
  return version.has_value() && VersionNumbers(*version).has_value() ? version : std::nullopt;
}

UpdateCheck AuthForgeClient::IsUpdateRequired() const { return IsOlderThan("minAppVersion"); }

UpdateCheck AuthForgeClient::IsUpdateAvailable() const { return IsOlderThan("latestAppVersion"); }

UpdateCheck AuthForgeClient::IsOlderThan(const char *versionKey) const {
  std::string own;
  {
    std::lock_guard<std::mutex> guard(lock_);
    if (sessionDataJson_.empty()) {
      return UpdateCheck::Unknown;
    }
    own = appVersion_;
  }
  const std::optional<std::string> version = SignedAppVersion(versionKey);
  if (!version.has_value()) {
    return UpdateCheck::No;
  }
  const auto ownNumbers = VersionNumbers(own);
  if (!ownNumbers.has_value()) {
    return UpdateCheck::Unknown;
  }
  return *ownNumbers < *VersionNumbers(*version) ? UpdateCheck::Yes : UpdateCheck::No;
}

// An entry without an id or a title is left out, and so is a link that is not
// https://.
std::vector<AppMessage> AuthForgeClient::CurrentMessagesLocked() const {
  std::vector<AppMessage> current;
  const std::optional<std::vector<std::string>> entries = TopLevelArray(sessionDataJson_, "appMessages");
  if (!entries.has_value()) {
    return current;
  }
  // The time to judge a message's end by. For an online session it is the
  // signed time of the latest answer plus the time since it arrived, so a
  // local clock that is wrong does not matter. An offline file has only the
  // local clock, as its own expiry has.
  long long now = wallClock_();
  if (sessionKind_ == SessionKind::Online && sessionClock_.has_value()) {
    now = SignedIssueTime(sessionDataJson_, sessionClock_->wallAtReceipt) + sessionClock_->lifetime -
          SecondsLeftLocked();
  }
  for (const std::string &entry : *entries) {
    const std::optional<std::string> id = TopLevelText(entry, "id");
    const std::optional<std::string> title = TopLevelText(entry, "title");
    if (!id.has_value() || !title.has_value()) {
      continue;
    }
    AppMessage message;
    message.id = *id;
    message.title = *title;
    message.body = TopLevelText(entry, "body").value_or("");
    message.severity = TopLevelText(entry, "severity").value_or("info");
    message.link = TopLevelText(entry, "link");
    if (message.link.has_value() && message.link->rfind("https://", 0) != 0) {
      message.link.reset();
    }
    std::string showOnce;
    message.showOnce =
        ReadTopLevelJsonMember(entry, "showOnce", showOnce) == JsonMemberState::NotString && showOnce == "true";
    message.endsAt = TopLevelText(entry, "endsAt");
    if (message.endsAt.has_value()) {
      const std::optional<long long> endsAtMs = ParseIso8601Ms(*message.endsAt);
      if (endsAtMs.has_value() && now * 1000 >= *endsAtMs) {
        continue;
      }
    }
    current.push_back(std::move(message));
  }
  return current;
}

// Adds an id to the message state file. It is read again before and after,
// because another client or another copy of the app may be writing to it too.
void AuthForgeClient::RecordShownMessage(const std::filesystem::path &path, const std::string &id) {
  std::lock_guard<std::mutex> guard(MessageStateMutex());
  for (int i = 0; i < 3; ++i) {
    std::vector<std::string> shown = ReadMessageState(path);
    if (std::find(shown.begin(), shown.end(), id) != shown.end()) {
      return;
    }
    shown.push_back(id);
    const std::size_t first = shown.size() > kMessageStateLimit ? shown.size() - kMessageStateLimit : 0;
    std::string text = "{\"shownMessages\":[";
    for (std::size_t n = first; n < shown.size(); ++n) {
      text += (n == first ? "\"" : ",\"") + EscapeJsonString(shown[n]) + "\"";
    }
    ReplaceFileAt(path, text + "]}\n");
  }
}

// Runs after a login, a renewal, a check-in or an offline file was accepted,
// with no lock held. A message is delivered once per client, by its id, so an
// edited one is not delivered again. A show-once message is also skipped when
// the state file has its id, and its id is written there once the callback has
// returned: one whose callback threw comes again at the next start.
void AuthForgeClient::DeliverMessages() noexcept {
  try {
    std::function<void(const AppMessage &)> onMessage;
    std::optional<std::string> namedPath;
    std::string appId;
    std::shared_ptr<MessageDelivery> delivery;
    std::vector<AppMessage> pending;
    {
      std::lock_guard<std::mutex> guard(lock_);
      if (!onMessage_) {
        return;
      }
      onMessage = onMessage_;
      namedPath = messageStatePath_;
      appId = appId_;
      delivery = messageDelivery_;
      for (AppMessage &message : CurrentMessagesLocked()) {
        if (delivery->delivered.insert(message.id).second) {
          pending.push_back(std::move(message));
        }
      }
    }
    // Requests the callback makes (a Login() after Logout()) are not the
    // background check's.
    const AbortScope appCode(nullptr);
    // From the first call on, the callback may have destroyed this client:
    // only locals are used.
    for (const AppMessage &message : pending) {
      if (delivery->clientGone) {
        return;
      }
      std::filesystem::path statePath;
      bool remember = false;
      if (message.showOnce) {
        try {
          // Throws for a name that is not text in the code page.
          statePath = namedPath.has_value() ? std::filesystem::path(*namedPath) : DefaultMessageStatePath(appId);
          remember = !statePath.empty();
          const std::vector<std::string> shown =
              remember ? TryMessageState(delivery->stateWarned, [&] { return ReadMessageState(statePath); })
                       : std::vector<std::string>{};
          if (std::find(shown.begin(), shown.end(), message.id) != shown.end()) {
            continue;
          }
        } catch (const std::exception &error) {
          WarnMessageState(delivery->stateWarned, namedPath.value_or(PathText(statePath)), error);
          remember = false;
        }
      }
      try {
        onMessage(message);
      } catch (const std::exception &error) {
        std::cerr << "AuthForge: onMessage threw " << error.what() << "\n";
        continue;
      } catch (...) {
        std::cerr << "AuthForge: onMessage threw an exception\n";
        continue;
      }
      if (!remember) {
        continue;
      }
      try {
        TryMessageState(delivery->stateWarned, [&] { RecordShownMessage(statePath, message.id); });
      } catch (const std::exception &error) {
        WarnMessageState(delivery->stateWarned, PathText(statePath), error);
      }
    }
  } catch (...) {
    // Out of memory: the session is not affected.
  }
}

namespace {

constexpr const char *kHwidV2Prefix = "authforge-hwid-v2|";

bool IsMachineIdTrimChar(char ch) {
  return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

// Matches the character class of \s in the cross-SDK ioreg regex (ASCII).
bool IsRegexSpace(char ch) {
  return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f';
}

// A program run directly (no shell) with a deadline.
struct ProcessRun {
  bool started = false;
  bool timedOut = false;
  // False when the exit status could not be collected (POSIX: the app
  // ignores SIGCHLD, so waitpid fails with ECHILD).
  bool statusKnown = false;
  bool exitedZero = false;
  long long exitCode = -1;
  std::string output;
};

#if defined(_WIN32)
std::wstring Utf8ToWide(const std::string &value) {
  if (value.empty()) {
    return std::wstring();
  }
  const int size = MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
  std::wstring out(static_cast<std::size_t>(size > 0 ? size : 0), L'\0');
  if (size > 0) {
    MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(), size);
  }
  return out;
}

std::string WideToUtf8(const std::wstring &value) {
  if (value.empty()) {
    return std::string();
  }
  const int size =
      WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
  std::string out(static_cast<std::size_t>(size > 0 ? size : 0), '\0');
  if (size > 0) {
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(), size, nullptr, nullptr);
  }
  return out;
}

// CreateProcessW with stdout on a pipe, stdin and stderr on NUL and no
// console window. `args` are plain tokens (no spaces or quotes).
ProcessRun RunProcess(const std::string &program, const std::vector<std::string> &args,
                      std::chrono::milliseconds limit) {
  ProcessRun run;
  const std::wstring path = Utf8ToWide(program);
  std::wstring commandLine = L"\"" + path + L"\"";
  for (const std::string &arg : args) {
    commandLine += L" " + Utf8ToWide(arg);
  }
  std::vector<wchar_t> mutableCommandLine(commandLine.begin(), commandLine.end());
  mutableCommandLine.push_back(L'\0');

  SECURITY_ATTRIBUTES inheritable{};
  inheritable.nLength = sizeof(inheritable);
  inheritable.bInheritHandle = TRUE;
  HANDLE readEnd = nullptr;
  HANDLE writeEnd = nullptr;
  if (!CreatePipe(&readEnd, &writeEnd, &inheritable, 0)) {
    return run;
  }
  SetHandleInformation(readEnd, HANDLE_FLAG_INHERIT, 0);
  HANDLE nul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inheritable,
                           OPEN_EXISTING, 0, nullptr);

  STARTUPINFOW startup{};
  startup.cb = sizeof(startup);
  startup.dwFlags = STARTF_USESTDHANDLES;
  startup.hStdInput = nul;
  startup.hStdOutput = writeEnd;
  startup.hStdError = nul;
  PROCESS_INFORMATION process{};
  const BOOL created = CreateProcessW(path.c_str(), mutableCommandLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                      nullptr, nullptr, &startup, &process);
  CloseHandle(writeEnd);
  if (nul != INVALID_HANDLE_VALUE) {
    CloseHandle(nul);
  }
  if (!created) {
    CloseHandle(readEnd);
    return run;
  }
  run.started = true;
  CloseHandle(process.hThread);

  // Poll instead of blocking in ReadFile: a handle inherited by another
  // process must not keep this read open past the deadline.
  const auto deadline = std::chrono::steady_clock::now() + limit;
  std::array<char, 4096> buffer{};
  bool exited = false;
  for (;;) {
    DWORD available = 0;
    if (!PeekNamedPipe(readEnd, nullptr, 0, nullptr, &available, nullptr)) {
      break; // every writer closed the pipe
    }
    if (available > 0) {
      DWORD got = 0;
      const DWORD wanted = available < buffer.size() ? available : static_cast<DWORD>(buffer.size());
      if (!ReadFile(readEnd, buffer.data(), wanted, &got, nullptr) || got == 0) {
        break;
      }
      run.output.append(buffer.data(), got);
      if (!exited && std::chrono::steady_clock::now() >= deadline) {
        run.timedOut = true;
        break;
      }
      continue;
    }
    if (exited) {
      break;
    }
    if (WaitForSingleObject(process.hProcess, 10) == WAIT_OBJECT_0) {
      exited = true; // one more pass drains what is left
      continue;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      run.timedOut = true;
      break;
    }
  }
  if (!exited && !run.timedOut) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    const DWORD wait = left.count() > 0 ? static_cast<DWORD>(left.count()) : 0;
    run.timedOut = WaitForSingleObject(process.hProcess, wait) != WAIT_OBJECT_0;
  }
  if (run.timedOut) {
    TerminateProcess(process.hProcess, 1);
    WaitForSingleObject(process.hProcess, 1000);
  } else {
    DWORD code = 1;
    if (GetExitCodeProcess(process.hProcess, &code)) {
      run.statusKnown = true;
      run.exitCode = static_cast<long long>(code);
      run.exitedZero = code == 0;
    }
  }
  CloseHandle(process.hProcess);
  CloseHandle(readEnd);
  return run;
}
#elif defined(__linux__) || defined(__APPLE__)
// posix_spawn with stdout on a pipe and stdin and stderr on /dev/null.
ProcessRun RunProcess(const std::string &program, const std::vector<std::string> &args,
                      std::chrono::milliseconds limit) {
  ProcessRun run;
  int fds[2];
  if (pipe(fds) != 0) {
    return run;
  }
  posix_spawn_file_actions_t actions;
  if (posix_spawn_file_actions_init(&actions) != 0) {
    close(fds[0]);
    close(fds[1]);
    return run;
  }
  posix_spawn_file_actions_addclose(&actions, fds[0]);
  posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
  posix_spawn_file_actions_addclose(&actions, fds[1]);
  posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

  std::vector<std::string> storage;
  storage.push_back(program);
  storage.insert(storage.end(), args.begin(), args.end());
  std::vector<char *> argv;
  for (std::string &arg : storage) {
    argv.push_back(arg.data());
  }
  argv.push_back(nullptr);
  pid_t pid = 0;
  const int spawnRc = posix_spawn(&pid, program.c_str(), &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  close(fds[1]);
  if (spawnRc != 0) {
    close(fds[0]);
    return run;
  }
  run.started = true;

  const auto deadline = std::chrono::steady_clock::now() + limit;
  const auto millisecondsLeft = [&deadline]() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
  };
  std::array<char, 4096> buffer{};
  for (;;) {
    const auto remaining = millisecondsLeft();
    if (remaining <= 0) {
      run.timedOut = true;
      break;
    }
    struct pollfd pfd {};
    pfd.fd = fds[0];
    pfd.events = POLLIN;
    const int ready = poll(&pfd, 1, static_cast<int>(remaining));
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      run.timedOut = true;
      break;
    }
    if (ready == 0) {
      run.timedOut = true;
      break;
    }
    const ssize_t n = read(fds[0], buffer.data(), buffer.size());
    if (n > 0) {
      run.output.append(buffer.data(), static_cast<std::size_t>(n));
    } else if (n == 0) {
      break;
    } else if (errno != EINTR) {
      run.timedOut = true;
      break;
    }
  }
  close(fds[0]);

  int status = 0;
  if (!run.timedOut) {
    // stdout is closed; the program still has until the deadline to exit.
    for (;;) {
      const pid_t done = waitpid(pid, &status, WNOHANG);
      if (done == pid) {
        run.statusKnown = true;
        break;
      }
      if (done < 0 && errno != EINTR) {
        break;
      }
      if (millisecondsLeft() <= 0) {
        run.timedOut = true;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }
  if (run.timedOut) {
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return run;
  }
  if (run.statusKnown) {
    run.exitedZero = status == 0;
    run.exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  }
  return run;
}
#endif

} // namespace

std::string AuthForgeClient::HwidFromMachineId(const std::string &appId, const std::string &machineId) {
  return Sha256Hex(std::string(kHwidV2Prefix) + appId + "|" + machineId);
}

std::optional<std::string> AuthForgeClient::NormalizeMachineId(const std::string &raw) {
  std::size_t begin = 0;
  std::size_t end = raw.size();
  while (begin < end && IsMachineIdTrimChar(raw[begin])) {
    ++begin;
  }
  while (end > begin && IsMachineIdTrimChar(raw[end - 1])) {
    --end;
  }
  std::string value = raw.substr(begin, end - begin);
  if (value.size() < 8 || value.size() > 128) {
    return std::nullopt;
  }
  bool meaningful = false;
  for (char &ch : value) {
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
    const bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    if (!hex && ch != '-') {
      return std::nullopt;
    }
    if (ch != '0' && ch != '-') {
      meaningful = true;
    }
  }
  if (!meaningful) {
    return std::nullopt;
  }
  return value;
}

std::optional<std::string> AuthForgeClient::ParseIoregPlatformUuid(const std::string &output) {
  // Hand-rolled equivalent of the first match of "IOPlatformUUID"\s*=\s*"([^"]+)".
  static const std::string kKey = "\"IOPlatformUUID\"";
  std::size_t searchFrom = 0;
  while (true) {
    const std::size_t keyPos = output.find(kKey, searchFrom);
    if (keyPos == std::string::npos) {
      return std::nullopt;
    }
    searchFrom = keyPos + 1;
    std::size_t i = keyPos + kKey.size();
    while (i < output.size() && IsRegexSpace(output[i])) {
      ++i;
    }
    if (i >= output.size() || output[i] != '=') {
      continue;
    }
    ++i;
    while (i < output.size() && IsRegexSpace(output[i])) {
      ++i;
    }
    if (i >= output.size() || output[i] != '"') {
      continue;
    }
    ++i;
    const std::size_t close = output.find('"', i);
    if (close == std::string::npos || close == i) {
      continue;
    }
    return output.substr(i, close - i);
  }
}

std::optional<std::string> AuthForgeClient::ParseRegQueryMachineGuid(const std::string &output) {
  std::size_t lineStart = 0;
  while (lineStart <= output.size()) {
    std::size_t lineEnd = output.find('\n', lineStart);
    if (lineEnd == std::string::npos) {
      lineEnd = output.size();
    }
    std::vector<std::string> tokens;
    std::string current;
    for (std::size_t i = lineStart; i < lineEnd; ++i) {
      const char ch = output[i];
      if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
        if (!current.empty()) {
          tokens.push_back(current);
          current.clear();
        }
      } else {
        current.push_back(ch);
      }
    }
    if (!current.empty()) {
      tokens.push_back(current);
    }
    if (tokens.size() >= 3 && ToLower(tokens[0]) == "machineguid" && tokens[1] == "REG_SZ") {
      return tokens[2];
    }
    if (lineEnd == output.size()) {
      break;
    }
    lineStart = lineEnd + 1;
  }
  return std::nullopt;
}

namespace {

// The words a request may say about its HWID (hwid_vectors.json, "report").
// Inside functions, so that a client created while other globals are still
// being initialized finds them ready.
const std::vector<std::string> &HwidSources() {
  static const std::vector<std::string> words = {"machine-id", "legacy", "override"};
  return words;
}
const std::vector<std::string> &HwidReads() {
  static const std::vector<std::string> words = {"first", "retry", "late"};
  return words;
}
const std::vector<std::string> &HwidFallbackReasons() {
  static const std::vector<std::string> words = {"no-source", "no-file", "bad-file", "not-started", "timeout",
                                                 "failed",    "no-id",   "registry", "error"};
  return words;
}
const std::vector<std::string> &HwidFallbackAddresses() {
  static const std::vector<std::string> words = {"found", "none"};
  return words;
}

bool IsWordOf(const std::vector<std::string> &list, const std::string &word) {
  return std::find(list.begin(), list.end(), word) != list.end();
}

} // namespace

AuthForgeClient::MachineIdRead AuthForgeClient::ReadOsMachineId(bool late) noexcept {
  MachineIdRead read;
  try {
    const auto failed = [&read](const std::string &reason, const char *code) {
      read.id.reset();
      read.reason = reason;
      read.code = code;
      return read;
    };
#if defined(__APPLE__)
    const std::vector<std::string> args = {"-rd1", "-c", "IOPlatformExpertDevice"};
    // An unknown exit status (the app ignores SIGCHLD) counts as success, as
    // it did in 2.0.1.
    const auto ran = [](const ProcessRun &run) {
      return run.started && !run.timedOut && (!run.statusKnown || run.exitedZero);
    };
    ProcessRun run = RunProcess("/usr/sbin/ioreg", args, std::chrono::seconds(late ? 5 : 2));
    if (!late && !ran(run)) {
      // A loaded machine at login can take longer than 2 s: one more try.
      run = RunProcess("/usr/sbin/ioreg", args, std::chrono::seconds(5));
      read.attempt = 2;
    }
    if (!run.started) {
      return failed("/usr/sbin/ioreg could not be started", "not-started");
    }
    if (run.timedOut) {
      return failed("/usr/sbin/ioreg did not finish within 5 s", "timeout");
    }
    if (!ran(run)) {
      return failed("/usr/sbin/ioreg exited with status " + std::to_string(run.exitCode), "failed");
    }
    const std::optional<std::string> raw = ParseIoregPlatformUuid(run.output);
    if (!raw.has_value()) {
      return failed("ioreg reported no IOPlatformUUID", "no-id");
    }
    read.id = NormalizeMachineId(*raw);
    if (!read.id.has_value()) {
      return failed("IOPlatformUUID is not a valid machine id", "no-id");
    }
    return read;
#elif defined(__linux__)
    (void)late;
    std::string problems;
    bool invalid = false;
    for (const char *path : {"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
      std::ifstream file(path, std::ios::in | std::ios::binary);
      if (!file) {
        problems += (problems.empty() ? "" : "; ") + std::string(path) + " cannot be read";
        continue;
      }
      std::ostringstream content;
      content << file.rdbuf();
      if (std::optional<std::string> id = NormalizeMachineId(content.str()); id.has_value()) {
        read.id = std::move(id);
        return read;
      }
      problems += (problems.empty() ? "" : "; ") + std::string(path) + " is not a valid machine id";
      invalid = true;
    }
    return failed(problems, invalid ? "bad-file" : "no-file");
#elif defined(_WIN32)
    (void)late;
    char buffer[256] = {};
    DWORD size = sizeof(buffer);
    const LONG rc = RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid",
                                 RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, buffer, &size);
    if (rc != ERROR_SUCCESS) {
      return failed("HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid could not be read (error " +
                        std::to_string(rc) + ")",
                    "registry");
    }
    buffer[sizeof(buffer) - 1] = '\0';
    read.id = NormalizeMachineId(std::string(buffer));
    if (!read.id.has_value()) {
      return failed("MachineGuid is not a valid machine id", "no-id");
    }
    return read;
#else
    (void)late;
    return failed("no machine id source is known on this platform", "no-source");
#endif
  } catch (...) {
    read.id.reset();
    try {
      read.reason = "unexpected error";
      read.code = "error";
    } catch (...) {
    }
    return read;
  }
}

AuthForgeClient::HwidTestHooks &AuthForgeClient::HwidHooks() noexcept {
  static HwidTestHooks hooks;
  return hooks;
}

AuthForgeClient::MachineIdRead AuthForgeClient::ReadMachineId(bool late) {
  const HwidTestHooks &hooks = HwidHooks();
  return hooks.readMachineId ? hooks.readMachineId(late) : ReadOsMachineId(late);
}

namespace {

// A line for stderr about the HWID. Written outside every lock of the
// client, and never an error of the call that needed the HWID.
void WriteHwidLine(const std::string &line) noexcept {
  if (line.empty()) {
    return;
  }
  try {
    std::cerr << line;
  } catch (...) {
  }
}

// What GetHwid() and GetHwidSource() answer for a call that left the HWID
// undecided. Not members of a client: a later call may decide and write the
// members, and a reference handed out before must not see that.
const std::string &UndecidedHwid() noexcept {
  static const std::string empty;
  return empty;
}

// Eleven characters: held inside the string object, so nothing is allocated.
const std::string &UndecidedHwidSource() noexcept {
  static const std::string unavailable("unavailable");
  return unavailable;
}

} // namespace

bool AuthForgeClient::SettleHwid(std::string *notSettled) const {
  // Written once the lock is released: the app may have given stderr a
  // writer of its own that asks this client for its HWID.
  std::string line;
  bool settled = false;
  // How many reads had ended undecided when this call began.
  const unsigned undecidedReadsSeen = hwidUndecidedReads_.load(std::memory_order_acquire);
  {
    std::lock_guard<std::mutex> guard(hwidLock_);
    if (hwidSettled_.load(std::memory_order_relaxed)) {
      return true;
    }
    if (hwidUndecidedReads_.load(std::memory_order_relaxed) != undecidedReadsSeen) {
      // A read ended undecided while this call waited for the lock: that is
      // this call's answer too, and no disk command is started for it.
      if (notSettled != nullptr) {
        *notSettled = hwidUndecidedWhy_;
      }
      return false;
    }
    // Everything is worked out first and stored at the end, so a client is
    // either undecided or decided, never halfway.
    MachineIdRead read = ReadMachineId(true);
    std::string hwid;
    std::string source;
    std::string readWord;
    std::string reason;
    std::string address;
    std::string unusable;
    std::string undecided;
    if (read.id.has_value()) {
      hwid = HwidFromMachineId(appId_, *read.id);
      source = "machine-id";
      readWord = "late";
    } else {
      const std::string failure = read.reason.empty() ? std::string("no reason given") : read.reason;
      const LegacyInputs inputs = ReadLegacyInputs();
      if (!IsUsableFallback(inputs.mac, inputs.disk)) {
        if (inputs.diskTimedOut) {
          // A disk command that ran out of time is not a machine without a
          // disk serial: refuse this call and read again at the next one.
          undecided = "the OS machine id could not be read (" + failure +
                      "), the fallback fingerprint has no network address, and the disk command did not answer in "
                      "time; the SDK reads again at the next call that needs the HWID";
        } else {
          // Only the processor is left of such a fingerprint: the same HWID
          // on every machine with it, for example in every container of one
          // host. Such an ID cannot hold a seat, so the client has none and
          // no request is sent (RequireHwid).
          unusable = "the OS machine id could not be read (" + failure +
                     ") and the fallback fingerprint has no network address and no disk serial, so it would be the "
                     "same on every machine with this processor";
          source = "unavailable";
        }
      } else {
        hwid = HwidFromMachineId(appId_, "legacy:" + LegacyFingerprint(inputs));
        source = "legacy";
        // Only a word of the list is ever reported.
        reason = IsWordOf(HwidFallbackReasons(), read.code) ? read.code : std::string("error");
        address = IsMissingMacAddress(inputs.mac) ? "none" : "found";
        // The fallback is a different identity for the same machine: say so.
        line = "AuthForge: could not read the OS machine id (" + failure +
               "); using the legacy fingerprint as the HWID\n";
      }
    }
    const std::string &why = undecided.empty() ? unusable : undecided;
    if (!why.empty() && (undecided.empty() || !hwidNotSettledWarned_)) {
      line = "AuthForge: this machine has no usable device ID (" + why + "); set hwidOverride. See " +
             kHwidOverrideDocsUrl + "\n";
    }
    if (!undecided.empty()) {
      hwidNotSettledWarned_ = true;
      if (notSettled != nullptr) {
        *notSettled = undecided;
      }
      hwidUndecidedWhy_.swap(undecided);
      hwidUndecidedReads_.fetch_add(1, std::memory_order_release);
    } else {
      hwid_.swap(hwid);
      hwidUnusable_.swap(unusable);
      hwidSource_.swap(source);
      hwidRead_.swap(readWord);
      hwidFallbackReason_.swap(reason);
      hwidFallbackAddress_.swap(address);
      hwidSettled_.store(true, std::memory_order_release);
      settled = true;
    }
  }
  WriteHwidLine(line);
  return settled;
}

const std::string &AuthForgeClient::GetHwid() const noexcept {
  try {
    if (hwidSettled_.load(std::memory_order_acquire) || SettleHwid()) {
      return hwid_;
    }
  } catch (...) {
    // Nothing was decided; the next call tries again.
  }
  return UndecidedHwid();
}

const std::string &AuthForgeClient::GetHwidSource() const noexcept {
  try {
    if (hwidSettled_.load(std::memory_order_acquire) || SettleHwid()) {
      return hwidSource_;
    }
  } catch (...) {
    // Nothing was decided; the next call tries again.
  }
  return UndecidedHwidSource();
}

const std::string &AuthForgeClient::HwidOrEmpty(std::string *notSettled) const {
  if (hwidSettled_.load(std::memory_order_acquire) || SettleHwid(notSettled)) {
    return hwid_;
  }
  return UndecidedHwid();
}

const std::vector<std::string> &AuthForgeClient::HwidReportWords(const std::string &list) {
  if (list == "sources") {
    return HwidSources();
  }
  if (list == "reads") {
    return HwidReads();
  }
  if (list == "fallbackReasons") {
    return HwidFallbackReasons();
  }
  if (list == "fallbackAddresses") {
    return HwidFallbackAddresses();
  }
  throw std::invalid_argument("unknown HWID report list: " + list);
}

std::vector<std::pair<std::string, std::string>> AuthForgeClient::HwidReportFields(
    const std::string &source, const std::string &read, const std::string &reason, const std::string &address) {
  const auto word = [](const std::vector<std::string> &list, const std::string &value, const char *name) {
    if (!IsWordOf(list, value)) {
      throw std::invalid_argument(std::string(name) + " is not a word of the HWID report");
    }
    return value;
  };
  std::vector<std::pair<std::string, std::string>> fields;
  fields.emplace_back("hwidSource", word(HwidSources(), source, "source"));
  if (source == "machine-id") {
    fields.emplace_back("hwidRead", word(HwidReads(), read, "read"));
  } else if (source == "legacy") {
    fields.emplace_back("hwidFallbackReason", word(HwidFallbackReasons(), reason, "reason"));
    fields.emplace_back("hwidFallbackAddress", word(HwidFallbackAddresses(), address, "address"));
  }
  return fields;
}

std::vector<std::pair<std::string, std::string>> AuthForgeClient::HwidReport() const {
  // A client without a usable device ID reports nothing: it sends nothing.
  RequireHwid();
  return HwidReportFields(hwidSource_, hwidRead_, hwidFallbackReason_, hwidFallbackAddress_);
}

const std::string &AuthForgeClient::RequireHwid() const {
  std::string notSettled;
  if (!hwidSettled_.load(std::memory_order_acquire) && !SettleHwid(&notSettled)) {
    throw HwidOverrideRequired(notSettled);
  }
  if (!hwidUnusable_.empty()) {
    throw HwidOverrideRequired(hwidUnusable_);
  }
  return hwid_;
}

AuthForgeError AuthForgeClient::HwidOverrideRequired(const std::string &why) {
  return AuthForgeError(kHwidOverrideRequiredCode,
                        std::string(kHwidOverrideRequiredCode) + ": this machine has no usable device ID: " + why +
                            ". Set hwidOverride to an identifier you control. See " + kHwidOverrideDocsUrl);
}

AuthForgeClient::LegacyInputs AuthForgeClient::ReadLegacyInputs() const {
  const HwidTestHooks &hooks = HwidHooks();
  LegacyInputs inputs;
  inputs.mac = hooks.macAddress ? hooks.macAddress() : SafeMacAddress();
  inputs.cpu = SafeCpuInfo();
  if (hooks.diskSerial) {
    inputs.disk = hooks.diskSerial();
    inputs.diskTimedOut = hooks.diskTimedOut && hooks.diskTimedOut();
  } else {
    inputs.disk = SafeDiskSerial(&inputs.diskTimedOut);
  }
  return inputs;
}

std::string AuthForgeClient::LegacyFingerprint(const LegacyInputs &inputs) {
  return Sha256Hex("mac:" + inputs.mac + "|cpu:" + inputs.cpu + "|disk:" + inputs.disk);
}

bool AuthForgeClient::IsMissingMacAddress(const std::string &mac) {
  return mac == "mac-unavailable" || mac.find_first_not_of('0') == std::string::npos;
}

bool AuthForgeClient::IsMissingDiskInput(const std::string &disk) {
  return disk == "empty" || disk == "unavailable" || disk == "disk-unavailable";
}

bool AuthForgeClient::IsUsableFallback(const std::string &mac, const std::string &disk) {
  return !(IsMissingMacAddress(mac) && IsMissingDiskInput(disk));
}

std::string AuthForgeClient::FirstLinkAddress(const std::vector<LinkAddress> &addresses) {
  for (const LinkAddress &address : addresses) {
    if (address.loopback || address.bytes.empty()) {
      continue;
    }
    std::ostringstream oss;
    for (const unsigned char byte : address.bytes) {
      oss << std::hex << std::nouppercase;
      oss.width(2);
      oss.fill('0');
      oss << static_cast<int>(byte);
    }
    return oss.str();
  }
  return "mac-unavailable";
}

std::string AuthForgeClient::LinuxMacAddressIn(const std::filesystem::path &netPath) {
  namespace fs = std::filesystem;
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
    mac = ToLower(Trim(mac));
    mac.erase(std::remove(mac.begin(), mac.end(), ':'), mac.end());
    if (!mac.empty() && mac != "000000000000") {
      return mac;
    }
  }
  return "mac-unavailable";
}

std::string AuthForgeClient::LinuxCpuInfo(const std::string &cpuinfo) {
  std::istringstream lines(cpuinfo);
  std::string line;
  while (std::getline(lines, line)) {
    if (line.rfind("model name", 0) == 0 || line.rfind("Hardware", 0) == 0 || line.rfind("Processor", 0) == 0) {
      const std::size_t pos = line.find(':');
      if (pos != std::string::npos) {
        return Trim(line.substr(pos + 1));
      }
    }
  }
  const std::string compact = JoinAndCompactWhitespace(cpuinfo);
  return compact.empty() ? "cpu-unavailable" : compact.substr(0, std::min<std::size_t>(compact.size(), 256));
}

std::string AuthForgeClient::WindowsCpuInfo(const std::array<int, 4> &cpuid0, unsigned long processorType) {
  char vendor[13] = {};
  std::memcpy(vendor + 0, &cpuid0[1], 4);
  std::memcpy(vendor + 4, &cpuid0[3], 4);
  std::memcpy(vendor + 8, &cpuid0[2], 4);
  std::ostringstream oss;
  oss << vendor << "-" << processorType;
  return oss.str();
}

std::string AuthForgeClient::SafeMacAddress() const {
  try {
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
    std::vector<LinkAddress> list;
    for (IP_ADAPTER_ADDRESSES *entry = addresses; entry != nullptr; entry = entry->Next) {
      LinkAddress address;
      address.bytes.assign(entry->PhysicalAddress, entry->PhysicalAddress + entry->PhysicalAddressLength);
      list.push_back(std::move(address));
    }
    return FirstLinkAddress(list);
#elif defined(__linux__)
    return LinuxMacAddressIn("/sys/class/net");
#elif defined(__APPLE__)
    struct ifaddrs *ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0 || ifaddr == nullptr) {
      return "mac-unavailable";
    }

    std::vector<LinkAddress> list;
    for (struct ifaddrs *ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
      if (ifa->ifa_addr == nullptr || ifa->ifa_addr->sa_family != AF_LINK) {
        continue;
      }
      auto *sdl = reinterpret_cast<sockaddr_dl *>(ifa->ifa_addr);
      const unsigned char *base = reinterpret_cast<const unsigned char *>(LLADDR(sdl));
      LinkAddress address;
      address.loopback = (ifa->ifa_flags & IFF_LOOPBACK) != 0;
      if (sdl->sdl_alen > 0) {
        address.bytes.assign(base, base + sdl->sdl_alen);
      }
      list.push_back(std::move(address));
    }
    freeifaddrs(ifaddr);
    return FirstLinkAddress(list);
#else
    return "mac-unavailable";
#endif
  } catch (...) {
    return "mac-unavailable";
  }
}

std::string AuthForgeClient::SafeCpuInfo() const {
  try {
#ifdef _WIN32
    SYSTEM_INFO sysInfo;
    GetSystemInfo(&sysInfo);
#if defined(_M_IX86) || defined(_M_X64)
    int cpuInfo[4] = {0, 0, 0, 0};
    __cpuid(cpuInfo, 0);
    return WindowsCpuInfo({cpuInfo[0], cpuInfo[1], cpuInfo[2], cpuInfo[3]},
                          static_cast<unsigned long>(sysInfo.dwProcessorType));
#else
    // __cpuid exists only on x86 and x64 (Windows on ARM64 has no vendor id).
    std::ostringstream oss;
    oss << "unknown"
        << "-" << static_cast<unsigned long>(sysInfo.dwProcessorType);
    return oss.str();
#endif
#elif defined(__linux__)
    std::ifstream cpuFile("/proc/cpuinfo");
    if (!cpuFile.is_open()) {
      return "cpu-unavailable";
    }
    std::ostringstream all;
    all << cpuFile.rdbuf();
    return LinuxCpuInfo(all.str());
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
  } catch (...) {
    return "cpu-unavailable";
  }
}

std::string AuthForgeClient::SafeDiskSerial(bool *timedOut) const {
  bool ranOutOfTime = false;
  const auto done = [&ranOutOfTime, timedOut](std::string value) {
    if (timedOut != nullptr) {
      *timedOut = ranOutOfTime;
    }
    return value;
  };
  try {
    // 2.0.1 ran these through the shell, which found them on PATH; they run
    // directly now, from where the shell found them, with the same arguments.
#ifdef _WIN32
    std::wstring system(MAX_PATH, L'\0');
    const UINT length = GetSystemDirectoryW(system.data(), static_cast<UINT>(system.size()));
    if (length == 0 || length >= system.size()) {
      return done("unavailable");
    }
    system.resize(length);
    // WMIC is no longer installed by default on current Windows 11 builds;
    // the value is then "unavailable", as it was in 2.0.1.
    return done(RunLegacyCommand(WideToUtf8(system) + "\\wbem\\WMIC.exe", {"diskdrive", "get", "serialnumber"},
                                 std::chrono::seconds(10), &ranOutOfTime));
#elif defined(__linux__)
    for (const char *path : {"/usr/bin/lsblk", "/bin/lsblk", "/usr/sbin/lsblk", "/sbin/lsblk"}) {
      if (access(path, X_OK) == 0) {
        return done(RunLegacyCommand(path, {"-ndo", "SERIAL"}, std::chrono::seconds(10), &ranOutOfTime));
      }
    }
    return done("unavailable");
#elif defined(__APPLE__)
    // The same command as before, read in another way: the data volume's
    // UUID from the whole report, not the report's first 256 characters.
    return done(RunMacosStorageReport("/usr/sbin/system_profiler", {"SPStorageDataType"}, std::chrono::seconds(10),
                                      &ranOutOfTime));
#else
    return done("disk-unavailable");
#endif
  } catch (...) {
    ranOutOfTime = false;
    return done("disk-unavailable");
  }
}

std::string AuthForgeClient::RunLegacyCommand(const std::string &program, const std::vector<std::string> &args,
                                              std::chrono::milliseconds limit, bool *timedOut) {
  if (timedOut != nullptr) {
    *timedOut = false;
  }
#if defined(_WIN32) || defined(__linux__) || defined(__APPLE__)
  const ProcessRun run = RunProcess(program, args, limit);
  if (run.timedOut) {
    if (timedOut != nullptr) {
      *timedOut = true;
    }
    return "unavailable";
  }
  return LegacyCommandOutput(run.output, run.started, run.exitedZero);
#else
  (void)program;
  (void)args;
  (void)limit;
  return "unavailable";
#endif
}

std::string AuthForgeClient::RunMacosStorageReport(const std::string &program, const std::vector<std::string> &args,
                                                   std::chrono::milliseconds limit, bool *timedOut) {
  if (timedOut != nullptr) {
    *timedOut = false;
  }
#if defined(_WIN32) || defined(__linux__) || defined(__APPLE__)
  const ProcessRun run = RunProcess(program, args, limit);
  if (run.timedOut && timedOut != nullptr) {
    *timedOut = true;
  }
  if (run.timedOut || !run.started || (!run.exitedZero && run.output.empty())) {
    return "unavailable";
  }
  return MacosDiskInput(run.output);
#else
  (void)program;
  (void)args;
  (void)limit;
  return "unavailable";
#endif
}

std::string AuthForgeClient::MacosDiskInput(const std::string &report) {
  const auto isSpace = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
  const auto isHex = [](char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
  };
  std::vector<std::string> lines;
  for (std::size_t start = 0; start <= report.size();) {
    std::size_t end = report.find('\n', start);
    if (end == std::string::npos) {
      end = report.size();
    }
    std::size_t first = start;
    std::size_t last = end;
    while (first < last && isSpace(report[first])) {
      ++first;
    }
    while (last > first && isSpace(report[last - 1])) {
      --last;
    }
    lines.emplace_back(report, first, last - first);
    start = end + 1;
  }
  // The first token of the shape 8-4-4-4-12 hex digits, anywhere in a line.
  const auto uuidIn = [&isHex](const std::string &line) -> std::optional<std::string> {
    constexpr std::size_t kLength = 36;
    for (std::size_t at = 0; at + kLength <= line.size(); ++at) {
      bool match = true;
      for (std::size_t i = 0; i < kLength && match; ++i) {
        const char c = line[at + i];
        match = (i == 8 || i == 13 || i == 18 || i == 23) ? c == '-' : isHex(c);
      }
      if (match) {
        std::string token = line.substr(at, kLength);
        for (char &c : token) {
          if (c >= 'A' && c <= 'F') {
            c = static_cast<char>(c - 'A' + 'a');
          }
        }
        return token;
      }
    }
    return std::nullopt;
  };
  // The UUID of the volume mounted at `mountPoint`: of the first line that
  // ends with ": " + mountPoint, the value is what stands after the label,
  // whatever the label is; the volume's other lines follow it up to the
  // blank line that ends them.
  const auto volumeUuid = [&lines, &uuidIn](const std::string &mountPoint) -> std::optional<std::string> {
    const std::string tail = ": " + mountPoint;
    for (std::size_t at = 0; at < lines.size(); ++at) {
      const std::string &line = lines[at];
      if (line.size() < tail.size() || line.compare(line.size() - tail.size(), tail.size(), tail) != 0) {
        continue;
      }
      for (std::size_t i = at + 1; i < lines.size() && !lines[i].empty(); ++i) {
        if (std::optional<std::string> token = uuidIn(lines[i])) {
          return token;
        }
      }
      return std::nullopt;
    }
    return std::nullopt;
  };
  if (std::optional<std::string> data = volumeUuid("/System/Volumes/Data")) {
    return *data;
  }
  if (std::optional<std::string> root = volumeUuid("/")) {
    return *root;
  }
  return "empty";
}

std::string AuthForgeClient::LegacyCommandOutput(const std::string &raw, bool started, bool exitedZero) {
  if (!started) {
    return "unavailable";
  }
#ifdef _WIN32
  // _popen opened the pipe in text mode: CR LF became LF and Ctrl+Z ended
  // the stream.
  std::string stream;
  stream.reserve(raw.size());
  for (std::size_t i = 0; i < raw.size(); ++i) {
    if (raw[i] == '\x1A') {
      break;
    }
    if (raw[i] == '\r' && i + 1 < raw.size() && raw[i + 1] == '\n') {
      continue;
    }
    stream.push_back(raw[i]);
  }
#else
  const std::string &stream = raw;
#endif
  // fgets into a 256-byte buffer returned pieces of at most 255 bytes, each
  // ending after a LF, and `output += buffer.data()` kept each piece up to
  // its first NUL.
  std::string output;
  std::size_t pos = 0;
  while (pos < stream.size()) {
    std::size_t end = pos;
    while (end < stream.size() && end - pos < 255) {
      if (stream[end++] == '\n') {
        break;
      }
    }
    const std::size_t nul = stream.find('\0', pos);
    output.append(stream, pos, (nul < end ? nul : end) - pos);
    pos = end;
  }
  if (!exitedZero && output.empty()) {
    return "unavailable";
  }

  const std::string compact = JoinAndCompactWhitespace(output);
  if (compact.empty()) {
    return "empty";
  }
  return compact.substr(0, std::min<std::size_t>(compact.size(), 256));
}

bool AuthForgeClient::ExtractJsonValue(const std::string &json, const std::string &key, JsonValue &outValue) {
  outValue = JsonValue{};
  const std::string needle = "\"" + key + "\"";
  std::size_t keyPos = json.find(needle);
  if (keyPos == std::string::npos) {
    return false;
  }

  std::size_t pos = json.find(':', keyPos + needle.size());
  if (pos == std::string::npos) {
    return false;
  }
  ++pos;
  while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos])) != 0) {
    ++pos;
  }
  if (pos >= json.size()) {
    return false;
  }

  outValue.exists = true;
  if (json[pos] == '"') {
    ++pos;
    std::string raw;
    bool escaping = false;
    for (; pos < json.size(); ++pos) {
      const char c = json[pos];
      if (escaping) {
        raw.push_back(c);
        escaping = false;
        continue;
      }
      if (c == '\\') {
        escaping = true;
        raw.push_back(c);
        continue;
      }
      if (c == '"') {
        break;
      }
      raw.push_back(c);
    }
    bool ok = true;
    outValue.isString = true;
    outValue.value = UnescapeJsonString(raw, ok);
    if (!ok) {
      outValue.value.clear();
    }
    return true;
  }

  std::size_t end = pos;
  while (end < json.size() && json[end] != ',' && json[end] != '}') {
    ++end;
  }
  outValue.isString = false;
  outValue.value = Trim(json.substr(pos, end - pos));
  return true;
}

std::optional<std::string> AuthForgeClient::ExtractJsonString(const std::string &json, const std::string &key) {
  JsonValue value;
  if (!ExtractJsonValue(json, key, value) || !value.exists) {
    return std::nullopt;
  }
  if (value.isString) {
    return value.value;
  }
  return Trim(value.value);
}

std::string AuthForgeClient::BuildJsonBody(const std::vector<std::pair<std::string, std::string>> &pairs) {
  std::ostringstream oss;
  oss << "{";
  bool first = true;
  for (const auto &item : pairs) {
    if (!first) {
      oss << ",";
    }
    first = false;
    oss << "\"" << EscapeJsonString(item.first) << "\":\"" << EscapeJsonString(item.second) << "\"";
  }
  oss << "}";
  return oss.str();
}

std::string AuthForgeClient::EscapeJsonString(const std::string &value) {
  std::ostringstream oss;
  for (unsigned char ch : value) {
    switch (ch) {
    case '\\':
      oss << "\\\\";
      break;
    case '"':
      oss << "\\\"";
      break;
    case '\b':
      oss << "\\b";
      break;
    case '\f':
      oss << "\\f";
      break;
    case '\n':
      oss << "\\n";
      break;
    case '\r':
      oss << "\\r";
      break;
    case '\t':
      oss << "\\t";
      break;
    default:
      if (ch < 0x20U) {
        oss << "\\u00";
        oss << "0123456789abcdef"[(ch >> 4) & 0x0F];
        oss << "0123456789abcdef"[ch & 0x0F];
      } else {
        oss << static_cast<char>(ch);
      }
      break;
    }
  }
  return oss.str();
}

std::string AuthForgeClient::UnescapeJsonString(const std::string &value, bool &ok) {
  ok = true;
  std::string out;
  out.reserve(value.size());
  for (std::size_t i = 0; i < value.size(); ++i) {
    const char c = value[i];
    if (c != '\\') {
      out.push_back(c);
      continue;
    }
    if (i + 1 >= value.size()) {
      ok = false;
      return "";
    }
    const char esc = value[++i];
    switch (esc) {
    case '"':
      out.push_back('"');
      break;
    case '\\':
      out.push_back('\\');
      break;
    case '/':
      out.push_back('/');
      break;
    case 'b':
      out.push_back('\b');
      break;
    case 'f':
      out.push_back('\f');
      break;
    case 'n':
      out.push_back('\n');
      break;
    case 'r':
      out.push_back('\r');
      break;
    case 't':
      out.push_back('\t');
      break;
    case 'u':
      if (i + 4 >= value.size()) {
        ok = false;
        return "";
      }
      i += 4;
      out.push_back('?');
      break;
    default:
      ok = false;
      return "";
    }
  }
  return out;
}

std::string AuthForgeClient::Trim(const std::string &value) {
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

std::string AuthForgeClient::ToLower(std::string value) {
  std::transform(value.begin(), value.end(), value.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return value;
}

std::string AuthForgeClient::GenerateNonceHex32() {
  std::array<unsigned char, 16> nonce{};
  randombytes_buf(nonce.data(), nonce.size());
  std::vector<unsigned char> bytes(nonce.begin(), nonce.end());
  return BytesToHexLower(bytes);
}

std::vector<unsigned char> AuthForgeClient::Sha256Bytes(const std::string &input) {
  std::vector<unsigned char> digest(SHA256_DIGEST_LENGTH);
  SHA256(reinterpret_cast<const unsigned char *>(input.data()), input.size(), digest.data());
  return digest;
}

std::string AuthForgeClient::Sha256Hex(const std::string &input) {
  std::vector<unsigned char> digest(SHA256_DIGEST_LENGTH);
  SHA256(reinterpret_cast<const unsigned char *>(input.data()), input.size(), digest.data());
  return BytesToHexLower(digest);
}

std::string AuthForgeClient::BytesToHexLower(const std::vector<unsigned char> &bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (unsigned char b : bytes) {
    out.push_back(kHex[(b >> 4) & 0x0F]);
    out.push_back(kHex[b & 0x0F]);
  }
  return out;
}

std::vector<unsigned char> AuthForgeClient::DecodeBase64Any(const std::string &value) {
  try {
    return DecodeBase64WithAlphabet(value, false);
  } catch (...) {
    return DecodeBase64WithAlphabet(value, true);
  }
}

std::vector<unsigned char> AuthForgeClient::DecodeBase64WithAlphabet(const std::string &value, bool urlSafe) {
  std::string in = value;
  in.erase(std::remove_if(in.begin(), in.end(), [](unsigned char c) { return std::isspace(c) != 0; }), in.end());
  in = AddBase64Padding(in);
  if (in.empty() || (in.size() % 4) != 0) {
    throw std::runtime_error("invalid_base64");
  }

  auto decodeChar = [urlSafe](char c) -> int {
    if (c >= 'A' && c <= 'Z') {
      return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
      return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
      return c - '0' + 52;
    }
    if (urlSafe) {
      if (c == '-') {
        return 62;
      }
      if (c == '_') {
        return 63;
      }
    } else {
      if (c == '+') {
        return 62;
      }
      if (c == '/') {
        return 63;
      }
    }
    return -1;
  };

  std::vector<unsigned char> out;
  out.reserve((in.size() / 4) * 3);
  for (std::size_t i = 0; i < in.size(); i += 4) {
    const char c0 = in[i + 0];
    const char c1 = in[i + 1];
    const char c2 = in[i + 2];
    const char c3 = in[i + 3];
    const int v0 = decodeChar(c0);
    const int v1 = decodeChar(c1);
    const int v2 = (c2 == '=') ? -2 : decodeChar(c2);
    const int v3 = (c3 == '=') ? -2 : decodeChar(c3);

    if (v0 < 0 || v1 < 0 || v2 == -1 || v3 == -1) {
      throw std::runtime_error("invalid_base64");
    }

    const unsigned int triple =
        (static_cast<unsigned int>(v0) << 18) |
        (static_cast<unsigned int>(v1) << 12) |
        (static_cast<unsigned int>((v2 >= 0 ? v2 : 0)) << 6) |
        static_cast<unsigned int>((v3 >= 0 ? v3 : 0));

    out.push_back(static_cast<unsigned char>((triple >> 16) & 0xFF));
    if (v2 >= 0) {
      out.push_back(static_cast<unsigned char>((triple >> 8) & 0xFF));
    }
    if (v3 >= 0) {
      out.push_back(static_cast<unsigned char>(triple & 0xFF));
    }
  }
  return out;
}

std::string AuthForgeClient::AddBase64Padding(const std::string &value) {
  const std::size_t remainder = value.size() % 4;
  if (remainder == 0) {
    return value;
  }
  return value + std::string(4 - remainder, '=');
}

bool AuthForgeClient::IsSuccessStatus(const JsonValue &status) {
  if (!status.exists) {
    return false;
  }
  if (!status.isString) {
    const std::string token = ToLower(Trim(status.value));
    if (token == "true") {
      return true;
    }
    if (token == "false" || token == "null") {
      return false;
    }
    return token == "ok" || token == "success" || token == "valid" || token == "1" || token == "true";
  }
  const std::string token = ToLower(Trim(status.value));
  return token == "ok" || token == "success" || token == "valid" || token == "true" || token == "1";
}

std::optional<std::string> AuthForgeClient::DecodeSessionTokenBody(const std::string &sessionToken) {
  const std::size_t dot = sessionToken.find('.');
  if (dot == std::string::npos) {
    return std::nullopt;
  }
  const std::string payloadPart = sessionToken.substr(0, dot);
  if (payloadPart.empty()) {
    return std::nullopt;
  }

  std::vector<unsigned char> decoded;
  try {
    decoded = DecodeBase64WithAlphabet(payloadPart, true);
  } catch (...) {
    return std::nullopt;
  }

  return std::string(decoded.begin(), decoded.end());
}

std::optional<long long> AuthForgeClient::ExtractExpiresInFromSessionToken(const std::string &sessionToken) {
  const auto body = DecodeSessionTokenBody(sessionToken);
  if (!body.has_value()) {
    return std::nullopt;
  }
  // The token's own `exp` claim, not the first text in it that reads "exp":
  // the claims also hold the license key and the device ID.
  return TopLevelInt(*body, "exp");
}

void AuthForgeClient::VerifySignature(
    const std::string &rawPayloadB64,
    const std::string &signature) const {
  const std::vector<unsigned char> signatureBytes = DecodeBase64Any(signature);
  if (signatureBytes.size() != crypto_sign_BYTES) {
    throw AuthForgeError("signature_mismatch");
  }
  // Walk the trust list and accept on first match. This is what gives us a
  // hitless rotation window: while the server has a new key in production,
  // clients pinned to the previous key continue to verify against it, and
  // any client that picked up the new key verifies successfully too.
  for (const auto &keyBytes : verifyPublicKeysBytes_) {
    if (crypto_sign_verify_detached(
            signatureBytes.data(),
            reinterpret_cast<const unsigned char *>(rawPayloadB64.data()),
            static_cast<unsigned long long>(rawPayloadB64.size()),
            keyBytes.data()) == 0) {
      return;
    }
  }
  throw AuthForgeError("signature_mismatch");
}

} // namespace authforge
