// SDK identification header test.
//
// The fake transport the other tests install replaces the HTTP layer, so it
// never sees request headers. This test keeps the real libcurl transport and
// points the client at a small HTTP server on 127.0.0.1, then checks that
// every endpoint the SDK calls carries
// `X-AuthForge-SDK: authforge-cpp/<version>`. Built with
// -DAUTHFORGE_BUILD_TESTS=ON and run through ctest.
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "authforge_sdk.h"

#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <functional>
#include <memory>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace authforge {

// Befriended by AuthForgeClient (see authforge_sdk.h). tests/heartbeat_test.cpp
// defines its own copy; the two are never linked into the same executable.
struct HeartbeatTestAccess {
  static void SeedSession(AuthForgeClient &client, const std::string &sessionToken, long long expiresIn) {
    std::lock_guard<std::mutex> guard(client.lock_);
    ++client.sessionGeneration_;
    client.authenticated_ = true;
    client.sessionKind_ = SessionKind::Online;
    client.sessionToken_ = sessionToken;
    client.sessionExpiresIn_ = expiresIn;
  }
  static bool Tick(AuthForgeClient &client) { return client.HeartbeatTick(); }
  // Below the constructor's 10 s minimum, so a test does not wait for the
  // first background check. Set before the thread starts.
  static void SetInterval(AuthForgeClient &client, int seconds) { client.heartbeatInterval_ = seconds; }
  static void StartHeartbeat(AuthForgeClient &client) { client.StartHeartbeatOnce(); }
};

} // namespace authforge

namespace {

using authforge::AuthForgeClient;
using authforge::AuthForgeError;
using Access = authforge::HeartbeatTestAccess;

int g_failures = 0;

void Check(bool condition, const std::string &message) {
  if (!condition) {
    ++g_failures;
    std::cerr << "FAIL: " << message << "\n";
  }
}

#ifdef _WIN32
using SocketHandle = SOCKET;
const SocketHandle kNoSocket = INVALID_SOCKET;
void CloseSocket(SocketHandle handle) { closesocket(handle); }
#else
using SocketHandle = int;
const SocketHandle kNoSocket = -1;
void CloseSocket(SocketHandle handle) { close(handle); }
#endif

class Socket {
public:
  explicit Socket(SocketHandle handle = kNoSocket) : handle_(handle) {}
  ~Socket() {
    if (handle_ != kNoSocket) {
      CloseSocket(handle_);
    }
  }
  Socket(const Socket &) = delete;
  Socket &operator=(const Socket &) = delete;
  Socket(Socket &&other) noexcept : handle_(other.handle_) { other.handle_ = kNoSocket; }
  Socket &operator=(Socket &&other) noexcept {
    if (this != &other) {
      if (handle_ != kNoSocket) {
        CloseSocket(handle_);
      }
      handle_ = other.handle_;
      other.handle_ = kNoSocket;
    }
    return *this;
  }

  bool Valid() const { return handle_ != kNoSocket; }
  SocketHandle Get() const { return handle_; }

private:
  SocketHandle handle_;
};

bool WaitReadable(SocketHandle handle, long milliseconds) {
  fd_set readable;
  FD_ZERO(&readable);
  FD_SET(handle, &readable);
  timeval timeout{};
  timeout.tv_sec = milliseconds / 1000;
  timeout.tv_usec = (milliseconds % 1000) * 1000;
  // The first argument is ignored by Winsock.
  return select(static_cast<int>(handle) + 1, &readable, nullptr, nullptr, &timeout) > 0;
}

std::string LowerAscii(std::string value) {
  for (char &c : value) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return value;
}

constexpr std::size_t kMaxRequestBody = 64 * 1024;

std::size_t ContentLength(const std::string &head) {
  const std::string lowered = LowerAscii(head);
  const std::string name = "\r\ncontent-length:";
  std::size_t pos = lowered.find(name);
  if (pos == std::string::npos) {
    return 0;
  }
  pos += name.size();
  while (pos < lowered.size() && lowered[pos] == ' ') {
    ++pos;
  }
  std::size_t length = 0;
  while (pos < lowered.size() && lowered[pos] >= '0' && lowered[pos] <= '9' && length <= kMaxRequestBody) {
    length = length * 10 + static_cast<std::size_t>(lowered[pos] - '0');
    ++pos;
  }
  return length < kMaxRequestBody ? length : kMaxRequestBody;
}

// Answers every request on 127.0.0.1:<ephemeral port> with HTTP 200 and the
// configured JSON body, and keeps the raw text of each request. Other modes:
// Hang reads the request and never answers (until the client hangs up), Drop
// reads it and closes without answering, Big answers with a JSON body padded
// to the given size, with or without Content-Length.
class LoopbackServer {
public:
  enum class Mode { Answer, Hang, Drop, Big };

  LoopbackServer() {
#ifdef _WIN32
    WSADATA data;
    winsockReady_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
    if (!winsockReady_) {
      return;
    }
#endif
    Socket listener(socket(AF_INET, SOCK_STREAM, 0));
    if (!listener.Valid()) {
      return;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (bind(listener.Get(), reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0 ||
        listen(listener.Get(), 8) != 0) {
      return;
    }
    sockaddr_in bound{};
    socklen_t boundSize = sizeof(bound);
    if (getsockname(listener.Get(), reinterpret_cast<sockaddr *>(&bound), &boundSize) != 0) {
      return;
    }
    port_ = ntohs(bound.sin_port);
    listener_ = std::move(listener);
    thread_ = std::thread([this]() { Serve(); });
  }

  ~LoopbackServer() {
    stop_ = true;
    if (thread_.joinable()) {
      thread_.join();
    }
    listener_ = Socket();
#ifdef _WIN32
    if (winsockReady_) {
      WSACleanup();
    }
#endif
  }

  LoopbackServer(const LoopbackServer &) = delete;
  LoopbackServer &operator=(const LoopbackServer &) = delete;

  bool Ready() const { return port_ != 0; }
  std::string BaseUrl() const { return "http://127.0.0.1:" + std::to_string(port_); }

  void Reply(const std::string &body) {
    std::lock_guard<std::mutex> guard(mutex_);
    mode_ = Mode::Answer;
    body_ = body;
  }

  void SetMode(Mode mode, std::size_t bigSize = 0, bool bigWithLength = true) {
    std::lock_guard<std::mutex> guard(mutex_);
    mode_ = mode;
    bigSize_ = bigSize;
    bigWithLength_ = bigWithLength;
  }

  std::vector<std::string> Requests() {
    std::lock_guard<std::mutex> guard(mutex_);
    return requests_;
  }

private:
  void Serve() {
    while (!stop_) {
      if (!WaitReadable(listener_.Get(), 100)) {
        continue;
      }
      Socket connection(accept(listener_.Get(), nullptr, nullptr));
      if (connection.Valid()) {
        Handle(connection);
      }
    }
  }

  void Handle(const Socket &connection) {
    std::string request;
    std::size_t headEnd = std::string::npos;
    std::size_t bodyLength = 0;
    std::array<char, 4096> buffer{};
    while (headEnd == std::string::npos || request.size() < headEnd + 4 + bodyLength) {
      if (request.size() > 2 * kMaxRequestBody || !WaitReadable(connection.Get(), 5000)) {
        break;
      }
      const auto received = recv(connection.Get(), buffer.data(), static_cast<int>(buffer.size()), 0);
      if (received <= 0) {
        break;
      }
      request.append(buffer.data(), static_cast<std::size_t>(received));
      if (headEnd == std::string::npos) {
        headEnd = request.find("\r\n\r\n");
        if (headEnd != std::string::npos) {
          bodyLength = ContentLength(request.substr(0, headEnd));
        }
      }
    }

    std::string body;
    Mode mode = Mode::Answer;
    std::size_t bigSize = 0;
    bool withLength = true;
    {
      std::lock_guard<std::mutex> guard(mutex_);
      requests_.push_back(request);
      body = body_;
      mode = mode_;
      bigSize = bigSize_;
      withLength = bigWithLength_;
    }
    if (mode == Mode::Drop) {
      return; // closed without an answer
    }
    if (mode == Mode::Hang) {
      std::array<char, 256> sink{};
      while (!stop_) {
        if (WaitReadable(connection.Get(), 100) &&
            recv(connection.Get(), sink.data(), static_cast<int>(sink.size()), 0) <= 0) {
          return; // the client hung up
        }
      }
      return;
    }
    if (mode == Mode::Big) {
      const std::string prefix = "{\"status\":\"failed\",\"error\":\"invalid_key\",\"pad\":\"";
      const std::size_t padding = bigSize > prefix.size() + 2 ? bigSize - prefix.size() - 2 : 0;
      body = prefix + std::string(padding, 'x') + "\"}";
    }
    std::string response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
    if (mode != Mode::Big || withLength) {
      response += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    response += "Connection: close\r\n\r\n" + body;
    std::size_t sent = 0;
    while (sent < response.size()) {
      const auto written =
          send(connection.Get(), response.data() + sent, static_cast<int>(response.size() - sent), 0);
      if (written <= 0) {
        break;
      }
      sent += static_cast<std::size_t>(written);
    }
  }

#ifdef _WIN32
  bool winsockReady_ = false;
#endif
  Socket listener_;
  unsigned short port_ = 0;
  std::atomic<bool> stop_{false};
  std::thread thread_;
  std::mutex mutex_;
  std::string body_ = "{\"status\":\"failed\",\"error\":\"invalid_key\"}";
  Mode mode_ = Mode::Answer;
  std::size_t bigSize_ = 0;
  bool bigWithLength_ = true;
  std::vector<std::string> requests_;
};

bool WaitUntil(const std::function<bool()> &condition, std::chrono::milliseconds limit) {
  const auto deadline = std::chrono::steady_clock::now() + limit;
  while (std::chrono::steady_clock::now() < deadline) {
    if (condition()) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  return condition();
}

long long MillisecondsSince(std::chrono::steady_clock::time_point start) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
}

// The destructor must not wait for a background check in flight: a
// transfer the server never answers (requestTimeout 10 s, then a retry) and
// the 2 s delay before the retry of one it dropped.
void TestDestructorDoesNotWait() {
  for (const auto mode : {LoopbackServer::Mode::Hang, LoopbackServer::Mode::Drop}) {
    const std::string label = mode == LoopbackServer::Mode::Hang ? "destructor during a hung check-in"
                                                                 : "destructor during the retry delay";
    LoopbackServer server;
    if (!server.Ready()) {
      Check(false, label + ": could not listen on 127.0.0.1");
      continue;
    }
    server.SetMode(mode);
    auto client = std::make_unique<AuthForgeClient>("app-header", "secret-header",
                                                    "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=",
                                                    authforge::OnlineHeartbeat::On, 10, server.BaseUrl(), nullptr, 10,
                                                    0, "hwid-header");
    Access::SeedSession(*client, "session.stop.token", static_cast<long long>(std::time(nullptr)) + 3600);
    Access::SetInterval(*client, 1);
    Access::StartHeartbeat(*client);
    Check(WaitUntil([&server]() { return !server.Requests().empty(); }, std::chrono::seconds(5)),
          label + ": the background check reached the server");
    // Into the transfer (Hang) or the retry delay (Drop).
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const auto start = std::chrono::steady_clock::now();
    client.reset();
    const long long took = MillisecondsSince(start);
    Check(took < (mode == LoopbackServer::Mode::Hang ? 3000 : 1000),
          label + ": returns at once (took " + std::to_string(took) + " ms)");
  }
}

// An answer larger than 1 MiB is not read: the request fails as a transport
// error and is not sent again (the server did answer).
void TestResponseCap() {
  struct Case {
    std::string label;
    std::size_t size;
    bool withLength;
    std::string expect;
  };
  const std::vector<Case> cases = {
      {"answer just under 1 MiB", 1024 * 1024 - 64, true, "login_failed:invalid_key"},
      {"answer over 1 MiB with Content-Length", 2 * 1024 * 1024, true, "login_failed:network_error"},
      {"answer over 1 MiB without Content-Length", 2 * 1024 * 1024, false, "login_failed:network_error"},
  };
  for (const Case &c : cases) {
    LoopbackServer server;
    if (!server.Ready()) {
      Check(false, c.label + ": could not listen on 127.0.0.1");
      continue;
    }
    server.SetMode(LoopbackServer::Mode::Big, c.size, c.withLength);
    std::vector<std::string> failures;
    std::string message;
    AuthForgeClient client("app-header", "secret-header", "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=",
                           authforge::OnlineHeartbeat::Off, 900, server.BaseUrl(),
                           [&failures, &message](const std::string &reason, const std::exception *exc) {
                             const auto *error = dynamic_cast<const AuthForgeError *>(exc);
                             failures.push_back(reason + ":" + (error != nullptr ? error->code() : std::string("?")));
                             message = exc != nullptr ? exc->what() : "";
                           },
                           10, 0, "hwid-header");
    Check(!client.Login("KEY-HEADER-0001"), c.label + ": login fails");
    Check(failures.size() == 1 && failures.back() == c.expect,
          c.label + ": " + c.expect + " (got " + (failures.empty() ? std::string("nothing") : failures.back()) + ")");
    Check(server.Requests().size() == 1, c.label + ": sent once (got " + std::to_string(server.Requests().size()) + ")");
    if (c.expect == "login_failed:network_error") {
      Check(message.find("larger than 1 MiB") != std::string::npos, c.label + ": says why (got " + message + ")");
    }
  }
}

std::vector<std::string> HeadLines(const std::string &request) {
  std::vector<std::string> lines;
  const std::size_t headEnd = request.find("\r\n\r\n");
  const std::string head = request.substr(0, headEnd);
  std::size_t start = 0;
  while (start <= head.size()) {
    std::size_t end = head.find("\r\n", start);
    if (end == std::string::npos) {
      end = head.size();
    }
    lines.push_back(head.substr(start, end - start));
    start = end + 2;
  }
  return lines;
}

int CountLine(const std::vector<std::string> &lines, const std::string &wanted) {
  int count = 0;
  for (const std::string &line : lines) {
    if (line == wanted) {
      ++count;
    }
  }
  return count;
}

int CountHeaderName(const std::vector<std::string> &lines, const std::string &name) {
  const std::string prefix = LowerAscii(name) + ":";
  int count = 0;
  for (const std::string &line : lines) {
    if (LowerAscii(line).rfind(prefix, 0) == 0) {
      ++count;
    }
  }
  return count;
}

// The request the server saw after `call` must be the only new one, target
// `path` and identify the SDK exactly once.
template <typename Call>
void ExpectIdentified(LoopbackServer &server, const std::string &path, Call call) {
  const std::size_t before = server.Requests().size();
  call();
  const std::vector<std::string> requests = server.Requests();
  Check(requests.size() == before + 1,
        path + ": exactly one request (got " + std::to_string(requests.size() - before) + ")");
  if (requests.size() <= before) {
    return;
  }
  const std::vector<std::string> lines = HeadLines(requests.back());
  const std::string requestLine = lines.empty() ? std::string() : lines.front();
  Check(requestLine.rfind("POST " + path + " ", 0) == 0, path + ": request line (got " + requestLine + ")");
  const std::string wanted = std::string("X-AuthForge-SDK: authforge-cpp/") + AUTHFORGE_SDK_VERSION;
  Check(CountLine(lines, wanted) == 1, path + ": carries \"" + wanted + "\"");
  Check(CountHeaderName(lines, "X-AuthForge-SDK") == 1, path + ": X-AuthForge-SDK sent once");
  Check(CountHeaderName(lines, "Content-Type") == 1 && CountLine(lines, "Content-Type: application/json") == 1,
        path + ": Content-Type still application/json");
}

void SetEnvironment(const char *name, const char *value) {
#ifdef _WIN32
  _putenv_s(name, value);
#else
  setenv(name, value, 1);
#endif
}

} // namespace

int main() {
#ifndef _WIN32
  // A peer that hangs up early must not kill the test with SIGPIPE.
  std::signal(SIGPIPE, SIG_IGN);
#endif
  // Keep libcurl from sending the loopback requests to a configured proxy.
  SetEnvironment("NO_PROXY", "127.0.0.1");
  SetEnvironment("no_proxy", "127.0.0.1");

  const std::string version = AUTHFORGE_SDK_VERSION;
  Check(!version.empty() && version.find_first_not_of("0123456789.") == std::string::npos,
        "AUTHFORGE_SDK_VERSION is a dotted number (got " + version + ")");

  LoopbackServer server;
  if (!server.Ready()) {
    std::cerr << "FAIL: could not listen on 127.0.0.1\n";
    return 1;
  }

  std::vector<std::string> failures;
  AuthForgeClient client(
      "app-header",
      "secret-header",
      "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=",
      authforge::OnlineHeartbeat::On,
      900,
      server.BaseUrl(),
      [&failures](const std::string &reason, const std::exception *exc) {
        const auto *error = dynamic_cast<const AuthForgeError *>(exc);
        failures.push_back(reason + ":" + (error != nullptr ? error->code() : std::string("?")));
      },
      10,
      0,
      "hwid-header");

  // Each call must reach the server and come back with the scripted answer,
  // which proves the request went through the real transport.
  server.Reply("{\"status\":\"failed\",\"error\":\"invalid_key\"}");
  ExpectIdentified(server, "/auth/validate", [&]() {
    const authforge::ValidateLicenseResult result = client.ValidateLicense("KEY-HEADER-0001");
    Check(!result.valid && result.errorCode == "invalid_key", "validate: server answer received (got " + result.errorCode + ")");
  });
  ExpectIdentified(server, "/auth/validate", [&]() {
    Check(!client.Login("KEY-HEADER-0001"), "login: rejected by the scripted answer");
    Check(failures.size() == 1 && failures.back() == "login_failed:invalid_key", "login: invalid_key reported");
  });

  server.Reply("{\"status\":\"failed\",\"error\":\"system_error\"}");
  ExpectIdentified(server, "/auth/heartbeat", [&]() {
    Access::SeedSession(client, "session.header.token", static_cast<long long>(std::time(nullptr)) + 3600);
    Check(Access::Tick(client), "heartbeat: transient answer keeps checking in");
    Check(failures.size() == 2 && failures.back() == "heartbeat_failed:system_error", "heartbeat: system_error reported");
    client.Logout();
  });

  server.Reply("{\"status\":\"ok\"}");
  ExpectIdentified(server, "/auth/selfban", [&]() {
    Check(client.SelfBan("KEY-HEADER-0001"), "selfban: accepted by the scripted answer");
  });

  server.Reply("{\"status\":\"failed\",\"error\":\"offline_activation_disabled\"}");
  ExpectIdentified(server, "/auth/offline/activate", [&]() {
    std::string code;
    try {
      client.ActivateOffline("KEY-HEADER-0001");
    } catch (const AuthForgeError &error) {
      code = error.code();
    }
    Check(code == "offline_activation_disabled", "offline activate: server answer received (got " + code + ")");
  });

  TestResponseCap();
  TestDestructorDoesNotWait();

  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "SDK identification header: all checks passed\n";
  return 0;
}
