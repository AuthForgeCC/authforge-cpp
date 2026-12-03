// Writes bytes to stdout and exits with a given status. hwid_vectors_test
// runs it through the SDK's legacy command runner and through the shell-based
// runner 2.0.1 used, and checks that both derive the same value.
//
// usage: legacy_command_helper <hex bytes, or - for none> [exit status] [repeat] [sleep seconds]
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

int main(int argc, char **argv) {
#ifdef _WIN32
  _setmode(_fileno(stdout), _O_BINARY);
#endif
  const std::string hex = argc > 1 ? argv[1] : "-";
  std::string bytes;
  if (hex != "-") {
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
      bytes.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
  }
  const int status = argc > 2 ? std::atoi(argv[2]) : 0;
  const long repeat = argc > 3 ? std::atol(argv[3]) : 1;
  const int sleepSeconds = argc > 4 ? std::atoi(argv[4]) : 0;
  for (long i = 0; i < repeat; ++i) {
    std::fwrite(bytes.data(), 1, bytes.size(), stdout);
  }
  std::fflush(stdout);
  if (sleepSeconds > 0) {
    std::this_thread::sleep_for(std::chrono::seconds(sleepSeconds));
  }
  return status;
}
