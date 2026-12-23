cmake_minimum_required(VERSION 3.16)
project(AuthForgeCPPSDK VERSION 3.3.0 LANGUAGES CXX)

# authforge_sdk.h states the version as well, because the SDK is also used by
# copying the sources into a project. Refuse to configure when the two differ.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/authforge_sdk.h" AUTHFORGE_HEADER_VERSION_LINE
     REGEX "^#define AUTHFORGE_SDK_VERSION ")
if(NOT AUTHFORGE_HEADER_VERSION_LINE STREQUAL "#define AUTHFORGE_SDK_VERSION \"${PROJECT_VERSION}\"")
  message(FATAL_ERROR
    "AUTHFORGE_SDK_VERSION in authforge_sdk.h must be \"${PROJECT_VERSION}\" (found: ${AUTHFORGE_HEADER_VERSION_LINE})")
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(AUTHFORGE_BUILD_VECTOR_GENERATOR "Build the test vector generator" OFF)
option(AUTHFORGE_BUILD_TESTS "Build the offline license file and heartbeat tests (ctest)" OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

# libsodium through its CMake package (vcpkg installs unofficial-sodium), else
# pkg-config, else a search for the header and the library. The installed
# AuthForgeConfig.cmake finds it again the same way.
find_package(unofficial-sodium CONFIG QUIET)
if(TARGET unofficial-sodium::sodium)
  set(AUTHFORGE_SODIUM unofficial-sodium::sodium)
  set(AUTHFORGE_SODIUM_FROM config)
else()
  find_package(PkgConfig QUIET)
  if(PKG_CONFIG_FOUND)
    pkg_check_modules(SODIUM QUIET IMPORTED_TARGET libsodium)
  endif()
  if(TARGET PkgConfig::SODIUM)
    set(AUTHFORGE_SODIUM PkgConfig::SODIUM)
    set(AUTHFORGE_SODIUM_FROM pkg-config)
  else()
    find_path(SODIUM_INCLUDE_DIR sodium.h REQUIRED)
    find_library(SODIUM_LIBRARY NAMES sodium libsodium REQUIRED)
    add_library(authforge_sodium INTERFACE IMPORTED)
    set_target_properties(authforge_sodium PROPERTIES
      INTERFACE_INCLUDE_DIRECTORIES "${SODIUM_INCLUDE_DIR}"
      INTERFACE_LINK_LIBRARIES "${SODIUM_LIBRARY}")
    set(AUTHFORGE_SODIUM authforge_sodium)
    set(AUTHFORGE_SODIUM_FROM path)
  endif()
endif()
message(STATUS "AuthForge: libsodium from ${AUTHFORGE_SODIUM_FROM} (${AUTHFORGE_SODIUM})")

add_library(authforge_sdk authforge_sdk.cpp authforge_offline.cpp)
target_include_directories(authforge_sdk PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<INSTALL_INTERFACE:include>
)
target_link_libraries(authforge_sdk PUBLIC OpenSSL::Crypto CURL::libcurl Threads::Threads)
target_link_libraries(authforge_sdk PRIVATE ${AUTHFORGE_SODIUM})

if(WIN32)
  target_link_libraries(authforge_sdk PRIVATE iphlpapi ws2_32 advapi32)
endif()

install(
  TARGETS authforge_sdk
  EXPORT authforgeTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES authforge_sdk.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(
  EXPORT authforgeTargets
  FILE AuthForgeTargets.cmake
  NAMESPACE AuthForge::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/AuthForge
)

configure_package_config_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/AuthForgeConfig.cmake.in"
  "${CMAKE_CURRENT_BINARY_DIR}/AuthForgeConfig.cmake"
  INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/AuthForge"
)

install(
  FILES "${CMAKE_CURRENT_BINARY_DIR}/AuthForgeConfig.cmake"
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/AuthForge
)

if(AUTHFORGE_BUILD_VECTOR_GENERATOR)
  add_executable(generate_vectors generate_vectors.cpp)
  target_link_libraries(generate_vectors PRIVATE OpenSSL::Crypto)
endif()

if(AUTHFORGE_BUILD_TESTS)
  enable_testing()

  # Each test compiles the SDK sources it needs instead of linking the
  # library: several include authforge_offline.cpp directly (to reach the
  # private JSON reader for their fixture) and would define it twice.
  function(authforge_add_test_executable name)
    add_executable(${name} ${ARGN})
    target_include_directories(${name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(${name} PRIVATE OpenSSL::Crypto CURL::libcurl Threads::Threads ${AUTHFORGE_SODIUM})
    if(WIN32)
      target_link_libraries(${name} PRIVATE iphlpapi ws2_32 advapi32)
    endif()
  endfunction()

  # Offline license files against the shared vectors.
  authforge_add_test_executable(offline_vectors_test tests/offline_vectors_test.cpp authforge_sdk.cpp)
  add_test(
    NAME offline_license_vectors
    COMMAND offline_vectors_test "${CMAKE_CURRENT_SOURCE_DIR}/offline_license_vectors.json"
  )

  # Background checks, renewal and the clocks with a fake transport.
  authforge_add_test_executable(heartbeat_test tests/heartbeat_test.cpp authforge_sdk.cpp)
  add_test(
    NAME heartbeat
    COMMAND heartbeat_test "${CMAKE_CURRENT_SOURCE_DIR}/test_vectors.json"
  )

  # Self-serve offline activation (ActivateOffline) against the shared vectors
  # with a fake transport.
  authforge_add_test_executable(self_serve_activation_test tests/self_serve_activation_test.cpp authforge_sdk.cpp)
  add_test(
    NAME self_serve_activation
    COMMAND self_serve_activation_test "${CMAKE_CURRENT_SOURCE_DIR}/self_serve_activation_vectors.json"
  )

  # HWID v2 conformance against the shared hwid_vectors.json plus a
  # macOS-only live check against the real ioreg output, and the legacy
  # command runner compared with 2.0.1's shell-based one through a helper that
  # writes given bytes.
  add_executable(legacy_command_helper tests/legacy_command_helper.cpp)
  authforge_add_test_executable(hwid_vectors_test tests/hwid_vectors_test.cpp authforge_sdk.cpp)
  add_test(
    NAME hwid_vectors
    COMMAND hwid_vectors_test "${CMAKE_CURRENT_SOURCE_DIR}/hwid_vectors.json" $<TARGET_FILE:legacy_command_helper>
  )

  # The shared session scenarios (session_scenario_vectors.json): a fake
  # server on 127.0.0.1 answers through the real libcurl transport with
  # sessions signed by the scenario key, on the client's test clocks.
  authforge_add_test_executable(session_scenarios_test tests/session_scenarios_test.cpp authforge_sdk.cpp)
  add_test(
    NAME session_scenarios
    COMMAND session_scenarios_test "${CMAKE_CURRENT_SOURCE_DIR}/session_scenario_vectors.json"
  )

  # The owner's messages and the minimum version, against the shared vectors
  # and with a fake transport. The second argument is a folder for the message
  # state files it writes.
  authforge_add_test_executable(messages_test tests/messages_test.cpp authforge_sdk.cpp)
  add_test(
    NAME messages
    COMMAND messages_test "${CMAKE_CURRENT_SOURCE_DIR}/app_messages_vectors.json" "${CMAKE_CURRENT_BINARY_DIR}/messages-test"
  )

  # The kill switch and "sign out everywhere" against the shared vectors
  # (signed_failure_vectors.json, from the AuthForge server's tests): each
  # case through the reader of a signed refusal and through ValidateLicense
  # against a server on 127.0.0.1, with the real libcurl transport.
  authforge_add_test_executable(signed_failure_vectors_test tests/signed_failure_vectors_test.cpp authforge_sdk.cpp)
  add_test(
    NAME signed_failure_vectors
    COMMAND signed_failure_vectors_test "${CMAKE_CURRENT_SOURCE_DIR}/signed_failure_vectors.json"
  )

  # The tests below need no private JSON reader, so they compile both SDK
  # sources instead of including authforge_offline.cpp.

  # Variables across check-ins, the HWID / license key binding of signed
  # responses, and signed refusals (the kill switch, sign out everywhere),
  # with payloads signed by a throwaway key and a fake transport.
  authforge_add_test_executable(signed_response_test tests/signed_response_test.cpp authforge_sdk.cpp authforge_offline.cpp)
  add_test(NAME signed_response COMMAND signed_response_test)

  # The real libcurl transport against an HTTP server on 127.0.0.1: the
  # X-AuthForge-SDK header on every endpoint, the response size cap, and a
  # destructor that does not wait for a background request.
  authforge_add_test_executable(request_header_test tests/request_header_test.cpp authforge_sdk.cpp authforge_offline.cpp)
  add_test(NAME request_header COMMAND request_header_test)
endif()
