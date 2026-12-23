# Changelog

## Unreleased

### Changed: check this when upgrading

- **A machine without a usable device ID no longer sends a shared HWID: `hwid_override_required`.** When the OS machine id cannot be read, the SDK falls back to a fingerprint of a network address, the processor's name and a disk serial. On a machine that has neither a network address (no interface, or only the loopback interface's zeros) nor a disk serial (`lsblk`, `wmic` or `system_profiler` printed nothing or could not be run), only the processor's name was left: every such machine with the same processor sent the same HWID. That is the case in a Linux container that has no `/etc/machine-id` and no network interface of its own (started with `--network none`, or a sandbox with only `lo`). All of them shared one seat, a license with one seat let every such container in, and a reset or a blacklist entry for that HWID hit all of them. From this release the SDK does not use a fingerprint that has neither a network address nor a disk serial. On such a machine `GetHwidSource()` is `unavailable`, `GetHwid()` is empty, one line on stderr says why, and no request is sent: `Login()` returns `false` with `GetLastFailure()->code` `hwid_override_required`, `ValidateLicense()` returns that code in `errorCode`, `ActivateOffline()`, `SelfBan()` and `CreateActivationRequest()` throw an `AuthForgeError` with it, and `LoginFromFile()` refuses a file bound to devices with it (a file for any device works as before, and `VerifyLicenseFile()` reports a bound file as `hwid_mismatch`). The code is definitive: `isFatal()` is `true` and `IsTransientErrorCode()` is `false` for it.
- **Who has to act:** an app that runs on such machines and does not pass `hwidOverride`. It worked before, on the shared HWID, also with a license for unlimited devices, and stops with 3.3.0. Pass `hwidOverride` with an identifier you assign to each instance, or give the machine an id of its own (`/etc/machine-id`). A machine whose OS machine id can be read is not affected, and neither is one whose fingerprint has a network address or a disk serial, such as a container with a network interface: it keeps the HWID it had.

### Fixes

- **A Mac on the fallback fingerprint keeps its HWID.** When the OS machine id could not be read on a Mac, the disk input of the legacy fingerprint was the first 256 characters of what `system_profiler SPStorageDataType` prints. They hold the free space of the first volume in bytes, so the HWID was new on nearly every start, and the license server saw a new device each time. From 3.3.0 the disk input is the volume UUID of the data volume (`/System/Volumes/Data`, or the root volume where there is none), read from the same report, and it stays the same until the volume is erased. Such a Mac gets one new HWID with 3.3.0 and keeps it from then on. Nothing changes for a Mac whose `IOPlatformUUID` can be read, which is nearly every Mac, or on Windows and Linux.
- **A slow start no longer gives a computer a second HWID.** When the OS machine id could not be read in the constructor (on macOS `ioreg` did not answer in time, for example at logon; on Linux the file was not there yet), the SDK fell back to the legacy fingerprint at once, and the license server saw a second device: a license with one seat answered `hwid_mismatch`, and one with free seats lost a seat. The client now decides nothing in the constructor in that case. The first call that needs the HWID (`Login()`, `ValidateLicense()`, `GetHwid()`, `GetHwidSource()`, `CreateActivationRequest()`, `VerifyLicenseFile()`, `LoginFromFile()`, `ActivateOffline()`, `SelfBan()`) reads the machine id once more (on macOS one run of `ioreg` with 5 s) and uses it when that read works. Only when it fails too does the SDK fall back, and the warning on stderr is written then, not in the constructor. A client whose first read works behaves as before, and a HWID never changes during the life of a client, also when several threads need it at once.
- On Windows and Linux the legacy fingerprint itself is unchanged: a machine that was on it, and has a network address or a disk serial in it, stays on the same HWID.

### Added

- **The SDK reports where the HWID came from.** `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()` send `hwidSource` (`machine-id`, `legacy`, `override`) and, with it, `hwidRead` (`first`, `retry`, `late`: which read gave the machine id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list, and whether the fingerprint has a network address). The values are fixed words: no text, path or address. AuthForge records them in the app's auth log, the dashboard marks a device that is on a fallback ID, and nothing is decided from them. A check-in and `SelfBan()` do not send them, and an older AuthForge backend ignores the fields.
- `GetHwidSource()` can be `unavailable`, and `GetHwid()` is then empty (see above).
- The shared vectors cover it: `hwid_vectors.json` is version 3 with a `report` section, a `macosDiskInput` section (storage reports and the disk input each gives) and an `unusable` section (which pairs of a network address and a disk input make a usable fingerprint), a check-in in `session_scenario_vectors.json` must not carry the report, and the request of `self_serve_activation_vectors.json` carries `hwidSource`.

### Compatibility

- No public signature changed. `GetHwid()` and `GetHwidSource()` still return a reference that stays valid and unchanged for the life of the client; the first call on a client whose machine id could not be read in the constructor now does the second read, which on macOS can take up to 5 s. The fallback warning on stderr is written at that first use, no longer in the constructor.
- **ABI change**: `AuthForgeClient` has new private members, so rebuild everything that includes `authforge_sdk.h` together with the SDK sources, as for any release of this source-distributed SDK.

## 3.2.0

### Added

- **`SetAppVersion()`**: gives the client the version of your own app, for example `2.4.1`. Call it before `Login()`. It is sent as `appVersion` with `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()`, and AuthForge records it in the app's auth log and decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. An app that does not use it sends exactly what it sent before.
- **Remote messages**: `SetOnMessage` receives each message you write to your users in the dashboard, and `GetAppMessages()` lists the current ones. They come with a login, a renewal, a check-in or an offline file, as plain text that your app shows as it likes. A show-once message is delivered once on each computer: the SDK remembers its id in a file in the user's own data folder. `SetMessageStatePath` names another file, and `SetMessageStatePath("")` writes none.
- **The minimum version**: `GetMinAppVersion()` and `GetLatestAppVersion()` return the versions you set in the dashboard, and `IsUpdateRequired()` and `IsUpdateAvailable()` compare them with `SetAppVersion`. The SDK only reports them; the session goes on.
- **The kill switch and "sign out everywhere"**: when you switch your app off in the dashboard (Settings, Danger zone), `Login()`, `ValidateLicense()`, a renewal, a check-in and `ActivateOffline()` fail with the new code `kill_switch`, and `killSwitchMessage()` of the `AuthForgeError` holds the text you wrote for your users (also `GetLastFailure()->killSwitchMessage` and `ValidateLicenseResult::killSwitchMessage`; empty when you wrote none). "Sign out everywhere" on a license ends its older sessions at their next check-in or renewal with the new code `signed_out`; a new `Login()` works. Both codes are definitive (`isFatal()`; `IsTransientErrorCode()` is `false` for them) and are in the SDK's list of known server codes. The SDK still never ends your process for a failure unless `SetExitOnFailure(true)` asks for it. Before 3.2.0 these two refusals were reported as `app_disabled` and `session_expired`.
- The SDK reports the two codes only from a refusal whose signature verifies with your public key and that was signed for this app, license, device and request. An answer that claims either without passing that check is `unexpected_response`, a transient failure, and ends no session. Refusals the server does not sign (`revoked`, `app_disabled` for a paused app, and the rest) are read as before. One thing is new for them too: a failed answer that carries a signed part (`payload` or `signature`) which does not pass the check is `unexpected_response`, whatever the unsigned code beside it, also when that code is one the server does not sign, such as `revoked`. The server sends a signed part only with the two signed refusals, so this is seen only when an answer was changed on the way or the client cannot verify it, for example a build whose public key is not the one the server signs with.
- A renewal (`POST /auth/renew`) now sends the session token it renews. After "sign out everywhere" the server renews only for a session issued since then; without the token, every later renewal of that license was refused.
- An app that uses none of this behaves as before: no callback, no file and the same requests, except for the renewal's session token.

### Fixes

- **`ValidateLicense()` reports the license's own fields, never a variable of the same name.** `sessionExpiresAt`, `licenseExpiresAt`, `maxHwidSlots`, `hwidCount` and `licenseLabel` in the result were found by searching the signed payload for the field's name, so an app or license variable with one of these names could be reported in its place. With the server's field order that happened for `licenseLabel`: a license without a label and a variable called `licenseLabel` gave the variable's value as the label. These five now come from the payload's own members only; one the payload does not have, or has as `null`, is absent (a `null` `licenseExpiresAt` is still a lifetime license). A control character in a label is now the character itself; it was reported as `?`.
- `GetAppVariablesJson()`, `GetLicenseVariablesJson()` and the variables in a `ValidateLicense()` result are read the same way. A text in the payload that reads exactly `appVariables` or `licenseVariables`, such as the value of another variable, could hide the variables.
- The payload is signed, so none of this let anyone forge one of these values.
- **`ValidateLicense()` returns the documented code on a network failure.** When the request got no complete answer from the server, `ValidateLicenseResult::errorCode` is now `network_error`, or `timeout` when the time ran out. Until now it held the error's text (`url_error: <what the connection reported>`), so an app that compared the code with `network_error` or `timeout` never matched. The text is still in `errorMessage`. **Check this when upgrading** if your app looks for `url_error` in `errorCode`: compare with `network_error` and `timeout`, or read `errorMessage`. `Login()`, check-ins, renewals, `ActivateOffline()` and `SelfBan()` already reported these codes and are unchanged.
- `errorCode` is never a sentence: a failure that is not one of the SDK's (an exception of the standard library) is `unknown_error`. Every other code is the same as before.
- **A refusal that the server signed can no longer be read as a successful login.** `Login()`, `ValidateLicense()`, a renewal and a check-in found `sessionToken`, `nonce` and `expiresIn` in the signed payload, and `exp` in the session token, by searching the text for the name. The signed payload of a refusal, which AuthForge sends for the kill switch, also holds the license key and the device ID of the request, so text in those two could be taken for a session. It needed all of this: the app's kill switch is on, the app passes text that its user chooses as `hwidOverride`, and the user changes the unsigned part of the answer on its way to the app. With the machine's own device ID the answer was refused. The four values are now read as the payload's own members, and a payload that says `"status":"failed"` is never a session: when the unsigned `status` beside it says success, the call fails with `unexpected_response`, a transient code, so a check-in or a renewal that gets such an answer keeps the session it has. An answer whose unsigned `status` is `failed` is read as a refusal: the SDK reports the code inside a signed part that it has verified (see the kill switch above), and the unsigned code as before when the answer has none. **Upgrade if your app passes `hwidOverride` from something its user can type.**
- Two effects of the same search are gone: with a device ID that reads exactly `nonce` every check-in failed with `nonce_mismatch`, and with one that reads exactly `exp` and a custom `ttlSeconds` every login failed with `session_expired`.
- A `sessionToken` that is not a JSON string (a number, `null`) is now `missing_sessionToken`. The server always sends a string.

## 3.1.0

### Added

- `GetUpdatesUntil()`: the end of the license's update window (`updatesUntil`, ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file, or `std::nullopt` when the license has none. `ValidateLicense()` returns it as `updatesUntil` on a successful result, and `VerifyLicenseFile()` and `GetOfflineLicense()` report it as `OfflineLicense::updatesUntil` for an offline file. The SDK decides nothing from the date: a license whose window has ended logs in like any other. Needs no change in an app that does not use it.
- The shared vectors cover it: four cases in `offline_license_vectors.json` and the `update_window` scenario in `session_scenario_vectors.json`.
- **The app secret is optional.** A client created with an empty `appSecret` (`""`) now makes its online calls and sends no `appSecret` field: `Login()`, `ValidateLicense()`, a renewal, `SelfBan()` before a session and `ActivateOffline()`. Use it for an app that does not require its app secret, which the app's owner sets in the dashboard under the app's Settings, General, "App secret requirement"; such a build contains nothing secret. Until now these calls stopped before any request with `app_secret is required for online APIs; omit it only when using LoginFromFile`: `Login()`, `SelfBan()` and `ActivateOffline()` threw it as `std::invalid_argument`, and `ValidateLicense()` returned it as `errorCode`. Code that relied on that error for a missing secret now gets the server's answer instead. A client that has an app secret sends it exactly as before, so code written for 3.0 needs no change. Needs an AuthForge backend with the setting; an older one answers a request without the secret `bad_request`.
- **`app_secret_required`**, a new definitive code (`IsTransientErrorCode()` returns `false` for it, and it is in the client's list of known server codes): the app requires its app secret and the client sent none. It is not retried and ends a session when a renewal gets it. Its message says what to change: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The message is `what()` of the `authforge::AuthForgeError` that `onFailure` receives and that `SelfBan()` and `ActivateOffline()` throw, and `GetLastFailure()->message`. The code itself (`code()`, `GetLastFailure()->code`, `ValidateLicenseResult::errorCode`) is exactly `app_secret_required`, `ValidateLicense()` reports the message in `ValidateLicenseResult::errorMessage` (new in this release, below), and the stderr line of a session that ends without `onFailure` prints the code. An app that compared `what()` with a code should compare `code()`.
- The optional app secret itself changes no public signature, constructor or struct; `authforge_sdk.h` stays source compatible with 3.0. (The one layout change in this release is `ValidateLicenseResult::errorMessage`, below.)
- The shared vectors cover it: the `no_app_secret` scenario in `session_scenario_vectors.json`.

### Behaviour changes

- **A `rate_limited` failure says which limit was hit.** The server now explains a rate limit in its answer (`limit`, `limitPerMinute`, `retryAfter`), and the SDK puts that into the failure's message: `what()` of the `authforge::AuthForgeError` that `onFailure` receives and that `SelfBan()` and `ActivateOffline()` throw, and `GetLastFailure()->message`, read for example `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds` instead of `rate_limited`. The code is unchanged: `code()`, `GetLastFailure()->code` and `ValidateLicenseResult::errorCode` are still exactly `rate_limited`, the failure is still transient, and the stderr warning still prints the code. An app that compared `what()` with `"rate_limited"` should compare `code()`. The text comes from the server's unsigned answer and is for display only: the SDK builds it from its own sentences and two numbers it checks, copies no text of the answer, decides nothing from it and does not wait for the time it names. The retries are unchanged (after 2 s, then 5 s, then the failure is reported). An older server, or an answer whose details are missing or not as expected, gives the bare `rate_limited` as before, and a 429 without an error code (the API gateway's own) is reported as before.

### New

- `ValidateLicenseResult::errorMessage`: what went wrong, in words, when `valid` is `false` (`what()` of the error). It is where `ValidateLicense()` shows the explanation of a `rate_limited` answer; `errorCode` stays the bare `rate_limited`. **ABI change**: the struct has a new last member, so rebuild everything that includes `authforge_sdk.h`.

## 3.0.1

### Package

- The README tagline describes the SDK as software licensing with license keys, HWID locking and Ed25519-verified responses, instead of license key authentication.
- No code changes: the SDK behaves exactly as 3.0.0 and only reports version 3.0.1 (`authforge-cpp/3.0.1` in the `X-AuthForge-SDK` header).

## 3.0.0

Read the behaviour changes before upgrading: an app written for 2.0.1 that relied on the SDK to exit the process keeps running after a revocation unless it handles the failure or calls `SetExitOnFailure(true)`.

### Behaviour changes

- **No failure exits the process unless asked.** 2.0.1 called `std::exit(1)` when `Login()` failed without `onFailure`, when a definitive background failure (a revocation, a session that ran out, ...) had no `onFailure`, and when `onFailure` threw. Now a failed `Login()` returns `false` and `GetLastFailure()` says why, a definitive background failure ends the session (`IsAuthenticated()` turns `false`, check-ins stop) and writes `AuthForge: session ended (<code>)` to stderr, and a throwing `onFailure` is ignored. `SetExitOnFailure(true)` restores 2.0.1; from the background thread the exit is then `std::quick_exit(1)` (`std::_Exit(1)` on macOS), so static destructors do not run while `main()` still uses them. `LoginFromFile()` never exits.
- **Sessions are renewed by default.** In 2.0.1 a running app's session ended with `session_expired` at the end of its TTL (24h by default), and a check-in answered `session_expired` (after a sleep longer than the TTL, or once the app's session secret was rotated) ended it too. Now the default mode sends one check-in once at most a fifth of the session is left, and a session that ran out, or that a check-in answered `session_expired`, is renewed with `POST /auth/renew`. A renewal costs 1 credit, like a login, and never takes a seat (a device whose seat was reset loses its session with `hwid_mismatch`); the refresh check-in is billed as a check-in (a tenth of a credit). A renewal replaces the session token, the expiry and both variable maps. `SetAutoRenew(false)` restores 2.0.1.
- **Expiry is measured on two local clocks.** A session's lifetime (its signed expiry, lowered to a signed `licenseExpiresAt`, minus its signed timestamp) is counted from receipt on a monotonic clock and the wall clock, whichever has advanced more: setting the clock back no longer extends a session, and time asleep counts. `IsAuthenticated()` turns `false` as soon as the lifetime is over instead of at the next background check, and an answer with no lifetime left is refused with `session_expired`. A `heartbeatInterval` of at least half the TTL writes a warning to stderr at construction.
- **`SelfBan()` throws instead of reporting through `onFailure`.** It returns `true` when the server accepts the ban, throws `authforge::AuthForgeError` when the server refuses or cannot be reached, and throws `std::invalid_argument` before any request for an offline session (`offline_session`), a missing license key or a missing app secret. 2.0.1 returned `false` and called `onFailure("selfban_failed", ...)`, or exited without a callback.
- **`SelfBan()` no longer blocks the caller's IP address unless asked.** `blacklistIp` defaults to `false` (it was `true`), the server's default too: an IP address is often shared by an office, a school or a carrier's NAT. Pass `true` to block it. A default argument is compiled into the caller, so an app picks this up when it is rebuilt.
- **An `http://` base URL is refused** unless its host is `127.0.0.1`, `::1` or `localhost`: the constructor throws `std::invalid_argument`, since the app secret and license key would cross the network in clear text. libcurl is limited to HTTPS (and HTTP for those hosts).
- **A check-in answer signed for another device or license ends the session.** The signed `hwid` and `licenseKey` of a check-in or renewal answer, when present, must be the session's (`signature_mismatch`, definitive); 2.0.1 checked validate answers only.
- **A request is sent again only when no HTTP answer arrived, and every attempt carries a fresh nonce.** 2.0.1 sent a request again, with the same nonce, after any network failure, even a transfer that broke off after the server had answered; a login sent again that way is refused with `replay_detected` when the first attempt reached the server. Rate-limit retries are unchanged (2 s, then 5 s).
- **The destructor no longer waits for a background request.** A check-in or renewal in flight is aborted and its retry delay cut short; 2.0.1 could block for the request timeout and the retry delay.

### New

- `SetAutoRenew(bool)` (default `true`), `SetExitOnFailure(bool)` (default `false`), `GetLastFailure()` returning `std::optional<authforge::AuthForgeFailure>` (`reason`, `code`, `message`; recorded with or without `onFailure`, cleared by a successful `Login()`, `LoginFromFile()` or `ActivateOffline()`), and `GetHwidSource()` (`"machine-id"`, `"legacy"` or `"override"`).
- When no OS machine id can be read, the constructor writes `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID` to stderr.

### Fixes

- The legacy fingerprint's commands run without a shell: `WMIC.exe` from the Windows system directory (no console window), `lsblk` from `/usr/bin`, `/bin`, `/usr/sbin` or `/sbin`, and `/usr/sbin/system_profiler`, each with a 10 s deadline (`unavailable` after it). Their output is parsed as 2.0.1 parsed it, so the fallback HWID stays the same unless a command took longer than 10 s or `lsblk` is installed elsewhere. On macOS a slow `ioreg` is tried once more with a 5 s timeout before the fallback, so a Mac whose `ioreg` answered between 2 and 5 seconds now gets its machine-id HWID.
- libcurl requests set `CURLOPT_NOSIGNAL`, open the connection within the smaller of `requestTimeout` and 10 s, and refuse an answer over 1 MiB (`network_error`, `url_error: the answer is larger than 1 MiB`; not sent again).
- `__cpuid` is compiled only for x86 and x64, which 2.0.1 required; on other CPUs (Windows on Arm64) the legacy fingerprint's CPU part is `unknown`.
- CMake takes libsodium from its CMake package (vcpkg's `unofficial-sodium`), else pkg-config, else a search for the header and the library, and the installed `AuthForgeConfig.cmake` finds it again the same way (`find_dependency`) instead of naming the library file of the machine that built the SDK.
- **ABI change.** New private members of `AuthForgeClient`; rebuild everything that includes `authforge_sdk.h`.

### Tests and CI

- `session_scenario_vectors.json` (the cross-SDK session scenarios, generated in the Node SDK and copied unmodified) runs as ctest `session_scenarios`: a fake server on `127.0.0.1`, the real libcurl transport, sessions signed with the scenario key, and the client's test clocks.
- `heartbeat` covers renewal, the refresh check-in, the clocks, the session-ended line, a fresh nonce per attempt and a transfer cut mid-answer that is not sent again. `signed_response` covers the check-in binding, the session lifetime, `SelfBan()` and its `blacklistIp` field, and the `http://` rule. `request_header` covers the 1 MiB cap and a destructor that does not wait for a hanging or dropped background request. `hwid_vectors` covers `GetHwidSource()` and runs the new command runner and 2.0.1's shell-based one on the same output (`tests/legacy_command_helper.cpp`). `offline_license_vectors` covers `SelfBan()` after `LoginFromFile()` and `GetLastFailure()`.
- CI also builds and tests on Windows on Arm64 (`windows-11-arm`, vcpkg triplet `arm64-windows`), and the release workflow builds the SDK and runs ctest before it publishes a tag.

## 2.0.1

Drop-in replacement for 2.0.0: no API or ABI change (the header only gains the `AUTHFORGE_SDK_VERSION` macro) and the HWID is unchanged.

### Fixes

- **App and license variables no longer disappear after the first online check-in.** With `OnlineHeartbeat::On`, `GetAppVariablesJson()` and `GetLicenseVariablesJson()` returned nothing from the first successful check-in (after `heartbeatInterval`, 15 minutes by default) until the next `Login()`. A check-in response carries no variables and the SDK cleared its copy. An app that gates a tier or feature on a variable silently dropped its users to the default tier mid-session. Affected: every app that enables online check-ins and reads variables through these getters. The default grace period mode and offline license files were not affected. The variables from `Login()` are now kept across check-ins. A new `Login()` still replaces them (and clears them when the server sends none) and `Logout()` clears them. As before, a change made in the dashboard reaches a running app at its next `Login()`.
- **A validate response is only accepted for the device and license that asked for it.** The server signs the HWID and license key of the request into every `/auth/validate` response, but the SDK did not compare them with what it had sent. A response the server had signed for one device and license could therefore be accepted on another. Affected: every app that activates online. `Login()` and `ValidateLicense()` now fail with the definitive `signature_mismatch` (`ValidateLicenseResult::errorCode` is `signature_mismatch`; the exception's `what()` is `signature_mismatch: signed response is for a different device or license`) when the signed `hwid` or `licenseKey` is not exactly the value this client sent, `hwidOverride` included. A field the response does not carry is not checked, so responses without them are accepted as before; check-in responses carry neither and are unchanged.

### Other

- **SDK identification header.** Every request to the AuthForge API (`/auth/validate`, `/auth/heartbeat`, `/auth/selfban`, `/auth/offline/activate`) carries `X-AuthForge-SDK: authforge-cpp/<version>`. The version is the new `AUTHFORGE_SDK_VERSION` macro in `authforge_sdk.h`; CMake refuses to configure when it differs from the project version. If a proxy between your app and AuthForge only lets listed request headers through, add this one.

### Tests

- `tests/signed_response_test.cpp` signs payloads with a throwaway key and covers variables across check-ins and the HWID / license key check (ctest `signed_response`). `tests/heartbeat_test.cpp` checks with the shared vectors that variables survive `heartbeat_success`.
- `tests/request_header_test.cpp` sends each endpoint's request through the real libcurl transport to a server on `127.0.0.1` and checks the header (ctest `request_header`).

## 2.0.0

### Breaking

- **HWID v2: the HWID is derived from the OS machine id.** `sha256("authforge-hwid-v2|" + appId + "|" + machineId)` as lowercase hex, where `machineId` is the trimmed, lowercased OS id: macOS `IOPlatformUUID` (from `/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`, 2 s timeout), Linux `/etc/machine-id` then `/var/lib/dbus/machine-id`, Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit registry view via `RegGetValueA` with `RRF_SUBKEY_WOW6464KEY`, also from 32-bit builds). The previous MAC + CPU + disk serial fingerprint changed whenever the first network interface changed (macOS rotates private Wi-Fi addresses per network); it is kept unchanged only as a fallback, as `legacy:<old fingerprint>`, when no valid OS id can be read.
- **Every bound HWID changes once on upgrade.** Online, a device rebinds into a free HWID slot, or the license needs an HWID reset. Offline `.authforge` files bound to a pre-2.0 HWID fail with `hwid_mismatch` and must be re-issued (collect the new HWID with `CreateActivationRequest()`).
- HWIDs are now identical across all AuthForge SDKs for the same app id and machine, and different between apps on the same machine. Containers without a unique `/etc/machine-id` should pass `hwidOverride`.
- `hwidOverride` behaves as before.
- **ABI change.** New private members of `AuthForgeClient`; rebuild everything that includes `authforge_sdk.h`. Windows builds link `advapi32` (linked by default with MSVC; added to the CMake targets for MinGW).

### Tests

- `tests/hwid_vectors_test.cpp` checks every case in the cross-SDK `hwid_vectors.json` (`hwid`, `normalize`, `ioreg`, `regQuery`) plus, on macOS only, that the live HWID is stable and equals the value derived from the real `ioreg` output (ctest `hwid_vectors`).

## 1.5.0

### Features

- **Self-serve offline activation.** New `AuthForgeClient::ActivateOffline(licenseKey, path = "")` makes one call to `POST /auth/offline/activate` (same HWID, nonce generator, base URL, timeout and retry policy as `Login`), verifies the returned lifetime `.authforge` file locally (signature, app id, HWID) before writing anything, writes it byte-for-byte and atomically to `path` when given (temp file + replace, parent directories created), and authenticates the client exactly as `LoginFromFile` does (offline session, variables, `GetOfflineLicense()`, no background checks). Returns `OfflineActivationResult` (`file`, `fileName`, `jti`, `replay`). Needs the App Secret. Billing: 2 credits per new machine, charged to the app owner; re-activating the same machine is free.
- Failures throw `authforge::AuthForgeError` (never `onFailure`, never `std::exit`); an empty key or missing App Secret throws `std::invalid_argument` before any request. A failure writes nothing, leaves an existing file at `path` untouched and does not touch the current session.
- New definitive codes: `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached` (server) and `offline_file_rejected` (SDK-local; `what()` carries the verifier reason, e.g. `offline_file_rejected: bad_signature`). New transient SDK-local code `file_write_failed`. A success response without a file is `unexpected_response`.
- **ABI change.** A new public method and struct; rebuild everything that includes `authforge_sdk.h`.

### Tests

- `tests/self_serve_activation_test.cpp` runs the shared `self_serve_activation_vectors.json` through a fake transport (ctest `self_serve_activation`).

## 1.4.1

### Fixes

- **No more exit on transient failures without a callback.** Without `onFailure`, a transient background check failure (network outage, timeout, `rate_limited`, `system_error`, `no_credits`, ...) no longer calls `std::exit(1)`. The SDK writes one line to `std::cerr`, `AuthForge: background check failed (<code>); retrying next interval`, keeps the session and checks in again on the next interval. Previously a brief outage killed any app that enabled online check-ins without setting a callback.
- Unchanged: without a callback, definitive failures (including the `session_expired` a transient failure becomes once the session TTL has passed) and failed `Login` calls still call `std::exit(1)`.

### Docs

- The README and `AGENTS.md` examples no longer call `std::exit(1)` from `onFailure`. They set a `std::atomic<bool>` that the main loop checks, so it can save work and return from `main`; `std::exit` is kept as a last resort after saving.

## 1.4.0

### Behavior changes for callers

- **New `authforge::AuthForgeError`** (`code()`, `isTransient()`, `isFatal()`) is thrown by the online APIs and passed as `exc` to `onFailure` (`login_failed`, `heartbeat_failed`, `selfban_failed`). For server codes `what()` equals the code. `authforge::IsTransientErrorCode(code)` exposes the same classification.
- **Classification.** Only `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app` and the SDK-local `signature_mismatch` are definitive. Everything else is transient, including `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_<status>`, network errors, timeouts and unknown codes. Grace period expiry, and a transient failure after the session TTL has passed, report `session_expired`.
- **Transient heartbeat failures keep checking in.** Previously the background loop stopped after any failure. Now the session is kept, `onFailure` runs, and the next check happens at the next interval.
- **Definitive heartbeat failures clear the session** (as `Logout()` does) before `onFailure` runs, so `IsAuthenticated()` is `false` inside and after the callback, and check-ins stop. Previously the session stayed authenticated.
- **Clean codes for non-2xx JSON responses on both login and heartbeat.** `what()` is `invalid_key` instead of `http_error_401: {...}`; this also changes `ValidateLicenseResult::errorCode`. Only non-JSON error pages become `http_error_<status>`.
- **New `unexpected_response` code (transient).** A failed check-in counts as a verdict only when the body is a JSON object with `"status": "failed"` and a non-empty string `error`.
- **Rate-limit retry.** Only `rate_limited`, or HTTP 429 without an error code, is retried (after 2s, then 5s). HTTP 429 `no_credits`, `app_burn_cap_reached` and `demo_quota_exceeded` are no longer retried. Network failures (after one retry) are `network_error` or `timeout`, with `what()` still `url_error: ...`.
- **Unknown server codes are passed through** (lowercase snake_case) instead of becoming `unknown_error`.
- **The heartbeat thread is no longer detached.** `Logout()` and the destructor interrupt the interval wait; the destructor joins the thread. `onFailure` runs with no SDK lock held, so calling `Logout()` / `IsAuthenticated()` from it, or destroying the client inside it, is supported. A check-in in flight across `Logout()` / `Login()` no longer writes its result back.
- **ABI change.** New private members change the `AuthForgeClient` class layout. Rebuild everything that includes `authforge_sdk.h`.
