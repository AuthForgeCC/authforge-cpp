# Changelog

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
