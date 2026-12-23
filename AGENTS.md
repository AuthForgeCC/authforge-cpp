# AuthForge SDK: AI Agent Reference

> This file is optimized for AI coding agents (Cursor, Copilot, Claude Code, etc.).
> It contains everything needed to correctly integrate AuthForge licensing into a project.

## What AuthForge does

AuthForge is a license key validation service. Your app activates a license key online: it sends the key plus a hardware ID to `POST /auth/validate`, and the server checks revocation, expiry, HWID binding, and credits, then returns an Ed25519-signed session with a TTL. By default the app then runs through the grace period: it keeps running on that signed session (the SDK re-verifies it locally in the background), and with session renewal (on by default) the SDK refreshes the session with one check-in near the end of its TTL and renews it (`POST /auth/renew`) once it has run out, so a running app is not cut off. Optionally, you can enable online check-ins: periodic calls to `POST /auth/heartbeat` that pick up a revocation, an expiry or a device reset within one interval; they do not detect two copies running on one device ID. If the license is revoked or the session ends, the background check fails and you handle it (typically save work and exit the app). The SDK never exits the process itself unless `SetExitOnFailure(true)` is called.

There is also a **separate** mode for machines that can never reach the internet: **offline license files (`.authforge`)**. The operator mints a signed file in the AuthForge cloud; `LoginFromFile()` verifies it locally with the app public key and the machine HWID, with zero network calls. Those builds never need the App Secret (pass `""`). Only use it when the user explicitly asks for air-gapped / offline-file licensing. The default integration is always online `Login()` + grace period. To collect the HWID for a bound file, write an **activation request** (`.authforge-request`) with `CreateActivationRequest`. It is not a license, is not signed, and does not mint anything. Prefer it over printing the raw HWID.

A third, also **separate** mode is **self-serve offline activation**: `ActivateOffline(key, path)` makes **one** online call (`POST /auth/offline/activate`) that turns a license key into a lifetime, HWID-bound `.authforge` file, verifies it locally, writes it atomically and starts an offline session. From then on the app runs from the file with `LoginFromFile()` and no network. Unlike air-gapped files it is an online call: it sends the App Secret when the client has one, and an app that requires its app secret refuses it without (`app_secret_required`). The operator must enable it for the app, and it only works for perpetual, seat-limited licenses. Only use it when the user asks for one-time-purchase / activate-once-then-offline licensing.

## Installation

Add `authforge_sdk.h`, `authforge_sdk.cpp` and `authforge_offline.cpp` to your project, or consume the library via CMake `find_package` after installing from source (see README). Requires C++17, **libsodium**, OpenSSL, and libcurl.

## Minimal working integration

```cpp
#include "authforge_sdk.h"
#include <atomic>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>

int main() {
  // Set when the license is lost; the main loop checks it, saves work, then exits.
  std::atomic<bool> licenseLost{false};

  // Default policy: activate online once, then run through the grace period;
  // the session is refreshed near the end of its TTL and renewed while the app
  // runs. To enable online check-ins, pass authforge::OnlineHeartbeat::On as
  // the 4th argument.
  authforge::AuthForgeClient client(
      "YOUR_APP_ID",
      "", // or the app secret, if the app requires it
      "YOUR_PUBLIC_KEY", // required: base64 Ed25519 key from the dashboard
      authforge::OnlineHeartbeat::Off,
      900,
      authforge::AuthForgeClient::kDefaultApiBaseUrl,
      [&licenseLost](const std::string &reason, const std::exception *exc) {
        if (auto *e = dynamic_cast<const authforge::AuthForgeError *>(exc); e && e->isTransient()) {
          return; // network blip / rate_limited: the SDK checks in again next interval
        }
        std::cerr << "AuthForge: " << reason << "\n";
        if (exc) std::cerr << exc->what() << "\n";
        licenseLost = true; // may run on the heartbeat thread: signal, do not std::exit here
      });

  std::string license_key;
  std::cout << "Enter license key: ";
  std::getline(std::cin, license_key);

  if (!client.Login(license_key)) {
    // invalid_key, expired, network_error, ... (also passed to onFailure)
    const auto failure = client.GetLastFailure();
    std::cerr << "Login failed: " << (failure ? failure->code : "unknown") << "\n";
    // The message, when it says more than the code: which rate limit was hit, why the request failed.
    if (failure && !failure->message.empty() && failure->message != failure->code) {
      std::cerr << failure->message << "\n";
    }
    return 1;
  }

  // --- Your application code starts here ---
  std::cout << "Running with a valid license.\n";
  while (!licenseLost) {
    std::this_thread::sleep_for(std::chrono::seconds(1)); // replace with short units of work
  }
  // --- Your application code ends here ---

  // Save the user's work here, then stop.
  client.Logout();
  return 1;
}
```

## Constructor parameters

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `appId` | `std::string` | yes | none | Application ID |
| `appSecret` | `std::string` | no (`""` for none) | none | Application secret. Needed only while the app requires it (dashboard: the app's Settings, General, "App secret requirement"); such an app answers a request without it `app_secret_required`. Pass `""` for an app that does not require it: the client then sends no secret on `Login` / `ValidateLicense` / renewal / `SelfBan` / `ActivateOffline`, and the build contains nothing secret. Also pass `""` for `LoginFromFile`-only builds. |
| `publicKey` | `std::string` / `std::vector<std::string>` | yes | none | Base64 Ed25519 public key from the dashboard (3rd positional arg). The string overload accepts a comma-separated trust list; a `std::vector<std::string>` overload takes a rotation set. The SDK trusts a signature matching **any** key |
| `onlineHeartbeat` | `authforge::OnlineHeartbeat` | no | `OnlineHeartbeat::Off` | `Off` (default): after activation, run through the grace period on the signed session (with renewal on: one check-in near the end of each session lifetime, a renewal once it has run out). `On`: online check-ins via `/auth/heartbeat` every interval, which pick up a revocation, an expiry or a device reset (not two copies on one device ID) |
| `heartbeatInterval` | `int` | no | `900` | Seconds between background checks (minimum `10`). With online check-ins enabled, revocations apply on the next check-in. An interval of at least half the session TTL prints a warning to `std::cerr` at construction |
| `apiBaseUrl` | `std::string` | no | `kDefaultApiBaseUrl` (`https://auth.authforge.cc`) | API base URL. Must be `https://`; `http://` only for `127.0.0.1`, `::1` or `localhost`, any other `http://` URL throws `std::invalid_argument` |
| `onFailure` | `std::function<void(const std::string&, const std::exception*)>` | no | `nullptr` | Failure callback for `Login` / background checks (not used by `ValidateLicense`, `SelfBan` or `ActivateOffline`). If null, nothing exits: a failed `Login` returns `false` (`GetLastFailure()` says why), a transient background check failure prints `AuthForge: background check failed (<code>); retrying next interval` and check-ins continue, and a definitive one ends the session and prints `AuthForge: session ended (<code>)` |
| `requestTimeout` | `int` | no | `15` | HTTP timeout (seconds); connecting must take at most the smaller of this and 10 s |
| `ttlSeconds` | `int` | no | `0` (server default: 86400) | Requested grace period duration in seconds (the session token lifetime). `0` means "server default" (24h). Server clamps to `[3600, 604800]` (1h to 7d); preserved across check-ins and renewals. |
| `hwidOverride` | `std::string` | no | `""` | Optional custom HWID/subject string. When non-empty (for example `tg:123456789`), the SDK sends it instead of deriving the HWID from the OS machine id. |

For Telegram/Discord bot flows, prefer immutable IDs (`tg:<user_id>`, `discord:<user_id>`) instead of usernames.

Setters and accessors:

| Member | Default | Description |
|--------|---------|-------------|
| `SetAutoRenew(bool)` | `true` | Session renewal: refresh near the end of the TTL, renew a session that ran out or that a check-in answered `session_expired`. Call before `Login()`. `false`: the session ends with `session_expired` at the end of its TTL, as in 2.0.1 |
| `SetExitOnFailure(bool)` | `false` | `true` restores 2.0.1's `std::exit(1)` when `Login` fails or a definitive background failure arrives without `onFailure`, or when `onFailure` throws (`std::quick_exit(1)` from the background thread, `std::_Exit(1)` on macOS). `LoginFromFile` never exits |
| `SetAppVersion(const std::string&)` | none | The version of your own app, for example `2.4.1`. Sent with `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()`, and recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Call before `Login()`; without it nothing is sent. |
| `SetOnMessage(std::function<void(const AppMessage &)>)` | none | Receives each new message you wrote to your users in the dashboard. Call before `Login()`. |
| `SetMessageStatePath(const std::string&)` | a file in the user's data folder | The file in which the SDK remembers which show-once messages were delivered. By default one file per app in the user's own data folder; `SetMessageStatePath("")` writes no file, and such a message then comes once per start. Call before `Login()`. |
| `GetLastFailure()` | none | `std::optional<authforge::AuthForgeFailure>` (`reason`, `code`, `message`, `killSwitchMessage`), recorded with or without `onFailure`; cleared by a successful `Login`, `LoginFromFile` or `ActivateOffline` |
| `GetHwidSource()` | | `"machine-id"`, `"legacy"` (no OS machine id could be read in the constructor and again at the first use of the HWID; the reason is then printed to `std::cerr`) or `"override"`; `"unavailable"` on a machine without a usable device ID (every call that needs the HWID then fails with `hwid_override_required`) |

Session lifetime: the signed expiry minus the signed timestamp, counted from receipt on a monotonic clock and the wall clock, whichever has advanced more; setting the clock back does not extend a session, and time asleep counts. `IsAuthenticated()` turns `false` as soon as it is over.

## Migrating from heartbeatMode

Earlier versions took a `std::string heartbeatMode` (`"LOCAL"` or `"SERVER"`) as the 4th constructor parameter:

- `"LOCAL"` maps to the default (grace period behavior): drop the argument entirely.
- `"SERVER"` maps to `authforge::OnlineHeartbeat::On`.

The old string-mode constructors still work and behave exactly as before, but they emit a deprecation warning at compile time. Never describe the grace period as a "LOCAL mode" or "offline mode"; it is the default behavior of every activated session.

## Billing model

- Each `Login()` or `ValidateLicense()` calls `/auth/validate` and costs **1 credit**.
- Online check-ins cost **1 credit per 10 successful calls** (billed on every 10th successful check-in of the license).
- **A renewal (`/auth/renew`) costs 1 credit**, like a validate, and never takes a seat (a device whose seat was reset loses its session with `hwid_mismatch`).
- The default grace period policy with renewal on (the default) sends one check-in near the end of each session lifetime (a tenth of a credit) and a renewal only when the session ran out before it could be refreshed (offline for the last fifth of the session, asleep past its end) or a check-in was answered `session_expired`. With `SetAutoRenew(false)` it makes no network calls after activation and costs nothing until the next activation.
- **1 offline file mint = 1 credit** (charged to the operator when the file is minted). `LoginFromFile()` / `VerifyLicenseFile()` cost nothing.
- **1 new offline activation = 2 credits; re-activating the same machine is free** (`ActivateOffline()`, charged to the app owner).
- Keep the check-in interval at or above 10 seconds. `/auth/heartbeat` is limited to 6 requests/minute per license key; cost still scales with how many check-ins you send.
- Revocations take effect on the **next** check-in or renewal regardless of interval.

## Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `Login(const std::string&)` | `bool` | Activates the license online and starts the background check loop. `false` on failure; `GetLastFailure()` (or `onFailure`) says why |
| `ValidateLicense(const std::string&)` | `ValidateLicenseResult` | Same validate + signatures; no session/background checks; **never** calls `onFailure` or `std::exit`. On failure match on `errorCode` (`revoked`, `network_error`, `timeout`, ..., never a sentence) and show `errorMessage` |
| `SelfBan(licenseKey = "", sessionToken = "", revokeLicense = true, blacklistHwid = true, blacklistIp = false)` | `bool` | Tamper response: blacklists the HWID (the caller's IP only with `blacklistIp = true`) and, with a session, revokes the license. `true` on success; throws `authforge::AuthForgeError` when refused or unreachable, `std::invalid_argument` before any request (`offline_session`, `missing_license_key`); never calls `onFailure` |
| `LoginFromFile(const std::string&)` | `bool` | Offline mode: verifies a `.authforge` file locally (no network), authenticates the client, never starts background checks. Failures -> `onFailure("offline_login_failed", &exc)` (`exc.what()` = code) and `GetLastFailure()` + `false`; never `std::exit` |
| `ActivateOffline(const std::string& licenseKey, const std::string& path = "")` | `OfflineActivationResult` | Self-serve offline activation: one online call, verifies the returned file, writes it atomically to `path` (if non-empty), then authenticates exactly like `LoginFromFile`. Throws `authforge::AuthForgeError` on failure (`std::invalid_argument` for an empty key, before any request); never calls `onFailure` or `std::exit` |
| `VerifyLicenseFile(const std::string&, long long nowEpochMs = 0)` | `VerifyLicenseFileResult` | Same offline checks without changing client state |
| `GetOfflineLicense()` | `std::optional<OfflineLicense>` | `jti`, `expiresAt`, `hwidPolicy`, … of the offline file in use |
| `GetSessionKind()` | `SessionKind` | `SessionKind::Online`, `SessionKind::Offline`, or `SessionKind::None` when logged out |
| `GetHwid()` | `const std::string&` | HWID this client sends; the customer reports it so the operator can mint a bound file. Fixed for the life of the client; the first call may read the OS machine id once more and can block (up to 15 s on macOS, 10 s on Linux and Windows, only when the constructor could not read it). Empty when `GetHwidSource()` is `unavailable`. Never throws |
| `GetHwidSource()` | `const std::string&` | Where the HWID comes from: `machine-id`, `legacy` or `override`; `unavailable` when this machine has no usable device ID |
| `SetAutoRenew(bool)` / `SetExitOnFailure(bool)` / `GetLastFailure()` | | See "Setters and accessors" above |
| `CreateActivationRequest(const ActivationRequestOptions& = {})` | `std::string` | Unsigned `.authforge-request` for this machine. No network, no secret, callable before `Login()`. Hostname omitted unless `includeMachineName` |
| `Logout()` | `void` | Stops background checks and clears state |
| `IsAuthenticated()` | `bool` | Whether a session is running: an online session with lifetime left, or an offline file not past its `expiresAt`. A pure query; it never ends the session |
| `GetSessionDataJson()` | `std::optional<std::string>` | Payload JSON string |
| `GetAppVariablesJson()` | `std::optional<std::string>` | App variables JSON from the last `Login()` or renewal; kept across online check-ins |
| `GetLicenseVariablesJson()` | `std::optional<std::string>` | License variables JSON from the last `Login()` or renewal; kept across online check-ins |
| `GetUpdatesUntil()` | `std::optional<std::string>` | End of the license's update window (ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file; `std::nullopt` when the license has none. The SDK decides nothing from it |
| `GetAppMessages()` | `std::vector<AppMessage>` | The current messages of the app's owner, in the dashboard's order, delivered ones included |
| `GetMinAppVersion()`, `GetLatestAppVersion()` | `std::optional<std::string>` | The oldest version of the app still supported and the newest one, as its owner set them |
| `IsUpdateRequired()`, `IsUpdateAvailable()` | `UpdateCheck` | Whether `SetAppVersion` is older than the minimum and than the newest version; `UpdateCheck::Unknown` when the SDK cannot tell. Only reported |

## Error codes the server can return

Full set: invalid_app, app_secret_required, invalid_key, expired, revoked, hwid_mismatch, no_credits, demo_quota_exceeded, app_burn_cap_reached, blocked, rate_limited, replay_detected, app_disabled, session_expired, revoke_requires_session, bad_request, malformed_request, system_error, kill_switch and signed_out (only from a signed refusal, see the notes), and from `/auth/offline/activate`: offline_activation_disabled, offline_activation_requires_perpetual, offline_activation_requires_seats, offline_activation_limit_reached. Unknown snake_case codes are passed through unchanged.

`hwid_override_required` is not a server code: the SDK reports it before any request on a machine without a usable device ID (see Failure handling).

Non-2xx responses with a JSON body surface the clean code on both `Login` and check-ins (`exc->what()` is `invalid_key`, not `http_error_401: {...}`). Only non-JSON error pages become `http_error_<status>`.

Notes:
- `replay_detected` comes from `/auth/validate` and `/auth/renew` (renewal runs validate's checks). `rate_limited` can be returned by `/auth/validate`, `/auth/renew` and `/auth/heartbeat` (heartbeat is license-limited at 6/min and has no app-layer IP limit).
- `app_burn_cap_reached` means the app's configured credit burn cap is hit; `revoke_requires_session` means a pre-session self-ban tried to revoke a license (only session-authenticated self-ban can revoke).
- `session_expired` is reported when a session's lifetime is over and it was not renewed (renewal off, or the renewal failed); the session is cleared and the app must activate online again. A check-in answered `session_expired` is renewed first when renewal is on.
- `kill_switch` (the app's owner switched the app off for its users) and `signed_out` ("sign out everywhere" on the license; a new `Login()` works) are reported only from a refusal the server signed for this very request. Both are definitive: at a check-in or a renewal the session is cleared before `onFailure` runs. A `Login()` refused with `kill_switch` starts no session and leaves a session the client still holds from an earlier `Login()`, which ends at its own next check-in or renewal. `killSwitchMessage()` of the `AuthForgeError` (also `GetLastFailure()->killSwitchMessage` and `ValidateLicenseResult::killSwitchMessage`) is the owner's text for the app's users, or empty. An answer that carries either code without a valid signature is `unexpected_response` (transient) and ends no session.

## Common patterns

### Reading license variables (feature gating)

```cpp
if (auto json = client.GetLicenseVariablesJson()) {
  std::cout << "licenseVariables=" << *json << "\n";
}
```

Parse the JSON string with your JSON library, then read keys for gating.

### Graceful shutdown

```cpp
client.Logout();
```

### Offline license file (air-gapped machine, only when asked)

```cpp
// Step 1 (customer machine): print the HWID so the operator can bind the file to it.
std::cout << client.GetHwid() << "\n";

// Step 2 (operator): mint the .authforge file in the dashboard or via
// POST /v1/licenses/{licenseKey}/offline-files and deliver it out-of-band.

// Step 3 (customer machine): authorize with the file. No network, no check-ins.
if (!client.LoginFromFile("license.authforge")) {
  // onFailure already received ("offline_login_failed", &exc) where exc.what() is one of
  // bad_armor | bad_signature | unsupported_version | malformed_payload | wrong_app | expired | hwid_mismatch
  return 1;
}
```

Offline file error codes (in check order): `bad_armor`, `bad_signature`, `unsupported_version`, `malformed_payload`, `wrong_app`, `expired`, `hwid_mismatch`.

### Self-serve offline activation (activate once, then offline forever; only when asked)

```cpp
// An online call. The client sends the App Secret only when it has one ("" if the app does not require it).
if (!(std::filesystem::exists(licensePath) && client.LoginFromFile(licensePath))) {
  const std::string key = PromptForKey(); // your UI
  try {
    client.ActivateOffline(key, licensePath); // verifies, writes atomically, starts an offline session
  } catch (const authforge::AuthForgeError &e) {
    if (e.code() == "offline_activation_limit_reached") {
      ShowError("This license is on its maximum number of machines. Please contact the vendor.");
    } else {
      ShowError("Activation failed: " + e.code()); // e.isTransient(): offer a retry
    }
    return 1;
  }
}
```

- Costs 2 credits per **new** machine (charged to the app owner); the same machine re-activating gets the identical file back for free.
- Definitive codes: `offline_activation_disabled` (app has not opted in), `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached` (contact the vendor; HWID resets do not free machine slots), `hwid_mismatch` (no free seat), `offline_file_rejected` (the returned file failed local verification; `what()` carries the verifier reason).
- Transient: `file_write_failed` (could not write `path`), `unexpected_response`, `no_credits`, `rate_limited`, `invalid_key`, network errors, ...
- On failure nothing is written, an existing file at `path` is untouched, and the client is not authenticated.
- A refund or revoke disables the license online but **cannot reach files already issued**.

### Update window (paid upgrades, a year of updates; only when asked)

A license can carry `updatesUntil`, the date up to which the customer gets new versions. It is signed and reported; the SDK never refuses a license because of it. Gate on it only when the user asks for paid upgrades or an update window, and compare it with a build date the build writes into the app, never with the current time:

```cpp
// kBuildDate: an ISO 8601 string your build writes into the app
// after Login(), LoginFromFile() or ActivateOffline()
if (const std::optional<std::string> updatesUntil = client.GetUpdatesUntil()) {
  const auto windowEnd = authforge::ParseIso8601Ms(*updatesUntil);
  const auto built = authforge::ParseIso8601Ms(kBuildDate);
  if (windowEnd && built && *built > *windowEnd) {
    // this build is outside the customer's update window
  }
}
```

`std::nullopt` means the license has no window (do not treat it as ended). `ValidateLicense()` returns the same value as `updatesUntil` on a successful result.

### Remote messages and the minimum version (only when asked)

The app's owner writes messages and sets a minimum version in the dashboard (the app's Settings, Messages). Both are signed and only reported; the app decides what to show or block:

```cpp
// Both before Login().
client.SetAppVersion(kAppVersion);
client.SetOnMessage([](const authforge::AppMessage &message) {
  PostToUiThread([message] { ShowNotice(message.title, message.body); }); // plain text
});
if (client.Login(licenseKey) && client.IsUpdateRequired() == authforge::UpdateCheck::Yes) {
  ShowNotice("Update needed", "Version " + client.GetMinAppVersion().value_or("") + " or newer is supported.");
}
```

`SetOnMessage` gets each message once per client, before the login call returns or from a background check. The SDK remembers delivered show-once messages in a file of its own in the user's data folder; `SetMessageStatePath` names another one, and `SetMessageStatePath("")` writes none. `GetAppMessages()` lists all current ones. `IsUpdateRequired()` is `UpdateCheck::Unknown` when the SDK cannot tell (no session, or `SetAppVersion` missing or not one to four whole numbers joined by dots); do not treat that as outdated.

### Kill switch (only when asked)

The app's owner can switch the app off for everyone in the dashboard, with a short message. The SDK reports it; the app decides what to do:

```cpp
[&shutdownRequested](const std::string &reason, const std::exception *exc) {
  const auto *e = dynamic_cast<const authforge::AuthForgeError *>(exc);
  if (e != nullptr && e->code() == "kill_switch") {
    const std::string &text = e->killSwitchMessage(); // plain text; empty when the owner wrote none
    PostToUiThread([text] { ShowNotice(text.empty() ? "This app is not available at the moment." : text); });
    shutdownRequested = true; // the SDK never ends the process for this
  }
}
```

It arrives at the next `Login()`, refresh or renewal in the default mode (at most one session lifetime later), and within one `heartbeatInterval` with `authforge::OnlineHeartbeat::On`. An offline file never learns of it.

### Failure handling

`onFailure(reason, exc)` receives `reason` = `login_failed`, `heartbeat_failed` or `offline_login_failed`, and `GetLastFailure()` keeps the last one (`reason`, `code`, `message`) with or without a callback. Nothing exits the process unless `SetExitOnFailure(true)` is called. There is no `network_error` reason: network failures arrive as `heartbeat_failed` / `login_failed` with code `network_error` or `timeout`. For online APIs `exc` is an `authforge::AuthForgeError` with `code()`, `isTransient()` and `isFatal()`; for server codes `exc->what()` equals the code, except for a `rate_limited` answer that says which limit was hit and for `app_secret_required`, whose `what()` also says what to change (both below). `authforge::IsTransientErrorCode(code)` gives the same classification.

| Class | Codes | Background check behavior |
|-------|-------|---------------------------|
| Definitive | `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required`, `hwid_override_required`, `signature_mismatch`, `kill_switch`, `signed_out`, plus (from `ActivateOffline()` only) `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached`, `offline_file_rejected` | Session cleared (`Logout()`) before `onFailure`; `IsAuthenticated()` is `false`; check-ins stop |
| Transient | Everything else, including `rate_limited`, `system_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, `unexpected_response`, `http_error_<status>`, `network_error`, `timeout` and unknown codes | Session kept; `onFailure` runs; check-ins continue |

- A transient failure after the session's lifetime is over renews the session (renewal on); `session_expired` (definitive) is reported when the renewal fails too, or at once with renewal off. A default-mode refresh or renewal that fails transiently while lifetime is left is not reported.
- On check-ins, `hwid_mismatch` means the HWID is no longer bound to the license (for example after an HWID reset); `blocked` means the HWID or IP is blacklisted or not whitelisted.
- `unexpected_response`: a check-in failure body that is not `{"status":"failed","error":"<code>"}`; never treated as a verdict.
- `app_secret_required`: the app requires its app secret and the client sent none. Definitive, never retried; a renewal answered with it ends the session. `what()` (also `GetLastFailure()->message` and `ValidateLicenseResult::errorMessage`) is `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. `code()`, `GetLastFailure()->code` and `ValidateLicenseResult::errorCode` stay exactly `app_secret_required`: match on the code, show the message.
- `hwid_override_required`: the SDK's own code, before any request. The OS machine id cannot be read on this machine and the fallback fingerprint has neither a network address nor a disk serial, so it would be the same on every machine with that processor (a Linux container without `/etc/machine-id` and without a network interface, for example). `GetHwidSource()` is `unavailable` and `GetHwid()` is empty. `Login()` returns `false` with this code, `ValidateLicense()` returns it in `errorCode`, `ActivateOffline()`, `SelfBan()` and `CreateActivationRequest()` throw an `AuthForgeError` with it, `LoginFromFile()` refuses a file bound to devices with it, and `VerifyLicenseFile()` reports such a file as `hwid_mismatch`. Definitive: do not retry; pass `hwidOverride` with an identifier assigned to each instance. The override is a new HWID. The seat stays with the old fallback HWID, so on a license with no free seat the first start with the override is refused with `hwid_mismatch`: reset the license's HWIDs when you roll the override out. Instances that shared one fallback HWID each take a seat of their own from then on, so give the license as many seats as it has instances. One case decides nothing: when the fingerprint has no network address and its disk command did not answer within 10 s, the call fails with this code and a message that says so, and the next call that needs the HWID reads again (and `VerifyLicenseFile()`, which reports a bound file as `hwid_mismatch` in that state, may accept the same file then).
- `signature_mismatch`: the response signature does not verify, or a correctly signed validate, renewal or check-in response names another `hwid` or `licenseKey` than this client's (`what()` is then `signature_mismatch: signed response is for a different device or license`).
- `rate_limited`: when the server's answer says which limit was hit, `what()` (also `GetLastFailure()->message` and `ValidateLicenseResult::errorMessage`) is a sentence such as `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`. `code()` and `ValidateLicenseResult::errorCode` stay exactly `rate_limited`: match on the code, show the message, never compare `what()` with `"rate_limited"`. The text comes from the server's unsigned answer and is for display only; do not parse it, and do not wait on the time it names. An older server gives the bare `rate_limited`.
- Retries: `rate_limited` (or a 429 with no error code) is retried after 2s, then 5s, whatever `retryAfter` the answer carries; a request that got no HTTP answer at all (refused, reset, timed out) is sent once more after 2s. Every attempt carries a fresh nonce, and any HTTP answer is final. `no_credits`, `demo_quota_exceeded` and `app_burn_cap_reached` are not retried. An answer over 1 MiB is refused (`network_error`).

```cpp
[&licenseLost](const std::string &reason, const std::exception *exc) {
  if (auto* e = dynamic_cast<const authforge::AuthForgeError*>(exc); e && e->isTransient()) return;
  std::cerr << "AuthForge: " << reason << (exc ? std::string(": ") + exc->what() : "") << "\n";
  licenseLost = true; // std::atomic<bool> the main loop checks before saving and returning
}
```

`std::exit(1)` inside `onFailure` is a last resort: it skips stack destructors on every thread, so save the user's work first.

Thread safety: background `onFailure` calls run on the heartbeat thread with no SDK lock held. Calling `Logout()` / `IsAuthenticated()` from the callback, or destroying the client inside it, is safe. The destructor stops and joins the heartbeat thread; a check-in or renewal in flight is aborted, so it does not wait for the network.

## Do NOT

- Do not render `killSwitchMessage()` as HTML or Markdown, and do not exit before the user has seen it: it is plain text the app's owner wrote for them
- Do not treat `unexpected_response` as the kill switch: an answer that claims `kill_switch` without a valid signature is a transient failure, and the SDK keeps the session
- Do not render a message's `title` or `body` as HTML or Markdown: they are plain text
- Do not end the app because of `IsUpdateRequired()` unless the user asks for that; the usual reading is a notice with a way to update
- Do not add the app secret to a build whose app does not require it; pass `""`; the app ID and the public key are not secrets, and the build then contains nothing secret. Ask the user whether their app requires the app secret (a new app does not; dashboard: the app's Settings, General, "App secret requirement") instead of guessing
- Do not hardcode the app secret as a plain string literal in source when the app does require it; use environment variables or encrypted config
- Do not treat `app_secret_required` as a network blip or retry it; it is definitive: the app requires its app secret and the client has none; pass the app secret, or the app owner stops requiring it in the dashboard
- Do not embed the App Secret in air-gapped / `LoginFromFile()` builds; pass `""`; verification only needs app id + public key
- Do not call `ActivateOffline()` on every launch; try `LoginFromFile()` first and activate only when there is no valid file
- Do not assume the SDK stops the app when the license is lost: nothing exits the process unless `SetExitOnFailure(true)` is called. Set `onFailure` (or check `IsAuthenticated()`) and shut down yourself; without either, a revoked app keeps running with only a stderr line (`AuthForge: session ended (<code>)`)
- Do not call `std::exit` from `onFailure` as the normal shutdown path; set a `std::atomic<bool>` (or post to the UI thread) so the main thread can save work and exit cleanly
- Do not call `Login` on every app action; call once at startup, the background checks handle the rest
- Do not pass the deprecated `heartbeatMode` strings (`"LOCAL"` / `"SERVER"`) in new code; use the default for grace period behavior or `authforge::OnlineHeartbeat::On` for online check-ins
- Do not enable online check-ins if the app loses internet access after initial activation; the default grace period behavior covers that case within the session TTL
- Do not treat the grace period as persistent offline licensing; it is session continuation after one successful online activation, and revocations are only picked up at the next online validate, check-in or renewal
- Do not use an `http://` base URL except for a server on this machine (`127.0.0.1`, `::1`, `localhost`); any other is refused at construction with `std::invalid_argument`
- Do not pass `blacklistIp = true` to `SelfBan()` unless the publisher asks for it; an IP address is often shared (an office, a school, a carrier's NAT), and the default (`false`) matches the server's
- Do not reach for `LoginFromFile()` unless the user explicitly needs air-gapped / offline-file licensing; the default is online `Login()` + grace period
- Do not expect an online revoke to disable an offline file that is already on a customer machine; the file stays valid until its own `expiresAt`; prefer short expiries and HWID-bound files
- Do not mint or accept `hwid.mode: "any"` files casually; anyone who copies an unbound file has a working license
- Do not call `LoginFromFile()` with another app's public key or app id; the file is rejected with `bad_signature` / `wrong_app` by design
- Do not try to build `.authforge` files client-side; only the AuthForge cloud holds the signing key; there is no BYO issuer
- Do not call `SelfBan()` or any other online method after `LoginFromFile()`; an offline session has no server session (`GetSessionKind()` is `SessionKind::Offline`), so `SelfBan()` throws `std::invalid_argument("offline_session")` without contacting the server, and online check-ins never start; machines that can reach AuthForge should use online `Login()`
- Do not bind an offline file to an HWID reported by a pre-2.0 SDK; since HWID v2 every AuthForge SDK reports the same HWID for the same app id and machine (derived from the OS machine id), but older HWIDs differ and files bound to them must be re-issued. Cloned VM images and containers share the OS machine id, and so the HWID: regenerate the machine id per clone (sysprep on Windows; on Linux remove `/etc/machine-id` and run `systemd-machine-id-setup`; do not bake one into a container image or mount the host's), or pass a per-instance HWID override with an identifier you control

## Activation request vectors

`activation_request_vectors.json` is generated by `authforge-node/generate_activation_request_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos and `platform/frontend/src/test/fixtures/activation_request_vectors.json` in the same change. The vector `sdk` value is a frozen encoding fixture, not the live SDK tag.

`hwid_vectors.json` (HWID v2 conformance, version 3: `hwid`, `normalize`, `ioreg`, `regQuery`, `report`, `macosDiskInput` and `unusable`) is generated by `authforge-node/generate_hwid_vectors.mjs` and copied unmodified into every SDK repo; `tests/hwid_vectors_test.cpp` runs it. HWID = `sha256("authforge-hwid-v2|" + appId + "|" + machineId)`; the legacy MAC + CPU + disk serial fingerprint is only the `legacy:` fallback and must not be changed (its commands run without a shell, and `tests/hwid_vectors_test.cpp` checks that they derive what 2.0.1's shell-based runner derived; which network address is taken and its text form, and the processor's name, are held by `FirstLinkAddress`, `LinuxMacAddressIn`, `LinuxCpuInfo` and `WindowsCpuInfo` and by the test's copy of 3.2.0's readers). One input was changed, in 3.3.0, because it was never stable: on macOS the disk input is the volume UUID of the data volume from `system_profiler SPStorageDataType` (`MacosDiskInput`, pinned by the `macosDiskInput` vectors), no longer the first 256 characters of that report, which hold the free space.

A client that could not read the OS machine id in the constructor decides nothing then: the first call that needs the HWID (`Login()`, `ValidateLicense()`, `GetHwid()`, `GetHwidSource()`, `CreateActivationRequest()`, `VerifyLicenseFile()`, `LoginFromFile()`, `ActivateOffline()`, `SelfBan()`) reads it once more and uses it when that works. Only when that fails too does the SDK fall back to `legacy:<pre-2.0 fingerprint>`; `GetHwidSource()` then returns `"legacy"` and one stderr line names the reason (written after the HWID is decided). That first call can block: the second read takes up to 5 s on macOS (`ioreg`) and no time on Linux and Windows, and only when it fails too the fingerprint's disk command (`system_profiler`, `lsblk`, `WMIC.exe`) runs for up to 10 s. The HWID never changes during the life of a client. `GetHwid()` and `GetHwidSource()` never throw: a call that could not decide the HWID returns an empty string and `unavailable`, and the next call reads again. A computer on which 3.2.0 could not read the machine id when the client was created, but on which the read at the first use works, was on its fallback HWID with 3.2.0 and has its machine-id HWID from 3.3.0: it changes HWID once. On a license with a free seat it takes one more seat. On a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset: by you in the dashboard or through the Developer API, or by the customer in the self-service portal, where your reset policy allows it. After that it stays on the machine id. A machine on which the machine id cannot be read at the first use either keeps its HWID, except a Mac on the fallback (one new HWID, from the data volume's UUID) and a machine without a usable device ID (refused). `Login()`, `ValidateLicense()`, a renewal and `ActivateOffline()` also send `hwidSource` and, with it, `hwidRead` (`first`, `retry`, `late`) or `hwidFallbackReason` and `hwidFallbackAddress`: fixed words that AuthForge records in the auth log and decides nothing from. Do not branch on them and do not send your own. For containers and other machines without an OS machine id, pass `hwidOverride`. A fingerprint with neither a network address nor a disk serial is not used at all: such a machine has no HWID and every call that needs one fails with `hwid_override_required` (the `unusable` vectors pin which fingerprints those are). Do not catch that code and retry, and do not invent an HWID from other machine properties to get around it.

`session_scenario_vectors.json` (the cross-SDK session scenarios: login, background checks, lost answers, the clocks, renewal, the kill switch and sign out everywhere) is generated in the Node SDK and copied unmodified into every SDK repo; `tests/session_scenarios_test.cpp` runs it against a fake server on `127.0.0.1`.

`signed_failure_vectors.json` (the refusals the server signs, and the answers that only look like them) comes from the AuthForge server's tests (`platform/backend/tests/fixtures/signed-failure-vectors.json`) and is copied unmodified into every SDK repo; `tests/signed_failure_vectors_test.cpp` runs it.
