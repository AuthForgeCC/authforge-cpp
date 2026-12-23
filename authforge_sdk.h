#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <unordered_set>
#include <string>
#include <utility>
#include <vector>

/// SDK version. Must equal the CMake project version (the configure step and
/// the tests check it). Sent to the AuthForge API on every request as
/// `X-AuthForge-SDK: authforge-cpp/<version>`.
#define AUTHFORGE_SDK_VERSION "3.2.0"

namespace authforge {

/// True unless `code` is a definitive AuthForge verdict. Definitive codes:
/// revoked, expired, hwid_mismatch, blocked, session_expired,
/// malformed_request, app_disabled, invalid_app, app_secret_required (the app
/// requires its app secret and the client has none), kill_switch and
/// signed_out (the app's owner turned on the kill switch, or signed every
/// device out of the license; the SDK reports these two only from a refusal
/// the server signed for the request, see AuthForgeError), the self-serve
/// offline activation refusals (offline_activation_disabled,
/// offline_activation_requires_perpetual, offline_activation_requires_seats,
/// offline_activation_limit_reached) and the SDK-local signature_mismatch
/// (also reported when a signed validate response names another HWID or
/// license key than the ones this client sent), offline_file_rejected and
/// hwid_override_required (this machine has no usable device ID and the
/// client has no hwidOverride; no request is sent). Everything else
/// (http_error_N, network_error, timeout, no_credits, rate_limited, unknown
/// codes, ...) is transient.
bool IsTransientErrorCode(const std::string &code);

/// Error thrown by the online APIs and passed to onFailure. For server codes
/// what() equals code(), with two exceptions. For a rate_limited answer in
/// which the server names the limit, what() is a sentence for the developer,
/// such as "rate_limited: this license was checked more than 20 times in the
/// last minute; retry in 37 seconds", and code() is still "rate_limited". For
/// app_secret_required (the app requires its app secret and the client sent
/// none), what() is the code followed by what to change
/// ("app_secret_required: this app requires its app secret and the request
/// sent none. Give the client the app secret, or stop requiring it in the
/// AuthForge dashboard: the app's Settings, General, App secret
/// requirement"), and code() is still "app_secret_required". Match on code(),
/// never on what().
///
/// hwid_override_required is a code of the SDK itself, reported before any
/// request: the OS machine id cannot be read on this machine and the
/// fallback fingerprint has neither a network address nor a disk serial, so
/// it would be the same on every machine with this processor. what() is the
/// code, why, and what to change ("hwid_override_required: this machine has
/// no usable device ID: ... Set hwidOverride to an identifier you control.
/// See https://docs.authforge.cc/features/hwid-override"). Definitive: it
/// stays until the client is given an hwidOverride.
///
/// Two codes come only from a refusal the server signed with the app's key
/// for this very request: kill_switch (you turned on the app's kill switch in
/// the dashboard) and signed_out (you signed every device out of the license;
/// the license itself is still good and the next Login() works). Both are
/// definitive. For kill_switch with a message, killSwitchMessage() is the text
/// you wrote in the dashboard and what() is "kill_switch: " followed by it.
/// The SDK takes the code and the text only from a signed part it has
/// verified: an answer whose signed part does not verify, or was signed for
/// another request, device, license or app, is unexpected_response (a
/// transient code), and so is the code kill_switch or signed_out in an answer
/// without a signed part.
class AuthForgeError : public std::runtime_error {
public:
  explicit AuthForgeError(const std::string &code) : std::runtime_error(code), code_(code) {}
  AuthForgeError(const std::string &code, const std::string &message)
      : std::runtime_error(message), code_(code) {}
  /// The SDK builds a kill_switch error with this one; an app has no reason to.
  AuthForgeError(const std::string &code, const std::string &message, const std::string &killSwitchMessage)
      : std::runtime_error(message), code_(code), killSwitchMessage_(killSwitchMessage) {}

  const std::string &code() const noexcept { return code_; }
  /// The message the app's owner wrote for the kill switch, as the server
  /// signed it: one line of plain text of up to 200 characters. Show it as
  /// text and never render it as HTML or Markdown. Empty when the owner
  /// wrote none, and for every code other than kill_switch.
  const std::string &killSwitchMessage() const noexcept { return killSwitchMessage_; }
  /// Transient failures keep the session; background check-ins continue.
  bool isTransient() const { return IsTransientErrorCode(code_); }
  /// Definitive failures clear the session and stop background check-ins.
  bool isFatal() const { return !isTransient(); }

private:
  std::string code_;
  std::string killSwitchMessage_;
};

/// A failure the client reported with a reason (see
/// AuthForgeClient::GetLastFailure).
struct AuthForgeFailure {
  /// login_failed, heartbeat_failed or offline_login_failed: the reason
  /// onFailure receives.
  std::string reason;
  /// The error code: the server's (invalid_key, revoked, hwid_mismatch, ...)
  /// or the SDK's own (network_error, session_expired, signature_mismatch,
  /// bad_signature, ...).
  std::string code;
  /// what() of the error (for server codes, the code itself; for a
  /// rate_limited answer that names the limit, the sentence that says so; for
  /// app_secret_required, the code followed by what to change; for
  /// kill_switch with a message, "kill_switch: " followed by the message).
  std::string message;
  /// AuthForgeError::killSwitchMessage() of the error: the text the app's
  /// owner wrote for the kill switch. Empty when there is none, and for
  /// every code other than kill_switch.
  std::string killSwitchMessage;
};

struct ValidateLicenseResult {
  bool valid = false;
  /// When `valid` is false, the server's error code (revoked, ...) or the
  /// SDK's own (network_error, timeout, nonce_mismatch, ...), never a
  /// sentence. Empty when `valid` is true.
  std::string errorCode;
  std::string sessionToken;
  long long expiresIn = 0;
  std::string sessionDataJson;
  std::string appVariablesJson;
  std::string licenseVariablesJson;
  std::string keyId;
  std::optional<std::string> sessionExpiresAt;
  bool licenseExpirationKnown = false;
  /// ISO 8601 when `licenseExpirationKnown` and key is dated; empty when lifetime.
  std::string licenseExpiresAt;
  /// ISO 8601 end of the license's update window; std::nullopt when the
  /// license has none. Compare it with your build's date to decide whether
  /// this customer is entitled to the version. The SDK decides nothing from it.
  std::optional<std::string> updatesUntil;
  std::optional<int> maxHwidSlots;
  std::optional<int> hwidCount;
  std::optional<std::string> licenseLabel;
  /// What went wrong, in words, when `valid` is false: what() of the error.
  /// The same text as `errorCode` except where the error says more than its
  /// code: a rate_limited answer that names the limit ("rate_limited: this
  /// license was checked more than 20 times in the last minute; retry in 37
  /// seconds"), app_secret_required (which adds what to change), a
  /// signature_mismatch for another device or license, a network failure
  /// ("url_error: ..." with what the connection reported), kill_switch with
  /// a message ("kill_switch: " followed by it), and unknown_error
  /// (the text of an exception that is not the SDK's). Show it; match on
  /// `errorCode`. Empty when `valid` is true.
  std::string errorMessage;
  /// When `errorCode` is kill_switch: the text the app's owner wrote for the
  /// kill switch (AuthForgeError::killSwitchMessage()), one line of plain
  /// text of up to 200 characters, to be shown as text. Empty when the owner
  /// wrote none, and for every other code.
  std::string killSwitchMessage;
};

/// Opt-in policy for online check-ins after a successful activation.
///
/// Off (the default): after the client activates online via /auth/validate it
/// keeps running on the Ed25519-signed session for the duration of the grace
/// period (the session TTL: default 24h, server clamps 1h to 7d). The
/// background loop re-verifies the signed session locally; with session
/// renewal (SetAutoRenew, on by default) it refreshes the session with one
/// check-in near its end and renews it once it has run out, and without it
/// the session ends when the grace period ends.
///
/// On: the client additionally performs online check-ins, periodic calls to
/// POST /auth/heartbeat every heartbeatInterval seconds. A check-in picks up a
/// revocation, an expiry or a device reset; it does not detect two copies
/// running on one device ID.
///
/// Deliberately an enum class rather than bool: a bool fourth parameter would
/// let legacy calls such as AuthForgeClient(a, b, key, "LOCAL") silently bind
/// through the const char* to bool standard conversion.
enum class OnlineHeartbeat { Off, On };

/// Kind of session the client currently holds: an online server session
/// (Login), an offline license file (LoginFromFile), or none.
enum class SessionKind { None, Online, Offline };

// ---------------------------------------------------------------------------
// Offline license files (`.authforge`)
//
// A cloud-minted, Ed25519-signed document for machines that never phone home.
// This is a SEPARATE mode from the grace period: the grace period continues a
// signed session after one online activation, while an offline file is
// verified locally with only the app public key and the machine HWID. Nothing
// here performs network I/O or starts online check-ins.
//
// Format (version 1): PEM-style armor with informational headers, a base64
// JSON payload wrapped at 64 columns, and a detached Ed25519 signature over
// the UTF-8 bytes of the base64 payload string (body lines joined, whitespace
// removed) - the same contract as /auth/validate.
// ---------------------------------------------------------------------------

/// The only `.authforge` format version this SDK accepts.
constexpr int kOfflineLicenseFileVersion = 1;

/// HWID binding policy embedded in a `.authforge` file.
struct OfflineHwidPolicy {
  /// "bound" (verify only when the local HWID is in `hwids`) or "any".
  std::string mode;
  std::vector<std::string> hwids;
};

/// Verified content of a `.authforge` file.
struct OfflineLicense {
  std::string appId;
  std::string licenseKey;
  /// Unique id of this minted file.
  std::string jti;
  /// App signing key id that signed the file.
  std::string keyId;
  std::string issuedAt;
  /// ISO 8601 file expiry; std::nullopt for a lifetime file.
  std::optional<std::string> expiresAt;
  OfflineHwidPolicy hwidPolicy;
  std::optional<std::string> label;
  /// True when the payload carried `licenseExpiresAt` (lifetime licenses use JSON null).
  bool licenseExpirationKnown = false;
  /// License expiry when `licenseExpirationKnown` and dated; empty when lifetime.
  std::string licenseExpiresAt;
  /// ISO 8601 end of the license's update window when the file was made;
  /// std::nullopt when it had none.
  std::optional<std::string> updatesUntil;
  /// Raw JSON object text (empty when absent).
  std::string licenseVariablesJson;
  std::string appVariablesJson;
  /// Full decoded payload JSON text (unknown fields preserved).
  std::string payloadJson;
  /// Canonical signed string and its signature.
  std::string payloadBase64;
  std::string signatureBase64;
};

/// Raw armor split into parts.
struct ParsedLicenseFile {
  std::vector<std::pair<std::string, std::string>> headers;
  /// Exactly the string the signature covers.
  std::string payloadBase64;
  std::string signatureBase64;
};

/// Result of VerifyLicenseFile.
struct VerifyLicenseFileResult {
  bool ok = false;
  /// Cross-SDK error code when !ok: bad_armor, bad_signature,
  /// unsupported_version, malformed_payload, wrong_app, expired,
  /// hwid_mismatch (or "read_error: ..." from the client path helpers).
  std::string error;
  OfflineLicense license;
};

/// Parse armored `.authforge` text. Returns std::nullopt when the armor is
/// malformed. Tolerates CRLF, a UTF-8 BOM, any re-wrapping of the base64 body
/// and text before/after the armor.
std::optional<ParsedLicenseFile> ParseLicenseFile(const std::string &text);

/// Verify armored `.authforge` text with NO network access. Check order
/// (fixed across every SDK): bad_armor -> bad_signature -> unsupported_version
/// -> malformed_payload -> wrong_app -> expired -> hwid_mismatch. The
/// signature is checked before the payload JSON is decoded.
///
/// `publicKeys` are raw-32-byte Ed25519 keys in standard base64 (entries may
/// themselves be comma-separated). `hwid` is the local machine id (required
/// for bound files). `nowEpochMs` overrides the clock (tests); 0 means now.
VerifyLicenseFileResult VerifyLicenseFile(
    const std::string &file,
    const std::string &appId,
    const std::vector<std::string> &publicKeys,
    const std::string &hwid,
    long long nowEpochMs = 0);

/// Parse `YYYY-MM-DDTHH:MM:SS[.fff][Z|+HH:MM]` into epoch milliseconds.
std::optional<long long> ParseIso8601Ms(const std::string &value);

/// Result of AuthForgeClient::ActivateOffline (self-serve offline activation).
struct OfflineActivationResult {
  /// The armored `.authforge` text exactly as the server returned it, after
  /// it passed local verification. This is also what was written to `path`.
  std::string file;
  /// Server-suggested file name (`<licenseKey>.authforge`); may be empty.
  std::string fileName;
  /// Unique id of the minted file.
  std::string jti;
  /// True when this machine already had a file: the server returned the same
  /// bytes again and charged no credits.
  bool replay = false;
};

/// A message the app's owner wrote in the AuthForge dashboard, as the server
/// signed it. `title` and `body` are plain text, whatever they look like: show
/// them as text and never render them as HTML or Markdown.
struct AppMessage {
  std::string id;
  std::string title;
  /// May be empty, and may contain line breaks ("\n").
  std::string body;
  /// "info", "warning" or "critical".
  std::string severity;
  /// An https:// address, or std::nullopt.
  std::optional<std::string> link;
  /// The owner wants it shown once on each machine; see SetMessageStatePath.
  bool showOnce = false;
  /// When it stops being current (ISO 8601), or std::nullopt.
  std::optional<std::string> endsAt;
};

/// What AuthForgeClient::IsUpdateRequired and IsUpdateAvailable found.
enum class UpdateCheck {
  /// There is no session, or the owner set a version to compare with but the
  /// app's own version was not given or cannot be compared with it.
  Unknown,
  /// The app is at or above that version, or none is set.
  No,
  /// The app is older than that version.
  Yes,
};

/// Optional fields for AuthForgeClient::CreateActivationRequest.
/// machineName is omitted unless includeMachineName is true.
struct ActivationRequestOptions {
  bool includeMachineName = false;
  bool omitOs = false;
  bool omitSdk = false;
  std::string machineName;
  std::string os;
  std::string sdk;
  std::string licenseKey;
  std::string createdAt;
};

/// Armored `.authforge-request` text from explicit fields. Empty optional
/// strings are omitted from the payload.
std::string FormatActivationRequest(const std::string &appId, const std::string &hwid,
                                    const std::string &createdAt, const std::string &machineName = "",
                                    const std::string &os = "", const std::string &sdk = "",
                                    const std::string &licenseKey = "");

class AuthForgeClient {
public:
  static constexpr const char *kDefaultApiBaseUrl = "https://auth.authforge.cc";

  /// Single-key constructor. The provided string may also be a
  /// comma-separated trust list (current,previous) so callers can roll a key
  /// by re-deploying with an env var change.
  ///
  /// appSecret is optional: pass "" for none. It is needed only while the app
  /// requires its app secret (the app's Settings, General, "App secret
  /// requirement" in the dashboard); such an app answers a request without it
  /// app_secret_required. With "" the client sends no secret on Login,
  /// ValidateLicense, renewal, SelfBan and ActivateOffline, and the build
  /// then contains nothing secret. Also pass "" when the client will only
  /// call LoginFromFile. A non-empty secret is sent as before.
  ///
  /// ttlSeconds requests the grace period duration in seconds for
  /// /auth/validate (how long the app keeps running on the signed session
  /// without contacting AuthForge). 0 means the server default (24h today);
  /// the server clamps requested values to 1h..7d. A heartbeatInterval of at
  /// least half that TTL writes one warning line to stderr here: a session
  /// could run out between two background checks.
  ///
  /// apiBaseUrl must be https://; http:// is accepted only for a server on
  /// this machine (host 127.0.0.1, ::1 or localhost), and any other http://
  /// URL throws std::invalid_argument.
  ///
  /// Nothing exits the process unless SetExitOnFailure(true) is called.
  /// Failures go to onFailure when it is set, and GetLastFailure() keeps the
  /// last one either way. Without onFailure a failed Login() returns false
  /// silently, a transient background check failure writes a one-line
  /// warning to stderr and check-ins continue, and a definitive one ends the
  /// session (IsAuthenticated() turns false, check-ins stop) and writes
  /// `AuthForge: session ended (<code>)` to stderr.
  AuthForgeClient(
      std::string appId,
      std::string appSecret,
      std::string publicKey,
      OnlineHeartbeat onlineHeartbeat = OnlineHeartbeat::Off,
      int heartbeatInterval = 900,
      std::string apiBaseUrl = kDefaultApiBaseUrl,
      std::function<void(const std::string &, const std::exception *)> onFailure = nullptr,
      int requestTimeout = 15,
      int ttlSeconds = 0,
      std::string hwidOverride = "");

  /// Rotation-aware constructor. The first entry should be the *current* key
  /// (it is reflected back through GetPublicKey() for diagnostics);
  /// subsequent entries are still trusted to support overlap windows.
  ///
  /// See the single-key constructor for the onlineHeartbeat and ttlSeconds
  /// (grace period duration) semantics.
  AuthForgeClient(
      std::string appId,
      std::string appSecret,
      std::vector<std::string> publicKeys,
      OnlineHeartbeat onlineHeartbeat = OnlineHeartbeat::Off,
      int heartbeatInterval = 900,
      std::string apiBaseUrl = kDefaultApiBaseUrl,
      std::function<void(const std::string &, const std::exception *)> onFailure = nullptr,
      int requestTimeout = 15,
      int ttlSeconds = 0,
      std::string hwidOverride = "");

  /// Legacy string-mode constructor kept for source compatibility. Validates
  /// heartbeatMode exactly as before (std::invalid_argument unless LOCAL or
  /// SERVER, case-insensitive) and delegates to the OnlineHeartbeat overload.
  [[deprecated("heartbeatMode strings are deprecated: LOCAL maps to the default grace period behavior (drop the argument) and SERVER maps to OnlineHeartbeat::On")]]
  AuthForgeClient(
      std::string appId,
      std::string appSecret,
      std::string publicKey,
      std::string heartbeatMode,
      int heartbeatInterval = 900,
      std::string apiBaseUrl = kDefaultApiBaseUrl,
      std::function<void(const std::string &, const std::exception *)> onFailure = nullptr,
      int requestTimeout = 15,
      int ttlSeconds = 0,
      std::string hwidOverride = "");

  /// Legacy string-mode rotation-aware constructor. See the deprecation note
  /// above; delegates to the OnlineHeartbeat overload.
  [[deprecated("heartbeatMode strings are deprecated: LOCAL maps to the default grace period behavior (drop the argument) and SERVER maps to OnlineHeartbeat::On")]]
  AuthForgeClient(
      std::string appId,
      std::string appSecret,
      std::vector<std::string> publicKeys,
      std::string heartbeatMode,
      int heartbeatInterval = 900,
      std::string apiBaseUrl = kDefaultApiBaseUrl,
      std::function<void(const std::string &, const std::exception *)> onFailure = nullptr,
      int requestTimeout = 15,
      int ttlSeconds = 0,
      std::string hwidOverride = "");

  /// Stops background check-ins and waits for the heartbeat thread. A
  /// background request in flight is aborted and its retry delay cut short,
  /// so this does not wait for the network. Safe to call from inside
  /// onFailure (the thread is detached instead of joined).
  ~AuthForgeClient();

  AuthForgeClient(const AuthForgeClient &) = delete;
  AuthForgeClient &operator=(const AuthForgeClient &) = delete;

  /// Returns the configured trust list. Useful for tests and observability.
  const std::vector<std::string> &GetPublicKeys() const noexcept { return publicKeys_; }

  /// Session renewal, on by default. Call before Login().
  ///
  /// On: the background check keeps a session going past its lifetime (the
  /// session TTL). In the default mode it sends one check-in
  /// (POST /auth/heartbeat, billed as a check-in: every 10th per license
  /// costs a credit) once at most max(lifetime / 5, 2 * heartbeatInterval)
  /// is left; one that fails transiently is not reported and the next
  /// interval tries again. A session that has run out, or a check-in answered
  /// session_expired (in either mode), is renewed with POST /auth/renew
  /// (1 credit, like a login; it never takes a new seat). The renewal sends
  /// the session token it renews, which the server needs after "sign out
  /// everywhere". A renewal replaces the session and both variable maps. A
  /// definitive answer ends the session as before; a check-in answered
  /// signed_out is one, and is not renewed.
  ///
  /// Off: no request is made for this; the session ends with session_expired
  /// at the end of its lifetime, as in 2.0.1.
  ///
  /// Either way the lifetime is measured on this machine from the signed
  /// timestamp and expiry: setting the clock back does not extend a session
  /// (a monotonic clock keeps counting) and time asleep counts.
  void SetAutoRenew(bool enabled) noexcept;

  /// Off by default. On restores the 2.0.1 behaviour exactly: the process
  /// exits with status 1 when Login() fails without onFailure, when a
  /// definitive background failure has no onFailure, and when onFailure
  /// throws. From the background thread the exit is std::quick_exit(1)
  /// (std::_Exit(1) on macOS, which has no quick_exit): static destructors
  /// do not run there while main() is still running, and buffered output is
  /// not flushed. Off, a throwing onFailure is ignored. LoginFromFile never
  /// exits.
  void SetExitOnFailure(bool enabled) noexcept;

  /// The version of your own app, for example "2.4.1". Not set by default,
  /// and then nothing is sent. Sent as appVersion with Login(),
  /// ValidateLicense(), a renewal and ActivateOffline(), and recorded in the
  /// app's auth log; AuthForge decides nothing from it. Up to 64 characters:
  /// ASCII letters, digits, spaces and . _ + - ( ), starting with a letter or
  /// a digit; the server ignores a value of another form. Call before
  /// Login(); "" clears it.
  void SetAppVersion(const std::string &version);

  /// Called with each new message of the app's owner: on Login(),
  /// LoginFromFile() and ActivateOffline() before they return, and on the
  /// background thread after a check that brought one. Each message once per
  /// client, by its id. A `showOnce` message is delivered once across restarts
  /// (see SetMessageStatePath). Call
  /// before Login(); the callback should return soon. An exception it throws
  /// is written to stderr as one line; nothing else happens, except that a
  /// `showOnce` message is then delivered again at the next start. Like
  /// onFailure it runs with no lock held: it may call any method of the client
  /// and, on the background thread, destroy it. The texts are plain text:
  /// never render them as HTML or Markdown.
  void SetOnMessage(std::function<void(const AppMessage &)> onMessage);

  /// The file in which the SDK remembers which `showOnce` messages the callback
  /// has received. Without this call it is a file for this app in the user's
  /// own data folder: %LOCALAPPDATA%/AuthForge/messages on Windows,
  /// ~/Library/Application Support/AuthForge/messages on macOS, otherwise
  /// $XDG_STATE_HOME/authforge/messages or ~/.local/state/authforge/messages.
  /// The SDK creates the file and its folder when the first such message is
  /// delivered; it holds the ids of the messages and nothing else. A file the
  /// SDK did not write is never overwritten. The path is in the system's code
  /// page, as for LoginFromFile(). With "" the SDK writes no file. Call before
  /// Login().
  void SetMessageStatePath(const std::string &path);

  /// The last failure reported with a reason (login_failed, heartbeat_failed,
  /// offline_login_failed), recorded before onFailure runs, with or without a
  /// callback. Lets an app without onFailure learn why Login() returned
  /// false. A successful Login(), LoginFromFile() or ActivateOffline() clears
  /// it; Logout() does not. Failures that are not reported (a default-mode check-in or renewal
  /// that fails transiently) are not recorded.
  std::optional<AuthForgeFailure> GetLastFailure() const;

  /// Returns false when the license is refused or the server cannot be
  /// reached; GetLastFailure() (or onFailure) says why. Throws
  /// std::invalid_argument for an empty key. A client without an app secret
  /// sends the request without one; an app that requires its app secret
  /// answers it app_secret_required (definitive, never retried). On a machine
  /// without a usable device ID (GetHwidSource() is "unavailable") no request
  /// is sent and the failure's code is hwid_override_required.
  bool Login(const std::string &licenseKey);
  /// Same cryptographic validation as Login without persisting session state or starting heartbeats.
  /// For an app that requires the app secret this client does not have,
  /// errorCode is exactly "app_secret_required". On a machine without a
  /// usable device ID no request is sent and errorCode is
  /// "hwid_override_required".
  ValidateLicenseResult ValidateLicense(const std::string &licenseKey);
  /// Reports this device (and, when blacklistIp is true, the caller's IP
  /// address) to AuthForge, revoking the current session's license when
  /// revokeLicense is true. blacklistIp is false by default, as on the
  /// server: an IP address is often shared (an office, a school, a carrier's
  /// NAT), so blocking it can lock out other customers. Uses the current
  /// session token, else licenseKey (or the session's key), with the app
  /// secret when the client has one. Returns true on success.
  /// Throws AuthForgeError when the server refuses or cannot be reached
  /// (app_secret_required when the app requires the app secret and the client
  /// has none), and std::invalid_argument before any request:
  /// "offline_session" on an offline session without a key or token, or
  /// "missing_license_key". On a machine without a usable device ID it
  /// throws AuthForgeError hwid_override_required and sends nothing. Never
  /// calls onFailure and never exits.
  bool SelfBan(const std::string &licenseKey = "",
               const std::string &sessionToken = "",
               bool revokeLicense = true,
               bool blacklistHwid = true,
               bool blacklistIp = false);
  void Logout();
  /// True while the client holds a session that is still running: an online
  /// session with lifetime left (see SetAutoRenew), or an offline license
  /// file whose expiresAt, if it has one, is still ahead. A pure query: it
  /// never ends the session or calls onFailure.
  bool IsAuthenticated() const;
  /// SessionKind::Online after Login, SessionKind::Offline after
  /// LoginFromFile, SessionKind::None when logged out.
  SessionKind GetSessionKind() const;
  std::optional<std::string> GetSessionDataJson() const;
  /// Variables from the last Login (or offline file). Online check-ins keep
  /// them: a check-in response carries no variables.
  std::optional<std::string> GetAppVariablesJson() const;
  std::optional<std::string> GetLicenseVariablesJson() const;
  /// The end of the license's update window (ISO 8601), or std::nullopt when
  /// the license has none or the client holds no session. It comes from the
  /// latest signed payload: a login, a renewal, a check-in (so it follows a
  /// renewal of the customer's subscription while the app runs with online
  /// check-ins), or the offline file, where it is the value at the time the
  /// file was made. The SDK decides nothing from it: a license whose window
  /// has ended logs in like any other. Compare it with the date of your build.
  std::optional<std::string> GetUpdatesUntil() const;

  /// The current messages of the app's owner, in the dashboard's order; empty
  /// when there are none or the client holds no session. They come from the
  /// latest signed payload: a login, a renewal, a check-in, or the offline
  /// file, which holds the ones that were current when it was made. A message
  /// is left out once its `endsAt` has passed. All current ones are listed,
  /// also those the SetOnMessage callback has already received.
  std::vector<AppMessage> GetAppMessages() const;
  /// The oldest version of the app its owner still supports ("2.1.0"), or
  /// std::nullopt when none is set or the client holds no session.
  std::optional<std::string> GetMinAppVersion() const;
  /// The newest version of the app, as its owner set it, or std::nullopt.
  std::optional<std::string> GetLatestAppVersion() const;
  /// Whether this copy of the app (SetAppVersion) is older than
  /// GetMinAppVersion(). To be compared, both are one to four whole numbers
  /// joined by dots: "2.4.1" can be compared, "2.4.1-beta" cannot. The SDK
  /// only reports it: the session goes on, and what to show or block is up to
  /// the app.
  UpdateCheck IsUpdateRequired() const;
  /// The same for GetLatestAppVersion(): whether a newer version exists.
  UpdateCheck IsUpdateAvailable() const;

  /// The HWID this client sends to AuthForge (or hwidOverride). Customers on
  /// air-gapped machines report this value to the operator so an offline
  /// `.authforge` file can be bound to it.
  ///
  /// When the OS machine id could not be read in the constructor, the first
  /// call that needs the HWID (this one included) reads it once more before
  /// the SDK falls back to the legacy fingerprint. That call can block: the
  /// second read takes up to 5 s on macOS (one run of ioreg) and no time on
  /// Linux (two files) and Windows (the registry); only when it fails too,
  /// the fingerprint's disk command (lsblk, WMIC.exe, system_profiler) may
  /// run for up to 10 s more. From then on the HWID is fixed for the life of
  /// the client, and the reference stays valid and unchanged for as long.
  ///
  /// Empty on a machine without a usable device ID (GetHwidSource() is
  /// "unavailable").
  ///
  /// Never throws. When the HWID could not be decided in this call (memory
  /// ran out, or the fingerprint has no network address and its disk command
  /// did not answer in time), nothing is decided: this call returns an empty
  /// string and the next call that needs the HWID reads again.
  const std::string &GetHwid() const noexcept;

  /// Where GetHwid() comes from: "machine-id" (the OS machine id: macOS
  /// IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid), "legacy"
  /// (the pre-2.0 MAC + CPU + disk fingerprint, used only when no machine id
  /// could be read in the constructor and again at the first use of the
  /// HWID; the reason is then written to stderr) or "override"
  /// (hwidOverride). Like GetHwid(), the first call may read the machine id
  /// once more.
  ///
  /// "unavailable" means that this machine has no usable device ID: the
  /// machine id cannot be read, and the fallback fingerprint has neither a
  /// network address nor a disk serial, so it would be the same on every
  /// machine with this processor. GetHwid() is then empty, one line on
  /// stderr says why, and every call that needs the HWID fails with
  /// hwid_override_required without sending a request: pass hwidOverride.
  ///
  /// Never throws. When the HWID could not be decided in this call (see
  /// GetHwid()), this call returns "unavailable" and the next call that
  /// needs the HWID reads again.
  const std::string &GetHwidSource() const noexcept;

  /// Build an activation request (`.authforge-request`) for this machine.
  /// No network, no session, no app secret. machineName is omitted unless
  /// options.includeMachineName is true. Throws AuthForgeError
  /// hwid_override_required on a machine without a usable device ID: there
  /// is no HWID to put in the request.
  std::string CreateActivationRequest(const ActivationRequestOptions &options = ActivationRequestOptions()) const;

  /// Authorize from a cloud-minted offline license file (`.authforge`) with
  /// NO network access. Accepts a filesystem path or the armored text.
  ///
  /// On success the client is authenticated (IsAuthenticated,
  /// GetSessionDataJson, GetAppVariablesJson, GetLicenseVariablesJson work)
  /// and GetOfflineLicense() describes the file. No grace-period thread and
  /// no online check-ins are started - the file's own expiresAt is the only
  /// clock. Online Login is untouched.
  ///
  /// Failures are reported through onFailure("offline_login_failed", &exc)
  /// (exc.what() is the error code) and GetLastFailure(), and return false;
  /// this never exits, even with SetExitOnFailure(true). On a machine
  /// without a usable device ID a file for any device logs in as on every
  /// machine, and a file bound to devices fails with an AuthForgeError whose
  /// code is hwid_override_required.
  bool LoginFromFile(const std::string &pathOrText);

  /// Verify a `.authforge` file (filesystem path or armored text) with this
  /// client's app id, public key(s) and HWID, without touching session state.
  /// On a machine without a usable device ID a file bound to devices is
  /// hwid_mismatch.
  VerifyLicenseFileResult VerifyLicenseFile(const std::string &pathOrText, long long nowEpochMs = 0) const;

  /// Details of the offline file the client authenticated with, if any.
  std::optional<OfflineLicense> GetOfflineLicense() const;

  /// Self-serve offline activation: one online call (POST
  /// /auth/offline/activate) that turns a license key into a lifetime
  /// `.authforge` file bound to this machine's HWID (the same HWID Login
  /// sends). Sends the app secret when the client has one; an app that
  /// requires it refuses a call without it (app_secret_required). The app
  /// owner is charged 2 credits for a new machine; a machine that already had
  /// a file gets the same bytes back for free (`replay`).
  ///
  /// The returned file is verified locally (signature against the configured
  /// public key(s), app id, HWID) before anything is written. When `path` is
  /// non-empty the file is written there byte-for-byte and atomically (temp
  /// file in the same directory, then replace), creating parent directories.
  /// On success the client is authenticated exactly as after LoginFromFile:
  /// SessionKind::Offline, variables and GetOfflineLicense() populated, no
  /// background checks.
  ///
  /// Throws std::invalid_argument when licenseKey is empty (no request is
  /// sent). Every other failure throws AuthForgeError
  /// (code(), isFatal()); nothing is written, the existing file at `path` is
  /// left untouched and no session is started. Unlike Login this never calls
  /// onFailure or std::exit. Codes include the server's
  /// offline_activation_disabled, offline_activation_requires_perpetual,
  /// offline_activation_requires_seats, offline_activation_limit_reached,
  /// hwid_mismatch (no free seat), the SDK-local offline_file_rejected
  /// (what() carries the verifier reason, e.g.
  /// "offline_file_rejected: bad_signature"), unexpected_response and
  /// file_write_failed (transient). While the app's kill switch is on the
  /// code is kill_switch (from a signed refusal only), and
  /// killSwitchMessage() holds the text for the app's users.
  OfflineActivationResult ActivateOffline(const std::string &licenseKey, const std::string &path = "");

private:
  // Test-only: lets tests/offline_vectors_test.cpp drive the private
  // heartbeat entry point to prove it is a no-op for offline sessions.
  friend struct OfflineVectorsTestAccess;
  // Test-only: lets tests/heartbeat_test.cpp install the transport, sleep and
  // nonce seams, seed session state and drive HeartbeatTick directly.
  friend struct HeartbeatTestAccess;
  // Test-only: lets tests/self_serve_activation_test.cpp install the
  // transport, sleep and nonce seams for ActivateOffline.
  friend struct SelfServeActivationTestAccess;
  // Test-only: lets tests/hwid_vectors_test.cpp reach the HWID v2 helpers.
  friend struct HwidTestAccess;

  struct HttpResponse {
    bool transportOk = false;
    bool timedOut = false;
    /// The transfer failed after an HTTP response had started to arrive:
    /// the server answered, so the request is not sent again.
    bool responseStarted = false;
    std::string transportError;
    long status = 0;
    std::string body;
  };

  struct HeartbeatControl {
    std::atomic<bool> stop{false};
  };

  void ApplyOfflineLicense(const OfflineLicense &license);
  static std::string ReadLicenseFileInput(const std::string &pathOrText);
  struct JsonValue {
    bool exists = false;
    bool isString = false;
    std::string value;
  };

  /// Validate and Renew responses start a session (the request's HWID and
  /// license key are signed into them, variables are replaced); Heartbeat
  /// responses continue one.
  enum class SigningContext { Validate, Heartbeat, Renew };

  /// How long the current online session lasts, measured on this machine:
  /// `lifetime` seconds from the signed timestamp to the signed expiry, and
  /// both clocks when the response arrived.
  struct SessionClock {
    long long lifetime = 0;
    long long wallAtReceipt = 0;
    long long monoAtReceipt = 0;
  };

  void StartHeartbeatOnce();
  void HeartbeatLoop(std::shared_ptr<HeartbeatControl> control) noexcept;
  /// One background check. Returns false when check-ins must stop (a
  /// definitive failure). onFailure runs with no lock held and no member is
  /// touched after it returns, so the callback may destroy the client.
  bool HeartbeatTick();
  /// One POST /auth/heartbeat for the session of `generation`; nothing is
  /// sent when the session changed since.
  void ServerHeartbeat(std::uint64_t generation);
  /// One POST /auth/renew for the session of `generation`, with the session
  /// token it renews; the answer is checked as a login answer and replaces
  /// the session.
  void Renew(std::uint64_t generation);
  /// Renews from the tick and reports the outcome; `reportTransient` is true
  /// for online check-ins, which report a transient renewal failure.
  bool RenewInTick(std::uint64_t generation, bool reportTransient);
  /// Ends the session for a definitive failure and reports it; returns what
  /// HeartbeatTick returns.
  bool ReportTickFailure(std::uint64_t generation, const AuthForgeError &failure);
  /// Re-verifies the stored signed session locally (no network).
  void VerifyStoredSession(const std::string &rawPayloadB64, const std::string &signature) const;
  /// Seconds left in the session of `generation`; std::nullopt when the
  /// session changed since.
  std::optional<long long> SessionSecondsLeft(std::uint64_t generation) const;
  /// Seconds left in the current online session. Caller holds lock_.
  long long SecondsLeftLocked() const;
  /// Runs `step`; any exception becomes an AuthForgeError (std::nullopt on success).
  static std::optional<AuthForgeError> CaptureFailure(const std::function<void()> &step);
  /// Only a well-formed failure ({"status":"failed","error":"<code>"}) is an
  /// AuthForge verdict; any other non-success body is unexpected_response.
  static void RejectMalformedFailure(const std::string &responseJson);

  /// What a failed answer has to be bound to: the license key, the device ID
  /// and the nonce this client sent in the request it answers (after a
  /// retry, the nonce of the attempt that was answered). For a check-in the
  /// license key is the session's. std::nullopt: the request carried none.
  struct RefusedRequest {
    std::optional<std::string> licenseKey;
    std::string hwid;
    std::optional<std::string> nonce;
  };
  /// The signed part of a failed answer, as ReadSignedFailure found it.
  struct SignedFailure {
    enum class Kind {
      /// The answer has no signed part.
      Unsigned,
      /// It verifies and is this request's: `code`, and `message` when the
      /// payload has one.
      Accepted,
      /// It has a signed part that is not this request's refusal: `reason`.
      Rejected,
    };
    Kind kind = Kind::Unsigned;
    std::string code;
    std::string message;
    std::string reason;
  };
  /// Reads the signed part of an answer whose unsigned status is not a
  /// success. Nothing is taken from the payload before its signature has
  /// verified.
  SignedFailure ReadSignedFailure(const std::string &responseJson, const RefusedRequest &request) const;
  /// The error a failed answer to Login, ValidateLicense, a renewal, a
  /// check-in or ActivateOffline becomes: the code of a signed refusal that
  /// was accepted, unexpected_response for one that was rejected, and
  /// ServerFailure of the unsigned answer when it has no signed part.
  AuthForgeError FailureFrom(const std::string &responseJson, const RefusedRequest &request) const;
  /// The JSON body of a request that names a license key: appId, appSecret
  /// when the client has one (the key is left out otherwise, never sent
  /// empty), licenseKey, hwid, nonce.
  std::string BuildLicenseKeyBody(const std::string &licenseKey, const std::string &nonce) const;
  /// The body of a login, a validate-only call or a renewal. `sessionToken`
  /// is the session a renewal renews; with "" the key is left out.
  std::string BuildValidateBody(const std::string &licenseKey, const std::string &nonce,
                                const std::string &sessionToken = "") const;
  std::string WithAppVersion(std::string body) const;
  /// Adds what the client says about the HWID it sends (HwidReport) as the
  /// last members of the body of a login, a validate-only call, a renewal or
  /// an offline activation. A check-in and a self-ban never carry it.
  std::string WithHwidReport(std::string body) const;
  /// The messages of the latest signed payload that have not ended. Caller
  /// holds lock_.
  std::vector<AppMessage> CurrentMessagesLocked() const;
  /// A version member of the latest signed payload, when it is a version.
  std::optional<std::string> SignedAppVersion(const std::string &key) const;
  UpdateCheck IsOlderThan(const char *versionKey) const;
  /// Hands each message this client has not delivered yet to the
  /// SetOnMessage callback. No member is touched after the callback ran, so
  /// it may destroy the client.
  void DeliverMessages() noexcept;
  /// Replaces the file at `path` with `contents`: a temp file next to it and
  /// one rename. Throws AuthForgeError "file_write_failed".
  static void ReplaceFileAt(const std::filesystem::path &path, const std::string &contents);
  static void RecordShownMessage(const std::filesystem::path &path, const std::string &id);
  void ValidateAndStore(const std::string &licenseKey);
  void ApplySignedResponse(
      const std::string &responseJson,
      const std::string &expectedNonce,
      const std::optional<std::string> &licenseKey,
      SigningContext context,
      bool persistToSession = true,
      ValidateLicenseResult *validateOnlyOut = nullptr,
      std::optional<std::uint64_t> expectedGeneration = std::nullopt);
  /// Clears the session and stops check-ins. With expectedGeneration, does
  /// nothing (and returns false) when the session changed since it was read.
  bool EndSession(std::optional<std::uint64_t> expectedGeneration);

  std::string PostJson(const std::string &path, const std::string &bodyJson, std::string *usedNonce = nullptr) const;
  static HttpResponse CurlPost(const std::string &url, const std::string &body, long timeoutSeconds);
  std::string ExtractServerError(const std::string &responseJson) const;
  /// The error the unsigned part of a failed answer becomes:
  /// ExtractServerError's code, with RateLimitMessage's text as what() when
  /// that code is rate_limited, and the sentence that says what to change
  /// when it is app_secret_required. kill_switch and signed_out are taken
  /// only from a signed refusal (FailureFrom): as an unsigned code they are
  /// unexpected_response here.
  AuthForgeError ServerFailure(const std::string &responseJson) const;
  /// what() for a rate_limited answer: which limit was hit and when its
  /// minute ends, as far as the answer says so in the expected form, else the
  /// bare "rate_limited". For display only.
  static std::string RateLimitMessage(const std::string &responseJson);
  /// Records the failure for GetLastFailure().
  void RecordFailure(const std::string &reason, const std::exception *exc) noexcept;
  /// Records the failure and hands it to onFailure. With SetExitOnFailure
  /// and `mayExit`, exits when there is no callback or it throws.
  void Fail(const std::string &reason, const std::exception *exc, bool mayExit = true) noexcept;

  // HWID v2: sha256("authforge-hwid-v2|" + appId + "|" + machineId) where
  // machineId is the normalized OS machine id (macOS IOPlatformUUID, Linux
  // /etc/machine-id, Windows MachineGuid) or "legacy:" + the legacy
  // fingerprint when none can be read. Identical across every AuthForge SDK;
  // pinned by hwid_vectors.json.
  /// What one read of the OS machine id gave.
  struct MachineIdRead {
    /// The id, normalized; std::nullopt when none could be read.
    std::optional<std::string> id;
    /// Without an id: why, in words, for the warning on stderr.
    std::string reason;
    /// Without an id: why, as a word of the hwidFallbackReason list.
    std::string code;
    /// 2 when the second run of a command gave the id.
    int attempt = 1;
  };
  /// First valid OS machine id. In the constructor (`late` false) macOS runs
  /// /usr/sbin/ioreg with a 2 s deadline and once more with 5 s when that
  /// fails. The read at the first use of the HWID (`late` true) is one run
  /// with 5 s. Linux reads its two files and Windows the registry value,
  /// once each time.
  static MachineIdRead ReadOsMachineId(bool late) noexcept;
  /// ReadOsMachineId, or the stand-in a test installed (HwidHooks).
  static MachineIdRead ReadMachineId(bool late);
  /// Test seams, empty outside the tests (tests/hwid_vectors_test.cpp sets
  /// them before it creates a client and clears them after; the tests that
  /// need a session give the fallback fingerprint a network address, so
  /// that they also run on a machine without a usable device ID): a stand-in
  /// for the read of the OS machine id, and for the network address and the
  /// disk serial of the legacy fingerprint. diskTimedOut, asked after
  /// diskSerial, says whether that stand-in read ran out of time.
  struct HwidTestHooks {
    std::function<MachineIdRead(bool late)> readMachineId;
    std::function<std::string()> macAddress;
    std::function<std::string()> diskSerial;
    std::function<bool()> diskTimedOut;
  };
  static HwidTestHooks &HwidHooks() noexcept;
  /// Decides the HWID of a client whose machine id could not be read in the
  /// constructor: reads it once more and, only when that fails too, falls
  /// back to the legacy fingerprint and writes the warning. A fingerprint
  /// that has neither a network address nor a disk input (IsUsableFallback)
  /// is not used: the client then has no HWID (hwid_ stays empty, the source
  /// is "unavailable", hwidUnusable_ says why) and one line on stderr says
  /// to set hwidOverride. Decides once, under hwidLock_; afterwards hwid_ and
  /// what is reported with it never change. The line for stderr is written
  /// after the lock is released, by the call that decided, so a stderr
  /// writer of the app that asks this client for its HWID gets the decided
  /// value and does not wait for the lock this call holds.
  ///
  /// Returns true when the HWID is decided (by this call or before). One
  /// case is left undecided, and false is returned with why in notSettled:
  /// the fingerprint would not be used (no network address) and its disk
  /// input is missing only because the disk command ran out of time. A slow
  /// command is not a machine without a disk serial, so the next call that
  /// needs the HWID reads again, the machine id first. A call that waited
  /// for the lock while such a read ended takes that read's answer (false,
  /// the same notSettled) and reads nothing itself: only a call that begins
  /// after the read ended reads again. The line on stderr
  /// about that is written once per client. Throws only when memory runs
  /// out (or a test's stand-in throws); nothing is decided then either.
  bool SettleHwid(std::string *notSettled = nullptr) const;
  /// hwid_ when the HWID is decided, after trying to decide it; an empty
  /// string, which is not hwid_, for a call that left it undecided
  /// (notSettled then says why). For the offline file checks: a file bound
  /// to devices does not match an empty HWID.
  const std::string &HwidOrEmpty(std::string *notSettled = nullptr) const;
  /// The HWID for a request, an activation request or the check of a signed
  /// answer. Throws HwidOverrideRequired() on a machine without a usable
  /// device ID, and for a call that left the HWID undecided, so that no
  /// request is built with an HWID other machines share.
  const std::string &RequireHwid() const;
  /// The error of a client without a usable device ID: the code
  /// hwid_override_required with why and what to change.
  static AuthForgeError HwidOverrideRequired(const std::string &why);
  /// The request members that say where the HWID came from: hwidSource, and
  /// with it hwidRead ("machine-id") or hwidFallbackReason and
  /// hwidFallbackAddress ("legacy"). Fixed words only (HwidReportWords);
  /// std::invalid_argument for any other.
  static std::vector<std::pair<std::string, std::string>> HwidReportFields(
      const std::string &source, const std::string &read, const std::string &reason, const std::string &address);
  /// The words of one list of the report: "sources", "reads",
  /// "fallbackReasons" or "fallbackAddresses" (as hwid_vectors.json names them).
  static const std::vector<std::string> &HwidReportWords(const std::string &list);
  /// HwidReportFields for this client's settled HWID.
  std::vector<std::pair<std::string, std::string>> HwidReport() const;
  /// sha256 hex of "authforge-hwid-v2|" + appId + "|" + machineId (machineId as given).
  static std::string HwidFromMachineId(const std::string &appId, const std::string &machineId);
  /// Trim ASCII whitespace and lowercase; std::nullopt unless 8..128 chars of
  /// [0-9a-f-] with at least one char other than '0' and '-'.
  static std::optional<std::string> NormalizeMachineId(const std::string &raw);
  /// First match of "IOPlatformUUID"\s*=\s*"([^"]+)" in ioreg output.
  static std::optional<std::string> ParseIoregPlatformUuid(const std::string &output);
  /// MachineGuid REG_SZ value from `reg.exe query ... /v MachineGuid` output.
  static std::optional<std::string> ParseRegQueryMachineGuid(const std::string &output);

  // Legacy (pre-2.0) fingerprint: sha256 of MAC, CPU and disk serial. Kept
  // byte-for-byte unchanged on Windows and Linux; on macOS the disk input is
  // the data volume's UUID since 3.3.0 (MacosDiskInput). Only used as the
  // HWID v2 fallback when no OS machine id is available, and not at all
  // when it has neither a network address nor a disk input.
  struct LegacyInputs {
    std::string mac;
    std::string cpu;
    std::string disk;
    /// disk is "unavailable" because its command ran past the deadline.
    bool diskTimedOut = false;
  };
  /// The three inputs of this machine (or the stand-ins a test installed).
  LegacyInputs ReadLegacyInputs() const;
  /// sha256 hex of "mac:<mac>|cpu:<cpu>|disk:<disk>".
  static std::string LegacyFingerprint(const LegacyInputs &inputs);
  /// No network address in the fingerprint: none was found
  /// ("mac-unavailable"), or it is all zeros (a loopback interface).
  static bool IsMissingMacAddress(const std::string &mac);
  /// No disk input in the fingerprint: the command printed nothing
  /// ("empty"), could not be run ("unavailable"), or there is none on this
  /// platform ("disk-unavailable").
  static bool IsMissingDiskInput(const std::string &disk);
  /// False when the fingerprint has neither a network address nor a disk
  /// input. Only the processor is left of it then, so it is the same on
  /// every machine with that processor (every container of one host, for
  /// example) and cannot hold a seat. Pinned by hwid_vectors.json,
  /// "unusable".
  static bool IsUsableFallback(const std::string &mac, const std::string &disk);
  // How the network address and the processor are read. The three
  // functions below take what the operating system returned, so that
  // tests/hwid_vectors_test.cpp can hold them to what 3.2.0 did on every
  // OS: a change to any of them changes the HWID of every machine on the
  // fallback.
  /// One link-layer address as the OS lists it.
  struct LinkAddress {
    bool loopback = false;
    std::vector<unsigned char> bytes;
  };
  /// Windows (GetAdaptersAddresses, every adapter in the order listed,
  /// loopback false) and macOS (getifaddrs, the AF_LINK entries in the order
  /// listed): the first address that is not a loopback interface's and has
  /// at least one byte, as lower-case hex without separators, whatever its
  /// bytes are (all zeros too); "mac-unavailable" when there is none.
  static std::string FirstLinkAddress(const std::vector<LinkAddress> &addresses);
  /// Linux: of the entries of netPath (/sys/class/net) in the order the
  /// directory lists them, the first whose "address" file holds, after
  /// trimming, lower-casing and removing the colons, something other than
  /// nothing and "000000000000" (the loopback interface); "mac-unavailable"
  /// when there is none or the directory is not there.
  static std::string LinuxMacAddressIn(const std::filesystem::path &netPath);
  /// Linux, from the text of /proc/cpuinfo: the value (after the colon,
  /// trimmed) of the first line that starts with "model name", "Hardware"
  /// or "Processor" (as written: "processor : 0" is not one) and has a
  /// colon; without such a line the first 256 characters of the text with
  /// its white space compacted; "cpu-unavailable" for an empty text.
  static std::string LinuxCpuInfo(const std::string &cpuinfo);
  /// Windows on x86 and x64: the vendor string of CPUID leaf 0 (the bytes of
  /// EBX, EDX, ECX in that order; cpuid0 is EAX, EBX, ECX, EDX), "-", and
  /// SYSTEM_INFO::dwProcessorType in decimal, for example "GenuineIntel-8664".
  static std::string WindowsCpuInfo(const std::array<int, 4> &cpuid0, unsigned long processorType);
  std::string SafeMacAddress() const;
  std::string SafeCpuInfo() const;
  /// timedOut, when given, receives whether the value is "unavailable"
  /// because the disk command ran past its deadline.
  std::string SafeDiskSerial(bool *timedOut = nullptr) const;
  /// Runs `program` (an absolute path) with `args`, without a shell, with
  /// stdin and stderr on the null device, no console window on Windows and a
  /// deadline (10 s unless a test passes another), and returns
  /// LegacyCommandOutput of its stdout ("unavailable" past the deadline;
  /// timedOut, when given, is then set to true, and to false otherwise).
  static std::string RunLegacyCommand(const std::string &program, const std::vector<std::string> &args,
                                      std::chrono::milliseconds limit = std::chrono::seconds(10),
                                      bool *timedOut = nullptr);
  /// The value 2.0.1 derived from a command's stdout, which it read through
  /// _popen/popen and fgets: on Windows text mode (CR LF -> LF, Ctrl+Z ends
  /// the stream), each fgets piece (a line, at most 255 bytes) up to its
  /// first NUL, then whitespace compacted and cut to 256 characters;
  /// "unavailable" when the program did not run, or exited non-zero with no
  /// output, and "empty" when nothing is left. Kept byte for byte so legacy
  /// HWIDs do not change.
  static std::string LegacyCommandOutput(const std::string &raw, bool started, bool exitedZero);
  /// The disk input on macOS, from the text that
  /// `/usr/sbin/system_profiler SPStorageDataType` prints: the volume UUID
  /// of the data volume, in lower case. The report is split at line feeds
  /// and each line trimmed of ASCII white space; the UUID is the first
  /// UUID-shaped token (8-4-4-4-12 hex digits) in the lines after the first
  /// line that ends with ": /System/Volumes/Data", up to the next empty
  /// line. Without such a line, or without a token there, the same with the
  /// first line that ends with ": /"; otherwise "empty". Only values are
  /// read, never labels, which follow the system language. Until 3.2.0 the
  /// input was the first 256 characters of the report, which hold the free
  /// space of the first volume in bytes, so the fingerprint was new on
  /// nearly every start. Pinned by hwid_vectors.json, "macosDiskInput".
  static std::string MacosDiskInput(const std::string &report);
  /// The disk input on macOS from one run of `program` (system_profiler):
  /// run as RunLegacyCommand runs it, and "unavailable" in the same cases
  /// (it did not start, ran past the deadline, or exited non-zero with no
  /// output); otherwise MacosDiskInput of everything it printed. timedOut
  /// as for RunLegacyCommand.
  static std::string RunMacosStorageReport(const std::string &program, const std::vector<std::string> &args,
                                           std::chrono::milliseconds limit = std::chrono::seconds(10),
                                           bool *timedOut = nullptr);

  static bool ExtractJsonValue(const std::string &json, const std::string &key, JsonValue &outValue);
  static std::optional<std::string> ExtractJsonString(const std::string &json, const std::string &key);
  static std::string BuildJsonBody(const std::vector<std::pair<std::string, std::string>> &pairs);
  static std::string EscapeJsonString(const std::string &value);
  static std::string UnescapeJsonString(const std::string &value, bool &ok);
  static std::string Trim(const std::string &value);
  static std::string ToLower(std::string value);

  static std::string GenerateNonceHex32();
  static std::vector<unsigned char> Sha256Bytes(const std::string &input);
  static std::string Sha256Hex(const std::string &input);
  static std::string BytesToHexLower(const std::vector<unsigned char> &bytes);
  static std::vector<unsigned char> DecodeBase64Any(const std::string &value);
  static std::vector<unsigned char> DecodeBase64WithAlphabet(const std::string &value, bool urlSafe);
  static std::string AddBase64Padding(const std::string &value);
  static bool IsSuccessStatus(const JsonValue &status);
  static std::optional<long long> ExtractExpiresInFromSessionToken(const std::string &sessionToken);
  static std::optional<std::string> DecodeSessionTokenBody(const std::string &sessionToken);
  void VerifySignature(const std::string &rawPayloadB64, const std::string &signature) const;

  static std::vector<std::string> SplitCommaTrustList(const std::string &value);

  std::string appId_;
  std::string appSecret_;
  std::vector<std::string> publicKeys_;
  // True when online check-ins (periodic POST /auth/heartbeat) are enabled.
  bool onlineHeartbeat_;
  int heartbeatInterval_;
  std::string apiBaseUrl_;
  std::function<void(const std::string &, const std::exception *)> onFailure_;
  int requestTimeout_;
  // Requested grace period duration in seconds for /auth/validate (the
  // session token lifetime). 0 means "let the server pick its default"
  // (24h today). Server clamps to [3600, 604800]; preserved across
  // heartbeat refreshes.
  int ttlSeconds_;
  std::atomic<bool> autoRenew_{true};
  std::atomic<bool> exitOnFailure_{false};
  // The app's own version, "" when the app did not give one. Guarded by lock_.
  std::string appVersion_;
  // SetOnMessage and SetMessageStatePath ("" for no file, std::nullopt for the
  // default one). Guarded by lock_.
  std::function<void(const AppMessage &)> onMessage_;
  std::optional<std::string> messageStatePath_;
  // Shared with a delivery that is running, which may outlive the client.
  struct MessageDelivery {
    std::unordered_set<std::string> delivered; // ids; guarded by lock_
    std::atomic<bool> stateWarned{false};
    std::atomic<bool> clientGone{false};
  };
  std::shared_ptr<MessageDelivery> messageDelivery_ = std::make_shared<MessageDelivery>();

  std::function<HttpResponse(const std::string &url, const std::string &body, long timeoutSeconds)> transport_;
  std::function<void(std::chrono::seconds)> sleep_;
  std::function<std::string()> nonce_;
  std::function<void(int)> exit_;
  // Unix seconds and a monotonic count of seconds (test seams).
  std::function<long long()> wallClock_;
  std::function<long long()> monoClock_;

  mutable std::mutex lock_;
  bool heartbeatStarted_;
  // Test seam: false keeps Login() from starting the background thread, so
  // a test runs each check itself (HeartbeatTick).
  bool heartbeatTimerEnabled_ = true;
  std::thread heartbeatThread_;
  std::condition_variable heartbeatCv_;
  std::shared_ptr<HeartbeatControl> heartbeatControl_;
  // Bumped by Logout and every new online session; a heartbeat response only
  // writes back when the generation it started with is still current.
  std::uint64_t sessionGeneration_ = 0;

  std::string licenseKey_;
  std::string sessionToken_;
  std::optional<long long> sessionExpiresIn_;
  std::optional<SessionClock> sessionClock_;
  std::string lastNonce_;
  std::string rawPayloadB64_;
  std::string signature_;
  std::string keyId_;
  std::vector<std::vector<unsigned char>> verifyPublicKeysBytes_;
  std::string sessionDataJson_;
  std::string appVariablesJson_;
  std::string licenseVariablesJson_;
  bool authenticated_ = false;
  SessionKind sessionKind_ = SessionKind::None;
  // The HWID and what is reported with it. Written in the constructor, or
  // once by SettleHwid() under hwidLock_ when the machine id could not be
  // read there; never changed after hwidSettled_ is true, so GetHwid() can
  // hand out a reference.
  mutable std::string hwid_;
  // "machine-id", "legacy" or "override"; "unavailable" on a machine without
  // a usable device ID.
  mutable std::string hwidSource_;
  // Not empty on a machine without a usable device ID: why, for the error.
  mutable std::string hwidUnusable_;
  // With "machine-id": "first", "retry" or "late".
  mutable std::string hwidRead_;
  // With "legacy": a word of the fallbackReasons list, and "found" or "none".
  mutable std::string hwidFallbackReason_;
  mutable std::string hwidFallbackAddress_;
  mutable std::mutex hwidLock_;
  mutable std::atomic<bool> hwidSettled_{false};
  // Under hwidLock_: the line about a disk command that did not answer in
  // time has been written for this client.
  mutable bool hwidNotSettledWarned_ = false;
  // How many reads ended undecided (written under hwidLock_), and why the
  // last of them did (under hwidLock_). A call that waited for the lock
  // while one ended takes its answer and starts no disk command of its own.
  mutable std::atomic<unsigned> hwidUndecidedReads_{0};
  mutable std::string hwidUndecidedWhy_;
  std::optional<OfflineLicense> offlineLicense_;
  std::optional<AuthForgeFailure> lastFailure_;
  std::unordered_set<std::string> knownServerErrors_ = {
      "invalid_app",
      "app_secret_required",
      "invalid_key",
      "expired",
      "revoked",
      "hwid_mismatch",
      "no_credits",
      "demo_quota_exceeded",
      "app_burn_cap_reached",
      "blocked",
      "rate_limited",
      "replay_detected",
      "app_disabled",
      "session_expired",
      "revoke_requires_session",
      "bad_request",
      "malformed_request",
      "system_error",
      // Reported only from a refusal the server signed (FailureFrom).
      "kill_switch",
      "signed_out",
      "offline_activation_disabled",
      "offline_activation_requires_perpetual",
      "offline_activation_requires_seats",
      "offline_activation_limit_reached",
      "offline_file_rejected",
  };
};

} // namespace authforge
