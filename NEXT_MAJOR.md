# Next major release

Breaking changes deferred to the next major version. The SDKs version in lockstep on major.minor, so these ship in the same release as the other SDKs' deferred changes. When one lands, move it to `CHANGELOG.md` and delete it here.

- `ValidateLicenseResult::errorCode` is `what()` of the error for most failures (for example `url_error: ...` or `unexpected_response: status=... error=...`) and the bare code only for `signature_mismatch` and `rate_limited`. Make it the bare code always; `errorMessage` (added for the `rate_limited` explanation) carries the text.
