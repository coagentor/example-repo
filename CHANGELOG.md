# Changelog

All notable changes to this project will be documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial exploration of a `verifyTwilio` helper (not yet in the public API).

## [0.4.2] - 2026-03-28

### Fixed

- `verifyStripe` now correctly handles headers with whitespace around commas. Previously, a header like `t=123, v1=abc` (with a space after the comma) would fail to parse. Reported by @sasha-k in #47.

## [0.4.1] - 2026-03-11

### Fixed

- `verifyHmac` no longer throws when passed a signature string containing non-hex characters. It now returns `false` and, if `debug: true` is set, logs the decode failure to stderr.

### Changed

- Bumped minimum Node version note in README from 16 to 18 to match `engines.node` in `package.json`. The actual code already required 18 for `crypto.webcrypto`.

## [0.4.0] - 2026-02-20

### Added

- `verifyShopify` helper for the `X-Shopify-Hmac-Sha256` base64 signature format.
- `computeHmac` export for generating outbound signatures (useful for testing and for users who send their own webhooks).
- `debug: true` option on `verifyHmac` — logs verification failures to stderr with no secret material included.

### Changed

- Internal refactor: provider helpers now all delegate to `verifyHmac` instead of duplicating the `timingSafeEqual` logic. No behavioural change for callers.

## [0.3.1] - 2026-01-15

### Fixed

- `verifySlack` was reading `timestamp` from the signature header instead of from the separate `X-Slack-Request-Timestamp` header. This was a correctness bug: the previous versions would reject all valid Slack webhooks. All users on 0.3.0 should upgrade.

### Security

- Responsible-disclosure credit: thanks to Priya R. for reporting the 0.3.0 issue above. No production deployments were affected — 0.3.0 was live on npm for 26 hours before the fix shipped.

## [0.3.0] - 2026-01-14

### Added

- `verifySlack` helper with replay-protection window (default 5 minutes, configurable via `toleranceSeconds`).

## [0.2.0] - 2025-12-04

### Added

- Support for multiple v1 signatures in the Stripe header (enables zero-downtime webhook secret rotation).

### Changed

- `verifyStripe` now accepts an injected `now()` function for testing. Previously tests had to mock `Date.now` globally.

## [0.1.0] - 2025-11-19

### Added

- Initial release: `verifyHmac`, `verifyStripe`, `verifyGitHub`.
