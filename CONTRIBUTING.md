# Contributing to hashcheck

Thanks for your interest in contributing. This is a small library and we want to keep it that way, so we're selective about what we merge — but high-quality bug fixes and new provider verifiers are very welcome.

## Ground rules

1. **No runtime dependencies.** This is the single most important rule. If a feature can only be implemented by pulling in an npm package, it probably doesn't belong here. Node's built-in `crypto` and the Web Crypto API are the only things we rely on.
2. **Constant-time by default.** Every comparison that touches secret material must use `crypto.timingSafeEqual`. If you add a new provider and your PR reviewer can't find the `timingSafeEqual` call, it will be sent back.
3. **Never throw on malformed input.** `verifyHmac` and all provider verifiers return `false` for missing, malformed, or unparseable input. If you find yourself wanting to `throw`, catch it inside the verifier and return `false` instead. This keeps the call site simple: a boolean is all the caller needs.
4. **Raw body, every time.** Verifiers accept `string | Buffer`. If a caller hands us a parsed object, that's a bug in their code, not ours — but our docs should make the raw-body requirement impossible to miss.

## Development

```bash
npm install
npm run test:watch
```

All PRs must pass `npm run lint`, `npm run typecheck`, and `npm run test` before they can be merged. CI enforces this on Node 18, 20, and 22.

## Adding a new provider

To add a verifier for a new webhook provider:

1. Read the provider's signature docs carefully. Pay attention to:
   - What's included in the signed string (just the body, or body + timestamp + version prefix?)
   - What encoding the signature uses (hex or base64)
   - Whether there's a replay-protection window
   - Whether the header can contain multiple signatures (key rotation)
2. Add the verifier to `src/providers.ts`. Follow the pattern of the existing ones — options object, never throws, delegates to `verifyHmac` for the actual comparison.
3. Add tests to `src/__tests__/index.test.ts`. Minimum coverage: one happy path, one tampered-payload rejection, one missing-header rejection. If the provider has replay protection, add a stale-timestamp test too.
4. Update the README with a usage example.
5. Add an entry to CHANGELOG.md under "Unreleased".

## Releasing

Maintainers only. We release from `main` after every merged PR that touches `src/`. The version bump follows semver:

- **Patch:** bug fixes, doc improvements, internal refactors
- **Minor:** new provider verifiers, new options on existing verifiers (with safe defaults)
- **Major:** anything that could break an existing caller's verification result

Publishing is handled by CI on a pushed tag — see `.github/workflows/release.yml`.

## Security

If you find a security issue, please **do not** open a GitHub issue. Email [email protected] with details and we'll respond within 48 hours.

## Code of conduct

Be kind, be specific, assume good faith. If someone's PR or issue is frustrating you, step away for an hour before you reply.
