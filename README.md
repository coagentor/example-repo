# hashcheck

> Tiny, zero-dependency webhook signature verification for Node.js.

`hashcheck` verifies HMAC signatures on incoming webhooks from common SaaS providers (Stripe, GitHub, Slack, Shopify) and from your own services. It's ~400 lines, has no runtime dependencies, and is constant-time by default.

## Why

Every SaaS webhook handler needs to verify signatures. Most people either:

1. Copy-paste code from the provider's docs (and get the timing-attack-safe comparison wrong), or
2. Pull in a 40MB dependency with a crypto sub-dependency for every provider they integrate with.

`hashcheck` is the middle path: a single small file per provider, all using Node's built-in `crypto` module, all constant-time by default.

## Install

```bash
npm install hashcheck
```

Requires Node.js 18 or newer (uses `crypto.timingSafeEqual` and the Web Crypto API for Edge runtime compatibility).

## Usage

### Generic HMAC

```ts
import { verifyHmac } from 'hashcheck';

const isValid = verifyHmac({
  payload: rawBody,
  signature: req.headers['x-signature'],
  secret: process.env.WEBHOOK_SECRET,
  algorithm: 'sha256',
});
```

### Provider shortcuts

```ts
import { verifyStripe, verifyGitHub, verifySlack } from 'hashcheck/providers';

// Stripe — handles timestamp + v1 signature, rejects signatures older than 5 minutes
const stripeValid = verifyStripe({
  payload: rawBody,
  header: req.headers['stripe-signature'],
  secret: process.env.STRIPE_WEBHOOK_SECRET,
});

// GitHub — handles the sha256= prefix automatically
const githubValid = verifyGitHub({
  payload: rawBody,
  signature: req.headers['x-hub-signature-256'],
  secret: process.env.GITHUB_WEBHOOK_SECRET,
});

// Slack — handles the v0: prefix + timestamp
const slackValid = verifySlack({
  payload: rawBody,
  signature: req.headers['x-slack-signature'],
  timestamp: req.headers['x-slack-request-timestamp'],
  secret: process.env.SLACK_SIGNING_SECRET,
});
```

## Important: raw body, not parsed JSON

All signature verification must run on the **raw request body** — the exact bytes that arrived on the wire. If your framework has already parsed JSON and re-serialized it, the signature will not match. See [docs/raw-body.md](./docs/raw-body.md) for framework-specific guidance.

## Security

- All comparisons use `crypto.timingSafeEqual`.
- Stripe and Slack verifiers reject signatures older than 5 minutes by default (configurable via `toleranceSeconds`).
- `hashcheck` never logs secrets, payloads, or signatures. It returns `true` or `false` — if you want verbose debugging, opt in with `{ debug: true }` and it'll log to stderr.
- Report security issues to [email protected], not via GitHub issues.

## License

MIT. See [LICENSE](./LICENSE).
