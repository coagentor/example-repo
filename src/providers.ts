// src/providers.ts
//
// Provider-specific signature schemes. Each provider has its own
// quirks — Stripe bundles a timestamp into the signing string,
// GitHub prefixes with `sha256=`, Slack uses a `v0:` version byte.
// These helpers paper over that so callers don't have to.

import { verifyHmac, computeHmac } from './index';

const DEFAULT_TOLERANCE_SECONDS = 300; // 5 minutes

// ─── Stripe ───────────────────────────────────────────────────────────────
//
// Stripe signs: `${timestamp}.${rawBody}` with HMAC-SHA256.
// Header looks like: t=1712000000,v1=abc123...,v1=def456...
// Multiple v1 signatures can appear during secret rotation — any match passes.

export interface VerifyStripeOptions {
  payload: string | Buffer;
  header: string | undefined | null;
  secret: string;
  toleranceSeconds?: number;
  /** Injected for testing. Defaults to Date.now() / 1000. */
  now?: () => number;
}

export function verifyStripe(options: VerifyStripeOptions): boolean {
  const {
    payload,
    header,
    secret,
    toleranceSeconds = DEFAULT_TOLERANCE_SECONDS,
    now = () => Math.floor(Date.now() / 1000),
  } = options;

  if (!header || typeof header !== 'string') return false;

  const parts = header.split(',').map((p) => p.trim());
  const timestampPart = parts.find((p) => p.startsWith('t='));
  const v1Signatures = parts
    .filter((p) => p.startsWith('v1='))
    .map((p) => p.slice(3));

  if (!timestampPart || v1Signatures.length === 0) return false;

  const timestamp = Number(timestampPart.slice(2));
  if (!Number.isFinite(timestamp)) return false;

  // Reject stale signatures — defence against replay attacks.
  if (Math.abs(now() - timestamp) > toleranceSeconds) return false;

  const payloadStr =
    typeof payload === 'string' ? payload : payload.toString('utf8');
  const signedPayload = `${timestamp}.${payloadStr}`;

  // Any matching v1 signature is sufficient (supports key rotation).
  return v1Signatures.some((sig) =>
    verifyHmac({
      payload: signedPayload,
      signature: sig,
      secret,
      algorithm: 'sha256',
      encoding: 'hex',
    })
  );
}

// ─── GitHub ───────────────────────────────────────────────────────────────
//
// GitHub sends `X-Hub-Signature-256: sha256=<hex>`. We strip the prefix
// and pass through to verifyHmac.

export interface VerifyGitHubOptions {
  payload: string | Buffer;
  signature: string | undefined | null;
  secret: string;
}

export function verifyGitHub(options: VerifyGitHubOptions): boolean {
  const { payload, signature, secret } = options;
  if (!signature || !signature.startsWith('sha256=')) return false;

  return verifyHmac({
    payload,
    signature: signature.slice('sha256='.length),
    secret,
    algorithm: 'sha256',
    encoding: 'hex',
  });
}

// ─── Slack ────────────────────────────────────────────────────────────────
//
// Slack signs: `v0:${timestamp}:${rawBody}` with HMAC-SHA256.
// Signature header is `v0=<hex>`. Timestamp is a separate header.

export interface VerifySlackOptions {
  payload: string | Buffer;
  signature: string | undefined | null;
  timestamp: string | undefined | null;
  secret: string;
  toleranceSeconds?: number;
  now?: () => number;
}

export function verifySlack(options: VerifySlackOptions): boolean {
  const {
    payload,
    signature,
    timestamp,
    secret,
    toleranceSeconds = DEFAULT_TOLERANCE_SECONDS,
    now = () => Math.floor(Date.now() / 1000),
  } = options;

  if (!signature || !signature.startsWith('v0=')) return false;
  if (!timestamp) return false;

  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return false;
  if (Math.abs(now() - ts) > toleranceSeconds) return false;

  const payloadStr =
    typeof payload === 'string' ? payload : payload.toString('utf8');
  const signedPayload = `v0:${ts}:${payloadStr}`;

  return verifyHmac({
    payload: signedPayload,
    signature: signature.slice('v0='.length),
    secret,
    algorithm: 'sha256',
    encoding: 'hex',
  });
}

// ─── Shopify ──────────────────────────────────────────────────────────────
//
// Shopify sends `X-Shopify-Hmac-Sha256: <base64>`. No prefix, base64 encoding.

export interface VerifyShopifyOptions {
  payload: string | Buffer;
  signature: string | undefined | null;
  secret: string;
}

export function verifyShopify(options: VerifyShopifyOptions): boolean {
  const { payload, signature, secret } = options;
  return verifyHmac({
    payload,
    signature,
    secret,
    algorithm: 'sha256',
    encoding: 'base64',
  });
}

// Re-export the generic helper so `import from 'hashcheck/providers'`
// callers don't need a second import from the root.
export { computeHmac };
