// src/index.ts
//
// Generic HMAC signature verification. Provider-specific helpers
// (Stripe, GitHub, Slack, Shopify) live in ./providers and delegate
// to verifyHmac under the hood.
//
// Design notes:
//   - All comparisons use crypto.timingSafeEqual to prevent timing attacks.
//   - Buffer lengths must match before comparison — timingSafeEqual throws
//     otherwise, so we length-check first and return false on mismatch.
//   - We accept the signature as either a hex string or a base64 string;
//     the caller tells us which via `encoding`.

import { createHmac, timingSafeEqual } from 'node:crypto';

export type HashAlgorithm = 'sha1' | 'sha256' | 'sha512';
export type SignatureEncoding = 'hex' | 'base64';

export interface VerifyHmacOptions {
  /** The raw request body, exactly as received on the wire. */
  payload: string | Buffer;
  /** The signature from the incoming request header. */
  signature: string | undefined | null;
  /** The shared secret. */
  secret: string;
  /** Hash algorithm. Defaults to 'sha256'. */
  algorithm?: HashAlgorithm;
  /** Signature encoding. Defaults to 'hex'. */
  encoding?: SignatureEncoding;
  /** If true, log verification failures to stderr. Default false. */
  debug?: boolean;
}

/**
 * Verify an HMAC signature against a payload and secret.
 *
 * Returns true only if the signature is present, well-formed, and
 * cryptographically valid. Never throws — malformed input returns false.
 */
export function verifyHmac(options: VerifyHmacOptions): boolean {
  const {
    payload,
    signature,
    secret,
    algorithm = 'sha256',
    encoding = 'hex',
    debug = false,
  } = options;

  if (!signature || typeof signature !== 'string') {
    if (debug) console.error('[hashcheck] missing or non-string signature');
    return false;
  }

  if (!secret) {
    if (debug) console.error('[hashcheck] missing secret');
    return false;
  }

  let providedBuf: Buffer;
  try {
    providedBuf = Buffer.from(signature, encoding);
  } catch {
    if (debug) console.error('[hashcheck] signature failed to decode');
    return false;
  }

  const expectedBuf = createHmac(algorithm, secret).update(payload).digest();

  // timingSafeEqual throws on length mismatch — guard first.
  if (providedBuf.length !== expectedBuf.length) {
    if (debug) {
      console.error(
        `[hashcheck] length mismatch: provided=${providedBuf.length}, expected=${expectedBuf.length}`
      );
    }
    return false;
  }

  return timingSafeEqual(providedBuf, expectedBuf);
}

/**
 * Compute the HMAC of a payload. Exposed for tests and for users who
 * want to generate signatures for outbound webhooks.
 */
export function computeHmac(
  payload: string | Buffer,
  secret: string,
  algorithm: HashAlgorithm = 'sha256',
  encoding: SignatureEncoding = 'hex'
): string {
  return createHmac(algorithm, secret).update(payload).digest(encoding);
}

export { verifyStripe, verifyGitHub, verifySlack, verifyShopify } from './providers';
