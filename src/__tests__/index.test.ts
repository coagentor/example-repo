// src/__tests__/index.test.ts

import { describe, it, expect } from 'vitest';
import { createHmac } from 'node:crypto';
import { verifyHmac, computeHmac } from '../index';
import {
  verifyStripe,
  verifyGitHub,
  verifySlack,
  verifyShopify,
} from '../providers';

const SECRET = 'whsec_test_secret_abcdef123456';
const PAYLOAD = JSON.stringify({ event: 'user.created', id: 'usr_42' });

function sign(payload: string, secret: string, enc: 'hex' | 'base64' = 'hex') {
  return createHmac('sha256', secret).update(payload).digest(enc);
}

describe('verifyHmac', () => {
  it('accepts a valid signature', () => {
    const sig = sign(PAYLOAD, SECRET);
    expect(verifyHmac({ payload: PAYLOAD, signature: sig, secret: SECRET })).toBe(true);
  });

  it('rejects a tampered payload', () => {
    const sig = sign(PAYLOAD, SECRET);
    expect(
      verifyHmac({ payload: PAYLOAD + 'x', signature: sig, secret: SECRET })
    ).toBe(false);
  });

  it('rejects a wrong secret', () => {
    const sig = sign(PAYLOAD, SECRET);
    expect(
      verifyHmac({ payload: PAYLOAD, signature: sig, secret: 'not-the-secret' })
    ).toBe(false);
  });

  it('rejects missing signature without throwing', () => {
    expect(verifyHmac({ payload: PAYLOAD, signature: null, secret: SECRET })).toBe(false);
    expect(verifyHmac({ payload: PAYLOAD, signature: '', secret: SECRET })).toBe(false);
  });

  it('rejects malformed hex without throwing', () => {
    expect(
      verifyHmac({ payload: PAYLOAD, signature: 'not-hex-at-all', secret: SECRET })
    ).toBe(false);
  });

  it('supports base64 encoding', () => {
    const sig = sign(PAYLOAD, SECRET, 'base64');
    expect(
      verifyHmac({ payload: PAYLOAD, signature: sig, secret: SECRET, encoding: 'base64' })
    ).toBe(true);
  });
});

describe('verifyStripe', () => {
  const now = 1_712_000_000;

  function buildStripeHeader(ts: number, payload: string, secret: string) {
    const signed = `${ts}.${payload}`;
    const v1 = createHmac('sha256', secret).update(signed).digest('hex');
    return `t=${ts},v1=${v1}`;
  }

  it('accepts a fresh, valid signature', () => {
    const header = buildStripeHeader(now, PAYLOAD, SECRET);
    expect(
      verifyStripe({ payload: PAYLOAD, header, secret: SECRET, now: () => now })
    ).toBe(true);
  });

  it('rejects a stale signature past the tolerance window', () => {
    const header = buildStripeHeader(now - 600, PAYLOAD, SECRET);
    expect(
      verifyStripe({ payload: PAYLOAD, header, secret: SECRET, now: () => now })
    ).toBe(false);
  });

  it('accepts either v1 signature during key rotation', () => {
    const oldSecret = 'whsec_old';
    const signed = `${now}.${PAYLOAD}`;
    const oldSig = createHmac('sha256', oldSecret).update(signed).digest('hex');
    const newSig = createHmac('sha256', SECRET).update(signed).digest('hex');
    const header = `t=${now},v1=${oldSig},v1=${newSig}`;

    expect(
      verifyStripe({ payload: PAYLOAD, header, secret: SECRET, now: () => now })
    ).toBe(true);
  });

  it('rejects a header with no v1 signature', () => {
    const header = `t=${now}`;
    expect(
      verifyStripe({ payload: PAYLOAD, header, secret: SECRET, now: () => now })
    ).toBe(false);
  });
});

describe('verifyGitHub', () => {
  it('accepts a sha256= prefixed signature', () => {
    const sig = `sha256=${sign(PAYLOAD, SECRET)}`;
    expect(verifyGitHub({ payload: PAYLOAD, signature: sig, secret: SECRET })).toBe(true);
  });

  it('rejects an unprefixed signature', () => {
    const sig = sign(PAYLOAD, SECRET);
    expect(verifyGitHub({ payload: PAYLOAD, signature: sig, secret: SECRET })).toBe(false);
  });
});

describe('verifySlack', () => {
  const now = 1_712_000_000;

  it('accepts a fresh, valid v0 signature', () => {
    const signed = `v0:${now}:${PAYLOAD}`;
    const sig = `v0=${createHmac('sha256', SECRET).update(signed).digest('hex')}`;
    expect(
      verifySlack({
        payload: PAYLOAD,
        signature: sig,
        timestamp: String(now),
        secret: SECRET,
        now: () => now,
      })
    ).toBe(true);
  });

  it('rejects if timestamp header is missing', () => {
    const sig = 'v0=deadbeef';
    expect(
      verifySlack({
        payload: PAYLOAD,
        signature: sig,
        timestamp: null,
        secret: SECRET,
        now: () => now,
      })
    ).toBe(false);
  });
});

describe('verifyShopify', () => {
  it('accepts a valid base64 signature', () => {
    const sig = sign(PAYLOAD, SECRET, 'base64');
    expect(verifyShopify({ payload: PAYLOAD, signature: sig, secret: SECRET })).toBe(true);
  });
});

describe('computeHmac', () => {
  it('round-trips with verifyHmac', () => {
    const sig = computeHmac(PAYLOAD, SECRET);
    expect(verifyHmac({ payload: PAYLOAD, signature: sig, secret: SECRET })).toBe(true);
  });
});
