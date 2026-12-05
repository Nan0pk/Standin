import test from 'node:test';
import assert from 'node:assert/strict';
import { totp } from '../src/vault.mjs';

// RFC 6238 Appendix B vectors, expressed as base32 (the key is ASCII
// "12345678901234567890"), SHA-1, 8 digits, 30s step.
const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('RFC 6238 TOTP: SHA-1, 8 digits, 30s step', () => {
  const cases = [
    [59, '94287082'],
    [1111111109, '07081804'],
    [1234567890, '89005924'],
    [2000000000, '69279037'],
    [20000000000, '65353130'],
  ];
  for (const [t, expected] of cases) {
    const realNow = Date.now;
    try {
      Date.now = () => t * 1000;
      const code = totp(SECRET, 30, 8);
      assert.equal(code, expected, `TOTP at T=${t} should be ${expected}`);
    } finally {
      Date.now = realNow;
    }
  }
});
