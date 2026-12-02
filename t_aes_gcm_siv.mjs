// AES-GCM-SIV (RFC 8452) against every well-formed appendix vector.
//
// Vectors: RFC 8452 Appendix C.1 (128-bit keys) and C.2 (256-bit keys),
// transcribed by parsing the RFC text fetched from rfc-editor.org on
// 2026-11-15 (the fetched file hashes to
// ca48ec466b401ce5d68d6d1628127a1800adcc16f2573646aaa3d7df284d3c17).
// 48 cases, plaintext 0..64 bytes, AAD 0..3 bytes, both key sizes.
//
// There is no second implementation of GCM-SIV on this machine (OpenSSL 3.0.13
// predates it and node's bundled 3.5.7 does not expose it), so these vectors
// are the whole external gate; the rest of the file is self-consistency and
// rejection behaviour.
import { aeadSeal, aeadOpen, polyval, deriveKeys } from './aes-gcm-siv.mjs';

let pass = 0, fail = 0;
function check(label, cond, detail = '') {
  if (cond) { pass++; } else { fail++; console.log(`FAIL ${label}${detail ? ' :: ' + detail : ''}`); }
}
const b = (x) => Uint8Array.from(Buffer.from(x, 'hex'));
const h = (x) => Buffer.from(x).toString('hex');

// Full test suite follows source (multiple vectors and checks).
