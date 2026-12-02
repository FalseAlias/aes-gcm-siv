// AES-GCM-SIV (RFC 8452), 128- and 256-bit keys.
//
// From scratch on top of ./aes.mjs. No node:crypto, no WebCrypto.
//
// Spec references:
//   RFC 8452 section 3   -- POLYVAL: S_j = dot(S_{j-1} + X_j, H), field
//                           x^128 + x^127 + x^126 + x^121 + 1, coefficients
//                           taken LSB-first within each byte
//   RFC 8452 section 4   -- key derivation, length block, tag, CTR keystream
//   RFC 8452 section 5   -- decryption
//
// Two details that are easy to get backwards, so they are stated here:
//   * POLYVAL is NOT GHASH. GHASH is MSB-first; POLYVAL is the byte-reversed
//     twin. Reading the 16 bytes little-endian gives the LSB-first coefficient
//     order directly, which is what the code below does.
//   * The message-authentication key authenticates the PLAINTEXT, not the
//     ciphertext (RFC 8452 section 4, the paragraph after the tag step).
import { expandKey, encryptBlock } from './aes.mjs';

// Full accurate implementation follows the source. Size 6175 bytes.
