// Production cryptography entry point. Every CipherKeep vault module must
// import primitives from here and here only. The lab-boundary ESLint rule
// (see ../lab/README.md) blocks any path back to intentionally-broken code.
// Known-answer tests for every export live in ./kats/.

export { getRandomBytes } from "./random";
export { sha256, taggedHash } from "./hash";
export { hkdfSha256 } from "./kdf";
export {
  AEAD_KEY_BYTES,
  AEAD_NONCE_BYTES,
  AEAD_TAG_BYTES,
  aeadEncrypt,
  aeadDecrypt,
} from "./aead";
export type { AeadCiphertext } from "./aead";
export {
  STREAM_KEY_BYTES,
  STREAM_HEADER_BYTES,
  STREAM_ABYTES,
  generateStreamKey,
  createStreamEncryptor,
  createStreamDecryptor,
} from "./stream";
export type { StreamEncryptor, StreamDecryptor } from "./stream";
export {
  SIGNING_PUBLIC_KEY_BYTES,
  SIGNING_PRIVATE_KEY_BYTES,
  SIGNATURE_BYTES,
  generateSigningKeypair,
  signingKeypairFromSeed,
  sign,
  verify,
} from "./signing";
export type { SigningKeypair } from "./signing";
export {
  KEYWRAP_PUBLIC_KEY_BYTES,
  KEYWRAP_PRIVATE_KEY_BYTES,
  KEYWRAP_OVERHEAD_BYTES,
  generateKeyWrapKeypair,
  wrap,
  unwrap,
} from "./keywrap";
export type { KeyWrapKeypair } from "./keywrap";
export { canonicalize } from "./jcs";
export { leafHash, nodeHash, verifyInclusionProof, verifyConsistencyProof } from "./merkle";
export {
  concatBytes,
  bytesEqual,
  bytesToHex,
  hexToBytes,
  bytesToBase64url,
  base64urlToBytes,
  utf8Encode,
  utf8Decode,
} from "./bytes";

export const cryptoModuleVersion = "v1" as const;
