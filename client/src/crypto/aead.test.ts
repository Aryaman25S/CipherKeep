import { describe, it, expect } from "vitest";
import {
  aeadEncrypt,
  aeadDecrypt,
  AEAD_KEY_BYTES,
  AEAD_NONCE_BYTES,
  AEAD_TAG_BYTES,
} from "./aead";
import { getRandomBytes } from "./random";
import { utf8Encode } from "./bytes";

// NOTE: libsodium's own test suite already pins XChaCha20-Poly1305 against the
// IETF draft vectors (draft-irtf-cfrg-xchacha). The tests here verify the
// *contract of our wrapper* against the library: round-trip, tamper detection,
// nonce-unique output. Spec-level KAT-drift would be caught on libsodium upgrade
// by libsodium's own CI.

describe("XChaCha20-Poly1305 AEAD", () => {
  const key = () => getRandomBytes(AEAD_KEY_BYTES);

  it("round-trips", async () => {
    const k = key();
    const pt = utf8Encode("The quick brown fox jumps over the lazy dog.");
    const { nonce, ciphertext } = await aeadEncrypt(pt, null, k);
    expect(nonce.length).toBe(AEAD_NONCE_BYTES);
    expect(ciphertext.length).toBe(pt.length + AEAD_TAG_BYTES);
    const out = await aeadDecrypt(ciphertext, nonce, null, k);
    expect(new TextDecoder().decode(out)).toBe(
      "The quick brown fox jumps over the lazy dog.",
    );
  });

  it("round-trips with AAD", async () => {
    const k = key();
    const pt = utf8Encode("inner");
    const aad = utf8Encode("public header");
    const { nonce, ciphertext } = await aeadEncrypt(pt, aad, k);
    const out = await aeadDecrypt(ciphertext, nonce, aad, k);
    expect(new TextDecoder().decode(out)).toBe("inner");
  });

  it("rejects a tampered ciphertext", async () => {
    const k = key();
    const { nonce, ciphertext } = await aeadEncrypt(utf8Encode("hi"), null, k);
    ciphertext[0] ^= 1;
    await expect(aeadDecrypt(ciphertext, nonce, null, k)).rejects.toThrow();
  });

  it("rejects a tampered tag", async () => {
    const k = key();
    const { nonce, ciphertext } = await aeadEncrypt(utf8Encode("hi"), null, k);
    ciphertext[ciphertext.length - 1] ^= 1;
    await expect(aeadDecrypt(ciphertext, nonce, null, k)).rejects.toThrow();
  });

  it("rejects a wrong nonce", async () => {
    const k = key();
    const { ciphertext } = await aeadEncrypt(utf8Encode("hi"), null, k);
    await expect(
      aeadDecrypt(ciphertext, getRandomBytes(AEAD_NONCE_BYTES), null, k),
    ).rejects.toThrow();
  });

  it("rejects a wrong key", async () => {
    const { nonce, ciphertext } = await aeadEncrypt(utf8Encode("hi"), null, key());
    await expect(aeadDecrypt(ciphertext, nonce, null, key())).rejects.toThrow();
  });

  it("rejects an AAD mismatch", async () => {
    const k = key();
    const { nonce, ciphertext } = await aeadEncrypt(
      utf8Encode("hi"),
      utf8Encode("A"),
      k,
    );
    await expect(aeadDecrypt(ciphertext, nonce, utf8Encode("B"), k)).rejects.toThrow();
    await expect(aeadDecrypt(ciphertext, nonce, null, k)).rejects.toThrow();
  });

  it("produces a different nonce for each call when nonce is unspecified", async () => {
    const k = key();
    const a = await aeadEncrypt(utf8Encode("x"), null, k);
    const b = await aeadEncrypt(utf8Encode("x"), null, k);
    // Two 192-bit random nonces colliding is astronomically unlikely; if this
    // ever fires, our RNG is broken.
    let same = true;
    for (let i = 0; i < AEAD_NONCE_BYTES; i++) if (a.nonce[i] !== b.nonce[i]) same = false;
    expect(same).toBe(false);
  });

  it("rejects mis-sized keys", async () => {
    await expect(
      aeadEncrypt(utf8Encode("hi"), null, new Uint8Array(16)),
    ).rejects.toThrow();
  });
});
