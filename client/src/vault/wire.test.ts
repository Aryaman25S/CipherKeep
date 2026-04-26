import { describe, expect, it } from "vitest";
import {
  base64urlToBytes,
  bytesToBase64url,
  generateKeyWrapKeypair,
  generateSigningKeypair,
  getRandomBytes,
  sha256,
  unwrap as keywrapUnwrap,
  utf8Decode,
  utf8Encode,
  verify,
  wrap as keywrapWrap,
} from "../crypto";
import { decryptMetadata, encryptMetadata, buildEnvelopeBytes, signEnvelope } from "./wire";
import { decryptStream, encryptToStream } from "./stream";
import type { FileMetadata } from "./types";

describe("vault wire format", () => {
  it("metadata: encrypt and decrypt round-trip under the same FK", async () => {
    const fk = getRandomBytes(32);
    const meta: FileMetadata = {
      v: 1,
      filename: "résumé.pdf",
      size: 12345,
      mime: "application/pdf",
      uploaded_at: "2026-04-26T12:00:00Z",
    };
    const blob = await encryptMetadata(meta, fk);
    expect(await decryptMetadata(blob, fk)).toEqual(meta);
  });

  it("metadata: AEAD rejects a wrong FK", async () => {
    const fk = getRandomBytes(32);
    const blob = await encryptMetadata(
      { v: 1, filename: "a.txt", size: 1, mime: "text/plain", uploaded_at: "2026-01-01T00:00:00Z" },
      fk,
    );
    await expect(decryptMetadata(blob, getRandomBytes(32))).rejects.toThrow();
  });
});

describe("vault streaming", () => {
  it("encrypts and decrypts a multi-chunk file unchanged", async () => {
    const plaintext = new Uint8Array(200_000); // ~3 chunks at 64 KiB each
    for (let i = 0; i < plaintext.length; i++) plaintext[i] = i & 0xff;

    const { fk, ciphertext, ciphertextHash } = await encryptToStream(plaintext);
    expect(ciphertext.length).toBeGreaterThan(plaintext.length); // tag overhead
    expect(ciphertextHash.length).toBe(32);

    const out = await decryptStream(ciphertext, fk);
    expect(out.length).toBe(plaintext.length);
    expect(out).toEqual(plaintext);
  });

  it("handles a zero-byte file", async () => {
    const { fk, ciphertext } = await encryptToStream(new Uint8Array(0));
    const out = await decryptStream(ciphertext, fk);
    expect(out.length).toBe(0);
  });

  it("rejects truncation", async () => {
    const plaintext = new Uint8Array(10_000);
    const { fk, ciphertext } = await encryptToStream(plaintext);
    const truncated = ciphertext.subarray(0, ciphertext.length - 100);
    await expect(decryptStream(truncated, fk)).rejects.toThrow();
  });

  it("rejects a flipped bit anywhere in the body", async () => {
    const plaintext = new Uint8Array(5000);
    const { fk, ciphertext } = await encryptToStream(plaintext);
    const tampered = new Uint8Array(ciphertext);
    tampered[100] ^= 0x01;
    await expect(decryptStream(tampered, fk)).rejects.toThrow();
  });
});

describe("envelope sign + verify", () => {
  it("signs envelope bytes and verifies under pk_sig", async () => {
    const kp = await generateSigningKeypair();
    const { bytes, base64url } = buildEnvelopeBytes({
      v: 1,
      type: "upload",
      file_id: "0".repeat(64),
      owner: "abc",
      encrypted_metadata: "AA",
      wrapped_fk_for_owner: "BB",
      ciphertext_hash: bytesToBase64url(new Uint8Array(32)),
      ciphertext_size: 100,
    });
    expect(base64urlToBytes(base64url)).toEqual(bytes);

    const sigB64 = await signEnvelope(bytes, kp.privateKey);
    const sig = base64urlToBytes(sigB64);
    expect(await verify(sig, bytes, kp.publicKey)).toBe(true);

    // tamper with one byte of the envelope: signature must fail
    const tampered = new Uint8Array(bytes);
    tampered[5] ^= 0x01;
    expect(await verify(sig, tampered, kp.publicKey)).toBe(false);
  });
});

describe("end-to-end vault round-trip (no server)", () => {
  it("encrypt → wrap FK → sign envelope → reverse all of it", async () => {
    // The client roles: signing keys for the envelope, enc keys for FK wrap.
    const sigKp = await generateSigningKeypair();
    const encKp = await generateKeyWrapKeypair();

    const filePlaintext = utf8Encode("the quick brown fox jumps over the lazy dog\n".repeat(2000));
    const meta: FileMetadata = {
      v: 1,
      filename: "fox.txt",
      size: filePlaintext.length,
      mime: "text/plain",
      uploaded_at: "2026-04-26T13:00:00Z",
    };

    // -- upload side --
    const { fk, ciphertext, ciphertextHash } = await encryptToStream(filePlaintext);
    const encMeta = await encryptMetadata(meta, fk);
    const wrappedFK = await keywrapWrap(fk, encKp.publicKey);

    const { bytes: envelopeBytes } = buildEnvelopeBytes({
      v: 1,
      type: "upload",
      file_id: "f".repeat(64),
      owner: "alice",
      encrypted_metadata: bytesToBase64url(encMeta),
      wrapped_fk_for_owner: bytesToBase64url(wrappedFK),
      ciphertext_hash: bytesToBase64url(ciphertextHash),
      ciphertext_size: ciphertext.length,
    });
    const sigB64 = await signEnvelope(envelopeBytes, sigKp.privateKey);

    // -- transit -- (server stores envelopeBytes, sigB64, ciphertext as-is) --

    // -- download side --
    expect(
      await verify(base64urlToBytes(sigB64), envelopeBytes, sigKp.publicKey),
    ).toBe(true);
    const env = JSON.parse(utf8Decode(envelopeBytes));
    const fkBack = await keywrapUnwrap(base64urlToBytes(env.wrapped_fk_for_owner), encKp);
    const metaBack = await decryptMetadata(base64urlToBytes(env.encrypted_metadata), fkBack);
    expect(metaBack.filename).toBe("fox.txt");

    const hashBack = await sha256(ciphertext);
    expect(bytesToBase64url(hashBack)).toBe(env.ciphertext_hash);

    const plaintextBack = await decryptStream(ciphertext, fkBack);
    expect(plaintextBack).toEqual(filePlaintext);
  });
});
