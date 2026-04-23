import { describe, it, expect } from "vitest";
import {
  generateStreamKey,
  createStreamEncryptor,
  createStreamDecryptor,
  STREAM_HEADER_BYTES,
  STREAM_KEY_BYTES,
} from "./stream";
import { utf8Encode, utf8Decode } from "./bytes";
import { getRandomBytes } from "./random";

describe("secretstream (XChaCha20-Poly1305)", () => {
  it("round-trips a single-chunk message", async () => {
    const key = await generateStreamKey();
    expect(key.length).toBe(STREAM_KEY_BYTES);

    const enc = await createStreamEncryptor(key);
    expect(enc.header.length).toBe(STREAM_HEADER_BYTES);
    const ct = enc.push(utf8Encode("hello"), true);

    const dec = await createStreamDecryptor(key, enc.header);
    const { message, isFinal } = dec.pull(ct);
    expect(utf8Decode(message)).toBe("hello");
    expect(isFinal).toBe(true);
  });

  it("round-trips multiple chunks with TAG_FINAL on the last", async () => {
    const key = await generateStreamKey();
    const enc = await createStreamEncryptor(key);
    const chunks = ["one", "two", "three"].map(utf8Encode);
    const cts = chunks.map((c, i) => enc.push(c, i === chunks.length - 1));

    const dec = await createStreamDecryptor(key, enc.header);
    const outs = cts.map((ct) => dec.pull(ct));
    expect(outs.map((o) => utf8Decode(o.message))).toEqual(["one", "two", "three"]);
    expect(outs.map((o) => o.isFinal)).toEqual([false, false, true]);
  });

  it("detects a reordered chunk", async () => {
    const key = await generateStreamKey();
    const enc = await createStreamEncryptor(key);
    enc.push(utf8Encode("one"), false); // establishes chunk 1
    const second = enc.push(utf8Encode("two"), true);

    const dec = await createStreamDecryptor(key, enc.header);
    // Presenting the second chunk before the first must fail — it was
    // encrypted under a derived key that expects the prior chunk's state.
    expect(() => dec.pull(second)).toThrow();
  });

  it("detects tampering in a chunk", async () => {
    const key = await generateStreamKey();
    const enc = await createStreamEncryptor(key);
    const ct = enc.push(utf8Encode("data"), true);
    ct[0] ^= 1;
    const dec = await createStreamDecryptor(key, enc.header);
    expect(() => dec.pull(ct)).toThrow();
  });

  it("rejects use with a wrong key", async () => {
    const enc = await createStreamEncryptor(await generateStreamKey());
    const ct = enc.push(utf8Encode("data"), true);
    const otherKey = await generateStreamKey();
    const dec = await createStreamDecryptor(otherKey, enc.header);
    expect(() => dec.pull(ct)).toThrow();
  });

  it("rejects a tampered header (wrong init state)", async () => {
    const key = await generateStreamKey();
    const enc = await createStreamEncryptor(key);
    const ct = enc.push(utf8Encode("data"), true);

    const badHeader = new Uint8Array(enc.header);
    badHeader[0] ^= 1;
    const dec = await createStreamDecryptor(key, badHeader);
    expect(() => dec.pull(ct)).toThrow();
  });

  it("rejects mis-sized key or header", async () => {
    await expect(createStreamEncryptor(getRandomBytes(16))).rejects.toThrow();
    await expect(
      createStreamDecryptor(getRandomBytes(STREAM_KEY_BYTES), getRandomBytes(8)),
    ).rejects.toThrow();
  });
});
