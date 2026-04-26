// Streaming-AEAD wire format used between client and server. The body of
// `POST /api/files` and the body of `GET /api/files/{id}` are both:
//
//     [24-byte secretstream header] [chunk1] [chunk2] ... [chunkN]
//
// Each chunk encrypts up to PLAINTEXT_CHUNK bytes of plaintext and produces
// PLAINTEXT_CHUNK + STREAM_ABYTES bytes of ciphertext (16-byte Poly1305 tag
// + 1-byte tag-type byte). The last chunk may be smaller and MUST carry
// libsodium's TAG_FINAL — the decoder verifies this so a truncated body is
// detected at the boundary.
//
// The server is not aware of chunk boundaries: it just streams the whole
// body to the blob store. Boundaries matter only here on the client.

import {
  STREAM_ABYTES,
  STREAM_HEADER_BYTES,
  concatBytes,
  createStreamDecryptor,
  createStreamEncryptor,
  generateStreamKey,
  sha256,
} from "../crypto";

export const PLAINTEXT_CHUNK = 64 * 1024; // 64 KiB
export const CIPHERTEXT_CHUNK = PLAINTEXT_CHUNK + STREAM_ABYTES; // 65553

/**
 * Encrypt a plaintext buffer into the on-the-wire ciphertext stream and
 * return both the bytes and a fresh FK. Computing the SHA-256 here lets
 * the caller put it into the signed envelope without a second pass.
 */
export async function encryptToStream(
  plaintext: Uint8Array,
): Promise<{ fk: Uint8Array; ciphertext: Uint8Array; ciphertextHash: Uint8Array }> {
  const fk = await generateStreamKey();
  const enc = await createStreamEncryptor(fk);

  const parts: Uint8Array[] = [enc.header];
  if (plaintext.length === 0) {
    // Zero-byte file: emit one empty TAG_FINAL chunk so the decoder still
    // sees a properly-terminated stream.
    parts.push(enc.push(new Uint8Array(0), true));
  } else {
    for (let off = 0; off < plaintext.length; off += PLAINTEXT_CHUNK) {
      const end = Math.min(off + PLAINTEXT_CHUNK, plaintext.length);
      const isFinal = end === plaintext.length;
      parts.push(enc.push(plaintext.subarray(off, end), isFinal));
    }
  }

  const ciphertext = concatBytes(...parts);
  const ciphertextHash = await sha256(ciphertext);
  return { fk, ciphertext, ciphertextHash };
}

/**
 * Decrypt a server-returned stream back into plaintext. Throws if any
 * chunk fails authentication, if TAG_FINAL appears anywhere but the last
 * chunk, or if the stream ends without TAG_FINAL.
 */
export async function decryptStream(
  ciphertext: Uint8Array,
  fk: Uint8Array,
): Promise<Uint8Array> {
  if (ciphertext.length < STREAM_HEADER_BYTES) {
    throw new Error("decryptStream: ciphertext shorter than secretstream header");
  }
  const header = ciphertext.slice(0, STREAM_HEADER_BYTES);
  const dec = await createStreamDecryptor(fk, header);

  const out: Uint8Array[] = [];
  let off = STREAM_HEADER_BYTES;
  let sawFinal = false;
  while (off < ciphertext.length) {
    const remaining = ciphertext.length - off;
    const take = Math.min(CIPHERTEXT_CHUNK, remaining);
    const chunk = ciphertext.subarray(off, off + take);
    const { message, isFinal } = dec.pull(chunk);
    if (sawFinal) {
      throw new Error("decryptStream: bytes after TAG_FINAL");
    }
    if (isFinal) sawFinal = true;
    out.push(message);
    off += take;
  }
  if (!sawFinal) {
    throw new Error("decryptStream: stream ended without TAG_FINAL (truncated)");
  }
  return concatBytes(...out);
}
