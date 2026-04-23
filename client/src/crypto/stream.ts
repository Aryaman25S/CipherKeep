import { sodium } from "./sodium";

// Streaming AEAD via libsodium secretstream (XChaCha20-Poly1305 with automatic
// per-chunk nonce management and explicit TAG_FINAL on the last chunk, so a
// truncated or reordered upload is detected at the first bad chunk.
// See docs/adr/0003-secretstream-for-files.md.

export const STREAM_KEY_BYTES = 32;
export const STREAM_HEADER_BYTES = 24;
export const STREAM_ABYTES = 17; // per-chunk overhead: 16-byte tag + 1-byte tag-type

export async function generateStreamKey(): Promise<Uint8Array> {
  const s = await sodium();
  return s.crypto_secretstream_xchacha20poly1305_keygen();
}

export interface StreamEncryptor {
  /** 24-byte header the decryptor needs; prepend it to the ciphertext stream. */
  header: Uint8Array;
  /** Encrypt one chunk. `isFinal=true` on the last chunk prevents undetected truncation. */
  push(chunk: Uint8Array, isFinal: boolean): Uint8Array;
}

export async function createStreamEncryptor(key: Uint8Array): Promise<StreamEncryptor> {
  if (key.length !== STREAM_KEY_BYTES) {
    throw new Error(`createStreamEncryptor: key must be ${STREAM_KEY_BYTES} bytes`);
  }
  const s = await sodium();
  const { state, header } = s.crypto_secretstream_xchacha20poly1305_init_push(key);
  return {
    header,
    push(chunk, isFinal) {
      return s.crypto_secretstream_xchacha20poly1305_push(
        state,
        chunk,
        null,
        isFinal
          ? s.crypto_secretstream_xchacha20poly1305_TAG_FINAL
          : s.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
      );
    },
  };
}

export interface StreamDecryptor {
  /** Decrypt one chunk. `isFinal` in the return indicates TAG_FINAL was observed. */
  pull(chunk: Uint8Array): { message: Uint8Array; isFinal: boolean };
}

export async function createStreamDecryptor(
  key: Uint8Array,
  header: Uint8Array,
): Promise<StreamDecryptor> {
  if (key.length !== STREAM_KEY_BYTES) {
    throw new Error(`createStreamDecryptor: key must be ${STREAM_KEY_BYTES} bytes`);
  }
  if (header.length !== STREAM_HEADER_BYTES) {
    throw new Error(`createStreamDecryptor: header must be ${STREAM_HEADER_BYTES} bytes`);
  }
  const s = await sodium();
  const state = s.crypto_secretstream_xchacha20poly1305_init_pull(header, key);
  return {
    pull(chunk) {
      const r = s.crypto_secretstream_xchacha20poly1305_pull(state, chunk, null);
      if (r === false) {
        throw new Error("secretstream pull: authentication failed (corrupt or reordered chunk)");
      }
      return {
        message: r.message,
        isFinal: r.tag === s.crypto_secretstream_xchacha20poly1305_TAG_FINAL,
      };
    },
  };
}
