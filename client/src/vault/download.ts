import { APIError } from "../api/client";
import {
  base64urlToBytes,
  bytesEqual,
  sha256,
  unwrap as keywrapUnwrap,
  utf8Decode,
  verify,
} from "../crypto";
import type { Session } from "../auth/session";
import { decryptStream } from "./stream";
import { decryptMetadata } from "./wire";
import type { DownloadedFile, FileMetadata } from "./types";

/**
 * Fetches one encrypted file from the vault, verifies the server-returned
 * signature against the user's pinned pk_sig, decrypts the body, and
 * returns the plaintext bytes plus filename + MIME for the UI to surface.
 *
 * The signature check is the architectural backstop: even a fully
 * compromised server cannot serve a forged file under your file_id
 * without also forging an Ed25519 signature under your pk_sig — which is
 * what the device-compromise threat model says we cannot defend against
 * (cf. docs/threat-model.md §3 A4).
 */
export async function downloadFile(fileID: string, session: Session): Promise<DownloadedFile> {
  if (!session.material) {
    throw new Error("vault: session is locked — log in again to download");
  }
  const { signingKeypair, encKeypair } = session.material;

  const r = await fetch(`/api/files/${fileID}`, {
    method: "GET",
    headers: { Authorization: `Bearer ${session.sessionToken}` },
  });
  if (!r.ok) {
    let code = "unknown";
    let message = r.statusText;
    try {
      const body = (await r.json()) as { code?: string; message?: string };
      code = body.code ?? code;
      message = body.message ?? message;
    } catch {
      /* */
    }
    throw new APIError(r.status, code, message);
  }
  const envelopeB64 = r.headers.get("X-CipherKeep-Envelope");
  const signatureB64 = r.headers.get("X-CipherKeep-Signature");
  if (!envelopeB64 || !signatureB64) {
    throw new Error("vault: response missing envelope or signature header");
  }
  const envelopeBytes = base64urlToBytes(envelopeB64);
  const signature = base64urlToBytes(signatureB64);

  // Verify under the pinned signing pubkey BEFORE we trust anything in
  // the envelope. If verify returns false we abort without consuming the
  // body — though by this point the bytes are already in flight, so the
  // network cost has been paid; a future improvement would be to fetch
  // a head-only metadata endpoint first.
  const sigOk = await verify(signature, envelopeBytes, signingKeypair.publicKey);
  if (!sigOk) {
    throw new Error("vault: server-returned signature does not verify under the user's pk_sig");
  }

  // Parse the envelope. We don't need a canonical-JSON parser — JSON.parse
  // is fine because we only read fields back out; the integrity comes
  // from the byte-level signature check above.
  const env = JSON.parse(utf8Decode(envelopeBytes)) as {
    v: number;
    type: string;
    file_id: string;
    owner: string;
    encrypted_metadata: string;
    wrapped_fk_for_owner: string;
    ciphertext_hash: string;
    ciphertext_size: number;
  };
  if (env.v !== 1 || env.type !== "upload" || env.file_id !== fileID) {
    throw new Error("vault: envelope fields disagree with request");
  }

  // Pull the body, hash it, compare against the signed envelope. AEAD
  // would also catch tampering at decrypt time, but checking the hash
  // first gives a clear "the bytes you got are the bytes that were
  // signed" signal even before unwrapping.
  const ciphertext = new Uint8Array(await r.arrayBuffer());
  const expectedHash = base64urlToBytes(env.ciphertext_hash);
  const gotHash = await sha256(ciphertext);
  if (!bytesEqual(gotHash, expectedHash)) {
    throw new Error("vault: downloaded ciphertext hash does not match signed envelope");
  }

  // Unwrap FK and decrypt metadata + body.
  const wrappedFK = base64urlToBytes(env.wrapped_fk_for_owner);
  const fk = await keywrapUnwrap(wrappedFK, encKeypair);
  const meta: FileMetadata = await decryptMetadata(base64urlToBytes(env.encrypted_metadata), fk);
  const plaintext = await decryptStream(ciphertext, fk);

  return { filename: meta.filename, mime: meta.mime, bytes: plaintext };
}
