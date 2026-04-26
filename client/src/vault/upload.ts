import { APIError, type AuditEntrySummary } from "../api/client";
import { verifyAppendedEntry } from "../audit";
import { bytesToBase64url, wrap as keywrapWrap } from "../crypto";
import type { Session } from "../auth/session";
import { encryptToStream } from "./stream";
import { encryptMetadata, newFileID, buildEnvelopeBytes, signEnvelope } from "./wire";

/**
 * Encrypts `file` end-to-end on the client and uploads it to the vault.
 * The server never sees the plaintext, the filename, or the FK — only the
 * AEAD-wrapped versions of each, plus the Ed25519-signed envelope.
 *
 * Throws APIError on any non-2xx response, or a regular Error on a local
 * crypto / pre-flight failure.
 */
export async function uploadFile(file: File, session: Session): Promise<{ fileID: string }> {
  if (!session.material) {
    throw new Error("vault: session is locked — log in again to upload");
  }
  const { mk: _mk, signingKeypair, encKeypair } = session.material;
  void _mk; // explicitly unused — wrapping is to pk_enc, not MK.

  // 1) Read the file fully into memory. M4 caps practical sizes here; a
  //    follow-up will swap this for a streaming reader so multi-GB files
  //    don't allocate a contiguous buffer.
  const plaintext = new Uint8Array(await file.arrayBuffer());

  // 2) Generate a fresh FK and encrypt the body via secretstream chunks.
  const { fk, ciphertext, ciphertextHash } = await encryptToStream(plaintext);

  // 3) Encrypt the metadata blob with the same FK.
  const encryptedMetadata = await encryptMetadata(
    {
      v: 1,
      filename: file.name,
      size: file.size,
      mime: file.type || "application/octet-stream",
      uploaded_at: new Date().toISOString(),
    },
    fk,
  );

  // 4) Wrap the FK to the owner's pk_enc using a sealed box. On download
  //    the client unwraps with sk_enc.
  const wrappedFK = await keywrapWrap(fk, encKeypair.publicKey);

  // 5) Build the canonical-JSON envelope and sign it with sk_sig.
  const fileID = newFileID();
  const { bytes: envelopeBytes, base64url: envelopeB64 } = buildEnvelopeBytes({
    v: 1,
    type: "upload",
    file_id: fileID,
    owner: session.userID,
    encrypted_metadata: bytesToBase64url(encryptedMetadata),
    wrapped_fk_for_owner: bytesToBase64url(wrappedFK),
    ciphertext_hash: bytesToBase64url(ciphertextHash),
    ciphertext_size: ciphertext.length,
  });
  const signatureB64 = await signEnvelope(envelopeBytes, signingKeypair.privateKey);

  // 6) POST. The server verifies signature, hashes the body as it streams
  //    to the blob store, and rejects on any mismatch.
  const r = await fetch("/api/files", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${session.sessionToken}`,
      "Content-Type": "application/octet-stream",
      "X-CipherKeep-Envelope": envelopeB64,
      "X-CipherKeep-Signature": signatureB64,
    },
    // Cast: TS 5.7+ tightened BodyInit to require ArrayBuffer-backed views.
    // Uint8Array<ArrayBufferLike> at runtime satisfies BodyInit; same cast
    // we use for crypto.subtle in src/crypto/hash.ts.
    body: ciphertext as BodyInit,
  });
  if (!r.ok) {
    let code = "unknown";
    let message = r.statusText;
    try {
      const body = (await r.json()) as { code?: string; message?: string };
      code = body.code ?? code;
      message = body.message ?? message;
    } catch {
      /* non-JSON body, fall back to statusText */
    }
    throw new APIError(r.status, code, message);
  }
  const out = (await r.json()) as { file_id: string; audit?: AuditEntrySummary };
  // Verify the upload was appended to the audit log and that the server
  // can prove its inclusion in a fresh, signed STH. Best-effort: failure
  // raises the tamper banner but doesn't unwind the upload.
  if (out.audit) {
    try {
      await verifyAppendedEntry(out.audit);
    } catch {
      /* tamper status set */
    }
  }
  return { fileID: out.file_id };
}
