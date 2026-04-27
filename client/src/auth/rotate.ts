// Compromise rotation orchestrator. Generates fresh (sk_sig, sk_enc),
// re-wraps every owned file's FK + every incoming share's FK to the new
// pk_enc, re-signs every owned upload envelope under the new sk_sig,
// signs the transition with the OLD sk_sig (proves authorization), and
// posts the lot to /api/auth/rotate-keys. The server invalidates every
// existing session for the user and appends a key_rotated audit entry.
//
// MK and the password-derived KEK are NOT changed. Compromise rotation
// addresses key compromise, not password compromise; the latter is what
// changePassword is for.

import {
  api,
  type AuditEntrySummary,
  type RotateKeysRequest,
  type RotateKeysResponse,
  type RotateOwnedFileUpdate,
  type RotateShareUpdate,
} from "../api/client";
import { verifyAppendedEntry } from "../audit";
import {
  aeadEncrypt,
  AEAD_NONCE_BYTES,
  bytesToBase64url,
  concatBytes,
  generateKeyWrapKeypair,
  generateSigningKeypair,
  sign,
  unwrap as keywrapUnwrap,
  wrap as keywrapWrap,
} from "../crypto";
import {
  buildEnvelopeBytes,
  signEnvelope,
  type UploadEnvelope,
} from "../vault/wire";
import type { Session } from "./session";
import type { VaultFileListItem } from "../vault/types";
import { listVaultFiles } from "../vault/list";

async function wrapBlob(plaintext: Uint8Array, key: Uint8Array): Promise<Uint8Array> {
  const { nonce, ciphertext } = await aeadEncrypt(plaintext, null, key);
  return concatBytes(nonce, ciphertext);
}

void AEAD_NONCE_BYTES; // referenced for symmetry with keys.ts; not used here

export interface RotationProgress {
  stage:
    | "listing"
    | "regenerating-keys"
    | "rewrapping-owned"
    | "rewrapping-shares"
    | "uploading"
    | "verifying-audit"
    | "done";
  ownedTotal?: number;
  ownedDone?: number;
  sharesTotal?: number;
  sharesDone?: number;
}

export interface RotationResult {
  ownedFilesRotated: number;
  incomingSharesRotated: number;
  audit: AuditEntrySummary | null;
}

/**
 * Performs a compromise rotation on the active session. Calls onProgress
 * at each stage so the UI can render a progress bar. After success, the
 * caller MUST drop the in-memory session — the server has invalidated the
 * bearer token. The user must log in again to receive their new
 * wrappedSigningKey / wrappedEncKey and unlock the new (sk_sig, sk_enc).
 */
export async function rotateUserKeys(
  session: Session,
  onProgress?: (p: RotationProgress) => void,
): Promise<RotationResult> {
  if (!session.material) {
    throw new Error("rotateUserKeys: session is locked");
  }
  const { mk, signingKeypair: oldSig, encKeypair: oldEnc } = session.material;

  // 1) List the user's vault: owned files (need re-signed envelopes + new
  //    wrapping) and incoming shares (need new wrapping only).
  onProgress?.({ stage: "listing" });
  const files = await listVaultFiles(session);
  const owned = files.filter((f): f is OwnedItem => f.kind === "owned" && !!f.shareSource);
  const shares = files.filter((f) => f.kind === "shared");

  // 2) Generate new keys + transition signatures.
  onProgress?.({ stage: "regenerating-keys" });
  const newSigKp = await generateSigningKeypair();
  const newEncKp = await generateKeyWrapKeypair();

  const transcript = concatBytes(newSigKp.publicKey, newEncKp.publicKey);
  const transitionSig = await sign(transcript, oldSig.privateKey);
  const newBindingSig = await sign(transcript, newSigKp.privateKey);

  // 3) Re-wrap MK-keyed material (sk_sig, sk_enc) under the same MK,
  //    using the NEW privates. MK is unchanged.
  const newWrappedSigningKey = await wrapBlob(newSigKp.privateKey, mk);
  const newWrappedEncKey = await wrapBlob(newEncKp.privateKey, mk);

  // 4) For each owned file: unwrap FK with old sk_enc, wrap to new pk_enc,
  //    rebuild + re-sign the envelope JSON, collect the request rows.
  onProgress?.({ stage: "rewrapping-owned", ownedTotal: owned.length, ownedDone: 0 });
  const ownedUpdates: RotateOwnedFileUpdate[] = [];
  for (let i = 0; i < owned.length; i++) {
    const f = owned[i];
    const fk = await keywrapUnwrap(f.shareSource.wrappedFKForOwner, oldEnc);
    const newWrappedFK = await keywrapWrap(fk, newEncKp.publicKey);

    const env: UploadEnvelope = {
      v: 1,
      type: "upload",
      file_id: f.id,
      owner: session.userID,
      encrypted_metadata: bytesToBase64url(f.shareSource.encryptedMetadata),
      wrapped_fk_for_owner: bytesToBase64url(newWrappedFK),
      ciphertext_hash: bytesToBase64url(f.shareSource.ciphertextHash),
      ciphertext_size: f.ciphertextSize,
    };
    const { bytes, base64url } = buildEnvelopeBytes(env);
    const signatureB64 = await signEnvelope(bytes, newSigKp.privateKey);
    ownedUpdates.push({
      file_id: f.id,
      new_envelope: base64url,
      new_signature: signatureB64,
      new_wrapped_fk_for_owner: bytesToBase64url(newWrappedFK),
    });
    onProgress?.({ stage: "rewrapping-owned", ownedTotal: owned.length, ownedDone: i + 1 });
  }

  // 5) For each incoming share: unwrap FK with old sk_enc, wrap to new
  //    pk_enc. The granter's signed envelope on the server is unchanged;
  //    only the ShareGrant.WrappedFKForRecipient column gets rewritten.
  onProgress?.({ stage: "rewrapping-shares", sharesTotal: shares.length, sharesDone: 0 });
  const shareUpdates: RotateShareUpdate[] = [];
  for (let i = 0; i < shares.length; i++) {
    const f = shares[i];
    // The list endpoint embedded wrapped_fk_for_recipient inside row.wrapped_fk;
    // we need to recover the bytes from the listing — but listVaultFiles
    // currently strips that. Re-fetch via the underlying API for a clean
    // path. Simpler: include wrapped_fk_for_recipient in the list output by
    // refetching from /api/files for shares — but we already have it via
    // VaultFileListItem.shareSource only on owned items. For shares we
    // re-fetch through the download path? Too heavy. Instead, fetch the
    // raw list once more here — the wrapped_fk field on each row is what
    // we need before unwrap.
    const raw = await fetchSharedWrappedFK(session, f.id);
    const fk = await keywrapUnwrap(raw, oldEnc);
    const newWrappedFK = await keywrapWrap(fk, newEncKp.publicKey);
    shareUpdates.push({
      file_id: f.id,
      new_wrapped_fk_for_recipient: bytesToBase64url(newWrappedFK),
    });
    onProgress?.({ stage: "rewrapping-shares", sharesTotal: shares.length, sharesDone: i + 1 });
  }

  // 6) Submit the rotation atomically.
  onProgress?.({ stage: "uploading" });
  const body: RotateKeysRequest = {
    new_public_signing_key: bytesToBase64url(newSigKp.publicKey),
    new_public_enc_key: bytesToBase64url(newEncKp.publicKey),
    new_wrapped_signing_key: bytesToBase64url(newWrappedSigningKey),
    new_wrapped_enc_key: bytesToBase64url(newWrappedEncKey),
    new_pubkey_binding_signature: bytesToBase64url(newBindingSig),
    transition_signature: bytesToBase64url(transitionSig),
    owned_file_updates: ownedUpdates,
    share_recipient_updates: shareUpdates,
  };
  const resp = await api.post<RotateKeysResponse>(
    "/auth/rotate-keys",
    body,
    session.sessionToken,
  );

  // 7) Verify the audit entry against a fresh STH. Best-effort: failure
  //    flips the global tamper banner but doesn't unwind the rotation.
  if (resp.audit) {
    onProgress?.({ stage: "verifying-audit" });
    try {
      await verifyAppendedEntry(resp.audit);
    } catch {
      /* tamper status flagged; UI surfaces it */
    }
  }
  onProgress?.({ stage: "done" });
  return {
    ownedFilesRotated: ownedUpdates.length,
    incomingSharesRotated: shareUpdates.length,
    audit: resp.audit ?? null,
  };
}

interface OwnedItem extends VaultFileListItem {
  kind: "owned";
  shareSource: NonNullable<VaultFileListItem["shareSource"]>;
}

// Re-fetch the raw /api/files response and pull out the wrapped_fk for the
// requested shared file. This is the simplest way to get the bytes
// without restructuring listVaultFiles to keep them on every row.
async function fetchSharedWrappedFK(session: Session, fileID: string): Promise<Uint8Array> {
  const list = await api.get<{
    files: { id: string; kind: string; wrapped_fk: string }[];
  }>("/files", session.sessionToken);
  for (const r of list.files) {
    if (r.id === fileID && r.kind === "shared") {
      const { base64urlToBytes } = await import("../crypto");
      return base64urlToBytes(r.wrapped_fk);
    }
  }
  throw new Error(`fetchSharedWrappedFK: share not found for ${fileID}`);
}
