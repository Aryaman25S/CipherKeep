import { api, APIError, type PublicProfile } from "../api/client";
import {
  base64urlToBytes,
  bytesToBase64url,
  canonicalize,
  concatBytes,
  utf8Encode,
  verify,
  wrap as keywrapWrap,
  unwrap as keywrapUnwrap,
} from "../crypto";
import { sign } from "../crypto/signing";
import type { Session } from "../auth/session";
import type { VaultFileListItem } from "./types";

/**
 * Shares an owned file with another user identified by username.
 *
 * Steps the client takes (each one's purpose is annotated):
 *  1. Fetch the recipient's public profile from the server.
 *  2. Verify the recipient's pk_enc-binding signature under their pk_sig.
 *     Without this check, a malicious server could swap pk_enc for an
 *     existing user's pk_sig and silently re-route the wrapped FK.
 *  3. Unwrap the file's FK from our own wrapped_fk_for_owner using sk_enc.
 *  4. Re-wrap that FK to the recipient's pk_enc with crypto_box_seal.
 *  5. Build a canonical-JSON share envelope referencing the file_id, the
 *     recipient, and the re-wrapped FK; sign it with our sk_sig.
 *  6. POST envelope + signature to /api/files/{id}/share. The server
 *     verifies our signature, confirms we own the file, and records the
 *     ShareGrant. From then on the recipient sees the file in their list.
 */
export async function shareFile(
  file: VaultFileListItem,
  recipientUsername: string,
  session: Session,
): Promise<void> {
  if (!session.material) {
    throw new Error("vault: session is locked — log in again to share");
  }
  if (file.kind !== "owned") {
    throw new Error("vault: only the owner of a file may share it");
  }
  if (!file.shareSource) {
    throw new Error("vault: missing share source bytes — refresh the list and retry");
  }
  const { signingKeypair, encKeypair } = session.material;
  const { wrappedFKForOwner, encryptedMetadata, ciphertextHash } = file.shareSource;

  // 1) Fetch recipient profile.
  const recipient = await api.get<PublicProfile>(
    `/users/by-name/${encodeURIComponent(recipientUsername)}`,
    session.sessionToken,
  );

  if (recipient.user_id === session.userID) {
    throw new Error("vault: cannot share a file with yourself");
  }

  // 2) Verify the recipient's pubkey-binding signature under their pk_sig.
  const recipientPkSig = base64urlToBytes(recipient.public_signing_key);
  const recipientPkEnc = base64urlToBytes(recipient.public_enc_key);
  const bindingSig = base64urlToBytes(recipient.pubkey_binding_signature);
  const bindingMessage = concatBytes(recipientPkSig, recipientPkEnc);
  const bindingOk = await verify(bindingSig, bindingMessage, recipientPkSig);
  if (!bindingOk) {
    throw new Error(
      "vault: recipient's pk_enc binding signature does not verify — refusing to share",
    );
  }

  // 3) Unwrap our own FK.
  const fk = await keywrapUnwrap(wrappedFKForOwner, encKeypair);

  // 4) Re-wrap the FK to the recipient's pk_enc.
  const wrappedFKForRecipient = await keywrapWrap(fk, recipientPkEnc);

  // 5) Build + sign the share envelope.
  const envelope = {
    v: 1,
    type: "share",
    file_id: file.id,
    granter: session.userID,
    recipient: recipient.user_id,
    encrypted_metadata: bytesToBase64url(encryptedMetadata),
    wrapped_fk_for_recipient: bytesToBase64url(wrappedFKForRecipient),
    ciphertext_hash: bytesToBase64url(ciphertextHash),
    ciphertext_size: file.ciphertextSize,
    granted_at: new Date().toISOString(),
  };
  const envelopeBytes = utf8Encode(canonicalize(envelope));
  const signature = await sign(envelopeBytes, signingKeypair.privateKey);

  // 6) POST.
  const r = await fetch(`/api/files/${file.id}/share`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${session.sessionToken}`,
      "X-CipherKeep-Envelope": bytesToBase64url(envelopeBytes),
      "X-CipherKeep-Signature": bytesToBase64url(signature),
    },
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
  // Verify the share record was appended to the audit log.
  try {
    const body = (await r.json()) as { audit?: { leaf_index: number; entry: string } };
    if (body.audit) {
      const { verifyAppendedEntry } = await import("../audit");
      try {
        await verifyAppendedEntry(body.audit);
      } catch {
        /* tamper status set */
      }
    }
  } catch {
    /* server returned no JSON body — pre-M7 response shape, skip */
  }
}
