import { api, APIError, type PublicProfile } from "../api/client";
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

interface UploadEnvelopeJSON {
  v: number;
  type: "upload";
  file_id: string;
  owner: string;
  encrypted_metadata: string;
  wrapped_fk_for_owner: string;
  ciphertext_hash: string;
  ciphertext_size: number;
}

interface ShareEnvelopeJSON {
  v: number;
  type: "share";
  file_id: string;
  granter: string;
  recipient: string;
  encrypted_metadata: string;
  wrapped_fk_for_recipient: string;
  ciphertext_hash: string;
  ciphertext_size: number;
  granted_at: string;
}

type EnvelopeJSON = UploadEnvelopeJSON | ShareEnvelopeJSON;

/**
 * Fetches one encrypted file from the vault, verifies the server-returned
 * signature against the appropriate pinned pk_sig, decrypts the body, and
 * returns the plaintext bytes plus filename + MIME for the UI to surface.
 *
 * Two paths through the verification step:
 *   - If the envelope's `type` is "upload", the signer is the user
 *     themselves; we verify under our own pk_sig from the unlocked
 *     session material.
 *   - If `type` is "share", the signer is the granter; we look up their
 *     pubkey via /api/users/by-id and verify under that pk_sig.
 *
 * The signature check is the architectural backstop: a fully compromised
 * server still cannot serve a forged file as legitimately yours or
 * legitimately shared by someone else without forging an Ed25519 sig
 * under that user's pk_sig.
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
  const env = JSON.parse(utf8Decode(envelopeBytes)) as EnvelopeJSON;
  if (env.v !== 1 || env.file_id !== fileID) {
    throw new Error("vault: envelope fields disagree with request");
  }

  // Pick the verifying key based on envelope type, then verify *before*
  // we trust any other field in the envelope.
  let signerPkSig: Uint8Array;
  let wrappedFKB64: string;
  if (env.type === "upload") {
    if (env.owner !== session.userID) {
      throw new Error("vault: upload envelope owner is not us");
    }
    signerPkSig = signingKeypair.publicKey;
    wrappedFKB64 = env.wrapped_fk_for_owner;
  } else if (env.type === "share") {
    if (env.recipient !== session.userID) {
      throw new Error("vault: share envelope is not addressed to us");
    }
    const granter = await api.get<PublicProfile>(
      `/users/by-id/${env.granter}`,
      session.sessionToken,
    );
    signerPkSig = base64urlToBytes(granter.public_signing_key);
    wrappedFKB64 = env.wrapped_fk_for_recipient;
  } else {
    throw new Error(`vault: unknown envelope type ${(env as { type: string }).type}`);
  }

  const sigOk = await verify(signature, envelopeBytes, signerPkSig);
  if (!sigOk) {
    throw new Error(
      "vault: server-returned signature does not verify under the signer's pk_sig",
    );
  }

  // Pull the body, hash it, compare against the signed envelope.
  const ciphertext = new Uint8Array(await r.arrayBuffer());
  const expectedHash = base64urlToBytes(env.ciphertext_hash);
  const gotHash = await sha256(ciphertext);
  if (!bytesEqual(gotHash, expectedHash)) {
    throw new Error("vault: downloaded ciphertext hash does not match signed envelope");
  }

  // Unwrap FK and decrypt metadata + body.
  const wrappedFK = base64urlToBytes(wrappedFKB64);
  const fk = await keywrapUnwrap(wrappedFK, encKeypair);
  const meta: FileMetadata = await decryptMetadata(base64urlToBytes(env.encrypted_metadata), fk);
  const plaintext = await decryptStream(ciphertext, fk);

  return { filename: meta.filename, mime: meta.mime, bytes: plaintext };
}
