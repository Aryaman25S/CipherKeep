import { api } from "../api/client";
import { base64urlToBytes, unwrap as keywrapUnwrap } from "../crypto";
import type { Session } from "../auth/session";
import type { VaultFileListItem } from "./types";
import { decryptMetadata } from "./wire";

interface ServerSharedBy {
  user_id: string;
  username: string;
  public_signing_key: string;
  public_enc_key: string;
  pubkey_binding_signature: string;
}

interface ServerFileListItem {
  id: string;
  kind: "owned" | "shared";
  shared_by?: ServerSharedBy;
  envelope: string;
  signature: string;
  encrypted_metadata: string;
  wrapped_fk: string;
  ciphertext_hash: string;
  ciphertext_size: number;
  created_at: string;
}

interface ServerFileList {
  files: ServerFileListItem[];
}

/**
 * Lists the user's vault entries — owned files and files shared with them
 * — with their plaintext metadata visible to the UI. Per row we unwrap
 * the FK with sk_enc and AEAD-decrypt the metadata blob; no network on
 * the per-row crypto.
 *
 * This deliberately does *not* verify the per-row Ed25519 signature: the
 * list view is informational and the FK unwrap + AEAD tag check on the
 * metadata blob is itself an integrity gate (the server cannot mint a
 * valid AEAD ciphertext without the FK, which is sealed to pk_enc). The
 * download path does verify the signature before exposing bytes.
 */
export async function listVaultFiles(session: Session): Promise<VaultFileListItem[]> {
  if (!session.material) {
    throw new Error("vault: session is locked — log in again to view your files");
  }
  const { encKeypair } = session.material;
  const resp = await api.get<ServerFileList>("/files", session.sessionToken);

  const out: VaultFileListItem[] = [];
  for (const row of resp.files) {
    const wrappedFK = base64urlToBytes(row.wrapped_fk);
    const fk = await keywrapUnwrap(wrappedFK, encKeypair);
    const encryptedMetadata = base64urlToBytes(row.encrypted_metadata);
    const metadata = await decryptMetadata(encryptedMetadata, fk);
    out.push({
      id: row.id,
      metadata,
      ciphertextSize: row.ciphertext_size,
      createdAt: row.created_at,
      kind: row.kind,
      sharedBy:
        row.shared_by && row.kind === "shared"
          ? { userID: row.shared_by.user_id, username: row.shared_by.username }
          : undefined,
      shareSource:
        row.kind === "owned"
          ? {
              wrappedFKForOwner: wrappedFK,
              encryptedMetadata,
              ciphertextHash: base64urlToBytes(row.ciphertext_hash),
            }
          : undefined,
    });
  }
  return out;
}
