// Shape of the (client-only) plaintext metadata blob. Encrypted with the
// per-file FK before being sent to the server, so the server never sees
// filenames or MIME types. See docs/crypto-spec.md §2.3.
export interface FileMetadata {
  v: 1;
  filename: string;
  size: number;
  mime: string;
  uploaded_at: string; // ISO-8601 UTC.
}

// Decoded file as the UI renders it in the list view.
export interface VaultFileListItem {
  id: string;
  metadata: FileMetadata;
  ciphertextSize: number;
  createdAt: string;
  /**
   * "owned" — the user uploaded this file themselves; the row's envelope
   *           is the original upload envelope, signed by the user's own pk_sig.
   * "shared" — another user shared this file with the current user; the
   *            row's envelope is a share envelope signed by `sharedBy`.
   */
  kind: "owned" | "shared";
  /** Present iff `kind === "shared"`. */
  sharedBy?: { userID: string; username: string };
  /**
   * Raw bytes that the share orchestration needs. Populated only on
   * owned files (M5 restricts re-sharing) so the UI can pass a list-row
   * straight into shareFile() without an extra round-trip.
   */
  shareSource?: {
    wrappedFKForOwner: Uint8Array;
    encryptedMetadata: Uint8Array;
    ciphertextHash: Uint8Array;
  };
}

// Returned by downloadFile — caller turns this into a browser Blob and
// triggers a save dialog with the right filename and MIME.
export interface DownloadedFile {
  filename: string;
  mime: string;
  bytes: Uint8Array;
}
