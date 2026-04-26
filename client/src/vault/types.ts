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
}

// Returned by downloadFile — caller turns this into a browser Blob and
// triggers a save dialog with the right filename and MIME.
export interface DownloadedFile {
  filename: string;
  mime: string;
  bytes: Uint8Array;
}
