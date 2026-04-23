// Package store persists CipherKeep metadata (Postgres) and opaque
// ciphertext blobs (S3/MinIO). The database never stores plaintext,
// filenames, or password-equivalent values; the blob store stores
// only AEAD-encrypted bytes. See docs/threat-model.md §2 for the asset table.
package store
