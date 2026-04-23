import _sodium from "libsodium-wrappers-sumo";

// Single cached libsodium init. Every primitive module awaits `sodium()` before use.
// Kept internal so a reviewer does not have to chase `_sodium.ready` across files.

let cached: typeof _sodium | null = null;

export async function sodium(): Promise<typeof _sodium> {
  if (cached) return cached;
  await _sodium.ready;
  cached = _sodium;
  return cached;
}
