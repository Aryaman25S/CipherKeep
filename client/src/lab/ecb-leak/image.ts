// Image-processing helpers shared by the ECB-leak demo. We encrypt the
// RGB channel of each pixel (alpha is dropped and re-set to 255 on render
// so the ciphertext panels are fully opaque). Pixel data is read off a
// canvas as a Uint8ClampedArray of RGBA bytes; we pack to RGB, encrypt,
// and unpack back to RGBA for display.
//
// All helpers run in the browser only — they touch document/canvas APIs.

import { AES_BLOCK_BYTES, AES_IV_BYTES, AES_KEY_BYTES, aesCbcEncrypt, aesEcbEncrypt } from "./aes";

export interface EncryptedPanels {
  ecb: ImageData;
  cbc: ImageData;
}

/**
 * Encrypt the RGB channels of `src` once with AES-ECB and once with AES-CBC.
 * Returns ImageData for each panel, sized identically to `src`. Generates a
 * fresh AES-128 key and CBC IV on every call — both ciphertexts are
 * independent, so visual differences come from the mode, not from luck.
 */
export function encryptImageRGB(src: ImageData): EncryptedPanels {
  const { width, height, data } = src;
  const numPixels = width * height;

  // Pack RGBA -> RGB.
  const rgb = new Uint8Array(numPixels * 3);
  for (let i = 0; i < numPixels; i++) {
    rgb[i * 3] = data[i * 4];
    rgb[i * 3 + 1] = data[i * 4 + 1];
    rgb[i * 3 + 2] = data[i * 4 + 2];
  }

  // Pad to a 16-byte boundary (just trailing zeros — we trim back off
  // the ciphertext before unpacking, so the padding never reaches the
  // displayed pixels).
  const padded = padToBlock(rgb);
  const key = randomBytes(AES_KEY_BYTES);
  const iv = randomBytes(AES_IV_BYTES);
  const ecbCt = aesEcbEncrypt(key, padded).slice(0, rgb.length);
  const cbcCt = aesCbcEncrypt(key, iv, padded).slice(0, rgb.length);

  return {
    ecb: rgbToImageData(ecbCt, width, height),
    cbc: rgbToImageData(cbcCt, width, height),
  };
}

/** Read a File (PNG / JPEG / etc.) into ImageData. */
export async function imageDataFromFile(file: File): Promise<ImageData> {
  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement("canvas");
  // Cap the dimensions so a 4K photo doesn't lock up pure-JS AES.
  const max = 512;
  const scale = Math.min(1, max / Math.max(bitmap.width, bitmap.height));
  canvas.width = Math.max(16, Math.round(bitmap.width * scale));
  canvas.height = Math.max(16, Math.round(bitmap.height * scale));
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("imageDataFromFile: 2d context unavailable");
  ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  bitmap.close();
  return ctx.getImageData(0, 0, canvas.width, canvas.height);
}

/**
 * Produces a synthetic image with strong block patterns (large solid
 * regions of color + text) so the ECB-leak effect is striking even
 * without the user uploading anything. Used as the default panel on
 * first load.
 */
export function syntheticDemoImage(): ImageData {
  const canvas = document.createElement("canvas");
  canvas.width = 320;
  canvas.height = 200;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("syntheticDemoImage: 2d context unavailable");

  // Background.
  ctx.fillStyle = "#0f172a";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  // A few solid color blocks — these will appear as block-aligned solid
  // regions in the ECB output.
  ctx.fillStyle = "#10b981";
  ctx.fillRect(16, 16, 96, 64);
  ctx.fillStyle = "#f59e0b";
  ctx.fillRect(208, 16, 96, 64);
  ctx.fillStyle = "#ef4444";
  ctx.fillRect(112, 96, 96, 88);

  // Text — strongly recognizable through ECB because letter shapes are
  // mostly large solid regions at this size.
  ctx.fillStyle = "#f8fafc";
  ctx.font = "bold 56px sans-serif";
  ctx.textBaseline = "middle";
  ctx.textAlign = "center";
  ctx.fillText("ECB", 64, 48);
  ctx.fillText("LEAK", 256, 48);
  ctx.fillText("AES", 160, 140);

  return ctx.getImageData(0, 0, canvas.width, canvas.height);
}

// --- internal -----------------------------------------------------------

function rgbToImageData(rgb: Uint8Array, width: number, height: number): ImageData {
  const data = new Uint8ClampedArray(width * height * 4);
  const numPixels = width * height;
  for (let i = 0; i < numPixels; i++) {
    data[i * 4] = rgb[i * 3] ?? 0;
    data[i * 4 + 1] = rgb[i * 3 + 1] ?? 0;
    data[i * 4 + 2] = rgb[i * 3 + 2] ?? 0;
    data[i * 4 + 3] = 255;
  }
  return new ImageData(data, width, height);
}

function padToBlock(b: Uint8Array): Uint8Array {
  const remainder = b.length % AES_BLOCK_BYTES;
  if (remainder === 0) return b;
  const padded = new Uint8Array(b.length + (AES_BLOCK_BYTES - remainder));
  padded.set(b);
  return padded;
}

function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}
