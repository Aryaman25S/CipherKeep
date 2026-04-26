import { useEffect, useRef, useState } from "react";
import { encryptImageRGB, imageDataFromFile, syntheticDemoImage } from "./image";

// Three-panel ECB-leak demo. The user picks an image (or accepts the
// synthetic default); we render plaintext / AES-ECB ciphertext /
// AES-CBC ciphertext side by side. With a strongly-patterned input
// the ECB panel still shows the picture; the CBC panel is uniform noise.

export function EcbLeakDemo() {
  const [src, setSrc] = useState<ImageData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    try {
      setSrc(syntheticDemoImage());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  async function onFile(file: File) {
    setError(null);
    try {
      setSrc(await imageDataFromFile(file));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <section className="space-y-8">
      <header>
        <h2 className="text-lg font-semibold">ECB pattern leakage</h2>
        <p className="mt-1 text-xs text-slate-500">
          AES is a strong block cipher. The mode you wrap it in is the part
          that decides whether the ciphertext leaks anything about the
          plaintext.
        </p>
      </header>

      <div className="rounded border border-slate-800 bg-slate-900/40 p-4 text-xs">
        <label className="cursor-pointer text-emerald-300 hover:underline">
          pick an image
          <input
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void onFile(f);
            }}
          />
        </label>
        <span className="ml-3 text-slate-500">
          (defaults to a synthetic test image; max scaled side 512&nbsp;px)
        </span>
        {error && <div className="mt-2 text-red-400">error: {error}</div>}
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <Panel title="plaintext" subtitle="what AES is given" image={src} mode="plain" />
        <Panel title="AES-ECB ciphertext" subtitle="this is the leak" image={src} mode="ecb" />
        <Panel title="AES-CBC ciphertext" subtitle="uniform noise" image={src} mode="cbc" />
      </div>

      <div className="space-y-3 text-xs leading-relaxed text-slate-400">
        <h3 className="text-xs uppercase tracking-wider text-slate-500">why this happens</h3>
        <p>
          AES encrypts data in 16-byte blocks. <span className="text-slate-200">ECB</span>{" "}
          means each block is encrypted independently — identical plaintext
          blocks always produce identical ciphertext blocks. An image with
          large solid regions is, byte-wise, lots of identical blocks; ECB
          preserves that structure, so the ciphertext is still recognizably
          the original picture.
        </p>
        <p>
          <span className="text-slate-200">CBC</span> XORs each plaintext
          block with the previous ciphertext block before encrypting.
          Identical plaintext blocks now produce different ciphertext blocks
          (with overwhelming probability), so the structure disappears.
        </p>
        <p>
          <span className="text-slate-200">What CipherKeep uses:</span>{" "}
          XChaCha20-Poly1305 for every file, an AEAD construction with a
          192-bit random nonce per encryption — see{" "}
          <code className="rounded bg-slate-800 px-1 text-slate-300">
            client/src/crypto/aead.ts
          </code>
          . This class of leak is structurally impossible there: stream
          ciphers don't have a "block" to be identical to a previous one.
        </p>
      </div>
    </section>
  );
}

function Panel({
  title,
  subtitle,
  image,
  mode,
}: {
  title: string;
  subtitle: string;
  image: ImageData | null;
  mode: "plain" | "ecb" | "cbc";
}) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    if (!image || !ref.current) return;
    const canvas = ref.current;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    canvas.width = image.width;
    canvas.height = image.height;
    if (mode === "plain") {
      ctx.putImageData(image, 0, 0);
      return;
    }
    const { ecb, cbc } = encryptImageRGB(image);
    ctx.putImageData(mode === "ecb" ? ecb : cbc, 0, 0);
  }, [image, mode]);

  return (
    <figure className="space-y-1">
      <figcaption className="flex items-baseline justify-between text-[10px] uppercase tracking-wider text-slate-500">
        <span className="text-slate-300">{title}</span>
        <span>{subtitle}</span>
      </figcaption>
      <canvas
        ref={ref}
        className="block w-full rounded border border-slate-800 bg-slate-950"
        style={{ imageRendering: "pixelated" }}
      />
    </figure>
  );
}
