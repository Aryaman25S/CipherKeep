// Closer reproduction of what the browser does: derive, run a bunch of
// unrelated libsodium ops (the keypair / wrap / sign calls keys.ts makes),
// then derive AGAIN with the same salt + password and see whether the two
// AKs match. If they don't, the bug is in crypto_pwhash / memory, not in
// our copy-out code.

import sodium from "libsodium-wrappers-sumo";

function hex(b) { return Buffer.from(b).toString("hex"); }

await sodium.ready;

const password = "correct horse battery staple";
const salt = new Uint8Array(16).fill(0x42);

const derive = () => {
  const pk = sodium.crypto_pwhash(
    64, password, salt,
    sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  );
  return {
    passKey:  Uint8Array.from(pk),
    authKey:  Uint8Array.from(pk.subarray(0, 32)),
    kek:      Uint8Array.from(pk.subarray(32)),
  };
};

const a = derive();
console.log("first  AK:", hex(a.authKey));

// Replicate what keys.ts does between register's derive and login's derive:
// an MK, two keypairs, three wraps, one sign.
const mk = sodium.randombytes_buf(32);
const sig = sodium.crypto_sign_keypair();
const box = sodium.crypto_box_keypair();
const msg = new Uint8Array([...sig.publicKey, ...box.publicKey]);
const binding = sodium.crypto_sign_detached(msg, sig.privateKey);

const wrap = (pt, key) => {
  const nonce = sodium.randombytes_buf(24);
  return sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(pt, null, null, nonce, key);
};
wrap(mk, a.kek);
wrap(sig.privateKey, mk);
wrap(box.privateKey, mk);

console.log("after  AK:", hex(a.authKey), "  (same object)");

const b = derive();
console.log("second AK:", hex(b.authKey));

console.log("\nfirst == second:", hex(a.authKey) === hex(b.authKey));
console.log("binding sig length:", binding.length);
