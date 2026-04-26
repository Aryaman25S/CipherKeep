// Reproduces the browser's register → auto-login flow end-to-end, using the
// exact same primitives the client uses (libsodium's crypto_pwhash etc.).
// If this passes but the browser fails, the bug is in the React handler.
// If this fails too, the bug is in the auth modules or the server.

import sodium from "libsodium-wrappers-sumo";

const SERVER = "http://localhost:8080";

const ok = (s, d = "") => console.log(`✓ ${s}${d ? "  " + d : ""}`);
const fail = (s, d = "") => { console.error(`✗ ${s}${d ? "  " + d : ""}`); process.exit(1); };

function bytesToBase64url(b) {
  return Buffer.from(b).toString("base64url");
}
function base64urlToBytes(s) {
  return new Uint8Array(Buffer.from(s, "base64url"));
}
function bytesToHex(b) {
  return Buffer.from(b).toString("hex");
}

async function post(path, body) {
  const r = await fetch(SERVER + path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const text = await r.text();
  let json; try { json = JSON.parse(text); } catch { json = { _raw: text }; }
  return { status: r.status, body: json };
}

async function get(path, bearer) {
  const r = await fetch(SERVER + path, { headers: bearer ? { authorization: `Bearer ${bearer}` } : {} });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}

await sodium.ready;

const username = "probe_" + Math.random().toString(36).slice(2, 8);
const password = "correct horse battery staple";

console.log(`\nRegister/login probe against ${SERVER}`);
console.log(`Username: ${username}\n`);

// --- fetch salt ---------------------------------------------------------

let r = await post("/api/auth/salt", { username });
if (r.status !== 200) fail("salt (register)", `status=${r.status} body=${JSON.stringify(r.body)}`);
const salt = base64urlToBytes(r.body.salt);
ok("salt", `  salt=${bytesToHex(salt)}`);

// --- derive AK + KEK --------------------------------------------------

const passKey1 = sodium.crypto_pwhash(
  64, password, salt,
  sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
  sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
  sodium.crypto_pwhash_ALG_ARGON2ID13,
);
const authKey1 = passKey1.slice(0, 32);
const kek1 = passKey1.slice(32);
ok("derive (register)", `AK=${bytesToHex(authKey1).slice(0, 16)}… KEK=${bytesToHex(kek1).slice(0, 16)}…`);

// --- fake wrapped material (content doesn't matter for this test) ---

const dummy = (n) => bytesToBase64url(Buffer.alloc(n, 0xaa));

r = await post("/api/auth/register", {
  username,
  auth_key: bytesToBase64url(authKey1),
  wrapped_mk: dummy(72),
  wrapped_signing_key: dummy(104),
  wrapped_enc_key: dummy(72),
  public_signing_key: dummy(32),
  public_enc_key: dummy(32),
  pubkey_binding_signature: dummy(64),
});
if (r.status !== 200) fail("register", `status=${r.status} body=${JSON.stringify(r.body)}`);
ok("register", `user_id=${r.body.user_id.slice(0, 12)}…`);

// --- now log in: fetch salt again, derive again -----------------------

r = await post("/api/auth/salt", { username });
if (r.status !== 200) fail("salt (login)", `status=${r.status}`);
const salt2 = base64urlToBytes(r.body.salt);
if (bytesToHex(salt) !== bytesToHex(salt2)) {
  fail("salt stability", `register salt=${bytesToHex(salt)}  login salt=${bytesToHex(salt2)}`);
}
ok("salt stable across two calls");

const passKey2 = sodium.crypto_pwhash(
  64, password, salt2,
  sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
  sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
  sodium.crypto_pwhash_ALG_ARGON2ID13,
);
const authKey2 = passKey2.slice(0, 32);

if (bytesToHex(authKey1) !== bytesToHex(authKey2)) {
  fail("authKey stability", `register AK=${bytesToHex(authKey1)}  login AK=${bytesToHex(authKey2)}`);
}
ok("authKey stable across two derivations");

r = await post("/api/auth/login", {
  username,
  auth_key: bytesToBase64url(authKey2),
});
if (r.status !== 200) fail("login", `status=${r.status} body=${JSON.stringify(r.body)}`);
ok("login", `session_token=${r.body.session_token.slice(0, 16)}…`);

const me = await get("/api/me", r.body.session_token);
if (me.status !== 200) fail("/api/me", `status=${me.status}`);
if (me.body.username !== username) fail("/api/me", `username=${me.body.username}`);
ok("/api/me", `username=${me.body.username}`);

console.log("\nEnd-to-end OK. The Node reproduction works; if the browser fails, suspect the React handler.");
