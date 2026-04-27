import { describe, expect, it } from "vitest";
import {
  generateDhKeypair,
  generateParty,
  runHandshake,
} from "./dh";

function bytesEqual(a: Uint8Array | null, b: Uint8Array | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

describe("unsigned DH lets Eve sit in the middle", () => {
  it("Eve recovers Alice's plaintext and forwards a re-encryption Bob accepts", async () => {
    const alice = await generateParty();
    const bob = await generateParty();
    const eveTowardBob = await generateDhKeypair();
    const eveTowardAlice = await generateDhKeypair();
    const r = await runHandshake({
      alice, bob, eveTowardBob, eveTowardAlice,
      signed: false,
      aliceMessage: "buy 100 BTC at market",
    });
    expect(r.bobAcceptedAliceDh).toBe(true);
    expect(r.aliceAcceptedBobDh).toBe(true);
    expect(r.eveDecryptsAlice).toBe("buy 100 BTC at market");
    expect(r.bobDecryptsForward).toBe("buy 100 BTC at market");
    expect(r.attackSucceeded).toBe(true);
    // Alice and Bob computed DIFFERENT shared secrets, but neither
    // can tell — they didn't compare them.
    expect(bytesEqual(r.aliceShared, r.bobShared)).toBe(false);
    // Eve's two derived secrets MUST match the corresponding peers'.
    expect(bytesEqual(r.aliceShared, r.eveSecretWithAlice)).toBe(true);
    expect(bytesEqual(r.bobShared, r.eveSecretWithBob)).toBe(true);
  });
});

describe("signed DH defeats Eve", () => {
  it("Bob and Alice both reject the substituted DH pubkey", async () => {
    const alice = await generateParty();
    const bob = await generateParty();
    const eveTowardBob = await generateDhKeypair();
    const eveTowardAlice = await generateDhKeypair();
    const r = await runHandshake({
      alice, bob, eveTowardBob, eveTowardAlice,
      signed: true,
      aliceMessage: "buy 100 BTC at market",
    });
    expect(r.bobAcceptedAliceDh).toBe(false);
    expect(r.aliceAcceptedBobDh).toBe(false);
    expect(r.aliceShared).toBeNull();
    expect(r.bobShared).toBeNull();
    expect(r.aliceCiphertext).toBeNull();
    expect(r.eveDecryptsAlice).toBeNull();
    expect(r.bobDecryptsForward).toBeNull();
    expect(r.attackSucceeded).toBe(false);
  });

  it("a non-MitM signed handshake (Eve absent) still works", async () => {
    // Sanity check: Alice and Bob both publish their actual DH pubkeys
    // and the verification passes, shared secrets match. We model this
    // by passing each party's *own* DH key as the "Eve substitution" —
    // i.e., no substitution at all.
    const alice = await generateParty();
    const bob = await generateParty();
    const r = await runHandshake({
      alice, bob,
      eveTowardBob: alice.dh,
      eveTowardAlice: bob.dh,
      signed: true,
      aliceMessage: "all good",
    });
    expect(r.bobAcceptedAliceDh).toBe(true);
    expect(r.aliceAcceptedBobDh).toBe(true);
    expect(bytesEqual(r.aliceShared, r.bobShared)).toBe(true);
  });
});
