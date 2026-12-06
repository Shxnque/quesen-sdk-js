/**
 * Shared receipt-verification vectors: the same file the Python SDK runs. Receipts were
 * produced by the engine's signing code with TEST-ONLY keys; one is a receipt captured
 * from the hosted engine and checked against the published production key.
 */
import { describe, it, expect } from "vitest";
import { readFileSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyReceipt, requireReceipt, verificationToJSON } from "../src/index.js";
import { main } from "../src/cli.js";

const doc = JSON.parse(readFileSync(fileURLToPath(new URL("./fixtures/receipt_vectors.json", import.meta.url)), "utf-8"));

function run(c: any) {
  const o = c.options;
  return verifyReceipt(c.receipt, {
    publicKeyHex: o.public_key_hex,
    keys: o.keys === undefined ? undefined : doc.key_sets[o.keys],
    expectedKeyId: o.expected_key_id,
    requireSignature: o.require_signature,
    requireVersion: o.require_version,
    nowTs: o.now_ts,
    recomputeRequest: c.request,
  });
}

describe("receipt verification vectors", () => {
  it("has the production capture and the tamper cases", () => {
    expect(doc.cases.length).toBeGreaterThanOrEqual(42);
    expect(doc.cases.some((c: any) => c.name === "production_receipt_engine_1_11_0")).toBe(true);
  });

  for (const c of doc.cases) {
    it(c.name, () => {
      const v = run(c);
      const got: any = verificationToJSON(v);
      const picked: Record<string, unknown> = {};
      for (const k of Object.keys(c.expect)) picked[k] = got[k];
      expect(picked, got.reason).toEqual(c.expect);
      if (c.failure_contains) expect(got.reason).toContain(c.failure_contains);
      // requireReceipt accepts exactly the receipts that passed AND were authenticated.
      let accepted = true;
      try {
        requireReceipt(v);
      } catch {
        accepted = false;
      }
      expect(accepted).toBe(v.ok && v.authenticated);
    });
  }
});

describe("quesen-verify CLI exit codes", () => {
  const dir = mkdtempSync(join(tmpdir(), "quesen-verify-"));
  const by = Object.fromEntries(doc.cases.map((c: any) => [c.name, c]));
  const file = (name: string, value: unknown) => {
    const p = join(dir, name);
    writeFileSync(p, JSON.stringify(value));
    return p;
  };
  const keys = file("keys.json", doc.key_sets.production);
  // When the committed production capture predates the current ruleset, its signature still
  // verifies, but recomputing its decision must be refused rather than guessed.
  const superseded = by["production_receipt_superseded_ruleset_not_recomputed"];
  const good = superseded ?? by["production_receipt_engine_1_11_0"];
  const receipt = file("receipt.json", good.receipt);
  const request = file("request.json", good.request);
  const tampered = file("tampered.json", by["production_receipt_decision_tampered"].receipt);
  const unsigned = file("unsigned.json", by["unsigned_is_not_authenticated"].receipt);
  const call = async (args: string[]) => {
    let out = "";
    const code = await main(args, (s) => { out += s; }, () => {});
    return { code, out: out ? JSON.parse(out) : null };
  };

  it("0 for an authentic production receipt; recompute only under the ruleset it was issued with", async () => {
    const r = await call([receipt, "--keys", keys, "--request", request, "--require-version", "2"]);
    if (superseded) {
      expect(r.code).toBe(1);
      expect(r.out).toMatchObject({ authenticated: true, input_integrity: true, decision_reproducible: false, policy_provenance: "signed" });
      const s = await call([receipt, "--keys", keys, "--require-version", "2"]);
      expect(s.code).toBe(0);
      expect(s.out).toMatchObject({ authenticated: true, policy_provenance: "signed" });
    } else {
      expect(r.code).toBe(0);
      expect(r.out).toMatchObject({ authenticated: true, input_integrity: true, decision_reproducible: true, policy_provenance: "signed" });
    }
  });
  it("1 when no key is given, and says it is not authenticated", async () => {
    const r = await call([receipt]);
    expect(r.code).toBe(1);
    expect(r.out.authenticated).toBe(false);
  });
  it("1 for an unsigned receipt; 0 only with --allow-unsigned, still not authenticated", async () => {
    expect((await call([unsigned, "--keys", keys])).code).toBe(1);
    const r = await call([unsigned, "--allow-unsigned"]);
    expect(r.code).toBe(0);
    expect(r.out.authenticated).toBe(false);
  });
  it("1 for a tampered receipt, even with --allow-unsigned", async () => {
    expect((await call([tampered, "--keys", keys])).code).toBe(1);
    expect((await call([tampered, "--keys", keys, "--allow-unsigned"])).code).toBe(1);
  });
  it("1 when the key id is not the pinned one", async () => {
    expect((await call([receipt, "--keys", keys, "--key-id", "someone-else"])).code).toBe(1);
  });
  it("2 on usage errors", async () => {
    expect((await call([])).code).toBe(2);
    expect((await call([join(dir, "missing.json")])).code).toBe(2);
    expect((await call([receipt, "--bogus"])).code).toBe(2);
  });
});
