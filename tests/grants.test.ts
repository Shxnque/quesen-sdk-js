/** Execution-grant helpers: typed refusals, fail-closed consumption, guard, shared vector. */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  CONSUME_CODES, GrantError, GrantNotConsumed, GrantRefused, audienceFor, consumeGrant, grantPayload,
  requestGrant, runWithGrant, verifyGrantSignature,
} from "../src/grants.js";
import { actionHash } from "../src/execution.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(path.resolve(here, "fixtures/execution_grant.json"), "utf-8"));

const reply = (status: number, body: unknown) => (async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;
const err = (status: number, code: string, extra: object = {}) => reply(status, { error: { code, message: code, pointer: "" }, ...extra });
const opts = (f: typeof fetch) => ({ baseUrl: "http://quesen.test", apiKey: "sk_x", fetch: f });

describe("execution grants", () => {
  it("audience is the sha256 of the executor key", () => {
    expect(audienceFor(V.executor_api_key)).toBe(V.audience);
  });

  it("requestGrant returns the issue response", async () => {
    const r = await requestGrant(opts(reply(200, { granted: true, grant: V.grant })), V.context, V.action, V.audience);
    expect(r.grant).toEqual(V.grant);
  });

  it("a non-PASS decision throws GrantRefused with the signed decision", async () => {
    const p = requestGrant(opts(err(403, "grant_refused", { granted: false, decision: { decision: "REVIEW" } })), V.context, V.action, V.audience);
    await expect(p).rejects.toBeInstanceOf(GrantRefused);
    await p.catch((e: GrantRefused) => expect(e.decision).toEqual({ decision: "REVIEW" }));
  });

  it("other issue refusals carry their code; a 200 without a grant is not a grant", async () => {
    for (const [status, code] of [[403, "binding_mismatch"], [422, "audience_required"], [503, "grants_unavailable"]] as const) {
      await requestGrant(opts(err(status, code)), V.context, V.action, V.audience).then(
        () => { throw new Error("should not resolve"); },
        (e: GrantError) => { expect(e).toBeInstanceOf(GrantError); expect(e).not.toBeInstanceOf(GrantRefused); expect(e.code).toBe(code); },
      );
    }
    await expect(requestGrant(opts(reply(200, { granted: false })), V.context, V.action, V.audience)).rejects.toBeInstanceOf(GrantError);
  });

  for (const code of CONSUME_CODES) {
    it(`consume refusal ${code} throws and names its code`, async () => {
      await consumeGrant(opts(err(code === "grant_already_consumed" ? 409 : 403, code)), V.grant, V.action).then(
        () => { throw new Error("should not resolve"); },
        (e: GrantNotConsumed) => { expect(e).toBeInstanceOf(GrantNotConsumed); expect(e.code).toBe(code); },
      );
    });
  }

  it("the guard never runs the action unless consumption is confirmed", async () => {
    const down = (async () => { throw new Error("network down"); }) as unknown as typeof fetch;
    for (const f of [down, reply(500, {}), reply(200, { consumed: false }), reply(200, {})]) {
      let ran = 0;
      await expect(runWithGrant(opts(f), V.grant, V.action, () => { ran += 1; })).rejects.toBeInstanceOf(GrantNotConsumed);
      expect(ran).toBe(0);
    }
    let ran = 0;
    await expect(runWithGrant(opts(reply(200, { consumed: true })), undefined, V.action, () => { ran += 1; })).rejects.toBeInstanceOf(GrantNotConsumed);
    expect(ran).toBe(0);
  });

  it("a sandbox self-attested grant is refused before any network call unless allowed", async () => {
    const labelled = { ...V.grant, payload_b64: Buffer.from(JSON.stringify({ grant_type: "execution-grant", assurance: "sandbox_self_attested" })).toString("base64url") };
    let calls = 0;
    const counting = (async () => { calls += 1; return new Response(JSON.stringify({ consumed: true }), { status: 200 }); }) as unknown as typeof fetch;
    let ran = 0;
    await expect(runWithGrant(opts(counting), labelled, V.action, () => { ran += 1; })).rejects.toMatchObject({ code: "assurance_insufficient" });
    expect(calls).toBe(0);
    expect(ran).toBe(0);
    expect(await runWithGrant(opts(counting), labelled, V.action, () => 7, { allowSandboxSelfAttested: true })).toBe(7);
    expect(calls).toBe(1);
  });

  it("the guard runs the action after a confirmed consumption", async () => {
    expect(await runWithGrant(opts(reply(200, { consumed: true })), V.grant, V.action, () => 42)).toBe(42);
  });

  it("shared vector: the grant verifies and binds the action", () => {
    expect(verifyGrantSignature(V.grant, V.key_set)).toBe(true);
    const p = grantPayload(V.grant);
    expect(p.decision).toBe("PASS");
    expect(p.max_uses).toBe(1);
    expect(p.audience).toBe(V.audience);
    expect(p.action_hash).toBe(V.action_hash);
    expect(actionHash(V.action)).toBe(V.action_hash);
  });

  it("shared vector: tampering, a key of another use and a consumption receipt are rejected", () => {
    expect(verifyGrantSignature(V.tampered_signature, V.key_set)).toBe(false);
    expect(verifyGrantSignature(V.grant, V.wrong_use_key_set)).toBe(false);
    expect(verifyGrantSignature(V.consumption_envelope, V.key_set)).toBe(false);
  });
});
