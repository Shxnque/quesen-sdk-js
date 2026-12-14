/**
 * Execution grants: request, consume, and an executor-side guard.
 *
 * A decision is advice. A grant is a signed, single-use permission for one exact action
 * and one executor, issued by the engine only when its own decision is PASS. The executor
 * must consume it before acting. Every failure throws: a timeout, a network error and a
 * refusal all stop the action.
 */
import { createHash } from "node:crypto";
import { QuesenError } from "./errors.js";
import { ed25519Verify } from "./reference.js";

export type GrantEnvelope = {
  version: number;
  alg: string;
  key_id: string;
  payload_b64: string;
  signature: string;
};
export type GrantAction = { subject: string; action: string; target: string; parameters?: Record<string, unknown> };
export type GrantClientOptions = { baseUrl: string; apiKey: string; fetch?: typeof fetch; timeoutMs?: number };

export const ISSUE_CODES = [
  "grant_refused", "binding_mismatch", "binding_incomplete", "audience_required", "ttl_invalid", "grants_unavailable",
] as const;
export const CONSUME_CODES = [
  "grant_already_consumed", "grant_expired", "grant_not_yet_valid", "grant_revoked", "grant_unknown",
  "audience_mismatch", "action_mismatch", "grant_signature_invalid", "grant_malformed",
  "assurance_insufficient",
] as const;
export const SANDBOX_ASSURANCE = "sandbox_self_attested";
export type ConsumeOptions = {
  /** Accept a grant that rests on sandbox self-attestation. Evaluation executors only. */
  allowSandboxSelfAttested?: boolean;
};

/** A grant was not issued or not consumed. The action must not run. */
export class GrantError extends QuesenError {
  code: string;
  body?: unknown;
  constructor(message: string, opts: { code?: string; status?: number; body?: unknown } = {}) {
    super(message, { status: opts.status });
    this.name = "GrantError";
    this.code = opts.code ?? "grant_error";
    this.body = opts.body;
  }
}

/** The engine's decision was not PASS. `decision` carries the signed decision. */
export class GrantRefused extends GrantError {
  decision?: Record<string, unknown>;
  constructor(message: string, opts: { status?: number; body?: unknown; decision?: Record<string, unknown> } = {}) {
    super(message, { code: "grant_refused", status: opts.status, body: opts.body });
    this.name = "GrantRefused";
    this.decision = opts.decision;
  }
}

/** Consumption failed or could not be confirmed. The action must not run. */
export class GrantNotConsumed extends GrantError {
  constructor(message: string, opts: { code?: string; status?: number; body?: unknown } = {}) {
    super(message, opts);
    this.name = "GrantNotConsumed";
  }
}

/** The audience value naming an executor account: SHA-256 hex of its API key. */
export function audienceFor(apiKey: string): string {
  return createHash("sha256").update(apiKey, "utf8").digest("hex");
}

function codeOf(body: unknown): string {
  const err = (body as { error?: { code?: unknown } } | null)?.error;
  return typeof err?.code === "string" ? err.code : "grant_error";
}

async function post(opts: GrantClientOptions, path: string, body: unknown): Promise<{ status: number; body: unknown }> {
  const doFetch = opts.fetch ?? globalThis.fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? 10000);
  try {
    const resp = await doFetch(`${opts.baseUrl.replace(/\/+$/, "")}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", "X-API-Key": opts.apiKey },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    let parsed: unknown = null;
    try {
      parsed = await resp.json();
    } catch {
      parsed = null;
    }
    return { status: resp.status, body: parsed };
  } finally {
    clearTimeout(timer);
  }
}

/** Agent side. Resolves with the issue response; throws GrantRefused or GrantError. */
export async function requestGrant(
  opts: GrantClientOptions,
  context: Record<string, unknown>,
  action: GrantAction,
  audience: string,
  ttlSeconds?: number,
): Promise<Record<string, unknown> & { grant: GrantEnvelope }> {
  const payload: Record<string, unknown> = { context, action, audience };
  if (ttlSeconds !== undefined) payload.ttl_seconds = ttlSeconds;
  let res: { status: number; body: unknown };
  try {
    res = await post(opts, "/tsc/grants", payload);
  } catch (err) {
    throw new GrantError(`grant not issued: ${(err as Error).message}`, { code: "transport_error" });
  }
  const body = res.body as Record<string, unknown> | null;
  if (res.status === 200 && body?.granted === true && typeof body.grant === "object" && body.grant !== null) {
    return body as Record<string, unknown> & { grant: GrantEnvelope };
  }
  const code = codeOf(body);
  if (code === "grant_refused") {
    throw new GrantRefused("grant refused: the decision was not PASS", {
      status: res.status, body, decision: body?.decision as Record<string, unknown> | undefined,
    });
  }
  throw new GrantError(`grant not issued (${code})`, { code, status: res.status, body });
}

/** Executor side. Resolves with the consumption receipt; throws GrantNotConsumed otherwise. */
export async function consumeGrant(
  opts: GrantClientOptions,
  grant: GrantEnvelope,
  action: GrantAction,
  consumeOpts: ConsumeOptions = {},
): Promise<Record<string, unknown>> {
  // A grant labelled sandbox_self_attested is evaluation evidence, not independent
  // authority. Refused before any network call. The label is inside the signed payload,
  // so stripping it invalidates the signature at consume.
  if (!consumeOpts.allowSandboxSelfAttested) {
    let assurance: unknown;
    try {
      assurance = grantPayload(grant).assurance;
    } catch {
      throw new GrantNotConsumed("grant payload is not readable", { code: "grant_malformed" });
    }
    if (assurance === SANDBOX_ASSURANCE) {
      throw new GrantNotConsumed(
        "grant rests on sandbox self-attestation; refused (set allowSandboxSelfAttested only in an evaluation executor)",
        { code: "assurance_insufficient" },
      );
    }
  }
  let res: { status: number; body: unknown };
  try {
    res = await post(opts, "/tsc/grants/consume", { grant, action });
  } catch (err) {
    throw new GrantNotConsumed(`grant not consumed: ${(err as Error).message}`, { code: "transport_error" });
  }
  const body = res.body as Record<string, unknown> | null;
  if (res.status === 200 && body?.consumed === true) return body;
  throw new GrantNotConsumed(`grant not consumed (${codeOf(body)})`, { code: codeOf(body), status: res.status, body });
}

/** Consume the grant, then run `fn`. `fn` is never called unless consumption succeeded. */
export async function runWithGrant<T>(
  opts: GrantClientOptions,
  grant: GrantEnvelope | undefined | null,
  action: GrantAction,
  fn: () => T | Promise<T>,
  consumeOpts: ConsumeOptions = {},
): Promise<T> {
  if (!grant) throw new GrantNotConsumed("no grant supplied", { code: "grant_missing" });
  await consumeGrant(opts, grant, action, consumeOpts);
  return fn();
}

function b64urlBytes(value: string): Buffer {
  return Buffer.from(value.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

/** Decode the signed payload of a grant envelope. Verifies nothing. */
export function grantPayload(grant: GrantEnvelope): Record<string, unknown> {
  return JSON.parse(b64urlBytes(grant.payload_b64).toString("utf8")) as Record<string, unknown>;
}

/**
 * Offline check of a grant envelope against `GET /tsc/grants/keys`. True means a published
 * grant key issued it. It does NOT mean the grant is unused, unexpired or unrevoked: an
 * executor must still consume it before acting.
 */
export function verifyGrantSignature(grant: GrantEnvelope, keySet: unknown): boolean {
  try {
    const keys = (Array.isArray(keySet) ? keySet : (keySet as { keys?: unknown[] })?.keys ?? []) as Array<Record<string, unknown>>;
    if (grant.alg !== "ed25519" || !/^[0-9a-f]{128}$/.test(grant.signature)) return false;
    const raw = b64urlBytes(grant.payload_b64);
    const sig = Buffer.from(grant.signature, "hex");
    for (const key of keys) {
      if (key.key_id !== grant.key_id || key.use !== "execution-grant") continue;
      if (typeof key.public_key_hex !== "string" || !/^[0-9a-f]{64}$/.test(key.public_key_hex)) continue;
      if (ed25519Verify(Buffer.from(key.public_key_hex, "hex"), raw, sig)) {
        return (JSON.parse(raw.toString("utf8")) as { grant_type?: string }).grant_type === "execution-grant";
      }
    }
  } catch {
    return false;
  }
  return false;
}
