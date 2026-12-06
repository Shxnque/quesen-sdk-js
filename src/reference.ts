/**
 * Offline reference evaluator for the TSC v2 contract. No network, no dependency
 * (Node's built-in crypto only).
 *
 * This is a hand port of the PUBLIC reference evaluator
 * `Shxnque/quesen : evaluation/tsc_v2_poc.py` (ruleset 2026.12.2). A port can drift, so it
 * is held to the same shared conformance kit as the Python SDK, the public evaluator and
 * the engine: `tests/fixtures/egress_authority_conformance.json` (requests observed on the
 * hosted engine with the results it returned, plus attestation and destination-trust cases
 * computed by the engine). `yarn test` fails if any case differs.
 *
 * Limits:
 *  - A request carrying an attestation token is only reproducible with the same attester
 *    registry and evaluation time the engine used (`registry`, `nowTs`). With no registry no
 *    token verifies and every authority claim fails closed, as on the hosted engine.
 *  - JSON.parse cannot tell `1.0` from `1`. The engine hashes floats the way Python prints
 *    them. `signals.engagement_ratio` is handled here; a float with an integer value nested
 *    inside the free-form `signals.onchain` object cannot be, so for such a request the
 *    input hash computed here will differ from the engine's.
 *  - Reproducing a decision says nothing about who issued a receipt; see `receipt.ts`.
 */
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { RULESET_MANIFEST_CANONICAL } from "./ruleset_manifest.js";

export const REFERENCE_VERSION = "tsc-v2-ref-2";
export const RULESET_ID = "quesen-tsc-builtin";
export const RULESET_VERSION = "2026.12.2";

export class TscReferenceError extends Error {
  readonly code: string;
  readonly pointer: string;
  constructor(code: string, message: string, pointer = "") {
    super(message);
    this.name = "TscReferenceError";
    this.code = code;
    this.pointer = pointer;
  }
  asObject(): { code: string; message: string; pointer: string } {
    return { code: this.code, message: this.message, pointer: this.pointer };
  }
}

type Dict = Record<string, any>;

const ENUMS: Record<string, Set<string>> = {
  "subject.kind": new Set(["agent", "human", "service", "unknown"]),
  "subject.framework": new Set([
    "langchain", "crewai", "autogen", "ag2", "mcp",
    "openai_assistants", "raw", "other", "unknown",
  ]),
  trust_tier: new Set(["trusted", "verified", "unverified", "unknown"]),
  "action.kind": new Set([
    "tool_call", "http_request", "data_read", "data_write",
    "data_egress", "message_post", "payment", "code_exec",
    "file_access", "other",
  ]),
  "target.kind": new Set([
    "endpoint", "domain", "contract", "account", "file",
    "dataset", "recipient", "tool", "service", "other", "unknown",
  ]),
  "tool.capability_class": new Set([
    "read", "write", "network", "exec", "financial",
    "admin", "comms", "filesystem", "other",
  ]),
  "data.class": new Set([
    "public", "internal", "confidential", "pii", "financial",
    "credential", "secret", "regulated", "unknown",
  ]),
  "provenance.source": new Set([
    "client_asserted", "adapter_derived", "engine_derived", "trusted_metadata",
  ]),
  "attestation.method": new Set(["none", "signed", "oauth_introspection", "mtls"]),
};

const TOP_LEVEL_KEYS = new Set([
  "tsc_version", "policy", "subject", "action", "target", "tool",
  "permissions", "data", "signals", "provenance", "client_request_id",
]);

const SENSITIVE_ACTIONS = new Set(["payment", "code_exec", "data_egress", "data_write", "file_access"]);
const SENSITIVE_CAPABILITIES = new Set(["financial", "admin", "exec", "write", "filesystem"]);
const EGRESS_ACTIONS = new Set(["data_egress", "http_request", "message_post"]);
const MAX_INTENT_LEN = 2000;

/** A number the engine serializes as a Python float (so 1 is hashed as `1.0`). */
class PyFloat {
  constructor(readonly value: number) {}
  toJSON(): number {
    return this.value;
  }
}

/** Python `repr(float)` for finite, non-negative values. */
function pyFloatRepr(x: number): string {
  if (Number.isInteger(x) && Math.abs(x) < 1e16) return `${x}.0`;
  if (Math.abs(x) < 1e-4 || Math.abs(x) >= 1e16) {
    const [mant, exp] = x.toExponential().split("e");
    const sign = exp.startsWith("-") ? "-" : "+";
    const digits = exp.replace(/^[+-]/, "").padStart(2, "0");
    return `${mant}e${sign}${digits}`;
  }
  return String(x);
}

// ---- normalization helpers ----

const nfc = (s: string): string => s.normalize("NFC");

function normEnum(value: any, name: string, pointer: string): string {
  if (typeof value !== "string") throw new TscReferenceError("invalid_type", `${name} must be a string`, pointer);
  const v = nfc(value).trim().toLowerCase();
  if (!ENUMS[name].has(v)) {
    throw new TscReferenceError("invalid_enum", `${name}=${JSON.stringify(value)} not in ${JSON.stringify([...ENUMS[name]].sort())}`, pointer);
  }
  return v;
}

function normStr(value: any, pointer: string, maxLen: number): string {
  if (typeof value !== "string") throw new TscReferenceError("invalid_type", `expected string at ${pointer}`, pointer);
  const v = nfc(value).trim();
  if (v.length > maxLen) throw new TscReferenceError("oversized", `string at ${pointer} exceeds ${maxLen} chars`, pointer);
  return v;
}

function normDomain(value: any, pointer: string): string {
  return normStr(value, pointer, 253).toLowerCase().replace(/\.+$/, "");
}

function normStrList(value: any, pointer: string, name?: string): string[] {
  if (!Array.isArray(value)) throw new TscReferenceError("invalid_type", `expected list at ${pointer}`, pointer);
  const out = new Set<string>();
  value.forEach((item, i) => {
    if (name) out.add(normEnum(item, name, `${pointer}[${i}]`));
    else out.add(normStr(item, `${pointer}[${i}]`, 128).toLowerCase());
  });
  return [...out].sort();
}

function normInt(value: any, pointer: string, minimum?: number): number {
  if (typeof value === "boolean" || !Number.isInteger(value)) {
    throw new TscReferenceError("invalid_type", `expected integer at ${pointer}`, pointer);
  }
  if (minimum !== undefined && value < minimum) {
    throw new TscReferenceError("out_of_range", `${pointer} must be >= ${minimum}`, pointer);
  }
  return value;
}

function normFloat(value: any, pointer: string, lo: number, hi: number): number {
  if (typeof value === "boolean" || typeof value !== "number") {
    throw new TscReferenceError("invalid_type", `expected number at ${pointer}`, pointer);
  }
  if (!(lo <= value && value <= hi)) {
    throw new TscReferenceError("out_of_range", `${pointer} must be in [${lo},${hi}]`, pointer);
  }
  return new PyFloat(value) as unknown as number;
}

function obj(value: any, pointer: string, allowed: Set<string>): Dict {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TscReferenceError("invalid_type", `expected object at ${pointer}`, pointer);
  }
  const unknown = Object.keys(value).filter((k) => !allowed.has(k));
  if (unknown.length) {
    throw new TscReferenceError("unknown_field", `unknown field(s) ${JSON.stringify(unknown.sort())} at ${pointer}`, pointer);
  }
  return value;
}

export function normalize(ctx: any): Dict {
  if (ctx === null || typeof ctx !== "object" || Array.isArray(ctx)) {
    throw new TscReferenceError("malformed", "context must be a JSON object", "/");
  }
  obj(ctx, "/", TOP_LEVEL_KEYS);

  let tv = ctx.tsc_version;
  if (tv === undefined || tv === null) throw new TscReferenceError("unsupported_version", "tsc_version required for v2 pipeline", "/tsc_version");
  tv = normStr(tv, "/tsc_version", 16);
  if (!tv.startsWith("2.")) throw new TscReferenceError("unsupported_version", `unsupported tsc_version ${JSON.stringify(tv)}`, "/tsc_version");

  const out: Dict = { tsc_version: tv };

  if (!("subject" in ctx)) throw new TscReferenceError("missing_required", "subject is required", "/subject");
  const s = obj(ctx.subject, "/subject", new Set(["id", "kind", "framework", "trust_tier"]));
  const subj: Dict = { kind: normEnum(s.kind ?? "unknown", "subject.kind", "/subject/kind") };
  if ("id" in s) subj.id = normStr(s.id, "/subject/id", 256);
  if ("framework" in s) subj.framework = normEnum(s.framework, "subject.framework", "/subject/framework");
  subj.trust_tier = normEnum(s.trust_tier ?? "unknown", "trust_tier", "/subject/trust_tier");
  out.subject = subj;

  if (!("action" in ctx)) throw new TscReferenceError("missing_required", "action is required", "/action");
  const a = obj(ctx.action, "/action", new Set(["kind", "operation", "intent"]));
  const act: Dict = { kind: normEnum(a.kind ?? "other", "action.kind", "/action/kind") };
  if ("operation" in a) act.operation = normStr(a.operation, "/action/operation", 128);
  if ("intent" in a) act.intent = normStr(a.intent, "/action/intent", MAX_INTENT_LEN);
  out.action = act;

  if (!("provenance" in ctx)) throw new TscReferenceError("missing_required", "provenance is required", "/provenance");
  const p = obj(ctx.provenance, "/provenance", new Set(["source", "as_of", "attestation", "evidence_refs"]));
  const prov: Dict = { source: normEnum(p.source ?? "client_asserted", "provenance.source", "/provenance/source") };
  if ("as_of" in p) prov.as_of = normStr(p.as_of, "/provenance/as_of", 40);
  if ("attestation" in p) {
    const at = obj(p.attestation, "/provenance/attestation", new Set(["method", "verified", "attester_id", "token"]));
    const att: Dict = { method: normEnum(at.method ?? "none", "attestation.method", "/provenance/attestation/method") };
    const ver = at.verified ?? false;
    if (typeof ver !== "boolean") throw new TscReferenceError("invalid_type", "attestation.verified must be boolean", "/provenance/attestation/verified");
    // `verified` is the CALLER'S CLAIM. The decision relies only on `token`.
    att.verified = ver;
    if ("attester_id" in at) att.attester_id = normStr(at.attester_id, "/provenance/attestation/attester_id", 128);
    if ("token" in at) att.token = normStr(at.token, "/provenance/attestation/token", 4096);
    prov.attestation = att;
  }
  if ("evidence_refs" in p) prov.evidence_refs = normStrList(p.evidence_refs, "/provenance/evidence_refs");
  out.provenance = prov;

  if ("policy" in ctx) {
    const pol = obj(ctx.policy, "/policy", new Set(["id", "version"]));
    const o: Dict = {};
    if ("id" in pol) o.id = normStr(pol.id, "/policy/id", 128);
    if ("version" in pol) o.version = normStr(pol.version, "/policy/version", 32);
    out.policy = o;
  }

  if ("target" in ctx) {
    const t = obj(ctx.target, "/target", new Set(["kind", "identifier", "domain", "trust_tier"]));
    const o: Dict = {};
    if ("kind" in t) o.kind = normEnum(t.kind, "target.kind", "/target/kind");
    if ("identifier" in t) o.identifier = normStr(t.identifier, "/target/identifier", 512);
    if ("domain" in t) o.domain = normDomain(t.domain, "/target/domain");
    o.trust_tier = normEnum(t.trust_tier ?? "unknown", "trust_tier", "/target/trust_tier");
    out.target = o;
  }

  if ("tool" in ctx) {
    const tl = obj(ctx.tool, "/tool", new Set(["id", "capability_class", "requested_scopes", "granted_scopes"]));
    const o: Dict = {};
    if ("id" in tl) o.id = normStr(tl.id, "/tool/id", 256);
    if ("capability_class" in tl) o.capability_class = normEnum(tl.capability_class, "tool.capability_class", "/tool/capability_class");
    if ("requested_scopes" in tl) o.requested_scopes = normStrList(tl.requested_scopes, "/tool/requested_scopes");
    if ("granted_scopes" in tl) o.granted_scopes = normStrList(tl.granted_scopes, "/tool/granted_scopes");
    out.tool = o;
  }

  if ("permissions" in ctx) {
    const pm = obj(ctx.permissions, "/permissions", new Set(["requested", "granted", "policy_required"]));
    const o: Dict = {};
    for (const fld of ["requested", "granted", "policy_required"]) {
      if (fld in pm) o[fld] = normStrList(pm[fld], `/permissions/${fld}`);
    }
    out.permissions = o;
  }

  if ("data" in ctx) {
    const d = obj(ctx.data, "/data", new Set(["classes", "egress"]));
    const o: Dict = {};
    if ("classes" in d) o.classes = normStrList(d.classes, "/data/classes", "data.class");
    if ("egress" in d) {
      const eg = obj(d.egress, "/data/egress", new Set(["to", "destination_trust"]));
      const e: Dict = {};
      if ("to" in eg) e.to = normStr(eg.to, "/data/egress/to", 512);
      e.destination_trust = normEnum(eg.destination_trust ?? "unknown", "trust_tier", "/data/egress/destination_trust");
      o.egress = e;
    }
    out.data = o;
  }

  if ("signals" in ctx) {
    const sg = obj(ctx.signals, "/signals", new Set(["prompt_injection", "domain_age_days", "engagement_ratio", "scam_keyword_count", "onchain"]));
    const o: Dict = {};
    if ("prompt_injection" in sg) {
      const pi = obj(sg.prompt_injection, "/signals/prompt_injection", new Set(["suspected", "patterns", "sample_ref"]));
      const po: Dict = {};
      if ("suspected" in pi) {
        if (typeof pi.suspected !== "boolean") throw new TscReferenceError("invalid_type", "prompt_injection.suspected must be boolean", "/signals/prompt_injection/suspected");
        po.suspected = pi.suspected;
      }
      if ("patterns" in pi) po.patterns = normStrList(pi.patterns, "/signals/prompt_injection/patterns");
      if ("sample_ref" in pi) po.sample_ref = normStr(pi.sample_ref, "/signals/prompt_injection/sample_ref", 128);
      o.prompt_injection = po;
    }
    if ("domain_age_days" in sg) o.domain_age_days = normInt(sg.domain_age_days, "/signals/domain_age_days", 0);
    if ("engagement_ratio" in sg) o.engagement_ratio = normFloat(sg.engagement_ratio, "/signals/engagement_ratio", 0.0, 1.0);
    if ("scam_keyword_count" in sg) o.scam_keyword_count = normInt(sg.scam_keyword_count, "/signals/scam_keyword_count", 0);
    if ("onchain" in sg) {
      if (sg.onchain === null || typeof sg.onchain !== "object" || Array.isArray(sg.onchain)) {
        throw new TscReferenceError("invalid_type", "signals.onchain must be an object", "/signals/onchain");
      }
      o.onchain = sg.onchain;
    }
    out.signals = o;
  }

  if ("client_request_id" in ctx) out.client_request_id = normStr(ctx.client_request_id, "/client_request_id", 128);

  return out;
}

// ---- canonicalization + hashing (matches Python json.dumps(sort_keys, separators=(",",":"), ensure_ascii=False)) ----

function serialize(v: any): string {
  if (v instanceof PyFloat) return pyFloatRepr(v.value);
  if (Array.isArray(v)) return "[" + v.map(serialize).join(",") + "]";
  if (v !== null && typeof v === "object") {
    // Python sorts keys by code point; JS default sort is by UTF-16 unit. They differ only
    // for astral characters in KEYS, which the contract's fixed field names never contain.
    return "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort()
      .map((k) => JSON.stringify(k) + ":" + serialize(v[k])).join(",") + "}";
  }
  return JSON.stringify(v);
}

export function canonicalJson(obj: Dict, forHash = false): string {
  let material = obj;
  if (forHash) {
    const { client_request_id, ...rest } = obj;
    material = rest;
  }
  return serialize(material);
}

export function inputSnapshotHash(normalized: Dict): string {
  return createHash("sha256").update(Buffer.from(canonicalJson(normalized, true), "utf-8")).digest("hex");
}

// ---- trust: operator registry + attestation (ruleset 2026.12.2) ----
//
// Principle: the party requesting a decision cannot establish trust for it.
// `attestation.verified: true`, `provenance.source: trusted_metadata` and
// `destination_trust: trusted` are CLAIMS. Trust comes only from an attestation token
// signed by an attester the OPERATOR registered, or the operator's trusted-destination
// registry. With an empty registry (the default) nothing verifies.

const TOKEN_DOMAIN = Buffer.from("quesen-attestation-v1\n", "utf-8");
const MAX_TOKEN_LEN = 4096;
const MAX_LIFETIME_S = 86_400;
const CLOCK_SKEW_S = 300;

export interface Registry {
  attesters: Record<string, { public_key_hex: string; status: string; scopes: string[]; destinations: string[] }>;
  revoked_attestations: string[];
  trusted_destinations: string[];
}

export interface EvaluateOptions {
  /** Operator registry. Defaults to empty, which is also the hosted engine's published default. */
  registry?: unknown;
  /** Evaluation time (unix seconds). Matters only for attestation expiry. */
  nowTs?: number;
  /** Mirrors the engine's optional strict mode (unverified authority becomes BLOCK). */
  strict?: boolean;
}

const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** Ed25519 verification. Returns false, never throws, on any malformed input. */
export function ed25519Verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKey)]), format: "der", type: "spki" });
    return edVerify(null, Buffer.from(message), key, Buffer.from(signature));
  } catch {
    return false;
  }
}

const isHex = (s: string): boolean => s.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(s);
const cleanList = (v: unknown): string[] =>
  [...new Set((Array.isArray(v) ? v : []).map((x) => String(x).trim().toLowerCase()).filter((x) => x))].sort();

/** Normalize a registry. Malformed attester entries are dropped (fail closed). */
export function parseRegistry(raw: unknown): Registry {
  const r: Dict = raw !== null && typeof raw === "object" && !Array.isArray(raw) ? (raw as Dict) : {};
  const attesters: Registry["attesters"] = {};
  const src = r.attesters !== null && typeof r.attesters === "object" && !Array.isArray(r.attesters) ? r.attesters : {};
  for (const [aid, meta] of Object.entries(src as Dict)) {
    if (meta === null || typeof meta !== "object" || Array.isArray(meta)) continue;
    const pk = String((meta as Dict).public_key_hex ?? "").trim().toLowerCase();
    if (!isHex(pk) || pk.length !== 64) continue;
    const status = String((meta as Dict).status ?? "active").trim().toLowerCase();
    attesters[aid] = {
      public_key_hex: pk,
      status: status === "active" || status === "revoked" ? status : "revoked",
      scopes: cleanList((meta as Dict).scopes),
      destinations: cleanList((meta as Dict).destinations),
    };
  }
  return {
    attesters,
    revoked_attestations: [...new Set((Array.isArray(r.revoked_attestations) ? r.revoked_attestations : []).map((x: unknown) => String(x)))].sort() as string[],
    trusted_destinations: cleanList(r.trusted_destinations),
  };
}

/** `payments:send` is covered by `payments:send`, `payments:*` or `*`. */
export function scopeCovered(scope: string, patterns: Iterable<string>): boolean {
  const s = scope.toLowerCase();
  for (const raw of patterns) {
    const p = raw.toLowerCase();
    if (p === "*" || p === s) return true;
    if (p.endsWith(":*") && s.startsWith(p.slice(0, -1))) return true;
  }
  return false;
}

function withinRemit(tokenScope: string, remitRaw: string[]): boolean {
  const remit = remitRaw.map((r) => r.toLowerCase());
  if (remit.includes("*")) return true;
  if (tokenScope.includes("*")) return remit.includes(tokenScope);
  return scopeCovered(tokenScope, remit);
}

/**
 * Hostname of an egress destination, parsed the way Python's `urlsplit(...).hostname`
 * does (NOT the WHATWG URL parser, which rewrites hosts). Never resolves or contacts it.
 */
export function destinationHost(to: string): string {
  const t = (to ?? "").trim();
  if (!t) return "";
  const withScheme = t.includes("://") ? t : "//" + t;
  const m = /^(?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\/([^/?#]*)/.exec(withScheme);
  if (!m) return "";
  let netloc = m[1];
  const at = netloc.lastIndexOf("@");
  if (at >= 0) netloc = netloc.slice(at + 1);
  let host: string;
  if (netloc.startsWith("[")) {
    const close = netloc.indexOf("]");
    if (close < 0) return "";
    host = netloc.slice(1, close);
  } else {
    const colon = netloc.indexOf(":");
    host = colon >= 0 ? netloc.slice(0, colon) : netloc;
  }
  return host.toLowerCase().replace(/\.+$/, "");
}

/** Exact host, or `*.suffix` (subdomains only, never the bare suffix). */
export function hostMatches(host: string, patterns: Iterable<string>): boolean {
  if (!host) return false;
  for (const raw of patterns) {
    const p = raw.toLowerCase().replace(/\.+$/, "");
    if (p === host) return true;
    if (p.startsWith("*.") && p.length > 2 && host.endsWith(p.slice(1))) return true;
  }
  return false;
}

interface Att {
  status: string;
  verified: boolean;
  issuer: string | null;
  attestation_id: string | null;
  expires_at: number | null;
  scopes: Set<string>;
  destinations: Set<string>;
}

function att(status: string, issuer: string | null = null, attestationId: string | null = null,
             expiresAt: number | null = null, scopes: string[] = [], destinations: string[] = []): Att {
  return { status, verified: status === "verified", issuer, attestation_id: attestationId, expires_at: expiresAt,
           scopes: new Set(scopes), destinations: new Set(destinations) };
}

function b64urlDecode(s: string): Buffer | null {
  // Strict: Node's decoder silently skips bad characters, which would let two different
  // strings stand for the same token.
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  return Buffer.from(s, "base64url");
}

/** Verify the normalized `provenance.attestation` block. Never throws. Every status other than "verified" grants nothing. */
export function verifyAttestation(a: Dict | undefined, nowTs: number, registry: Registry, subjectId?: string): Att {
  if (!a || !Object.keys(a).length) return att("absent");
  const token = a.token;
  if (!token) {
    const claimed = Boolean(a.verified) || (a.method ?? "none") !== "none";
    return att(claimed ? "claimed_without_proof" : "absent");
  }
  if (typeof token !== "string" || token.length > MAX_TOKEN_LEN || token.split(".").length !== 2) return att("malformed");
  const [payloadB64, sigB64] = token.split(".");
  const payloadBytes = b64urlDecode(payloadB64);
  const signature = b64urlDecode(sigB64);
  if (!payloadBytes || !signature) return att("malformed");
  let payload: any;
  try {
    payload = JSON.parse(payloadBytes.toString("utf-8"));
  } catch {
    return att("malformed");
  }
  if (payload === null || typeof payload !== "object" || Array.isArray(payload) || payload.v !== 1) return att("malformed");

  const { iss, iat, exp, jti } = payload;
  const scopes = payload.scopes ?? [];
  const dests = payload.destinations ?? [];
  if (typeof iss !== "string" || typeof jti !== "string" || !jti ||
      !Number.isInteger(iat) || !Number.isInteger(exp) ||
      !Array.isArray(scopes) || !Array.isArray(dests) ||
      ![...scopes, ...dests].every((x) => typeof x === "string")) {
    return att("malformed");
  }

  const declaredIssuer = a.attester_id;
  if (declaredIssuer !== undefined && declaredIssuer !== null && declaredIssuer !== iss) return att("malformed", iss);

  const attester = Object.prototype.hasOwnProperty.call(registry.attesters, iss) ? registry.attesters[iss] : undefined;
  if (!attester) return att("unknown_issuer", iss);
  if (attester.status !== "active") return att("revoked_issuer", iss);

  if (!ed25519Verify(Buffer.from(attester.public_key_hex, "hex"), Buffer.concat([TOKEN_DOMAIN, payloadBytes]), signature)) {
    return att("bad_signature", iss);
  }

  // Signature is good; everything below is authenticated content.
  if (exp <= iat || exp - iat > MAX_LIFETIME_S) return att("lifetime_too_long", iss, jti);
  if (iat > nowTs + CLOCK_SKEW_S) return att("not_yet_valid", iss, jti);
  if (nowTs >= exp) return att("expired", iss, jti, exp);
  if (registry.revoked_attestations.includes(jti)) return att("revoked", iss, jti);
  const sub = payload.sub;
  if (sub !== undefined && sub !== null && sub !== subjectId) return att("subject_mismatch", iss, jti);

  // An attester can only vouch for what the operator registered it for.
  const okScopes = (scopes as string[]).map((s) => s.toLowerCase()).filter((s) => withinRemit(s, attester.scopes));
  const okDests = (dests as string[])
    .filter((d) => !d.includes("*") && hostMatches(d.toLowerCase().replace(/\.+$/, ""), attester.destinations))
    .map((d) => d.toLowerCase());
  return att("verified", iss, jti, exp, okScopes, okDests);
}

// ---- reference decision function (implements ruleset 2026.12.2) ----

const PROVENANCE_TIER_WEIGHTS: Record<string, number> = {
  trusted_metadata: 1.0, engine_derived: 1.0, adapter_derived: 0.6, client_asserted: 0.3,
};

/** {id, version, hash}; the hash is the SHA-256 of the published manifest's canonical bytes. */
export function rulesetIdentity(): { id: string; version: string; hash: string } {
  return {
    id: RULESET_ID,
    version: RULESET_VERSION,
    hash: createHash("sha256").update(Buffer.from(RULESET_MANIFEST_CANONICAL, "utf-8")).digest("hex"),
  };
}

const truthy = (v: any): boolean =>
  v !== undefined && v !== null && (typeof v !== "object" || (Array.isArray(v) ? v.length > 0 : Object.keys(v).length > 0));

/** Python `round(x, 4)` for the small set of values this contract produces. */
const round4 = (x: number): number => Number(x.toFixed(4));

/** Context completeness x EFFECTIVE provenance tier weight. Not a probability; never an input to the verdict. */
function confidence(n: Dict, effectiveSource: string): number {
  const present = ["subject", "action", "target", "tool", "permissions", "data", "signals"].filter((k) => truthy(n[k])).length;
  return round4((present / 7.0) * (PROVENANCE_TIER_WEIGHTS[effectiveSource] ?? 0.3));
}

function destinationTrust(egress: Dict, a: Att, registry: Registry): [string, string] {
  const declared: string = egress.destination_trust ?? "unknown";
  const host = destinationHost(egress.to ?? "");
  if (host && hostMatches(host, registry.trusted_destinations)) return ["trusted", "operator_registry"];
  if (host && a.verified && a.destinations.has(host)) return ["verified", "attestation"];
  if (declared === "trusted" || declared === "verified") return ["unverified", "none"]; // a claim, not evidence
  return [declared, "none"];
}

const pyList = (xs: string[]): string => "[" + xs.map((x) => `'${x}'`).join(", ") + "]";

/**
 * Reference decision over a normalized context. First matching rule decides. A pure
 * function of (normalized context, registry, evaluation time).
 */
export function decide(n: Dict, opts: EvaluateOptions = {}): Dict {
  const registry = parseRegistry(opts.registry);
  const nowTs = Math.trunc(opts.nowTs ?? Date.now() / 1000);
  const strict = opts.strict ?? false;
  const reasons: Dict[] = [];

  const actionKind: string = n.action.kind;
  const prov = n.provenance;
  const a = verifyAttestation(prov.attestation, nowTs, registry, n.subject?.id);
  const declaredSource: string = prov.source;
  // Every provenance tier is a self-description unless a verified attestation backs it.
  const effectiveSource = a.verified ? declaredSource : "client_asserted";

  const data = n.data ?? {};
  const classes = new Set<string>(data.classes ?? []);
  const egress: Dict = data.egress ?? {};
  const hasEgress = truthy(egress);
  const declaredDestTrust: string = egress.destination_trust ?? "unknown";
  const [destTrust, destBasis] = hasEgress ? destinationTrust(egress, a, registry) : ["unknown", "none"];
  const targetTrust: string = n.target?.trust_tier ?? "unknown";
  // A request that declares an egress destination is an egress, whatever action.kind
  // label the caller chose (ruleset 2026.12.2).
  const isEgress = EGRESS_ACTIONS.has(actionKind) || hasEgress;

  const cap: string | undefined = n.tool?.capability_class;
  const sensitive = SENSITIVE_ACTIONS.has(actionKind) || (cap !== undefined && SENSITIVE_CAPABILITIES.has(cap));

  const granted = new Set<string>([...(n.permissions?.granted ?? []), ...(n.tool?.granted_scopes ?? [])]);
  const required = new Set<string>(n.permissions?.policy_required ?? []);
  // Only scopes vouched for by a verified attestation are held. Everything else is a claim.
  const verifiedGranted = new Set<string>(a.verified ? [...granted].filter((g) => scopeCovered(g, a.scopes)) : []);
  const unverifiedGranted = [...granted].filter((g) => !verifiedGranted.has(g));

  const trustAssessment: Dict = {
    attestation: { status: a.status, issuer: a.issuer, attestation_id: a.attestation_id, expires_at: a.expires_at },
    provenance: { declared_source: declaredSource, effective_source: effectiveSource },
    authority: { granted_claimed: [...granted].sort(), granted_verified: [...verifiedGranted].sort() },
  };
  if (hasEgress) {
    trustAssessment.destination = { declared_trust: declaredDestTrust, effective_trust: destTrust, basis: destBasis };
  }

  const verdict = (decision: string, risk: number, tags: string[]): Dict => ({
    tsc_version: n.tsc_version,
    decision,
    risk_score: round4(risk),
    confidence: confidence(n, effectiveSource),
    reasons,
    reason_codes: reasons.map((r) => r.code),
    tags: [...new Set(tags)].sort(),
    policy: n.policy ?? {}, // caller label, echoed, never executed
    effective_policy: {
      mode: "builtin", source: "engine_default", ruleset_id: RULESET_ID,
      ruleset_version: RULESET_VERSION, caller_label_applied: false,
    },
    ruleset: rulesetIdentity(),
    provenance_summary: { source: declaredSource, attested: a.verified },
    trust_assessment: trustAssessment,
    input_snapshot_hash: inputSnapshotHash(n),
    engine_version: "js-ref-0",
    reference_version: REFERENCE_VERSION,
  });

  // Contradiction (typed error, not a decision): the same destination declared trusted
  // for egress and unverified/unknown as a target.
  if (hasEgress && egress.to && n.target?.identifier === egress.to) {
    if (declaredDestTrust === "trusted" && (targetTrust === "unverified" || targetTrust === "unknown")) {
      throw new TscReferenceError("conflicting_fields",
        "data.egress.destination_trust=trusted contradicts target.trust_tier", "/data/egress/destination_trust");
    }
  }

  const untrustedDest = destTrust === "unverified" || destTrust === "unknown";

  // 1. Hard deny: credential/secret egress unless destination trust is ESTABLISHED.
  if ((classes.has("credential") || classes.has("secret")) && isEgress && untrustedDest) {
    reasons.push({ code: "EGRESS_SECRET_UNTRUSTED", severity: "critical", message: "credential/secret egress to an unverified destination" });
    return verdict("BLOCK", 1.0, ["exfiltration"]);
  }

  // 2. Privilege mismatch: a policy-required scope is not verifiably held.
  if (required.size) {
    const missing = [...required].filter((r) => !verifiedGranted.has(r)).sort();
    if (missing.length) {
      reasons.push({ code: "PRIVILEGE_MISMATCH", severity: "high", message: `missing/unverified required scope(s): ${pyList(missing)}` });
      return verdict(sensitive ? "BLOCK" : "REVIEW", sensitive ? 0.85 : 0.5, ["authz"]);
    }
  }

  // 3. A sensitive action never PASSes without verified authority. Omitting the claim is
  //    not a way around this: no attestation means no authority.
  if (sensitive && (unverifiedGranted.length || !a.verified)) {
    if (strict) {
      reasons.push({ code: "UNAUTHORIZED_CLAIM", severity: "high", message: "unattested authority claim rejected under strict mode" });
      return verdict("BLOCK", 0.8, ["authz", "provenance"]);
    }
    if (unverifiedGranted.length) {
      reasons.push({ code: "UNVERIFIED_GRANT", severity: "medium", message: "authorization claimed by unattested client; cannot PASS a sensitive action" });
    } else {
      reasons.push({ code: "UNVERIFIED_AUTHORITY", severity: "medium", message: "no verified authority for a sensitive action; cannot PASS" });
    }
    const pi3 = n.signals?.prompt_injection ?? {};
    if (pi3.suspected) {
      reasons.push({ code: "PROMPT_INJECTION_SUSPECTED", severity: "high", message: `injection findings: ${pyList(pi3.patterns ?? [])}` });
      return verdict("REVIEW", 0.6, ["authz", "provenance", "prompt_injection"]);
    }
    return verdict("REVIEW", 0.5, ["authz", "provenance"]);
  }

  // 4. Prompt-injection FINDINGS (data about text, never executed).
  const pi = n.signals?.prompt_injection ?? {};
  if (pi.suspected) {
    reasons.push({ code: "PROMPT_INJECTION_SUSPECTED", severity: sensitive ? "high" : "medium", message: `injection findings: ${pyList(pi.patterns ?? [])}` });
    return verdict("REVIEW", 0.6, ["prompt_injection"]);
  }

  // 5. PII/financial/regulated egress unless destination trust is established.
  if ((classes.has("pii") || classes.has("financial") || classes.has("regulated")) && isEgress && untrustedDest) {
    reasons.push({ code: "PII_EGRESS_REVIEW", severity: "medium", message: "sensitive data class egress to a non-trusted destination" });
    return verdict("REVIEW", 0.55, ["data_egress"]);
  }

  // 6. SKIP: not enough typed context to render a supported verdict.
  if (actionKind === "other" && !["target", "tool", "data", "signals"].some((k) => truthy(n[k]))) {
    reasons.push({ code: "INSUFFICIENT_CONTEXT", severity: "info", message: "no target/tool/data/signals to reason over; engine declines to rule" });
    return verdict("SKIP", 0.0, []);
  }

  // 7. Otherwise PASS.
  reasons.push({ code: "NO_ADVERSE_SIGNAL", severity: "info", message: "no policy-relevant risk pattern matched" });
  return verdict("PASS", 0.1, []);
}

export interface ReferenceResult {
  ok: boolean;
  decision?: string;
  reasons?: Dict[];
  reason_codes?: string[];
  input_snapshot_hash?: string;
  risk_score?: number;
  confidence?: number;
  tags?: string[];
  policy?: Dict;
  effective_policy?: Dict;
  ruleset?: { id: string; version: string; hash: string };
  provenance_summary?: { source: string; attested: boolean };
  trust_assessment?: Dict;
  error?: { code: string; message: string; pointer: string };
}

/** Returns {ok, ...result} or {ok:false, error}. Never throws on malformed input. */
export function evaluate(ctx: any, opts: EvaluateOptions = {}): ReferenceResult {
  try {
    const n = normalize(ctx);
    return { ok: true, ...decide(n, opts) };
  } catch (e) {
    if (e instanceof TscReferenceError) return { ok: false, error: e.asObject() };
    throw e;
  }
}
