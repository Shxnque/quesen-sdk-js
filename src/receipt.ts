/**
 * Receipt verification, run entirely on the caller's side. Mirrors the Python SDK's
 * `quesen_sdk.receipt`; both are held to the same vectors (`tests/fixtures/receipt_vectors.json`).
 *
 * A receipt is checked along five separate dimensions. Each answers a different question
 * and none implies another:
 *
 *   structuralValid       the receipt has the fields needed to check anything at all
 *   signatureAuthentic    an Ed25519 signature verified against a key YOU supplied or
 *                         discovered: this issuer produced these bytes
 *   inputIntegrity        `input_snapshot_hash` is the hash of the request you hold
 *                         (needs `recomputeRequest`)
 *   decisionReproducible  the public reference evaluator reaches the same decision, reason
 *                         codes, scores and trust assessment for that request
 *   policyProvenance      "signed" (ruleset covered by a verified v2 signature),
 *                         "unsigned_claim", or "absent"
 *
 * An unsigned receipt, or a signed receipt checked without a key, is NOT cryptographically
 * authenticated. `authenticated` is true only when a signature actually verified.
 *
 * Formats:
 *   v1  `signature` over {decision, input_snapshot_hash, commit_sha, reasons} in that fixed
 *       order, compact JSON. The preimage depends on the key order inside each `reasons`
 *       entry as received, so verify the receipt as parsed; do not re-sort it first.
 *   v2  `envelope` = {version, alg, key_id, payload_b64, signature}. The signature is over
 *       the exact payload bytes. After it verifies, every top-level field is compared with
 *       the signed payload, so a receipt whose visible fields were edited while the
 *       envelope was left intact is rejected.
 */
import { ed25519Verify, evaluate } from "./reference.js";

/** v1: fixed field order the engine signs over. */
const SIGNED_FIELDS = ["decision", "input_snapshot_hash", "commit_sha", "reasons"] as const;

/** v2: fields the engine places in the signed envelope payload. */
export const ENVELOPE_FIELDS = [
  "tsc_version", "decision", "risk_score", "confidence", "reasons", "tags",
  "input_snapshot_hash", "engine_version", "commit_sha", "ruleset", "effective_policy",
  "policy", "provenance_summary", "trust_assessment", "request_id", "issued_at",
] as const;
const ALG = "ed25519";

export interface ReceiptVerification {
  /** Nothing that was checked failed, and every requirement asked for was met. */
  ok: boolean;
  /** True only when a signature was actually verified against a key. */
  authenticated: boolean;
  signed: boolean;
  signatureValid: boolean | null;
  reason: string;
  recomputed: boolean | null;
  structuralValid: boolean;
  signatureAuthentic: boolean | null;
  inputIntegrity: boolean | null;
  decisionReproducible: boolean | null;
  policyProvenance: "signed" | "unsigned_claim" | "absent";
  receiptVersion: 1 | 2 | null;
  keyId: string | null;
  keyStatus: "active" | "retired" | "supplied" | "unknown" | null;
  failures: string[];
}

export interface VerificationKey {
  key_id: string;
  alg: string;
  public_key_hex: string;
  status: "active" | "retired";
  retired_at?: unknown;
}

export interface VerifyReceiptOptions {
  /** A single Ed25519 public key you trust (64 hex chars). */
  publicKeyHex?: string;
  /** A published key set (`{keys:[...]}` or an array). The receipt's key id selects the key. */
  keys?: unknown;
  /** Require the receipt to name exactly this key id. */
  expectedKeyId?: string;
  /** Fail unless a signature is present AND verified. */
  requireSignature?: boolean;
  /** Require at least this receipt version (2 refuses a receipt whose envelope was removed). */
  requireVersion?: 1 | 2;
  /** The original request; enables the input-integrity and reproducibility checks. */
  recomputeRequest?: Record<string, unknown>;
  /** Attester registry and evaluation time for the recompute (only for attested requests). */
  registry?: unknown;
  nowTs?: number;
}

/** A raw response object, a `TscDecision`, or anything exposing `.toObject()` / `.raw`. */
export type ReceiptLike = object;
type Dict = Record<string, any>;

function asObject(receipt: ReceiptLike): Dict {
  const r = (receipt ?? {}) as Dict;
  if (typeof r.toObject === "function") return r.toObject();
  if (isPlainObject(r.raw) && Object.keys(r.raw).length) return r.raw;
  return r;
}

const isPlainObject = (v: unknown): v is Dict => v !== null && typeof v === "object" && !Array.isArray(v);

/** v1 signature preimage: the signed subset in fixed order, compact JSON, UTF-8. */
export function canonicalReceiptBytes(receipt: ReceiptLike): Buffer {
  const d = asObject(receipt);
  const ordered: Dict = {};
  for (const k of SIGNED_FIELDS) if (k in d) ordered[k] = d[k];
  return Buffer.from(JSON.stringify(ordered), "utf-8");
}

function hexBytes(value: unknown, length: number): Buffer | null {
  if (typeof value !== "string") return null;
  const v = value.trim();
  if (v.length !== length * 2 || !/^[0-9a-fA-F]+$/.test(v)) return null;
  return Buffer.from(v, "hex");
}

/**
 * Validate a published key set (`GET /tsc/keys` or `/.well-known/quesen-keys.json`).
 * Throws on anything that is not a well-formed Ed25519 key entry or on a duplicated key
 * id: a key set is trust material, so it is never partially accepted.
 */
export function parseKeySet(keySet: unknown): VerificationKey[] {
  const keys = isPlainObject(keySet) ? keySet.keys : keySet;
  if (!Array.isArray(keys) || !keys.length) throw new Error("key set must contain a non-empty `keys` list");
  const seen = new Set<string>();
  return keys.map((k, i) => {
    if (!isPlainObject(k)) throw new Error(`keys[${i}] is not an object`);
    const status = k.status ?? "active";
    if (typeof k.key_id !== "string" || !k.key_id) throw new Error(`keys[${i}].key_id missing`);
    if (seen.has(k.key_id)) throw new Error(`duplicate key_id '${k.key_id}' in key set`);
    if (k.alg !== ALG) throw new Error(`keys[${i}].alg must be '${ALG}', got ${JSON.stringify(k.alg)}`);
    if (!hexBytes(k.public_key_hex, 32)) throw new Error(`keys[${i}].public_key_hex must be 64 hex characters`);
    if (status !== "active" && status !== "retired") throw new Error(`keys[${i}].status must be 'active' or 'retired'`);
    seen.add(k.key_id);
    return { key_id: k.key_id, alg: ALG, public_key_hex: k.public_key_hex.trim().toLowerCase(), status, retired_at: k.retired_at };
  });
}

/**
 * Fetch and validate the engine's published verification keys over HTTPS.
 *
 * Fetching keys from the host that issued a receipt only shows the receipt and the key
 * agree. To detect a substituted key, pin the key id / public key you expect
 * (`expectedKeyId`, or compare `public_key_hex` with a value obtained out of band).
 */
export async function fetchKeySet(baseUrl: string, fetchImpl: typeof fetch = fetch): Promise<VerificationKey[]> {
  if (!baseUrl.toLowerCase().startsWith("https://")) throw new Error("verification keys must be fetched over https");
  const r = await fetchImpl(baseUrl.replace(/\/+$/, "") + "/.well-known/quesen-keys.json");
  if (!r.ok) throw new Error(`key discovery failed: HTTP ${r.status}`);
  return parseKeySet(await r.json());
}

function parseTime(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === "string") {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:Z|\+00:00)$/.exec(value.trim());
    if (!m) return null;
    return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000;
  }
  return null;
}

/** Order-insensitive deep equality for JSON values. */
function jsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => jsonEqual(x, b[i]));
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const ka = Object.keys(a), kb = Object.keys(b);
    return ka.length === kb.length && ka.every((k) => Object.prototype.hasOwnProperty.call(b, k) && jsonEqual(a[k], b[k]));
  }
  return false;
}

/** Independently verify a Quesen decision receipt. Never contacts the network. */
export function verifyReceipt(receipt: ReceiptLike, opts: VerifyReceiptOptions = {}): ReceiptVerification {
  const d = asObject(receipt);
  const failures: string[] = [];
  const notes: string[] = [];

  // ---- 1. structure ----
  const decision = d.decision;
  const snap = d.input_snapshot_hash;
  const envelope = d.envelope;
  const v1Sig = d.signature;
  const hasV2 = envelope !== undefined && envelope !== null;
  const hasV1 = Boolean(v1Sig);
  const signed = hasV1 || hasV2;
  const version: 1 | 2 | null = hasV2 ? 2 : hasV1 ? 1 : null;
  let structural = true;
  if (typeof decision !== "string" || !decision) {
    structural = false;
    failures.push("no decision field on receipt");
  }
  if (typeof snap !== "string" || !snap) {
    structural = false;
    failures.push("receipt carries no input_snapshot_hash; it cannot be pinned to a request");
  }
  if (hasV2 && !(isPlainObject(envelope) && typeof envelope.payload_b64 === "string" && typeof envelope.signature === "string")) {
    structural = false;
    failures.push("envelope is malformed");
  }

  // ---- keys ----
  let single: Buffer | null = null;
  let table: Map<string, VerificationKey> | null = null;
  let keyError: string | null = null;
  if (opts.publicKeyHex !== undefined) {
    single = hexBytes(opts.publicKeyHex, 32);
    if (!single) keyError = "public_key_hex must be 64 hex characters";
  }
  if (opts.keys !== undefined && opts.keys !== null) {
    try {
      table = new Map(parseKeySet(opts.keys).map((k) => [k.key_id, k]));
    } catch (e) {
      keyError = `invalid key set: ${(e as Error).message}`;
    }
  }
  if (keyError) failures.push(keyError);
  const keysAvailable = single !== null || (table !== null && table.size > 0);

  let keyStatus: ReceiptVerification["keyStatus"] = null;
  const resolve = (kid: unknown): { pk: Buffer | null; problem: string | null } => {
    if (opts.expectedKeyId !== undefined && kid !== opts.expectedKeyId) {
      keyStatus = "unknown";
      return { pk: null, problem: `receipt key id ${JSON.stringify(kid ?? null)} is not the expected key id ${JSON.stringify(opts.expectedKeyId)}` };
    }
    if (table && table.size) {
      keyStatus = "unknown";
      if (typeof kid !== "string" || !kid) return { pk: null, problem: "receipt names no key id; cannot select a key from the key set" };
      const entry = table.get(kid);
      if (!entry) return { pk: null, problem: `unknown key id ${JSON.stringify(kid)}: not in the supplied key set` };
      const pk = Buffer.from(entry.public_key_hex, "hex");
      if (single && !single.equals(pk)) return { pk: null, problem: `key set entry ${JSON.stringify(kid)} does not match the supplied public_key_hex` };
      keyStatus = entry.status;
      return { pk, problem: null };
    }
    keyStatus = "supplied";
    return { pk: single, problem: null };
  };

  const checkSig = (label: string, kid: unknown, message: Buffer, sigHex: unknown, alg: unknown): boolean => {
    if (alg !== undefined && alg !== null && alg !== ALG) {
      failures.push(`${label}: unsupported signature algorithm ${JSON.stringify(alg)}`);
      return false;
    }
    const sig = hexBytes(sigHex, 64);
    if (!sig) {
      failures.push(`${label}: signature is not 64 bytes of hex`);
      return false;
    }
    const { pk, problem } = resolve(kid);
    if (problem || !pk) {
      failures.push(`${label}: ${problem ?? "no key available"}`);
      return false;
    }
    if (!ed25519Verify(pk, message, sig)) {
      failures.push(`${label}: signature INVALID; receipt is not authentic`);
      return false;
    }
    return true;
  };

  // ---- 2. signature ----
  let signatureValid: boolean | null = null;
  let kid: string | null = null;
  let payload: Dict | null = null;
  let provenance: ReceiptVerification["policyProvenance"] = d.ruleset || d.commit_sha ? "unsigned_claim" : "absent";

  if (signed && structural && !keyError) {
    if (!keysAvailable) {
      notes.push("signature present but no key supplied; NOT cryptographically authenticated");
    } else {
      const results: boolean[] = [];
      if (hasV2) {
        kid = envelope.key_id ?? null;
        const p64: string = envelope.payload_b64;
        if (!p64 || !/^[A-Za-z0-9_-]+$/.test(p64) || p64.length % 4 === 1) {
          failures.push("v2 envelope: payload_b64 is not valid base64url");
          results.push(false);
        } else if (envelope.version !== 2) {
          failures.push(`v2 envelope: unsupported version ${JSON.stringify(envelope.version ?? null)}`);
          results.push(false);
        } else {
          const payloadBytes = Buffer.from(p64, "base64url");
          let ok2 = checkSig("v2 envelope", kid, payloadBytes, envelope.signature, envelope.alg);
          if (ok2) {
            // The bytes are authentic. Now the visible receipt must say the same thing.
            try {
              payload = JSON.parse(payloadBytes.toString("utf-8"));
            } catch {
              payload = null;
            }
            if (!isPlainObject(payload)) {
              failures.push("v2 envelope: signed payload is not a JSON object");
              ok2 = false;
            } else {
              if (payload.receipt_version !== 2 || payload.key_id !== kid || payload.signature_alg !== ALG) {
                failures.push("v2 envelope: header does not match the signed payload");
                ok2 = false;
              }
              const diff = ENVELOPE_FIELDS.filter((f) => (f in payload! || f in d) && !jsonEqual(payload![f], d[f])).slice().sort();
              if (diff.length) {
                failures.push("v2 envelope: receipt fields differ from the signed payload: " + diff.join(", "));
                ok2 = false;
              }
              if (!("decision" in payload) || !("input_snapshot_hash" in payload)) {
                failures.push("v2 envelope: signed payload lacks decision/input_snapshot_hash");
                ok2 = false;
              }
              if (ok2 && keyStatus === "retired") {
                const issued = parseTime(payload.issued_at);
                const retired = parseTime(table?.get(kid ?? "")?.retired_at);
                if (issued === null || retired === null) {
                  failures.push("v2 envelope: signed by a retired key and the issue/retirement time cannot be compared");
                  ok2 = false;
                } else if (issued > retired) {
                  failures.push("v2 envelope: issued after its signing key was retired");
                  ok2 = false;
                }
              }
            }
          }
          results.push(ok2);
        }
      }
      if (hasV1) {
        const v1Kid = d.key_id ?? null;
        if (hasV2 && v1Kid !== kid) {
          failures.push("v1 signature and v2 envelope name different key ids");
          results.push(false);
        } else {
          if (kid === null) kid = v1Kid;
          results.push(checkSig("v1 signature", v1Kid, canonicalReceiptBytes(d), v1Sig, d.signature_alg));
        }
      }
      signatureValid = results.length > 0 && results.every(Boolean);
      if (signatureValid) {
        if (hasV2) {
          provenance = payload && payload.ruleset ? "signed" : "unsigned_claim";
          notes.push(`v2 signature valid (Ed25519, key ${kid}); all signed fields match the receipt`);
        } else {
          notes.push(`v1 signature valid (Ed25519, key ${kid}); covers decision, input hash, commit and reasons only`);
        }
        if (keyStatus === "retired") notes.push("signing key is RETIRED: acceptable for historical receipts only");
      }
    }
  } else if (!signed && structural) {
    notes.push("unsigned receipt; NOT cryptographically authenticated");
  }

  if (opts.requireSignature && signatureValid !== true) {
    failures.push("a verified signature is required: " +
      (!signed ? "the receipt is unsigned" : !keysAvailable ? "no verification key was supplied" : "the signature did not verify"));
  }
  if (opts.requireVersion !== undefined && (version ?? 0) < opts.requireVersion) {
    failures.push(`receipt version ${opts.requireVersion} is required; this receipt is ` + (version ? `version ${version}` : "unsigned"));
  }

  // ---- 3/4. input integrity + reproducibility ----
  let inputIntegrity: boolean | null = null;
  let reproducible: boolean | null = null;
  if (opts.recomputeRequest !== undefined && opts.recomputeRequest !== null) {
    const when = opts.nowTs ?? parseTime(d.issued_at) ?? undefined;
    const ref: Dict = evaluate(opts.recomputeRequest, { registry: opts.registry, nowTs: when });
    if (!ref.ok) {
      inputIntegrity = reproducible = false;
      failures.push(`recompute FAILED: the reference evaluator rejected the request (${ref.error?.code ?? "unknown"})`);
    } else {
      inputIntegrity = ref.input_snapshot_hash === snap;
      if (!inputIntegrity) failures.push("input integrity FAILED: input_snapshot_hash is not the hash of the supplied request");
      const gotCodes = Array.isArray(d.reasons) ? d.reasons.map((r: any) => (isPlainObject(r) ? r.code : r)) : [];
      const diff: string[] = [];
      if (ref.decision !== decision) diff.push(`decision (local ${ref.decision})`);
      if (!jsonEqual(ref.reason_codes, gotCodes)) diff.push(`reasons (local ${JSON.stringify(ref.reason_codes)})`);
      for (const f of ["risk_score", "confidence", "tags", "trust_assessment"]) {
        if (f in d && !jsonEqual(d[f], ref[f])) diff.push(f);
      }
      if (d.ruleset && !jsonEqual(d.ruleset, ref.ruleset)) {
        diff.push("ruleset (receipt names a ruleset this SDK's reference does not implement)");
      }
      reproducible = inputIntegrity && !diff.length;
      if (diff.length) {
        failures.push("recompute MISMATCH: not reproducible from the public reference: " + diff.join("; "));
      } else if (reproducible) {
        notes.push("decision independently recomputed offline (decision, reasons, input hash" +
          ("trust_assessment" in d ? ", scores, trust assessment" : "") + " match)");
      }
    }
  }

  if (structural && !failures.length && !notes.length) notes.push("structurally sound");
  return {
    ok: structural && !failures.length,
    authenticated: signatureValid === true,
    signed,
    signatureValid,
    reason: [...failures, ...notes].join("; "),
    recomputed: reproducible,
    structuralValid: structural,
    signatureAuthentic: signatureValid,
    inputIntegrity,
    decisionReproducible: reproducible,
    policyProvenance: provenance,
    receiptVersion: version,
    keyId: signed ? kid : null,
    keyStatus,
    failures,
  };
}

/**
 * Fail closed. Throws unless the receipt passed every check that was run AND (by default)
 * carries a signature that verified. Pass `{ signature: false }` only if you knowingly
 * accept receipts that are not cryptographically authenticated.
 */
export function requireReceipt(v: ReceiptVerification, opts: { signature?: boolean } = {}): ReceiptVerification {
  if (!v.ok) throw new Error(`receipt verification failed: ${v.reason}`);
  if (v.signed && v.signatureValid !== true) throw new Error(`receipt signature was not verified: ${v.reason}`);
  if ((opts.signature ?? true) && v.signatureValid !== true) {
    throw new Error(`receipt is not cryptographically authenticated (unsigned, or no key supplied): ${v.reason}`);
  }
  return v;
}

/** The result with the snake_case field names used by the shared vectors and the Python SDK. */
export function verificationToJSON(v: ReceiptVerification): Record<string, unknown> {
  return {
    ok: v.ok, authenticated: v.authenticated, structural_valid: v.structuralValid,
    signature_authentic: v.signatureAuthentic, input_integrity: v.inputIntegrity,
    decision_reproducible: v.decisionReproducible, policy_provenance: v.policyProvenance,
    receipt_version: v.receiptVersion, signed: v.signed, signature_valid: v.signatureValid,
    key_id: v.keyId, key_status: v.keyStatus, failures: v.failures, reason: v.reason,
  };
}
