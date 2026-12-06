/**
 * Offline verdict replay — recompute a Quesen decision locally, with zero network.
 *
 * The JS-ecosystem answer to BEA criticism-ledger C-003 / C-004 ("recomputability before
 * adoption"): recompute the TSC v2 egress/authority verdict on your own machine and
 * compare it to the receipt the engine returned, instead of trusting a hosted closed
 * ruleset.
 *
 *   import { replay, dataEgressContext } from "quesen-sdk";
 *   const local = replay(dataEgressContext({ dataClasses: ["secret"], to: "https://x" }));
 *   // { ok: true, decision: "BLOCK", reason_codes: ["EGRESS_SECRET_UNTRUSTED"], input_snapshot_hash: ... }
 *
 * Boundary: a request that carries an attestation token is only reproducible with the same
 * attester registry and evaluation time the engine used (`registry`, `nowTs`). Reproducing
 * a decision does not authenticate a receipt; use `verifyReceipt` with a key for that.
 */
import { evaluate } from "./reference.js";
import type { EvaluateOptions, ReferenceResult } from "./reference.js";
import type { TscContext } from "./tsc.js";

/** Locally recompute the deterministic verdict for a TSC v2 context — offline. */
export function replay(context: TscContext | Record<string, unknown>, opts: EvaluateOptions = {}): ReferenceResult {
  return evaluate(context, opts);
}
