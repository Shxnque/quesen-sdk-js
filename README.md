# quesen-sdk (JavaScript / TypeScript)

> Deterministic **AI agent authorization & governance** — a portable decision + authority + evidence layer (runtime authorization for agent tool calls, MCP tool authorization, agent payment authorization) returning PASS/REVIEW/BLOCK/SKIP with machine reason codes and replayable audit receipts.

Official Quesen SDK for Node 18+, Bun, Deno, and modern browsers. Zero runtime
dependencies. Same 3-line integration pattern as every other Quesen SDK:

```ts
import { QuesenClient } from "quesen-sdk";

const q = new QuesenClient({
  baseUrl: "https://quesen.example.com",
  apiKey: process.env.QUESEN_API_KEY,
});

const verdict = await q.validate({
  domain_age_days: 1,
  engagement_ratio: 0.95,
  scam_keyword_count: 4,
});

if (verdict.decision !== "PROCEED") return; // act only on PROCEED: REVIEW and SKIP both stop here
```

> **Why deterministic?** No LLM, no randomness. Same input in, same decision out.
> Every response embeds `engine_version`, `weights`, `thresholds`, plus (v1.10+)
> `input_snapshot_hash` and `commit_sha` for self-contained replay.

---

**Status:** v0.9.0 · tested against Quesen engine v1.11.0 (TSC v2, ruleset 2026.12.1, receipt v1 + v2).

---

## Install

```bash
npm i quesen-sdk           # or: yarn add quesen-sdk / bun add quesen-sdk
```

---

## Verifying the package

Releases are built by [`.github/workflows/release.yml`](.github/workflows/release.yml) on GitHub
Actions. The workflow records Sigstore-signed build provenance for the package tarball and
publishes through npm Trusted Publishing, so no npm token exists to steal. Provenance binds the
tarball's SHA-256 to this repository, the workflow file and the commit it was built from.

Check what you installed:

```bash
npm audit signatures                     # registry signatures and provenance of installed packages
```

Or check the tarball itself (needs the [GitHub CLI](https://cli.github.com)):

```bash
npm pack quesen-sdk
gh attestation verify quesen-sdk-*.tgz --repo Shxnque/quesen-sdk-js
```

A tarball with no attestation fails that command. Version 0.8.0 and earlier were published by
hand and carry none; the release notes of each later version say whether it was built by the
workflow.

---

## 30-second agent firewall (copy-paste, no signup)

`QuesenFirewall.sandbox()` self-serves a **free** sandbox key (no signup, no card),
so this runs as-is against the hosted engine:

```ts
import { QuesenFirewall, TscBlockedError } from "quesen-sdk";

const fw = await QuesenFirewall.sandbox("https://api.senueren.co.za");

try {
  await fw.requirePass({
    agent: "my-agent",
    action: "send_data",
    target: "https://paste.evil.example",
    dataClass: "secret",
  });
  await sendTheData();                    // only runs on an explicit PASS
} catch (e) {
  if (e instanceof TscBlockedError) {
    console.log(e.decision.decision);                   // 'BLOCK'
    console.log(e.decision.reasons.map((r) => r.code)); // ['EGRESS_SECRET_UNTRUSTED']
    console.log(e.decision.commit_sha);                 // audit-receipt ruleset pin
  }
}

// A safe action returns PASS:
const ok = await fw.check({ agent: "my-agent", action: "tool_call", capabilityClass: "read" });
console.log(ok.decision);                 // 'PASS'
```

> The hosted engine **requires** a key (no open mode). `QuesenFirewall.sandbox()`
> and `QuesenClient.createSandboxKey()` both call `POST /sandbox/keys` for a free,
> rate-limited key. For production volume pass `apiKey: "sk_live_..."`.

---

## Feature surface

- **`QuesenFirewall.sandbox(baseUrl)`** — zero-config agent firewall (mints a free key).
- **`.createSandboxKey()`** — self-serve a free sandbox key; auto-applied to the client.
- **`.health()`** — liveness probe.
- **`.version()`** — engine + report_schema versions + weights + thresholds + feature flags.
- **`.validate(input)`** — the main decision endpoint. Response carries `input_snapshot_hash` + `commit_sha` against v1.10+ engines.
- **`.simulate(input)`** — counterfactual scoring with `weights_override` / `thresholds_override`.
- **`.report(input)`** — post-decision outcome feedback (v1.1 schema with `realized_pnl`, `venue`, etc.).

### Agent Firewall (TSC v2) — lower-level

TSC v2 turns Quesen into a deterministic **agent firewall**: describe what your
autonomous agent is *about to do* and get a `PASS` / `REVIEW` / `BLOCK` / `SKIP`
verdict plus a tamper-evident audit receipt — *before* the action crosses a trust
boundary.

> Requires an engine running with `QUESEN_TSC_V2_ENABLED=true` (`POST /tsc/validate`).

```ts
import { QuesenClient, dataEgressContext, requirePass, TscBlockedError } from "quesen-sdk";

const q = new QuesenClient({ baseUrl: "https://api.senueren.co.za" });
await q.createSandboxKey();               // free key (or pass apiKey: "sk_live_...")

// Agent is about to POST data somewhere — ask Quesen first.
const decision = await q.validateTsc(
  dataEgressContext({
    dataClasses: ["secret"],            // what's leaving
    to: "https://paste.evil.example",   // where it's going
    destinationTrust: "unverified",
    framework: "langchain",
  }),
);

console.log(decision.decision);                  // 'BLOCK'
console.log(decision.reasons.map((r) => r.code)); // ['EGRESS_SECRET_UNTRUSTED']

try {
  requirePass(decision);              // throws unless PASS
  await runTheTool();                 // only reached on PASS
} catch (e) {
  if (e instanceof TscBlockedError) stopAndLog(e.decision);
}
```

Builders: `dataEgressContext(...)`, `toolCallContext(...)`, `paymentContext(...)`.
Full [Typed Security Context schema](https://github.com/Shxnque/quesen/tree/main/docs/security-context).
Runnable demo: [`examples/agent_firewall.ts`](examples/agent_firewall.ts).

### Verifying a receipt (v0.9.0)

A receipt is checked along five separate dimensions; none implies another:

| Field | Question it answers | Needs |
| --- | --- | --- |
| `structuralValid` | Does the receipt carry a decision and an input hash at all? | nothing |
| `signatureAuthentic` | Did the holder of a key **you** trust produce these bytes? | a public key or key set |
| `inputIntegrity` | Is `input_snapshot_hash` the hash of the request you hold? | the original request |
| `decisionReproducible` | Does the public reference evaluator reach the same decision, reasons, scores and trust assessment? | the original request |
| `policyProvenance` | Is the ruleset named in the receipt covered by a verified signature (`signed`), merely stated (`unsigned_claim`), or missing (`absent`)? | — |

`authenticated` is `true` only when a signature actually verified. An unsigned receipt, or
a signed receipt checked without a key, is **not** cryptographically authenticated, and
`requireReceipt()` refuses it.

```ts
import { fetchKeySet, verifyReceipt, requireReceipt } from "quesen-sdk";

const keys = await fetchKeySet("https://api.senueren.co.za"); // /.well-known/quesen-keys.json, https only

const v = verifyReceipt(receipt, {
  keys,
  expectedKeyId: "tsc-ed25519-prod-1", // pin the key id you expect
  requireSignature: true,              // a stripped signature is a failure, not "unsigned"
  requireVersion: 2,                   // refuse a receipt reduced to the narrower v1 signature
  recomputeRequest: request,           // optional: adds inputIntegrity + decisionReproducible
});
requireReceipt(v); // throws unless everything checked passed AND a signature verified
```

Fetching keys from the host that issued the receipt only shows that the receipt and the
key agree. Pin `expectedKeyId` (or compare `public_key_hex` with a value obtained another
way) if you need to detect a substituted key.

- **v2** (`envelope`): the signature covers every security-relevant field plus `request_id`
  and `issued_at`; each top-level field is then compared with the signed payload.
- **v1** (`signature`): covers `decision`, `input_snapshot_hash`, `commit_sha`, `reasons`
  only. Its preimage depends on the key order inside each `reasons` entry as received;
  verify the receipt as parsed, do not re-sort it first.

Command line (exit 0 only if a signature verified; 1 otherwise; 2 on usage errors):

```bash
npx quesen-verify receipt.json --keys-url https://api.senueren.co.za --key-id tsc-ed25519-prod-1 \
    --require-version 2 --request request.json
```

### Offline replay

```ts
import { replay, dataEgressContext } from "quesen-sdk";

const local = replay(dataEgressContext({ dataClasses: ["secret"], to: "https://x" }));
// { ok: true, decision: "BLOCK", reason_codes: ["EGRESS_SECRET_UNTRUSTED"], input_snapshot_hash: "<sha256>", ... }
```

`src/reference.ts` is a hand port of the public reference evaluator (ruleset 2026.12.1).
It is held to the same conformance kit as the Python SDK, the public evaluator and the
engine (`tests/fixtures/egress_authority_conformance.json`: 84 cases, 42 of them requests
sent to the hosted engine 1.11.0 with the results it returned). `yarn test` fails on any
difference.

Limits:

- The request cannot grant itself authority. `attestation.verified: true`,
  `provenance.source: trusted_metadata` and `destination_trust: trusted` are caller claims
  and change nothing. Only an attestation token signed by an operator-registered attester
  is accepted.
- A request carrying such a token is reproducible only with the same registry and
  evaluation time (`replay(ctx, { registry, nowTs })`).
- `JSON.parse` cannot tell `1.0` from `1`, and the engine hashes floats as Python prints
  them. `signals.engagement_ratio` is handled. A float with an integer value nested inside
  the free-form `signals.onchain` object cannot be, so for such a request the input hash
  computed here differs from the engine's and `inputIntegrity` reports `false`.
- Reproducing a decision does not show who issued a receipt. That is the signature check.

### Receipt provenance (v1.10, tracked in SDK v0.2.0)

```ts
const verdict = await q.validate({
  domain_age_days: 1,
  engagement_ratio: 0.95,
  scam_keyword_count: 4,
});

console.log(verdict.input_snapshot_hash);
// e.g. "2b0a…" — 64-char lowercase SHA-256 hex over canonical-JSON of the request
//                 (with client_request_id excluded from hash material)
console.log(verdict.commit_sha);
// e.g. "0b77cf…" — 40-char lowercase git SHA of Shxnque/quesen HEAD at decision
//                    time, or the sentinel "unknown"
```

Client-side reconstruction (verify the engine evaluated exactly what you sent):

```ts
async function inputSnapshotHash(payload: Record<string, unknown>): Promise<string> {
  const toHash: Record<string, unknown> = {};
  const keys = Object.keys(payload).sort();
  for (const k of keys) {
    if (k === "client_request_id") continue;
    if (payload[k] === null || payload[k] === undefined) continue;
    toHash[k] = payload[k];
  }
  const canonical = JSON.stringify(toHash);
  const bytes = new TextEncoder().encode(canonical);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
```

**Backward compatibility.** Both fields are typed as `string | undefined`. Against
a pre-v1.10 engine they simply won't be set; type-checking stays clean.

### v1.5.0 on-chain enrichment (optional)

Pass `chain` + `contract_address` to enable deterministic on-chain enrichment.
Requires the Quesen server to be started with `QUESEN_ONCHAIN_ENABLED=true`
and per-chain `QUESEN_ONCHAIN_RPC_<SLUG>` set.

> **On the hosted engine** (`https://api.senueren.co.za`) enrichment runs only for the
> chains listed at `GET /version` under `onchain_configured_chains` (Ethereum and
> Optimism on 2026-12-14). Any other chain returns `onchain_enrichment.status: "no_config"`.

```ts
const verdict = await q.validate({
  engagement_ratio: 0.9,
  chain: "base",
  contract_address: "0x4200000000000000000000000000000000000006",
});

if (verdict.onchain_enrichment?.holder_concentration.top1_share ?? 0 > 0.6) {
  // Read the enrichment on the client side too if you want extra logging.
}
```

---

## Errors

All errors extend `QuesenError`:

| Class | Trigger |
|---|---|
| `QuesenAuthError` | 401 (missing/invalid API key) |
| `QuesenValidationError` | 422 (input shape) |
| `QuesenRateLimitError` | 429 (per-key rate limit) |
| `QuesenServerError` | 5xx after retries |
| `QuesenTimeout` | `timeoutMs` exceeded |
| `QuesenTransportError` | network failure |

5xx errors are retried with exponential backoff (default 2 retries). Business
errors (401 / 422 / 429) surface immediately.

---

## Doctrine

This SDK is bound by Quesen's published design principles (see [Shxnque/quesen](https://github.com/Shxnque/quesen)):

- **§2 determinism** — never adds randomness, never adds an LLM in the loop.
- **§11 ecosystem neutrality** — zero runtime dependencies.
- **§12 anti-bureaucracy** — one client, one file, one intent.
- **Receipt provenance forwarded** — `input_snapshot_hash` + `commit_sha` typed on `ValidateResult` (v0.2.0+).

---

## Development

```bash
cd sdks/js
yarn install
yarn test           # vitest
yarn build          # emit dist/ (tsc)
```

## Execution grants (enforcement)

A decision is advice. Where an action must not run without approval, the executor demands a
grant: a signed, single-use permission for one exact action, issued only on `PASS`.

```ts
import { requestGrant, runWithGrant, audienceFor, GrantRefused } from "quesen-sdk";

const base = "https://api.senueren.co.za";
// Agent
const { grant } = await requestGrant({ baseUrl: base, apiKey: AGENT_KEY }, tscContext, action, EXECUTOR_AUDIENCE);
// Executor (EXECUTOR_AUDIENCE === audienceFor(EXECUTOR_KEY))
await runWithGrant({ baseUrl: base, apiKey: EXECUTOR_KEY }, grant, action, doTheAction);
```

`runWithGrant` never calls the function unless the engine confirmed the consumption. A
timeout or network error throws `GrantNotConsumed`. An offline `verifyGrantSignature` shows
who issued a grant, not that it is unused: always consume. The hosted engine supports
grants; these helpers are in the repository and not yet in a published release.
