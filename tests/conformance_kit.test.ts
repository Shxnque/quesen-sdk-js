/**
 * Shared TSC v2 decision kit: the same file the engine repository, the public evaluator
 * and the Python SDK recompute. 42 of the cases are requests observed on the hosted
 * engine together with what it returned.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { referenceEvaluate, rulesetIdentity } from "../src/index.js";

const kit = JSON.parse(readFileSync(fileURLToPath(new URL("./fixtures/egress_authority_conformance.json", import.meta.url)), "utf-8"));

describe("TSC v2 conformance kit", () => {
  it("has the production matrix and is not trivial", () => {
    expect(kit.cases.length).toBeGreaterThanOrEqual(82);
    expect(kit.cases.filter((c: any) => c.family === "live_matrix").length).toBe(42);
  });

  it("names the ruleset this evaluator implements", () => {
    expect(rulesetIdentity()).toEqual(kit.ruleset);
  });

  for (const c of kit.cases) {
    it(`[${c.family}] ${c.label}`, () => {
      const res: any = referenceEvaluate(c.request, {
        registry: kit.registries[c.registry ?? "empty"],
        nowTs: c.now_ts ?? kit.evaluation.now_ts,
      });
      if ("error" in c.expect) {
        expect(res.ok).toBe(false);
        expect({ code: res.error.code, pointer: res.error.pointer }).toEqual(c.expect.error);
      } else {
        expect(res.ok).toBe(true);
        const got: Record<string, unknown> = {};
        for (const k of Object.keys(c.expect)) got[k] = res[k];
        expect(got).toEqual(c.expect);
      }
    });
  }
});
