#!/usr/bin/env node
/**
 * quesen-verify - verify a Quesen decision receipt from the command line.
 *
 *   quesen-verify receipt.json --keys keys.json [--request request.json] [--key-id ID]
 *   quesen-verify receipt.json --keys-url https://api.example
 *   quesen-verify receipt.json --public-key <64 hex>
 *
 * Exit 0 only when the receipt carries a signature that VERIFIED against a key you supplied
 * and nothing else that was checked failed. An unsigned receipt, or a signed one with no
 * key to check it, exits 1 unless --allow-unsigned is given; the output always reports
 * "authenticated": false in that case. Exit 2 = usage error.
 */
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { fetchKeySet, verifyReceipt, verificationToJSON } from "./receipt.js";

const USAGE = "usage: quesen-verify <receipt.json> [--public-key HEX | --keys FILE | --keys-url URL] " +
  "[--key-id ID] [--require-version 1|2] [--request FILE] [--allow-unsigned]";

const VALUE_FLAGS = new Set(["--public-key", "--keys", "--keys-url", "--key-id", "--require-version", "--request"]);
const BOOL_FLAGS = new Set(["--allow-unsigned", "--require-signature"]);

export async function main(argv: string[], out: (s: string) => void = console.log, err: (s: string) => void = console.error): Promise<number> {
  const flags: Record<string, string> = {};
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (VALUE_FLAGS.has(a)) {
      if (i + 1 >= argv.length) { err(`error: ${a} needs a value\n${USAGE}`); return 2; }
      flags[a] = argv[++i];
    } else if (BOOL_FLAGS.has(a)) flags[a] = "1";
    else if (a.startsWith("--")) { err(`error: unknown option ${a}\n${USAGE}`); return 2; }
    else positional.push(a);
  }
  if (positional.length !== 1) { err(USAGE); return 2; }
  if (flags["--keys"] && flags["--keys-url"]) { err("error: use --keys or --keys-url, not both"); return 2; }
  const rv = flags["--require-version"];
  if (rv !== undefined && rv !== "1" && rv !== "2") { err("error: --require-version must be 1 or 2"); return 2; }

  const read = (path: string, what: string): unknown => {
    try {
      return JSON.parse(readFileSync(path, "utf-8"));
    } catch (e) {
      err(`error: cannot read ${what} JSON: ${(e as Error).message}`);
      return undefined;
    }
  };
  const receipt = read(positional[0], "receipt");
  if (receipt === undefined) return 2;
  let keys: unknown;
  if (flags["--keys"]) {
    keys = read(flags["--keys"], "key set");
    if (keys === undefined) return 2;
  } else if (flags["--keys-url"]) {
    try {
      keys = await fetchKeySet(flags["--keys-url"]);
    } catch (e) {
      err(`error: cannot fetch verification keys: ${(e as Error).message}`);
      return 2;
    }
  }
  let request: unknown;
  if (flags["--request"]) {
    request = read(flags["--request"], "request");
    if (request === undefined) return 2;
  }
  const result = verifyReceipt(receipt as Record<string, unknown>, {
    publicKeyHex: flags["--public-key"],
    keys,
    expectedKeyId: flags["--key-id"],
    requireSignature: !flags["--allow-unsigned"],
    requireVersion: rv === undefined ? undefined : (Number(rv) as 1 | 2),
    recomputeRequest: request as Record<string, unknown> | undefined,
  });
  out(JSON.stringify(verificationToJSON(result), null, 2));
  return result.ok ? 0 : 1;
}

const invoked = (() => {
  try {
    return process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
})();
if (invoked) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
}
