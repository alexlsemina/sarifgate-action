#!/usr/bin/env node
import { readFileSync, readdirSync, appendFileSync } from "node:fs";
import { dirname, basename, join } from "node:path";
import { parseSarif } from "./sarif.js";
import { loadKev, loadEpss, applyEnrichment } from "./enrich.js";
import { buildBatches, sendBatch, newScanId } from "./send.js";

const env = (n) => process.env[n] ?? "";
/** GitHub passes action inputs as INPUT_<NAME>, uppercased with hyphens kept (INPUT_TOOL-LABEL); the CLI also accepts --name value and SARIFGATE_<NAME>. */
export function arg(name, argv) {
  const i = argv.indexOf(`--${name}`);
  if (i >= 0 && argv[i + 1] && !argv[i + 1].startsWith("--")) return argv[i + 1];
  return env(`INPUT_${name.toUpperCase()}`) || env(`INPUT_${name.toUpperCase().replace(/-/g, "_")}`) || env(`SARIFGATE_${name.toUpperCase().replace(/-/g, "_")}`);
}

export function expand(pattern) {
  if (!pattern.includes("*")) return [pattern];
  const dir = dirname(pattern);
  const re = new RegExp("^" + basename(pattern).replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$");
  return readdirSync(dir).filter((f) => re.test(f)).map((f) => join(dir, f));
}

export async function run(argv = process.argv.slice(2)) {
  const url = arg("url", argv);
  const secret = arg("secret", argv);
  if (!url || !secret) throw new Error("url and secret are required (see the app's Setup tab).");
  const files = [...new Set([...argv.filter((a) => !a.startsWith("--") && /\.(sarif|json)$/i.test(a)), ...arg("sarif", argv).split(/\r?\n/).map((s) => s.trim()).filter(Boolean)].flatMap(expand))];
  if (!files.length) throw new Error("no SARIF files given.");
  const repo = arg("repo", argv) || env("GITHUB_REPOSITORY");
  if (!repo) throw new Error("repo is required outside GitHub (--repo owner/name).");
  const branch = env("GITHUB_REF_NAME");
  const defaultBranch = process.env.GITHUB_EVENT_PATH ? (JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8")).repository?.default_branch ?? "") : "";
  const completeArg = arg("complete", argv);
  const complete = completeArg ? completeArg === "true" : Boolean(branch && branch === defaultBranch);
  const warn = (m) => console.log(`::warning::${m}`);

  const scans = parseSarif(files.map((f) => JSON.parse(readFileSync(f, "utf8"))), { repo, toolLabel: arg("tool-label", argv) });
  const all = scans.flatMap((s) => s.findings);
  if (arg("enrich", argv) !== "false") {
    const kev = await loadKev(fetch, warn);
    const cves = all.map((f) => f.cve).filter(Boolean);
    const epss = cves.length ? await loadEpss(cves, fetch, warn) : new Map();
    applyEnrichment(all, kev, epss);
  }
  let sent = 0;
  for (const s of scans) {
    const batches = buildBatches({ repo, tool: s.tool, scanId: newScanId(), complete, branch, commit: env("GITHUB_SHA"), findings: s.findings });
    for (const b of batches) { await sendBatch(url, secret, b); sent++; }
    console.log(`SarifGate: ${s.tool}: ${s.findings.length} findings in ${batches.length} batch(es), complete=${complete}`);
  }
  if (env("GITHUB_STEP_SUMMARY")) appendFileSync(env("GITHUB_STEP_SUMMARY"), `SarifGate sent ${all.length} findings from ${scans.length} scanner(s) in ${sent} batch(es).\n`);
}

if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, "/")}` || process.argv[1]?.endsWith("cli.js")) {
  run().catch((e) => { console.error(`::error::${e.message}`); process.exit(1); });
}
