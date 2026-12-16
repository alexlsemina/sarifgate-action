import { createHash } from "node:crypto";

const sha = (s) => createHash("sha256").update(s).digest("hex");
const CVE_RE = /CVE-\d{4}-\d{4,7}/i;

export function normalizeTool(name, label = "") {
  const base = String(name || "scanner").trim().toLowerCase().split(/[\s/]/)[0].replace(/[^a-z0-9._-]/g, "-").slice(0, 40) || "scanner";
  const suffix = label ? "-" + String(label).toLowerCase().replace(/[^a-z0-9._-]/g, "-").slice(0, 19) : "";
  return base + suffix;
}

export function normalizePath(uri) {
  let p = String(uri || "").replace(/^file:\/+/i, "/").replace(/\\/g, "/").replace(/^\.\//, "");
  p = p.replace(/^\/(github\/workspace|home\/runner\/work\/[^/]+\/[^/]+)\//, "");
  return p.replace(/^\/+/, "").slice(0, 500);
}

/** CVSS-style bands from SARIF `security-severity`, else the SARIF level. */
export function severityOf(result, rule) {
  const num = parseFloat(result.properties?.["security-severity"] ?? rule?.properties?.["security-severity"]);
  if (Number.isFinite(num)) return num >= 9 ? "critical" : num >= 7 ? "high" : num >= 4 ? "medium" : num > 0 ? "low" : "info";
  const tags = [...(rule?.properties?.tags ?? []), ...(result.properties?.tags ?? [])].map((t) => String(t).toLowerCase());
  for (const s of ["critical", "high", "medium", "low"]) if (tags.includes(s)) return s;
  const msg = result.message?.text ?? "";
  const m = /Severity:\s*(CRITICAL|HIGH|MEDIUM|LOW)/i.exec(msg);
  if (m) return m[1].toLowerCase();
  const level = result.level ?? rule?.defaultConfiguration?.level ?? "warning";
  return { error: "high", warning: "medium", note: "low", none: "info" }[level] ?? "medium";
}

function packageOf(text) {
  const m = /Package:\s*(\S+)/i.exec(text) || /\(([^()\s@]+)@[^()\s]+\)/.exec(text);
  return m ? m[1] : "";
}
function fixedOf(text) {
  const m = /Fixed Version:\s*([^\s,]+)/i.exec(text) || /fixed in[:\s]+([^\s,]+)/i.exec(text);
  return m ? m[1] : "";
}

/** Parses SARIF 2.1.0 into [{tool, findings}] with one entry per scanner. Fingerprints ignore line numbers, so they survive code moving around. */
export function parseSarif(docs, { repo, toolLabel = "" }) {
  const byTool = new Map();
  for (const doc of docs) {
    if (!doc || !Array.isArray(doc.runs)) throw new Error("not a SARIF file (no runs array)");
    for (const run of doc.runs) {
      const tool = normalizeTool(run.tool?.driver?.name, toolLabel);
      const rules = run.tool?.driver?.rules ?? [];
      const rulesById = new Map(rules.map((r) => [r.id, r]));
      const seenBase = new Map();
      const list = byTool.get(tool) ?? [];
      const results = [...(run.results ?? [])];
      results.sort((a, b) => JSON.stringify(a.locations?.[0] ?? "").localeCompare(JSON.stringify(b.locations?.[0] ?? "")));
      for (const res of results) {
        if (res.suppressions?.length) continue;
        const ruleId = String(res.ruleId ?? rules[res.ruleIndex]?.id ?? "unknown").slice(0, 255);
        const rule = rulesById.get(ruleId) ?? rules[res.ruleIndex];
        const text = res.message?.text ?? rule?.shortDescription?.text ?? "";
        const loc = res.locations?.[0]?.physicalLocation;
        const path = normalizePath(loc?.artifactLocation?.uri ?? res.locations?.[0]?.logicalLocations?.[0]?.fullyQualifiedName ?? "");
        const snippet = (loc?.region?.snippet?.text ?? "").replace(/\s+/g, " ").trim();
        const cve = (CVE_RE.exec(ruleId) || CVE_RE.exec(rule?.name ?? "") || CVE_RE.exec(text))?.[0]?.toUpperCase() ?? "";
        const pkg = packageOf(text);
        const stable = res.partialFingerprints?.primaryLocationLineHash ?? res.partialFingerprints?.["primaryLocationLineHash/v1"] ?? "";
        const key = [repo, tool, cve || ruleId, path, pkg, stable || (snippet ? sha(snippet) : "")].join("|");
        let base = sha(key).slice(0, 32);
        const n = seenBase.get(base) ?? 0;
        seenBase.set(base, n + 1);
        const fingerprint = n === 0 ? base : sha(`${base}#${n}`).slice(0, 32);
        const title = cve ? `${cve}${pkg ? ` in ${pkg}` : ""}` : (rule?.shortDescription?.text || text.split("\n")[0] || ruleId).slice(0, 300);
        list.push({
          fingerprint,
          ruleId,
          title,
          severity: severityOf(res, rule),
          cve,
          location: path || pkg,
          message: text.replace(/\s+/g, " ").slice(0, 1000),
          fixedVersion: fixedOf(text),
        });
      }
      byTool.set(tool, list);
    }
  }
  return [...byTool.entries()].map(([tool, findings]) => ({ tool, findings }));
}
