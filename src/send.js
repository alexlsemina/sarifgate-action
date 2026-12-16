import { createHmac, randomUUID } from "node:crypto";

export const MAX_BATCH_BYTES = 75_000;

const bytes = (v) => Buffer.byteLength(JSON.stringify(v), "utf8");

/** Splits findings into batches whose JSON stays under the limit in UTF-8 bytes (what the app checks). Always returns at least one batch, so a clean scan (no findings) still gets sent. */
export function buildBatches({ repo, tool, scanId, complete, branch, commit, findings }, maxBytes = MAX_BATCH_BYTES) {
  const head = { v: 1, repo, tool, scanId, part: 1, parts: 1, complete, branch, commit };
  const groups = [[]];
  let size = bytes({ ...head, parts: 999, part: 999, findings: [] });
  for (const f of findings) {
    const len = bytes(f) + 1;
    if ((size + len > maxBytes || groups[groups.length - 1].length >= 400) && groups[groups.length - 1].length) { groups.push([]); size = bytes({ ...head, parts: 999, part: 999, findings: [] }); }
    groups[groups.length - 1].push(f);
    size += len;
  }
  return groups.map((g, i) => ({ ...head, part: i + 1, parts: groups.length, findings: g }));
}

export function signBody(secret, timestamp, body) {
  return "sha256=" + createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
}

/** POSTs one signed batch. Retries network errors and 5xx/429 three times; any other non-2xx fails immediately without printing the secret or URL. */
export async function sendBatch(url, secret, batch, fetchImpl = fetch, sleep = (ms) => new Promise((r) => setTimeout(r, ms))) {
  const body = JSON.stringify(batch);
  for (let attempt = 1; attempt <= 4; attempt++) {
    const ts = String(Date.now());
    try {
      const res = await fetchImpl(url, {
        method: "POST",
        headers: { "content-type": "application/json", "x-sarifgate-timestamp": ts, "x-sarifgate-signature": signBody(secret, ts, body) },
        body,
      });
      if (res.ok) return res.status;
      if (res.status < 500 && res.status !== 429) throw new Error(`SarifGate rejected the batch (HTTP ${res.status}). Check the URL and secret on the app's Setup tab.`);
    } catch (e) {
      if (/rejected the batch/.test(e.message)) throw e;
    }
    if (attempt < 4) await sleep(1000 * 2 ** attempt);
  }
  throw new Error("SarifGate could not be reached after 4 attempts.");
}

export const newScanId = () => randomUUID().replace(/-/g, "").slice(0, 24);
