export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const EPSS_URL = "https://api.first.org/data/v1/epss";

/** Returns a Set of CVE ids on the CISA KEV list (public domain data). Fails soft: on error returns null and the scan is still sent. */
export async function loadKev(fetchImpl = fetch, warn = () => {}) {
  try {
    const res = await fetchImpl(KEV_URL, { headers: { accept: "application/json" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = await res.json();
    return new Set((body.vulnerabilities ?? []).map((v) => String(v.cveID).toUpperCase()));
  } catch (e) {
    warn(`CISA KEV lookup skipped: ${e.message}`);
    return null;
  }
}

/** Returns Map(CVE -> probability 0..1) from FIRST EPSS, 80 ids per request. Fails soft. */
export async function loadEpss(cves, fetchImpl = fetch, warn = () => {}) {
  const out = new Map();
  const ids = [...new Set(cves)];
  try {
    for (let i = 0; i < ids.length; i += 80) {
      const res = await fetchImpl(`${EPSS_URL}?cve=${ids.slice(i, i + 80).join(",")}`, { headers: { accept: "application/json" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      for (const d of body.data ?? []) {
        const p = parseFloat(d.epss);
        if (Number.isFinite(p)) out.set(String(d.cve).toUpperCase(), p);
      }
    }
  } catch (e) {
    warn(`EPSS lookup skipped: ${e.message}`);
  }
  return out;
}

/** kev null (lookup failed) sends kev: null, so the app keeps what it already knows. Findings without a CVE are never on KEV. */
export function applyEnrichment(findings, kev, epss) {
  for (const f of findings) {
    f.kev = !f.cve ? false : kev ? kev.has(f.cve) : null;
    if (f.cve && epss?.has(f.cve)) f.epss = epss.get(f.cve);
  }
  return findings;
}
