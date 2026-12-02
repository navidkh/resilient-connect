// Runs the REAL diagnostic page JavaScript (from diag_page.html) in Node with a tiny DOM shim,
// against the live endpoint through the tunnel. Verifies latency/download/upload/stability logic
// and that the report is accepted by the server.
import { readFileSync } from "node:fs";
const [, , pagePath, base, token] = process.argv;
const html = readFileSync(pagePath, "utf8");
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1].replace("__TOKEN__", token);
const els = {};
const el = id => (els[id] ??= { id, textContent: "", innerHTML: "", style: {},
  classList: { _s: new Set(), add(c) { this._s.add(c); }, remove(c) { this._s.delete(c); } } });
globalThis.document = { getElementById: el };
Object.defineProperty(globalThis, "navigator", { value: { userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1", language: "fa-IR" }, configurable: true });
const realFetch = globalThis.fetch;
let posted = null;
globalThis.fetch = (url, opts) => {
  if (String(url).startsWith("/api/report/")) posted = JSON.parse(opts.body);
  return realFetch(base + url, opts);
};
const start = new Function(script + "\nreturn { start, R };")();
const t0 = Date.now();
await start.start("cellular");
const R = start.R;
const ok = (c, m) => { console.log(`  ${c ? "PASS" : "FAIL"}  page: ${m}`); if (!c) process.exitCode = 1; };
ok(R.latency.samples >= 10 && R.latency.median > 0, `latency median ${R.latency.median?.toFixed(1)} ms over ${R.latency.samples} samples`);
ok(R.download_mbps > 0, `download ${R.download_mbps?.toFixed(1)} Mbit/s (${R.download_bytes} bytes)`);
ok(R.upload_mbps > 0, `upload ${R.upload_mbps?.toFixed(1)} Mbit/s (${R.upload_bytes} bytes)`);
ok(R.stability.attempts >= 30 && R.stability.loss_pct === 0, `stability ${R.stability.ok}/${R.stability.attempts} ok, max gap ${Math.round(R.stability.max_gap_ms)} ms`);
ok(R.client.os === "iOS 18.1", `client OS parsed: ${R.client.os}`);
ok(posted && posted.network_type_user === "cellular", "report posted with user-declared network type");
ok(els["done-title"].textContent.includes("تمام شد"), `UI shows success (${els["done-title"].textContent})`);
console.log(`  page run took ${((Date.now() - t0) / 1000).toFixed(0)} s`);
