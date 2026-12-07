// live-feature-check.mjs - true live verification of the v3 headline fixes by
// attaching to the extension's real service-worker target and calling the
// shipped functions directly (self.ASG).
//   B1: self.ASG.computeSiteCfg("google.com", {spoof:{geolocation:"block"}}, {})
//       must return geolocation:"block" (before v3 it was undefined).
//   C1: an install salt must be minted in storage on first use.
// Uses Node 22 global WebSocket.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CHROME = process.env.ASG_CHROME;
const EXT = "/home/nerdy-prince/.gemini/antigravity/scratch/anti-sanction-guard-v3";
const PROF = path.join(os.tmpdir(), "asg-featcheck-profile");
const PORT = 9338;

fs.rmSync(PROF, { recursive: true, force: true });
fs.mkdirSync(PROF, { recursive: true });

const chrome = spawn(CHROME, [
  "--user-data-dir=" + PROF, "--remote-debugging-port=" + PORT,
  "--load-extension=" + EXT, "--disable-extensions-except=" + EXT,
  "--no-first-run", "--no-default-browser-check",
  "--headless=new", "--no-sandbox", "--disable-gpu", "about:blank"
], { stdio: ["ignore", "ignore", "ignore"] });

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
async function until(fn, ms, step) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(step); } return null; }

(async () => {
  let ok = 0, total = 0;
  const check = (cond, label) => { total++; if (cond) { ok++; console.log("  PASS " + label); } else console.log("  FAIL " + label); };
  try {
    const ver = await until(async () => { try { const r = await fetch(`http://127.0.0.1:${PORT}/json/version`); return r.ok ? await r.json() : null; } catch { return null; } }, 20000, 400);
    if (!ver) throw new Error("no cdp");
    const ws = ver.webSocketDebuggerUrl.replace("localhost", "127.0.0.1");
    const sock = new WebSocket(ws);
    let id = 0; const pending = new Map();
    sock.addEventListener("message", (ev) => { const m = JSON.parse(ev.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } });
    await new Promise((res, rej) => { sock.addEventListener("open", res); sock.addEventListener("error", rej); });
    const send = (method, params = {}, sessionId) => new Promise((res) => { const mid = ++id; pending.set(mid, res); sock.send(JSON.stringify({ id: mid, method, params, sessionId })); });

    // Find OUR extension's service_worker target by checking each one's
    // manifest name (other bundled extensions also expose service workers).
    const swTargets = await until(async () => {
      const r = await send("Target.getTargets");
      const list = (r.result?.targetInfos || []).filter(t => t.type === "service_worker" && /chrome-extension:\/\//.test(t.url || ""));
      return list.length ? list : null;
    }, 20000, 500);
    check(!!(swTargets && swTargets.length), "service_worker target(s) present (" + (swTargets || []).length + ")");

    let sid = null;
    for (const t of swTargets) {
      const a = await send("Target.attachToTarget", { targetId: t.targetId, flatten: true });
      const s = a.result?.sessionId;
      if (!s) continue;
      const nm = await send("Runtime.evaluate", { expression: "(async()=>chrome.runtime.getManifest().name)()", awaitPromise: true, returnByValue: true }, s);
      const v = String(nm.result?.result?.value || "");
      if (v.includes("AntiSanction")) { sid = s; break; }
    }
    check(!!sid, "attached to the AntiSanction service worker");
    if (!sid) throw new Error("AntiSanction service worker not found among " + swTargets.length + " workers");

    // Directly exercise the shipped computeSiteCfg under geolocation:"block".
    const r1 = await send("Runtime.evaluate", { expression: `(() => {
      const A = self.ASG;
      if (!A || !A.computeSiteCfg) return JSON.stringify({err:"no computeSiteCfg"});
      const s = JSON.parse(JSON.stringify(A.DEFAULT_SETTINGS));
      s.enabled = true;
      s.spoof = Object.assign({}, s.spoof, { geolocation: "block" });
      const site = A.computeSiteCfg("google.com", s, {});
      return JSON.stringify({ geolocation: site.geolocation, geoMode: site.geoMode, disabled: site.disabled });
    })()`, returnByValue: true }, sid);
    const p1 = JSON.parse(r1.result?.result?.value || "{}");
    check(p1.geolocation === "block", "B1: siteCfg.geolocation === 'block' (was undefined) [" + JSON.stringify(p1) + "]");
    check(p1.geoMode === "block", "B1: siteCfg.geoMode === 'block'");

    // Fresh-install salt: getInstallId() must mint a >=16 char id in storage.
    const r2 = await send("Runtime.evaluate", { expression: `(async()=>{
      const A = self.ASG;
      const id1 = A.getInstallId ? await A.getInstallId() : null;
      const stored = (await chrome.storage.local.get("asg-install-id"))["asg-install-id"];
      const id2 = A.getInstallId ? await A.getInstallId() : null;
      return JSON.stringify({ id1, stored, stable: id1===id2, len: (id1||"").length });
    })()`, awaitPromise: true, returnByValue: true }, sid);
    const p2 = JSON.parse(r2.result?.result?.value || "{}");
    check(typeof p2.id1 === "string" && p2.len >= 16, "C1: install salt minted (len " + p2.len + ")");
    check(p2.stored === p2.id1, "C1: salt persisted to storage");
    check(p2.stable === true, "C1: same salt returned on repeat call");

    // deviceMemory cap: no shipped profile above 8.
    const r3 = await send("Runtime.evaluate", { expression: `(() => {
      const A = self.ASG; const bad = [];
      for (const [cc, p] of Object.entries(A.GEO_PROFILES)) if (p.deviceMemory > 8) bad.push(cc + "=" + p.deviceMemory);
      return JSON.stringify(bad);
    })()`, returnByValue: true }, sid);
    const bad = JSON.parse(r3.result?.result?.value || "[]");
    check(bad.length === 0, "B2: no GEO_PROFILE deviceMemory > 8 [" + bad.join(",") + "]");

    console.log("\n" + ok + "/" + total + " live checks passed");
  } catch (e) {
    console.log("ERROR:", e.message);
  } finally {
    try { chrome.kill("SIGKILL"); } catch (e) {}
    process.exit(ok === total && total > 0 ? 0 : 1);
  }
})();
