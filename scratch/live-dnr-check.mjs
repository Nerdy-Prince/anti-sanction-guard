// live-dnr-check.mjs - boots the v3 extension in a real Chromium, arms the
// kill-switch (dead proxy), and dumps the live dynamic DNR rules so we can see
// the v3 probe-allow rule (103) beside the block rule (100).
// Uses Node 22's global WebSocket (no deps).
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CHROME = process.env.ASG_CHROME;
const EXT = "/home/nerdy-prince/.gemini/antigravity/scratch/anti-sanction-guard-v3";
const PROF = path.join(os.tmpdir(), "asg-dnrcheck-profile");
const PORT = 9337;

fs.rmSync(PROF, { recursive: true, force: true });
fs.mkdirSync(PROF, { recursive: true });

const chrome = spawn(CHROME, [
  "--user-data-dir=" + PROF,
  "--remote-debugging-port=" + PORT,
  "--load-extension=" + EXT, "--disable-extensions-except=" + EXT,
  "--no-first-run", "--no-default-browser-check",
  "--headless=new", "--no-sandbox", "--disable-gpu",
  "about:blank"
], { stdio: ["ignore", "ignore", "ignore"] });

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
async function until(fn, ms, step) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(step); } return null; }

(async () => {
  try {
    const ver = await until(async () => { try { const r = await fetch(`http://127.0.0.1:${PORT}/json/version`); return r.ok ? await r.json() : null; } catch { return null; } }, 20000, 400);
    if (!ver) throw new Error("no cdp");
    const ws = ver.webSocketDebuggerUrl.replace("localhost", "127.0.0.1");

    const sock = new WebSocket(ws);
    let id = 0;
    const pending = new Map();
    sock.addEventListener("message", (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    });
    await new Promise((res, rej) => { sock.addEventListener("open", res); sock.addEventListener("error", rej); });
    const send = (method, params = {}, sessionId) => new Promise((res) => {
      const mid = ++id; pending.set(mid, res);
      sock.send(JSON.stringify({ id: mid, method, params, sessionId }));
    });

    const extIds = await until(async () => {
      const r = await send("Target.getTargets");
      const ids = [...new Set((r.result?.targetInfos || []).map(t => (/^chrome-extension:\/\/([a-p]{32})\//.exec(t.url || "") || [])[1]).filter(Boolean))];
      return ids.length ? ids : null;
    }, 15000, 400);
    let sid = null, extId = null;
    for (const cand of extIds) {
      const r = await send("Target.createTarget", { url: `chrome-extension://${cand}/popup.html` });
      const t = r.result?.targetId; if (!t) continue;
      const a = await send("Target.attachToTarget", { targetId: t, flatten: true });
      const s = a.result?.sessionId; if (!s) continue;
      const nm = await send("Runtime.evaluate", { expression: "(async()=>chrome.runtime.getManifest().name)()", awaitPromise: true, returnByValue: true }, s);
      if (String(nm.result?.result?.value || "").includes("AntiSanction")) { sid = s; extId = cand; break; }
    }
    if (!sid) throw new Error("no extension");
    console.log("extension:", extId);

    await send("Runtime.evaluate", { expression: `(async()=>{
      const s=(await chrome.storage.local.get("settings")).settings||{};
      s.enabled=true; s.tunnel=Object.assign({},s.tunnel,{killSwitch:true,mode:"proxy",probeIntervalSec:5,failTolerance:1});
      s.advanced=Object.assign({},s.advanced,{strictMode:true});
      s.proxy=Object.assign({},s.proxy,{scheme:"socks5",host:"127.0.0.1",port:45999});
      await chrome.storage.local.set({settings:s});
      return true;
    })()`, awaitPromise: true, returnByValue: true }, sid);
    await sleep(1500);
    await send("Runtime.evaluate", { expression: `(async()=>{ await chrome.runtime.sendMessage({type:"APPLY_NOW"}); return true; })()`, awaitPromise: true, returnByValue: true }, sid).catch(()=>{});
    await sleep(2000);

    const rules = await send("Runtime.evaluate", { expression: "(async()=>JSON.stringify(await chrome.declarativeNetRequest.getDynamicRules()))()", awaitPromise: true, returnByValue: true }, sid);
    const parsed = JSON.parse(rules.result?.result?.value || "[]");
    console.log("dynamic rule ids:", parsed.map(r => r.id + ":" + (r.action?.type || "?")).join(", "));
    const block = parsed.find(r => r.id === 100);
    const allow = parsed.find(r => r.id === 103);
    console.log("block(100):", block ? "present priority=" + block.priority : "ABSENT");
    console.log("allow(103):", allow ? "present priority=" + allow.priority + " domains=" + JSON.stringify(allow.condition?.requestDomains) : "ABSENT");
    console.log(allow && block && allow.priority > block.priority ? "RESULT: PASS - probe-allow outranks block" : "RESULT: CHECK ordering");
  } catch (e) {
    console.log("ERROR:", e.message);
  } finally {
    try { chrome.kill("SIGKILL"); } catch (e) {}
    process.exit(0);
  }
})();
