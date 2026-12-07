// live-risk.mjs - live-verifies exitNodeQuality(...).risk on the real exit IP.
import { spawn } from "node:child_process";
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
const CHROME = process.env.ASG_CHROME;
const EXT = "/home/nerdy-prince/Documents/Default Project/anti-sanction-guard-v3";
const PROF = path.join(os.tmpdir(), "asg-risk-profile"); const CDP = 9380;
const PROXY = process.env.ASG_PROXY_PORT || "10810";
fs.rmSync(PROF, { recursive: true, force: true }); fs.mkdirSync(PROF, { recursive: true });
const ch = spawn(CHROME, ["--user-data-dir=" + PROF, "--remote-debugging-port=" + CDP, "--load-extension=" + EXT, "--disable-extensions-except=" + EXT, "--no-first-run", "--no-default-browser-check", "--headless=new", "--no-sandbox", "--disable-gpu", "about:blank"], { stdio: ["ignore", "ignore", "ignore"] });
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function until(fn, ms, step) { const e = Date.now() + ms; while (Date.now() < e) { const v = await fn(); if (v) return v; await sleep(step); } return null; }
try {
  const ver = await until(async () => { try { const r = await fetch(`http://127.0.0.1:${CDP}/json/version`); return r.ok ? await r.json() : null; } catch { return null; } }, 30000, 400);
  const sock = new WebSocket(ver.webSocketDebuggerUrl.replace("localhost", "127.0.0.1"));
  let id = 0; const pend = new Map();
  sock.addEventListener("message", ev => { const m = JSON.parse(ev.data); if (m.id && pend.has(m.id)) { pend.get(m.id)(m); pend.delete(m.id); } });
  await new Promise((res, rej) => { sock.addEventListener("open", res); sock.addEventListener("error", rej); });
  const send = (m, p = {}, s) => new Promise(res => { const i = ++id; pend.set(i, res); sock.send(JSON.stringify({ id: i, method: m, params: p, sessionId: s })); });
  const sws = await until(async () => { const r = await send("Target.getTargets"); return (r.result?.targetInfos || []).filter(t => t.type === "service_worker" && /chrome-extension:\/\//.test(t.url || "")); }, 30000, 500);
  let sid = null;
  for (const t of sws) { const a = await send("Target.attachToTarget", { targetId: t.targetId, flatten: true }); const s = a.result?.sessionId; if (!s) continue;
    const nm = await send("Runtime.evaluate", { expression: "(async()=>chrome.runtime.getManifest().name)()", awaitPromise: true, returnByValue: true }, s);
    if (String(nm.result?.result?.value || "").includes("AntiSanction")) { sid = s; break; } }
  if (!sid) throw new Error("no ASG worker");
  await send("Runtime.evaluate", { expression: `(async()=>{ const s=(await chrome.storage.local.get("settings")).settings||{}; s.enabled=true; s.tunnel=Object.assign({},s.tunnel,{mode:"proxy",killSwitch:true}); s.proxy=Object.assign({},s.proxy,{scheme:"socks5",host:"127.0.0.1",port:${PROXY}}); await chrome.storage.local.set({settings:s}); await chrome.runtime.sendMessage({type:"APPLY_NOW"}).catch(()=>{}); return true; })()`, awaitPromise: true, returnByValue: true }, sid);
  const rt = await until(async () => { const r = await send("Runtime.evaluate", { expression: `(async()=>{const x=(await chrome.storage.local.get("runtime")).runtime||{};return JSON.stringify({state:x.tunnelState,ip:x.exitIp,cc:x.exitCountry});})()`, awaitPromise: true, returnByValue: true }, sid); let v={}; try{v=JSON.parse(r.result?.result?.value||"{}");}catch{} return (v.ip&&v.state==="up")?v:null; }, 40000, 1500);
  console.log("exit:", JSON.stringify(rt));
  const q = await send("Runtime.evaluate", { expression: `(async()=>JSON.stringify(await self.ASG.exitNodeQuality(${JSON.stringify(rt.ip)}, ${JSON.stringify(rt.cc)})))()`, awaitPromise: true, returnByValue: true }, sid);
  console.log("quality:", q.result?.result?.value);
} catch (e) { console.log("ERROR:", e.message); } finally { try { ch.kill("SIGKILL"); } catch {} process.exit(0); }
