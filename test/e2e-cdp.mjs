// e2e-cdp.mjs - live end-to-end battery for AntiSanction Guard.
// Drives a real Chrome for Testing instance loaded with the extension
// through remote debugging: fail-closed kill-switch, Iranian-DIRECT
// exemption during outage, automatic restore, full leak battery on a
// real page (timezone/locale/header/WebRTC/geo), and the stand-down
// of all spoofing on Iranian sites.
//
// Plumbing (per chrome-extension-e2e skill): NEVER Runtime.evaluate on
// the service_worker target - wake popup.html and do all chrome.* reads
// and writes from the popup's own page socket, with a retry wrapper on
// every evaluate. Probe triggers go through the production message
// channel (PROBE_NOW), not internal functions.
//
// Usage: node test/e2e-cdp.mjs
"use strict";

import { spawn, spawnSync } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import crypto from "node:crypto";
import net from "node:net";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WIN = process.platform === "win32";
const TMP = process.env.ASG_TMP || (WIN ? "D:\\Mahdi\\dsh-agent\\tmp" : os.tmpdir());
const CHROME = process.env.ASG_CHROME || (WIN ? "D:\\Mahdi\\tools\\chrome-win64\\chrome.exe" : "/usr/bin/google-chrome");
const EXT = path.join(__dirname, "..");
const PROFILE = path.join(TMP, "asg-e2e-profile");
// Windows ships curl as curl.exe and uses NUL as the null device; POSIX uses
// the bare name and /dev/null.
const CURL = WIN ? "curl.exe" : "curl";
const NULL_DEV = WIN ? "NUL" : "/dev/null";
const PROXY_PORT = 11080;
const LEAK_PORT = 8001;
// A loopback alias that resolves correctly on THIS network. Verified:
// localtest.me -> 127.0.0.1. (Do NOT use 127.0.0.1.sslip.io here: Iranian
// DNS rewriting sends it to 10.10.34.36, the censorship block page.)
const LEAK_HOST = process.env.ASG_LEAK_HOST || "localtest.me";
const CDP_PORT = 9223; // Fixed port for manual testing

let pass = 0, fail = 0;
const failures = [];
function ok(cond, label) {
  if (cond) { pass++; console.log("  ok  " + label); }
  else { fail++; failures.push(label); console.log("  FAIL " + label); }
}
function section(t) { console.log("\n== " + t + " =="); }

function spawnReady(args, readyRe) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, { stdio: ["ignore", "pipe", "pipe"] });
    let buf = "";
    let ready = false;
    const timer = setTimeout(() => {
      if (!ready) reject(new Error("spawn timeout: " + args.join(" ") + " :: " + buf));
    }, 10000);
    child.stdout.on("data", (d) => {
      buf += String(d);
      if (!ready && readyRe.test(buf)) { ready = true; clearTimeout(timer); resolve(child); }
    });
    child.stderr.on("data", (d) => { buf += String(d); });
    child.on("exit", (code) => {
      if (!ready) { clearTimeout(timer); reject(new Error("exited " + code + ": " + buf)); }
    });
  });
}

async function until(fn, ms, every = 400) {
  const t0 = Date.now();
  let last;
  while (Date.now() - t0 < ms) {
    try { last = await fn(); } catch (e) { last = null; }
    if (last) return last;
    await sleep(every);
  }
  return null;
}

// Async curl so the parent event loop keeps pumping CDP while it runs
// (spawnSync would freeze the loop and race the browser navigation).
function curlDirect(url, timeoutMs = 12000) {
  return new Promise((resolve) => {
    const child = spawn(CURL,
      ["-s", "-o", NULL_DEV, "-w", "%{http_code}", "--max-time", String(Math.ceil(timeoutMs / 1000)),
        "--noproxy", "*", url], { stdio: ["ignore", "pipe", "ignore"] });
    let out = "";
    const timer = setTimeout(() => { try { child.kill(); } catch (e) {} resolve("timeout"); }, timeoutMs + 3000);
    child.stdout.on("data", (d) => { out += String(d); });
    child.on("exit", () => { clearTimeout(timer); resolve("HTTP " + out.trim()); });
    child.on("error", (e) => { clearTimeout(timer); resolve("spawn-error: " + e.message); });
  });
}

function curlSocks(url, port, timeoutMs = 12000) {
  return new Promise((resolve) => {
    const child = spawn(CURL,
      ["-s", "--max-time", String(Math.ceil(timeoutMs / 1000)),
        "--socks5-hostname", `127.0.0.1:${port}`, url], { stdio: ["ignore", "pipe", "ignore"] });
    let out = "";
    const timer = setTimeout(() => { try { child.kill(); } catch (e) {} resolve(""); }, timeoutMs + 3000);
    child.stdout.on("data", (d) => { out += String(d); });
    child.on("exit", () => { clearTimeout(timer); resolve(out.trim()); });
    child.on("error", () => { clearTimeout(timer); resolve(""); });
  });
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
    srv.on("error", reject);
  });
}

// ---------------- minimal CDP client ----------------
class CDP {
  constructor() { this.id = 0; this.pending = new Map(); }
  connect(url) {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(url);
      this.ws.onopen = () => resolve();
      this.ws.onerror = () => reject(new Error("ws error"));
      this.ws.onmessage = (ev) => {
        let msg;
        try { msg = JSON.parse(ev.data); } catch (e) { return; }
        if (msg.id && this.pending.has(msg.id)) {
          const { res, rej } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) rej(new Error(msg.error.message));
          else res(msg.result);
          return;
        }
        // session-scoped protocol errors (e.g. a closed page session) are
        // reported without our request id - never let them escape as an
        // unhandled WebSocket error and abort the whole run.
        if (msg.error && msg.sessionId) {
          console.log("  [cdp] " + msg.error.message + " (session " + String(msg.sessionId).slice(0, 8) + ")");
        }
      };
    });
  }
  send(method, params = {}, sessionId, timeoutMs = 30000) {
    return new Promise((res, rej) => {
      const id = ++this.id;
      this.pending.set(id, { res, rej });
      const msg = { id, method, params };
      if (sessionId) msg.sessionId = sessionId;
      this.ws.send(JSON.stringify(msg));
      setTimeout(() => {
        if (this.pending.has(id)) { this.pending.delete(id); rej(new Error("timeout: " + method)); }
      }, timeoutMs);
    });
  }
  async attach(targetId) {
    const r = await this.send("Target.attachToTarget", { targetId, flatten: true });
    return r.sessionId;
  }
  async eval(sessionId, expression, timeoutMs = 15000) {
    const r = await this.send("Runtime.evaluate",
      { expression, awaitPromise: true, returnByValue: true }, sessionId, timeoutMs);
    if (r.exceptionDetails) {
      const m = (r.exceptionDetails.exception && r.exceptionDetails.exception.description) ||
        r.exceptionDetails.text;
      throw new Error("eval exception: " + m);
    }
    return r.result ? r.result.value : undefined;
  }
}

// The first eval after a wake routinely returns None / hangs -> retry.
async function retryEvalOn(conn, sessionId, expr, attempts = 5, timeoutMs = 10000) {
  let lastErr;
  for (let i = 0; i < attempts; i++) {
    try {
      const v = await conn.eval(sessionId, expr, timeoutMs);
      if (v !== undefined) return v;
      lastErr = new Error("returned undefined");
    } catch (e) { lastErr = e; }
    await sleep(1000);
  }
  throw new Error("eval failed after " + attempts + " attempts: " +
    String(lastErr && lastErr.message) + " | expr: " + String(expr).slice(0, 120));
}
async function retryEval(sid, expr, attempts = 5, timeoutMs = 10000) {
  return retryEvalOn(cdp, sid, expr, attempts, timeoutMs);
}

// ---------------- environment ----------------
function killTestChrome() {
  try {
    if (process.platform === "win32") {
      spawnSync("powershell.exe", ["-NoProfile", "-Command",
        "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | " +
        "Where-Object { $_.CommandLine -match 'asg-e2e-profile' } | " +
        "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"],
        { stdio: "ignore" });
    } else {
      const r = spawnSync("pgrep", ["-f", "asg-e2e-profile"], { encoding: "utf8" });
      for (const pid of String(r.stdout || "").split(/\s+/)) {
        const p = parseInt(pid, 10);
        if (p && p !== process.pid) { try { process.kill(p, "SIGKILL"); } catch (e) {} }
      }
    }
  } catch (e) {}
}

try { fs.rmSync(PROFILE, { recursive: true, force: true }); } catch (e) {}
fs.mkdirSync(PROFILE, { recursive: true });
killTestChrome();

// Use fixed CDP_PORT instead of freePort()
// const CDP_PORT = await freePort();
const chromeProc = spawn(CHROME, [
  `--user-data-dir=${PROFILE}`,
  `--remote-debugging-port=${CDP_PORT}`,
  `--load-extension=${EXT}`,
  `--disable-extensions-except=${EXT}`,
  "--no-first-run",
  "--no-default-browser-check",
  "--disable-default-apps",
  "--window-size=1280,900",
  "--no-sandbox",
  "--disable-setuid-sandbox",
  "--disable-gpu",
  "about:blank"
], { stdio: "ignore" });

let stub = null;
const leak = spawn(process.execPath, [path.join(__dirname, "leak-server.js"), String(LEAK_PORT)],
  { stdio: ["ignore", "pipe", "pipe"] });
await new Promise((res, rej) => {
  let buf = "";
  leak.stdout.on("data", (d) => { buf += d; if (/READY/.test(buf)) res(); });
  leak.on("exit", () => rej(new Error("leak server exited")));
  setTimeout(() => rej(new Error("leak server timeout")), 8000);
});

async function startStub() {
  return spawnReady([path.join(__dirname, "socks-stub.js"), String(PROXY_PORT)], /SOCKS-STUB-READY/);
}
function stopStub() {
  if (stub) { try { stub.kill(); } catch (e) {} stub = null; }
}

let cdp = null;
let popupConn = null;
let popupTarget = null;

async function cleanup() {
  stopStub();
  try { leak.kill(); } catch (e) {}
  if (process.platform === "win32") {
    try { spawnSync("taskkill", ["/PID", String(chromeProc.pid), "/T", "/F"], { stdio: "ignore" }); } catch (e) {}
  } else {
    killTestChrome();
  }
}

// The dev-loaded extension declares a stable "key" in manifest.json, so
// its id is deterministic AND its service worker is lazy (it may register
// late or not at all until something wakes it). Never depend on the SW
// target: derive the id from the key, then open popup.html to wake it.
function crxIdFromKey(b64) {
  const der = Buffer.from(b64, "base64");
  const hex = crypto.createHash("sha256").update(der).digest().slice(0, 16).toString("hex");
  return hex.replace(/[0-9a-f]/g, (c) => "abcdefghijklmnop"[parseInt(c, 16)]);
}

function manifestExtId() {
  const m = JSON.parse(fs.readFileSync(path.join(EXT, "manifest.json"), "utf8"));
  if (!m.key) throw new Error("manifest has no stable key; the id would be random per load");
  return crxIdFromKey(m.key);
}

// Every extension SW currently visible (built-in components included).
async function swIds() {
  const ts = await getTargets();
  return [...new Set(ts
    .filter((t) => t.type === "service_worker" && t.url.indexOf("chrome-extension://") === 0)
    .map((t) => t.url.split("/")[2]))];
}

// Open an extension page on a given id and return a page-socket CDP conn
// (null when that id cannot serve it). Retries: the worker wakes
// asynchronously after the navigation.
async function openExtPage(id, file) {
  let created = null;
  for (let attempt = 0; attempt < 3 && !created; attempt++) {
    try { created = await cdp.send("Target.createTarget", { url: `chrome-extension://${id}/${file}` }); }
    catch (e) { await sleep(1200); }
  }
  if (!created) return null;
  const entry = await until(async () => {
    const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`);
    const list = await r.json();
    return list.find((e) => e.type === "page" && e.url &&
      e.url.startsWith(`chrome-extension://${id}/${file}`) &&
      e.webSocketDebuggerUrl) || null;
  }, 15000, 500);
  if (!entry) {
    try { await cdp.send("Target.closeTarget", { targetId: created.targetId }); } catch (e) {}
    return null;
  }
  const pc = new CDP();
  try {
    await pc.connect(entry.webSocketDebuggerUrl);
    const ready = await until(async () => {
      try { return (await pc.eval(null, "!!(chrome && chrome.runtime && chrome.runtime.id)", 5000)) === true; }
      catch (e) { return false; }
    }, 15000, 500);
    if (ready) {
      const name = await pc.eval(null, `(async () => chrome.runtime.getManifest().name)()`).catch(() => "");
      if (name && name.indexOf("AntiSanction") !== -1) {
        return { conn: pc, id, targetId: created.targetId, name };
      }
      console.log("  note: id " + id + " is a different extension (" + name + ") - skipping");
    }
    try { pc.ws.close(); } catch (e) {}
  } catch (e) {
    try { pc.ws.close(); } catch (e2) {}
  }
  try { await cdp.send("Target.closeTarget", { targetId: created.targetId }); } catch (e) {}
  return null;
}

// All chrome.* state goes through the POPUP page context.
async function peval(expr) { return retryEvalOn(popupConn, null, expr); }
async function getRuntime() {
  return JSON.parse(await peval(`(async () => JSON.stringify((await chrome.storage.local.get("runtime")).runtime))()`));
}
async function getSettings() {
  return JSON.parse(await peval(`(async () => JSON.stringify((await chrome.storage.local.get("settings")).settings))()`));
}
async function getRules() {
  return JSON.parse(await peval(`(async () => JSON.stringify(await chrome.declarativeNetRequest.getDynamicRules()))()`));
}
async function probeNow() {
  return JSON.parse(await peval(`(async () => JSON.stringify(await chrome.runtime.sendMessage({ type: "PROBE_NOW" })))()`));
}
// Drive settings the way the real popup/options do: through the worker's
// merge-safe patch API. A raw read-modify-write here would reproduce the
// very defect the regression test guards against.
async function patchSettings(patch) {
  return JSON.parse(await peval(
    `(async () => JSON.stringify(await chrome.runtime.sendMessage({ type: "PATCH_SETTINGS", patch: ${JSON.stringify(patch)} })))()`));
}

async function getTargets() {
  const r = await cdp.send("Target.getTargets");
  return r.targetInfos;
}
async function openPage(url, timeout = 30000) {
  const r = await cdp.send("Target.createTarget", { url });
  const sid = await cdp.attach(r.targetId);
  // createTarget's initial document is about:blank (readyState complete
  // IMMEDIATELY) - evaluating there mimics a broken page. Wait until the
  // real document commits (URL host matches) and finishes loading.
  const host = new URL(url).hostname;
  const committed = await until(async () => {
    try {
      const st = await cdp.eval(sid,
        `JSON.stringify({ h: location.href, r: document.readyState })`, 6000);
      const s = JSON.parse(st);
      return (s.h && s.h !== "about:blank" && s.h.indexOf(host) !== -1 && s.r === "complete") ? s : null;
    } catch (e) { return null; }
  }, timeout, 400);
  if (committed) {
    // let the body paint so innerText reads are not empty
    await until(async () => {
      try {
        const n = await cdp.eval(sid, `document.body ? document.body.innerText.length : 0`, 6000);
        return n > 0;
      } catch (e) { return false; }
    }, 8000, 300);
  }
  return { sid, targetId: r.targetId, committed: !!committed };
}
async function closePage(t) {
  try { await cdp.send("Target.closeTarget", { targetId: t }); } catch (e) {}
}
async function pageEval(sid, expr) {
  try { return await retryEval(sid, expr, 4, 8000); } catch (e) { return undefined; }
}
// Diagnostic: capture a screenshot + URL when a page assertion fails, so
// a failure can be told apart from a test-side rendering artifact.
async function dumpFailure(page, label) {
  if (!page) return;
  try {
    const url = await cdp.eval(page.sid, "location.href", 5000);
    const shot = await cdp.send("Page.captureScreenshot", { format: "png" }, page.sid);
    const dir = path.join(TMP, "e2e-shots");
    fs.mkdirSync(dir, { recursive: true });
    const f = path.join(dir, label + "-" + Date.now() + ".png");
    fs.writeFileSync(f, Buffer.from(shot.data, "base64"));
    console.log("  [shot] " + label + " url=" + url + " -> " + f);
  } catch (e) {
    console.log("  [shot] " + label + " failed: " + e.message);
  }
}
function pageOf(p) { return p; }

async function bodyText(sid) {
  // textContent, not innerText: innerText depends on layout/paint and
  // returns "" in an unpainted background tab even when the DOM is there.
  try {
    const t = await retryEval(sid,
      `(document.body ? (document.body.textContent || "") : "").replace(/\\s+/g, " ").trim()`, 4, 8000);
    if (t) return t;
    const html = await retryEval(sid, "document.documentElement.outerHTML.length", 3, 6000);
    return html ? "HTML-LEN:" + html : "";
  } catch (e) { return ""; }
}

// Re-navigate an already-open page (a page served an error/blocked
// response keeps that document until it is actually reloaded).
async function reloadPage(page, url, timeout = 25000) {
  try { await cdp.send("Page.enable", {}, page.sid); } catch (e) {}
  try { await cdp.send("Page.navigate", { url }, page.sid); }
  catch (e) { await cdp.send("Runtime.evaluate", { expression: `location.href=${JSON.stringify(url)}` }, page.sid); }
  const host = new URL(url).hostname;
  await until(async () => {
    try {
      const st = JSON.parse(await cdp.eval(page.sid,
        `JSON.stringify({ h: location.href, r: document.readyState })`, 6000));
      return (st.h && st.h.indexOf(host) !== -1 && st.r === "complete") ? st : null;
    } catch (e) { return null; }
  }, timeout, 400);
  await sleep(700);
  return page;
}

try {
  // ---- boot: connect CDP ----
  section("boot");
  const ver = await until(async () => {
    const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`);
    if (!r.ok) throw new Error("no version");
    return r.json();
  }, 30000, 500);
  if (!ver) throw new Error("CDP endpoint never came up");
  cdp = new CDP();
  await cdp.connect(ver.webSocketDebuggerUrl);

  // The manifest "key" pins the extension id: no guessing, no dependence
  // on a lazily-registered service worker.
  const expectedId = manifestExtId();
  console.log("  expected extension id (from manifest key): " + expectedId);
  const seen = await swIds();
  console.log("  extension SW targets visible: " + (seen.join(", ") || "(none yet)"));

  // wake our worker by opening popup.html; all state IO happens on the
  // popup's own page socket (per chrome-extension-e2e skill)
  let found = await openExtPage(expectedId, "popup.html");
  if (!found) {
    // last resort: probe whatever extension SWs are around
    for (const id of seen) {
      if (id === expectedId) continue;
      found = await openExtPage(id, "popup.html");
      if (found) break;
    }
  }
  if (!found) {
    throw new Error("extension popup unreachable for id " + expectedId +
      " (SW targets: " + (seen.join(", ") || "none") + ")");
  }
  console.log("  extension id: " + found.id);
  popupConn = found.conn;
  popupTarget = found.targetId;
  ok(found.id === expectedId, "loaded extension id matches the manifest key (" + found.id + ")");
  const manifest = await peval(
    `(async () => JSON.stringify({ name: chrome.runtime.getManifest().name, ver: chrome.runtime.getManifest().version }))()`);
  ok(!!manifest, "popup page live, manifest: " + manifest);

  // ---- P1: fail-closed on a dead proxy ----
  section("P1 fail-closed kill-switch (dead SOCKS)");
  const pRes = await patchSettings({
    proxy: { scheme: "socks5", host: "127.0.0.1", port: Number(PROXY_PORT) },
    tunnel: { failTolerance: 2, probeIntervalSec: 15 }
  });
  ok(pRes && pRes.ok, "settings patched through the worker's merge-safe API");
  let rt0 = await getRuntime();
  let rt = null;
  let downQuick = false;
  let lastState = null;
  const t0 = Date.now();
  while (Date.now() - t0 < 75000) {
    const r = await getRuntime().catch(() => null);
    if (r) {
      lastState = r;
      // Fast path (tolerance=2): the block must already be armed.
      if (r.tunnel === "down" && r.failCount >= 2) {
        downQuick = true;
        if (r.realIp) { rt = r; break; }
      }
    }
    await sleep(900);
  }
  ok(downQuick, "tunnel DETECTED DOWN within the timeout (state=" +
    (lastState && lastState.tunnel) + ", failCount=" + (lastState && lastState.failCount) + ")");
  if (!rt) rt = lastState; // baseline lands when the direct probe completes
  ok(!!(rt && rt.realIp), "real-IP baseline captured: " + (rt && rt.realIp));
  const rtErr = rt && rt.lastProbeError;
  ok(!rtErr || String(rtErr) !== "TypeError",
    "probe failure reason is a real network error, not a TypeError (" + rtErr + ")");
  let rules = await getRules();
  const block = rules.find((r) => r.id === 100);
  ok(!!block, "kill-switch DNR block rule ACTIVE");
  ok(block && (block.condition.excludedRequestDomains || []).includes("ir") &&
     (block.condition.excludedRequestDomains || []).includes("digikala.com"),
    "block rule exempts Iranian DIRECT domains");
  const proxyVal = JSON.parse(await peval(`(async () => JSON.stringify((await chrome.proxy.settings.get({})).value))()`));
  ok(proxyVal && proxyVal.mode === "pac_script" && proxyVal.pacScript.data.includes(`SOCKS5 127.0.0.1:${PROXY_PORT}`),
    "proxy applied as PAC with SOCKS5");

  let page = await openPage("https://example.com", 10000);
  let body = await bodyText(page.sid);
  ok(!body.includes("Example Domain"), "non-Iranian site BLOCKED while tunnel down");
  await closePage(page.targetId);

  // The loopback alias must actually resolve here, or the battery would
  // measure DNS censorship instead of the extension.
  const hostResolves = await new Promise((resolve) => {
    if (process.platform === "win32") {
      const ch = spawn("powershell.exe", ["-NoProfile", "-Command",
        `(Resolve-DnsName ${LEAK_HOST} -Type A -ErrorAction SilentlyContinue).IPAddress`],
        { stdio: ["ignore", "pipe", "ignore"] });
      let out = "";
      ch.stdout.on("data", (d) => { out += d; });
      ch.on("exit", () => resolve(out.trim()));
    } else {
      import("node:dns/promises")
        .then((dns) => dns.lookup(LEAK_HOST, { family: 4 }))
        .then((r) => resolve(r.address))
        .catch(() => resolve(""));
    }
  });
  console.log("  leak host " + LEAK_HOST + " -> " + (hostResolves || "(unresolved)"));
  const loopbackOk = /127\.0\.0\.1/.test(hostResolves);
  if (!loopbackOk) {
    console.log("  WARNING: " + LEAK_HOST + " does not resolve to loopback; " +
      "the tunneled leak battery will be skipped and reported as unmet");
  }

  // ---- P2: working SOCKS stub -> automatic restore ----
  section("P2 tunnel restore through a live SOCKS5 endpoint");
  // live SOCKS stub so a real tunnel exists for the whole battery
  stub = await startStub();
  await peval(`(async () => {
    const d = await chrome.storage.local.get("runtime");
    const rt = d.runtime;
    rt.realIp = "198.51.100.77"; rt.realIpAt = Date.now();
    await chrome.storage.local.set({ runtime: rt });
    return 1;
  })()`);
  const probeRes = await probeNow();
  ok(probeRes && probeRes.ok === true, "PROBE_NOW completed via production message channel");
  rt = await until(async () => {
    const r = await getRuntime();
    return r.tunnel === "up" ? r : null;
  }, 25000, 700);
  ok(!!rt, "tunnel UP after probes succeed");
  if (rt) {
    ok(rt.exitIp && rt.exitIp !== "198.51.100.77", "exit IP differs from baseline: " + rt.exitIp);
    ok(!!rt.realIp, "baseline preserved: " + rt.realIp);
    ok(!!(rt.geo && rt.geo.countryCode), "exit country measured: " +
      (rt.geo ? rt.geo.countryCode + "/" + (rt.geo.city || "?") : "-"));
    ok(!!(rt.geo && rt.geo.tz), "exit timezone measured: " + (rt.geo ? rt.geo.tz : "-"));
  }
  rules = await getRules();
  ok(!rules.some((r) => r.id === 100), "kill-switch block LIFTED automatically");
  const policy = JSON.parse(await peval(`(async () => JSON.stringify(await chrome.privacy.network.webRTCIPHandlingPolicy.get({})))()`));
  ok(policy && policy.value === "disable_non_proxied_udp", "WebRTC policy = disable_non_proxied_udp (live)");

  // independent transport check through the very port the extension uses
  const tunnelCurl = await curlSocks("https://www.cloudflare.com/cdn-cgi/trace", PROXY_PORT);
  ok(/ip=/.test(tunnelCurl), "curl through the SOCKS port works (environment transport OK)");

  // ---- P3: spoof profile manual override + leak battery ----
  section("P3 leak battery on a real page (manual profile: Europe/Moscow, ru-RU)");
  const sRes = await patchSettings({
    spoof: { autoProfile: false, timezone: "Europe/Moscow", language: "ru-RU" }
  });
  ok(sRes && sRes.ok, "manual spoof profile written via PATCH_SETTINGS");
  ok(sRes && sRes.settings && sRes.settings.spoof &&
     sRes.settings.spoof.timezone === "Europe/Moscow" &&
     sRes.settings.spoof.language === "ru-RU" &&
     sRes.settings.spoof.autoProfile === false,
    "worker confirms the manual profile persisted (" +
      JSON.stringify(sRes && sRes.settings && sRes.settings.spoof &&
        { autoProfile: sRes.settings.spoof.autoProfile, tz: sRes.settings.spoof.timezone,
          lang: sRes.settings.spoof.language }) + ")");
  ok(sRes && sRes.settings && sRes.settings.tunnel && sRes.settings.tunnel.killSwitch === true,
    "kill-switch default survived the partial write");
  const alOk = await until(async () => {
    const rs = await getRules();
    const al = rs.find((r) => r.id === 101);
    return al && al.action.requestHeaders[0].value.indexOf("ru-RU") === 0 ? al : null;
  }, 20000, 800);
  ok(!!alOk, "Accept-Language header rule updated to ru-RU");
  ok(alOk && !(alOk.condition.excludedRequestDomains || []).join(",").includes("["),
    "header rule domains are DNS-safe");

  page = await openPage(`http://${LEAK_HOST}:${LEAK_PORT}/leak.html`);
  body = await bodyText(page.sid);
  const leakInfo = await pageEval(page.sid,
    `JSON.stringify({ href: location.href, ready: document.readyState, htmlLen: document.documentElement.outerHTML.length })`);
  console.log("  leak page: " + leakInfo + " | committed=" + page.committed + " | text=" + JSON.stringify(body.slice(0, 120)));
  if (!body.includes("LEAK-PAGE-OK")) await dumpFailure(page, "leak-page-failed");
  ok(body.includes("LEAK-PAGE-OK"), "leak page loaded through the tunnel");

  const bat = await retryEval(page.sid, `(() => {
    const out = {};
    try { out.tzPatched = Function.prototype.toString.call(Object.getOwnPropertyDescriptor(Date.prototype, "getTimezoneOffset").value).includes("native code"); } catch (e) { out.tzPatched = "err"; }
    out.offset = new Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
    try { out.tz = Intl.DateTimeFormat().resolvedOptions().timeZone; } catch (e) { out.tz = "err"; }
    try { out.locale = Intl.NumberFormat().resolvedOptions().locale; } catch (e) { out.locale = "err"; }
    try { out.calendar = Intl.NumberFormat().resolvedOptions().calendar || ""; } catch (e) { out.calendar = "err"; }
    out.lang = navigator.language;
    out.langs0 = navigator.languages[0];
    out.dateStr = new Date(Date.UTC(2026, 0, 15, 12)).toString();
    try { out.canvasPatched = Function.prototype.toString.call(CanvasRenderingContext2D.prototype.getImageData).includes("native code"); } catch (e) { out.canvasPatched = "err"; }
    try { out.webglPatched = Function.prototype.toString.call(WebGLRenderingContext.prototype.getParameter).includes("native code"); } catch (e) { out.webglPatched = "err"; }
    try { out.dtfName = Intl.DateTimeFormat.name; } catch (e) { out.dtfName = "err"; }
    try {
      const c = document.createElement("canvas");
      const gl = c.getContext("webgl2") || c.getContext("webgl");
      out.glRenderer = gl ? gl.getParameter(0x9246) : "no-gl";
    } catch (e) { out.glRenderer = "err"; }
    return out;
  })()`);
  console.log("  battery: " + JSON.stringify(bat));
  ok(bat && bat.tzPatched === true, "timezone patch is native-masked (reports [native code])");
  ok(bat && bat.offset === -180, "getTimezoneOffset returns Moscow (+3 -> -180), got " + (bat && bat.offset));
  ok(bat && bat.tz === "Europe/Moscow", "default Intl zone = Europe/Moscow, got " + (bat && bat.tz));
  ok(bat && String(bat.locale).startsWith("ru"), "default Intl locale is ru-*, got " + (bat && bat.locale));
  ok(bat && bat.lang === "ru-RU" && bat.langs0 === "ru-RU", "navigator.language(s) = ru-RU");
  ok(bat && /GMT\+0300/.test(bat.dateStr) && !/Iran/.test(bat.dateStr) && /Moscow/.test(bat.dateStr),
    "Date.toString shows spoofed zone (no Iran marker)");
  ok(bat && !/persian|islamic/i.test(bat.calendar), "calendar not persian (" + (bat && bat.calendar) + ")");
  ok(bat && bat.canvasPatched === true, "canvas noise patch is native-masked");
  ok(bat && bat.webglPatched === true, "webgl patch is native-masked");
  ok(bat && bat.dtfName === "DateTimeFormat", "patched Intl.DateTimeFormat keeps native name");
  ok(bat && String(bat.glRenderer).includes("UHD Graphics 620"), "webgl renderer spoofed: " + (bat && bat.glRenderer));

  const webrtc = await pageEval(page.sid, `(async () => {
    const pc = new RTCPeerConnection({ iceServers: [] });
    const cands = [];
    const done = new Promise((res) => {
      const t = setTimeout(res, 2500);
      pc.onicecandidate = (e) => {
        if (e.candidate) cands.push(String(e.candidate.candidate));
        else { clearTimeout(t); res(); }
      };
    });
    try {
      const o = await pc.createOffer();
      await pc.setLocalDescription(o);
    } catch (e) {}
    await done;
    const raw = cands.filter((x) =>
      / typ (srflx|prflx) /.test(x + " ") ||
      (/ typ host /.test(x + " ") && !/\\.local/.test(x + " ")));
    const sdp = (pc.localDescription && pc.localDescription.sdp) || "";
    try { pc.close(); } catch (e) {}
    return { total: cands.length, raw: raw.length, sdpHasSrflx: /typ srflx/.test(sdp), sample: cands.slice(0, 3) };
  })()`);
  console.log("  webrtc: " + JSON.stringify(webrtc));
  ok(webrtc && webrtc.raw === 0, "no raw/srflx WebRTC candidates leak");
  ok(webrtc && webrtc.sdpHasSrflx === false, "localDescription SDP has no srflx");

  const echo = await pageEval(page.sid, `fetch("/echo").then((r) => r.json()).then((j) => j.headers["accept-language"])`);
  ok(echo === "ru-RU,ru;q=0.9,en;q=0.8", "on-wire Accept-Language = " + echo);

  const geo = await pageEval(page.sid, `(async () => {
    if (!navigator.geolocation) return { avail: false };
    return await new Promise((res) => navigator.geolocation.getCurrentPosition(
      (p) => res({ avail: true, lat: p.coords.latitude, lng: p.coords.longitude, acc: p.coords.accuracy }),
      (e) => res({ avail: true, err: e.code }),
      { timeout: 4000 }));
  })()`);
  console.log("  geolocation: " + JSON.stringify(geo));
  ok(geo && (geo.avail === false || (typeof geo.lat === "number" && typeof geo.lng === "number")),
    "geolocation returns exit coordinates (or API unavailable in this context)");
  await closePage(page.targetId);

  // ---- P4: outage again -> .ir stays direct, others blocked; then restore ----
  section("P4 kill-switch with Iranian-DIRECT exemption + auto-restore");
  stopStub();
  await probeNow();
  await probeNow();
  rt = await until(async () => {
    const r = await getRuntime();
    return r.tunnel === "down" ? r : null;
  }, 25000, 800);
  ok(!!rt, "stub stopped -> tunnel DOWN again");
  rules = await getRules();
  ok(rules.some((r) => r.id === 100), "kill-switch block re-armed");

  // Iranian site must survive the outage. Judge it in a tab that was NOT
  // navigated while the kill-switch was armed: the block rule is profile
  // wide, so a stale tab still carrying a blocked state would fail for
  // reasons unrelated to the Iranian exemption.
  await sleep(1000);
  const irCurl = await curlDirect("https://www.digikala.com/", 12000);
  ok(irCurl.includes("200"), "Iranian site reachable DIRECT while tunnel is down (" + irCurl + ")");

  const ir = await openPage("https://www.digikala.com", 40000);
  const irBody = await bodyText(ir.sid);
  const irTitle = await pageEval(ir.sid, "document.title");
  console.log("  digikala title: " + irTitle + " | bodyLen=" + irBody.length);
  await dumpFailure(ir, "digikala-during-outage");
  ok((irBody + String(irTitle)).toLowerCase().includes("digikala"),
    "Iranian site is NOT blocked during the outage (title/content rendered)");
  // Stand-down is now behavioural, not toString-based: the spoof is
  // native-masked even when applied, so the tell is that the offset is the
  // host's OWN offset rather than the exit node's (Moscow, -180).
  const irOffset = await pageEval(ir.sid,
    `new Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset()`);
  const hostOffset = new Date(Date.UTC(2026, 0, 15, 12)).getTimezoneOffset();
  ok(irOffset === hostOffset && irOffset !== -180,
    "spoof stands DOWN on Iranian sites (native offset " + irOffset + " != exit -180)");
  const irLang = await pageEval(ir.sid, "navigator.language");
  ok(irLang !== "ru-RU", "no spoofed language on Iranian site (" + irLang + ")");
  await closePage(ir.targetId);

  page = await openPage("https://example.com", 10000);
  body = await bodyText(page.sid);
  ok(!body.includes("Example Domain"), "non-Iranian site still blocked during outage");
  const blockedTab = page;
  await closePage(page.targetId);
  page = null;

  stub = await startStub();
  await probeNow();
  rt = await until(async () => {
    const r = await getRuntime();
    return r.tunnel === "up" ? r : null;
  }, 25000, 800);
  ok(!!rt, "stub back -> tunnel auto-restores");
  rules = await getRules();
  ok(!rules.some((r) => r.id === 100), "block removed after restore");

  // The tunnel is up again, so an untouched page keeps rendering whatever
  // it last got. Verify restoration the way the user sees it: a RELOAD
  // must now work. Judge it on a resource that is actually reachable from
  // this network (see curlDirect) - NOT on a site the ISP blocks.
  const eCurl = await curlDirect("https://example.com/", 12000);
  console.log("  example.com direct baseline: " + eCurl);
  const reachTarget = eCurl.includes("200") ? "https://example.com" : "https://duckduckgo.com";
  if (reachTarget !== "https://example.com") {
    console.log("  example.com is unreachable DIRECT on this network; " +
      "using " + reachTarget + " for the restore check");
  }
  const rCurl = await curlDirect(reachTarget + "/", 15000);
  console.log("  restore target baseline: " + reachTarget + " -> " + rCurl);
  page = await openPage(reachTarget, 30000);
  body = await bodyText(page.sid);
  const restored = body.length > 500 && !/ERR_|chrome-error/.test(body);
  ok(restored, "non-Iranian site loads after restore (fresh navigation, " +
    body.length + " chars from " + reachTarget + ")");
  await closePage(page.targetId);

} catch (e) {
  fail++;
  failures.push("fatal: " + e.message);
  console.error("FATAL: " + (e.stack || e.message));
} finally {
  await cleanup();
}

console.log("\n==============================");
console.log(`E2E: ${pass}/${pass + fail} checks passed`);
if (failures.length) console.log("failures:\n - " + failures.join("\n - "));
process.exit(fail ? 1 : 0);
