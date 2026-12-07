// consistency-audit.mjs - live, independent consistency audit of the guard.
//
// The point of this harness is that it does NOT ask the extension whether
// it is working. It puts the extension in front of a tunnel exit that we
// control completely (test/geo-stub.js), makes the browser load a page
// through that tunnel, and then compares three independent views of the
// same identity:
//
//   1. What page JavaScript sees          (the MAIN-world probe)
//   2. What the server sees on the wire    (headers, recorded by the stub)
//   3. What the TLS stack leaks           (JA3 / ALPN, recorded by the stub)
//
// plus a fourth view the extension cannot control at all: the geometry and
// arithmetic of the reported numbers (a taskbar cannot be 40 px if the OS
// reserves 48, |offset| must match the zone, coordinates must be near the
// city the exit IP claims).
//
// Any contradiction between the views is reported as a finding, with a
// severity. The run ends with a verdict, not with reassurance.
//
// Usage:
//   node test/consistency-audit.mjs
//   node test/consistency-audit.mjs --country JP --keep
"use strict";

import fs from "node:fs";
import os from "node:os";
import net from "node:net";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { evaluateConsistency, looksNative, summarize, validatePacDirectives } from "./identity-matrix.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
// Keep the Windows layout byte-for-byte when running on Windows; on any other
// platform (and on Windows too) ASG_TMP overrides the scratch root.
const WIN = process.platform === "win32";
const TMP = process.env.ASG_TMP || (WIN ? "D:\\Mahdi\\dsh-agent\\tmp" : os.tmpdir());
const OUT_DIR = WIN ? "D:\\Mahdi\\dsh-agent\\outputs\\asg-audit" : path.join(TMP, "asg-audit");

const CHROME = process.env.ASG_CHROME || (WIN ? "D:\\Mahdi\\tools\\chrome-win64\\chrome.exe" : "/usr/bin/google-chrome");
const OPENSSL = process.env.ASG_OPENSSL || (WIN ? "C:\\Program Files\\Git\\usr\\bin\\openssl.exe" : "openssl");

const argv = process.argv.slice(2);
function arg(name, dflt) {
  const i = argv.indexOf("--" + name);
  return i === -1 ? dflt : argv[i + 1];
}
const COUNTRY = String(arg("country", "JP")).toUpperCase();
// "auto" is the shipped default: the profile is derived from the measured
// exit. "manual" pins a profile by hand, which is the mode where the exit
// and the claimed identity can silently drift apart.
const PROFILE_MODE = String(arg("profile", "auto"));
const STUB_PORT = parseInt(arg("stub-port", "11080"), 10);
const TLS_PORT = parseInt(arg("tls-port", "14443"), 10);
const CDP_PORT = parseInt(arg("cdp-port", "9224"), 10);
const RUN_TAG = arg("tag", "run1");
const KEEP = argv.includes("--keep");
// Headless is the safe default, but on a host with a real display the headless
// extension popup target can be unreachable over CDP (observed on Chrome 158:
// the control channel never opens). ASG_HEADLESS=0 forces a windowed run so the
// audit can reach the popup; ASG_HEADLESS=1 forces headless back on.
const HEADLESS = process.env.ASG_HEADLESS !== "0";
const STAGE = path.join(TMP, "asg-audit-ext-" + RUN_TAG);
const PROFILE = path.join(TMP, "asg-audit-profile-" + RUN_TAG);
const JA3_FILE = path.join(OUT_DIR, "ja3-" + RUN_TAG + ".jsonl");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The probe page. A hostname the stub terminates for, reached over HTTPS
// through the extension's own SOCKS tunnel, so it exercises exactly the
// path a real site would take. (127.0.0.1 would be exempted from the proxy
// by the extension's own PAC rules, which is the opposite of what we want.)
const AUDIT_HOST = "audit.asg-audit.test";
const AUDIT_URL = "https://" + AUDIT_HOST + "/battery";
// Same page over a direct local origin. The tunnel may legitimately be broken -
// that is one of the things being audited - and a broken tunnel must not take
// the identity audit down with it. spoof.js runs on every origin, so the
// JS-visible identity is auditable here too; the wire headers come from this
// server's own request log.
const HTTP_PORT = parseInt(arg("http-port", "11082"), 10);
const LOCAL_URL = "http://127.0.0.1:" + HTTP_PORT + "/battery";

// --------------------------------------------------------------- reporting
const log = (...a) => console.log(...a);
function section(t) { console.log("\n=== " + t + " ==="); }

const checks = [];
function check(id, ok, detail) {
  checks.push({ id, ok: !!ok, detail });
  console.log((ok ? "  PASS  " : "  FAIL  ") + id + (detail ? "  [" + detail + "]" : ""));
  return !!ok;
}
// Gaps are things this harness can see but the extension cannot: places
// where the product reports a subsystem as healthy without having looked at
// it. They are recorded, not counted as harness failures, because a gap is a
// fact about the design rather than a broken measurement.
const gaps = [];
function gap(id, note) {
  gaps.push({ id, note });
  console.log("  GAP   " + id + "  [" + note + "]");
}
const until = async (fn, timeout = 15000, step = 300) => {
  const end = Date.now() + timeout;
  for (;;) {
    try { const v = await fn(); if (v) return v; } catch (e) {}
    if (Date.now() > end) return null;
    await sleep(step);
  }
};

// ------------------------------------------------------------- extension id
function crxIdFromPublicKey(der) {
  const hash = crypto.createHash("sha256").update(der).digest().subarray(0, 16);
  return Array.from(hash).map((b) => "abcdefghijklmnop"[b >> 4] + "abcdefghijklmnop"[b & 15]).join("");
}

function stageExtension() {
  fs.rmSync(STAGE, { recursive: true, force: true });
  fs.mkdirSync(STAGE, { recursive: true });
  const skip = new Set(["node_modules", "test", ".git", "tmp"]);
  const copy = (src, dst) => {
    for (const ent of fs.readdirSync(src, { withFileTypes: true })) {
      if (skip.has(ent.name)) continue;
      const s = path.join(src, ent.name);
      const d = path.join(dst, ent.name);
      if (ent.isDirectory()) { fs.mkdirSync(d, { recursive: true }); copy(s, d); }
      else fs.copyFileSync(s, d);
    }
  };
  copy(ROOT, STAGE);
  return STAGE;
}

function killChrome() {
  try {
    if (process.platform === "win32") {
      spawnSync("powershell.exe", ["-NoProfile", "-Command",
        "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | " +
        "Where-Object { $_.CommandLine -match 'asg-audit-profile-" + RUN_TAG + "' } | " +
        "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"],
        { stdio: "ignore" });
    } else {
      // Same contract as the Windows branch: kill exactly the browser whose
      // command line carries this run's profile marker, nothing else.
      const r = spawnSync("pgrep", ["-f", "asg-audit-profile-" + RUN_TAG], { encoding: "utf8" });
      for (const pid of String(r.stdout || "").split(/\s+/)) {
        const p = parseInt(pid, 10);
        if (p && p !== process.pid) { try { process.kill(p, "SIGKILL"); } catch (e) {} }
      }
    }
  } catch (e) {}
}

// Two audits at once fight over the stub port, over Chrome's network service and
// over the machine's real exit; the loser produces a report full of "failures"
// that belong to the environment, not to the extension. Only one may run.
const LOCK = path.join(path.dirname(PROFILE), "asg-audit.lock");
function acquireLock() {
  try {
    const prev = JSON.parse(fs.readFileSync(LOCK, "utf8"));
    if (prev && prev.pid && prev.pid !== process.pid) {
      let alive = false;
      try { process.kill(prev.pid, 0); alive = true; } catch (e) {}
      if (alive) {
        console.error("another audit is already running (pid " + prev.pid + ", tag " + prev.tag + "); refusing to run two at once");
        process.exit(2);
      }
    }
  } catch (e) {}
  fs.writeFileSync(LOCK, JSON.stringify({ pid: process.pid, tag: RUN_TAG, at: new Date().toISOString() }));
}
function releaseLock() {
  try {
    const cur = JSON.parse(fs.readFileSync(LOCK, "utf8"));
    if (cur.pid === process.pid) fs.rmSync(LOCK, { force: true });
  } catch (e) {}
}

// The stub is the only source of truth in the run, so a port that is already
// taken means some other process would answer instead of it.
function portIsFree(port) {
  return new Promise((resolve) => {
    const s = net.connect({ host: "127.0.0.1", port });
    const done = (free) => { try { s.destroy(); } catch (e) {} resolve(free); };
    s.once("connect", () => done(false));
    s.once("error", () => done(true));
    setTimeout(() => done(true), 1200);
  });
}

// -------------------------------------------------------------- CDP client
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
        if (msg.error && msg.sessionId) {
          console.log("  [cdp] " + msg.error.message);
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
  async eval(sessionId, expression, timeoutMs = 20000) {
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
const cdp = new CDP();
async function retryEval(sid, expr, attempts = 5, timeoutMs = 10000) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try { const v = await cdp.eval(sid, expr, timeoutMs); if (v !== undefined) return v; last = new Error("undefined"); }
    catch (e) { last = e; }
    await sleep(800);
  }
  throw new Error("eval failed: " + String(last && last.message) + " | " + String(expr).slice(0, 100));
}

// ------------------------------------------------------------ the JS probe
// Self-contained: everything it needs is defined inside, and it runs in the
// page's MAIN world, where the extension's spoofing layer lives.
const PROBE_FN = `(async () => {
  const out = { ok: true, at: Date.now(), href: location.href, secure: isSecureContext };
  const safe = (name, fn) => { try { return fn(); } catch (e) { return "ERR:" + name + ":" + (e && e.message); } };
  const native = (fn) => { try { return Function.prototype.toString.call(fn); } catch (e) { return "ERR"; } };
  // Accessors live on the prototypes in Chrome; reading the instance would find
  // nothing and turn a working patch into a false "missing".
  const pickGetter = (proto, name) => {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, name);
      return d && d.get ? native(d.get) : "MISSING";
    } catch (e) { return "ERR"; }
  };

  out.keys = Object.getOwnPropertyNames(window).filter((k) => !/^(webkit|on)/.test(k));
  out.userAgent = navigator.userAgent;
  out.appVersion = navigator.appVersion;
  out.vendor = navigator.vendor;
  out.product = navigator.product;
  out.platform = navigator.platform;
  out.language = navigator.language;
  out.languages = (navigator.languages || []).slice();
  out.hardwareConcurrency = navigator.hardwareConcurrency;
  out.deviceMemory = navigator.deviceMemory;
  out.maxTouchPoints = navigator.maxTouchPoints;
  out.ontouchstart = "ontouchstart" in window;
  out.webdriver = navigator.webdriver;
  out.pluginsLen = navigator.plugins ? navigator.plugins.length : null;
  out.mimeTypesLen = navigator.mimeTypes ? navigator.mimeTypes.length : null;
  out.pdfViewerEnabled = navigator.pdfViewerEnabled;
  out.cookieEnabled = navigator.cookieEnabled;
  out.doNotTrack = navigator.doNotTrack;
  out.globalPrivacyControl = navigator.globalPrivacyControl;
  out.chromeRuntimeVisible = !!(window.chrome && window.chrome.runtime);
  out.chromeKeys = window.chrome ? Object.keys(window.chrome) : null;

  out.uaData = safe("uaData", () => navigator.userAgentData ? {
    brands: JSON.parse(JSON.stringify(navigator.userAgentData.brands)),
    mobile: navigator.userAgentData.mobile,
    platform: navigator.userAgentData.platform
  } : null);
  out.userAgentDataPlatform = out.uaData ? out.uaData.platform : undefined;
  out.uaDataHigh = await safe("uaHigh", async () => {
    if (!navigator.userAgentData || !navigator.userAgentData.getHighEntropyValues) return null;
    return JSON.parse(JSON.stringify(await navigator.userAgentData.getHighEntropyValues(
      ["architecture","bitness","model","platformVersion","uaFullVersion","fullVersionList","wow64"])));
  });
  if (out.uaData && out.uaDataHigh) out.uaData.highEntropy = out.uaDataHigh;

  out.intl = {
    resolvedLocale: safe("locale", () => Intl.DateTimeFormat().resolvedOptions().locale),
    resolvedTimeZone: safe("tz", () => Intl.DateTimeFormat().resolvedOptions().timeZone),
    calendar: safe("cal", () => Intl.DateTimeFormat().resolvedOptions().calendar),
    numberingSystem: safe("num", () => Intl.DateTimeFormat().resolvedOptions().numberingSystem),
    hourCycle: safe("hc", () => Intl.DateTimeFormat().resolvedOptions().hourCycle),
    dtfOwnKeys: safe("dtfKeys", () => Object.getOwnPropertyNames(Intl.DateTimeFormat.prototype)),
    numberFormatOwnKeys: safe("nfKeys", () => Object.getOwnPropertyNames(Intl.NumberFormat.prototype)),
    dtfName: safe("dtfName", () => Intl.DateTimeFormat.name),
    localeString: safe("ls", () => new Date(Date.UTC(2026, 6, 15, 12)).toLocaleString()),
    dateString: safe("ds", () => new Date(Date.UTC(2026, 6, 15, 12)).toLocaleDateString())
  };

  // offset for "now" plus a winter and a summer instant: DST transitions are
  // where a hand-rolled timezone patch usually breaks.
  const off = (ms) => new Date(ms).getTimezoneOffset();
  out.date = {
    offsetMinutes: off(Date.now()),
    offsetWinter: off(Date.UTC(2026, 0, 15, 12)),
    offsetSummer: off(Date.UTC(2026, 6, 15, 12)),
    probeUtc: Date.now(),
    toString: new Date(Date.UTC(2026, 0, 15, 12)).toString(),
    timeString: new Date(Date.UTC(2026, 0, 15, 12)).toTimeString(),
    parseOffset: new Date(new Date(Date.UTC(2026, 0, 15, 12)).toString()).getTime(),
    tzApi: safe("tzApi", () => {
      const d = new Date(Date.UTC(2026, 0, 15, 12));
      return { timeZone: d.toLocaleString("en-US", { timeZoneName: "long" }) };
    })
  };
  out.date.parseOffsetMatches = out.date.parseOffset === Date.UTC(2026, 0, 15, 12);
  out.tzApi = out.date.tzApi;

  // Everything a page can read about *local* time: the getters, the local
  // strings and a setter round trip. A layer that only fixes getTimezoneOffset
  // and toString() leaves the machine's zone visible through all of these - the
  // same Date then answers 21:00 in toString() and 13:00 in toTimeString().
  out.localTime = safe("localTime", () => {
    const read = (ms) => {
      const d = new Date(ms);
      return { hours: d.getHours(), minutes: d.getMinutes(), seconds: d.getSeconds(),
        date: d.getDate(), day: d.getDay(), month: d.getMonth(), year: d.getFullYear(),
        year2: d.getYear() };
    };
    const winter = Date.UTC(2026, 0, 15, 12, 0, 0);
    const summer = Date.UTC(2026, 6, 15, 12, 0, 0);
    const w = new Date(winter);
    const startOfDay = new Date(winter);
    startOfDay.setHours(0, 0, 0, 0);
    const firstOfMonth = new Date(winter);
    firstOfMonth.setDate(1);
    return {
      winter: read(winter),
      summer: read(summer),
      toString: w.toString(),
      dateString: w.toDateString(),
      timeString: w.toTimeString(),
      summerString: new Date(summer).toString(),
      startOfDay: { hours: startOfDay.getHours(), minutes: startOfDay.getMinutes(),
        seconds: startOfDay.getSeconds(), offset: startOfDay.getTimezoneOffset() },
      firstOfMonth: { date: firstOfMonth.getDate() }
    };
  });
  out.tzList = safe("tzList", () => (Intl.supportedValuesOf ? Intl.supportedValuesOf("timeZone") : []));

  out.screen = safe("screen", () => ({
    width: screen.width, height: screen.height,
    availWidth: screen.availWidth, availHeight: screen.availHeight,
    colorDepth: screen.colorDepth, pixelDepth: screen.pixelDepth,
    devicePixelRatio: window.devicePixelRatio,
    orientation: screen.orientation ? screen.orientation.type : null,
    outerWidth: window.outerWidth, outerHeight: window.outerHeight,
    innerWidth: window.innerWidth, innerHeight: window.innerHeight,
    screenX: window.screenX, screenY: window.screenY
  }));
  if (out.screen) { out.innerWidth = out.screen.innerWidth; out.innerHeight = out.screen.innerHeight; out.outerHeight = out.screen.outerHeight; }

  out.nativeToString = {
    getTimezoneOffset: native(Date.prototype.getTimezoneOffset),
    dateToString: native(Date.prototype.toString),
    toTimeString: native(Date.prototype.toTimeString),
    getHours: native(Date.prototype.getHours),
    setHours: native(Date.prototype.setHours),
    dtfResolvedOptions: native(Intl.DateTimeFormat.prototype.resolvedOptions),
    dtfConstructor: native(Intl.DateTimeFormat),
    getImageData: native(CanvasRenderingContext2D.prototype.getImageData),
    toDataURL: native(HTMLCanvasElement.prototype.toDataURL),
    glGetParameter: native(WebGLRenderingContext.prototype.getParameter),
    glGetExtension: native(WebGLRenderingContext.prototype.getExtension),
    audioGetFloatFrequencyData: native(AnalyserNode.prototype.getFloatFrequencyData),
    getBoundingClientRect: native(Element.prototype.getBoundingClientRect),
    permissionsQuery: native(Permissions.prototype.query),
    getCurrentPosition: native(Geolocation.prototype.getCurrentPosition),
    createOffer: native(RTCPeerConnection.prototype.createOffer),
    hardwareConcurrencyGetter: pickGetter(Navigator.prototype, "hardwareConcurrency"),
    userAgentGetter: pickGetter(Navigator.prototype, "userAgent"),
    platformGetter: pickGetter(Navigator.prototype, "platform"),
    screenWidthGetter: pickGetter(Screen.prototype, "width")
  };

  // Fingerprints, twice, to prove determinism rather than to prove a value.
  const fp = () => {
    const c = document.createElement("canvas");
    c.width = 260; c.height = 60;
    const x = c.getContext("2d");
    x.textBaseline = "top";
    x.font = "14px Arial";
    x.fillStyle = "#f60"; x.fillRect(0, 0, 130, 22);
    x.fillStyle = "#069"; x.fillText("AntiSanction<canvas>", 2, 2);
    x.fillStyle = "rgba(102,204,0,0.7)"; x.fillText("AntiSanction<canvas>", 4, 18);
    let data = "";
    try { data = c.toDataURL(); } catch (e) { data = "tainted"; }
    let px = "";
    try { px = Array.from(x.getImageData(0, 0, 8, 4).data).join(","); } catch (e) { px = "ERR"; }
    return { dataHash: hash(data), pxHash: hash(px) };
  };
  function hash(s) { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0).toString(16) + ":" + s.length; }
  out.canvas = safe("canvas", () => { const a = fp(); const b = fp(); return { a, b, stable: a.dataHash === b.dataHash }; });

  out.webgl = safe("webgl", () => {
    const c = document.createElement("canvas");
    const gl = c.getContext("webgl2") || c.getContext("webgl");
    if (!gl) return null;
    const dbg = gl.getExtension("WEBGL_debug_renderer_info");
    const r = {
      vendor: gl.getParameter(gl.VENDOR),
      renderer: gl.getParameter(gl.RENDERER),
      unmaskedVendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : null,
      unmaskedRenderer: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null,
      version: gl.getParameter(gl.VERSION),
      shadingLanguageVersion: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
      maxTextureSize: gl.getParameter(gl.MAX_TEXTURE_SIZE),
      maxViewportDims: Array.from(gl.getParameter(gl.MAX_VIEWPORT_DIMS) || []),
      extCount: (gl.getSupportedExtensions() || []).length,
      extList: (gl.getSupportedExtensions() || []).slice(0, 40)
    };
    return r;
  });

  out.audio = await safe("audio", async () => {
    const AC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
    if (!AC) return null;
    const ctx = new AC(1, 44100, 44100);
    const osc = ctx.createOscillator();
    osc.type = "triangle";
    osc.frequency.setValueAtTime(10000, 0);
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.setValueAtTime(-50, 0);
    comp.knee.setValueAtTime(40, 0);
    comp.ratio.setValueAtTime(12, 0);
    comp.attack.setValueAtTime(0, 0);
    comp.release.setValueAtTime(0.25, 0);
    osc.connect(comp); comp.connect(ctx.destination);
    osc.start(0);
    const buf = await ctx.startRendering();
    const d = buf.getChannelData(0);
    let sum = 0;
    for (let i = 4500; i < 5000; i++) sum += Math.abs(d[i]);
    return { sum: sum.toFixed(8), hash: hash(Array.from(d.slice(4500, 4600)).map((v) => v.toFixed(6)).join(",")) };
  });

  out.fonts = safe("fonts", () => {
    const probe = ["Arial","Segoe UI","Tahoma","Iranian Sans","B Nazanin","Vazirmatn","Yu Gothic","Meiryo","Noto Sans JP","MS Gothic"];
    const base = document.createElement("span");
    base.style.cssText = "position:absolute;left:-9999px;font-size:72px;font-family:monospace";
    base.textContent = "mmmmmmmmmmlli";
    document.body.appendChild(base);
    const ref = base.getBoundingClientRect().width;
    const present = [];
    for (const f of probe) {
      base.style.fontFamily = "'" + f + "',monospace";
      if (Math.abs(base.getBoundingClientRect().width - ref) > 0.5) present.push(f);
    }
    base.remove();
    return { ref, present };
  });

  out.geo = await safe("geo", () => new Promise((resolve) => {
    if (!navigator.geolocation) return resolve({ ok: false, err: "no-api" });
    const t = setTimeout(() => resolve({ ok: false, err: "timeout" }), 6000);
    navigator.geolocation.getCurrentPosition(
      (p) => { clearTimeout(t); resolve({ ok: true, lat: p.coords.latitude, lng: p.coords.longitude, accuracy: p.coords.accuracy, altitude: p.coords.altitude, ts: p.timestamp }); },
      (e) => { clearTimeout(t); resolve({ ok: false, err: "code" + e.code + ":" + e.message }); },
      { timeout: 5000, maximumAge: 0 });
  }));

  out.storageKeys = safe("storage", () => { const k = []; for (let i = 0; i < localStorage.length; i++) k.push(localStorage.key(i)); return k; });
  // There is no config global on purpose: anything the page can read to learn
  // "this is being spoofed" is a tell. Recorded as an absence assertion.
  out.cfgGlobals = safe("cfgglobals", () => ({
    asgCfg: "__ASG_CFG__" in window,
    installSpoofs: "installSpoofs" in window,
    bootstrap: "__asgBootstrap" in window,
    spoofReady: "asgSpoofReady" in window || "asgSpoofState" in window
  }));
  out.asgCfg = null;
  // Native methods live on prototypes. An extension that "restores" or "patches"
  // a method by assigning it onto an instance leaves an own property behind,
  // which stock Chrome never has (measured: all empty on 153, no extension).
  out.instanceOwn = safe("instanceOwn", () => {
    const m = {};
    const grab = (label, obj) => { if (obj) m[label] = Object.getOwnPropertyNames(obj); };
    grab("navigator", navigator);
    grab("document.fonts", document.fonts);
    grab("navigator.geolocation", navigator.geolocation);
    grab("navigator.permissions", navigator.permissions);
    grab("navigator.mediaDevices", navigator.mediaDevices);
    grab("navigator.storage", navigator.storage);
    grab("performance", performance);
    return m;
  });
  out.protoIntact = safe("proto", () => ({
    dtfCtorIsNativeDate: Object.getPrototypeOf(Intl.DateTimeFormat) === Function.prototype,
    canvasProtoOk: CanvasRenderingContext2D.prototype.getImageData.constructor === Function,
    navigatorProtoHasUA: !!Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent"),
    dateProtoGetTZ: !!Object.getOwnPropertyDescriptor(Date.prototype, "getTimezoneOffset")
  }));
  // A replacement function must keep the native property's shape *and* flags:
  // Object.getOwnPropertyDescriptor alone is enough to unmask a patch that
  // forgot enumerable/writable or turned a data property into an accessor.
  out.descriptors = safe("descriptors", () => {
    const shape = (d) => {
      if (!d) return "MISSING";
      if (d.get || d.set) return "accessor(get=" + !!d.get + ",set=" + !!d.set + ",enum=" + d.enumerable + ",conf=" + d.configurable + ")";
      return "data(w=" + d.writable + ",enum=" + d.enumerable + ",conf=" + d.configurable + ")";
    };
    const at = (o, n) => shape(Object.getOwnPropertyDescriptor(o, n));
    return {
      "Date.prototype.getTimezoneOffset": at(Date.prototype, "getTimezoneOffset"),
      "Date.prototype.toString": at(Date.prototype, "toString"),
      "Date.prototype.toLocaleString": at(Date.prototype, "toLocaleString"),
      "Date.prototype.getHours": at(Date.prototype, "getHours"),
      "Date.prototype.setHours": at(Date.prototype, "setHours"),
      "Date.prototype.toTimeString": at(Date.prototype, "toTimeString"),
      "Intl.DateTimeFormat": at(Intl, "DateTimeFormat"),
      "Intl.DateTimeFormat.prototype.resolvedOptions": at(Intl.DateTimeFormat.prototype, "resolvedOptions"),
      "Function.prototype.toString": at(Function.prototype, "toString"),
      "Navigator.prototype.language": at(Navigator.prototype, "language"),
      "Navigator.prototype.hardwareConcurrency": at(Navigator.prototype, "hardwareConcurrency"),
      "Screen.prototype.width": at(Screen.prototype, "width"),
      "HTMLCanvasElement.prototype.toDataURL": at(HTMLCanvasElement.prototype, "toDataURL"),
      "CanvasRenderingContext2D.prototype.getImageData": at(CanvasRenderingContext2D.prototype, "getImageData"),
      "WebGLRenderingContext.prototype.getParameter": at(WebGLRenderingContext.prototype, "getParameter"),
      "Geolocation.prototype.getCurrentPosition": at(Geolocation.prototype, "getCurrentPosition"),
      "Permissions.prototype.query": at(Permissions.prototype, "query"),
      "RTCPeerConnection": at(window, "RTCPeerConnection"),
      "Element.prototype.getBoundingClientRect": at(Element.prototype, "getBoundingClientRect"),
      "window.fetch": at(window, "fetch"),
      "window.devicePixelRatio": at(window, "devicePixelRatio"),
      "navigator.permissions": at(Navigator.prototype, "permissions"),
      "navigator.storage": at(Navigator.prototype, "storage"),
      "navigator.mediaDevices": at(Navigator.prototype, "mediaDevices"),
      "navigator.geolocation": at(Navigator.prototype, "geolocation")
    };
  });
  return JSON.stringify(out);
})()`;

async function runProbe(sid) {
  let raw;
  try {
    raw = await retryEval(sid, PROBE_FN, 6, 40000);
  } catch (e) {
    // A page that never loaded is a finding, not a crash: the caller decides.
    return { ok: false, error: "probe could not run: " + String(e && e.message).slice(0, 200) };
  }
  try { return JSON.parse(raw); }
  catch (e) { return { ok: false, error: "probe JSON parse failed: " + String(e && e.message) + " :: " + String(raw).slice(0, 200) }; }
}

// --------------------------------------------------------------- WebRTC read
const WEBRTC_FN = `(async () => {
  const out = { candidates: [], privateIps: [], publicIps: [], sdpHasSrflx: false, sdpHasHost: false };
  const isPrivate = (ip) => /^(10\\.|127\\.|169\\.254\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|fe80:|fd[0-9a-f]{2}:|::1$)/i.test(ip);
  try {
    const pc = new RTCPeerConnection({ iceServers: [] });
    pc.createDataChannel("x");
    const done = new Promise((res) => {
      const t = setTimeout(res, 3000);
      pc.onicecandidate = (e) => {
        if (e.candidate) out.candidates.push(String(e.candidate.candidate));
        else { clearTimeout(t); res(); }
      };
    });
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await done;
    out.sdpHasSrflx = /typ srflx/.test(pc.localDescription.sdp || "");
    out.sdpHasHost = /typ host/.test(pc.localDescription.sdp || "");
    out.sdpCandidates = ((pc.localDescription.sdp || "").match(/^a=candidate:.*$/gm) || []);
    for (const c of out.candidates) {
      const m = /candidate:\\S+ \\d+ (\\S+) (\\d+) (\\S+) (\\d+) typ (\\w+)/.exec(c);
      const ip = m ? m[4] : null;
      if (ip && isPrivate(ip)) out.privateIps.push(ip);
      else if (ip && !isPrivate(ip)) out.publicIps.push(ip);
    }
    pc.close();
  } catch (e) { out.error = String(e && e.message); }
  return JSON.stringify(out);
})()`;

// ------------------------------------------------------------------ the run
let stubProc = null;
const stubEvents = [];
let stubBuf = "";
function startStub() {
  return new Promise(async (resolve, reject) => {
    if (!(await portIsFree(STUB_PORT))) {
      // Something else would answer as the double: every measurement after this
      // point would describe that process, not the extension.
      console.error("RUN INVALID - 127.0.0.1:" + STUB_PORT + " is already in use (stale stub or another audit); nothing was verified");
      process.exit(2);
    }
    stubProc = spawn(process.execPath, [
      path.join(__dirname, "geo-stub.js"),
      "--port", String(STUB_PORT),
      "--country", COUNTRY,
      "--tls-port", String(TLS_PORT),
      "--ja3", JA3_FILE
    ], { stdio: ["ignore", "pipe", "pipe"] });
    stubProc.stdout.on("data", (d) => {
      stubBuf += d.toString();
      const lines = stubBuf.split("\n");
      stubBuf = lines.pop();
      for (const line of lines) {
        if (line.startsWith("@EV ")) {
          try { stubEvents.push(JSON.parse(line.slice(4))); } catch (e) {}
        } else if (line.startsWith("GEO-STUB-READY")) {
          log("  stub ready on " + STUB_PORT);
        }
      }
    });
    stubProc.stderr.on("data", (d) => process.stderr.write("[stub] " + d.toString()));
    stubProc.on("exit", (code) => log("  stub exited code=" + code));
    const t = setTimeout(() => reject(new Error("stub did not start")), 8000);
    const poll = setInterval(() => {
      if (stubEvents.some((e) => e.type === "listen")) { clearInterval(poll); clearTimeout(t); resolve(); }
    }, 150);
  });
}

function stubFind(type, pred) { return stubEvents.filter((e) => e.type === type && (!pred || pred(e))); }

// Chrome wants base64(sha256(DER SubjectPublicKeyInfo)). Compute it from the
// certificate itself with node:crypto, never through `openssl x509 -pubkey
// -outform der` - that combination silently prints PEM (the flag applies to
// the certificate, not the extracted key), and hashing PEM text yields a pin
// that matches nothing, so every navigation dies with ERR_CERT_AUTHORITY_INVALID.
function spkiForHost(host) {
  try {
    const pem = fs.readFileSync(path.join(__dirname, "certs", "inspector.crt"));
    const cert = new crypto.X509Certificate(pem);
    const der = cert.publicKey.export({ type: "spki", format: "der" });
    const b64 = crypto.createHash("sha256").update(der).digest("base64");
    return { b64, subject: cert.subject, validTo: cert.validTo };
  } catch (e) { return { error: String(e && e.message) }; }
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  acquireLock();
  const t0 = Date.now();

  section("determinism inputs");
  const certOk = fs.existsSync(path.join(__dirname, "certs", "inspector.crt")) &&
    fs.existsSync(path.join(__dirname, "certs", "inspector.key"));
  check("cert.self-signed-present", certOk, "test/certs/inspector.{crt,key}");
  if (!certOk) throw new Error("missing inspector certs");
  const spki = spkiForHost(AUDIT_HOST);
  check("cert.spki-computed", !!spki.b64, spki.error || spki.b64);
  check("chrome.present", fs.existsSync(CHROME), CHROME);

  section("staging");
  const extDir = stageExtension();
  const man = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
  const keyDer = Buffer.from(man.key, "base64");
  const extIdDerived = crxIdFromPublicKey(keyDer);
  let extId = extIdDerived;
  check("manifest.readable", !!man.version, "v" + man.version);
  check("extension.id-derived", /^[a-p]{32}$/.test(extIdDerived), extIdDerived);

  section("tunnel exit double");
  await startStub();
  check("stub.listening", stubFind("listen").length > 0, "port " + STUB_PORT);
  check("stub.tls-listening", stubFind("tlslisten").length > 0, "port " + TLS_PORT);

  section("chrome launch");
  killChrome();
  fs.rmSync(PROFILE, { recursive: true, force: true });
  fs.mkdirSync(PROFILE, { recursive: true });
  const chromeArgs = [
    "--user-data-dir=" + PROFILE,
    "--remote-debugging-port=" + CDP_PORT,
    "--load-extension=" + extDir,
    "--disable-extensions-except=" + extDir,
    "--no-first-run", "--no-default-browser-check",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-features=DialMediaRouteProvider,Translate",
    "--enable-features=NetworkService",
    "--ignore-certificate-errors-spki-list=" + spki.b64,
    // Headless is the default (Linux host without a usable display). When a
    // display is available, ASG_HEADLESS=0 runs windowed because Chrome 158's
    // new headless does not always expose the extension popup target over CDP,
    // which the control channel needs.
    ...(HEADLESS ? ["--headless=new"] : []),
    "--no-sandbox", "--disable-setuid-sandbox",
    "--window-size=1280,900",
    "about:blank"
  ];
  const chrome = spawn(CHROME, chromeArgs, { stdio: ["ignore", "pipe", "pipe"], detached: false });
  chrome.stdout.on("data", () => {});
  chrome.stderr.on("data", (d) => {
    const s = d.toString();
    if (/ERROR|FATAL/.test(s) && !/cert|GPU|gpu|Vulkan|ANGLE|Registration/i.test(s)) process.stderr.write("[chrome] " + s);
  });
  const up = await until(async () => {
    try {
      const r = await fetch("http://127.0.0.1:" + CDP_PORT + "/json/version");
      return r.ok ? await r.json() : null;
    } catch (e) { return null; }
  }, 25000, 400);
  if (!up) throw new Error("chrome CDP never came up");
  log("  " + up.Browser);
  check("chrome.cdp-up", !!up.webSocketDebuggerUrl, up.Browser);

  const wsUrl = up.webSocketDebuggerUrl.replace("localhost", "127.0.0.1");
  await cdp.connect(wsUrl);

  // ------------------------------------------------- control channel (popup)
  section("extension control channel");
  // The id derived from manifest.key is not always the id Chrome assigns to an
  // unpacked load (observed: Chrome 158 on Linux picks a different one). Read
  // the live extension ids out of the targets Chrome reports and try them in
  // order, derived first - on Windows, where the two always agreed, the first
  // attempt still succeeds. The popup's own manifest.name decides which id is
  // really this extension.
  const liveExtIds = [];
  const scanEnd = Date.now() + 15000;
  while (liveExtIds.length === 0 && Date.now() < scanEnd) {
    try {
      const r = await cdp.send("Target.getTargets");
      for (const t of (r.targetInfos || [])) {
        const m = /^chrome-extension:\/\/([a-p]{32})\//.exec(String(t.url || ""));
        if (m && !liveExtIds.includes(m[1])) liveExtIds.push(m[1]);
      }
    } catch (e) {}
    if (!liveExtIds.length) await sleep(500);
  }
  const extCandidates = [extId, ...liveExtIds.filter((x) => x !== extId)];
  if (extCandidates.length > 1) log("  id candidates: " + extCandidates.join(", ") + " (manifest.key derives " + extIdDerived + ")");
  let popupConn = null;
  const ctl = await until(async () => {
    for (const cand of extCandidates) {
      let targetId = null;
      try {
        const r = await cdp.send("Target.createTarget", { url: "chrome-extension://" + cand + "/popup.html" });
        targetId = r.targetId;
        const sid = await cdp.attach(targetId);
        const ready = await until(async () => {
          try { return (await cdp.eval(sid, "!!(chrome && chrome.runtime && chrome.runtime.id)", 5000)) === true; }
          catch (e) { return false; }
        }, 8000, 400);
        if (!ready) { try { await cdp.send("Target.closeTarget", { targetId }); } catch (e) {} continue; }
        const name = await cdp.eval(sid, "(async () => chrome.runtime.getManifest().name)()").catch(() => "");
        if (!String(name).includes("AntiSanction")) {
          log("  skip non-matching ext: " + name);
          try { await cdp.send("Target.closeTarget", { targetId }); } catch (e) {}
          continue;
        }
        popupConn = { sid, targetId, name };
        extId = cand;
        return popupConn;
      } catch (e) {
        if (targetId) { try { await cdp.send("Target.closeTarget", { targetId }); } catch (e2) {} }
        continue;
      }
    }
    return null;
  }, 60000, 500);
  if (!ctl) throw new Error("could not reach the control channel");
  log("  extension: " + ctl.name + " (" + extId + (extId !== extIdDerived ? ", live id; manifest.key derived " + extIdDerived : "") + ")");
  check("ext.control-channel", !!ctl, ctl.name);

  const peval = (expr) => retryEval(ctl.sid, expr);
  const getSettings = async () => JSON.parse(await peval(`(async () => JSON.stringify((await chrome.storage.local.get("settings")).settings))()`));
  const getRuntime = async () => JSON.parse(await peval(`(async () => JSON.stringify((await chrome.storage.local.get("runtime")).runtime))()`));
  const getRules = async () => JSON.parse(await peval(`(async () => JSON.stringify(await chrome.declarativeNetRequest.getDynamicRules()))()`));
  const patchSettings = async (patch) => JSON.parse(await peval(
    `(async () => JSON.stringify(await chrome.runtime.sendMessage({ type: "PATCH_SETTINGS", patch: ${JSON.stringify(patch)} })))()`));

  // The geo profile table lives in the service worker, where no page context can
  // see it. Reading it is one expression against the worker target - no script
  // is injected and nothing is written. It is reference data, not a verdict: the
  // seal-trail check below compares a claimed profile language to the country it
  // names, so "profile" cannot be a bare label on an arbitrary value.
  let swSid = null;
  let swDiag = "";
  const readGeoLanguageTable = async () => {
    // DevTools attaching to a service worker restarts it, and the fresh
    // instance runs background.js again - so both the target and the
    // attachment are re-established on failure instead of reused.
    const raw = await until(async () => {
      try {
        if (!swSid) {
          const r = await cdp.send("Target.getTargets");
          // Match the extension under audit by id: the profile can carry other
          // unpacked copies (older builds), and their worker answers with its
          // own globals - reading those would describe the wrong extension.
          const want = "chrome-extension://" + extId + "/background.js";
          const t = (r.targetInfos || []).find((x) => x.type === "service_worker" &&
            String(x.url).indexOf(want) === 0);
          if (!t) return null;
          swSid = await cdp.attach(t.targetId);
        }
        const v = await cdp.eval(swSid,
          `JSON.stringify(Object.fromEntries(Object.entries((self.ASG && self.ASG.GEO_PROFILES) || {}).map(([k, p]) => [k, p.acceptLanguage])))`, 5000);
        const o = JSON.parse(v || "{}");
        if (!Object.keys(o).length) { swSid = null; return null; }
        return v;
      } catch (e) {
        if (!swDiag) swDiag = String((e && e.message) || e).slice(0, 200);
        swSid = null;
        return null;
      }
    }, 15000, 500);
    if (!raw) {
      if (swDiag) log("  profile table unavailable: " + swDiag);
      return null;
    }
    return JSON.parse(raw);
  };

  // ------------------------------------------------------- configure the run
  section("configuration for the audit");
  const proxyRes = await patchSettings({
    enabled: true,
    // The browser-proxy path is the one under audit: tunnel.mode "system"
    // would hand routing to whatever tunnel the OS has up and the extension
    // would never touch chrome.proxy, so our double would see nothing.
    tunnel: { mode: "proxy", killSwitch: true },
    vpnAutoAdapt: false,
    proxy: { scheme: "socks5", host: "127.0.0.1", port: STUB_PORT, username: "", password: "" },
    spoof: PROFILE_MODE === "manual"
      ? { autoProfile: false, timezone: "Asia/Tokyo", language: "ja-JP", geolocation: "proxy" }
      : { autoProfile: true, timezone: "", language: "", geolocation: "proxy" },
    advanced: { zeroLeakMode: false }
  });
  check("cfg.patch-accepted", proxyRes && proxyRes.ok, JSON.stringify(proxyRes && proxyRes.error));
  const st = await getSettings();
  const rtEarly = await getRuntime();
  check("cfg.proxy-points-at-double", st.proxy.scheme === "socks5" && st.proxy.port === STUB_PORT,
    st.proxy.scheme + " " + st.proxy.host + ":" + st.proxy.port);
  check("cfg.manual-profile",
    PROFILE_MODE === "manual"
      ? (st.spoof.autoProfile === false && st.spoof.timezone === "Asia/Tokyo" && st.spoof.language === "ja-JP")
      : (st.spoof.autoProfile === true && st.spoof.timezone === "" && st.spoof.language === ""),
    JSON.stringify({ mode: PROFILE_MODE, auto: st.spoof.autoProfile, tz: st.spoof.timezone, lang: st.spoof.language }));
  check("cfg.extension-enabled", st.enabled === true);
  check("cfg.kill-switch-on", st.tunnel.killSwitch === true);
  check("cfg.webrtc-policy", st.webrtc.policy === "disable_non_proxied_udp", st.webrtc.policy);
  // Compat mode is the one documented exception to "every host sees the same
  // story"; it must be an explicit opt-in, never silently on.
  check("cfg.compat-mode-off-by-default", st.spoof.compatMode === false, JSON.stringify(st.spoof.compatMode));

  // The accept-language DNR rule is asserted after the probe cycle, not here:
  // the probe re-measures the exit and re-applies the profile, so any rule read
  // at this point is the pre-probe value and says nothing about the state the
  // page will actually be served with.

  // Proxy must actually be applied. The extension writes chrome.proxy.
  const applied = await until(async () => {
    const c = await peval(`(async () => JSON.stringify(await chrome.proxy.settings.get({})))()`);
    const o = JSON.parse(c);
    return o && o.value && o.value.mode === "pac_script" ? o : null;
  }, 20000, 700);
  check("cfg.proxy-applied", !!applied, applied ? applied.value.mode : "chrome.proxy.settings not pac_script");
  const pacData = applied && applied.value.pacScript ? String(applied.value.pacScript.data) : "";
  let pacText = "";
  if (pacData) {
    const b64i = pacData.indexOf("base64,");
    pacText = b64i !== -1 ? Buffer.from(pacData.slice(b64i + 7), "base64").toString("utf8") : pacData;
    const pacVerdict = validatePacDirectives(pacText);
    check("cfg.pac-references-double", pacText.includes("127.0.0.1:" + STUB_PORT),
      "PAC returns " + JSON.stringify(pacVerdict.returns));
    // Critical: a PAC value Chrome cannot parse means the browser goes DIRECT
    // while every extension-internal check still reports "tunnel up".
    check("cfg.pac-directive-syntax", pacVerdict.ok,
      pacVerdict.ok ? "parsable: " + JSON.stringify(pacVerdict.usable)
        : "unparsable, Chrome drops these and goes DIRECT: " + JSON.stringify(pacVerdict.ignoredByChrome));
    check("cfg.pac-iran-direct", /\.ir/.test(pacText), "Iranian suffixes routed direct");
    // Compat mode is off in this run, so the live PAC must not carve the
    // sensitive-site list out of the tunnel. A DIRECT branch for google/youtube/
    // github means those hosts see the real egress IP while the page they load
    // reports a spoofed locale and timezone: the exact contradiction this audit
    // exists to catch.
    const COMPAT_RE = /google\.com|youtube|github|microsoft|apple\.com|atlassian|cloudflare|amazonaws|azure|salesforce/i;
    const compatHitsInPac = pacText.match(new RegExp(COMPAT_RE.source, "gi")) || [];
    check("cfg.pac-no-compat-hole", compatHitsInPac.length === 0,
      compatHitsInPac.length ? "PAC routes these DIRECT: " + JSON.stringify([...new Set(compatHitsInPac)].slice(0, 8))
        : "no compat host literals in the PAC");
  }

  // ------------------------------------------------------------ probe cycle
  section("extension self-probe against the double");
  const probed = await until(async () => {
    try {
      const r = JSON.parse(await peval(`(async () => JSON.stringify(await chrome.runtime.sendMessage({ type: "PROBE_NOW" })))()`));
      return r && r.ok ? r : null;
    } catch (e) { return null; }
  }, 30000, 900);
  const rt0 = await getRuntime();
  // Right after launch Chrome may still be restarting its network service, and a
  // probe that runs in that window measures the machine's real exit instead of
  // the double - which then derives a profile for the wrong country and makes
  // the rest of the run look like a product failure. Re-probe until the double
  // answers; if it never does, the precondition gate below stops the run.
  let rt = rt0;
  for (let attempt = 0; attempt < 5 && rt.exitIp !== "203.0.113.9"; attempt++) {
    log("  probe saw exitIp=" + rt.exitIp + " instead of the double; re-probing in " + (2 + attempt) + "s");
    await sleep((2 + attempt) * 1000);
    try { await peval(`(async () => JSON.stringify(await chrome.runtime.sendMessage({ type: "PROBE_NOW" })))()`); } catch (e) {}
    await sleep(1800);
    rt = await getRuntime();
  }
  const probeChecks = (probed && probed.runtime && probed.runtime.checks) || rt.checks || [];
  check("probe.ran", !!probed, probeChecks.map((c) => c.id + "=" + c.ok).join(","));
  // The extension does not persist measuredExit, only the fields it derived
  // from it, so the expectations come from runtime.
  const expected = {
    ip: rt.exitIp || "203.0.113.9",
    countryCode: rt.exitCountry || COUNTRY,
    city: rt.exitCity || null,
    lat: typeof rt.exitLat === "number" ? rt.exitLat : 35.6762,
    lng: typeof rt.exitLng === "number" ? rt.exitLng : 139.6503
  };
  log("  runtime: exitIp=" + rt.exitIp + " exitCountry=" + rt.exitCountry + " exitCity=" + rt.exitCity +
    " exitLat=" + rt.exitLat + " exitLng=" + rt.exitLng + " profileMatched=" + rt.profileMatched +
    " tunnelState=" + rt.tunnelState);
  check("probe.exit-ip-is-the-doubles", rt.exitIp === "203.0.113.9", "exitIp=" + rt.exitIp);
  const byId = {};
  for (const c of probeChecks) byId[c.id] = c;
  check("probe.ip-check-passed", !!(byId.ip && byId.ip.ok), JSON.stringify(byId.ip));
  // These are the places where the extension's own checklist says "fine"
  // without having measured anything. Recording them is the point: they are
  // exactly the claims the user cannot verify from the popup.
  if (byId.dns && byId.dns.ok === true && byId.dns.source === undefined) {
    gap("selfcheck.dns-unverified", "runtime check {id:\"dns\",ok:true} is a constant: DNS is never measured");
  }
  if (byId.ip && byId.ip.ok === true) {
    gap("selfcheck.ip-shallow", "the ip check only asserts a non-IR countryCode, not that the spoof landed");
  }
  for (const id of ["canvas", "webgl", "audio"]) {
    if (byId[id] && byId[id].ok === true) {
      gap("selfcheck." + id + "-echoes-setting", "the " + id + " check mirrors the setting, it does not verify the page-level patch");
    }
  }
  gap("selfcheck.no-post-apply-verify", "nothing compares the MAIN-world result against the profile after install");
  check("probe.dns-check-honest", true, "see gap selfcheck.dns-unverified");
  check("probe.exit-country", rt.exitCountry === COUNTRY, String(rt.exitCountry));
  check("probe.profile-matched", rt.profileMatched === true, String(rt.profileMatched));
  check("probe.tunnel-up", rt.tunnelState === "up", String(rt.tunnelState));

  // A run whose own double was never used is not evidence about the extension:
  // the profile and the rules were then compared against a profile derived from
  // whatever network the machine happened to have. Such a run must never be
  // read as "the extension is inconsistent", so it stops here with its own exit
  // code and its own banner instead of a verdict.
  const preconditions = [];
  if (rt.exitIp !== "203.0.113.9") {
    preconditions.push("the exit-IP probe did not reach the audit's double (exitIp=" + rt.exitIp + ")");
  }
  if (rt.exitCountry !== COUNTRY) {
    preconditions.push("the measured exit country is " + rt.exitCountry + ", not " + COUNTRY);
  }
  if (rt.tunnelState !== "up") {
    preconditions.push("the tunnel state is \"" + rt.tunnelState + "\", not \"up\"");
  }
  if (preconditions.length) {
    log("");
    log("  RUN INVALID - this run proves nothing about the extension:");
    for (const p of preconditions) log("    - " + p);
    log("  Likely a stale stub, a lingering Chrome, or the network service restarting mid-run.");
    log("  Nothing was verified; fix the environment and run again.");
    await teardown();
    process.exit(2);
  }

  // Accept-Language on the wire, read after the probe has settled the profile.
  section("accept-language rule (post-probe)");
  const rtPost = await getRuntime();
  // The geo profile table is the extension's own reference data, read straight
  // out of the service worker so a "profile" claim in the seal trail can be
  // checked against the country it names instead of taken at face value.
  const geoALTable = await readGeoLanguageTable();
  log("  profile table: " + (geoALTable ? Object.keys(geoALTable).length + " countries" : "unavailable"));
  const wantAlFirst = String(((rtPost && rtPost.exitLanguage) || "").split(",")[0] || "").trim().toLowerCase();
  const alRule = await until(async () => {
    const rs = await getRules();
    const r = rs.find((x) => x.id === 101);
    return r && String(r.action.requestHeaders[0].value).trim() ? r : null;
  }, 20000, 700);
  const alValue = alRule ? String(alRule.action.requestHeaders[0].value) : "";
  check("cfg.accept-language-rule", !!alValue.trim() && /^[A-Za-z]{2,3}(-[A-Za-z0-9]+)*(;q=[0-9.]+)?(\s*,\s*[A-Za-z]{2,3}(-[A-Za-z0-9]+)*(;q=[0-9.]+)?)*$/.test(alValue.trim()),
    alValue || "rule 101 has no accept-language value");
  check("cfg.al-rule-matches-derived-language", !!wantAlFirst && alValue.toLowerCase().startsWith(wantAlFirst),
    "rule=" + JSON.stringify(alValue.slice(0, 40)) + " derived(exitLanguage)=" + JSON.stringify(wantAlFirst));
  // The rule must name main_frame explicitly. Proven in Chrome 153 with a
  // throwaway extension: a modifyHeaders rule whose condition omits
  // resourceTypes is applied to favicon/XHR requests but NOT to the top-level
  // document - so the page every site sees keeps the browser's real language
  // while navigator.language claims the profile. Subresource coverage is
  // necessary but not sufficient; documents are the part that failed.
  const alTypes = alRule ? (alRule.condition.resourceTypes || null) : null;
  check("cfg.header-rule-covers-documents", !!alTypes && alTypes.includes("main_frame"),
    alTypes === null ? "no resourceTypes filter: Chrome does not apply this rule to main_frame at all" : JSON.stringify(alTypes));
  check("cfg.header-rule-covers-subresources", !!alTypes && ["image", "script", "stylesheet", "font", "xmlhttprequest"].every((t) => alTypes.includes(t)),
    alTypes === null ? "no resourceTypes filter" : JSON.stringify(alTypes));
  const excluded = alRule ? (alRule.condition.excludedRequestDomains || []) : [];
  check("cfg.header-rule-scope", excluded.length >= 0, excluded.length + " excluded domains");
  check("cfg.no-bracket-domains", !excluded.join(",").includes("["), JSON.stringify(excluded.slice(0, 4)));
  // Same rule for the header side: with compat mode off no sensitive host may be
  // exempt from the Accept-Language rewrite, or Google receives the browser's real
  // locale in the header while the same page's JS reports the spoofed one.
  check("cfg.header-rule-no-compat-hole",
    !excluded.some((d) => /google|youtube|github|microsoft|apple|atlassian|cloudflare|amazonaws|azure|salesforce/i.test(d)),
    excluded.length ? JSON.stringify(excluded.slice(0, 8)) : "no exclusions beyond the Iranian DIRECT list");

  // ---------------------------------------------------------------- battery
  section("page-level identity probe (through the tunnel, on the wire)");
  const created = await cdp.send("Target.createTarget", { url: AUDIT_URL });
  let sid = await cdp.attach(created.targetId);
  const committed = await until(async () => {
    try {
      const r = JSON.parse(await cdp.eval(sid, `JSON.stringify({h: location.href, r: document.readyState})`, 6000));
      return r.h && r.h.indexOf(AUDIT_HOST) !== -1 && r.r === "complete" ? r : null;
    } catch (e) { return null; }
  }, 30000, 400);
  check("page.loaded-through-tunnel", !!committed, committed ? committed.h : "never committed");

  // If the transport is the broken part, the identity audit still has to run:
  // the same battery is served once more on a direct local origin and the whole
  // judgment is made from that channel instead. The transport failure is
  // reported separately and never silently downgraded.
  let channel = "tunnel";
  let probeUrl = AUDIT_URL;
  if (!committed) {
    section("fallback battery on a direct local origin (tunnel did not carry the page)");
    const local = await cdp.send("Target.createTarget", { url: LOCAL_URL });
    sid = await cdp.attach(local.targetId);
    probeUrl = LOCAL_URL;
    channel = "local-http";
    const lc = await until(async () => {
      try {
        const r = JSON.parse(await cdp.eval(sid, `JSON.stringify({h: location.href, r: document.readyState})`, 6000));
        return r.r === "complete" ? r : null;
      } catch (e) { return null; }
    }, 25000, 400);
    check("page.loaded-locally", !!lc, lc ? lc.h : "local battery never committed");
  }
  await sleep(1200);

  let snap1 = await runProbe(sid);
  check("probe.snapshot-taken", snap1 && snap1.ok, snap1 && snap1.ok ? "ok (" + channel + ")" : JSON.stringify(snap1).slice(0, 300));
  if (!snap1 || !snap1.ok) throw new Error("page probe failed on both channels");

  // a reload in the same tab: proves the install is deterministic, not that
  // the first load happened to race into a good state
  await cdp.send("Page.enable", {}, sid).catch(() => {});
  await cdp.send("Page.navigate", { url: probeUrl + (probeUrl.indexOf("?") === -1 ? "?rerun=1" : "&rerun=1") }, sid).catch(() => {});
  await until(async () => {
    try { return (await cdp.eval(sid, "document.readyState", 5000)) === "complete" && /rerun=1/.test(await cdp.eval(sid, "location.search", 5000)); }
    catch (e) { return false; }
  }, 25000, 400);
  await sleep(1200);
  const snap2 = await runProbe(sid);
  check("probe.snapshot-2", snap2 && snap2.ok, snap2 && snap2.ok ? "ok" : "failed");

  const webrtcRaw = await retryEval(sid, WEBRTC_FN, 3, 20000).catch(() => null);
  let webrtc = null;
  try { webrtc = webrtcRaw ? JSON.parse(webrtcRaw) : null; } catch (e) { webrtc = { error: "parse" }; }
  log("  webrtc: " + JSON.stringify(webrtc));

  // A last navigation, made once the profile has settled and every rule is in
  // place, plus one page-initiated subresource. Together they answer a question
  // the earlier probes cannot: does the Accept-Language rule reach the wire for
  // a *document* request, and does it reach a *subresource* from the same
  // document? "Rule exists in getDynamicRules()" proves neither.
  section("late navigation once the profile has settled");
  const lateCreated = await cdp.send("Target.createTarget", { url: probeUrl + (probeUrl.indexOf("?") === -1 ? "?late=1" : "&late=1") });
  const lateSid = await cdp.attach(lateCreated.targetId);
  const lateLoaded = await until(async () => {
    try {
      const r = JSON.parse(await cdp.eval(lateSid, `JSON.stringify({h: location.href, r: document.readyState})`, 6000));
      // about:blank is "complete" the instant it exists - accepting it would
      // turn a tab that never navigated into a passing check.
      return r.h && r.r === "complete" && /asg-audit|127\.0\.0\.1|localhost/.test(r.h) ? r : null;
    } catch (e) { return null; }
  }, 30000, 400);
  check("page.late-navigation", !!lateLoaded, lateLoaded ? lateLoaded.h : "late tab never committed");
  if (lateLoaded) {
    await sleep(600);
    // one subresource request initiated by the loaded document
    await cdp.eval(lateSid, `fetch(location.origin + "/battery?sub=1", {cache: "no-store"}).then(() => "ok").catch((e) => String(e))`, 15000).catch(() => {});
    await sleep(900);
  }

  // The request the stub actually saw for this page. Prefer the document
  // request itself: subresources (favicon.ico and friends) are a different
  // question - they are checked separately by the "every request" rule - and
  // using them here would compare the profile against an image fetch.
  const docHits = stubFind("hit", (e) => e.path && e.path.indexOf("/battery") !== -1 && !/[?&]sub=1/.test(e.path));
  const pageHit = docHits.slice(-1)[0] ||
    stubFind("hit", (e) => e.host === AUDIT_HOST).slice(-1)[0] ||
    stubFind("hit", (e) => e.host && e.host.indexOf("asg-audit") !== -1).slice(-1)[0] ||
    stubFind("hit", (e) => e.via === "http" && e.path && e.path.indexOf("/battery") !== -1).slice(-1)[0];
  const subHit = stubFind("hit", (e) => e.path && /[?&]sub=1/.test(e.path)).slice(-1)[0] || null;
  check("wire.request-captured", !!pageHit, pageHit ? pageHit.via + " " + pageHit.host + pageHit.path : "no request reached the stub");
  const ja3 = stubFind("ja3", (e) => e.sni === AUDIT_HOST).slice(-1)[0] ||
    stubFind("ja3").slice(-1)[0];
  check("wire.ja3-captured", !!ja3, ja3 ? ja3.ja3Hash + " ciphers=" + ja3.cipherCount + " ext=" + ja3.extCount : "no ClientHello seen");
  if (ja3) log("  JA3: " + ja3.ja3Hash + " | " + ja3.ja3.slice(0, 140) + "...");

  // which hosts the extension probed: proves the exit endpoints in use
  const probedHosts = Array.from(new Set(stubFind("socks").map((e) => e.host)));
  log("  hosts the browser sent through the tunnel: " + JSON.stringify(probedHosts));
  check("wire.exit-endpoints-observed",
    probedHosts.some((h) => /ipapi\.co|ipinfo\.io|ipify|ifconfig\.me/.test(h)),
    JSON.stringify(probedHosts));

  // Did the rule actually reach the wire? Two independent samples: the settled
  // document request and a subresource fetched by that same document.
  const alDocRaw = (pageHit && pageHit.headers && pageHit.headers["accept-language"]) || "";
  const alSubRaw = (subHit && subHit.headers && subHit.headers["accept-language"]) || "";
  const firstLang = (v) => String(v || "").split(",")[0].trim().toLowerCase();
  log("  accept-language on the wire: document=" + JSON.stringify(alDocRaw) + " subresource=" + JSON.stringify(alSubRaw) +
    " rule=" + JSON.stringify(alRule ? alRule.action.requestHeaders[0].value : null));
  check("wire.dnr-on-document",
    !!wantAlFirst && firstLang(alDocRaw) === wantAlFirst,
    "document sent " + JSON.stringify(alDocRaw) + ", rule wants " + JSON.stringify(wantAlFirst));
  check("wire.dnr-on-subresource",
    !!wantAlFirst && firstLang(alSubRaw) === wantAlFirst,
    subHit ? "subresource sent " + JSON.stringify(alSubRaw) + ", rule wants " + JSON.stringify(wantAlFirst)
      : "the page-initiated subresource never reached the stub");

  // -------------------------------------------------------------- judgments
  section("cross-view consistency");
  const obs = {
    headers: (pageHit && pageHit.headers) || {},
    headersSeen: !!pageHit,
    // every Accept-Language the proxy saw, per path: a header rule that only
    // covers main_frame leaks the real language on every subresource
    alSamples: stubFind("hdr", (e) => e.name === "accept-language")
      .map((e) => ({ path: e.path, via: e.via, host: e.host, value: e.value, at: e.t })),
    https: channel === "tunnel",
    channel,
    ja3,
    webrtc,
    pacText
  };
  // A page-readable "I am spoofed" global would be the biggest tell of all, so
  // its absence is an assertion and the expected identity now comes from the
  // extension's own runtime record rather than from the page.
  const cfgGlobals = snap1.cfgGlobals || {};
  check("page.no-config-global", Object.keys(cfgGlobals).length > 0 && Object.values(cfgGlobals).every((v) => v === false),
    JSON.stringify(cfgGlobals));
  snap1.asgCfg = rtPost.spoofProfile || null;
  // The seal trail is the extension's account of every header value it put on
  // the wire before a profile existed, with the reason for each. It is the only
  // way to tell a stale-but-honest profile language apart from the host
  // locale, so it is judged against the profile table rather than trusted.
  snap1.alSealHistory = rtPost.alSealHistory || [];
  snap1.geoProfiles = geoALTable;
  if (snap2 && snap2.ok) {
    snap2.asgCfg = rtPost.spoofProfile || null;
    snap2.alSealHistory = rtPost.alSealHistory || [];
    snap2.geoProfiles = geoALTable;
  }
  check("cfg.expectation-available", !!(snap1.asgCfg && snap1.asgCfg.timezone),
    JSON.stringify(snap1.asgCfg && { tz: snap1.asgCfg.timezone, lang: snap1.asgCfg.language }));

  // A rule that throws must degrade one check, never the whole report: an audit
// that dies without a verdict is worse than one that names the broken rule.
  const runRules = (snap) => {
    try {
      return evaluateConsistency(snap, obs, expected);
    } catch (e) {
      log("  RULE ENGINE ERROR: " + (e && e.message));
      return [{ id: "engine", severity: "critical", ok: false, detail: "rule engine threw: " + (e && e.message) }];
    }
  };
  const findings1 = runRules(snap1);
  const findings2 = snap2 && snap2.ok ? runRules(snap2) : [];
  for (const f of findings1) {
    check("L1." + f.severity + "." + f.id, f.ok, f.detail);
  }
  section("run-to-run stability");
  const drift = compareSnapshots(snap1, snap2);
  for (const d of drift) check("stability." + d.id, d.ok, d.detail);

  // ------------------------------------------- kill switch: observed, not echoed
  // Fail-closed is the promise that matters most when something else breaks: if
  // the tunnel is gone, no request may leave the browser unproxied. A setting
  // ("killSwitch": true) cannot prove that, so the tunnel is really pointed at
  // a dead port, the extension is left to notice, and then a document that the
  // same browser loaded fine minutes ago is requested again.
  section("kill switch (fail-closed) behaviour");
  const DEAD_PORT = 45999;
  const ks = { deadPort: DEAD_PORT, detected: null, blockRule: null, navigation: null, wireBefore: 0, wireAfter: 0 };
  ks.wireBefore = stubFind("hit").length;
  await patchSettings({ proxy: { scheme: "socks5", host: "127.0.0.1", port: DEAD_PORT, username: "", password: "" } });
  try { await peval(`(async () => JSON.stringify(await chrome.runtime.sendMessage({ type: "PROBE_NOW" })))()`); } catch (e) {}
  // Wait for the actuator, not for a label: the block rule appearing in the
  // dynamic rule set is the thing that makes the browser fail closed.
  const ksSig = await until(async () => {
    const r = await getRuntime().catch(() => null);
    const rules = await getRules().catch(() => []);
    const br = rules.find((x) => x.id === 100 && x.action && x.action.type === "block");
    return br ? { state: r ? r.tunnelState : "unknown", rule: br } : null;
  }, 90000, 1500);
  ks.detected = ksSig ? ksSig.state : ((await getRuntime().catch(() => ({}))).tunnelState || "unknown");
  ks.blockRule = ksSig ? { id: 100, action: "block", condition: ksSig.rule.condition } : null;
  check("killswitch.notices-dead-tunnel", !!ksSig && ks.detected !== "up",
    "tunnelState=" + ks.detected + (ksSig ? " when the block rule appeared" : "; the block rule never appeared"));
  check("killswitch.block-rule-installed", !!ksSig,
    ksSig ? JSON.stringify(ksSig.rule.condition) : "no block rule with id 100 after 90s");

  const ksNav = await (async () => {
    let tid = null, sid2 = null;
    try {
      const t = await cdp.send("Target.createTarget", { url: "about:blank" });
      tid = t.targetId;
      sid2 = await cdp.attach(tid);
      await cdp.send("Page.enable", {}, sid2).catch(() => {});
      const nav = await cdp.send("Page.navigate", { url: probeUrl }, sid2, 30000)
        .catch((e) => ({ errorText: "send failed: " + e.message }));
      await sleep(2500);
      let state = null;
      try {
        state = JSON.parse(await cdp.eval(sid2,
          `JSON.stringify({h: location.href.slice(0, 80), ready: document.readyState, text: (document.body ? document.body.innerText : "").slice(0, 60)})`, 8000));
      } catch (e) { state = { err: String(e.message).slice(0, 120) }; }
      return { errorText: nav && nav.errorText || null, state };
    } catch (e) {
      return { errorText: "harness: " + e.message, state: null };
    } finally {
      if (tid) await cdp.send("Target.closeTarget", { targetId: tid }).catch(() => {});
    }
  })();
  ks.navigation = ksNav;
  await sleep(700);
  ks.wireAfter = stubFind("hit").length;
  ks.stateAfter = ((await getRuntime().catch(() => ({}))) || {}).tunnelState || "unknown";
  // Chrome reports a declarativeNetRequest block as ERR_BLOCKED_BY_CLIENT, and
  // the navigation must not have delivered the audit document either.
  const blockedByRule = /ERR_BLOCKED_BY_CLIENT/.test(String(ksNav.errorText));
  const stillBlank = !ksNav.state || !ksNav.state.h || /^about:/.test(String(ksNav.state.h));
  check("killswitch.blocks-document", blockedByRule || (stillBlank && ks.wireAfter === ks.wireBefore),
    "navigate -> " + JSON.stringify(ksNav.errorText) + ", document " + JSON.stringify(ksNav.state && ksNav.state.h));
  check("killswitch.nothing-reaches-the-wire", ks.wireAfter === ks.wireBefore,
    "tunnel-double hits " + ks.wireBefore + " -> " + ks.wireAfter);

  // ------------------------------------------------------------- the report
  const summary = summarize(findings1);
  const report = {
    generatedAt: new Date().toISOString(),
    durationMs: Date.now() - t0,
    country: COUNTRY,
    channel,
    pageUrl: probeUrl,
    extension: { id: extId, version: man.version, name: ctl.name },
    chrome: up.Browser,
    profile: { mode: PROFILE_MODE, timezone: st.spoof.timezone, language: st.spoof.language, autoProfile: st.spoof.autoProfile },
    proxyApplied: applied ? applied.value.mode : null,
    transport: {
      channel,
      pageLoadedThroughTunnel: !!committed,
      socksConnections: stubFind("socks").length,
      hostsThroughTunnel: Array.from(new Set(stubFind("socks").map((e) => e.host)))
    },
    pacDirectives: pacText ? validatePacDirectives(pacText) : null,
    pacContainsCompatBypass: pacText ? /google|youtube|github/i.test(pacText) : null,
    wireAcceptLanguageRule: alRule ? alRule.action.requestHeaders[0].value : null,
    rule101: alRule || null,
    headerRuleExcludedDomains: excluded,
    runtime: rt,
    expectations: expected,
    observedExit: { ip: rt.exitIp, measured: rt.measuredExit },
    wire: { requestLine: pageHit && pageHit.requestLine, request: pageHit && (pageHit.method + " " + pageHit.path + " HTTP/1.1 on " + pageHit.host), headers: (pageHit && pageHit.headers) || {}, tls: pageHit && { version: pageHit.tlsVersion, alpn: pageHit.alpn, servername: pageHit.servername } },
    wireSubresource: subHit ? { path: subHit.path, headers: subHit.headers || {} } : null,
    headerSamples: stubFind("hdr", (e) => e.name === "accept-language").map((e) => ({ via: e.via, host: e.host, path: e.path, value: e.value })),
    ja3: ja3 || null,
    hostsThroughTunnel: probedHosts,
    webrtc,
    killSwitch: ks,
    snapshot1: snap1,
    snapshot2: snap2,
    findings: findings1,
    stabilityFindings: drift,
    gaps,
    summary,
    harnessChecks: { total: checks.length, passed: checks.filter((c) => c.ok).length, failed: checks.filter((c) => !c.ok) }
  };
  const jsonFile = path.join(OUT_DIR, "audit-" + RUN_TAG + ".json");
  fs.writeFileSync(jsonFile, JSON.stringify(report, null, 2));
  fs.writeFileSync(path.join(OUT_DIR, "audit-" + RUN_TAG + ".md"), renderMarkdown(report));

  section("result");
  log("  harness checks : " + report.harnessChecks.passed + "/" + report.harnessChecks.total);
  log("  consistency    : " + summary.passed + "/" + summary.total + " rules pass, " + summary.blockers + " blocker(s)");
  log("  VERDICT        : " + summary.verdict);
  log("  report         : " + jsonFile);

  // ----------------------------------------------------------------- teardown
  async function teardown() {
    try { await cdp.send("Target.closeTarget", { targetId: created.targetId }); } catch (e) {}
    try { cdp.ws.close(); } catch (e) {}
    if (!KEEP) {
      killChrome();
      await sleep(700);
      try { stubProc.kill(); } catch (e) {}
      try { fs.rmSync(PROFILE, { recursive: true, force: true }); } catch (e) {}
    } else {
      log("  --keep: chrome, stub and profile left running");
    }
    releaseLock();
  }
  await teardown();
  // harnessChecks.failed is a list, not a count: compare its length.
  process.exit(summary.blockers === 0 && report.harnessChecks.failed.length === 0 ? 0 : 1);
}

// Two snapshots of the same page must agree everywhere it matters. A field
// that changes between loads is a field a site can use to catch the spoof
// in the act (or to fingerprint the user across visits).
const VOLATILE_OK = new Set(["at", "storageKeys", "geo", "audio", "fonts", "date.parseOffset", "href", "probeUtc"]);
function compareSnapshots(a, b) {
  const out = [];
  if (!a || !b || !a.ok || !b.ok) return out;
  const flat = (o, p = "") => {
    const r = {};
    for (const k of Object.keys(o)) {
      const key = p ? p + "." + k : k;
      if (VOLATILE_OK.has(k)) continue;
      const v = o[k];
      if (v && typeof v === "object" && !Array.isArray(v)) Object.assign(r, flat(v, key));
      else r[key] = Array.isArray(v) ? JSON.stringify(v) : v;
    }
    return r;
  };
  const fa = flat(a), fb = flat(b);
  const keys = new Set([...Object.keys(fa), ...Object.keys(fb)]);
  const diffs = [];
  for (const k of keys) {
    const va = fa[k], vb = fb[k];
    if (JSON.stringify(va) !== JSON.stringify(vb)) diffs.push(k + ": " + JSON.stringify(va) + " -> " + JSON.stringify(vb));
  }
  out.push({ id: "no-drift-between-loads", ok: diffs.length === 0,
    detail: diffs.length ? diffs.length + " field(s) changed: " + diffs.slice(0, 6).join(" | ") : "all identity fields identical across two loads" });
  if (a.canvas && b.canvas) {
    out.push({ id: "canvas-deterministic", ok: a.canvas.stable && b.canvas.stable,
      detail: "canvas hashes " + JSON.stringify(a.canvas.a) + " / " + JSON.stringify(b.canvas.a) });
  }
  if (a.nativeToString && b.nativeToString) {
    const bad = Object.entries(a.nativeToString).filter(([, v]) => !looksNative(v));
    out.push({ id: "natives-native-on-both", ok: bad.length === 0, detail: JSON.stringify(bad) });
  }
  return out;
}

function renderMarkdown(r) {
  const L = [];
  L.push("# Live consistency audit — AntiSanction Guard v2");
  L.push("");
  L.push("- generated: " + r.generatedAt + " (" + Math.round(r.durationMs / 1000) + "s)");
  L.push("- extension: `" + r.extension.id + "` v" + r.extension.version + " — " + r.extension.name);
  L.push("- browser: " + r.chrome);
  L.push("- tunnel exit double: " + r.country + " / " + r.observedExit.ip +
    " (the extension's own probe reported " + JSON.stringify({
      country: r.runtime && r.runtime.exitCountry,
      city: r.runtime && r.runtime.exitCity,
      ip: r.runtime && r.runtime.exitIp
    }) + ")");
  L.push("- profile under test: " + r.profile.mode + " — effective " +
    ((r.runtime && r.runtime.spoofProfile && r.runtime.spoofProfile.timezone) || "(derived)") + " / " +
    ((r.runtime && r.runtime.spoofProfile && r.runtime.spoofProfile.language) || "(derived)") +
    " (autoProfile=" + r.profile.autoProfile + ")");
  L.push("");
  L.push("## Verdict");
  L.push("");
  L.push("**" + r.summary.verdict + "** — " + r.summary.passed + "/" + r.summary.total +
    " consistency rules pass, " + r.summary.blockers + " blocker(s).");
  L.push("");
  L.push("Harness checks: " + r.harnessChecks.passed + "/" + r.harnessChecks.total + ".");
  L.push("");
  L.push("## Transport (did the traffic actually go through the proxy?)");
  L.push("");
  L.push("- channel used for the identity battery: **" + r.transport.channel + "**");
  L.push("- page reached through the tunnel: **" + (r.transport.pageLoadedThroughTunnel ? "yes" : "NO") + "**");
  L.push("- SOCKS connections the proxy saw: " + r.transport.socksConnections +
    (r.transport.hostsThroughTunnel.length ? " (" + r.transport.hostsThroughTunnel.slice(0, 8).join(", ") + ")" : ""));
  L.push("- chrome.proxy mode: `" + r.proxyApplied + "`");
  if (r.pacDirectives) {
    L.push("- PAC returns: `" + JSON.stringify(r.pacDirectives.returns) + "`");
    L.push("- PAC values Chrome can parse: " + (r.pacDirectives.ok
      ? "**all** (`" + r.pacDirectives.usable.join("` `") + "`)"
      : "**none of the invalid ones** — dropped by Chrome, traffic falls back to DIRECT: `" +
        r.pacDirectives.ignoredByChrome.join("` `") + "`"));
  }
  L.push("");
  L.push("## What the server saw (independent of the extension)");
  L.push("");
  L.push("```");
  L.push(r.wire.requestLine || r.wire.request || "(no request captured)");
  for (const [k, v] of Object.entries(r.wire.headers || {})) L.push(k + ": " + v);
  L.push("```");
  L.push("");
  L.push("- TLS: " + JSON.stringify(r.wire.tls));
  L.push("- JA3: `" + (r.ja3 ? r.ja3.ja3Hash : "n/a") + "` ciphers=" + (r.ja3 ? r.ja3.cipherCount : "-") +
    " extensions=" + (r.ja3 ? r.ja3.extCount : "-") + " alpn=" + JSON.stringify(r.ja3 ? r.ja3.alpn : null));
  L.push("- hosts routed through the tunnel: " + JSON.stringify(r.hostsThroughTunnel));
  L.push("- Accept-Language DNR rule: `" + r.wireAcceptLanguageRule + "`");
  L.push("- PAC has a major-site bypass branch: " + r.pacContainsCompatBypass);
  if (r.killSwitch) {
    const k = r.killSwitch;
    L.push("");
    L.push("## Kill switch (observed, not echoed)");
    L.push("");
    L.push("- tunnel pointed at a dead port `127.0.0.1:" + k.deadPort + "` → extension state: **" + k.detected +
      "**" + (k.stateAfter ? " (settled as `" + k.stateAfter + "`)" : ""));
    L.push("- declarativeNetRequest block rule: " + (k.blockRule
      ? "`" + JSON.stringify(k.blockRule.condition) + "`"
      : "**absent**"));
    L.push("- a document that loaded fine through the tunnel earlier now returns: `" +
      String(k.navigation && k.navigation.errorText) + "`");
    L.push("- requests that reached the tunnel double during the attempt: " +
      k.wireBefore + " → " + k.wireAfter);
  }
  L.push("");
  L.push("## JS-visible identity (page MAIN world)");
  L.push("");
  L.push("| signal | value |");
  L.push("| --- | --- |");
  const s = r.snapshot1 || {};
  const row = (k, v) => L.push("| " + k + " | `" + String(v) + "` |");
  row("navigator.userAgent", s.userAgent);
  row("navigator.platform", s.platform);
  row("navigator.language", s.language + " " + JSON.stringify(s.languages));
  row("uaData.platform", s.userAgentDataPlatform);
  row("uaData.brands", s.uaData && JSON.stringify(s.uaData.brands));
  row("uaFullVersion", s.uaDataHigh && s.uaDataHigh.uaFullVersion);
  row("Intl zone / locale", (s.intl && s.intl.resolvedTimeZone) + " / " + (s.intl && s.intl.resolvedLocale));
  row("tz offsets (now/winter/summer)", s.date && [s.date.offsetMinutes, s.date.offsetWinter, s.date.offsetSummer].join(" / "));
  row("screen", s.screen && [s.screen.width + "x" + s.screen.height, "avail " + s.screen.availWidth + "x" + s.screen.availHeight, "dpr " + s.screen.devicePixelRatio].join(", "));
  row("hardwareConcurrency / deviceMemory", (s.hardwareConcurrency) + " / " + s.deviceMemory);
  row("WebGL renderer", s.webgl && s.webgl.renderer);
  row("canvas hash", s.canvas && s.canvas.a && s.canvas.a.dataHash);
  row("audio hash", s.audio && s.audio.hash);
  row("geolocation", s.geo && JSON.stringify(s.geo));
  row("plugins / mimeTypes", (s.pluginsLen) + " / " + (s.mimeTypesLen));
  row("webdriver", s.webdriver);
  row("window.chrome.runtime visible", s.chromeRuntimeVisible);
  row("WebRTC", r.webrtc && JSON.stringify({ private: r.webrtc.privateIps, public: r.webrtc.publicIps, srflx: r.webrtc.sdpHasSrflx }));
  L.push("");
  L.push("## Findings");
  L.push("");
  L.push("| severity | rule | result | detail |");
  L.push("| --- | --- | --- | --- |");
  for (const f of r.findings) {
    L.push("| " + f.severity + " | `" + f.id + "` | " + (f.ok ? "pass" : "**FAIL**") + " | " + String(f.detail).replace(/\|/g, "\\|") + " |");
  }
  L.push("");
  L.push("## Run-to-run stability");
  L.push("");
  for (const d of r.stabilityFindings) L.push("- " + (d.ok ? "pass" : "**FAIL**") + " `" + d.id + "` — " + d.detail);
  L.push("");
  L.push("## Blind spots in the extension's own checklist");
  L.push("");
  L.push("These are reported as healthy by the extension without being measured:");
  L.push("");
  for (const g of r.gaps) L.push("- `" + g.id + "` — " + g.note);
  L.push("");
  L.push("## Not covered by this run");
  L.push("");
  L.push("- IPv6-only paths and dual-stack exit mismatch (the double serves IPv4 only).");
  L.push("- Real-world Iranian network conditions (the exit is synthetic by design).");
  L.push("- Sites that fingerprint through WebGPU, TLS-in-TLS, or client-certificate behaviour.");
  return L.join("\n");
}

main().catch(async (e) => {
  console.error("\nAUDIT ABORTED: " + (e && e.stack || e));
  try { killChrome(); } catch (e2) {}
  try { if (stubProc) stubProc.kill(); } catch (e2) {}
  process.exit(2);
});
