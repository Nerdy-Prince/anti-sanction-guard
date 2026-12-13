// Real-browser smoke for the modified AntiSanction Guard extension.
// Loads the unpacked extension in Chrome-for-Testing, confirms it registers,
// its service worker starts without throwing, and the modified MAIN-world
// spoof.js installs on a real page WITHOUT leaving obvious hook tells. It does
// NOT need a proxy: it only exercises the page-world spoof + manifest validity.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.resolve(__dirname, "..");
const CHROME = process.env.CHROME_PATH || "/home/nerdy-prince/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome";
const PORT = 8777;
const CDP = 9333;

let failures = 0;
const ok = (name, cond, detail = "") => {
  console.log(`${cond ? "ok  " : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  if (!cond) failures += 1;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// A page that reads the very signals a bot check reads.
const PAGE = `<!doctype html><html><head><meta charset=utf-8></head><body>
<video width=320 height=180></video>
<script>
window.__probe = async () => {
  const out = {};
  out.platform = navigator.platform;
  out.ua = navigator.userAgent;
  out.hwc = navigator.hardwareConcurrency;
  out.dm = navigator.deviceMemory;
  out.lang = navigator.language;
  out.langs = navigator.languages;
  out.tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  out.tzOffset = new Date().getTimezoneOffset();
  out.screen = { w: screen.width, h: screen.height, aw: screen.availWidth, ah: screen.availHeight, at: screen.availTop, al: screen.availLeft };
  out.numLocale = (1234567.89).toLocaleString();
  const swDesc = Object.getOwnPropertyDescriptor(Screen.prototype, "width");
  out.screenWidthGetterName = swDesc && swDesc.get ? swDesc.get.name : "(no getter)";
  out.screenWidthGetterIsNative = swDesc && swDesc.get ? /\\[native code\\]/.test(Function.prototype.toString.call(swDesc.get)) : false;
  try { const c = document.createElement("canvas").getContext("webgl"); const dbg = c.getExtension("WEBGL_debug_renderer_info"); out.gl = { renderer: c.getParameter(dbg.UNMASKED_RENDERER_WEBGL), maxTex: c.getParameter(c.MAX_TEXTURE_SIZE) }; } catch(e) { out.gl = String(e); }
  out.rtcCtorMatches = (typeof RTCPeerConnection !== "undefined") ? (RTCPeerConnection.prototype.constructor === RTCPeerConnection) : null;
  return out;
};
window.__ready = true;
</script></body></html>`;

function startServer() {
  return new Promise((res) => {
    const s = http.createServer((_q, r) => { r.writeHead(200, { "content-type": "text/html" }); r.end(PAGE); });
    s.listen(PORT, "127.0.0.1", () => res(s));
  });
}

async function cdpTargets() {
  const r = await fetch(`http://127.0.0.1:${CDP}/json/list`);
  return r.json();
}

async function wsEval(wsUrl, expr) {
  // Minimal CDP over WebSocket using Node's built-in WebSocket (Node 22+).
  const ws = new WebSocket(wsUrl);
  await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
  let id = 0;
  const send = (method, params) => new Promise((res) => {
    const mid = ++id;
    const onMsg = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id === mid) { ws.removeEventListener("message", onMsg); res(m); }
    };
    ws.addEventListener("message", onMsg);
    ws.send(JSON.stringify({ id: mid, method, params }));
  });
  await send("Runtime.enable", {});
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  ws.close();
  return r.result && r.result.result ? r.result.result.value : (r.result || {});
}

async function main() {
  const server = await startServer();
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "asg-smoke-"));
  const chrome = spawn(CHROME, [
    `--user-data-dir=${profile}`,
    `--remote-debugging-port=${CDP}`,
    "--no-first-run", "--no-default-browser-check", "--no-sandbox", "--disable-gpu",
    "--disable-extensions-except=" + EXT,
    "--load-extension=" + EXT,
    `http://127.0.0.1:${PORT}/`
  ], { stdio: "ignore" });

  try {
    let targets = [];
    for (let i = 0; i < 60; i++) {
      try { targets = await cdpTargets(); if (targets.some((t) => t.type === "service_worker")) break; } catch {}
      await sleep(300);
    }
    const sw = targets.find((t) => t.type === "service_worker" && /background\.js/.test(t.url));
    ok("the extension's service worker registered", !!sw, sw ? sw.url.replace(/^chrome-extension:\/\/[a-p]{32}/, "") : "no SW target");

    const page = targets.find((t) => t.type === "page" && t.url.startsWith(`http://127.0.0.1:${PORT}`));
    ok("the test page loaded", !!page, page ? page.url : "no page");
    if (page) {
      // Wait for spoof.js to install (the config slot fires at document_start).
      let probe = null;
      for (let i = 0; i < 30; i++) {
        try { probe = await wsEval(page.webSocketDebuggerUrl, "window.__ready ? window.__probe() : null"); } catch {}
        if (probe) break;
        await sleep(300);
      }
      ok("the page probe ran", !!probe, probe ? "" : "no result");
      if (probe) {
        console.log("  probe:", JSON.stringify(probe));
        // The spoof may not apply without a measured exit/proxy; what we prove
        // here is (a) no exception leaked into the page, (b) the patched getters
        // that DO apply keep native names, (c) RTCPeerConnection identity holds.
        ok("screen.width getter is native-text (hook masked)", probe.screenWidthGetterIsNative === true, String(probe.screenWidthGetterName));
        ok("RTCPeerConnection.prototype.constructor matches", probe.rtcCtorMatches === true || probe.rtcCtorMatches === null, String(probe.rtcCtorMatches));
        ok("availTop/availLeft never exceed the full height",
          probe.screen && probe.screen.at + probe.screen.ah <= probe.screen.h + 1,
          JSON.stringify(probe.screen));
        ok("Number#toLocaleString returns a string", typeof probe.numLocale === "string", probe.numLocale);
      }
    }
  } finally {
    chrome.kill("SIGKILL");
    server.close();
    try { fs.rmSync(profile, { recursive: true, force: true }); } catch {}
  }
  console.log(failures ? `\n${failures} FAILURE(S)` : "\nall smoke checks passed");
  process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error("SMOKE ERROR:", e); process.exit(1); });