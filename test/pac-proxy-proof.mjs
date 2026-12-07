// pac-proxy-proof.mjs - does Chrome actually honour the proxy string the
// extension puts in its PAC script?
//
// The extension's buildPacScript() USED TO end with:
//
//     return "socks5://127.0.0.1:10808";
//
// That is the string this script proves Chrome ignores (BUG #3). The shipped
// build now returns "SOCKS5 127.0.0.1:10808" instead; the "extension-as-shipped"
// case below is kept verbatim as the historical counter-example.
//
// A PAC file does not return a URL. It returns one or more entries of the
// form "<KEYWORD> <host>:<port>", where KEYWORD is one of DIRECT, PROXY,
// HTTPS, SOCKS, SOCKS4, SOCKS5, QUIC. Anything else is an unparsable entry,
// and an unparsable entry leaves Chrome with no route.
//
// This script does not trust that sentence. It serves a PAC over plain HTTP
// (mutable per run), points Chrome at it, and asks a local SOCKS5 exit double
// whether a connection ever arrived. A --proxy-server control run proves the
// double/browser/page path works at all, so a "no connection" result cannot
// be blamed on the plumbing.
//
// Usage: node test/pac-proxy-proof.mjs [--keep]
"use strict";

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WIN = process.platform === "win32";
const TMP = process.env.ASG_TMP || (WIN ? "D:\\Mahdi\\dsh-agent\\tmp" : os.tmpdir());
const OUT_DIR = WIN ? "D:\\Mahdi\\dsh-agent\\outputs\\asg-audit" : path.join(TMP, "asg-audit");
const CHROME = process.env.ASG_CHROME || (WIN ? "D:\\Mahdi\\tools\\chrome-win64\\chrome.exe" : "/usr/bin/google-chrome");
const OPENSSL = process.env.ASG_OPENSSL || (WIN ? "C:\\Program Files\\Git\\usr\\bin\\openssl.exe" : "openssl");
const STUB_PORT = 11080;
const TLS_PORT = 14443;
const PAC_PORT = 11081;
const HOST = "pac-proof.asg-audit.test";
const TARGET = "https://" + HOST + "/leak";

// First entry is the exact tail of buildPacScript(), then the legal
// spellings, then a no-proxy control.
const VARIANTS = [
  { id: "extension-as-shipped", kind: "pac", proxy: `socks5://127.0.0.1:${STUB_PORT}` },
  { id: "pac-keyword-socks5", kind: "pac", proxy: `SOCKS5 127.0.0.1:${STUB_PORT}` },
  { id: "pac-keyword-proxy", kind: "pac", proxy: `PROXY 127.0.0.1:${STUB_PORT}` },
  { id: "pac-semicolon-fallback", kind: "pac", proxy: `SOCKS5 127.0.0.1:${STUB_PORT}; DIRECT` },
  { id: "server-flag-socks5", kind: "server", proxy: `socks5://127.0.0.1:${STUB_PORT}` },
  { id: "server-flag-direct", kind: "none", proxy: null }
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...a) => console.log(...a);

let CURRENT_PAC = "function FindProxyForURL(url, host) { return 'DIRECT'; }";

function spki() {
  // base64(sha256(DER SPKI)), straight from the certificate. `openssl x509
  // -pubkey -outform der` prints PEM, which hashes to a useless pin.
  const cert = new crypto.X509Certificate(fs.readFileSync(path.join(__dirname, "certs", "inspector.crt")));
  return crypto.createHash("sha256").update(cert.publicKey.export({ type: "spki", format: "der" })).digest("base64");
}

function startStub() {
  return new Promise((resolve, reject) => {
    const p = spawn(process.execPath, [path.join(__dirname, "geo-stub.js"),
      "--port", String(STUB_PORT), "--country", "JP", "--tls-port", String(TLS_PORT),
      "--ja3", path.join(OUT_DIR, "ja3-pac-proof.jsonl")], { stdio: ["ignore", "pipe", "pipe"] });
    const evs = [];
    let buf = "";
    p.stdout.on("data", (d) => {
      buf += d.toString();
      const lines = buf.split("\n"); buf = lines.pop();
      for (const l of lines) if (l.startsWith("@EV ")) { try { evs.push(JSON.parse(l.slice(4))); } catch (e) {} }
    });
    p.stderr.on("data", (d) => process.stderr.write("[stub] " + d));
    const t = setTimeout(() => reject(new Error("stub did not start")), 8000);
    const iv = setInterval(() => {
      if (evs.some((e) => e.type === "listen")) { clearInterval(iv); clearTimeout(t); resolve({ proc: p, evs }); }
    }, 120);
  });
}

function startPacServer() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      if (req.url.startsWith("/proxy.pac")) {
        res.writeHead(200, { "content-type": "application/x-ns-proxy-autoconfig" });
        res.end(CURRENT_PAC);
      } else { res.writeHead(404); res.end("no"); }
    });
    srv.listen(PAC_PORT, "127.0.0.1", () => resolve(srv));
  });
}

function killChrome(tag) {
  if (process.platform === "win32") {
    spawnSync("powershell.exe", ["-NoProfile", "-Command",
      "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | " +
      "Where-Object { $_.CommandLine -match 'pac-proof-" + tag + "' } | " +
      "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"],
      { stdio: "ignore" });
  } else {
    const r = spawnSync("pgrep", ["-f", "pac-proof-" + tag], { encoding: "utf8" });
    for (const pid of String(r.stdout || "").split(/\s+/)) {
      const p = parseInt(pid, 10);
      if (p && p !== process.pid) { try { process.kill(p, "SIGKILL"); } catch (e) {} }
    }
  }
}

async function runVariant(v, idx, spkiHash) {
  const tag = "v" + idx;
  const dir = path.join(TMP, "pac-proof-" + tag);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });

  if (v.kind === "pac") {
    CURRENT_PAC = 'function FindProxyForURL(url, host) { return "' + v.proxy + '"; }\n';
  }

  const cdpPort = 9230 + idx;
  const args = [
    "--user-data-dir=" + dir,
    "--remote-debugging-port=" + cdpPort,
    "--ignore-certificate-errors-spki-list=" + spkiHash,
    "--no-first-run", "--no-default-browser-check",
    "--disable-features=Translate",
    "about:blank"
  ];
  if (v.kind === "pac") args.unshift("--proxy-pac-url=http://127.0.0.1:" + PAC_PORT + "/proxy.pac");
  if (v.kind === "server") args.unshift("--proxy-server=" + v.proxy);

  killChrome(tag);
  const chrome = spawn(CHROME, args, { stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  chrome.stderr.on("data", (d) => { stderr += d.toString(); });

  let up = null;
  for (let i = 0; i < 60 && !up; i++) {
    try { const r = await fetch("http://127.0.0.1:" + cdpPort + "/json/version"); if (r.ok) up = await r.json(); } catch (e) {}
    if (!up) await sleep(400);
  }
  if (!up) { killChrome(tag); return { launched: false, page: null, failures: [], stderr: stderr.slice(0, 300) }; }

  const res = await new Promise((resolve) => {
    const ws = new WebSocket(up.webSocketDebuggerUrl.replace("localhost", "127.0.0.1"));
    let id = 0; const pend = new Map();
    const failures = [];
    const send = (method, params = {}, sessionId) => new Promise((rs, rj) => {
      const i = ++id; pend.set(i, { rs, rj });
      const m = { id: i, method, params }; if (sessionId) m.sessionId = sessionId;
      ws.send(JSON.stringify(m));
      setTimeout(() => { if (pend.has(i)) { pend.delete(i); rj(new Error("timeout " + method)); } }, 20000);
    });
    ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.method === "Network.loadingFailed") failures.push(m.params.errorText + " " + (m.params.blockedReason || ""));
      if (m.id && pend.has(m.id)) {
        const { rs, rj } = pend.get(m.id); pend.delete(m.id);
        m.error ? rj(new Error(m.error.message)) : rs(m.result);
      }
    };
    ws.onopen = async () => {
      let sid;
      try {
        const t = await send("Target.createTarget", { url: TARGET });
        sid = (await send("Target.attachToTarget", { targetId: t.targetId, flatten: true })).sessionId;
        await send("Network.enable", {}, sid);
        let body = null;
        for (let i = 0; i < 20 && body === null; i++) {
          await sleep(700);
          try {
            const r = await send("Runtime.evaluate", {
              expression: "JSON.stringify({t: document.title, b: document.body ? document.body.innerText : null, h: location.href, e: !!document.querySelector('body')})",
              returnByValue: true
            }, sid);
            const o = JSON.parse(r.result.value);
            if (o.b && o.b.indexOf("LEAK-PAGE-OK") !== -1) body = o.b;
            else if (i >= 8) body = o.b === null ? null : (o.b || "(empty)");
            if (body === "(empty)") body = null;
          } catch (e) {}
        }
        resolve({ page: body, failures });
      } catch (e) {
        resolve({ page: null, failures, navErr: String(e.message) });
      } finally { try { ws.close(); } catch (e) {} }
    };
    ws.onerror = () => resolve({ page: null, failures, navErr: "ws error" });
  });

  await sleep(400);
  killChrome(tag);
  return { launched: true, page: res.page, failures: res.failures, navErr: res.navErr, stderr: stderr.slice(0, 300) };
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const spkiHash = spki();
  log("SPKI for " + HOST + ": " + spkiHash);
  const stub = await startStub();
  const pacSrv = await startPacServer();
  log("stub: SOCKS5 127.0.0.1:" + STUB_PORT + " / TLS 127.0.0.1:" + TLS_PORT +
    " | PAC server: http://127.0.0.1:" + PAC_PORT + "/proxy.pac");

  const results = [];
  for (let i = 0; i < VARIANTS.length; i++) {
    const v = VARIANTS[i];
    const before = stub.evs.filter((e) => e.type === "socks").length;
    process.stdout.write("\n[" + v.id + "] " + (v.proxy ? JSON.stringify(v.proxy) : "(no proxy)") + " ... ");
    const r = await runVariant(v, i, spkiHash);
    const newHits = stub.evs.filter((e) => e.type === "socks").slice(before);
    const ok = !!(r.page && String(r.page).indexOf("LEAK-PAGE-OK") !== -1);
    log((newHits.length ? "PROXY CONTACTED" : "proxy bypassed") +
      " | socksHits=" + newHits.length +
      " | page=" + (ok ? "LEAK-PAGE-OK" : (r.page === null ? "null" : JSON.stringify(String(r.page).slice(0, 30)))) +
      (r.failures && r.failures.length ? " | err=" + r.failures.slice(0, 2).join(";") : ""));
    if (newHits.length) log("        double saw: " + JSON.stringify(newHits.map((e) => e.host + ":" + e.port)));
    results.push({ ...v, socksHits: newHits.length, pageOk: ok, page: r.page, failures: r.failures || [], stderr: r.stderr, saw: newHits });
  }

  try { stub.proc.kill(); } catch (e) {}
  try { pacSrv.close(); } catch (e) {}

  log("\n================ VERDICT ================");
  const control = results.find((r) => r.id === "server-flag-socks5");
  if (!control.socksHits) {
    log("  INCONCLUSIVE: the --proxy-server control did not reach the double either,");
    log("  so the plumbing is broken and no PAC conclusion can be drawn.");
  } else {
    for (const r of results) {
      log("  " + (r.socksHits ? "USED PROXY  " : "BYPASSED    ") + String(r.proxy || "(no proxy)").padEnd(38) + " page=" + (r.pageOk ? "ok" : "failed"));
    }
    const shipped = results[0];
    log("\n  the OLD build returned \"" + shipped.proxy + "\"");
    log("  chrome did " + (shipped.socksHits ? "route" : "NOT route") + " through the proxy with it (BUG #3)");
    const legal = results.find((r) => r.id === "pac-keyword-socks5");
    log("  the keyword form \"SOCKS5 host:port\" is " + (legal && legal.socksHits ? "honoured" : "also ignored") +
      " - that is what the build returns now (consistency-audit: L1.critical.pac.directive-syntax)");
  }
  const outFile = path.join(OUT_DIR, "pac-proxy-proof.json");
  fs.writeFileSync(outFile, JSON.stringify({ generatedAt: new Date().toISOString(), spkiHash, host: HOST, target: TARGET, results }, null, 2));
  log("  report: " + outFile);
  process.exit(0);
}

main().catch((e) => { console.error("FAILED: " + (e && e.stack || e)); process.exit(2); });