// ui-shots.mjs — visual verification of the redesigned popup + options.
// Loads the real extension in Chrome for Testing, waits for WebGL/CSS-3D
// to settle, captures PNGs of both surfaces, and reports every console
// error / unhandled rejection / failed request they produced.
//
// Usage: node test/ui-shots.mjs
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
// Windows layout is preserved verbatim when process.platform is win32; other
// platforms (and Windows too) honour ASG_TMP for the scratch root.
const WIN = process.platform === "win32";
const TMP = process.env.ASG_TMP || (WIN ? "D:\\Mahdi\\dsh-agent\\tmp" : os.tmpdir());
const CHROME = process.env.ASG_CHROME || (WIN ? "D:\\Mahdi\\tools\\chrome-win64\\chrome.exe" : "/usr/bin/google-chrome");
const EXT = path.join(__dirname, "..");
const PROFILE = path.join(TMP, "asg-ui-profile");
const SHOTS = path.join(TMP, "asg-ui-shots");

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => { const p = srv.address().port; srv.close(() => resolve(p)); });
    srv.on("error", reject);
  });
}

class CDP {
  constructor() { this.id = 0; this.pending = new Map(); this.events = []; this.listeners = []; }
  connect(url) {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(url);
      this.ws.onopen = () => resolve();
      this.ws.onerror = () => reject(new Error("ws error"));
      this.ws.onmessage = (ev) => {
        let msg; try { msg = JSON.parse(ev.data); } catch (e) { return; }
        if (msg.id && this.pending.has(msg.id)) {
          const { res, rej } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) rej(new Error(msg.error.message)); else res(msg.result);
          return;
        }
        if (msg.method) {
          this.events.push(msg);
          for (const l of this.listeners) l(msg);
        }
      };
    });
  }
  on(fn) { this.listeners.push(fn); }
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
  async attach(targetId) { return (await this.send("Target.attachToTarget", { targetId, flatten: true })).sessionId; }
  async eval(sessionId, expression, timeoutMs = 15000) {
    const r = await this.send("Runtime.evaluate",
      { expression, awaitPromise: true, returnByValue: true }, sessionId, timeoutMs);
    if (r.exceptionDetails) {
      const m = (r.exceptionDetails.exception && r.exceptionDetails.exception.description) || r.exceptionDetails.text;
      throw new Error("eval exception: " + m);
    }
    return r.result ? r.result.value : undefined;
  }
}

async function until(fn, ms, every = 400) {
  const t0 = Date.now(); let last;
  while (Date.now() - t0 < ms) {
    try { last = await fn(); } catch (e) { last = null; }
    if (last) return last;
    await sleep(every);
  }
  return null;
}

function crxIdFromKey(b64) {
  const der = Buffer.from(b64, "base64");
  const hex = crypto.createHash("sha256").update(der).digest().slice(0, 16).toString("hex");
  return hex.replace(/[0-9a-f]/g, (c) => "abcdefghijklmnop"[parseInt(c, 16)]);
}

const extIdDerived = crxIdFromKey(JSON.parse(fs.readFileSync(path.join(EXT, "manifest.json"), "utf8")).key);
let extId = extIdDerived;
const PORT = await freePort();

try { fs.rmSync(PROFILE, { recursive: true, force: true }); } catch (e) {}
fs.mkdirSync(PROFILE, { recursive: true });
fs.mkdirSync(SHOTS, { recursive: true });

const chrome = spawn(CHROME, [
  `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${PROFILE}`,
  `--load-extension=${EXT}`,
  "--no-first-run", "--no-default-browser-check",
  "--disable-features=Translate,OptimizationHints",
  // No usable sandbox/display on this Linux host; Chrome 158's new headless
  // loads unpacked extensions, so screenshots and the page probes are unchanged.
  "--no-sandbox", "--disable-setuid-sandbox",
  "--headless=new",
  "--window-size=1280,900",
  // kept for a headful fallback: park the window off-screen
  "--window-position=-32000,-32000",
  "about:blank"
], { stdio: "ignore", detached: false });

let cdp = null;
const problems = [];

try {
  const ws = await until(async () => {
    try {
      const r = await fetch(`http://127.0.0.1:${PORT}/json/version`);
      return (await r.json()).webSocketDebuggerUrl;
    } catch (e) { return null; }
  }, 20000, 400);
  if (!ws) throw new Error("chrome devtools endpoint never came up");

  cdp = new CDP();
  await cdp.connect(ws);

  // Chrome does not always assign an unpacked extension the id that
  // manifest.key derives (observed: Chrome 158 on Linux). Ask Chrome for the
  // live extension ids and verify each by opening popup.html: only the id whose
  // manifest.name says AntiSanction is used. The derived id is tried first, so
  // on Windows (where the two agreed) nothing changes.
  {
    const candidates = [extId];
    try {
      const r = await cdp.send("Target.getTargets");
      for (const t of (r.targetInfos || [])) {
        const m = /^chrome-extension:\/\/([a-p]{32})\//.exec(String(t.url || ""));
        if (m && !candidates.includes(m[1])) candidates.push(m[1]);
      }
    } catch (e) {}
    for (const cand of candidates) {
      let target = null;
      try { target = await cdp.send("Target.createTarget", { url: `chrome-extension://${cand}/popup.html` }); }
      catch (e) { continue; }
      let name = "";
      try {
        const sid = await cdp.attach(target.targetId);
        await until(async () => {
          try { return (await cdp.eval(sid, "document.readyState === 'complete'", 4000)) === true; }
          catch (e) { return false; }
        }, 6000, 300);
        name = await cdp.eval(sid, "(async () => chrome.runtime.getManifest().name)()", 5000).catch(() => "");
      } catch (e) {}
      try { await cdp.send("Target.closeTarget", { targetId: target.targetId }); } catch (e) {}
      if (String(name).includes("AntiSanction")) { extId = cand; break; }
    }
    if (extId !== extIdDerived) console.log("extension id: live " + extId + " (manifest.key derives " + extIdDerived + ")");
  }

  // collect page-side errors globally
  cdp.on((msg) => {
    if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error") {
      const args = (msg.params.args || []).map((a) => a.value || a.description || "").join(" ");
      problems.push("console.error: " + args);
    }
    if (msg.method === "Runtime.exceptionThrown") {
      const d = msg.params.exceptionDetails;
      problems.push("uncaught: " + ((d.exception && d.exception.description) || d.text));
    }
    if (msg.method === "Log.entryAdded" && msg.params.entry.level === "error") {
      problems.push("log.error [" + msg.params.entry.source + "]: " + msg.params.entry.text);
    }
  });

  async function shoot(file, label, width, height) {
    const r = await cdp.send("Target.createTarget", { url: `chrome-extension://${extId}/${file}` });
    const sid = await cdp.attach(r.targetId);
    await cdp.send("Page.enable", {}, sid);
    await cdp.send("Runtime.enable", {}, sid);
    await cdp.send("Log.enable", {}, sid);
    await cdp.send("Emulation.setDeviceMetricsOverride",
      { width, height, deviceScaleFactor: 2, mobile: false }, sid);
    // let the extension worker answer, the WebGL field boot and the
    // ring animations settle into a representative frame
    await until(async () => {
      try { return (await cdp.eval(sid, "document.readyState === 'complete'", 5000)) === true; }
      catch (e) { return false; }
    }, 20000, 400);
    await sleep(3500);

    const report = await cdp.eval(sid, `JSON.stringify({
      title: document.title,
      w: document.documentElement.scrollWidth,
      h: document.documentElement.scrollHeight,
      bodyH: document.body ? document.body.scrollHeight : 0,
      canvas: (function(){ var c=document.getElementById('asgField');
        if(!c) return null;
        return { w:c.width, h:c.height, hasGL: !!(c.getContext('webgl')||c.getContext('experimental-webgl')) }; })(),
      ring: !!document.querySelector('.protect-ring'),
      ringState: (document.querySelector('.protect-ring')||{}).dataset ? document.querySelector('.protect-ring').dataset.state : null,
      chips: document.querySelectorAll('.chip').length,
      kpis: document.querySelectorAll('.kpi').length,
      checks: document.querySelectorAll('.checks li').length,
      panels: document.querySelectorAll('.panel-card').length,
      navItems: document.querySelectorAll('.side-item').length,
      statusText: (document.getElementById('statusText')||{}).textContent || null,
      sideState: (document.getElementById('sideState')||{}).textContent || null,
      exitIp: (document.getElementById('exitIp')||{}).textContent || null,
      scanCount: (document.getElementById('scanCount')||{}).textContent || null,
      geoInfo: (document.querySelector('.geo-readout-value')||{}).textContent || null,
      panelH: (function(){ var e=[].find.call(document.querySelectorAll('.panel-card'), function(p){ return !p.hidden; }); return e ? Math.round(e.getBoundingClientRect().height) : null; })(),
      pcBodyH: (function(){ var e=[].find.call(document.querySelectorAll('.panel-card'), function(p){ return !p.hidden; }); var b=e && e.querySelector('.pc-body'); return b ? Math.round(b.getBoundingClientRect().height) : null; })(),
      hasLevelPanel: !!(document.querySelector('#p-level .level-track') || document.querySelector('#levelPanel .level-track')),
      levelSteps: document.querySelectorAll('#p-level .level-step, #levelTrack .level-step').length,
      fieldBooted: !!(window.__asgFieldBooted),
      hasTheme: typeof window.ASGField === 'object' && typeof window.ASGRing === 'object',
      // Horizontal overflow is the classic failure of a layered/3D design:
      // a rotated ring or a scaled scene drags the layout sideways and
      // clips the header. Measure it on the CONTENT BOX, not on
      // documentElement: the popup forces body{width:384px} while the page
      // is emulated at a different viewport width, so comparing
      // documentElement.scrollWidth against clientWidth compares the
      // emulation harness with itself and reports a phantom 16px.
      // What matters is whether any child sticks out of its own parent.
      overflowX: (function(){
        var worst = 0;
        document.querySelectorAll('.shell, .opt-shell').forEach(function(box){
          var walk = function(el){
            var b = box.getBoundingClientRect();
            for (var i = 0; i < el.children.length; i++) {
              var ch = el.children[i];
              if (ch.tagName === 'CANVAS') continue;   // fixed backdrop
              var r = ch.getBoundingClientRect();
              if (r.width === 0 && r.height === 0) continue; // hidden
              var over = Math.max(r.right - b.right, b.left - r.left);
              if (over > worst) worst = over;
              walk(ch);
            }
          };
          walk(box);
        });
        return Math.round(worst);
      })(),
      overflowWho: (function(){
        var out = [];
        document.querySelectorAll('.shell, .opt-shell').forEach(function(box){
          var b = box.getBoundingClientRect();
          var walk = function(el, path){
            for (var i = 0; i < el.children.length; i++) {
              var ch = el.children[i];
              if (ch.tagName === 'CANVAS') continue;
              var r = ch.getBoundingClientRect();
              if (r.width === 0 && r.height === 0) continue;
              var overL = b.left - r.left, overR = r.right - b.right;
              var over = Math.max(overR, overL);
              if (over > 0.5) {
                out.push({ p: path + '.' + (ch.className||ch.tagName),
                           ov: Math.round(over*10)/10,
                           which: overR > overL ? 'right' : 'left' });
              }
              walk(ch, path + '.' + (ch.className||ch.tagName));
            }
          };
          walk(box, '');
        });
        return out.slice(0, 8);
      })(),
      // The body itself must never be wider than the panel it declares.
      bodyScrollOverflow: (function(){
        var b = document.body;
        return Math.round(b.scrollWidth - b.clientWidth);
      })(),
      // Absolute page-level horizontal scroll. Only meaningful for a
      // fluid layout (the options page). The popup deliberately declares
      // body{width:384px} and is emulated here at a different viewport
      // width, so documentElement.scrollWidth/clientWidth differ by
      // construction and measure the emulation harness, not the UI.
      // The popup's real checks are overflowX above (no child escapes)
      // plus bodyScrollOverflow (its own box never scrolls sideways).
      pageScrollOverflow: (function(){
        var isFixedPopup = document.body.classList.contains('popup-body');
        if (isFixedPopup) return 0;
        return Math.round(document.documentElement.scrollWidth -
          document.documentElement.clientWidth);
      })(),
      isFixedPopup: document.body.classList.contains('popup-body'),
      // Machine data (IPs, coordinate pairs, timezone ids, locales, ASN)
      // is Latin and must render in LTR order. Under the page's dir="rtl"
      // the bidi algorithm reorders its punctuation: "11.5755, 48.1374"
      // paints as "11.5755 ,48.1374". Isolation is a CSS property, so the
      // string in the DOM looks correct either way — only the computed
      // style can tell them apart.
      bidi: (function(){
        // Rendered text: must be LTR and isolated.
        var isolated = ['.k-value', '.hm-val', '.check-status', '.vpn-detail',
                        '.warn-val', '.webrtc-row b', '.geo-readout-value',
                        '.side-state', '.ctrl-state'];
        // Form controls: Chrome does not honour unicode-bidi on their
        // inner editing host, so only the paragraph direction is assertable.
        var fields = ['.field-input', '.field-select', '.field-textarea'];
        var bad = [], checked = 0;
        isolated.forEach(function(s){
          document.querySelectorAll(s).forEach(function(el){
            var cs = getComputedStyle(el);
            checked++;
            if (cs.direction !== 'ltr' || cs.unicodeBidi.indexOf('isolate') === -1) {
              bad.push({ sel: s, need: 'ltr+isolate', dir: cs.direction, bidi: cs.unicodeBidi,
                         text: (el.textContent || '').trim().slice(0, 24) });
            }
          });
        });
        fields.forEach(function(s){
          document.querySelectorAll(s).forEach(function(el){
            var cs = getComputedStyle(el);
            checked++;
            if (cs.direction !== 'ltr' || cs.textAlign !== 'left') {
              bad.push({ sel: s, need: 'ltr+left', dir: cs.direction, align: cs.textAlign });
            }
          });
        });
        return { checked: checked, bad: bad };
      })(),
      // The country cell reads "آلمان (DE)" — Persian name, Latin code in
      // parentheses. Under a bare RTL run the parentheses reorder and the
      // cell paints "(DE) آلمان". Isolating the value is what fixes it.
      geoCountry: (document.getElementById('geoCountry')||{}).textContent || null,
      flagGlyphs: (function(){
        // U+25CD is the placeholder the removed flag span carried; a flag
        // emoji is a regional-indicator pair (U+1F1E6..U+1F1FF). Windows
        // has no glyph for the pair and paints bare letters, so neither
        // may appear in the hero.
        var t = document.body.textContent || '';
        var n = (t.match(/\\u25CD/g) || []).length;
        for (var i = 0; i < t.length; i++) {
          var c = t.codePointAt(i);
          if (c >= 0x1F1E6 && c <= 0x1F1FF) { n++; i++; }
        }
        return n;
      })(),
      countryRendered: (function(){
        var el = document.getElementById('geoCountry');
        if (!el || !el.firstChild || el.firstChild.nodeType !== 3) return null;
        var t = el.firstChild.nodeValue || '';
        if (t.indexOf('(') === -1) return null;
        var rng = document.createRange();
        try {
          rng.setStart(el.firstChild, 0);
          rng.setEnd(el.firstChild, 1);
          var nameX = rng.getBoundingClientRect().left;
          rng.setStart(el.firstChild, t.indexOf('('));
          rng.setEnd(el.firstChild, t.indexOf('(') + 1);
          var parenX = rng.getBoundingClientRect().left;
          // RTL-correct for this shell: the value box is LTR, the Persian
          // name is the first run, so the name starts left of the paren.
          return nameX <= parenX + 1;
        } catch (e) { return null; }
      })(),
      // The rendered order, measured where it actually matters: the
      // coordinate pair's separator must sit BETWEEN the two numbers on
      // screen, not in front of them and not with a gap before it.
      coordsRendered: (function(){
        var el = document.getElementById('coords');
        if (!el) return null;
        var text = (el.textContent || '').trim();
        if (text === '—' || !/\\d/.test(text)) return { text: text, numeric: false, ordered: true };
        var chars = text.split('');
        var commaAt = chars.indexOf(',');
        // a bare number with no pair is nothing to check
        if (commaAt < 2 || commaAt > text.length - 3) {
          return { text: text, numeric: false, ordered: true, clean: true };
        }
        var before = chars.slice(0, commaAt).join(''), after = chars.slice(commaAt + 1).join('');
        // paint order: compare the on-screen x of the last digit before the
        // comma against the first digit after it
        var t = el.firstChild;
        if (!t || t.nodeType !== 3) return { text: text, numeric: true, ordered: false };
        var rng = document.createRange(), x = null, y = null;
        try {
          rng.setStart(t, commaAt - 1); rng.setEnd(t, commaAt);
          x = rng.getBoundingClientRect().left;
          rng.setStart(t, commaAt + 2); rng.setEnd(t, commaAt + 3);
          y = rng.getBoundingClientRect().left;
        } catch (e) {
          return { text: text, numeric: true, ordered: false, err: String(e && e.message) };
        }
        return {
          text: text, numeric: true,
          // "11.5755, 48.1374" -> the digit after the comma is to the RIGHT
          // of the digit before it. Any other order is a bidi reorder.
          ordered: x !== null && y !== null && y > x,
          // no stray space in front of the separator
          clean: !/\\s,/.test(text) && !/^[,]/.test(text) && before.indexOf(' ') === -1
        };
      })(),
      // The Nerdy Prince maker's mark must be present, visible, and
      // actually laid out. A credit that renders at 0x0, or is clipped
      // away, is worse than no credit at all — so assert on the box.
      signature: (function(){
        var a = document.querySelector('.asg-sign');
        if (!a) return null;
        var r = a.getBoundingClientRect(), cs = getComputedStyle(a);
        return {
          visible: r.width > 40 && r.height > 12 &&
                   cs.visibility !== 'hidden' && parseFloat(cs.opacity) > 0.5,
          w: Math.round(r.width),
          h: Math.round(r.height),
          name: (a.querySelector('.sign-name') || {}).textContent || null,
          role: (a.querySelector('.sign-role') || {}).textContent || null,
          glyph: !!a.querySelector('.sign-glyph svg'),
          text: (a.textContent || '').replace(/\\s+/g, ' ').trim(),
          // The mark must not sit on top of the content it credits.
          // A floating corner mark landed squarely on the bypass list;
          // assert against real regions rather than trusting the CSS.
          overlaps: (function(){
            var my = a.getBoundingClientRect(), bad = [];
            var sels = ['.pc-body', '.opt-scroll', '.panel-card', '.side-foot',
                        '.checks', '.actions', '.asg-foot', '.side-nav'];
            sels.forEach(function(s){
              document.querySelectorAll(s).forEach(function(el){
                if (el === a || el.contains(a) || a.contains(el)) return;
                var r = el.getBoundingClientRect();
                if (r.width === 0 || r.height === 0) return;
                var hit = my.left < r.right && my.right > r.left &&
                          my.top < r.bottom && my.bottom > r.top;
                if (hit) bad.push(s);
              });
            });
            return bad;
          })()
        };
      })(),
      // The switch knob must sit inside its track in BOTH states. It was
      // anchored to the wrong inline edge and rendered outside the pill.
      knobCheck: (function(){
        var sw = document.querySelector('.asg-switch');
        if (!sw) return null;
        var tr = sw.querySelector('.track'), kn = sw.querySelector('.knob'),
            inp = sw.querySelector('input');
        if (!tr || !kn || !inp) return null;
        var restore = inp.checked;
        // Suppress the 0.28s transition first: reading the computed
        // transform during a transition returns an interpolated value, so
        // both states would report the same number and a genuinely broken
        // rule would look fine.
        var prev = kn.style.transition;
        kn.style.transition = 'none';
        inp.checked = false;
        void kn.offsetWidth;                       // force style flush
        var tfOff = getComputedStyle(kn).transform;
        var kOff = kn.getBoundingClientRect();
        inp.checked = true;
        void kn.offsetWidth;
        var tfOn = getComputedStyle(kn).transform;
        var kOn = kn.getBoundingClientRect();
        inp.checked = restore;
        kn.style.transition = prev;
        var t = tr.getBoundingClientRect();
        var inTrack = function(k){ return k.left >= t.left - 1 && k.right <= t.right + 1; };
        return { off: tfOff, on: tfOn, moved: tfOff !== tfOn,
                 inside: inTrack(kOff) && inTrack(kOn) };
      })(),
      // A value the user cannot read is a bug even when the box fits. Any
      // element that hides its own overflow and has less room than its text
      // is reporting a truncation; list it with how many px are lost.
      clipped: (function(){
        var out = [];
        var sels = ['.hm-val', '.k-value', '.check-text', '.vpn-detail', '#statusText',
                    '.scan-count', '#footerNote', '.geo-readout-value', '.side-state',
                    '.ctrl-state', '.pc-tag', '.sign-name'];
        sels.forEach(function(s){
          document.querySelectorAll(s).forEach(function(el){
            var over = el.scrollWidth - el.clientWidth;
            if (over > 1) out.push({ sel: s, over: over, text: (el.textContent || '').trim().slice(0, 40) });
          });
        });
        return out;
      })(),
      // every top-level element must sit inside the viewport box
      strays: (function(){
        var out = [];
        var vw = document.documentElement.clientWidth;
        document.querySelectorAll('.shell > *, .opt-shell > *, .opt-head, .opt-scroll, .topbar, .brand-mark, .asg-switch')
          .forEach(function(e){
            var r = e.getBoundingClientRect();
            if (r.left < -1 || r.right > vw + 1) {
              out.push((e.className || e.tagName) + ' @' + Math.round(r.left) + '..' + Math.round(r.right) + ' vw=' + vw);
            }
          });
        return out;
      })(),
      // The watermark layer paints at z-index 0, behind the content shell.
      // Passing "under" a control is only harmless when that control has an
      // opaque background: a tinted one (rgba(0,233,255,0.03)) does not hide
      // what is beneath it, so the mark reads as stray text ON the control.
      // Measure the overlap against translucent targets only.
      watermarkClearance: (function(){
        var marks = document.querySelectorAll('.np-watermark');
        var targets = document.querySelectorAll(
          '.asg-sign, .brand-mark, .asg-switch .track, .btn, .kpi, .panel-card, .panel, .hero, .vpn-banner, .chip');
        var hits = [], measured = 0;
        marks.forEach(function(m){
          var mr = m.getBoundingClientRect();
          if (mr.width === 0 || mr.height === 0) return;
          targets.forEach(function(t){
            var m2 = /rgba?\\(([^)]+)\\)/.exec(getComputedStyle(t).backgroundColor);
            var parts = m2 ? m2[1].split(',') : [];
            // rgb() has no alpha channel -> fully opaque -> nothing can read through
            if (parts.length < 4) return;
            var a = parseFloat(parts[3]);
            // no surface at all paints nothing; an opaque one hides everything
            if (!(a === a) || a < 0.02 || a >= 0.9) return;
            var tr = t.getBoundingClientRect();
            if (tr.width === 0 || tr.height === 0) return;
            measured++;
            if (mr.left < tr.right && mr.right > tr.left &&
                mr.top < tr.bottom && mr.bottom > tr.top) {
              var R = function(r){ return [r.left, r.top, r.right, r.bottom].map(function(v){ return Math.round(v); }); };
              hits.push({ mark: (m.textContent || '').trim().slice(0, 20),
                          over: String(t.className || t.tagName), alpha: a,
                          markBox: R(mr), hitBox: R(tr) });
            }
          });
        });
        return { measured: measured, hits: hits };
      })()
    })`, 15000);

    const shot = await cdp.send("Page.captureScreenshot",
      { format: "png", captureBeyondViewport: true }, sid);
    const out = path.join(SHOTS, label + ".png");
    fs.writeFileSync(out, Buffer.from(shot.data, "base64"));
    console.log("  [shot] " + label + " -> " + out);
    const parsed = JSON.parse(report);
    console.log("         size=" + parsed.w + "x" + parsed.bodyH +
      "  ring=" + parsed.ringState +
      "  overflow=" + parsed.overflowX + "px" +
      (parsed.overflowWho.length ? "  WHO=" + JSON.stringify(parsed.overflowWho) : "") +
      (parsed.strays.length ? "  STRAYS=" + JSON.stringify(parsed.strays) : "") +
      (parsed.clipped.length ? "  CLIPPED=" + JSON.stringify(parsed.clipped) : ""));
    try { await cdp.send("Target.closeTarget", { targetId: r.targetId }); } catch (e) {}
    return parsed;
  }

  console.log("extension id: " + extId);
  const popup = await shoot("popup.html", "popup", 384, 560);
  const options = await shoot("options.html", "options", 1280, 900);
  const optionsDark = await shoot("options.html", "options-narrow", 900, 1000);

  console.log("\n=== structural assertions ===");
  const assertions = [
    [popup.title === "نگهبان ضد تحریم", "popup title"],
    [popup.hasTheme, "popup: theme.js loaded (ASGField + ASGRing)"],
    [popup.ring, "popup: protection ring present"],
    [popup.kpis >= 6, "popup: 6 KPI tiles"],
    [popup.checks >= 8, "popup: integrity checklist rendered (" + popup.checks + ")"],
    [popup.scanCount && popup.scanCount.indexOf("/") !== -1, "popup: scan counter populated (" + popup.scanCount + ")"],
    [popup.statusText && popup.statusText.length > 3, "popup: live status text (" + popup.statusText + ")"],
    [popup.canvas && popup.canvas.w > 0 && popup.canvas.h > 0, "popup: WebGL canvas has a backing size"],
    [options.title.indexOf("تنظیمات") !== -1, "options title"],
    [options.hasTheme, "options: theme.js loaded"],
    [options.ring, "options: sidebar ring present"],
    [options.panels === 7, "options: 7 numbered panels (incl. the protection dial)"],
    [options.navItems === 7, "options: 7 sidebar nav items"],
    [options.sideState && options.sideState.length > 3, "options: sidebar state readout (" + options.sideState + ")"],
    [optionsDark.panels === 7, "options narrow: panels still present (responsive)"],
    [options.hasLevelPanel && options.levelSteps === 10, "options: ten-step protection dial rendered"],
    [popup.hasLevelPanel && popup.levelSteps === 10, "popup: ten-step protection dial rendered"],
    [popup.bodyScrollOverflow === 0, "popup: body does not scroll horizontally (got " + popup.bodyScrollOverflow + "px)"],
    [popup.overflowX === 0, "popup: no child escapes its container (worst " + popup.overflowX + "px)"],
    [options.bodyScrollOverflow === 0, "options: body does not scroll horizontally"],
    [options.overflowX === 0, "options: no child escapes its container (worst " + options.overflowX + "px)"],
    [optionsDark.overflowX === 0, "options narrow: no child escapes its container (worst " + optionsDark.overflowX + "px)"],
    [popup.knobCheck === null || popup.knobCheck.moved === true,
     "popup: switch knob actually moves between states (" + JSON.stringify(popup.knobCheck) + ")"],
    [popup.knobCheck === null || popup.knobCheck.inside === true,
     "popup: switch knob stays inside its track"],
    [popup.isFixedPopup === true, "popup: fixed-width layout detected"],
    [popup.signature !== null, "popup: Nerdy Prince signature present"],
    [popup.signature && popup.signature.visible,
     "popup: signature is laid out and visible (" + JSON.stringify(popup.signature) + ")"],
    [popup.signature && /نردی پرینس/.test(popup.signature.name || ''),
     "popup: signature carries the author name"],
    [popup.signature && /NERDY PRINCE/i.test(popup.signature.role || ''),
     "popup: signature carries the latin wordmark"],
    [popup.signature && popup.signature.glyph === true,
     "popup: signature renders the NP monogram glyph"],
    [popup.signature && popup.signature.overlaps.length === 0,
     "popup: signature does not overlap content (hit " + JSON.stringify(popup.signature && popup.signature.overlaps) + ")"],
    [options.signature !== null, "options: Nerdy Prince signature present"],
    [options.signature && options.signature.visible,
     "options: signature is laid out and visible (" + JSON.stringify(options.signature) + ")"],
    [options.signature && options.signature.glyph === true,
     "options: signature renders the NP monogram glyph"],
    [options.signature && options.signature.overlaps.length === 0,
     "options: signature does not overlap content (hit " + JSON.stringify(options.signature && options.signature.overlaps) + ")"],
    [optionsDark.signature && optionsDark.signature.visible,
     "options narrow: signature still visible"],
    [optionsDark.signature && optionsDark.signature.overlaps.length === 0,
     "options narrow: signature does not overlap content (hit " + JSON.stringify(optionsDark.signature && optionsDark.signature.overlaps) + ")"],
    [popup.w === 384, "popup: renders at its declared 384px width (got " + popup.w + ")"],
    [popup.pageScrollOverflow === 0, "popup: no page-level horizontal scroll"],
    [options.pageScrollOverflow === 0, "options: no page-level horizontal scroll"],
    [popup.strays.length === 0, "popup: no element outside the viewport (" + JSON.stringify(popup.strays) + ")"],
    [options.strays.length === 0, "options: no element outside the viewport (" + JSON.stringify(options.strays) + ")"],
    [optionsDark.strays.length === 0, "options narrow: no element outside the viewport (" + JSON.stringify(optionsDark.strays) + ")"],
    // The bound is a runaway-layout guard, not a size budget: the popup gained
    // the ten-step protection dial and its per-site button, which is a real
    // row, so the ceiling moved with it (it scrolled before this too).
    [popup.bodyH > 560 && popup.bodyH < 1500, "popup: content height is sane (" + popup.bodyH + "px)"],
    [popup.clipped.length === 0,
     "popup: no value is truncated (" + JSON.stringify(popup.clipped) + ")"],
    [options.clipped.length === 0,
     "options: no value is truncated (" + JSON.stringify(options.clipped) + ")"],
    // machine data must stay LTR and isolated inside the RTL shell
    [popup.bidi.checked > 0, "popup: machine-value elements found (" + popup.bidi.checked + ")"],
    [popup.bidi.bad.length === 0,
     "popup: every machine value is LTR-isolated (" + JSON.stringify(popup.bidi.bad) + ")"],
    [options.bidi.checked > 0, "options: machine-value elements found (" + options.bidi.checked + ")"],
    [options.bidi.bad.length === 0,
     "options: every machine value is LTR-isolated (" + JSON.stringify(options.bidi.bad) + ")"],
    [optionsDark.bidi.bad.length === 0,
     "options narrow: every machine value is LTR-isolated (" + JSON.stringify(optionsDark.bidi.bad) + ")"],
    [popup.coordsRendered === null || popup.coordsRendered.numeric === false ||
     popup.coordsRendered.ordered === true,
     "popup: coordinate pair paints in reading order (" + JSON.stringify(popup.coordsRendered) + ")"],
    [popup.coordsRendered === null || popup.coordsRendered.numeric === false ||
     popup.coordsRendered.clean === true,
     "popup: coordinate separator has no stray space (" + JSON.stringify(popup.coordsRendered) + ")"],
    [popup.flagGlyphs === 0,
     "popup: no flag-glyph placeholder in the hero (" + popup.flagGlyphs + ")"],
    [popup.geoCountry !== null, "popup: exit country cell exists"],
    [popup.countryRendered === null || popup.countryRendered === true,
     "popup: country cell paints country before the code"],
    [options.panelH && options.panelH > options.pcBodyH,
     "options: panel box wraps its body (" + options.panelH + " >= " + options.pcBodyH + ")"],
    // Watermarks are decoration on the backdrop. They may pass behind an
    // opaque card; they must never be readable through a tinted control.
    [popup.watermarkClearance.measured > 0,
     "popup: watermark clearance measured (" + popup.watermarkClearance.measured + " translucent targets)"],
    [popup.watermarkClearance.hits.length === 0,
     "popup: no watermark reads through a control (" + JSON.stringify(popup.watermarkClearance.hits) + ")"],
    [options.watermarkClearance.measured > 0,
     "options: watermark clearance measured (" + options.watermarkClearance.measured + " translucent targets)"],
    [options.watermarkClearance.hits.length === 0,
     "options: no watermark reads through a control (" + JSON.stringify(options.watermarkClearance.hits) + ")"],
    [optionsDark.watermarkClearance.hits.length === 0,
     "options narrow: no watermark reads through a control (" + JSON.stringify(optionsDark.watermarkClearance.hits) + ")"]
  ];
  let bad = 0;
  for (const [cond, label] of assertions) {
    if (cond) console.log("  ok  " + label);
    else { bad++; console.log("  FAIL " + label); }
  }

  console.log("\n=== page errors ===");
  if (!problems.length) console.log("  ok  no console errors / uncaught exceptions");
  else { bad += problems.length; for (const p of problems) console.log("  FAIL " + p); }

  console.log("\n" + (assertions.length + (problems.length ? 0 : 1) - bad) + "/" +
    (assertions.length + 1) + " checks passed");
  process.exitCode = bad ? 1 : 0;
} catch (e) {
  console.error("UI shot run failed: " + e.message);
  process.exitCode = 2;
} finally {
  try { if (cdp && cdp.ws) cdp.ws.close(); } catch (e) {}
  try { chrome.kill(); } catch (e) {}
  await sleep(900);
  try {
    if (process.platform === "win32") {
      spawnSync("powershell.exe", ["-NoProfile", "-Command",
        "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | " +
        "Where-Object { $_.CommandLine -match 'asg-ui-profile' } | " +
        "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"],
        { stdio: "ignore" });
    } else {
      const r = spawnSync("pgrep", ["-f", "asg-ui-profile"], { encoding: "utf8" });
      for (const pid of String(r.stdout || "").split(/\s+/)) {
        const p = parseInt(pid, 10);
        if (p && p !== process.pid) { try { process.kill(p, "SIGKILL"); } catch (e) {} }
      }
    }
  } catch (e) {}
}
