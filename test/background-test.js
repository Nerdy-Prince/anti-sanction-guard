// background-test.js - loads background.js into a vm with a chrome shim
// and verifies: PAC generation + Iranian-DIRECT routing, warm-up
// kill-switch, down/restore transitions, not-tunneled detection,
// exit-geo derivation, Accept-Language sync, settings backfill.
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const SRC = path.join(__dirname, "..", "background.js");
const REAL_IP = "198.51.100.1";
const EXIT_IP = "203.0.113.9";
const EXIT_IP6 = "2001:db8:85a3::8a2e:370:7334"; // RFC 5737 doc-range IPv6

let failures = 0;
let checks = 0;
function ok(cond, label) {
  checks++;
  if (cond) console.log("  ok  " + label);
  else { failures++; console.log("  FAIL " + label); }
}

function makeChrome() {
  const store = {};
  const dynamicRules = [];
  const notifications = [];
  const alarmCalls = [];
  const storageListeners = [];
  const proxyChangeListeners = [];
  let proxyValue = null;
  let proxyLevel = "controlled_by_this_extension";
  let webrtcPolicy = null;
  let geolocationEnabled = true;

  const sessionStore = {};
const chrome = {
    runtime: {
      id: "test-extension-id",
      lastError: null,
      onInstalled: { addListener() {} },
      onStartup: { addListener() {} },
      onMessage: { addListener() {} },
      sendMessage: (msg) => Promise.resolve({ ok: true })
    },
    storage: {
      session: {
        async get(k) {
          const out = {};
          if (typeof k === "string") { if (k in sessionStore && sessionStore[k] !== undefined) out[k] = JSON.parse(JSON.stringify(sessionStore[k])); }
          else if (Array.isArray(k)) { for (const x of k) if (x in sessionStore && sessionStore[x] !== undefined) out[x] = JSON.parse(JSON.stringify(sessionStore[x])); }
          else if (k == null) { for (const x of Object.keys(sessionStore)) if (sessionStore[x] !== undefined) out[x] = JSON.parse(JSON.stringify(sessionStore[x])); }
          return out;
        },
        async set(obj) {
          for (const [k, v] of Object.entries(obj)) {
            sessionStore[k] = JSON.parse(JSON.stringify(v));
          }
        },
        async remove(keys) {
          for (const k of (Array.isArray(keys) ? keys : [keys])) delete sessionStore[k];
        }
      },
      local: {
        async get(k) {
          const out = {};
          if (typeof k === "string") { if (k in store && store[k] !== undefined) out[k] = JSON.parse(JSON.stringify(store[k])); }
          else if (Array.isArray(k)) { for (const x of k) if (x in store && store[x] !== undefined) out[x] = JSON.parse(JSON.stringify(store[x])); }
          else if (k == null) { for (const x of Object.keys(store)) if (store[x] !== undefined) out[x] = JSON.parse(JSON.stringify(store[x])); }
          return out;
        },
        async set(obj) {
          const changes = {};
          for (const [k, v] of Object.entries(obj)) {
            changes[k] = { oldValue: store[k], newValue: JSON.parse(JSON.stringify(v)) };
            store[k] = JSON.parse(JSON.stringify(v));
          }
          for (const fn of storageListeners) fn(changes, "local");
        }
      },
      onChanged: { addListener(fn) { storageListeners.push(fn); } }
    },
    proxy: {
      settings: {
        async set({ value }) {
          proxyValue = JSON.parse(JSON.stringify(value));
        },
        async get() { return { value: proxyValue ? JSON.parse(JSON.stringify(proxyValue)) : null, levelOfControl: proxyLevel }; },
        clear() { proxyValue = { mode: "direct" }; },
        onChange: { addListener(fn) { proxyChangeListeners.push(fn); } }
      }
    },
    declarativeNetRequest: {
      async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
        for (const id of removeRuleIds) {
          const i = dynamicRules.findIndex((r) => r.id === id);
          if (i >= 0) dynamicRules.splice(i, 1);
        }
        for (const rule of addRules) {
          const i = dynamicRules.findIndex((x) => x.id === rule.id);
          if (i >= 0) dynamicRules.splice(i, 1);
          dynamicRules.push(JSON.parse(JSON.stringify(rule)));
        }
      },
      async getDynamicRules() { return dynamicRules.map((r) => JSON.parse(JSON.stringify(r))); }
    },
    privacy: {
      network: {
        webRTCIPHandlingPolicy: {
          async set({ value }) { webrtcPolicy = value; },
          async clear() { webrtcPolicy = null; },
          async get() {
            return { value: webrtcPolicy || "default", levelOfControl: "controlled_by_this_extension" };
          }
        },
        geolocationEnabled: {
          async set({ value }) { geolocationEnabled = value; },
          async get() { return { value: geolocationEnabled || true, levelOfControl: "controlled_by_this_extension" }; }
        }
      }
    },
    alarms: {
      create(name, info) { alarmCalls.push({ name, info: JSON.parse(JSON.stringify(info || {})) }); },
      async clear() { return true; },
      onAlarm: { addListener() {} }
    },
    action: {
      async setBadgeText() {}, async setBadgeBackgroundColor() {}, async setBadgeTextColor() {}
    },
    notifications: {
      async create(id, opts) { notifications.push(opts); return id; }
    },
    webRequest: { onErrorOccurred: { addListener() {} } },
    webNavigation: {
      onCommitted: { addListener() {} },
      onCreatedNavigationTarget: { addListener() {} },
      async getAllFrames({ tabId }) {
        // Return a single main frame for the tab
        return [{ tabId, frameId: 0, documentId: `doc-${tabId}`, url: "https://example.com/" }];
      }
    },
    tabs: {
      async query({ url }) {
        // Return a single test tab
        return [{ id: 1, url: "https://example.com/", title: "Test" }];
      },
      onRemoved: { addListener() {} }
    },
    scripting: {
      async executeScript({ target, files, func, args, world }) {
        // Mock executeScript - just track calls
        return [{ frameId: target.frameIds?.[0] || 0, result: null }];
      }
    },
    management: { async getAll() { return []; }, async setEnabled() {} }
  };

  return {
    chrome,
    store,
    sessionStore,
    dynamicRules,
    notifications,
    alarmCalls,
    getProxy: () => proxyValue,
    fireProxyChange: () => { for (const fn of proxyChangeListeners) { try { fn(); } catch (e) {} } },
    setProxyLevel: (lv) => { proxyLevel = lv; },
    getPolicy: () => webrtcPolicy,
    getGeolocation: () => geolocationEnabled
  };
}

function textResp(text) {
  return { ok: true, status: 200, text: async () => text, json: async () => JSON.parse(text) };
}
function jsonResp(obj) {
  const text = JSON.stringify(obj);
  return { ok: true, status: 200, text: async () => text, json: async () => obj };
}

async function main() {
  const env = makeChrome();
  let fetchMode = "up"; // up | down | leak | outage | ipv6 | boguscc
  let bogusCc = "T1"; // pseudo-code answered in boguscc mode (NN cycle 8)
  const hostLog = []; // every fetch URL, for probe-count assertions (NN cycle 5)
  // A real TUN/system-proxy carries traffic at the OS level regardless of the
  // chrome.proxy mode the extension sets. The fake network keys "tunneled" on
  // mode==="pac_script", so system-mode sections flip this to model a live OS
  // tunnel (the whole point of the system-route fix).
  let systemTunnelActive = false;

  const fetchStub = async (url) => {
    hostLog.push(String(url));
    const mode = env.getProxy() && env.getProxy().mode;
    const tunneled = mode === "pac_script" || (mode === "system" && systemTunnelActive);
    const u = String(url);

    // When not tunneled (initial real IP measurement), return JSON for ipapi.co
    if (!tunneled && u.indexOf("ipapi.co") !== -1) {
      return jsonResp({ ip: REAL_IP, country_code: "IR", country: "Iran", country_name: "Iran", city: "Tehran", latitude: 35.6892, longitude: 51.3890, timezone: "Asia/Tehran", org: "Iran ISP", isp: "Iran ISP", asn: "AS12345" });
    }
    if (!tunneled && u.indexOf("ipinfo.io") !== -1) {
      return jsonResp({ ip: REAL_IP, country: "IR", city: "Tehran", loc: "35.6892,51.3890", org: "Iran ISP AS12345", timezone: "Asia/Tehran" });
    }
    if (!tunneled && u.indexOf("ipify.org") !== -1) {
      return jsonResp({ ip: REAL_IP });
    }
    if (!tunneled && u.indexOf("ifconfig.me") !== -1) {
      return jsonResp({ ip_addr: REAL_IP, country_code: "IR", city: "Tehran", isp: "Iran ISP", latitude: 35.6892, longitude: 51.3890 });
    }
    // ipwho.is must also answer with the real (Iranian) exit when not tunneled,
    // or a bare system-mode apply would see a "foreign" answer from one provider
    // and wrongly believe an OS tunnel is present.
    if (!tunneled && u.indexOf("ipwho.is") !== -1) {
      return jsonResp({ success: true, ip: REAL_IP, country_code: "IR", country: "Iran",
        city: "Tehran", latitude: 35.6892, longitude: 51.3890, timezone: { id: "Asia/Tehran" },
        connection: { isp: "Iran ISP", asn: 12345 } });
    }

    if (fetchMode === "down") throw new Error("net::ERR_PROXY_CONNECTION_FAILED");
    // Provider outage: every endpoint ANSWERS (HTTP 429) but yields no
    // country. The route demonstrably carried the request to a foreign
    // server, so this must never seal a proven tunnel (NN cycle 3).
    if (fetchMode === "outage") return { ok: false, status: 429, text: async () => "Too Many Requests", json: async () => ({}) };
    // Handle both ipwho.is and ipapi.co
    if (u.indexOf("ipwho.is") !== -1) {
      if (fetchMode === "leak") return jsonResp({ success: true, ip: REAL_IP });
      return jsonResp({
        success: true, ip: fetchMode === "ipv6" ? EXIT_IP6 : EXIT_IP, country_code: fetchMode === "boguscc" ? bogusCc : "RU", country: "Russia",
        city: "Moscow", latitude: 55.7558, longitude: 37.6173,
        timezone: { id: "Europe/Moscow" }, connection: { isp: "TestNet", asn: 64500 }
      });
    }
    if (u.indexOf("ipapi.co") !== -1) {
      if (fetchMode === "leak") return jsonResp({ ip: REAL_IP, country_code: "IR", country: "Iran" });
      return jsonResp({
        ip: fetchMode === "ipv6" ? EXIT_IP6 : EXIT_IP, country_code: fetchMode === "boguscc" ? bogusCc : "RU", country: "Russia", country_name: "Russia",
        city: "Moscow", latitude: 55.7558, longitude: 37.6173,
        timezone: "Europe/Moscow", org: "TestNet", isp: "TestNet", asn: "AS64500"
      });
    }
    if (u.indexOf("ipinfo.io") !== -1) {
      if (fetchMode === "leak") return jsonResp({ ip: REAL_IP, country: "IR" });
      return jsonResp({
        ip: fetchMode === "ipv6" ? EXIT_IP6 : EXIT_IP, country: fetchMode === "boguscc" ? bogusCc : "RU", city: "Moscow", loc: "55.7558,37.6173",
        org: "TestNet AS64500", timezone: "Europe/Moscow"
      });
    }
    if (u.indexOf("ipify.org") !== -1) {
      return jsonResp({ ip: fetchMode === "ipv6" ? EXIT_IP6 : (fetchMode === "leak" ? REAL_IP : EXIT_IP) });
    }
    if (u.indexOf("api.ip.sb") !== -1) {
      if (fetchMode === "boguscc") {
        return jsonResp({ ip: EXIT_IP, country_code: bogusCc, country: "Nowhere", city: "Somewhere", latitude: 1.5, longitude: 2.5, timezone: "Europe/Moscow", isp: "TestNet", organization: "Test org" });
      }
      return jsonResp({
        ip: fetchMode === "ipv6" ? EXIT_IP6 : EXIT_IP, country_code: "RU", country: "Russia", city: "Moscow", latitude: 55.7558, longitude: 37.6173,
        timezone: "Europe/Moscow", isp: "TestNet", organization: "Test org"
      });
    }
    if (u.indexOf("ifconfig.me") !== -1) {
      if (fetchMode === "leak") return jsonResp({ ip_addr: REAL_IP, country_code: "IR", city: "Tehran", isp: "Iran ISP", latitude: 35.6892, longitude: 51.3890 });
      return jsonResp({
        ip_addr: fetchMode === "ipv6" ? EXIT_IP6 : EXIT_IP, country_code: fetchMode === "boguscc" ? bogusCc : "RU", city: "Moscow", isp: "TestNet", latitude: 55.7558, longitude: 37.6173
      });
    }
    if (fetchMode === "leak") return textResp("ip=" + REAL_IP + "\nloc=IR\n");
    return textResp("ip=" + EXIT_IP + "\nloc=RU\n");
  };

  class AbortControllerShim {
    constructor() { this.signal = { aborted: false }; }
    abort() { this.signal.aborted = true; }
  }

  const ctx = {
    console, fetch: fetchStub, chrome: env.chrome,
    setTimeout, clearTimeout, setInterval, clearInterval,
    AbortController: AbortControllerShim,
    self: {}
  };
  ctx.globalThis = ctx;
  ctx.self = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(SRC, "utf8"), ctx, { filename: "background.js" });
  const hooks = ctx.__hooks();
  const tick = () => new Promise((r) => setTimeout(r, 20));

  // ---- 1. initial apply: warm-up block + PAC + baseline ----
  // Seed PROXY mode for this first half of the suite: these sections exercise
  // the extension's own PAC route (proxy-VPN mode), where the extension DOES own
  // the browser proxy. System mode (where an OS tunnel owns the route and the
  // extension must never install its own PAC) is covered separately below in
  // "system mode never overrides the OS route".
  // Write DIRECTLY into the store (not via storage.local.set) so the change
  // listener does not fire an extra applyAll before the one under test.
  env.store.settings = {
    ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
    tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy" }
  };
  await hooks.applyAll();
  await tick();
  console.log("initial apply");
  const pac = env.getProxy();
  ok(pac && pac.mode === "pac_script", "PAC mode applied");
  ok(pac.pacScript.data.indexOf("SOCKS5 127.0.0.1:10808") !== -1, "PAC routes to SOCKS5");
  ok(pac.pacScript.data.indexOf('".ir"') !== -1, "PAC carries the .ir DIRECT rule");
  ok(pac.pacScript.mandatory === true,
    "PAC is mandatory: a broken PAC fails closed instead of silently falling back to DIRECT");
  // The probe alarm has to be a repeating one. A one-shot alarm that any probe
  // path forgets to reschedule ends all probing - silently, with the UI still
  // claiming protection - which is the failure this asserts against.
  env.alarmCalls.length = 0;
  hooks.scheduleProbe({ tunnel: { probeIntervalSec: 30 } });
  const lastProbe = env.alarmCalls[env.alarmCalls.length - 1];
  ok(lastProbe && lastProbe.name === hooks.PROBE_ALARM && lastProbe.info.periodInMinutes === 0.5,
    "probe alarm repeats every 30 s (periodInMinutes set, not a one-shot)");
  ok(lastProbe && lastProbe.info.delayInMinutes === lastProbe.info.periodInMinutes,
    "probe alarm delay equals its period");
  hooks.scheduleProbe({ tunnel: { probeIntervalSec: 4 } });
  ok(env.alarmCalls[env.alarmCalls.length - 1].info.periodInMinutes === 0.5,
    "a sub-30 s request is clamped to Chrome's 0.5 min floor, not written as a value Chrome ignores");
  ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID), "warm-up block armed before first probe");
  // The armed block must not seal LAN / intranet hosts the PAC sends DIRECT.
  const localAllows = env.dynamicRules.filter((r) => r.id >= 200 && r.id < 210 && r.action && r.action.type === "allow");
  ok(localAllows.length >= 3,
    "kill-switch arms positive allow rules for loopback/RFC1918/plain hosts (got " + localAllows.length + ")");
  ok(localAllows.some((r) => /192\\.168/.test(r.condition.regexFilter)) &&
     localAllows.some((r) => /127\\./.test(r.condition.regexFilter)),
    "the local-allow regexes cover loopback and private IPv4");
  ok(env.getPolicy() === "disable_non_proxied_udp", "WebRTC policy applied");
  let rt = await hooks.getRuntime();
  ok(rt.realIp === REAL_IP, "real-IP baseline measured while direct");
  ok(rt.tunnelState === "warmup", "tunnel state = warmup");

  // ---- 2. first successful probe lifts the block ----
  await hooks.probeCycle();
  await tick();
  console.log("probe up");
  rt = await hooks.getRuntime();
  ok(rt.tunnelState === "up", "tunnel state = up");
  ok(rt.exitIp === EXIT_IP, "exit IP captured through tunnel");
  ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID), "block removed after success");
  ok(rt.exitCountry === "RU", "exit country detected = RU");
  ok(rt.exitTimezone === "Europe/Moscow", "timezone derived from geo API");
  ok(rt.exitCity === "Moscow", "city captured");
  ok(typeof rt.exitLat === "number" && rt.exitLat > 55, "latitude captured");
  await tick(); // geo->Accept-Language sync listener
  let rules = await env.chrome.declarativeNetRequest.getDynamicRules();
  const al = rules.find((r) => r.id === hooks.DNR_AL_ID);
  ok(!!al, "Accept-Language rule exists");
  ok(al && al.action.requestHeaders[0].value.indexOf("ru-RU") === 0,
    "Accept-Language follows exit country (ru-RU)");
  ok(al && al.condition.excludedRequestDomains.indexOf("ir") !== -1,
    "Iranian domains excluded from header spoof");
  // digikala.com is an Iranian host with a .com name. Deriving the exclusion list
  // from the bypass list with a ".ir" substring test left it rewritten: the page
  // ran native (real locale in JS) while the wire said ja-JP.
  ok(al && al.condition.excludedRequestDomains.indexOf("digikala.com") !== -1,
    "header rule exempts Iranian hosts with non-.ir names (digikala.com)");
  ok(al && !/::|\[/.test((al.condition.excludedRequestDomains || []).join(",")),
    "header rule contains no IPv6 literals");
  // Compat mode is off by default, so the header rule must not ship the
  // sensitive-site list as exemptions: those hosts would keep the browser's real
  // locale in Accept-Language while their page JS reports the spoofed one.
  ok(al && !(al.condition.excludedRequestDomains || []).some((d) => /google|youtube|github|microsoft|apple|atlassian/i.test(d)),
    "header rule carries no compat exemptions while compat mode is off");
  // Proven in Chrome 153: a modifyHeaders rule without resourceTypes is not
  // applied to the top-level document at all, which leaves every site reading
  // the browser's real language on the one request it always sees.
  ok(al && Array.isArray(al.condition.resourceTypes) && al.condition.resourceTypes.includes("main_frame"),
    "header rule covers main_frame (documents are the request sites see first)");
  ok(al && ["image", "script", "stylesheet", "font", "xmlhttprequest"].every((t) => al.condition.resourceTypes.indexOf(t) !== -1),
    "header rule covers subresources as well as documents");

  // ---- 3. checks summary in healthy state ----
  let s = await hooks.getSettings();
  // Build profile from runtime for checks
  const profileForChecks = hooks.effectiveProfile(s, { exitIp: rt.exitIp, exitCountry: rt.exitCountry, exitCity: rt.exitCity, exitTimezone: rt.exitTimezone, exitLanguage: rt.exitLanguage, exitLat: rt.exitLat, exitLng: rt.exitLng });
  let checksOut = await hooks.buildChecks(s, profileForChecks, { ip: rt.exitIp, countryCode: rt.exitCountry }, rt.vpnDetected, rt.vpnAdapterActive, rt);
  const getCheck = (id) => checksOut.find(c => c.id === id);
  ok(getCheck("tunnel")?.ok, "check: tunnel up");
  ok(getCheck("ip")?.ok, "check: exit != real");
  ok(getCheck("webrtc")?.ok, "check: webrtc policy");
  ok(getCheck("timezone")?.ok, "check: timezone matches exit");
  ok(getCheck("language")?.ok, "check: language matches exit");
  ok(getCheck("acceptLanguage")?.ok, "check: accept-language rule");
  ok(getCheck("dns")?.ok, "check: remote DNS (socks5)");
  ok(getCheck("killSwitch")?.ok, "check: kill-switch armed but open");

  // ---- 3c. campaign invariants: the probe allowlist must cover every host the
  // engine actually probes, or an armed block can seal its own recovery. This is
  // the regression guard for the v3.5 fix (the list used to omit api.ip.sb,
  // api.country.is and all five RDAP registries).
  console.log("campaign invariants");
  {
    const covered = hooks.PROBE_DOMAINS;
    const must = ["ipapi.co", "ipwho.is", "api.ip.sb", "ipinfo.io", "ifconfig.me",
      "api.ipify.org", "api.country.is", "rdap.arin.net", "rdap.db.ripe.net",
      "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net"];
    const missing = must.filter((h) => covered.indexOf(h) === -1);
    ok(missing.length === 0, "probe allowlist covers every probed host (missing: " + missing.join(",") + ")");
    // The PAC scheme keyword for https must be HTTPS, never plaintext PROXY.
    const pacHttps = hooks.buildPacScript(
      { scheme: "https", host: "127.0.0.1", port: 8443 }, []);
    ok(/HTTPS 127\.0\.0\.1:8443/.test(pacHttps), "https proxy emits the PAC HTTPS keyword");
  }

  // ---- 4. proxy dies -> block ----
  fetchMode = "down";
  await hooks.probeCycle();
  await hooks.probeCycle();
  rt = await hooks.getRuntime();
  console.log("probe down");
  ok(rt.tunnelState === "down", "tunnel state = down after tolerance");
  ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID), "kill-switch block ACTIVE while down");
  // The recovery probes must survive the block; otherwise the block is
  // permanent by construction (the tunnel can never be seen healthy again).
  {
    const allow = env.dynamicRules.find((r) => r.id === hooks.DNR_PROBE_ALLOW_ID);
    ok(allow && allow.action && allow.action.type === "allow" &&
      allow.priority > (env.dynamicRules.find((r) => r.id === hooks.DNR_BLOCK_ID) || {}).priority,
      "a higher-priority allow rule keeps the probe endpoints reachable while the block is armed");
    ok(allow && Array.isArray(allow.condition?.requestDomains) &&
      allow.condition.requestDomains.indexOf("ipapi.co") !== -1 &&
      allow.condition.requestDomains.indexOf("api.ipify.org") !== -1,
      "probe allow rule covers the exit/geo endpoints");
  }
  const blockRuleObj = env.dynamicRules.find((r) => r.id === hooks.DNR_BLOCK_ID);
  const excluded = blockRuleObj?.condition?.excludedRequestDomains || [];
  console.log("  DEBUG: excludedRequestDomains =", JSON.stringify(excluded));
  ok(blockRuleObj && Array.isArray(excluded) &&
    excluded.indexOf("ir") !== -1 &&
    excluded.indexOf("digikala.com") !== -1,
    "kill-switch exempts Iranian DIRECT domains");
  // The PAC sends every IRANIAN_DOMAINS entry DIRECT, including Iranian sites
  // with non-.ir names. Any of them missing here is blocked exactly when the
  // tunnel is down - the one moment the DIRECT rule exists to keep them open.
  ok(["varzesh3.com", "torob.com", "bamilo.com", "sheypoor.com", "tasnimnews.com"].every((d) => excluded.indexOf(d) !== -1),
    "kill-switch exempts every non-.ir Iranian domain the PAC sends DIRECT");
  ok(excluded.indexOf("localhost") !== -1 && excluded.indexOf("127.0.0.1") === -1,
    "kill-switch exempts intranet names but no IP literals");
  ok(blockRuleObj && !/::|\[/.test((blockRuleObj.condition.excludedRequestDomains || []).join(",")),
    "block rule contains no IPv6 literals (would invalidate the rule)");
  // The kill-switch must not exempt the sensitive-site list by default: when the
  // tunnel is down those exemptions are the difference between "blocked" and
  // "loaded over the real connection".
  ok(!excluded.some((d) => /google|youtube|github|microsoft|apple|atlassian|cloudflare|amazonaws|azure/i.test(d)),
    "kill-switch carries no compat exemptions while compat mode is off");
  ok(blockRuleObj && blockRuleObj.condition.excludedInitiatorDomains[0] === "test-extension-id",
    "block rule exempts own probes (initiator)");
  ok(env.dynamicRules.some((r) => r.id === hooks.DNR_AL_ID),
    "language rule is still installed while the tunnel is down (re-armed after the block rule)");
  ok(env.notifications.length === 1, "one down notification");
  checksOut = await hooks.buildChecks(await hooks.getSettings(), hooks.effectiveProfile(await hooks.getSettings(), { exitIp: rt.exitIp, exitCountry: rt.exitCountry, exitCity: rt.exitCity, exitTimezone: rt.exitTimezone, exitLanguage: rt.exitLanguage, exitLat: rt.exitLat, exitLng: rt.exitLng }), { ip: rt.exitIp, countryCode: rt.exitCountry }, rt.vpnDetected, rt.vpnAdapterActive, rt);
  ok(checksOut.find(c => c.id === "killSwitch")?.ok, "check: kill-switch active while down");
  ok(!checksOut.find(c => c.id === "tunnel")?.ok, "check: tunnel reported down");

  // ---- 5. proxy returns -> automatic restore ----
  fetchMode = "up";
  await hooks.probeCycle();
  rt = await hooks.getRuntime();
  console.log("probe restored");
  ok(rt.tunnelState === "up", "tunnel restored");
  ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID), "block removed on restore");
  ok(env.notifications.length === 2, "one restore notification");

  // ---- 6. not-tunneled (proxy answers but traffic escapes) ----
  fetchMode = "leak";
  await hooks.probeCycle();
  await hooks.probeCycle();
  rt = await hooks.getRuntime();
  console.log("not-tunneled");
  ok(rt.tunnelState === "down", "exit IP == real IP treated as failure");
  ok(rt.lastProbeError === "not-tunneled", "failure reason recorded");
  ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID), "blocked on not-tunneled");
  fetchMode = "up";
  await hooks.probeCycle();

  // ---- 6b. a proven tunnel survives a single transient probe miss ----
  // Regression: the warm-up branch used to re-arm the block on the FIRST failed
  // probe even when the tunnel had been proven up, so a 4 s timeout on a slow
  // link sealed the browser for a whole interval - the "it keeps disconnecting
  // for no reason" report.
  console.log("transient probe miss on a proven tunnel");
  rt = await hooks.getRuntime();
  ok(rt.tunnelState === "up", "tunnel is up before the transient miss");
  fetchMode = "down";
  await hooks.probeCycle();               // exactly one failed cycle
  rt = await hooks.getRuntime();
  ok(rt.failCount === 1, "one failure counted");
  ok(rt.tunnelState === "up", "a single miss keeps the last-good state (no flap)");
  ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
    "a single miss does NOT arm the kill-switch on a proven tunnel");
  await hooks.probeCycle();               // second failure reaches tolerance
  rt = await hooks.getRuntime();
  ok(rt.tunnelState === "down", "repeated failures still seal after tolerance");
  fetchMode = "up";
  await hooks.probeCycle();
  rt = await hooks.getRuntime();
  ok(rt.tunnelState === "up", "tunnel recovers");

  // ---- 6c. one rogue geo answer must not seal a healthy exit ----
  // Regression: a single provider reporting IR sealed the browser. A real leak
  // needs an IR majority among the respondents.
  console.log("IR provider consensus");
  {
    const realFetch = ctx.fetch;
    // Two foreign providers + one stale IR answer: NOT a leak.
    ctx.fetch = async (url) => {
      const u = String(url);
      if (u.indexOf("ipapi.co") !== -1) {
        return jsonResp({ ip: "203.0.113.9", country_code: "IR", country: "Iran" });
      }
      if (u.indexOf("ipwho.is") !== -1) {
        return jsonResp({ success: true, ip: "203.0.113.9", country_code: "RU", country: "Russia" });
      }
      if (u.indexOf("ipinfo.io") !== -1) {
        return jsonResp({ ip: "203.0.113.9", country: "RU" });
      }
      return null;
    };
    const oneIr = await hooks.probeExitEndpoints();
    ok(oneIr && oneIr.countryCode === "RU" && !oneIr.leak,
      "one stale IR answer among foreign reporters is not a leak");
    // Every provider says IR: a real leak.
    ctx.fetch = async () => jsonResp({ ip: "198.51.100.1", country_code: "IR", country: "Iran" });
    const allIr = await hooks.probeExitEndpoints();
    ok(allIr && allIr.countryCode === "IR" && allIr.leak === true,
      "a unanimous IR answer is reported as a leak");
    ctx.fetch = realFetch;
  }

  // ---- 7. disabled -> system mode, no block, policy cleared ----
  s = await hooks.getSettings();
  s.enabled = false;
  await env.chrome.storage.local.set({ settings: s });
  await hooks.applyAll();
  await tick();
  console.log("disabled");
  // Disabled must hand the proxy back to the OS ("system"), never pin it to
  // "direct": forcing direct overrides an OS-level proxy/VPN the user relies on
  // and would silently drop a working v2rayN/Clash setup to a direct connection.
  ok(env.getProxy().mode === "system", "disabled => system mode (OS keeps its proxy)");
  ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID), "no block while disabled");
  ok(env.getPolicy() === null, "webrtc policy cleared while disabled");
  rt = await hooks.getRuntime();
  ok(rt.tunnelState === "off", "tunnel state off");

  // ---- 8. site config logic ----
  console.log("site config");
  s = await hooks.getSettings();
  s.enabled = true;
  rt = await hooks.getRuntime();
  let site = hooks.computeSiteCfg("digikala.com", s, rt);
  ok(site.disabled === true && site.reason === "direct", "Iranian site -> spoof off (native, consistent)");
  site = hooks.computeSiteCfg("mail.ir", s, rt);
  ok(site.disabled === true, ".ir subdomain -> spoof off");
  site = hooks.computeSiteCfg("google.com", s, rt);
  ok(site.disabled === false, "foreign site -> spoof on");
  ok(site.timezone === "Europe/Moscow", "foreign site tz = exit tz");
  ok(site.language === "ru-RU", "foreign site lang = exit lang");
  ok(site.geoLat === 55.7558, "foreign site geo = exit coords");
  ok(site.geoMode === "proxy", "geolocation mode = proxy coords");
  // The config the page actually receives reads `geolocation`, not `geoMode`.
  // computeSiteCfg used to publish only geoMode, so this field was undefined
  // and "block" never reached spoof.js (the real geolocation was revealed on a
  // host the user had asked to block). Lock the canonical name too.
  ok(site.geolocation === "proxy", "site config publishes the canonical `geolocation` field");
  {
    const blocked = Object.assign({}, s, { spoof: Object.assign({}, s.spoof, { geolocation: "block" }) });
    const bSite = hooks.computeSiteCfg("google.com", blocked, rt);
    ok(bSite.geolocation === "block" && bSite.geoMode === "block",
      "\"block\" geolocation reaches the page config under both field names");
  }
  // Store the measuredExit structure that effectiveProfile expects
  rt.measuredExit = {
    countryCode: rt.exitCountry,
    timezone: rt.exitTimezone,
    language: rt.exitLanguage,
    lat: rt.exitLat,
    lng: rt.exitLng,
    ip: rt.exitIp,
    city: rt.exitCity
  };
  site = hooks.computeSiteCfg("google.com", Object.assign({}, s, { enabled: false }), rt);
  ok(site.disabled === true, "disabled master switch -> no spoof");

  // ---- 8b. compatibility mode (opt-in, host-scoped) ----
  console.log("compatibility mode");
  ok(!hooks.DEFAULT_SETTINGS.webrtc.policy.includes("proxy_only"),
    "default WebRTC policy is a valid chrome.privacy value");
  // OFF by default. The list used to be applied regardless of the switch, so a
  // visit to google.com got the PAC's DIRECT route *and* the unmasked WebGL
  // renderer: an IP leak and a hardware leak on the same page, with the spoofed
  // locale still claiming to be elsewhere.
  ok(hooks.DEFAULT_SETTINGS.spoof.compatMode === false, "compat mode defaults to off");
  ok(hooks.compatSitesFor(hooks.DEFAULT_SETTINGS.spoof).length === 0,
    "no host is treated as compat while the switch is off");
  ok(hooks.compatSitesFor({ compatMode: false, compatSites: ["google.com"] }).length === 0,
    "a configured compat list is inert while the switch is off");
  ok(hooks.compatSitesFor({ compatMode: true }).includes("google.com"),
    "compat mode on -> the sensitive-site list becomes active");
  site = hooks.computeSiteCfg("accounts.google.com", s, rt);
  ok(site.disabled === false && site.compat === false, "google host -> NOT compat by default");
  // Track the default level instead of hardcoding: with compat off, a host must
  // get exactly what the configured protection level asks for and nothing less.
  ok(site.canvasNoise === hooks.DEFAULT_SETTINGS.spoof.canvasNoise &&
    site.webglSpoof === hooks.DEFAULT_SETTINGS.spoof.webglSpoof &&
    site.audioNoise === hooks.DEFAULT_SETTINGS.spoof.audioNoise,
    "default google host keeps exactly the default noise layers (compat is off)");
  ok(site.webrtcMask === true, "default google host keeps WebRTC SDP masking");
  // Opted in: listed hosts relax, unlisted hosts do not, and tz/lang/geo still
  // follow the measured exit node.
  const sCompat = JSON.parse(JSON.stringify(s));
  sCompat.spoof.compatMode = true;
  site = hooks.computeSiteCfg("accounts.google.com", sCompat, rt);
  ok(site.disabled === false && site.compat === true, "compatMode on -> listed host relaxed");
  ok(site.canvasNoise === false && site.webglSpoof === false && site.audioNoise === false,
    "compat stands down canvas/webgl/audio noise");
  ok(site.webrtcMask === false, "compat stands down WebRTC SDP masking");
  ok(site.timezone === "Europe/Moscow" && site.language === "ru-RU",
    "compat STILL aligns timezone/language with the exit node");
  ok(site.geoMode === "proxy", "compat keeps the exit geolocation mode");
  site = hooks.computeSiteCfg("example.com", sCompat, rt);
  ok(site.compat === false && site.canvasNoise === true && site.webrtcMask === true,
    "compatMode on -> unlisted host stays strict (the breach is scoped, not global)");
  // The header rewrite must follow the page decision exactly: exempt the hosts
  // whose page runs native, and nothing else. Compat hosts are still spoofed for
  // tz/lang/geo, and "bypass" hosts still get the full page spoof, so neither may
  // be exempt - otherwise the header contradicts the page on the same request.
  const exempt = hooks.headerExemptDomains();
  ok(exempt.includes("ir") && exempt.includes("snapp.ir") && exempt.includes("digikala.com"),
    "header exemptions = the native Iranian set (incl. non-.ir names)");
  ok(!exempt.some((d) => /google|youtube|github|microsoft|apple|atlassian|cloudflare|amazonaws/i.test(d)),
    "no foreign or compat host is exempt from the header rewrite");
  ok(!exempt.includes("localhost") && !exempt.includes("127.0.0.1") && !exempt.includes("::1"),
    "no IP/localhost entry in the header exemption list");
  await hooks.applyAcceptLanguage("ja-JP,ja;q=0.9", true);
  const alInstalled = (await env.chrome.declarativeNetRequest.getDynamicRules()).find((r) => r.id === hooks.DNR_AL_ID);
  const installedList = (alInstalled && alInstalled.condition.excludedRequestDomains) || [];
  const sameSet = installedList.length === exempt.length &&
    installedList.slice().sort().join("|") === exempt.slice().sort().join("|");
  ok(sameSet, "the installed header rule uses exactly that list (installed=" + installedList.length +
    " expected=" + exempt.length + " only-in-rule=" +
    installedList.filter((d) => !exempt.includes(d)).join(",") + " only-in-helper=" +
    exempt.filter((d) => !installedList.includes(d)).join(",") + ")");
  // The kill-switch exemption set must be derived from the same sources as the PAC:
  // native Iranian hosts + compat (opt-in) + user bypass, with IP literals dropped.
  const blockEx = hooks.blockExemptDomains([], []);
  ok(hooks.headerExemptDomains().every((d) => blockEx.includes(d)),
    "kill-switch exemptions cover the whole native Iranian set");
  const blockExMixed = hooks.blockExemptDomains(["*.example.org", "::1", "10.1.2.3", "localhost"], ["accounts.google.com"]);
  ok(blockExMixed.includes("example.org") && blockExMixed.includes("localhost"),
    "kill-switch exemptions honour bypass hosts and intranet names");
  ok(!blockExMixed.includes("::1") && !blockExMixed.includes("10.1.2.3"),
    "kill-switch exemptions drop IP literals (an IPv6 entry invalidates the rule)");
  ok(blockExMixed.includes("accounts.google.com") && !hooks.blockExemptDomains([], []).includes("accounts.google.com"),
    "compat hosts are spared only when the caller passes the opt-in list");
  // The header rule must be armed before the first probe can send anything:
  // applyAll loads it up-front from the best known language, then corrects it.
  ok(hooks.preProfileAcceptLanguage({ spoof: { language: "ko-KR" } }, {}) === "ko-KR",
    "pre-profile language: an explicit setting wins");
  const measuredSeal = hooks.preProfileSeal({ spoof: {} },
    { exitCountry: "JP", spoofProfile: { acceptLanguage: "ja-JP,ja;q=0.9", measured: true } });
  ok(measuredSeal.value === "ja-JP,ja;q=0.9" && measuredSeal.source === "profile" && measuredSeal.cc === "JP",
    "pre-profile language: a measured profile beats the country guess, and says where it came from");
  // The regression this guards: rt.spoofProfile also holds the *fallback*
  // profile that effectiveProfile() builds out of the device's own settings
  // (measured: false). Sealing a probe with that value puts the host locale on
  // the wire - the exact leak the early seal exists to prevent.
  const unmeasuredSeal = hooks.preProfileSeal({ spoof: {} },
    { spoofProfile: { acceptLanguage: "de-DE,de;q=0.9,en-DE;q=0.8,en;q=0.7" } });
  ok(unmeasuredSeal.value === "en-US,en;q=0.9" && unmeasuredSeal.source === "bootstrap",
    "pre-profile language: an unmeasured (device-derived) profile is never sealed onto the wire");
  ok(hooks.preProfileAcceptLanguage({ spoof: {} }, { exitCountry: "JP" }).indexOf("ja") === 0,
    "pre-profile language: falls back to the last measured exit country");
  ok(hooks.preProfileAcceptLanguage({ spoof: {} }, {}) === "en-US,en;q=0.9",
    "pre-profile language: generic fallback - the machine locale is never the value");
  // The seal trail records every value with its reason, so an observer can tell
  // "still on the previous measured profile" from "the host locale leaked".
  const sealRt = { exitCountry: "JP", spoofProfile: { acceptLanguage: "ja-JP,ja;q=0.9", measured: true } };
  await hooks.sealAcceptLanguage({ spoof: {} }, sealRt, false);
  await hooks.sealAcceptLanguage({ spoof: {} }, sealRt, false);
  ok(Array.isArray(sealRt.alSealHistory) && sealRt.alSealHistory.length === 1 &&
    sealRt.alSealHistory[0].value === "ja-JP,ja;q=0.9" && sealRt.alSealHistory[0].source === "profile",
    "seal trail: one entry per distinct value, with source and country (no duplicates)");
  // REGRESSION (v3.1 fix): the early seal and the measured profile must emit the
  // SAME Accept-Language for a given country. The static GEO_PROFILES.acceptLanguage
  // string disagreed with the derived one (de-DE,de;q=0.9,en-DE… vs …en-US…), so one
  // German exit alternated between two headers and advertised languages
  // navigator.languages never listed. Both paths must now be byte-identical.
  {
    const deEarly = hooks.preProfileSeal({ spoof: {} }, { exitCountry: "DE" }).value;
    const deMeasured = hooks.effectiveProfile(hooks.DEFAULT_SETTINGS, { countryCode: "DE" }).acceptLanguage;
    ok(deEarly === deMeasured,
      "early seal and measured profile agree on Accept-Language for one country (" + deEarly + ")");
    // The header must contain only languages the JS list advertises.
    const deLangs = hooks.effectiveProfile(hooks.DEFAULT_SETTINGS, { countryCode: "DE" }).languages;
    ok(deLangs.every((l) => deEarly.split(",").some((p) => p.trim().split(";")[0] === l)),
      "no wire language is missing from navigator.languages (no en-DE ghost)");
    // Real Chrome on a de-DE system ends its list with the base "en".
    ok(deLangs[deLangs.length - 1] === "en" && deEarly.includes("en;"),
      "a non-English profile ends with the universal trailing en (realism)");
  }
  // Iranian sites stay DIRECT (native) even with compat on
  site = hooks.computeSiteCfg("digikala.com", sCompat, rt);
  ok(site.disabled === true && site.reason === "direct", "Iranian site still DIRECT under compat");

  // ---- 9. PAC functional mini-engine ----
  console.log("PAC engine");
  const pacData = hooks.buildPacScript({ scheme: "socks5", host: "127.0.0.1", port: 10808 }, s.bypass);
  const pacCtx = {
    dnsDomainIs: (host, domain) => host.length >= domain.length &&
      host.indexOf(domain, host.length - domain.length) !== -1,
    isPlainHostName: (host) => host.indexOf(".") === -1,
    shExpMatch: (host, pattern) => {
      // Simple shExpMatch implementation
      const regex = pattern.replace(/\./g, '\\.').replace(/\*/g, '.*');
      return new RegExp('^' + regex + '$').test(host);
    },
    isInNet: (host, pattern, mask) => {
      // Simple isInNet implementation for testing - only handle IPv4
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return false;
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(pattern)) return false;
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(mask)) return false;
      const ipParts = host.split('.').map(Number);
      const patternParts = pattern.split('.').map(Number);
      const maskParts = mask.split('.').map(Number);
      for (let i = 0; i < 4; i++) {
        if ((ipParts[i] & maskParts[i]) !== (patternParts[i] & maskParts[i])) return false;
      }
      return true;
    }
  };
  vm.createContext(pacCtx);
  vm.runInContext(pacData, pacCtx);
  const f = pacCtx.FindProxyForURL;
  ok(f("https://www.google.com/", "www.google.com").includes("SOCKS5 127.0.0.1:10808"),
    "google.com -> tunnel by default (no compat hole in the PAC)");
  ok(!/google\.com|youtube|github/i.test(pacData),
    "default PAC mentions no compat host at all");
  // opt-in compat PAC: listed hosts DIRECT, everything else still tunnelled
  const pacCompatCtx = Object.assign({}, pacCtx);
  vm.createContext(pacCompatCtx);
  vm.runInContext(hooks.buildPacScript({ scheme: "socks5", host: "127.0.0.1", port: 10808 },
    s.bypass, hooks.compatSitesFor({ compatMode: true })), pacCompatCtx);
  const fc = pacCompatCtx.FindProxyForURL;
  ok(fc("https://www.google.com/", "www.google.com") === "DIRECT",
    "compat mode on -> listed host DIRECT in PAC");
  ok(fc("https://x.com/", "x.com").includes("SOCKS5 127.0.0.1:10808"),
    "compat mode on -> unlisted host still tunnelled");
  ok(fc("https://bank.ir/", "bank.ir") === "DIRECT", "compat mode on -> .ir still DIRECT");
  ok(f("https://x.com/", "x.com").includes("SOCKS5 127.0.0.1:10808"), "x.com -> tunnel");
  ok(f("https://digikala.com/", "digikala.com") === "DIRECT", "digikala.com -> DIRECT");
  ok(f("https://www.digikala.com/", "www.digikala.com") === "DIRECT", "www.digikala.com -> DIRECT");
  ok(f("https://bank.ir/", "bank.ir") === "DIRECT", "*.ir -> DIRECT");
  ok(f("http://localhost/", "localhost") === "DIRECT", "localhost -> DIRECT");
  ok(f("http://router/", "router") === "DIRECT", "plain hostname -> DIRECT");
  ok(f("https://notiran.example/", "notiran.example").includes("SOCKS5 127.0.0.1:10808"), "unlisted domain -> tunnel");
  ok(f("http://192.168.1.5/", "192.168.1.5") === "DIRECT", "private LAN 192.168.x -> DIRECT");
  ok(f("http://10.0.0.1/", "10.0.0.1") === "DIRECT", "private LAN 10.x -> DIRECT");
  ok(f("http://172.20.0.1/", "172.20.0.1") === "DIRECT", "private LAN 172.16-31.x -> DIRECT");
  ok(f("http://172.15.0.1/", "172.15.0.1").includes("SOCKS5 127.0.0.1:10808"), "public 172.15.x -> tunnel");
  ok(f("http://8.8.8.8/", "8.8.8.8").includes("SOCKS5 127.0.0.1:10808"), "public IP -> tunnel");
  ok(f("http://127.0.0.1.sslip.io/", "127.0.0.1.sslip.io").includes("SOCKS5 127.0.0.1:10808"), "hostname starting with an IP shape -> tunnel");
  ok(f("http://10.example.com/", "10.example.com").includes("SOCKS5 127.0.0.1:10808"), "10.example.com -> tunnel");
  ok(f("http://151.238.130.119/", "151.238.130.119").includes("SOCKS5 127.0.0.1:10808"), "Iranian public IP literal -> tunnel (no special case)");

  // ---- 10. settings backfill (storage holes) ----
  console.log("settings backfill");
  await env.chrome.storage.local.set({
    settings: {
      version: 1, enabled: true,
      proxy: { scheme: "socks5", host: "127.0.0.1", port: "99999" },
      spoof: { timezone: "Fake/Zone", language: "FA-ir" },
      tunnel: { killSwitch: true, probeIntervalSec: 0, failTolerance: 0 },
      webrtc: { policy: "proxy_only", maskCandidates: true }
    }
  });
  const fixed = await hooks.getSettings();
  ok(fixed.proxy.port === 10808, "invalid port backfilled to default as a NUMBER");
  ok(fixed.spoof.timezone === "", "invalid IANA timezone cleared (auto)");
  ok(fixed.spoof.language === "", "invalid language cleared (auto)");
  ok(fixed.tunnel.probeIntervalSec === 30, "probe interval backfilled");
  ok(Array.isArray(fixed.bypass) && fixed.bypass.some(b => b === "*.ir" || b === "ir"), "bypass list backfilled");
  ok(fixed.webrtc.policy === "disable_non_proxied_udp",
    "legacy/invalid proxy_only policy backfilled to a valid value");
  ok(fixed.spoof.compatMode === false, "compatMode backfilled (default off)");
  ok(Array.isArray(fixed.spoof.compatSites) && fixed.spoof.compatSites.some(s => s === "accounts.google.com" || s === "google.com"),
    "compatSites backfilled with the sensitive-site list");

  // ---- 11. no region-revealing defaults ----
  console.log("default profile");
  const noGeo = hooks.effectiveProfile(fixed, { geo: null });
  ok(noGeo.timezone === "UTC" && noGeo.language === "en-US",
    "no-geo fallback is neutral (never fa-IR/Asia/Tehran): " + noGeo.timezone + "/" + noGeo.language);
  ok(JSON.stringify(noGeo).indexOf("Tehran") === -1 && JSON.stringify(noGeo).indexOf("fa-") === -1,
    "no Iranian markers in effective profile");

  // ---- 12. Accept-Language format ----
  ok(hooks.buildAcceptLanguage("ru-RU") === "ru-RU,ru;q=0.9,en;q=0.8",
    "Accept-Language q-value format");

  // ---- 13. REGRESSION: a partial write must not destroy the defaults ----
  // Before this guard popup/options did a raw read-modify-write of the
  // storage blob. Until the worker persisted it that blob is undefined, so
  // the write replaced the whole object with a partial one and every
  // default (kill-switch, Iranian-DIRECT list, WebRTC policy, spoof
  // profile, proxy port) silently disappeared.
  env.store.settings = undefined;
  const patched = await hooks.patchSettings({ enabled: true, spoof: { timezone: "Europe/Moscow" } });
  ok(patched.enabled === true, "patchSettings applies the requested top-level field");
  ok(patched.spoof.timezone === "Europe/Moscow", "patchSettings keeps a nested patch value");
  ok(patched.tunnel && patched.tunnel.killSwitch === true,
    "patchSettings preserves the kill-switch default (partial write cannot wipe it)");
  ok(Array.isArray(patched.bypass) && patched.bypass.some(b => b === "*.ir" || b === "ir" || b === "digikala.com"),
    "patchSettings preserves the Iranian DIRECT list");
  ok(patched.webrtc && patched.webrtc.policy === "disable_non_proxied_udp",
    "patchSettings preserves the WebRTC policy default");
  ok(patched.spoof.autoProfile === true && patched.spoof.canvasNoise === true,
    "patchSettings preserves untouched spoof defaults");
  // The proxy port may already have been changed by an earlier case in this
  // suite; what matters is that the field SURVIVES a partial patch.
  ok(patched.proxy && typeof patched.proxy.port === "number" && patched.proxy.port >= 1,
    "patchSettings preserves the proxy port (" + JSON.stringify(patched.proxy) + ")");
  const written = env.store.settings;
  ok(written && written.proxy && written.tunnel && Array.isArray(written.bypass),
    "persisted blob stays complete after a partial patch");

  // ---- 14. protection levels (the ten-step dial) ----
  console.log("protection levels");
  const P = hooks.PROTECTION_PRESETS;
  ok(P.length === 10 && P.every((p, i) => p.level === i + 1), "ten levels, numbered 1..10");
  // Monotonic: a higher level may only add a layer, never silently drop one.
  const layerKeys = ["webrtcMask", "canvasNoise", "audioNoise", "webglSpoof", "screenSpoof"];
  // spoof.js deliberately never perturbs layout measurements or the font list,
  // so these two keys must stay off at every level: a rung that advertises a
  // layer nothing applies is a lie, not protection.
  ok(P.every((p) => p.clientRectsNoise === false && p.fontNoise === false),
    "no level advertises a spoof layer spoof.js does not implement (clientRects/font noise)");
  let monotonic = true;
  for (const k of layerKeys) {
    for (let i = 1; i < P.length; i++) if (P[i - 1][k] && !P[i][k]) monotonic = false;
  }
  ok(monotonic, "every step only adds protection (no layer disappears as the level rises)");
  ok(P.every((p, i) => i === 0 || p.failTolerance <= P[i - 1].failTolerance),
    "probe tolerance never gets more forgiving as the level rises");
  ok(P.every((p, i) => i === 0 || p.probeIntervalSec <= P[i - 1].probeIntervalSec),
    "probes never get slower as the level rises");
  // The two promised anchors.
  ok(hooks.DEFAULT_PROTECTION_LEVEL === 5, "the default level is the middle of the scale");
  ok(hooks.DEFAULT_SETTINGS.protection.level === hooks.DEFAULT_PROTECTION_LEVEL,
    "DEFAULT_SETTINGS ships the default level");
  // The literal defaults and the level table must not drift apart: if someone
  // edits one, this list says exactly which key disagrees.
  const dflt = hooks.DEFAULT_SETTINGS;
  const dp = hooks.protectionPreset(hooks.DEFAULT_PROTECTION_LEVEL);
  const drift = [];
  if (dflt.spoof.canvasNoise !== dp.canvasNoise) drift.push("canvasNoise");
  if (dflt.spoof.audioNoise !== dp.audioNoise) drift.push("audioNoise");
  if (dflt.spoof.clientRectsNoise !== dp.clientRectsNoise) drift.push("clientRectsNoise");
  if (dflt.spoof.fontFingerprintNoise !== dp.fontNoise) drift.push("fontFingerprintNoise");
  if (dflt.spoof.webglSpoof !== dp.webglSpoof) drift.push("webglSpoof");
  if (dflt.spoof.screenResolutionSpoof !== dp.screenSpoof) drift.push("screenResolutionSpoof");
  if (dflt.spoof.geolocation !== dp.geolocation) drift.push("geolocation");
  if (dflt.webrtc.maskCandidates !== dp.webrtcMask) drift.push("maskCandidates");
  if (dflt.webrtc.spoofExit !== dp.webrtcMask) drift.push("spoofExit");
  if (dflt.tunnel.probeIntervalSec !== dp.probeIntervalSec) drift.push("probeIntervalSec");
  if (dflt.tunnel.failTolerance !== dp.failTolerance) drift.push("failTolerance");
  if (dflt.advanced.enforceProfileConsistency !== dp.enforceProfile) drift.push("enforceProfileConsistency");
  if (dflt.advanced.zeroLeakMode !== dp.zeroLeakMode) drift.push("zeroLeakMode");
  if (dflt.advanced.strictMode !== dp.strictMode) drift.push("strictMode");
  ok(drift.length === 0,
    "DEFAULT_SETTINGS matches preset " + hooks.DEFAULT_PROTECTION_LEVEL + " exactly (drift: " + drift.join(",") + ")");
  const mid = hooks.protectionPreset(hooks.DEFAULT_PROTECTION_LEVEL);
  ok(!mid.clientRectsNoise && !mid.fontNoise && !mid.webglSpoof && !mid.screenSpoof,
    "mid level touches no layout, geometry or GPU string a site could break on");
  // Chrome caps navigator.deviceMemory at 8; a profile reporting 16 or 32 is an
  // impossible value on any platform and therefore a tell. Every profile that
  // ships a deviceMemory must stay within the values Chrome can actually emit.
  {
    const ALLOWED_MEM = [0.25, 0.5, 1, 2, 4, 8];
    const badProfiles = Object.entries(hooks.GEO_PROFILES)
      .filter(([, p]) => p.deviceMemory !== undefined && !ALLOWED_MEM.includes(p.deviceMemory))
      .map(([cc, p]) => cc + "=" + p.deviceMemory);
    ok(badProfiles.length === 0,
      "no geo profile reports an impossible deviceMemory (" + badProfiles.join(", ") + ")");
    const badCores = Object.entries(hooks.GEO_PROFILES)
      .filter(([, p]) => p.hardwareConcurrency !== undefined &&
        (!Number.isInteger(p.hardwareConcurrency) || p.hardwareConcurrency < 1))
      .map(([cc, p]) => cc + "=" + p.hardwareConcurrency);
    ok(badCores.length === 0, "every geo profile reports a positive integer core count");
  }
  ok(mid.canvasNoise && mid.audioNoise && mid.webrtcMask,
    "mid level still hides canvas, audio and WebRTC candidates");
  const max = hooks.protectionPreset(10);
  ok(layerKeys.every((k) => max[k] === true), "max level turns every spoof layer on");
  ok(max.geolocation === "block" && max.zeroLeakMode && max.compatForcedOff && max.strictMode,
    "max level blocks geolocation, forces zero-leak mode, closes compat, seals on the first failure");
  // The seal-on-first-failure above is about a CONFIRMED proxy failure. A bare
  // probe TIMEOUT must not seal on one miss even at the top of the dial: the
  // probe tolerance is the same 2 at levels 9 and 10 (a single miss through a
  // chained exit is routine), while strictMode still gives zero tolerance where
  // the signal is unambiguous. Locking that here stops the flap from returning.
  ok(hooks.protectionPreset(9).failTolerance >= 2 && hooks.protectionPreset(10).failTolerance >= 2,
    "neither level 9 nor 10 seals the browser on a single probe timeout (no flap)");
  // A level change is a preset: it must write the concrete toggles too.
  const baseForLevel = await hooks.getSettings();
  const lvl8 = hooks.applyProtectionPreset(baseForLevel, 8);
  ok(lvl8.protection.level === 8 && lvl8.spoof.webglSpoof === true && lvl8.spoof.compatMode === false,
    "applying level 8 writes the toggles and closes the compat DIRECT hole");
  // NN cycle 2: pin level 8 as the SAFEST COHERENT state - every leak hole
  // closed (WebRTC masked, canvas/audio/WebGL/screen layers on, compat
  // DIRECT hole shut, zero-leak kill-switch forced, non-proxied UDP
  // blocked), while geolocation still rides the proxy and strictMode stays
  // OFF so nothing breaks on strict sites: the state to recommend anywhere
  // suspicion is unacceptable. Sharpened from the single-toggle assert
  // above to the full invariant.
  const compatOn8 = hooks.applyProtectionPreset(
    { ...baseForLevel, spoof: { ...baseForLevel.spoof, compatMode: true } }, 8);
  const lvl8Ok = lvl8.spoof.canvasNoise === true && lvl8.spoof.audioNoise === true &&
    lvl8.spoof.webglSpoof === true && lvl8.spoof.screenResolutionSpoof === true &&
    lvl8.webrtc.maskCandidates === true && lvl8.webrtc.spoofExit === true &&
    lvl8.spoof.geolocation === "proxy" &&
    lvl8.advanced.enforceProfileConsistency === true && lvl8.advanced.zeroLeakMode === true &&
    lvl8.advanced.strictMode === false && lvl8.advanced.blockNonProxiedUDP === true &&
    lvl8.tunnel.failTolerance === 2 && lvl8.tunnel.probeIntervalSec === 30 &&
    compatOn8.spoof.compatMode === false;
  ok(lvl8Ok,
    "level 8 is the safest coherent state (all layers on, UDP blocked, geo proxied, no strict seal)");
  const lvl1 = hooks.applyProtectionPreset(baseForLevel, 1);
  ok(lvl1.protection.level === 1 && lvl1.spoof.canvasNoise === false && lvl1.webrtc.maskCandidates === false,
    "applying level 1 relaxes the layers that level owns");
  // Per-host relaxation: JS layers only, never routing or identity.
  const sHost = hooks.applyProtectionPreset(baseForLevel, 7);
  ok(hooks.hostOverrideFor("www.example.com", { protection: { hostOverrides: { "example.com": 1 } } }) === 1,
    "a host override also covers its subdomains");
  const rtHost = { exitCountry: "RU", exitTimezone: "Europe/Moscow", exitLanguage: "ru-RU" };
  const hostSite = hooks.computeSiteCfg("www.example.com",
    { ...sHost, protection: { ...sHost.protection, hostOverrides: { "example.com": 1 } } }, rtHost);
  ok(hostSite.soft === true && hostSite.canvasNoise === false && hostSite.webglSpoof === false,
    "an overridden host gets the relaxed JS layers");
  ok(hostSite.timezone === "Europe/Moscow" && hostSite.geoMode === "proxy" && hostSite.compat === false,
    "an overridden host keeps tz/geo and is NOT sent DIRECT (no IP leak)");
  const badLevel = hooks.validateAndSanitizeSettings({
    ...baseForLevel, protection: { level: 99, hostOverrides: { "x.com": 0, "y.com": 3 } }
  });
  ok(badLevel.protection.level === hooks.DEFAULT_PROTECTION_LEVEL &&
    badLevel.protection.hostOverrides["y.com"] === 3 && !("x.com" in badLevel.protection.hostOverrides),
    "an invalid level falls back to the default; only valid overrides survive");

  // The level label must be honest: an untouched level is not "custom", and a
  // hand-edited toggle is, so the UI never names a preset whose layers are not
  // the ones actually in force.
  const aligned = hooks.validateAndSanitizeSettings({ ...baseForLevel, protection: { level: 5, hostOverrides: {} } });
  ok(hooks.levelMatchesSettings(aligned, 5) === true && aligned.protection.custom === false,
    "an untouched level still matches its preset (custom=false)");
  const drifted = hooks.validateAndSanitizeSettings({
    ...baseForLevel, protection: { level: 5, hostOverrides: {} },
    spoof: { ...baseForLevel.spoof, webglSpoof: true }
  });
  ok(hooks.levelMatchesSettings(drifted, 5) === false && drifted.protection.custom === true,
    "a hand-edited toggle marks the level custom instead of mislabelling it");

  // The one payload both UI pages draw the dial from.
  const payload = hooks.protectionPayload(
    { protection: { level: 7, custom: false, hostOverrides: { "a.com": 2 } } }, "a.com");
  ok(payload.level === 7 && payload.defaultLevel === hooks.DEFAULT_PROTECTION_LEVEL &&
    payload.custom === false && payload.hostOverride === 2,
    "protectionPayload ships the level, the default and the host override");
  ok(payload.presets.length === 10 &&
    payload.presets.every((p) => typeof p.name === "string" && p.name && typeof p.blurb === "string" && p.blurb),
    "protectionPayload ships all ten presets with a name and a one-line description");

  // Changing the global level must not silently discard per-host exceptions.
  const withHost = hooks.applyProtectionPreset(
    { ...baseForLevel, protection: { level: 3, hostOverrides: { "a.com": 1 } } }, 9);
  ok(withHost.protection.hostOverrides["a.com"] === 1,
    "raising the global level keeps existing per-host exceptions");

  // ── the leak checklist must not lie ──
  const mkSettings = (proxy) => ({
    proxy, advanced: {}, spoof: {}, webrtc: {}, tunnel: {}
  });
  const mkProfile = (geo) => ({
    timezone: "Europe/Berlin", language: "de-DE",
    acceptLanguage: "de-DE,de;q=0.9", geolocation: geo
  });
  const exit = { ip: "1.2.3.4", countryCode: "DE" };
  const checkFor = (id, settings, profile) =>
    hooks.buildChecks(settings, profile, exit, false, false, { tunnelState: "up" }).find((c) => c.id === id);
  ok(checkFor("dns", mkSettings({ scheme: "socks5", host: "127.0.0.1", port: 10808 }), mkProfile("proxy")).ok === true,
    "DNS counts as protected over a socks5 proxy (remote resolution)");
  ok(checkFor("dns", mkSettings({ scheme: "socks4", host: "127.0.0.1", port: 10808 }), mkProfile("proxy")).ok === false,
    "DNS is NOT claimed protected over socks4 (it resolves locally, which leaks)");
  ok(checkFor("dns", mkSettings({ scheme: "socks5", host: "", port: 0 }), mkProfile("proxy")).ok === false,
    "DNS is not claimed protected with no usable proxy route");
  ok(checkFor("geolocation", mkSettings({ scheme: "socks5", host: "127.0.0.1", port: 10808 }), mkProfile("block")).ok === true,
    "blocking geolocation counts as protected, not as a failure");
  ok(checkFor("geolocation", mkSettings({ scheme: "socks5", host: "127.0.0.1", port: 10808 }), mkProfile("allow")).ok === false,
    "letting geolocation through is reported as unprotected");

  // The options page saves the list under proxy.bypass while the engine reads
  // the top-level bypass; a read must fold them into one normalised list or the
  // user's edit is silently lost.
  const folded = hooks.validateAndSanitizeSettings({
    ...baseForLevel,
    bypass: ["localhost"],
    proxy: { ...baseForLevel.proxy, bypass: ["example.com", "*.mycorp.net"] }
  });
  ok(folded.bypass.includes("example.com") && folded.bypass.includes("mycorp.net") &&
    !folded.bypass.includes("localhost") && !folded.bypass.some((b) => b.startsWith("*.")),
    "a proxy.bypass edit wins and is normalised into the engine's top-level bypass");

  // ---- exit-node quality: RDAP parser + classifier ----
  console.log("exit-node quality");
  {
    // ARIN-style: top-level name, registrant vCard address ends in a country name
    const arin = {
      name: "MOZILLA-FIREFOX-VPN", handle: "NET-63-245-216-0-1",
      entities: [{ handle: "C11440135", roles: ["registrant"],
        vcardArray: ["vcard", [["fn", {}, "text", "Mozilla Corporation"],
          ["adr", { label: "149 NEW MONTGOMERY ST\nSAN FRANCISCO\nCA\n94105\nUnited States" }, "text", []]]] }]
    };
    ok(hooks.registeredCountryFromRdap(arin) === "US",
      "RDAP parser reads the registrant country from the vCard address (United States -> US)");
    // RIPE-style: top-level two-letter country
    ok(hooks.registeredCountryFromRdap({ name: "MOZILLA-FIREFOX-VPN", country: "US" }) === "US",
      "RDAP parser reads a top-level two-letter country");
    ok(hooks.registeredCountryFromRdap({ name: "X" }) === null,
      "RDAP parser returns null when no country is present");

    const vpn = hooks.classifyExitQuality({ name: "MOZILLA-FIREFOX-VPN" }, "Mozilla Corporation", "ip-1.2.3.4.vpn.firefox.com");
    ok(vpn.registryNamesVpn === true, "classifier flags a registry name that contains 'vpn'");
    ok(vpn.hostnameNamesVpn === true, "classifier flags a *.vpn.* hostname");

    const clean = hooks.classifyExitQuality({ name: "RESIDENTIAL-POOL" }, "Comcast Cable", "c-1-2-3-4.hsd1.il.comcast.net");
    ok(clean.registryNamesVpn === false && clean.hostnameNamesVpn === false,
      "classifier clears a plain residential-looking block/hostname");

    const dc = hooks.classifyExitQuality({ name: "DIGITALOCEAN-14" }, "DigitalOcean, LLC", "1.2.3.4");
    ok(dc.datacenterOrg === true, "classifier flags a datacenter owner");

    // challenge-risk prediction (from the live 25-site test)
    const rHigh = hooks.challengeRisk({ registryNamesVpn: true }, { country: "US" }, "DE");
    ok(rHigh.level === "high" && rHigh.watch.length > 0 && rHigh.watch.includes("cloudflare"),
      "a commercial exit whose registry country mismatches geo is a high challenge risk naming Cloudflare");
    const rMed = hooks.challengeRisk({ datacenterOrg: true }, { country: "US" }, "US");
    ok(rMed.level === "medium" && rMed.watch.includes("reddit"),
      "a commercial exit in the same country is medium risk and still names the strict sites");
    const rLow = hooks.challengeRisk({ registryNamesVpn: false, datacenterOrg: false, hostnameNamesVpn: false }, { country: "DE" }, "DE");
    ok(rLow.level === "low" && rLow.watch.length === 0,
      "a clean residential-looking exit predicts no challenge and names no sites");
  }

  // ---- navigator.languages must never repeat an entry ----
  console.log("languages list");
  {
    const en = hooks.buildLanguages("en-US");
    ok(en.length === new Set(en).size, "en-US languages list has no duplicate (was [en-US,en-US])");
    ok(en[0] === "en-US", "en-US languages list leads with the primary tag");
    const de = hooks.buildLanguages("de-DE");
    ok(de.length === new Set(de).size && de[0] === "de-DE", "de-DE languages list is distinct and ordered");
    const bad = hooks.buildLanguages("not-a-locale");
    ok(bad.length === new Set(bad).size && bad.includes("en-US"), "invalid locale falls back to a distinct en-US list");
    // The profile built from an en-US exit must not carry the duplicate either.
    const s2 = await hooks.getSettings();
    s2.spoof = Object.assign({}, s2.spoof, { autoProfile: true });
    const prof = hooks.effectiveProfile(s2, { countryCode: "US", timezone: "America/New_York" });
    ok(Array.isArray(prof.languages) && prof.languages.length === new Set(prof.languages).size,
      "US-exit profile languages have no duplicate");
  }

  // The wire header must be derived from the same languages array the page
  // advertises, or a language navigator.languages lists is missing from it - a
  // tell a bot check can read.
  const langs = hooks.buildLanguages("de-DE");
  const hdr = hooks.acceptLanguageHeader(langs);
  ok(langs.every((l) => hdr.split(",").some((p) => p.trim().split(";")[0] === l)),
    "the Accept-Language header carries every entry navigator.languages advertises");
  ok(hdr.indexOf("de-DE") === 0, "the header leads with the primary language");

  // ---- OS-family alignment: never claim Windows/D3D11 over the host's own OS
  // (a Windows UA over Linux fonts is the classic bot-check tell). The sandbox's
  // userAgent is Windows, so alignProfileToHost() keeps a Windows triple here;
  // the point under test is that a NON-Windows host gets a matching Linux/Mac
  // triple instead of the country profile's Windows one.
  console.log("os-family alignment");
  {
    const base = { platform: "Win32", webglVendor: "Google Inc. (NVIDIA)", webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)", platformSpoof: true, webglSpoof: true };
    // Simulate a Linux host by pointing the UA at a Linux string for the read.
    const realUA = hooks.hostOsFamily; // keep a reference so the check below is explicit
    ok(typeof realUA === "function", "hostOsFamily is exposed for the profile alignment");
    const aligned = hooks.alignProfileToHost({ ...base }, { osAlign: true });
    // The sandbox has no real Windows UA, so hostOsFamily() resolves to a
    // non-Windows family and the Windows triple is realigned away from D3D11.
    const fam = hooks.hostOsFamily();
    if (fam === "windows") {
      ok(aligned.platform === "Win32" && /Direct3D11/.test(aligned.webglRenderer),
        "on a Windows host the Windows triple is kept");
    } else {
      ok(aligned.platform !== "Win32" && !/Direct3D11/.test(aligned.webglRenderer),
        "on a non-Windows host the Windows/D3D11 triple is replaced (got " + aligned.platform + ")");
    }
    // ...and with osAlign off nothing is touched either way.
    const kept = hooks.alignProfileToHost({ ...base }, { osAlign: false });
    ok(kept.platform === "Win32", "osAlign:false keeps the country profile triple");
    // Simulate a Linux host explicitly: patch the UA seen by hostOsFamily.
    const origUA = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(navigator) || navigator, "userAgent");
    try {
      Object.defineProperty(navigator, "userAgent", { configurable: true, get() { return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"; } });
      ok(hooks.hostOsFamily() === "linux", "a Linux UA is detected as the linux family");
      const lin = hooks.alignProfileToHost({ ...base }, { osAlign: true });
      ok(lin.platform === "Linux x86_64" && /OpenGL/.test(lin.webglRenderer) && !/Direct3D11/.test(lin.webglRenderer),
        "on a Linux host the profile is realigned to a Linux triple (no Windows/D3D11 claim)");
    } finally {
      if (origUA) Object.defineProperty(navigator, "userAgent", origUA);
      else delete navigator.userAgent;
    }
  }

  // ---- per-install GPU variation: two installs on the SAME host family must not
  // share one GPU string (the cross-user "herd" tell). The tuple must still be a
  // real, family-consistent machine and must be STABLE for a given install id.
  console.log("per-install gpu variation");
  {
    const base = { platform: "Win32", webglVendor: "Google Inc. (NVIDIA)", webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)", platformSpoof: true, webglSpoof: true };
    const a = hooks.alignProfileToHost({ ...base }, { osAlign: true }, "install-aaaaaaaaaaaaaaaa");
    const b = hooks.alignProfileToHost({ ...base }, { osAlign: true }, "install-bbbbbbbbbbbbbbbb");
    const a2 = hooks.alignProfileToHost({ ...base }, { osAlign: true }, "install-aaaaaaaaaaaaaaaa");
    ok(a2.webglRenderer === a.webglRenderer && a2.platform === a.platform,
      "the pick is STABLE for one install id (same string every time)");
    // Not a hard guarantee for two arbitrary ids (they can hash to the same
    // slot), but the family must still never contradict itself.
    ok(/Direct3D11/.test(a.webglRenderer) === /Windows NT|Win32/.test(a.platform),
      "every pick keeps the OS family and the GPU API in step");
  }

  // ── System mode must NEVER override the OS route (the root-cause fix) ──
  // The user reported that detection/tunnel "only worked for arman-vpn". The
  // cause: in system mode the engine installed a mandatory PAC to the configured
  // proxy (default 127.0.0.1:10808) whenever it could not see an adapter. On
  // Linux/Windows the adapter scan cannot see a TUN, so a perfectly working
  // system VPN was overridden by a PAC pointing at a port only arman happened to
  // serve. System mode must defer to the OS (mode:"system") and never install
  // the extension's own PAC.
  console.log("system mode never overrides the OS route");
  {
    // Put the engine in system mode and clear any leaked proxy state.
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "system" }
    };
    // Start from a UI "system" proxy so the assertion is about the PAC decision,
    // not a leftover from the previous section.
    env.store.runtime = { ...(env.store.runtime || {}), tunnelState: "unknown", vpnDetected: false, vpnAdapterActive: false, vpnExitCountry: null };
    // Clear any block left over from the earlier sections and reset the engine's
    // memoized block/PAC shadows so this section starts from a cold, truthful
    // state (a fresh worker wake has appliedBlock=null and no PAC installed).
    // Drain the serialized applyAll chain first: the previous section's
    // patchSettings write queued a storage-change applyAll that would otherwise
    // re-latch the old vpnDetected onto the runtime after we reset it.
    await tick();
    await new Promise((r) => setTimeout(r, 60));
    env.store.runtime = { ...(env.store.runtime || {}), tunnelState: "unknown", vpnDetected: false, vpnAdapterActive: false, vpnExitCountry: null, vpnMethod: null };
    await hooks.setBlock(false, [], []);
    await env.chrome.proxy.settings.set({ value: { mode: "system" } });
    // No OS tunnel yet: a bare system-mode apply must not seal anything. Use a
    // FRESH trigger so the live probe runs (a stale cached exit from earlier
    // sections must not be mistaken for a current tunnel).
    systemTunnelActive = false;
    await hooks.applyAll(undefined, "startup");
    await tick();
    const p = env.getProxy();
    ok(p && p.mode === "system",
      "system mode applies chrome.proxy mode:\"system\" (defers to the OS tunnel)");
    ok(!(p && p.pacScript),
      "system mode installs NO PAC - a working OS tunnel (TUN/system-proxy) is never overridden");

    // The shape-valid default proxy must not, by itself, count as a tunnel worth
    // sealing. With no VPN detected, the kill-switch must stay OPEN.
    const rt0 = await hooks.getRuntime();
    ok(!rt0.vpnDetected && !rt0.vpnAdapterActive, "no VPN detected in a bare system-mode apply");
    ok(!env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "the shape-valid default proxy does not seal a browser with no VPN (the old trap)");

    // Now a real OS tunnel comes up (TUN / system-proxy): traffic leaves foreign
    // while chrome.proxy stays mode:"system".
    systemTunnelActive = true;
    fetchMode = "up";
    await hooks.probeCycle();
    await tick();
    const rt1 = await hooks.getRuntime();
    ok(rt1.vpnDetected === true && rt1.vpnMethod === "exit-ip" && rt1.vpnAdapterActive === true,
      "a foreign exit on the system route is detected as a live system tunnel (exit-ip)");
    ok(rt1.tunnelState === "up" && !env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "the detected system tunnel is up and unblocked");
    ok(env.getProxy().mode === "system",
      "the detection did NOT install a PAC (it still defers to the OS route)");

    // The OS tunnel goes away (WireGuard disconnect, system-proxy off): the
    // exit answers Iranian again. That is a confirmed real-IP leak and must
    // CLEAR the latched tunnel evidence on the first cycle, so the kill-switch
    // seals and the banner/checks stop claiming a protected system tunnel.
    // (Before the fix, rt.vpnDetected stayed latched forever: the browser kept
    // tunnelling intent - and the popup kept saying "ADAPTED" - over a route
    // that was now delivering the real address.)
    systemTunnelActive = false;
    await hooks.probeCycle();
    await tick();
    const rt2 = await hooks.getRuntime();
    ok(rt2.vpnDetected === false && rt2.vpnAdapterActive === false && !rt2.vpnMethod,
      "a system tunnel that dies is un-latched on the first Iranian exit (no stale \"ADAPTED\")");
    ok(rt2.lastProbeError === "not-tunneled" && env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "the kill-switch seals again when the OS route leaks the real address");

    // tunnelIntent: the bare default proxy is not intent; a detected system
    // tunnel is.
    ok(hooks.tunnelIntent({ tunnel: { mode: "system" }, proxy: hooks.DEFAULT_SETTINGS.proxy }, {}) === false,
      "tunnelIntent: a bare default proxy is not intent to tunnel (nothing to seal)");
    ok(hooks.tunnelIntent({ tunnel: { mode: "system" }, proxy: hooks.DEFAULT_SETTINGS.proxy }, { vpnDetected: true }) === true,
      "tunnelIntent: a detected system tunnel IS intent to tunnel (sealing allowed)");
    ok(hooks.proxyIsRoute({ tunnel: { mode: "proxy" }, proxy: hooks.DEFAULT_SETTINGS.proxy }, {}) === true,
      "proxyIsRoute: proxy mode uses the configured proxy");
    ok(hooks.proxyIsRoute({ tunnel: { mode: "system" }, proxy: hooks.DEFAULT_SETTINGS.proxy }, {}) === false,
      "proxyIsRoute: system mode never uses the extension's proxy");
  }

  console.log("exit country validation");
  {
    ok(hooks.isRealCountryCode("DE") === true && hooks.isRealCountryCode("IR") === true,
      "a real ISO alpha-2 country code is accepted");
    ok(hooks.isRealCountryCode("T1") === false,
      "country.is's Tor marker \"T1\" is rejected (it must never build a profile)");
    ok(hooks.isRealCountryCode("EU") === false && hooks.isRealCountryCode("") === false &&
      hooks.isRealCountryCode("DEU") === false && hooks.isRealCountryCode("d1") === false,
      "continent tokens, empty strings and non-2-letter values are rejected");
  }

  console.log("provider outage does not seal a proven tunnel (NN cycle 3)");
  {
    // Re-prove a system tunnel, then make every endpoint answer HTTP 429.
    // A provider outage must be a no-op: no seal, no failCount, latched
    // tunnel evidence preserved. A true transport failure must still seal.
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "system" }
    };
    await tick();
    await new Promise((r) => setTimeout(r, 60));
    systemTunnelActive = true;
    fetchMode = "up";
    await hooks.probeCycle();
    await tick();
    let rtO = await hooks.getRuntime();
    ok(rtO.tunnelState === "up" && rtO.vpnDetected === true && rtO.vpnMethod === "exit-ip",
      "setup: system tunnel proven up (exit-ip)");
    fetchMode = "outage";
    await hooks.probeCycle();
    await hooks.probeCycle();
    await tick();
    rtO = await hooks.getRuntime();
    ok(rtO.tunnelState === "up" && !env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "provider outage (HTTP 429 everywhere) does NOT seal a proven tunnel");
    ok((rtO.failCount || 0) === 0 && rtO.lastProbeError === "provider-outage",
      "outage is a no-op: failCount untouched, recorded as provider-outage");
    ok(rtO.vpnDetected === true && rtO.vpnMethod === "exit-ip",
      "outage preserves the tunnel identity (vpnDetected + exit-ip method)");

    // True transport failure still seals after tolerance strikes.
    fetchMode = "down";
    await hooks.probeCycle();
    await hooks.probeCycle();
    await tick();
    rtO = await hooks.getRuntime();
    ok(env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID) && rtO.tunnelState === "down",
      "transport failure (no endpoint answers) still seals fail-closed");
    fetchMode = "up";
    systemTunnelActive = true;
  }

  console.log("last exit persists across a worker restart (NN cycle 4)");
  {
    // The measured exit is persisted to session storage so an MV3 eviction
    // (~30 s) never wipes the cached-healthy fast path. Mirror of the
    // Firefox Part G fix: pin the round trip here too.
    fetchMode = "up";
    systemTunnelActive = true;
    await hooks.probeCycle();
    await tick();
    const persisted = env.sessionStore["asg-last-exit"];
    ok(persisted && persisted.exit && persisted.exit.countryCode === "RU" && typeof persisted.at === "number",
      "the measured exit is persisted to session storage");
    // A stale persisted exit must not be served as fresh: overwrite the
    // live cache timestamp via a fresh hydrate persona is not available in
    // this single-context harness, so pin the freshness contract directly
    // on the in-memory cache (recentExit returns null past the TTL).
    ok(hooks.recentExit(5 * 60 * 1000) !== null,
      "the live cache serves the just-measured exit within its TTL");
    fetchMode = "up";
    systemTunnelActive = true;
  }

  console.log("steady-state quick probe asks two providers (NN cycle 5)");
  {
    // On a proven PAC tunnel the steady-state cycle asks only the top two
    // rich providers; any disagreement/blank falls through to the full set.
    // Seed proxy mode and prove the tunnel first.
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy" }
    };
    await tick();
    await new Promise((r) => setTimeout(r, 60));
    fetchMode = "up";
    systemTunnelActive = false;
    await hooks.applyAll();
    await tick();
    await hooks.probeCycle();
    await tick();
    let rtQ = await hooks.getRuntime();
    ok(rtQ.tunnelState === "up", "setup: proxy tunnel proven up");
    hostLog.length = 0;
    await hooks.probeCycle();
    await tick();
    // Steady-state quick probe races the fast rich providers (ipwho/ipinfo/
    // ip.sb) and returns early once two agree, so it never touches the slow or
    // address-only fallbacks (ifconfig/ipify/country.is).
    const fastAsked = hostLog.filter((u) =>
      u.indexOf("ipwho.is") !== -1 || u.indexOf("ipinfo.io") !== -1 ||
      u.indexOf("api.ip.sb") !== -1).length;
    const auxAsked = hostLog.filter((u) =>
      u.indexOf("ifconfig.me") !== -1 || u.indexOf("ipify.org") !== -1 ||
      u.indexOf("country.is") !== -1).length;
    ok(fastAsked >= 2 && fastAsked <= 3, "steady-state quick probe asks at most the three fast rich providers (got " + fastAsked + ")");
    ok(auxAsked === 0, "steady-state cycle skips slow/address-only endpoints on early agreement (got " + auxAsked + ")");
    rtQ = await hooks.getRuntime();
    ok(rtQ.tunnelState === "up", "tunnel stays up on the quick pass");
  }

  console.log("full provider set present (api.ip.sb + api.country.is) (NN cycle 6)");
  {
    // Pin Chrome's endpoint set: seven providers, with api.ip.sb third
    // (most reliable - no rate-limit/403 from datacenter/Tor exits) and
    // api.country.is as the address+country last resort. Mirror of the
    // Firefox Part I fix (ff cycle 6), where both were genuinely missing.
    // Order pin: a full probe must ask ip.sb BEFORE ipinfo (reliability
    // rank), and country.is only as the last resort (after ipify).
    const epHosts = [
      "ipapi.co", "ipwho.is", "api.ip.sb", "ipinfo.io", "ifconfig.me", "api.ipify.org", "api.country.is"
    ];
    fetchMode = "up";
    systemTunnelActive = true;
    hostLog.length = 0;
    await hooks.probeExitEndpoints();
    const idx = (h) => hostLog.findIndex((u) => u.indexOf(h) !== -1);
    for (const h of epHosts) {
      ok(hostLog.some((u) => u.indexOf(h) !== -1), "provider " + h + " is asked on a full probe");
    }
    ok(idx("api.ip.sb") !== -1 && idx("api.ip.sb") < idx("ipinfo.io"),
      "api.ip.sb is probed before ipinfo (reliability rank)");
    ok(idx("api.country.is") !== -1 && idx("api.country.is") > idx("api.ipify.org"),
      "api.country.is is the last resort, after ipify");
    ok(idx("ipapi.co") !== -1 && idx("ipapi.co") < idx("ipwho.is"),
      "ipapi.co leads the probe order");
  }

  console.log("exit IP family reporting (NN cycle 7)");
  {
    // Pin Chrome's ipFamily derivation: an IPv6 exit must report "IPv6"
    // (the WebRTC SDP spoof builds its candidate from this), an IPv4 exit
    // "IPv4". Mirror of the Firefox fix (ff dfb00ac), where the field was
    // never set and every exit defaulted to IPv4.
    fetchMode = "ipv6";
    systemTunnelActive = true;
    const exit6 = await hooks.probeExitEndpoints();
    ok(exit6 && exit6.countryCode === "RU" && exit6.ipFamily === "IPv6",
      "an IPv6 exit reports ipFamily IPv6");
    fetchMode = "up";
    const exit4 = await hooks.probeExitEndpoints();
    ok(exit4 && exit4.countryCode === "RU" && exit4.ipFamily === "IPv4",
      "an IPv4 exit reports ipFamily IPv4");
  }

  console.log("bogus country codes rejected (NN cycle 8)");
  {
    // Pin Chrome's pseudo-code rejection: Tor (T1) and anycast/unknown
    // (EU/A1/A2/XX/ZZ) answers must never be adopted as a country.
    // Mirror of the Firefox fix (ff ce81fd4), which accepted them verbatim
    // and could teach the profile a fake country.
    systemTunnelActive = true;
    fetchMode = "boguscc";
    bogusCc = "T1";
    const exitT1 = await hooks.probeExitEndpoints();
    ok(!exitT1 || !exitT1.countryCode,
      "a Tor T1 answer adopts no country");
    bogusCc = "EU";
    const exitEU = await hooks.probeExitEndpoints();
    ok(!exitEU || !exitEU.countryCode,
      "an anycast EU answer adopts no country");
    // Control: a real answer beside the junk still wins. ip.sb is fixed to
    // RU here by letting boguscc lapse for that one host.
    fetchMode = "up";
    const exitRU = await hooks.probeExitEndpoints();
    ok(exitRU && exitRU.countryCode === "RU",
      "a real RU answer is adopted normally");
  }


  console.log("system tunnel with another extension owning chrome.proxy (Arman + ZoneBlade)");
  {
    // Repro of the reported failure: mode=system, Arman TUN interface visible,
    // VPN healthy, but ZoneBlade holds chrome.proxy with a broken PAC
    // (controlled_by_other_extensions). onProxyError / proxy-error must NOT
    // seal the browser, and a healthy foreign exit under system mode must
    // clear stale failCount and mark the tunnel up.
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "system", failTolerance: 1 },
      advanced: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.advanced)), strictMode: true }
    };
    await tick();
    await new Promise((r) => setTimeout(r, 60));
    env.setProxyLevel("controlled_by_other_extensions");
    env.store.runtime = { ...(env.store.runtime || {}), tunnelState: "down", vpnDetected: false,
      vpnAdapterActive: false, vpnMethod: null, vpnExitCountry: null, failCount: 200,
      lastProbeError: "proxy-config-error", blockArmed: true };
    await hooks.setBlock(true, [], []);
    systemTunnelActive = true;
    fetchMode = "up";
    await hooks.probeCycle();
    await tick();
    let rtZ = await hooks.getRuntime();
    ok(rtZ.vpnDetected === true && rtZ.vpnAdapterActive === true,
      "foreign exit on genuine OS system route (even with other-extension proxy) is detected as active VPN");
    ok(rtZ.tunnelState === "up" && !env.dynamicRules.some((r) => r.id === hooks.DNR_BLOCK_ID),
      "tunnel is up and kill-switch lifted");
    ok((rtZ.failCount || 0) === 0 && !rtZ.lastProbeError,
      "healthy probe clears stale failCount/proxy-config-error");
    // proxy failures must not seal while another extension owns chrome.proxy
    await hooks.noteProxyFailure();
    await hooks.sealNow("proxy-config-error");
    await tick();
    rtZ = await hooks.getRuntime();
    ok(rtZ.tunnelState === "up" && (rtZ.failCount || 0) === 0,
      "onProxyError / document proxy-error do NOT seal a system tunnel when chrome.proxy is owned by another extension");
    // Sanity: when WE own the proxy route in proxy mode, sealNow still counts failures
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy", failTolerance: 1 },
      advanced: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.advanced)), strictMode: true }
    };
    env.setProxyLevel("controlled_by_this_extension");
    await tick();
    await new Promise((r) => setTimeout(r, 60));
    const beforeCount = ((await hooks.getRuntime()).failCount || 0);
    await hooks.sealNow("proxy-config-error");
    await tick();
    const afterRt = await hooks.getRuntime();
    ok((afterRt.failCount || 0) === beforeCount + 1 && afterRt.tunnelState === "down",
      "when this extension owns the proxy in proxy mode, proxy-config-error still seals fail-closed");
    // Non-strict mode: transient per-request proxy errors must NOT flip the
    // tunnel state (that was causing an up/down flap + repeated "Tunnel
    // Restored" notifications on slow residential exits).
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy", failTolerance: 1, notify: true },
      advanced: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.advanced)), strictMode: false }
    };
    env.setProxyLevel("controlled_by_this_extension");
    env.store.runtime = { ...(env.store.runtime || {}), tunnelState: "up", failCount: 0, lastProbeError: null };
    await tick();
    await new Promise((r) => setTimeout(r, 60));
    const notifyBefore = env.notifications.length;
    await hooks.noteProxyFailure();
    await hooks.sealNow("proxy-config-error");
    await tick();
    const afterSoft = await hooks.getRuntime();
    ok(afterSoft.tunnelState === "up" && env.notifications.length === notifyBefore,
      "non-strict: transient proxy errors do not flap the tunnel down or notify");
    env.setProxyLevel("controlled_by_this_extension");
    systemTunnelActive = true;
    fetchMode = "up";
  }


  console.log("stale-IP / stale-spec refresh fixes");
  {
    // 1. Dual-stack providers disagree on IP family: coherentExit must pick the
    // majority family and a representative IP, not flip on provider order.
    const dual = hooks.coherentExit("JP", [
      { countryCode: "JP", country: "Japan", city: "Tokyo", ip: "198.145.138.74", isp: "Fastly", lat: 35.6895, lng: 139.6917, timezone: "Asia/Tokyo", source: "a" },
      { countryCode: "JP", country: "Japan", city: "Tokyo", ip: "2a00:8c40:f1e4::1", isp: "Fastly", lat: 35.6895, lng: 139.6917, timezone: "Asia/Tokyo", source: "b" },
      { countryCode: "JP", country: "Japan", city: "Tokyo", ip: "2a00:8c40:f1e4::2", isp: "Fastly", lat: 35.6895, lng: 139.6917, timezone: "Asia/Tokyo", source: "c" }
    ]);
    ok(dual && dual.countryCode === "JP" && dual.ip === "2a00:8c40:f1e4::1" && dual.ipFamily === "IPv6",
      "coherentExit picks the majority address family (IPv6) instead of the first provider's IPv4");
    const v4 = hooks.coherentExit("US", [
      { countryCode: "US", country: "United States", city: "Newark", ip: "198.51.100.7", lat: 40.73, lng: -74.17, timezone: "America/New_York", source: "a" },
      { countryCode: "US", country: "United States", city: "Newark", ip: "198.51.100.7", lat: 40.73, lng: -74.17, timezone: "America/New_York", source: "b" }
    ]);
    ok(v4 && v4.ip === "198.51.100.7" && v4.ipFamily === "IPv4",
      "coherentExit keeps IPv4 when IPv4 is the agreeing family");

    // 2. Exit cache TTL must be short enough that a VPN switch is reflected
    // quickly even on a non-fresh re-apply (was 2 minutes = slow updates).
    ok(hooks.recentExit(30 * 1000) !== null,
      "recentExit still serves a just-measured exit within 30 s");
    ok(hooks.EXIT_CACHE_TTL_MS <= 30 * 1000,
      "EXIT_CACHE_TTL_MS is at most 30 s so a VPN switch updates quickly (got " + hooks.EXIT_CACHE_TTL_MS + " ms)");

    // 3. reusedExit branch should use the fresh measurement's country rather
    // than a stale rt.vpnExitCountry from the previous VPN location.
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "system" }
    };
    await tick();
    await new Promise((r) => setTimeout(r, 60));
    systemTunnelActive = true;
    env.store.runtime = { ...(env.store.runtime || {}), tunnelState: "up", vpnDetected: true,
      vpnAdapterActive: true, vpnMethod: "exit-ip", vpnInterface: null,
      vpnExitCountry: "US", failCount: 0, lastProbeError: null };
    const freshJp = { ip: "2a00:8c40:f1e4::9", countryCode: "JP", country: "Japan",
      city: "Tokyo", timezone: "Asia/Tokyo", lat: 35.6895, lng: 139.6917,
      isp: "Fastly", ipFamily: "IPv6", source: "vpn-probe", measuredAt: Date.now() };
    await hooks.applyAll(env.store.settings, "vpn-probe", freshJp, { failCount: 0, lastProbeError: null });
    await tick();
    const rtJp = await hooks.getRuntime();
    ok(rtJp.vpnExitCountry === "JP" && rtJp.exitCountry === "JP" && rtJp.exitIp === "2a00:8c40:f1e4::9",
      "fresh reused exit overrides stale vpnExitCountry/exitIp from the previous location");

    // 4. proxy.settings.onChange listener is wired: a foreign proxy change in
    // system mode triggers a re-apply + geo refresh without waiting for the 30 s alarm.
    ok(typeof env.fireProxyChange === "function" && env.getProxy().mode === "system",
      "proxy change simulation helper available");
    ok(hooks.exitSpecChanged({ exitCountry: "JP", exitIp: "1.2.3.4" }, { countryCode: "US", ip: "1.2.3.4" }) === true,
      "exitSpecChanged detects a country change");
    ok(hooks.exitSpecChanged({ exitCountry: "JP", exitIp: "1.2.3.4" }, { countryCode: "JP", ip: "5.6.7.8" }) === true,
      "exitSpecChanged detects an IP change within the same country");
    ok(hooks.exitSpecChanged({ exitCountry: "JP", exitIp: "1.2.3.4" }, { countryCode: "JP", ip: "1.2.3.4" }) === false,
      "exitSpecChanged is false when country and IP are unchanged");
  }

  console.log("mode switch + residential proxy fast path");
  {
    // A system <-> proxy switch changes the route key, so the cached exit must
    // not be reused. This section asserts the switch runs the lean probe (fast
    // providers, not the slow 7-provider set) and that the proxy mode picks up
    // the live Residential VPN forwarder without waiting for the full probe.
    const s0 = JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS));
    s0.tunnel.mode = "proxy";
    env.store.settings = s0;
    env.store.runtime = { ...(env.store.runtime || {}), tunnelState: "up", exitRouteKey: "on|system|auto|socks5|127.0.0.1|10808", failCount: 0 };
    fetchMode = "up";
    systemTunnelActive = false;
    hostLog.length = 0;
    const t0 = Date.now();
    await hooks.applyAll(s0, "patch");
    await tick();
    const took = Date.now() - t0;
    const fastAsked = hostLog.filter((u) =>
      u.indexOf("ipwho.is") !== -1 || u.indexOf("ipinfo.io") !== -1 || u.indexOf("api.ip.sb") !== -1).length;
    const auxAsked = hostLog.filter((u) =>
      u.indexOf("ifconfig.me") !== -1 || u.indexOf("ipify.org") !== -1 || u.indexOf("country.is") !== -1).length;
    ok(fastAsked >= 2 && auxAsked === 0,
      "mode switch probe uses the lean fast providers (fast=" + fastAsked + ", aux=" + auxAsked + ")");
    ok(took < 1500, "mode switch apply returns quickly (got " + took + " ms)");
    const pSw = env.getProxy();
    ok(pSw && pSw.mode === "pac_script" && pSw.pacScript && pSw.pacScript.data.indexOf("127.0.0.1:") !== -1,
      "switching to proxy mode installs the PAC");
    const rtSw = await hooks.getRuntime();
    ok(rtSw.exitRouteKey === "on|proxy|auto|socks5|127.0.0.1|10808",
      "route key updates to the new proxy mode after the switch");
    ok(typeof hooks.SELF_SETTINGS_ECHO_MS === "number" && hooks.SELF_SETTINGS_ECHO_MS >= 100,
      "self settings echo window is defined (prevents double applyAll on PATCH_SETTINGS)");
    ok(typeof hooks.MODE_SWITCH_PROBE_TIMEOUT_MS === "number" && hooks.MODE_SWITCH_PROBE_TIMEOUT_MS <= 2500,
      "mode switch probe timeout is lean (<= 2500 ms)");
    // Residential proxy detector: test the response classifier and diagnostics.
    ok(typeof hooks.probePortHttpProxy === "function" && typeof hooks.detectResidentialProxyPort === "function",
      "residential proxy detection helpers exported");
    // A cached spoof cfg is available synchronously for document_start.
    const cfg = await hooks.getCachedSpoofCfg("muse.ai");
    ok(cfg && cfg.timezone && cfg.language && cfg.acceptLanguage && typeof cfg.disabled === "boolean",
      "GET_CACHED_SPOOF_CFG returns a complete spoof config without network round trip");
  }

  console.log("system VPN port scanner");
  {
    // Provider classification: known local ports keep their client identity;
    // a Mozilla hostname names Mozilla; a JP ISP names Residential.
    ok(hooks.classifyProxyProvider({ hostname: "ip-1-2-3-4.vpn.firefox.com", org: "Fastly, Inc." }, 55555) === "Mozilla VPN (Firefox VPN)",
      "classifyProxyProvider recognizes Mozilla VPN from hostname");
    ok(hooks.classifyProxyProvider({ org: "Cloudflare, Inc." }, 55555) === "Cloudflare WARP",
      "classifyProxyProvider recognizes Cloudflare WARP from org");
    ok(hooks.classifyProxyProvider({ org: "KDDI CORPORATION", hostname: "foo.ppp.bbiq.jp", connType: "" }, 55555) === "Residential VPN (ISP exit)",
      "classifyProxyProvider recognizes JP residential ISP exit");
    ok(hooks.classifyProxyProvider({ org: "Fastly, Inc." }, 10810) === "Arman VPN",
      "classifyProxyProvider labels known Arman port");
    ok(hooks.classifyProxyProvider({ org: "Fastly, Inc." }, 11810) === "Vista VPN",
      "classifyProxyProvider labels known Vista port");
    ok(hooks.classifyProxyProvider({ org: "Fastly, Inc." }, 9060) === "Aether WARP",
      "classifyProxyProvider labels known Aether WARP port");
    ok(hooks.pacDirectiveForProxy({ scheme: "socks5", host: "127.0.0.1", port: 9060 }) === "SOCKS5 127.0.0.1:9060",
      "PAC directive uses SOCKS5 keyword for socks5");
    ok(hooks.pacDirectiveForProxy({ scheme: "http", host: "127.0.0.1", port: 39975 }) === "PROXY 127.0.0.1:39975",
      "PAC directive uses PROXY keyword for http");
    ok(typeof hooks.scanLocalVpnPorts === "function",
      "scanLocalVpnPorts is exported for the options scanner");

    // Response classifier: must accept Arman/Vista text/plain 400, sing-box/bare
    // 400, authenticated 407, plain 200; reject HTML dashboards.
    const cMixed = hooks.classifyLocalPortResponse({ status: 400, headers: { get: (k) => k === "content-type" ? "text/plain; charset=utf-8" : null } });
    ok(cMixed.alive === true && cMixed.family === "mixed-or-http400" && cMixed.socks === true,
      "Vista/Arman text/plain 400 classified as mixed/HTTP proxy");
    const cBare = hooks.classifyLocalPortResponse({ status: 400, headers: { get: () => null } });
    ok(cBare.alive === true && cBare.family === "bare400",
      "bare 400 classified as sing-box/Residential proxy");
    const cAuth = hooks.classifyLocalPortResponse({ status: 407, headers: { get: (k) => k === "proxy-authenticate" ? "Basic realm=\"Arman VPN\"" : "text/plain" } });
    ok(cAuth.alive === true && cAuth.family === "auth-http",
      "407 classified as authenticated HTTP proxy");
    const cHtml = hooks.classifyLocalPortResponse({ status: 200, headers: { get: (k) => k === "content-type" ? "text/html; charset=utf-8" : null } });
    ok(cHtml.alive === false && cHtml.family === "html200",
      "HTML dashboard on 10820/11820 rejected as proxy listener");
    ok(typeof hooks.probePortAnyProxy === "function" && typeof hooks.deepScanProxyPorts === "undefined" && typeof hooks.probeExitViaPac === "function",
      "scanner internals exported for diagnostics");
  }

  console.log("port scanner custom port + scheme correction");
  {
    const prevFetch = ctx.fetch;
    const proxyBefore = JSON.stringify(env.getProxy());
    ctx.fetch = async (url) => {
      const u = String(url);
      if (u === "http://127.0.0.1:45678/") {
        return { ok: false, status: 400, headers: { get: () => "text/plain; charset=utf-8" } };
      }
      if (u.indexOf("127.0.0.1:") !== -1) throw new Error("ECONNREFUSED");
      return prevFetch(url);
    };
    const t0 = Date.now();
    const calls = [];
    const mock = ctx.fetch;
    ctx.fetch = async url => { calls.push(url); return mock(url); };
    const res = await hooks.scanLocalVpnPorts({ port: 45678, deep: true });
    const choice = await hooks.scanLocalVpnPorts({ port: 45678, scheme: "socks5" });
    ok(choice.ports[0].scheme === "socks5" && choice.ports[0].status === "unverified", "preserve SOCKS on mixed endpoint");
    ok(!(await hooks.scanLocalVpnPorts({ host: "example.org", port: 45678 })).ok, "reject nonlocal check");
    ok(calls.length === 1 && calls[0] === "http://127.0.0.1:45678/", "only explicit HTTP endpoint requested");
    ctx.fetch = prevFetch;
    ok(res && res.ok === true, "scanLocalVpnPorts completes with custom port");
    ok(res.ports.some((p) => p.port === 45678 && p.scheme === "http"),
      "custom typed port 45678 is detected and listed with http scheme");
    ok(Date.now() - t0 < 5000, "non-deep scan with custom port stays fast");
    ok(JSON.stringify(env.getProxy()) === proxyBefore && res.restoredActiveRoute === false,
      "port scan never rewrites the active browser proxy route");
    const p45678 = res.ports.find((p) => p.port === 45678);
    ok(p45678 && p45678.protocols.length === 1 && p45678.protocols[0] === "http",
      "HTTP listener is not advertised as SOCKS5 without proof");

    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      enabled: true,
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy" },
      proxy: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.proxy)), scheme: "https", host: "127.0.0.1", port: 45678, pinned: true }
    };
    env.store.runtime = { ...(env.store.runtime || {}), exitRouteKey: "old", tunnelState: "warmup", failCount: 0 };
    ctx.fetch = async (url) => {
      const u = String(url);
      if (u === "http://127.0.0.1:45678/") {
        return { ok: false, status: 400, headers: { get: () => "text/plain; charset=utf-8" } };
      }
      if (u.indexOf("127.0.0.1:") !== -1) throw new Error("ECONNREFUSED");
      return prevFetch(url);
    };
    await hooks.applyAll(env.store.settings, "patch");
    await tick();
    ctx.fetch = prevFetch;
    const savedProxy = (await hooks.getSettings()).proxy;
    ok(savedProxy.scheme === "https", "explicit https scheme is preserved (no silent downgrade)");
    const pac2 = env.getProxy();
    ok(pac2 && pac2.mode === "pac_script" && pac2.pacScript.data.indexOf("HTTPS 127.0.0.1:45678") !== -1,
      "PAC uses HTTPS keyword for explicit https proxy");

    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      enabled: true,
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy" },
      proxy: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.proxy)), scheme: "http", host: "127.0.0.1", port: 37725, pinned: true }
    };
    env.store.runtime = { ...(env.store.runtime || {}), exitRouteKey: "old", tunnelState: "warmup", failCount: 0 };
    ctx.fetch = async (url) => {
      const u = String(url);
      if (u === "http://127.0.0.1:37725/") return { ok: false, status: 407, headers: { get: (k) => k === "proxy-authenticate" ? "Basic realm=\"Arman VPN\"" : "text/plain" } };
      if (u === "http://127.0.0.1:44023/") return { ok: false, status: 400, headers: { get: () => "" } };
      if (u.indexOf("127.0.0.1:") !== -1) throw new Error("ECONNREFUSED");
      return prevFetch(url);
    };
    await hooks.applyAll(env.store.settings, "patch");
    await tick();
    ctx.fetch = prevFetch;
    const pinnedProxy = (await hooks.getSettings()).proxy;
    const pac3 = env.getProxy();
    ok(pinnedProxy.port === 37725 && pinnedProxy.host === "127.0.0.1",
      "pinned auth port 37725 is preserved instead of overwritten by internal service 44023");
    ok(pac3 && pac3.pacScript && pac3.pacScript.data.indexOf("PROXY 127.0.0.1:37725") !== -1 &&
      pac3.pacScript.data.indexOf("44023") === -1,
      "PAC stays on the selected port 37725 and never contains unrelated port 44023");

    ok(hooks.isResidentialProxyResponse({ status: 407 }) === false,
      "407 is authentication evidence, not Residential product identity");
    ok(hooks.isResidentialProxyResponse({ status: 200, headers: { get: () => "text/plain" } }) === false,
      "generic plain 200 is not a Residential product identity");
    ok(hooks.isResidentialProxyResponse({ status: 400, headers: { get: () => "" } }) === true,
      "bare 400 remains a forwarder candidate signature only");
  }

  console.log("custom SOCKS port and authentication-only rows");
  {
    const prevFetch = ctx.fetch;
    ctx.fetch = async (url) => {
      const u = String(url);
      if (u.startsWith("http://127.0.0.1:")) throw new Error("EOF: not an HTTP listener");
      return prevFetch(url);
    };
    const res = await hooks.scanLocalVpnPorts({ port: 45679, onlyPort: true, scheme: "socks5" });
    ctx.fetch = prevFetch;
    const hit = res.ports && res.ports.find((p) => p.port === 45679);
    ok(!!hit && hit.status === "unverified" && hit.scheme === "socks5",
      "a custom SOCKS candidate is not discarded just because HTTP fetch fails");
    ok(!!hit && hit.source === "entered port" && hit.verified === false,
      "scan reports source and keeps exit verification for CONNECT");

    const prevFetch2 = ctx.fetch;
    ctx.fetch = async (url) => {
      const u = String(url);
      if (u === "http://127.0.0.1:45680/") {
        return { ok: false, status: 407, headers: { get: (k) => k === "proxy-authenticate" ? "Basic realm=\"Test\"" : "text/plain" } };
      }
      return prevFetch2(url);
    };
    const res2 = await hooks.scanLocalVpnPorts({ port: 45680, onlyPort: true, scheme: "http" });
    ctx.fetch = prevFetch2;
    const h2 = res2.ports && res2.ports.find((p) => p.port === 45680);
    ok(!!h2 && h2.status === "auth-required" && h2.authRequired === true && h2.verified === false,
      "407 is shown as credential-required, not verified or branded");
    ok(!!h2 && h2.protocols.length === 0, "auth-only row does not claim a confirmed end-to-end protocol");
  }

  console.log("immediate route apply and late stale result cancellation");
  {
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      enabled: true,
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy" },
      proxy: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.proxy)), scheme: "http", host: "127.0.0.1", port: 11810, pinned: true }
    };
    env.store.runtime = { ...(env.store.runtime || {}), exitRouteKey: "old", tunnelState: "warmup", failCount: 0 };
    const t0 = Date.now();
    const merged = await hooks.patchSettings({ proxy: { scheme: "http", host: "127.0.0.1", port: 10810, pinned: true } });
    const took = Date.now() - t0;
    ok(merged.proxy.port === 10810, "patchSettings saves the newly entered port");
    ok(took < 200, "patchSettings acknowledges after PAC install without waiting for remote probe (got " + took + " ms)");
    const pnow = env.getProxy();
    ok(pnow && pnow.mode === "pac_script" && pnow.pacScript.data.indexOf("PROXY 127.0.0.1:10810") !== -1,
      "new port is installed into PAC immediately");
  }

  console.log("new port cancels an in-flight old-route probe");
  {
    const prevFetch = ctx.fetch;
    let releaseHung;
    const hung = new Promise((r) => { releaseHung = r; });
    let hungSignal;
    const signals = [];
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      enabled: true,
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy" },
      proxy: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.proxy)), scheme: "http", host: "127.0.0.1", port: 11810, pinned: true }
    };
    env.store.runtime = { ...(env.store.runtime || {}), exitRouteKey: null, tunnelState: "warmup", failCount: 0, routePending: true };
    ctx.fetch = async (url, opts) => {
      const u = String(url);
      if (u.indexOf("ipwho.is") !== -1 || u.indexOf("ipinfo.io") !== -1 || u.indexOf("api.ip.sb") !== -1) {
        if (opts && opts.signal) {
          hungSignal = opts.signal;
          signals.push(opts.signal);
          await new Promise((resolve) => {
            if (opts.signal.aborted) { resolve(); return; }
            const id = setInterval(() => { if (opts.signal.aborted) { clearInterval(id); resolve(); } }, 5);
            setTimeout(() => { clearInterval(id); resolve(); }, 2000);
          });
          throw new Error("AbortError");
        }
      }
      if (u.indexOf("127.0.0.1:") !== -1) return { ok: false, status: 400, headers: { get: () => "text/plain" } };
      return prevFetch(url);
    };
    const inFlight = hooks.probeCycle();
    await tick();
    await new Promise((r) => setTimeout(r, 35));
    const t0 = Date.now();
    const firstSignal = [];
    // capture first stub signal (old probe) separately from new verification probe
    await hooks.patchSettings({ proxy: { scheme: "http", host: "127.0.0.1", port: 10810, pinned: true } });
    const took = Date.now() - t0;
    ok(took < 300, "new port save is not blocked behind a slow old-route probe (got " + took + " ms)");
    ok(signals.length > 0 && signals.some((sig) => sig.aborted === true), "old-route probe is cancelled when route generation changes");
    releaseHung();
    await inFlight.catch(() => {});
    ctx.fetch = prevFetch;
  }

  console.log("failed selected proxy clears stale exit identity and status");
  {
    const prevFetch = ctx.fetch;
    env.store.settings = {
      ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS)),
      enabled: true,
      tunnel: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.tunnel)), mode: "proxy" },
      proxy: { ...JSON.parse(JSON.stringify(hooks.DEFAULT_SETTINGS.proxy)), scheme: "http", host: "127.0.0.1", port: 39975, pinned: true }
    };
    env.store.runtime = {
      ...(env.store.runtime || {}),
      tunnelState: "up", exitRouteKey: "on|proxy|auto|http|127.0.0.1|11810",
      exitIp: EXIT_IP, exitCountry: "JP", failCount: 0, routePending: true
    };
    ctx.fetch = async (url) => {
      if (String(url).indexOf("127.0.0.1:") !== -1) throw new Error("ECONNREFUSED");
      throw new Error("net::ERR_PROXY_CONNECTION_FAILED");
    };
    await hooks.applyAll(env.store.settings, "set-config", null, { routePending: true }, true);
    await tick();
    let failedRt = await hooks.getRuntime();
    ok(failedRt.tunnelState === "warmup", "failed selected proxy is not reported up (got " + failedRt.tunnelState + ")");
    ok(!failedRt.exitRouteKey && !failedRt.exitCountry && !failedRt.exitIp,
      "failed selected proxy clears stale old-route exit key/ip/country");
    ok(failedRt.selectedRouteKey === "on|proxy|auto|http|127.0.0.1|39975",
      "failed selected proxy records the new selected route key");
    ctx.fetch = prevFetch;
  }

  console.log("\n" + (checks - failures) + "/" + checks + " checks passed");
  if (failures) process.exit(1);
}

main().catch((e) => { console.error("HARNESS ERROR:", e); process.exit(1); });
