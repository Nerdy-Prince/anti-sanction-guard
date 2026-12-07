import fs from 'fs';
import path from 'path';
import vm from 'vm';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SRC = path.join(__dirname, '..', 'background.js');
const code = fs.readFileSync(SRC, 'utf8');

function makeChrome() {
  const store = {};
  const dynamicRules = [];
  const notificationList = [];
  const storageListeners = [];
  let proxyValue = null;
  let webrtcPolicy = null;
  let geolocationEnabled = true;

  const runtime = {
    id: 'test-extension-id',
    lastError: null,
    onInstalled: { addListener: function() {} },
    onStartup: { addListener: function() {} },
    onMessage: { addListener: function() {} },
    sendMessage: function(msg) { return Promise.resolve({ ok: true }); }
  };

  const storage = {
    local: {
      get: async function(k) {
        const out = {};
        if (typeof k === 'string') {
          if (k in store && store[k] !== undefined) out[k] = JSON.parse(JSON.stringify(store[k]));
        } else if (Array.isArray(k)) {
          for (const x of k) if (x in store && store[x] !== undefined) out[x] = JSON.parse(JSON.stringify(store[x]));
        } else if (k == null) {
          for (const x of Object.keys(store)) if (store[x] !== undefined) out[x] = JSON.parse(JSON.stringify(store[x]));
        }
        return out;
      },
      set: async function(obj) {
        const changes = {};
        for (const [k, v] of Object.entries(obj)) {
          changes[k] = { oldValue: store[k], newValue: JSON.parse(JSON.stringify(v)) };
          store[k] = JSON.parse(JSON.stringify(v));
        }
        for (const fn of storageListeners) fn(changes, 'local');
      }
    },
    onChanged: { addListener: function(fn) { storageListeners.push(fn); } }
  };

  const proxy = {
    settings: {
      set: async function(args) { proxyValue = JSON.parse(JSON.stringify(args.value)); },
      get: async function() { return { value: proxyValue ? JSON.parse(JSON.stringify(proxyValue)) : null }; },
      clear: function() { proxyValue = { mode: 'direct' }; },
      onChange: { addListener: function() {} }
    }
  };

  const declarativeNetRequest = {
    updateDynamicRules: async function(args) {
      const removeRuleIds = args.removeRuleIds || [];
      const addRules = args.addRules || [];
      for (const id of removeRuleIds) {
        const i = dynamicRules.findIndex(function(r) { return r.id === id; });
        if (i >= 0) dynamicRules.splice(i, 1);
      }
      for (const rule of addRules) {
        const i = dynamicRules.findIndex(function(x) { return x.id === rule.id; });
        if (i >= 0) dynamicRules.splice(i, 1);
        dynamicRules.push(JSON.parse(JSON.stringify(rule)));
      }
    },
    getDynamicRules: async function() {
      return dynamicRules.map(function(r) { return JSON.parse(JSON.stringify(r)); });
    }
  };

  const privacy = {
    network: {
      webRTCIPHandlingPolicy: {
        set: async function(args) { webrtcPolicy = args.value; },
        clear: async function() { webrtcPolicy = null; },
        get: async function() { return { value: webrtcPolicy || 'default', levelOfControl: 'controlled_by_this_extension' }; }
      },
      geolocationEnabled: {
        set: async function(args) { geolocationEnabled = args.value; },
        get: async function() { return { value: geolocationEnabled || true, levelOfControl: 'controlled_by_this_extension' }; }
      }
    }
  };

  const alarms = {
    create: function() {},
    clear: async function() { return true; },
    onAlarm: { addListener: function() {} }
  };

  const action = {
    setBadgeText: async function() {},
    setBadgeBackgroundColor: async function() {},
    setBadgeTextColor: async function() {}
  };

  const notifications = {
    create: async function(id, opts) { notificationList.push(opts); return id; }
  };

  const webRequest = {
    onErrorOccurred: { addListener: function() {} }
  };

  const webNavigation = {
    onCommitted: { addListener: function() {} },
    onCreatedNavigationTarget: { addListener: function() {} }
  };

  const management = {
    getAll: async function() { return []; },
    setEnabled: async function() {}
  };

  const chrome = {
    runtime: runtime,
    storage: storage,
    proxy: proxy,
    declarativeNetRequest: declarativeNetRequest,
    privacy: privacy,
    alarms: alarms,
    action: action,
    notifications: notifications,
    webRequest: webRequest,
    webNavigation: webNavigation,
    management: management
  };

  return { chrome, store, dynamicRules, notifications: notificationList, getProxy: function() { return proxyValue; }, getPolicy: function() { return webrtcPolicy; }, getGeolocation: function() { return geolocationEnabled; } };
}

const env = makeChrome();

class AbortControllerShim {
  constructor() { this.signal = { aborted: false }; }
  abort() { this.signal.aborted = true; }
}

const ctx = {
  console: console,
  fetch: async function() { return { ok: true, json: async function() { return {}; } }; },
  chrome: env.chrome,
  setTimeout: setTimeout,
  clearTimeout: clearTimeout,
  setInterval: setInterval,
  clearInterval: clearInterval,
  AbortController: AbortControllerShim,
  self: {}
};
ctx.globalThis = ctx;
ctx.self = ctx;
vm.createContext(ctx);
vm.runInContext(code, ctx, { filename: 'background.js' });
const hooks = ctx.__hooks();

const s = hooks.DEFAULT_SETTINGS;
const pacData = hooks.buildPacScript({ scheme: 'socks5', host: '127.0.0.1', port: 10808 }, s.bypass);

const pacCtx = {
  dnsDomainIs: function(host, domain) { return host.length >= domain.length && host.indexOf(domain, host.length - domain.length) !== -1; },
  isPlainHostName: function(host) { return host.indexOf('.') === -1; },
  shExpMatch: function(host, pattern) { const regex = pattern.replace(/\./g, '\\.').replace(/\*/g, '.*'); return new RegExp('^' + regex + '$').test(host); },
  isInNet: function(host, pattern, mask) {
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return false;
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

// Compat sites are opt-in. With the switch off (the default) they must be
// tunnelled like every other host; the old PAC sent them DIRECT unconditionally,
// which handed Google/YouTube/GitHub the real egress IP.
const compatHosts = ['google.com', 'www.google.com', 'youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be', 'youtube-nocookie.com', 'googlevideo.com', 'ytimg.com', 'yt3.ggpht.com', 'i.ytimg.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 's.youtube.com', 'studio.youtube.com', 'tv.youtube.com', 'music.youtube.com', 'kids.youtube.com', 'fonts.gstatic.com', 'fonts.googleapis.com', 'googleapis.com', 'googleusercontent.com', 'gstatic.com', 'accounts.google.com', 'signin.google.com', 'myaccount.google.com', 'security.google.com', 'github.com', 'stackoverflow.com', 'login.microsoftonline.com', 'appleid.apple.com'];

let allPass = true;

console.log('Default PAC (compat mode OFF) — every foreign host must be tunnelled:');
for (const host of compatHosts.concat(['example.com', 'x.com', '8.8.8.8'])) {
  const actual = f('http://' + host + '/', host) === 'DIRECT' ? 'DIRECT' : 'PROXY';
  const okHost = actual === 'PROXY';
  if (!okHost) allPass = false;
  console.log(host.padEnd(35) + ' => ' + actual + ' ' + (okHost ? '✓' : '✗ (real-IP leak)'));
}
if (/google\.com|youtube|github|microsoft|apple\.com/i.test(pacData)) {
  allPass = false;
  console.log('✗ default PAC still contains compat host literals');
} else {
  console.log('✓ default PAC contains no compat host literals');
}

// Opt in: only the listed hosts go DIRECT, and the Iranian DIRECT list still wins.
const pacCtxCompat = Object.assign({}, pacCtx);
vm.createContext(pacCtxCompat);
vm.runInContext(hooks.buildPacScript({ scheme: 'socks5', host: '127.0.0.1', port: 10808 }, s.bypass,
  hooks.compatSitesFor({ compatMode: true })), pacCtxCompat);
const fc = pacCtxCompat.FindProxyForURL;

console.log('\nOpt-in PAC (compat mode ON) — listed hosts DIRECT, rest tunnelled:');
for (const host of compatHosts.concat(['example.com', 'x.com', 'digikala.com', 'bank.ir'])) {
  const actual = fc('http://' + host + '/', host) === 'DIRECT' ? 'DIRECT' : 'PROXY';
  const expected = compatHosts.includes(host) || host === 'digikala.com' || host.endsWith('.ir') ? 'DIRECT' : 'PROXY';
  const okHost = actual === expected;
  if (!okHost) allPass = false;
  console.log(host.padEnd(35) + ' => ' + actual + ' ' + (okHost ? '✓' : '✗ expected ' + expected));
}
console.log('\nAll sites correctly routed:', allPass ? 'PASS' : 'FAIL');