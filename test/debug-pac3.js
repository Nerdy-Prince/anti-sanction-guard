const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SRC = path.join(__dirname, '..', 'background.js');
const code = fs.readFileSync(SRC, 'utf8');

function makeChrome() {
  const store = {};
  const dynamicRules = [];
  const notifications = [];
  const storageListeners = [];
  let proxyValue = null;
  let webrtcPolicy = null;
  let geolocationEnabled = true;

  const chrome = {
    runtime: { id: 'test-extension-id', lastError: null, onInstalled: { addListener() {} }, onStartup: { addListener() {} }, onMessage: { addListener() {} }, sendMessage: (msg) => Promise.resolve({ ok: true }) },
    storage: { local: { async get(k) { const out = {}; if (typeof k === 'string') { if (k in store && store[k] !== undefined) out[k] = JSON.parse(JSON.stringify(store[k])); } else if (Array.isArray(k)) { for (const x of k) if (x in store && store[x] !== undefined) out[x] = JSON.parse(JSON.stringify(store[x])); } else if (k == null) { for (const x of Object.keys(store)) if (store[x] !== undefined) out[x] = JSON.parse(JSON.stringify(store[x])); } return out; }, async set(obj) { const changes = {}; for (const [k, v] of Object.entries(obj)) { changes[k] = { oldValue: store[k], newValue: JSON.parse(JSON.stringify(v)) }; store[k] = JSON.parse(JSON.stringify(v)); } for (const fn of storageListeners) fn(changes, 'local'); } }, onChanged: { addListener(fn) { storageListeners.push(fn); } } },
    proxy: { settings: { async set({ value }) { proxyValue = JSON.parse(JSON.stringify(value)); }, async get() { return { value: proxyValue ? JSON.parse(JSON.stringify(proxyValue)) : null }; }, clear() { proxyValue = { mode: 'direct' }; }, onChange: { addListener() {} } } },
    declarativeNetRequest: { async updateDynamicRules({ removeRuleIds = [], addRules = [] }) { for (const id of removeRuleIds) { const i = dynamicRules.findIndex((r) => r.id === id); if (i >= 0) dynamicRules.splice(i, 1); } for (const rule of addRules) { const i = dynamicRules.findIndex((x) => x.id === rule.id); if (i >= 0) dynamicRules.splice(i, 1); dynamicRules.push(JSON.parse(JSON.stringify(rule))); } }, async getDynamicRules() { return dynamicRules.map((r) => JSON.parse(JSON.stringify(r))); } },
    privacy: { network: { webRTCIPHandlingPolicy: { async set({ value }) { webrtcPolicy = value; }, async clear() { webrtcPolicy = null; }, async get() { return { value: webrtcPolicy || 'default', levelOfControl: 'controlled_by_this_extension' }; } }, geolocationEnabled: { async set({ value }) { geolocationEnabled = value; }, async get() { return { value: geolocationEnabled || true, levelOfControl: 'controlled_by_this_extension' }; } } } },
    alarms: { create() {}, async clear() { return true; }, onAlarm: { addListener() {} } },
    action: { async setBadgeText() {}, async setBadgeBackgroundColor() {}, async setBadgeTextColor() {} },
    notifications: { async create(id, opts) { notifications.push(opts); return id; } },
    webRequest: { onErrorOccurred: { addListener() {} } },
    webNavigation: { onCommitted: { addListener() {} }, onCreatedNavigationTarget: { addListener() {} } },
    management: { async getAll() { return []; }, async setEnabled() {} }
  };

  return { chrome, store, dynamicRules, notifications, getProxy: () => proxyValue, getPolicy: () => webrtcPolicy, getGeolocation: () => geolocationEnabled };
}

const env = makeChrome();

class AbortControllerShim { constructor() { this.signal = { aborted: false }; } abort() { this.signal.aborted = true; } }

const ctx = { console, fetch: async () => ({ ok: true, json: async () => ({}) }), chrome: env.chrome, setTimeout, clearTimeout, setInterval, clearInterval, AbortController: AbortControllerShim, self: {} };
ctx.globalThis = ctx;
ctx.self = ctx;
vm.createContext(ctx);
vm.runInContext(code, ctx, { filename: 'background.js' });
const hooks = ctx.__hooks();

const s = hooks.DEFAULT_SETTINGS;
const pacData = hooks.buildPacScript({ scheme: 'socks5', host: '127.0.0.1', port: 10808 }, s.bypass);

const pacCtx = {
  dnsDomainIs: (host, domain) => host.length >= domain.length && host.indexOf(domain, host.length - domain.length) !== -1,
  isPlainHostName: (host) => host.indexOf('.') === -1,
  shExpMatch: (host, pattern) => { const regex = pattern.replace(/\./g, '\\.').replace(/\*/g, '.*'); return new RegExp('^' + regex + '$').test(host); },
  isInNet: (host, pattern, mask) => {
    // Only handle IPv4 - if host is not IPv4, return false
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return false;
    // Pattern must also be IPv4 format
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

// Test the failing cases with fixed isInNet
const hosts = ['172.15.0.1', '8.8.8.8', '151.238.130.119'];
for (const host of hosts) {
  console.log(host, ':', f('http://' + host + '/', host));
}