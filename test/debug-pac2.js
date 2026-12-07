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
  isInNet: (host, pattern, mask) => { if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return false; const ipParts = host.split('.').map(Number); const patternParts = pattern.split('.').map(Number); const maskParts = mask.split('.').map(Number); for (let i = 0; i < 4; i++) { if ((ipParts[i] & maskParts[i]) !== (patternParts[i] & maskParts[i])) return false; } return true; }
};
vm.createContext(pacCtx);
vm.runInContext(pacData, pacCtx);
const f = pacCtx.FindProxyForURL;

// Let's trace through the actual PAC function logic step by step
const host = '172.15.0.1';
console.log('=== TRACE for', host, '===');

// iranian array check
const iranian = [
    'ir', 'gov.ir', 'ac.ir', 'sch.ir', 'id.ir', 'co.ir', 'net.ir', 'org.ir',
    'snapp.ir', 'digikala.com', 'divar.ir', 'tapsi.ir', 'alibaba.ir', 'bamilo.com',
    'torob.com', 'sheypoor.com', 'hamrahcard.com', 'mellatbank.ir', 'samanbank.ir',
    'parsianbank.ir', 'pasargadbank.ir', 'tejaratbank.ir', 'saderatbank.ir',
    'sepahbank.ir', 'maskanbank.ir', 'keshavarzbank.ir', 'postbank.ir', 'enbank.ir',
    'ayandehbank.ir', 'iran.gov.ir', 'president.ir', 'majlis.ir', 'mfa.ir', 'moi.ir',
    'police.ir', 'army.ir', 'irna.ir', 'isna.ir', 'farsnews.ir', 'tasnimnews.com',
    'khabaronline.ir', 'mashreghnews.ir', 'yjc.ir', 'varzesh3.com', 'footballi.net',
    'persianfootball.com', 'namnak.com', 'khabarvarzeshi.com', 'metalnews.ir',
    'zoomit.ir', 'techrasa.com', 'irantech.ir', 'pegahtech.ir', 'hamshahrionline.ir',
    'donya-e-eqtesad.com', 'eghtesadonline.com', 'donya-e-eghtesad.com', 'eqtesadnews.com',
    'bourse.ir', 'cbi.ir', 'tsetmc.com', 'codal.ir', 'farabourse.com', 'rahavard365.com'
];

console.log('--- iranian array ---');
for (let i = 0; i < iranian.length; i++) {
  const d = iranian[i];
  const match1 = host === d;
  const match2 = pacCtx.dnsDomainIs(host, '.' + d);
  const match3 = pacCtx.shExpMatch(host, '*.' + d);
  if (match1 || match2 || match3) {
    console.log('MATCH iranian:', d, 'exact:', match1, 'dnsDomainIs:', match2, 'shExpMatch:', match3);
  }
}

console.log('--- Iranian TLDs ---');
console.log('endsWith .ir:', host.endsWith('.ir'));
console.log('=== ir:', host === 'ir');

console.log('--- bypass ---');
const bypass = ['*.ir', '*.gov.ir', '*.ac.ir', '*.sch.ir', 'snapp.ir', 'digikala.com', 'divar.ir', 'tapsi.ir', 'localhost', '127.0.0.1', '::1'];
for (let i = 0; i < bypass.length; i++) {
  const d = bypass[i];
  const match1 = host === d;
  const match2 = pacCtx.dnsDomainIs(host, '.' + d);
  const match3 = pacCtx.shExpMatch(host, '*.' + d);
  if (match1 || match2 || match3) {
    console.log('MATCH bypass:', d, 'exact:', match1, 'dnsDomainIs:', match2, 'shExpMatch:', match3, 'pattern: *.' + d, 'regex:', ('*.' + d).replace(/\./g, '\\.').replace(/\*/g, '.*'));
  }
}

console.log('--- plain hostname ---');
console.log('isPlainHostName:', pacCtx.isPlainHostName(host));

console.log('--- private ranges ---');
console.log('isInNet 10.0.0.0/8:', pacCtx.isInNet(host, '10.0.0.0', '255.0.0.0'));
console.log('isInNet 172.16.0.0/12:', pacCtx.isInNet(host, '172.16.0.0', '255.240.0.0'));
console.log('isInNet 192.168.0.0/16:', pacCtx.isInNet(host, '192.168.0.0', '255.255.0.0'));
console.log('isInNet 127.0.0.0/8:', pacCtx.isInNet(host, '127.0.0.0', '255.0.0.0'));
console.log('isInNet 169.254.0.0/16:', pacCtx.isInNet(host, '169.254.0.0', '255.255.0.0'));
console.log('isInNet fc00::/7:', pacCtx.isInNet(host, 'fc00::', 'fe00::'));
console.log('isInNet fe80::/10:', pacCtx.isInNet(host, 'fe80::', 'fec0::'));

console.log('RESULT:', f('http://' + host + '/', host));