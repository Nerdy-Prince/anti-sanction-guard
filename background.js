// ================================================================
// AntiSanction Guard v2 - background service worker
// Version 2.0.0
//
// Single source of truth = chrome.storage.local "settings".
// Runtime state (probe results, tunnel state, measured exit geo)
// lives in chrome.storage.local "runtime" so the popup reads the
// same values the worker applies.
//
// NEW IN v2:
//  - System VPN detection via chrome.system.network API
//  - Automatic geo-profile adaptation when full-tunnel VPN detected
//  - Comprehensive geo-profile database (timezone, locale, Accept-Language, coordinates, ISP patterns)
//  - Zero-leak fingerprint consistency enforcement
//  - Fail-closed kill-switch with DNR dynamic rules
//  - Iranian domains always route DIRECT via PAC (never tunneled)
//
// Design principles:
//  - FAIL-CLOSED: proxy configured + tunnel down => block ALL browser
//    traffic (DNR dynamic rule) until probes succeed again.
//  - Iranian domains always route DIRECT via PAC (never tunneled).
//  - The spoof profile (timezone/locale/geo) is derived from the
//    MEASURED exit country, never from a hardcoded default.
//  - No extension tunnel => {mode:"system"}; never {mode:"direct"}, which
//    would override (and break) an OS-level VPN proxy.
//  - VPN detection takes precedence over configured proxy when active.
//  - chrome.scripting.executeScript installs spoof via installSpoofs(cfg)
//    in MAIN world (one-shot closure, no message bridge).
// ================================================================

"use strict";

const SETTINGS_KEY = "settings";
const RUNTIME_KEY = "runtime";
const SETTINGS_VERSION = 3;
// One random string, minted once per installation and never sent anywhere.
// It is mixed into the page-side noise seed so two machines that happen to
// share the same exit country do not share the exact same canvas/audio
// perturbation (a stable value derived from the exit alone would be a
// cross-user identifier, not just a cross-profile one).
const INSTALL_ID_KEY = "asg-install-id";

const DNR_BLOCK_ID = 100;
const DNR_AL_ID = 101;
const DNR_UA_ID = 102;
// Explicit allow rules for the probe endpoints. The block rule exempts the
// extension's own requests via excludedInitiatorDomains, but that semantics is
// not something this project can verify from here, and a block that also stops
// the recovery probes is unrecoverable by design (the tunnel can never be seen
// as healthy again). A dedicated allow rule with a higher priority than the
// block makes recovery independent of who the initiator is reported to be.
const DNR_PROBE_ALLOW_ID = 103;
// Private/intranet request shapes the PAC deliberately sends DIRECT
// (loopback, RFC1918, link-local, plain single-label hostnames). DNR's
// excludedRequestDomains cannot express an IP RANGE, so the kill-switch block
// had no matching exemption and a request to a router admin page (a private
// IP host) or a local single-label name was BLOCKED while the armed block was
// up - the PAC and the block silently disagreed. These are positive `allow`
// rules (priority above the block) whose regexes mirror the PAC's DIRECT cases.
const DNR_LOCAL_ALLOW_ID_BASE = 200;
const DNR_LOCAL_ALLOW_REGEXES = [
  // loopback + RFC1918 + link-local IPv4 literals, any port/creds/path
  "^https?://(?:10\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}|172\\.(?:1[6-9]|2[0-9]|3[01])\\.[0-9]{1,3}\\.[0-9]{1,3}|192\\.168\\.[0-9]{1,3}\\.[0-9]{1,3}|127\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}|169\\.254\\.[0-9]{1,3}\\.[0-9]{1,3})(?::[0-9]+)?(?:[/?#]|$)",
  // IPv6 loopback
  "^https?://\\[::1\\](?::[0-9]+)?(?:[/?#]|$)",
  // plain single-label hostname (local intranet), e.g. a bare router name
  "^https?://[^./:?#]+(?::[0-9]+)?(?:[/?#]|$)"
];
function localAllowRules() {
  return DNR_LOCAL_ALLOW_REGEXES.map((re, i) => ({
    id: DNR_LOCAL_ALLOW_ID_BASE + i,
    priority: 100002,
    action: { type: "allow" },
    condition: { regexFilter: re, resourceTypes: DNR_RESOURCE_TYPES }
  }));
}
function localAllowRuleIds() {
  return DNR_LOCAL_ALLOW_REGEXES.map((_, i) => DNR_LOCAL_ALLOW_ID_BASE + i);
}
// One source of truth for every host the extension's own measurements talk to:
// the exit-IP/geo endpoints (EXIT_ENDPOINTS), the address->country lookup
// (lookupCountryForIp), the RDAP registries (probeRegistry) and the company
// lookup (probeCompany). The DNR allow rule below must list ALL of them: if a
// probe host is missing from the allow list the armed block can catch the very
// request that exists to prove the tunnel healthy again, and a probe to one of
// the allowed providers can fail in that window - an unrecoverable-by-design
// seal. (The old list omitted api.ip.sb, api.country.is and all five RDAP
// hosts, which are exactly the fallbacks used when ipapi/ipwho rate-limit.)
const PROBE_DOMAINS = [
  "ipapi.co", "ipwho.is", "api.ip.sb", "ipinfo.io", "ifconfig.me",
  "api.ipify.org", "api.country.is",
  "rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net",
  "rdap.lacnic.net", "rdap.afrinic.net"
];
const PROBE_ALARM = "asg-probe";
const VPN_CHECK_ALARM = "asg-vpn-check";

const DNR_RESOURCE_TYPES = [
  "main_frame", "sub_frame", "stylesheet", "script", "image", "font",
  "object", "xmlhttprequest", "ping", "csp_report", "media",
  "websocket", "webtransport", "webbundle", "other"
];

const PROXY_SCHEMES = ["socks5", "socks4", "http", "https"];
const WEBRTC_POLICIES = [
  "default",
  "default_public_and_private_interfaces",
  "default_public_interface_only",
  "disable_non_proxied_udp"
];
const GEO_MODES = ["proxy", "block", "allow"];
const TUNNEL_MODES = ["system", "proxy"];

// ================================================================
// COMPREHENSIVE GEO-PROFILE DATABASE
// Maps exit country -> complete fingerprint profile
// ================================================================


const GEO_PROFILES = {
  // Germany (primary target)
  DE: {
    timezone: "Europe/Berlin",
    locale: "de-DE",
    acceptLanguage: "de-DE,de;q=0.9,en-DE;q=0.8,en;q=0.7",
    coordinates: { lat: 52.5200, lng: 13.4050 }, // Berlin
    city: "Berlin",
    country: "Germany",
    countryCode: "DE",
    ispPatterns: ["Deutsche Telekom", "Vodafone", "Telefonica", "1&1", "Colt", "Level3", "Cogent", "Hetzner", "Contabo"],
    asnPatterns: ["3320", "3209", "6805", "8422", "8928", "12389", "24940", "60068"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // United States
  US: {
    timezone: "America/New_York",
    locale: "en-US",
    acceptLanguage: "en-US,en;q=0.9",
    coordinates: { lat: 40.7128, lng: -74.0060 }, // New York
    city: "New York",
    country: "United States",
    countryCode: "US",
    ispPatterns: ["Comcast", "Verizon", "AT&T", "Charter", "Cox", "Level3", "Cogent", "DigitalOcean", "Vultr", "Linode", "AWS", "Google Cloud", "Microsoft Azure"],
    asnPatterns: ["7922", "7018", "20115", "20001", "22773", "16509", "15169", "8075", "63949", "63956", "395113", "394406"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Netherlands
  NL: {
    timezone: "Europe/Amsterdam",
    locale: "nl-NL",
    acceptLanguage: "nl-NL,nl;q=0.9,en-NL;q=0.8,en;q=0.7",
    coordinates: { lat: 52.3676, lng: 4.9041 }, // Amsterdam
    city: "Amsterdam",
    country: "Netherlands",
    countryCode: "NL",
    ispPatterns: ["KPN", "Ziggo", "T-Mobile", "LeaseWeb", "NFOrce", "WorldStream", "DigitalOcean", "Vultr", "Hetzner"],
    asnPatterns: ["286", "6830", "1239", "60781", "43350", "20473", "14061", "395113"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // France
  FR: {
    timezone: "Europe/Paris",
    locale: "fr-FR",
    acceptLanguage: "fr-FR,fr;q=0.9,en-FR;q=0.8,en;q=0.7",
    coordinates: { lat: 48.8566, lng: 2.3522 }, // Paris
    city: "Paris",
    country: "France",
    countryCode: "FR",
    ispPatterns: ["Orange", "SFR", "Bouygues", "Free", "OVH", "Scaleway", "Online.net"],
    asnPatterns: ["3215", "15557", "5410", "12322", "16276", "12876", "212238"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // United Kingdom
  GB: {
    timezone: "Europe/London",
    locale: "en-GB",
    acceptLanguage: "en-GB,en;q=0.9",
    coordinates: { lat: 51.5074, lng: -0.1278 }, // London
    city: "London",
    country: "United Kingdom",
    countryCode: "GB",
    ispPatterns: ["BT", "Virgin Media", "Sky", "TalkTalk", "EE", "Vodafone", "DigitalOcean", "Linode", "AWS"],
    asnPatterns: ["2856", "5089", "5607", "9143", "13285", "15830", "16509", "395113"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Switzerland
  CH: {
    timezone: "Europe/Zurich",
    locale: "de-CH",
    acceptLanguage: "de-CH,de;q=0.9,en-CH;q=0.8,en;q=0.7,fr-CH;q=0.6,it-CH;q=0.5",
    coordinates: { lat: 47.3769, lng: 8.5417 }, // Zurich
    city: "Zurich",
    country: "Switzerland",
    countryCode: "CH",
    ispPatterns: ["Swisscom", "Sunrise", "Salt", "Init7", "Infomaniak", "Nexanet"],
    asnPatterns: ["3303", "6730", "21069", "210026", "34288"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [2560, 1440],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Sweden
  SE: {
    timezone: "Europe/Stockholm",
    locale: "sv-SE",
    acceptLanguage: "sv-SE,sv;q=0.9,en-SE;q=0.8,en;q=0.7",
    coordinates: { lat: 59.3293, lng: 18.0686 }, // Stockholm
    city: "Stockholm",
    country: "Sweden",
    countryCode: "SE",
    ispPatterns: ["Telia", "Tele2", "Telenor", "Bahnhof", "Com Hem", "Binero"],
    asnPatterns: ["3301", "1257", "2119", "8473", "39651", "49605"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Singapore
  SG: {
    timezone: "Asia/Singapore",
    locale: "en-SG",
    acceptLanguage: "en-SG,en;q=0.9,zh-SG;q=0.8,ms-SG;q=0.7,ta-SG;q=0.6",
    coordinates: { lat: 1.3521, lng: 103.8198 }, // Singapore
    city: "Singapore",
    country: "Singapore",
    countryCode: "SG",
    ispPatterns: ["Singtel", "StarHub", "M1", "ViewQwest", "DigitalOcean", "Vultr", "Linode", "AWS"],
    asnPatterns: ["7473", "10091", "38065", "13335", "395113", "394406", "63949"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Japan
  JP: {
    timezone: "Asia/Tokyo",
    locale: "ja-JP",
    acceptLanguage: "ja-JP,ja;q=0.9,en-JP;q=0.8,en;q=0.7",
    coordinates: { lat: 35.6762, lng: 139.6503 }, // Tokyo
    city: "Tokyo",
    country: "Japan",
    countryCode: "JP",
    ispPatterns: ["NTT", "SoftBank", "KDDI", "IIJ", "Sakura", "GMO", "Conoha", "Linode", "Vultr", "AWS"],
    asnPatterns: ["2516", "17676", "2518", "2497", "9371", "7684", "395113", "394406"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Canada
  CA: {
    timezone: "America/Toronto",
    locale: "en-CA",
    acceptLanguage: "en-CA,en;q=0.9,fr-CA;q=0.8",
    coordinates: { lat: 43.6532, lng: -79.3832 }, // Toronto
    city: "Toronto",
    country: "Canada",
    countryCode: "CA",
    ispPatterns: ["Bell", "Rogers", "Telus", "Shaw", "Videotron", "Cogeco", "DigitalOcean", "Vultr", "AWS"],
    asnPatterns: ["577", "6327", "855", "6407", "5645", "395113", "394406", "16509"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Australia
  AU: {
    timezone: "Australia/Sydney",
    locale: "en-AU",
    acceptLanguage: "en-AU,en;q=0.9",
    coordinates: { lat: -33.8688, lng: 151.2093 }, // Sydney
    city: "Sydney",
    country: "Australia",
    countryCode: "AU",
    ispPatterns: ["Telstra", "Optus", "TPG", "Vocus", "Aussie Broadband", "DigitalOcean", "Vultr", "AWS"],
    asnPatterns: ["1221", "4804", "7545", "10143", "133618", "16509", "395113"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  },

  // Russia (common exit node)
  RU: {
    timezone: "Europe/Moscow",
    locale: "ru-RU",
    acceptLanguage: "ru-RU,ru;q=0.9,en-RU;q=0.8,en;q=0.7",
    coordinates: { lat: 55.7558, lng: 37.6173 }, // Moscow
    city: "Moscow",
    country: "Russia",
    countryCode: "RU",
    ispPatterns: ["Rostelecom", "MTS", "Beeline", "Megafon", "Yota", "Selectel", "Timeweb", "Reg.ru"],
    asnPatterns: ["12389", "8342", "8402", "31133", "208722", "49505", "9123", "34665", "210644"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  }
};

// Fallback profiles for countries not in GEO_PROFILES
const TZ_BY_COUNTRY = {
  RU: "Europe/Moscow", UA: "Europe/Kyiv", BY: "Europe/Minsk", DE: "Europe/Berlin",
  AT: "Europe/Vienna", CH: "Europe/Zurich", NL: "Europe/Amsterdam", BE: "Europe/Brussels",
  FR: "Europe/Paris", ES: "Europe/Madrid", IT: "Europe/Rome", PT: "Europe/Lisbon",
  GB: "Europe/London", IE: "Europe/Dublin", SE: "Europe/Stockholm", NO: "Europe/Oslo",
  FI: "Europe/Helsinki", DK: "Europe/Copenhagen", PL: "Europe/Warsaw", CZ: "Europe/Prague",
  RO: "Europe/Bucharest", GR: "Europe/Athens", TR: "Europe/Istanbul", AM: "Asia/Yerevan",
  GE: "Asia/Tbilisi", KZ: "Asia/Almaty", AZ: "Asia/Baku", IL: "Asia/Jerusalem",
  AE: "Asia/Dubai", SA: "Asia/Riyadh", EG: "Africa/Cairo", IN: "Asia/Kolkata",
  PK: "Asia/Karachi", SG: "Asia/Singapore", HK: "Asia/Hong_Kong", TW: "Asia/Taipei",
  JP: "Asia/Tokyo", KR: "Asia/Seoul", CN: "Asia/Shanghai", AU: "Australia/Sydney",
  NZ: "Pacific/Auckland", US: "America/New_York", CA: "America/Toronto",
  BR: "America/Sao_Paulo", AR: "America/Argentina/Buenos_Aires", MX: "America/Mexico_City",
  CL: "America/Santiago", CO: "America/Bogota", ZA: "Africa/Johannesburg"
};

const LANG_BY_COUNTRY = {
  RU: "ru-RU", UA: "uk-UA", BY: "be-BY", DE: "de-DE", AT: "de-DE", CH: "de-CH",
  NL: "nl-NL", BE: "nl-BE", FR: "fr-FR", ES: "es-ES", IT: "it-IT", PT: "pt-PT",
  GB: "en-GB", IE: "en-IE", SE: "sv-SE", NO: "nb-NO", FI: "fi-FI", DK: "da-DK",
  PL: "pl-PL", CZ: "cs-CZ", RO: "ro-RO", GR: "el-GR", TR: "tr-TR", AM: "hy-AM",
  GE: "ka-GE", KZ: "kk-KZ", AZ: "az-AZ", IL: "he-IL", AE: "ar-AE", SA: "ar-SA",
  EG: "ar-EG", IN: "en-IN", PK: "en-PK", SG: "en-SG", HK: "zh-HK", TW: "zh-TW",
  JP: "ja-JP", KR: "ko-KR", CN: "zh-CN", AU: "en-AU", NZ: "en-NZ", US: "en-US",
  CA: "en-CA", BR: "pt-BR", AR: "es-AR", MX: "es-MX", CL: "es-CL", CO: "es-CO", ZA: "en-ZA"
};

// Legacy fallback
const LEGACY_TZ_BY_COUNTRY = { ...TZ_BY_COUNTRY };
const LEGACY_LANG_BY_COUNTRY = { ...LANG_BY_COUNTRY };

// Iranian domain patterns - ALWAYS DIRECT
const IRANIAN_TLDS = [".ir", ".ir."];
const IRANIAN_DOMAINS = [
  "ir", "gov.ir", "ac.ir", "sch.ir", "id.ir", "co.ir", "net.ir", "org.ir",
  "snapp.ir", "digikala.com", "divar.ir", "tapsi.ir", "alibaba.ir",
  "bamilo.com", "torob.com", "sheypoor.com", "hamrahcard.com",
  "mellatbank.ir", "samanbank.ir", "parsianbank.ir", "pasargadbank.ir",
  "tejaratbank.ir", "saderatbank.ir", "sepahbank.ir", "maskanbank.ir",
  "keshavarzbank.ir", "postbank.ir", "enbank.ir", "ayandehbank.ir",
  "iran.gov.ir", "president.ir", "majlis.ir", "mfa.ir", "moi.ir",
  "police.ir", "army.ir", "irna.ir", "isna.ir", "farsnews.ir",
  "tasnimnews.com", "khabaronline.ir", "mashreghnews.ir", "yjc.ir",
  "varzesh3.com", "footballi.net", "persianfootball.com",
  "namnak.com", "khabarvarzeshi.com", "metalnews.ir",
  "zoomit.ir", "techrasa.com", "irantech.ir", "pegahtech.ir",
  "hamshahrionline.ir", "donya-e-eqtesad.com", "eghtesadonline.com",
  "donya-e-eghtesad.com", "eqtesadnews.com", "bourse.ir", "cbi.ir",
  "tsetmc.com", "codal.ir", "farabourse.com", "rahavard365.com"
];

// Default settings
// ================================================================
// PROTECTION LEVELS (1..10)
// ================================================================
// One dial with ten small steps. Each step turns on exactly one more layer
// than the step below, so "a bit more protection" is never a cliff - that is
// the whole reason the old all-or-nothing switch is gone.
//
// Two anchors are guaranteed by construction and asserted in
// test/background-test.js:
//   * the MIDDLE of the scale (5, the default) does not break sites. It keeps
//     the alignment that actually matters (timezone/language/geo/header) and
//     adds only the two noise layers no site can notice (canvas + audio);
//     nothing that changes the GPU string or the screen geometry is switched
//     on until 6/7, and the strict probe tolerance only appears at 9/10.
//   * the TOP of the scale (10) leaves nothing to fingerprint: every spoof
//     layer on, strictest probe tolerance, geolocation blocked, zero-leak mode,
//     and the compat DIRECT hole closed.
//
// A level only ever sets toggles the user can also set by hand; it is a preset,
// not a hidden second configuration. Because of that, DEFAULT_SETTINGS below is
// *derived* from the default level, so the two can never drift apart.
const DEFAULT_PROTECTION_LEVEL = 5;

const PROTECTION_PRESETS = [
  // level 1 - تونل و هویت، بدون هیچ نویزی
  { level: 1, name: "سبک", blurb: "تونل و هویت هم‌تراز؛ بدون هیچ نویزی", webrtcMask: false, canvasNoise: false, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 4, probeIntervalSec: 60,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 2 - + ماسک کاندیداهای WebRTC
  { level: 2, name: "سبک+", blurb: "ماسک کاندیداهای WebRTC تا آدرس محلی لو نرود", webrtcMask: true, canvasNoise: false, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 4, probeIntervalSec: 60,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 3 - + نویز کانواس
  { level: 3, name: "پایه", blurb: "نویز کانواس؛ اثر انگشت رندر یکتا می‌شود", webrtcMask: true, canvasNoise: true, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 3, probeIntervalSec: 45,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 4 - + نویز صدا
  { level: 4, name: "پایه+", blurb: "نویز صدا؛ AudioContext هم یکتا می‌شود", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 3, probeIntervalSec: 40,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 5 - پیش‌فرض: + الزام هم‌خوانی پروفایل (بدون شکستن سایت)
  { level: 5, name: "متعادل", blurb: "همخوانی اجباری پروفایل؛ امن، ولی بدون شکستن سایت", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 6 - + اسپوف WebGL
  { level: 6, name: "متعادل+", blurb: "اسپوف WebGL؛ رشتهٔ کارت گرافیک استتار می‌شود", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: false,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 7 - + اسپوف رزولوشن صفحه
  { level: 7, name: "قوی", blurb: "اسپوف WebGL و رزولوشن صفحه؛ پیکربندی نمایشگر هم استتار می‌شود", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: true,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 8 - + بستن حفرهٔ compat + کیلسوییچ اجباری
  { level: 8, name: "قوی+", blurb: "بستن حفرهٔ سازگاری (بدون مسیر DIRECT) و کیلسوییچ اجباری", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: true,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: true, strictMode: false, compatForcedOff: true },
  // level 9 - + بلاک جئولوکیشن + تحمل یک خطا
  { level: 9, name: "حداکثری", blurb: "بلاک جئولوکیشن و تحمل یک خطا در کاوش تونل", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: true,
    geolocation: "block", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: true, strictMode: false, compatForcedOff: true },
  // level 10 - پارانویا: + حالت سخت
  // NOTE on failTolerance: it is deliberately 2, not 1, at BOTH 9 and 10. A
  // bare probe TIMEOUT is ambiguous - through a chained exit (home -> relay ->
  // exit) a single 6 s miss is routine, not proof the tunnel is dead. Sealing
  // the whole browser on that one miss armed the DNR block-all mid-navigation,
  // so a request to a strict site returned ERR_BLOCKED_BY_CLIENT, which reads
  // exactly like a failed bot challenge; the next cycle unblocked and the next
  // blip re-blocked. `strictMode` still gives the paranoid level zero tolerance
  // where it matters: a CONFIRMED proxy failure (onProxyError, or a proxy-error
  // on a document) seals on the very first event (see noteProxyFailure/sealNow).
  // The mandatory PAC already fails closed on its own during any blip, so the
  // one-miss seal added no real protection - only the flap.
  { level: 10, name: "پارانویا", blurb: "حالت سخت: اولین خطای واقعی پروکسی کل شبکه را می‌بندد", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: true, screenSpoof: true,
    geolocation: "block", failTolerance: 2, probeIntervalSec: 30,
    enforceProfile: true, zeroLeakMode: true, strictMode: true, compatForcedOff: true }
];

function protectionPreset(level) {
  const n = Math.round(Number(level));
  const clamped = Number.isFinite(n) ? Math.min(PROTECTION_PRESETS.length, Math.max(1, n)) : DEFAULT_PROTECTION_LEVEL;
  return PROTECTION_PRESETS[clamped - 1];
}

// Turn a level into concrete settings. This is the only place a level is
// translated into toggles; everything downstream keeps reading the ordinary
// spoof/webrtc/tunnel/advanced flags, so the PAC, the kill-switch, the DNR
// rules and the injected config need no knowledge of levels at all.
function applyProtectionPreset(settings, level) {
  const p = protectionPreset(level);
  const s = deepMerge(settings || {}, {});
  s.protection = { ...(s.protection || {}), level: p.level };
  s.spoof = {
    ...(s.spoof || {}),
    canvasNoise: p.canvasNoise,
    audioNoise: p.audioNoise,
    clientRectsNoise: p.clientRectsNoise,
    fontFingerprintNoise: p.fontNoise,
    webglSpoof: p.webglSpoof,
    screenResolutionSpoof: p.screenSpoof,
    geolocation: p.geolocation
  };
  // Level 8+ closes the one hole a level may close on its own: compat sites
  // leave the tunnel (DIRECT) while their page keeps reporting the exit's
  // locale. That is a real-IP leak, which the top of the scale does not allow.
  if (p.compatForcedOff) s.spoof.compatMode = false;
  s.webrtc = { ...(s.webrtc || {}), maskCandidates: p.webrtcMask, spoofExit: p.webrtcMask };
  s.tunnel = { ...(s.tunnel || {}), probeIntervalSec: p.probeIntervalSec, failTolerance: p.failTolerance };
  s.advanced = {
    ...(s.advanced || {}),
    enforceProfileConsistency: p.enforceProfile,
    zeroLeakMode: p.zeroLeakMode,
    strictMode: p.strictMode,
    // Blocking non-proxied UDP is the WebRTC leak guard itself; it is not a
    // level knob, it stays on so no level can open a STUN path.
    blockNonProxiedUDP: true
  };
  return s;
}

// The plain, non-level parts of the configuration plus the concrete toggles of
// the default level. It is written out (not derived) so a reader - and
// test/privacy-audit.js, which scans this literal - can see exactly what ships;
// test/background-test.js asserts that it stays equal to preset 5, so the
// literal and the table cannot drift apart unnoticed.
const DEFAULT_SETTINGS = {
  version: SETTINGS_VERSION,
  enabled: true,
  vpnAutoAdapt: true,
  tunnel: {
    mode: "system",
    killSwitch: true,
    notify: true,
    probeIntervalSec: 30,
    failTolerance: 2
  },
  proxy: {
    scheme: "socks5",
    host: "127.0.0.1",
    port: 10808,
    username: "",
    password: ""
  },
  bypass: [
    "*.ir", "*.gov.ir", "*.ac.ir", "*.sch.ir",
    "snapp.ir", "digikala.com", "divar.ir", "tapsi.ir",
    "localhost", "127.0.0.1", "::1"
  ],
  protection: {
    level: DEFAULT_PROTECTION_LEVEL,
    // Per-host relaxation for the "this site broke" button: it drops the
    // aggressive JS noise for one host but never touches the tunnel, the
    // timezone, the language or the geolocation, so the host keeps seeing one
    // consistent identity. Unlike compat mode it can never send a request
    // DIRECT.
    hostOverrides: {}
  },
  spoof: {
    autoProfile: true,
    timezone: "",
    language: "",
    // These five are not level knobs: they are the identity alignment itself and
    // stay on at every level. They are listed here (rather than left undefined)
    // so the options page renders their checkboxes from real values instead of
    // guessing at a missing key.
    timezoneSpoof: true,
    languageSpoof: true,
    platformSpoof: true,
    hardwareConcurrencySpoof: true,
    deviceMemorySpoof: true,
    // Keep the HOST's OS family instead of claiming the country profile's
    // Windows triple. A Windows UA over the Linux font set is the classic
    // bot-check tell; the OS is not a region signal, so aligning it costs no
    // privacy and removes the contradiction (see alignProfileToHost).
    osAlign: true,
    // Level 5 toggles: canvas + audio noise only. Nothing that changes layout,
    // geometry or GPU strings - that is what keeps the middle of the scale from
    // breaking sites.
    canvasNoise: true,
    audioNoise: true,
    clientRectsNoise: false,
    fontFingerprintNoise: false,
    webglSpoof: false,
    screenResolutionSpoof: false,
    geolocation: "proxy",
    // Compat mode is a breach in the uniform story (listed sites go DIRECT and
    // keep the real Accept-Language), so it is off unless the user asks for it.
    compatMode: false
  },
  webrtc: {
    policy: "disable_non_proxied_udp",
    maskCandidates: true,
    spoofExit: true
  },
  advanced: {
    // Off by default: one dropped probe must not seal the network, since a
    // 4 s timeout on a slow link would block everything on a blip.
    strictMode: false,
    blockNonProxiedUDP: true,
    enforceProfileConsistency: true,
    zeroLeakMode: false
  }
};

// ================================================================
// UTILITY FUNCTIONS
// ================================================================

function deepMerge(target, source) {
  const out = { ...target };
  for (const k of Object.keys(source)) {
    if (source[k] && typeof source[k] === "object" && !Array.isArray(source[k])) {
      out[k] = deepMerge(target[k] || {}, source[k]);
    } else {
      out[k] = source[k];
    }
  }
  return out;
}

function validTz(tz) {
  try { Intl.DateTimeFormat(undefined, { timeZone: tz }); return true; } catch (e) { return false; }
}
function validPort(p) {
  if (typeof p === "string" && !/^[0-9]+$/.test(p.trim())) return false;
  if (typeof p !== "number" && typeof p !== "string") return false;
  const n = Number(p);
  return Number.isInteger(n) && n > 0 && n < 65536;
}
function validHost(h) { return /^([a-z0-9.-]+|\[[0-9a-f:]+\])$/i.test(h); }
function validLang(l) { try { new Intl.Locale(l); return true; } catch (e) { return false; } }

function normalizeBypass(raw) {
  return String(raw || "")
    .split(/[\r\n,]+/)
    .map(s => s.trim())
    .filter(s => s.length)
    .map(s => s.replace(/^\*\./, ""));
}

function hostMatches(host, pattern) {
  if (!pattern) return false;
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    return host === suffix || host.endsWith("." + suffix);
  }
  return host === pattern;
}

function isIranianHost(host) {
  const h = host.toLowerCase();
  for (const d of IRANIAN_DOMAINS) {
    if (h === d || h.endsWith("." + d)) return true;
  }
  for (const tld of IRANIAN_TLDS) {
    if (h.endsWith(tld)) return true;
  }
  return false;
}

// ================================================================
// PAC SCRIPT GENERATION
// ================================================================

// ================================================================
// COMPAT MODE (opt-in)
// ================================================================
// One decision, one place. Every consumer - PAC routing, the Accept-Language
// DNR rule, the kill-switch exemptions and the per-site spoof config - must ask
// this function. Compat sites step back from the tunnel (DIRECT) and relax
// canvas/WebGL/WebRTC, but they are still spoofed for timezone/language/geo, so
// the header rewrite must keep covering them. If even one consumer kept using
// the raw list while the others went strict, a site would see a strict
// fingerprint arriving on a direct connection, or the reverse: the exact
// contradiction this project exists to rule out. Returns [] when compat mode is
// off, which is the default.
function compatSitesFor(spoof) {
  const s = spoof || {};
  if (s.compatMode !== true) return [];
  const list = Array.isArray(s.compatSites) && s.compatSites.length
    ? s.compatSites
    : DEFAULT_COMPAT_SITES;
  return list.filter(d => typeof d === "string" && d.length > 0);
}

// Hosts whose page is served natively, so the browser's own Accept-Language is
// the truthful value on the wire. This has to be exactly the set that
// computeSiteCfg() refuses to spoof (isIranianHost), and nothing more:
//   - compat hosts are still spoofed for timezone/language/geo, so they must
//     carry the spoofed language;
//   - "bypass" entries only skip the tunnel, they still get the full page spoof,
//     so they must carry the spoofed language too.
// The old code derived this set from the bypass list with a ".ir" substring
// test. digikala.com is an Iranian host with a .com name: the page ran native
// (real locale in JS) while the same request carried ja-JP in the header, a
// one-line contradiction any site can check.
function headerExemptDomains() {
  const out = new Set(IRANIAN_DOMAINS);
  // The .ir TLD itself: DNR matches a listed domain and its subdomains, which is
  // what makes the single entry "ir" cover every *.ir host.
  out.add("ir");
  return [...out];
}

// PAC is generated as text, so every value interpolated into it is code. A
// stray quote, backslash or newline in a user-supplied bypass entry used to
// break the whole script - and a PAC that fails to parse makes Chrome fall back
// to DIRECT, i.e. a silent real-IP leak on every host. Only plain domain shapes
// are allowed through; anything else is dropped, never escaped and hoped for.
// The same normalisation strips a leading "*." so the PAC and the kill-switch
// (blockExemptDomains) agree on what an entry means.
function pacSafeDomains(list) {
  const out = new Set();
  for (const raw of Array.isArray(list) ? list : []) {
    const d = String(raw == null ? "" : raw).trim().toLowerCase().replace(/^\*\./, "");
    if (!d || d.length > 253) continue;
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(d)) continue;
    out.add(d);
  }
  return [...out];
}

function buildPacScript(proxyCfg, bypassList, compatSites) {
  const { scheme, host, port } = proxyCfg;
  // PAC proxy-list grammar is "<KEYWORD> host:port" - NOT a URL. Chrome splits
  // the returned string on ";", reads the first token as a scheme keyword and
  // the second as host:port. "socks5://127.0.0.1:10808" therefore parses as an
  // unknown keyword with no argument, the entry is dropped, the proxy list ends
  // up empty and the request goes DIRECT - a silent leak, the opposite of the
  // fail-closed design. Verified empirically in test/pac-proxy-proof.mjs.
  const PAC_KEYWORD = { socks5: "SOCKS5", socks4: "SOCKS4", socks: "SOCKS", http: "PROXY", https: "HTTPS", quic: "QUIC" };
  const keyword = PAC_KEYWORD[String(scheme || "").toLowerCase()] || "PROXY";
  const pacHost = String(host || "").indexOf(":") !== -1 && !/^\[.+\]$/.test(String(host))
    ? `[${host}]` : String(host);
  const proxyDirective = `${keyword} ${pacHost}:${port}`;
  const bypass = pacSafeDomains(bypassList).map(h => `"${h}"`).join(", ");
  // COMPAT-OPT-IN: this list used to be baked in unconditionally, which sent
  // Google/YouTube/GitHub/Microsoft-login DIRECT while every other request went
  // through the tunnel. On the wire that is a real-IP leak on exactly the sites
  // most likely to correlate it with the spoofed language, and it contradicts
  // the promise that every host sees the same geo story. It is now empty unless
  // the user turns compat mode on, so the default PAC has no hole in it.
  const compat = pacSafeDomains(compatSites).map(d => `"${d}"`).join(",\n    ");
  return `
function FindProxyForURL(url, host) {
  // Iranian domains ALWAYS direct
  var iranian = [
    ${IRANIAN_DOMAINS.map(d => `"${d}"`).join(",\n    ")}
  ];
  for (var i = 0; i < iranian.length; i++) {
    if (host === iranian[i] || dnsDomainIs(host, "." + iranian[i]) || shExpMatch(host, "*." + iranian[i])) {
      return "DIRECT";
    }
  }
  // Iranian TLDs
  if (host.endsWith(".ir") || host === "ir") return "DIRECT";

  // Compat sites are only routed DIRECT when the user opted in (see
  // compatSitesFor). A sensitive site that goes DIRECT in proxy mode sees the
  // real egress IP while the page still reports the spoofed locale.
  var compat = [
    ${compat}
  ];
  for (var i = 0; i < compat.length; i++) {
    if (host === compat[i] || dnsDomainIs(host, "." + compat[i]) || shExpMatch(host, "*." + compat[i])) {
      return "DIRECT";
    }
  }

  // User bypass list
  var bypass = [${bypass}];
  for (var i = 0; i < bypass.length; i++) {
    if (host === bypass[i] || dnsDomainIs(host, "." + bypass[i]) || shExpMatch(host, "*." + bypass[i])) {
      return "DIRECT";
    }
  }

  // Plain hostnames (no dots) -> DIRECT (local intranet).
  // IPv6 literals arrive with a colon and no dot, so isPlainHostName() treated
  // every IPv6 URL as an intranet name and sent it DIRECT - straight out of the
  // real address. Only loopback is local; a public IPv6 literal must ride the
  // tunnel like any other host.
  if (host.indexOf(":") !== -1) {
    if (host === "::1" || host === "[::1]") return "DIRECT";
    // IPv6 private / link-local / unique-local must be DIRECT like their IPv4
    // counterparts, or a LAN request (e.g. to a router's link-local address)
    // would be handed to a SOCKS proxy that cannot reach it. IPv4-mapped
    // addresses (::ffff:192.168.x) are checked against the mapped IPv4 form.
    var v6 = host.replace(/^\[|\]$/g, "").toLowerCase();
    if (/^(fe80|fc|fd)/.test(v6)) return "DIRECT";
    var mapped = v6.match(/^::ffff:(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})$/);
    if (mapped &&
        (isInNet(mapped[1], "10.0.0.0", "255.0.0.0") ||
         isInNet(mapped[1], "172.16.0.0", "255.240.0.0") ||
         isInNet(mapped[1], "192.168.0.0", "255.255.0.0") ||
         isInNet(mapped[1], "127.0.0.0", "255.0.0.0"))) {
      return "DIRECT";
    }
    return "${proxyDirective}";
  }
  if (isPlainHostName(host)) return "DIRECT";

  // Only pass IPv4 literals to isInNet. PAC implementations may resolve a
  // hostname before checking it, which would leak DNS for arbitrary hosts.
  var ipv4Literal = /^(?:\\d{1,3}\\.){3}\\d{1,3}$/.test(host);
  if (ipv4Literal &&
      (isInNet(host, "10.0.0.0", "255.0.0.0") ||
       isInNet(host, "172.16.0.0", "255.240.0.0") ||
       isInNet(host, "192.168.0.0", "255.255.0.0") ||
       isInNet(host, "127.0.0.0", "255.0.0.0") ||
       isInNet(host, "169.254.0.0", "255.255.0.0"))) {
    return "DIRECT";
  }

  // Every non-bypass request must stay on the proxy. A DIRECT fallback
  // would defeat the fail-closed DNR rule during a proxy outage.
  return "${proxyDirective}";
}
`.trim();
}

// ================================================================
// GEO PROFILE RESOLUTION
// ================================================================

// The wire Accept-Language a country's profile must emit. It is ALWAYS derived
// from the same language list the page advertises (buildLanguages(locale) ->
// acceptLanguageHeader), so the header and navigator.languages can never
// disagree. The hand-written `acceptLanguage` strings stored in GEO_PROFILES
// carried tails (e.g. DE "…en-DE;q=0.8,en;q=0.7") that buildLanguages never
// puts in navigator.languages ("de-DE","de","en-US") - a language the JS list
// omits is exactly the contradiction a bot check reads, and it made the early
// seal (which read the static string) alternate with the measured profile
// (which derived its own), so the SAME German exit emitted two different
// headers on successive requests. geoAcceptLanguage() is the single source.
function geoAcceptLanguage(cc) {
  const key = String(cc || "").toUpperCase();
  const geo = GEO_PROFILES[key];
  const locale = (geo && geo.locale) || LANG_BY_COUNTRY[key] || "en-US";
  return acceptLanguageHeader(buildLanguages(locale));
}

function getGeoProfile(countryCode) {
  const cc = (countryCode || "").toUpperCase();
  if (GEO_PROFILES[cc]) {
    // Derive acceptLanguage from the locale so every consumer of a geo profile
    // (effectiveProfile, preProfileSeal, the options preview) emits one value.
    const base = GEO_PROFILES[cc];
    return { ...base, acceptLanguage: acceptLanguageHeader(buildLanguages(base.locale)) };
  }

  // Fallback: build minimal profile from legacy maps
  const tz = TZ_BY_COUNTRY[cc] || "UTC";
  const lang = LANG_BY_COUNTRY[cc] || "en-US";
  return {
    timezone: tz,
    locale: lang,
    acceptLanguage: acceptLanguageHeader(buildLanguages(lang)),
    coordinates: { lat: 0, lng: 0 },
    city: "Unknown",
    country: cc,
    countryCode: cc,
    ispPatterns: [],
    asnPatterns: [],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    platform: "Win32",
    cpuClass: "x64"
  };
}

function buildLanguages(primaryLang) {
  // navigator.languages must be a list of DISTINCT tags, most preferred first.
  // Building it as [locale, "en-US"] produced ["en-US","en-US"] whenever the
  // exit country's locale WAS en-US - a duplicated entry that no stock Chrome
  // ever reports and a one-line "you are spoofing" tell. De-duplicate and fall
  // back to the language's base tag so the list is always valid.
  const prim = validLang(primaryLang) ? primaryLang : "en-US";
  const base = prim.split("-")[0];
  const out = [prim];
  if (base && base !== prim && !out.includes(base)) out.push(base);
  if (!out.includes("en-US")) out.push("en-US");
  // Real Chrome on a non-English system ends the list with the base "en"
  // (a de-DE Chrome reports ["de-DE","de","en-US","en"] and sends ",en;q=0.7").
  // Stopping at en-US made the fabricated list miss the universal trailing
  // "en" - a realism tell present on every non-English exit. The wire header is
  // derived from this same array (acceptLanguageHeader), so both move together.
  if (!out.includes("en")) out.push("en");
  return [...new Set(out)];
}

function buildAcceptLanguage(primaryLang) {
  const base = primaryLang.split("-")[0];
  const region = primaryLang.split("-")[1] || "";
  const variants = [primaryLang];
  if (region) {
    const variant = `${base}-${region.toUpperCase()}`;
    if (variant !== primaryLang) variants.push(variant);
  }
  if (base !== primaryLang) variants.push(base);
  variants.push("en");
  // Remove duplicates while preserving order
  const unique = [...new Set(variants)];
  // First entry has no q-value, rest get decreasing q-values
  return unique.map((v, i) => i === 0 ? v : `${v};q=${(1.0 - i * 0.1).toFixed(1)}`).join(",");
}

// Serialise a languages ARRAY into an Accept-Language header. The header and
// navigator.languages are two views of the same fact and MUST agree: a site (or
// Cloudflare) that reads navigator.languages=["de-DE","de","en-US"] while the
// wire header says "de-DE,de;q=0.9,en-DE;q=0.8" sees a language the JS claims
// to accept that the header omits - a one-line spoofing tell. Deriving both
// from one array makes that contradiction impossible.
function acceptLanguageHeader(languages) {
  const list = Array.isArray(languages) && languages.length ? languages : ["en-US"];
  return list.map((v, i) => i === 0 ? v : `${v};q=${(1.0 - i * 0.1).toFixed(1)}`).join(",");
}

// ---------------------------------------------------------------------------
// OS-FAMILY ALIGNMENT
// ---------------------------------------------------------------------------
// The GPU strings in GEO_PROFILES are all Windows/D3D11 renderers. Presenting
// one on a Linux/macOS host produces the single most damaging fingerprint
// contradiction there is: a "Windows" UA + navigator.platform="Win32" sitting
// over the host browser's OWN font set (font width probing enumerates the OS,
// and no Windows core font is installed here). Cloudflare's challenge tests
// exactly this. Worse, it buys nothing against sanctions - the OS family is not
// a region signal.
//
// With osAlign on (the default), the profile keeps the HOST's real OS family and
// swaps in a GPU/platform triple that family actually produces, so fonts, UA,
// navigator.platform, userAgentData.platform and the WebGL renderer all name ONE
// machine. Set spoof.osAlign = false to keep the country profile's Windows triple
// (only sensible on a Windows host).
function hostOsFamily() {
  let ua = "";
  try { ua = String((typeof navigator !== "undefined" && navigator.userAgent) || ""); } catch (e) {}
  if (/Windows NT/i.test(ua)) return "windows";
  if (/Macintosh|Mac OS X/i.test(ua)) return "macos";
  if (/CrOS/i.test(ua)) return "chromeos";
  return "linux";
}

// A GPU/platform triple each real family actually reports (a stock ANGLE string
// for that family - never a hardware name on macOS/Linux, which is what real
// Chrome emits there).
const FAMILY_GPU = {
  windows: {
    platform: "Win32",
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
  },
  macos: {
    platform: "MacIntel",
    webglVendor: "Google Inc. (Apple)",
    webglRenderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)"
  },
  linux: {
    platform: "Linux x86_64",
    webglVendor: "Google Inc. (Intel)",
    webglRenderer: "ANGLE (Intel, Mesa Intel(R) Graphics (RPL-U), OpenGL 4.6)"
  },
  chromeos: {
    platform: "Linux x86_64",
    webglVendor: "Google Inc. (Intel)",
    webglRenderer: "ANGLE (Intel, Intel(R) UHD Graphics (Comet Lake), OpenGL 4.5)"
  }
};

// Rewrite a profile's OS-identifying fields to the host family, so nothing on
// the machine contradicts the claim. No-op unless osAlign is on.
//
// To avoid the cross-user "herd" tell (every user of a country reporting the
// SAME GPU string and the SAME core/memory tuple is a low-entropy cluster a
// correlator, or a fleet of convincing identities, is trivially grouped by), the
// exact pick inside the family is salted by the per-install id. The tuple set is
// small and every member is a real machine that actually reports it, so no
// combination is impossible - only the choice is unique per install, and stable
// within one install (the canvas/audio noise and the GPU string agree forever).
const FAMILY_GPU_POOL = {
  windows: [
    { platform: "Win32", webglVendor: "Google Inc. (NVIDIA)", webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)" },
    { platform: "Win32", webglVendor: "Google Inc. (NVIDIA)", webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)" },
    { platform: "Win32", webglVendor: "Google Inc. (Intel)", webglRenderer: "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)" },
    { platform: "Win32", webglVendor: "Google Inc. (AMD)", webglRenderer: "ANGLE (AMD, AMD Radeon RX 580 Direct3D11 vs_5_0 ps_5_0, D3D11)" }
  ],
  linux: [
    { platform: "Linux x86_64", webglVendor: "Google Inc. (Intel)", webglRenderer: "ANGLE (Intel, Mesa Intel(R) Graphics (RPL-U), OpenGL 4.6)" },
    { platform: "Linux x86_64", webglVendor: "Google Inc. (Intel)", webglRenderer: "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)" },
    { platform: "Linux x86_64", webglVendor: "Google Inc. (AMD)", webglRenderer: "ANGLE (AMD, AMD Radeon RX 6600 (RADV NAVI23), OpenGL 4.6)" }
  ],
  macos: [
    { platform: "MacIntel", webglVendor: "Google Inc. (Apple)", webglRenderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)" },
    { platform: "MacIntel", webglVendor: "Google Inc. (Apple)", webglRenderer: "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)" }
  ],
  chromeos: [
    { platform: "Linux x86_64", webglVendor: "Google Inc. (Intel)", webglRenderer: "ANGLE (Intel, Intel(R) UHD Graphics (Comet Lake), OpenGL 4.5)" }
  ]
};
// A stable 32-bit hash of the install id (djb2), used only to index the pool.
function saltHash32(str) {
  let h = 5381;
  const s = String(str || "");
  for (let i = 0; i < s.length; i++) h = (((h << 5) + h) ^ s.charCodeAt(i)) >>> 0;
  return h >>> 0;
}

function alignProfileToHost(profile, sp, installId) {
  if (!profile || sp.osAlign === false) return profile;
  if (!profile.platformSpoof && !profile.webglSpoof) return profile;
  const famKey = hostOsFamily();
  const pool = FAMILY_GPU_POOL[famKey] || FAMILY_GPU_POOL.windows;
  const fam = pool[saltHash32(installId) % pool.length] || FAMILY_GPU[famKey] || FAMILY_GPU.windows;
  if (profile.platformSpoof) profile.platform = fam.platform;
  if (profile.webglSpoof) {
    profile.webglVendor = fam.webglVendor;
    profile.webglRenderer = fam.webglRenderer;
  }
  return profile;
}


function effectiveProfile(settings, measuredExit, installId) {
  const sp = settings.spoof || {};
  const adv = settings.advanced || {};
  // Zero-leak mode narrows the user's "allow" choice down to the exit
  // coordinates: exposing the real geolocation is the leak the mode exists
  // to prevent.
  const geoMode = adv.zeroLeakMode === true && sp.geolocation === "allow" ? "proxy" : sp.geolocation;
  const webrtcMask = settings.webrtc?.maskCandidates !== false;
  // If autoProfile and we have measured exit, use geo profile
  if (sp.autoProfile && measuredExit && measuredExit.countryCode) {
    const geo = getGeoProfile(measuredExit.countryCode);
    // Prefer what the exit itself reported. The country->capital fallback is
    // only used when the provider returned no zone/coordinates, because an IP
    // in Los Angeles claiming America/New_York (the capital's zone) is exactly
    // the contradiction this extension exists to avoid.
    const measuredTz = measuredExit.timezone && validTz(measuredExit.timezone)
      ? measuredExit.timezone : null;
    const mLat = Number.isFinite(measuredExit.lat) ? measuredExit.lat : null;
    const mLng = Number.isFinite(measuredExit.lng) ? measuredExit.lng : null;
    const hasCoords = mLat !== null && mLng !== null && !(mLat === 0 && mLng === 0);
    const spotLat = hasCoords ? mLat : (geo.coordinates ? geo.coordinates.lat : null);
    const spotLng = hasCoords ? mLng : (geo.coordinates ? geo.coordinates.lng : null);
    // autoProfile means "derive the identity from the measured exit". A stale
    // manual timezone/language left in storage must never outrank the exit's
    // own zone and locale: the popup clock, the page clock and the wire header
    // would then describe two different places. Manual values are only read
    // in the explicit manual branch below.
    return alignProfileToHost({
      timezone: measuredTz || geo.timezone,
      language: geo.locale,
      languages: buildLanguages(geo.locale),
      // One source for both the JS list and the wire header (see
      // acceptLanguageHeader): a header that omits a language navigator.languages
      // advertises is a direct contradiction a bot check can read.
      acceptLanguage: acceptLanguageHeader(buildLanguages(geo.locale)),
      geolocation: geoMode,
      geoLat: geoMode === "proxy" ? spotLat : null,
      geoLng: geoMode === "proxy" ? spotLng : null,
      geoMode,
      webrtcMask,
      canvasNoise: sp.canvasNoise !== false,
      webglSpoof: sp.webglSpoof !== false,
      webglVendor: sp.webglSpoof !== false ? geo.webglVendor : null,
      webglRenderer: sp.webglSpoof !== false ? geo.webglRenderer : null,
      audioNoise: sp.audioNoise !== false,
      clientRectsNoise: sp.clientRectsNoise !== false,
      fontFingerprintNoise: sp.fontFingerprintNoise !== false,
      screenResolutionSpoof: sp.screenResolutionSpoof !== false,
      screenWidth: sp.screenResolutionSpoof !== false ? geo.screenResolution[0] : null,
      screenHeight: sp.screenResolutionSpoof !== false ? geo.screenResolution[1] : null,
      devicePixelRatio: sp.screenResolutionSpoof !== false ? geo.devicePixelRatio : null,
      colorDepth: sp.screenResolutionSpoof !== false ? geo.colorDepth : null,
      timezoneSpoof: sp.timezoneSpoof !== false,
      languageSpoof: sp.languageSpoof !== false,
      platformSpoof: sp.platformSpoof !== false,
      platform: sp.platformSpoof !== false ? geo.platform : null,
      hardwareConcurrencySpoof: sp.hardwareConcurrencySpoof !== false,
      hardwareConcurrency: sp.hardwareConcurrencySpoof !== false ? geo.hardwareConcurrency : null,
      deviceMemorySpoof: sp.deviceMemorySpoof !== false,
      deviceMemory: sp.deviceMemorySpoof !== false ? geo.deviceMemory : null,
      // Also include screenResolution array for backward compatibility
      screenResolution: sp.screenResolutionSpoof !== false ? geo.screenResolution : null,
      // Measured exit info for verification
      measuredExit: measuredExit
    }, sp, installId);
  }
  // Manual profile - fallback to neutral defaults when no geo
  const tz = sp.timezone || "UTC";
  const lang = sp.language || "en-US";
  return alignProfileToHost({
    timezone: validTz(tz) ? tz : "UTC",
    language: validLang(lang) ? lang : "en-US",
    languages: buildLanguages(validLang(lang) ? lang : "en-US"),
    acceptLanguage: acceptLanguageHeader(buildLanguages(validLang(lang) ? lang : "en-US")),
    geolocation: geoMode,
    geoLat: null, geoLng: null,
    geoMode,
    webrtcMask,
    canvasNoise: sp.canvasNoise !== false,
    webglSpoof: sp.webglSpoof !== false,
    webglVendor: sp.webglSpoof !== false ? "Google Inc. (NVIDIA)" : null,
    webglRenderer: sp.webglSpoof !== false ? "ANGLE (NVIDIA, NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0, D3D11)" : null,
    audioNoise: sp.audioNoise !== false,
    clientRectsNoise: sp.clientRectsNoise !== false,
    fontFingerprintNoise: sp.fontFingerprintNoise !== false,
    screenResolutionSpoof: sp.screenResolutionSpoof !== false,
    screenWidth: sp.screenResolutionSpoof !== false ? 1920 : null,
    screenHeight: sp.screenResolutionSpoof !== false ? 1080 : null,
    devicePixelRatio: sp.screenResolutionSpoof !== false ? 1 : null,
    colorDepth: sp.screenResolutionSpoof !== false ? 24 : null,
    timezoneSpoof: sp.timezoneSpoof !== false,
    languageSpoof: sp.languageSpoof !== false,
    platformSpoof: sp.platformSpoof !== false,
    platform: sp.platformSpoof !== false ? "Win32" : null,
    hardwareConcurrencySpoof: sp.hardwareConcurrencySpoof !== false,
    hardwareConcurrency: sp.hardwareConcurrencySpoof !== false ? 8 : null,
    deviceMemorySpoof: sp.deviceMemorySpoof !== false,
    deviceMemory: sp.deviceMemorySpoof !== false ? 8 : null,
    screenResolution: sp.screenResolutionSpoof !== false ? [1920, 1080] : null
  }, sp, installId);
}

// ================================================================
// VPN DETECTION - Optimized with caching, system VPN priority & fast probe
// ================================================================

// VPN detection cache to avoid redundant probes
let vpnDetectionCache = {
  timestamp: 0,
  result: null,
  ttl: 60000 // 60 seconds cache TTL
};

// Exit probes are raced in parallel, so the worst case is one deadline
// instead of four sequential ones.
// Through a chained exit (home node -> relay -> internet) a 2.5 s deadline is
// regularly missed on the first request after idle. That used to look like "no
// geo data" and, at worst, like a dead tunnel. Four seconds still fails fast.
const EXIT_PROBE_TIMEOUT_MS = 6000;
// Geo refresh from the popup uses a much shorter deadline: the popup is
// answered from the persisted measurement immediately and this deadline only
// bounds the background re-measurement. A slow provider costs the UI nothing.
const FAST_GEO_TIMEOUT_MS = 900;
// A measured exit stays usable for this long. The probe alarm re-measures
// every few seconds anyway; this only exists so a toggle or popup open
// never has to wait for a network round trip. Kept short (30 s, down from
// 2 min) because a user who switches server/IP would otherwise see the
// previous exit IP/country/timezone on screen for up to the old TTL.
const EXIT_CACHE_TTL_MS = 30 * 1000;

// Interface names are the reliable VPN signal across platforms. On Windows
// chrome.system.network reports the adapter's own name (there is NO `type`
// field outside ChromeOS, so the old `type === "vpn"` test never matched
// anything), and real worlds are named in every possible way: a WireGuard
// adapter may be "wg0" or "WireGuard Tunnel", a built-in IKEv2/L2TP/SSTP
// connection gets whatever the user typed, and Cisco/Palo Alto/Fortinet ship
// their own adapter names. The list below is therefore deliberately broad, and
// a name hit is only a hint - the exit-IP test in applyAll() is what confirms a
// tunnel is actually carrying traffic even when no adapter is visible at all
// (v2rayN/Shadowsocks system-proxy mode has none).
const VPN_NAME_PATTERNS = [
  "tun", "tap", "vpn", "tunnel", "wireguard", "wintun", "utun", "wg0", "ipsec",
  "openvpn", "openconnect", "proton", "mullvad", "nord", "expressvpn", "surfshark",
  "cyberghost", "tailscale", "zerotier", "hamachi", "softether", "l2tp", "pptp",
  "sstp", "ppp", "clash", "mihomo", "sing-box", "singbox", "nekoray", "nekobox",
  "v2ray", "xray", "outline", "shadowsocks", "psiphon", "lantern", "hiddify",
  "amnezia", "sstap", "tun2socks", "netch", "throne", "gost", "naive", "trojan",
  "cisco", "anyconnect", "globalprotect", "pangp", "fortinet", "forticlient",
  "sangfor", "easyconnect", "netscaler", "netextender", "checkpoint", "juniper",
  "sonicwall", "cloudflare", "warp", "radmin"
];
// 198.18.0.0/15 is the RFC 2544 benchmarking range that TUN proxies (sing-box,
// Clash, tun2socks) hand to their fake-IP pool, so an address there really is a
// tunnel hint. "10.8." used to sit here too, but 10.8.0.0/24 is ordinary
// RFC 1918 private space - a home router on 10.8.x.x was misreported as a VPN
// adapter on every single apply.
const VPN_ADDRESS_PREFIXES = ["198.18.", "198.19."];
// Triggers that must observe the live network instead of the cache. A mode
// switch between system and proxy changes the route key and is detected from
// the route change itself (see applyAllInner), so ordinary non-route patches
// keep using the healthy cached exit for an instant toggle.
const VPN_FRESH_TRIGGERS = new Set([
  "startup", "install", "update", "vpn-change", "vpn-exit-change", "geo-refresh", "manual-apply"
]);
// Route-mode switches (system <-> proxy) are the most common user action and
// must never queue a duplicate apply or wait on the 6 s full probe. Coalesce
// window for the storage.onChanged echo of our own settings write, and the
// lean probe budget used while applying a mode/settings change.
const SELF_SETTINGS_ECHO_MS = 400;
let selfSettingsWriteAt = 0;
let lastSettingsWrittenJson = null;
const MODE_SWITCH_PROBE_TIMEOUT_MS = 1800;
function stableStringify(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(stableStringify).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + stableStringify(v[k])).join(",") + "}";
}

// Last measured exit and when it was measured, for instant re-application.
let lastKnownVPNExit = null;
let lastKnownVPNExitAt = 0;
// The MV3 service worker is evicted every ~30 s, which used to wipe the exit
// above and defeat the cached-healthy fast path: every wake re-probed (and could
// warm-up-block a perfectly healthy tunnel). Persist the last exit in session
// storage so a fresh wake re-hydrates it exactly as appliedPacData is. Session
// storage is in-memory and cleared on browser close, which is correct: a new
// browser session should re-measure.
let exitCacheHydrated = false;
async function hydrateExitCache() {
  if (exitCacheHydrated) return;
  exitCacheHydrated = true;
  try {
    const d = await chrome.storage.session.get("asg-last-exit");
    const a = d && d["asg-last-exit"];
    if (a && a.exit && typeof a.at === "number" && !lastKnownVPNExit) {
      lastKnownVPNExit = a.exit;
      lastKnownVPNExitAt = a.at;
    }
  } catch (e) {}
}
function persistExitCache() {
  try {
    const p = chrome.storage.session.set({
      "asg-last-exit": { exit: lastKnownVPNExit, at: lastKnownVPNExitAt }
    });
    if (p && typeof p.catch === "function") p.catch(() => {});
  } catch (e) {}
}

async function detectSystemVPN(forceFresh = false) {
  // Return cached result if valid and not forced
  if (!forceFresh && vpnDetectionCache.result && (Date.now() - vpnDetectionCache.timestamp) < vpnDetectionCache.ttl) {
    return vpnDetectionCache.result;
  }

  try {
    // On Windows, chrome.system.network.getNetworkInterfaces returns only the
    // interfaces that currently have an address, each as {name, address,
    // prefixLength}. There is no interface type on Windows, so detection is a
    // name/address heuristic here plus the exit-IP test elsewhere.
    let interfaces = [];

    if (chrome.system?.network?.getNetworkInterfaces) {
      interfaces = await new Promise((resolve) => {
        chrome.system.network.getNetworkInterfaces(resolve);
      });
    }

    const vpnInterfaces = [];
    for (const iface of (Array.isArray(interfaces) ? interfaces : [])) {
      const name = String(iface.name || "").toLowerCase();
      const type = String(iface.type || "").toLowerCase();
      const address = String(iface.address || "");

      const matchedBy = type === "vpn" ? "type"
        : VPN_NAME_PATTERNS.some((p) => name.includes(p)) ? "name"
        : VPN_ADDRESS_PREFIXES.some((p) => address.startsWith(p)) ? "address"
        : null;

      // The old code also required iface.prefixLength to be truthy, which
      // silently dropped every adapter whose entry omitted it.
      if (matchedBy && address) {
        vpnInterfaces.push({
          name: iface.name,
          address: address,
          prefixLength: iface.prefixLength,
          type: iface.type,
          matchedBy
        });
      }
    }

    let result;
    if (vpnInterfaces.length === 0) {
      result = { detected: false, interfaces: [], method: "interface" };
    } else {
      result = {
        detected: true,
        interfaces: vpnInterfaces,
        primaryInterface: vpnInterfaces[0],
        method: "interface"
      };
    }

    // Cache the result
    vpnDetectionCache = {
      timestamp: Date.now(),
      result: result,
      ttl: 60000
    };

    return result;
  } catch (e) {
    console.warn("[ASG] VPN detection failed:", e);
    return { detected: false, interfaces: [], method: "interface", error: String(e) };
  }
}

// Invalidate VPN detection cache (call when network changes)
function invalidateVPNCache() {
  vpnDetectionCache = { timestamp: 0, result: null, ttl: 60000 };
}

// Windows hides a system-proxy tunnel (v2rayN / Shadowsocks / Clash in "system
// proxy" mode) from chrome.system.network: it installs no adapter, so the
// interface scan above sees nothing and the extension used to rely on the
// exit-IP probe alone. chrome.proxy.settings.get() adds one real signal: who
// governs the proxy setting.
//  - controlled_by_other_extensions => another extension (a proxy/VPN manager)
//    owns the route.
//  - mode "system" / "controllable_by_this_extension" is Chrome's DEFAULT for
//    every user, proxy or not, so it is NOT route evidence. A Windows OS proxy
//    (v2rayN's own "system proxy" mode) does not show up here at all; the
//    exit-IP probe remains the detector for that case.
// So only controlledByOther is treated as a route, and it is detected-but-
// unverified: the probe still decides whether the tunnel is really up.
async function detectSystemProxyControl() {
  try {
    if (!chrome.proxy?.settings?.get) return { available: false };
    const cur = await chrome.proxy.settings.get({ incognito: false });
    const level = (cur && cur.levelOfControl) || null;
    const mode = (cur && cur.value && cur.value.mode) || null;
    return {
      available: true,
      levelOfControl: level,
      mode,
      controlledByOther: level === "controlled_by_other_extensions"
    };
  } catch (e) {
    return { available: false, error: String(e) };
  }
}

// Exit-geo endpoints, richest first. Every one of them is asked for its own
// timezone now: the country a provider reports is not the same as the zone the
// exit actually sits in (an IP in Los Angeles is not "America/New_York"), and
// the coarser country->capital guess was the main reason a measured profile
// could contradict the exit it was measured from. ipify is last because it only
// reports the address, which cannot identify a country on its own.
const EXIT_ENDPOINTS = [
  {
    url: "https://ipapi.co/json/",
    parse: (d) => (d && d.error ? {} : ({ cc: d.country_code || d.countryCode, country: d.country_name, city: d.city, ip: d.ip, isp: d.org || d.isp, lat: d.latitude, lng: d.longitude, tz: d.timezone }))
  },
  {
    url: "https://ipwho.is/",
    parse: (d) => (d && d.success === false ? {} : ({
      cc: d.country_code, country: d.country, city: d.city, ip: d.ip,
      isp: d.connection && d.connection.isp, lat: d.latitude, lng: d.longitude,
      tz: (d.timezone && d.timezone.id) || d.timezone
    }))
  },
  {
    // api.ip.sb answers a plain JSON geo record with country_code AND the exit's
    // own IANA timezone + coordinates, and does not rate-limit or 403 the way
    // ipinfo/ipapi do from datacenter/Tor exits. It is the most reliable of the
    // set, so it sits high in the priority order.
    url: "https://api.ip.sb/geoip",
    parse: (d) => ({ cc: d.country_code, country: d.country, city: d.city, ip: d.ip, isp: d.isp || d.organization, lat: d.latitude, lng: d.longitude, tz: d.timezone })
  },
  {
    url: "https://ipinfo.io/json",
    parse: (d) => {
      const loc = String(d.loc || "").split(",");
      return { cc: d.country, country: d.country, city: d.city, ip: d.ip, isp: d.org, lat: loc[0], lng: loc[1], tz: d.timezone };
    }
  },
  {
    url: "https://ifconfig.me/all.json",
    parse: (d) => ({ cc: d.country_code, country: d.country, city: d.city, ip: d.ip_addr, isp: d.isp, lat: d.latitude, lng: d.longitude, tz: d.timezone })
  },
  // Address-only last resort: the country is resolved for the returned address.
  { url: "https://api.ipify.org?format=json", parse: (d) => ({ ip: d.ip }) },
  { url: "https://api.country.is/", parse: (d) => ({ cc: d.country, ip: d.ip, country: d.country }) }
];

// Fast, rich providers for the steady-state/lean probe. ipwho.is and ipinfo.io
// answer IP + country + city + timezone in one request; api.ip.sb is the
// fastest rich fallback. ipapi.co is often rate-limited (403) so it stays in
// the full set only, not in the quick front line.
const QUICK_EXIT_URLS = ["https://ipwho.is/", "https://ipinfo.io/json", "https://api.ip.sb/geoip"];
function quickExitEndpoints() {
  const q = EXIT_ENDPOINTS.filter((ep) => QUICK_EXIT_URLS.includes(ep.url));
  return q.length >= 2 ? q : EXIT_ENDPOINTS.slice(0, 2);
}

// ================================================================
// EXIT-NODE QUALITY: registered country + registry name
// ================================================================
// A site can tell a commercial VPN exit from a clean residential line long
// before it looks at the fingerprint. The two cheapest, most damning signals
// are PUBLIC and cost nothing to check:
//
//   1. "registered country" - the country the IP BLOCK is legally registered
//      under (WHOIS/RDAP). It follows the owning company's head office, not the
//      server. Mozilla's Firefox VPN block, for example, is registered in the
//      US while the exit sits in Munich: a geo DB that reports the registry
//      country (freeipapi.com does) then says "United States" for an IP every
//      other DB places in Germany - exactly the mismatch a user sees as
//      "some sites think I'm American".
//   2. the registry name / hostname - "MOZILLA-FIREFOX-VPN" or
//      "ip-N-N-N-N.vpn.firefox.com" names the provider outright.
//
// None of this can be hidden from inside the browser: it is a property of the
// IP itself. The extension can only measure it and tell the user their exit is
// cheap and well-known. That is what this section does.

// name -> ISO code, for RDAP responses that carry a country NAME rather than a
// two-letter code (ARIN returns codes; RIPE sometimes returns names).
const NAME_TO_ISO = {
  "united states": "US", "united states of america": "US", "deutschland": "DE",
  "germany": "DE", "united kingdom": "GB", "great britain": "GB", "netherlands": "NL",
  "france": "FR", "switzerland": "CH", "sweden": "SE", "singapore": "SG", "japan": "JP",
  "canada": "CA", "australia": "AU", "russia": "RU", "russian federation": "RU",
  "iran": "IR", "italy": "IT", "spain": "ES", "poland": "PL", "finland": "FI",
  "norway": "NO", "denmark": "DK", "belgium": "BE", "austria": "AT", "ireland": "IE",
  "turkey": "TR", "india": "IN", "brazil": "BR", "south korea": "KR", "hong kong": "HK"
};

// A provider may return a non-country token in the country field: country.is
// reports "T1" for anything in Tor's anonymisation range, and some return "EU"
// (a continent) or "XX". None of those is a real ISO 3166-1 alpha-2 country, and
// feeding one into getGeoProfile() fabricates a bogus timezone/locale (the
// "it says T1" profile). Only a real country code may ever win a measurement.
function isRealCountryCode(cc) {
  const s = String(cc || "").toUpperCase();
  return /^[A-Z]{2}$/.test(s) && s !== "T1" && s !== "EU" && s !== "XX" && s !== "ZZ";
}

// Walk an RDAP document and pull the registration country. The country lives in
// different shapes depending on the registry, so try the top-level field first,
// then recurse into entities looking for a country field or a vCard address
// whose last line is a country name.
function registeredCountryFromRdap(doc) {
  if (!doc || typeof doc !== "object") return null;
  if (typeof doc.country === "string" && /^[A-Za-z]{2}$/.test(doc.country)) {
    return doc.country.toUpperCase();
  }
  const found = [];
  const walk = (o) => {
    if (!o || typeof o !== "object") return;
    if (Array.isArray(o)) { o.forEach(walk); return; }
    if (typeof o.country === "string") found.push(o.country);
    if (typeof o.label === "string") found.push(o.label);
    for (const k of Object.keys(o)) walk(o[k]);
  };
  walk(doc.entities);
  for (const s of found) {
    if (/^[A-Za-z]{2}$/.test(s)) return s.toUpperCase();
    const lines = String(s).split("\n").map((x) => x.trim()).filter(Boolean);
    const last = lines[lines.length - 1];
    if (last && NAME_TO_ISO[last.toLowerCase()]) return NAME_TO_ISO[last.toLowerCase()];
  }
  return null;
}

// The five IANA RIRs. Each serves RDAP at a known path and returns
// access-control-allow-origin: *, so the in-browser fetch can read the record
// directly. Asking rdap.org instead cost an extra cross-registry 302 that the
// proxy round trip did not follow, which silently emptied this check.
async function rdapGet(base, ip, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(base + encodeURIComponent(ip), {
      headers: { accept: "application/rdap+json" }, signal: controller.signal,
      cache: "no-store", credentials: "omit"
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch (e) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// Ask RDAP for the registration facts of an IP. The five RIRs are tried in a
// fixed order; the one that owns the block answers 200, the others 404 (or the
// wrong record), so the first parseable document wins. Every registry reflects
// the live record and needs no API key.
async function probeRegistry(ip, timeoutMs = EXIT_PROBE_TIMEOUT_MS) {
  if (!ip) return null;
  const RIRS = [
    "https://rdap.arin.net/registry/ip/",
    "https://rdap.db.ripe.net/ip/",
    "https://rdap.apnic.net/ip/",
    "https://rdap.lacnic.net/rdap/ip/",
    "https://rdap.afrinic.net/rdap/ip/"
  ];
  const docs = await Promise.all(RIRS.map((b) => rdapGet(b, ip, timeoutMs)));
  for (const doc of docs) {
    if (!doc) continue;
    const parsed = {
      name: typeof doc.name === "string" ? doc.name : null,
      handle: typeof doc.handle === "string" ? doc.handle : null,
      country: registeredCountryFromRdap(doc),
      source: "rdap"
    };
    // A document with a name or a country is the real owner's answer.
    if (parsed.name || parsed.country) return parsed;
  }
  return null;
}

// Pull an ASN / company name out of the geo endpoints the extension already
// uses. ipwho.is exposes connection.org/isp; ipapi.co exposes org. This is the
// "who owns the IP" string a site reads as well.
async function probeCompany(ip, timeoutMs = EXIT_PROBE_TIMEOUT_MS) {
  if (!ip) return null;
  const probes = [
    { url: "https://ipwho.is/" + encodeURIComponent(ip),
      parse: (d) => (d && d.success === false ? null : ((d.connection || {}).org || (d.connection || {}).isp || null)) },
    { url: "https://ipapi.co/" + encodeURIComponent(ip) + "/json/",
      parse: (d) => (d && !d.error ? (d.org || d.asn || null) : null) }
  ];
  const results = await Promise.all(probes.map(async (p) => {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), timeoutMs);
    try {
      const r = await fetch(p.url, { signal: c.signal, cache: "no-store", credentials: "omit" });
      if (!r.ok) return null;
      return p.parse(await r.json());
    } catch (e) { return null; } finally { clearTimeout(t); }
  }));
  return results.find((x) => typeof x === "string" && x) || null;
}

// Heuristics a site would use on the registry/hostname/company strings. Each is
// a small, explainable flag rather than a black-box score, so the popup can say
// WHY an exit looks commercial.
const VPN_NAME_HINTS = ["vpn", "proxy", "tunnel", "hide", "anonymous", "nord", "express",
  "surfshark", "cyberghost", "mullvad", "proton", "windscribe", "privateinternetaccess",
  "datacenter", "hosting", "cloud", "server", "m247", "leaseweb", "digitalocean", "vultr",
  "linode", "ovh", "hetzner", "contabo", "choopa", "sharktech", "quadranet"];
const DATACENTER_HINTS = ["digitalocean", "vultr", "linode", "ovh", "hetzner", "contabo",
  "m247", "leaseweb", "choopa", "quadranet", "amazon", "aws", "google cloud", "microsoft",
  "azure", "oracle", "fastly", "cloudflare", "akamai", "limelight"];

function classifyExitQuality(reg, company, host) {
  const hay = [(reg && reg.name) || "", company || "", host || ""].join(" ").toLowerCase();
  const flags = {
    registryNamesVpn: VPN_NAME_HINTS.some((h) => hay.includes(h)),
    datacenterOrg: DATACENTER_HINTS.some((h) => hay.includes(h)),
    // A *.vpn.* / *.proxy.* PTR is a one-line giveaway.
    hostnameNamesVpn: /(^|\.)(vpn|proxy|tunnel|relay)\./i.test(String(host || ""))
  };
  return flags;
}

// Which known-strict sites are likely to challenge this exit? This is the
// practical read of the flags: an IP whose registry/hostname/owner names a VPN,
// or a plain datacenter range, is what Cloudflare Turnstile and Reddit's own
// bot check act on - independent of the browser fingerprint. The mapping is
// based on the live 25-site reaction test (Google/Amazon/... did NOT challenge
// a commercial exit; Cloudflare-fronted sites and Reddit did).
const CHALLENGE_PRONE_ID = ["cloudflare", "cloudflare-turnstile", "reddit", "stackoverflow", "indeed"];
function challengeRisk(flags, reg, exitCountry) {
  const commercial = !!(flags && (flags.registryNamesVpn || flags.hostnameNamesVpn)) ||
    !!(flags && flags.datacenterOrg);
  const regMismatch = !!(reg && reg.country && exitCountry && reg.country !== exitCountry);
  // The two facts that predicted a challenge in the live run were: (a) the exit
  // is a known commercial VPN/datacenter, and (b) the registry country does not
  // match where it geolocates. Either raises the odds on Cloudflare/Reddit.
  const level = commercial && regMismatch ? "high" : commercial ? "medium" : regMismatch ? "medium" : "low";
  return {
    level,
    // Only name the sites when the odds are actually raised; otherwise the panel
    // stays quiet about sites that never challenged in the test.
    watch: level === "low" ? [] : CHALLENGE_PRONE_ID,
    reason: commercial
      ? "the exit is a commercial VPN / datacenter address"
      : regMismatch
        ? "the registered country differs from the geolocated country"
        : "no commercial signal found on the exit"
  };
}

// Full exit-node quality snapshot for an IP, used by the popup button. Built to
// never throw: a failed sub-check returns null and the popup shows "unknown".
async function exitNodeQuality(ip, exitCountry = null) {
  if (!ip) return { ok: false, error: "no exit ip" };
  const [reg, company] = await Promise.all([probeRegistry(ip), probeCompany(ip)]);
  const flags = classifyExitQuality(reg, company, ip);
  const risk = challengeRisk(flags, reg, exitCountry);
  return {
    ok: true,
    ip,
    registeredCountry: reg ? reg.country : null,
    registryName: reg ? reg.name : null,
    registryHandle: reg ? reg.handle : null,
    company: company || null,
    flags,
    risk,
    checkedAt: Date.now()
  };
}


// Country-only lookup for the one case a full provider list cannot cover: every
// rich endpoint failed and only the address endpoint answered.
async function lookupCountryForIp(ip, timeoutMs = EXIT_PROBE_TIMEOUT_MS) {
  if (!ip) return null;
  const ipPath = encodeURIComponent(ip);
  const probes = [
    {
      url: "https://ipwho.is/" + ipPath,
      parse: (d) => (d && d.success === false ? {} : ({
        cc: d.country_code, country: d.country, city: d.city, ip: d.ip,
        isp: d.connection && d.connection.isp, lat: d.latitude, lng: d.longitude,
        tz: (d.timezone && d.timezone.id) || d.timezone
      }))
    },
    {
      url: "https://api.ip.sb/geoip/" + ipPath,
      parse: (d) => ({ cc: d.country_code, country: d.country, city: d.city, ip: d.ip, isp: d.isp || d.organization, lat: d.latitude, lng: d.longitude, tz: d.timezone })
    },
    {
      url: "https://ipapi.co/" + ipPath + "/json/",
      parse: (d) => ({ cc: d.country_code, country: d.country_name, city: d.city, ip: d.ip, isp: d.org, lat: d.latitude, lng: d.longitude, tz: d.timezone })
    }
  ];
  const results = (await Promise.all(probes.map((p) => fetchExitEndpoint(p, timeoutMs)))).filter(Boolean);
  const cc = agreedValue(results, "countryCode");
  return cc ? coherentExit(cc, results) : null;
}

// Which value do the providers actually agree on? Ties keep the order of
// EXIT_ENDPOINTS (richest first), so a single rogue answer cannot win over a
// repeated one and a slower provider cannot silently overwrite a faster one.
function agreedValue(results, key, acceptable) {
  const counts = new Map();
  for (const r of results) {
    const v = r && r[key];
    if (v === null || v === undefined || v === "") continue;
    if (acceptable && !acceptable(v)) continue;
    counts.set(v, (counts.get(v) || 0) + 1);
  }
  let best = null;
  let bestN = 0;
  for (const [v, n] of counts) {
    if (n > bestN) { best = v; bestN = n; }
  }
  return best;
}

// One answer must describe one machine. A city from provider A, a zone from B
// and coordinates from C is only coherent while all three saw the SAME
// country; the moment they disagree, the popup and the page show a place that
// no exit IP ever had. Build the snapshot from a single country and fill only
// from answers that reported that country.
function coherentExit(countryCode, answers) {
  const geo = getGeoProfile(countryCode);
  const same = answers.filter((a) => a && a.countryCode === countryCode);
  const source = same.length ? same : answers.filter(Boolean);
  const pick = (key, acceptable) => agreedValue(source, key, acceptable);
  // Use coordinates from the first same-country answer that has them; fall back
  // to the averaged/agreed provider set only when no coordinates were returned.
  const withCoords = source.filter((a) => toFiniteOrNull(a.lat) !== null && toFiniteOrNull(a.lng) !== null);
  const lat = (withCoords[0] && toFiniteOrNull(withCoords[0].lat)) ?? null;
  const lng = (withCoords[0] && toFiniteOrNull(withCoords[0].lng)) ?? null;
  const hasCoords = lat !== null && lng !== null && !(lat === 0 && lng === 0);
  const fb = geo.coordinates || {};
  const tz = pick("timezone", validTz);
  // Pick the IP/family agreed by the most reporters inside the winning country.
  // Providers can return different families on dual-stack exits (e.g. ipwho.is
  // IPv6 vs ipinfo.io IPv4); taking the first answer flipped exitIp and
  // ipFamily from one probe to the next, making the IP readout look stale.
  let ipCandidates = source.map((a) => a && a.ip).filter(Boolean);
  if (!ipCandidates.length) ipCandidates = answers.map((a) => a && a.ip).filter(Boolean);
  const ipFamCounts = new Map();
  for (const c of ipCandidates) {
    const fam = ipFamilyOf(c);
    ipFamCounts.set(fam, (ipFamCounts.get(fam) || 0) + 1);
  }
  let winFam = null, winFamN = 0;
  for (const [f, n] of ipFamCounts) if (n > winFamN) { winFam = f; winFamN = n; }
  const famCandidates = ipCandidates.filter((c) => ipFamilyOf(c) === winFam);
  const ipCounts = new Map();
  for (const c of famCandidates) ipCounts.set(c, (ipCounts.get(c) || 0) + 1);
  let chosenIp = "", chosenIpN = 0;
  for (const [c, n] of ipCounts) if (n > chosenIpN) { chosenIp = c; chosenIpN = n; }
  return {
    countryCode,
    country: pick("country") || geo.country || countryCode,
    city: pick("city") || (hasCoords ? "" : (geo.city || "")),
    ip: chosenIp || pick("ip") || "",
    isp: pick("isp") || "",
    lat: hasCoords ? lat : (fb.lat ? fb.lat : null),
    lng: hasCoords ? lng : (fb.lng ? fb.lng : null),
    timezone: validTz(tz) ? tz : geo.timezone,
    // The exit's address family, derived from the address itself (a ':' means
    // IPv6). WebRTC SDP spoofing builds the exit candidate from this; a
    // hard-coded "IPv4" made an IPv6 exit advertise the wrong family.
    ipFamily: ipFamilyOf(chosenIp || pick("ip") || ""),
    source: (source[0] && source[0].source) || null,
    measuredAt: Date.now()
  };
}

// IPv4 vs IPv6 from the literal, never assumed. Anything ambiguous (no address)
// defaults to IPv4, which is the common case and the safe WebRTC default.
function ipFamilyOf(ip) {
  const s = String(ip || "");
  if (s.indexOf(":") !== -1) return "IPv6";
  return "IPv4";
}

function toFiniteOrNull(value) {
  const n = parseFloat(value);
  return Number.isFinite(n) ? n : null;
}

async function fetchExitEndpoint(ep, timeoutMs = EXIT_PROBE_TIMEOUT_MS) {
  const controller = new AbortController();
  activeProbeAborts.add(controller);
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(ep.url, { signal: controller.signal, cache: "no-store", credentials: "omit" });
    // ANY HTTP response (ok or not) proves the configured route carried the
    // request to a foreign server: with a mandatory PAC the request only leaves
    // through the tunnel, so a 429/5xx from ipapi.co is evidence the tunnel is
    // ALIVE, not that it is dead. Recorded so a provider-side outage cannot be
    // mistaken for a tunnel failure (see probeExitEndpoints).
    probeDiag.responses++;
    if (resp && !resp.ok) probeDiag.httpErrors++;
    if (!resp.ok) return null;
    const parsed = ep.parse(await resp.json());
    const cc = (parsed.cc || "").toUpperCase() || null;
    return {
      countryCode: isRealCountryCode(cc) ? cc : null,
      country: parsed.country || parsed.cc || null,
      city: parsed.city || "",
      ip: parsed.ip || "",
      isp: parsed.isp || "",
      lat: toFiniteOrNull(parsed.lat),
      lng: toFiniteOrNull(parsed.lng),
      timezone: validTz(parsed.tz) ? parsed.tz : null,
      source: ep.url
    };
  } catch (e) {
    // fetch() rejects only for a transport-level failure (DNS, TLS, connection
    // refused, or the shared deadline). It does NOT distinguish "the tunnel is
    // dead" from "one provider host is unreachable", which is why the caller
    // consults probeDiag.responses before calling a blank cycle a down tunnel.
    probeDiag.transportErrors++;
    return null;
  } finally {
    clearTimeout(timer);
    activeProbeAborts.delete(controller);
  }
}

// Per-probe-cycle diagnostics. Reset by probeExitEndpoints; every endpoint
// fetch increments it. Used to tell a provider outage (some endpoint answered,
// or every failure was HTTP-level) from a genuinely dead route (no endpoint
// answered at all).
let probeDiag = { responses: 0, httpErrors: 0, transportErrors: 0 };

// All endpoints are queried in parallel, so a dead or blocked provider costs
// nothing beyond the shared deadline. An Iranian answer wins outright: if any
// endpoint sees the real address, nothing is being tunnelled and we must not
// teach the profile a foreign country.
async function probeExitEndpoints(timeoutMs = EXIT_PROBE_TIMEOUT_MS, opts = {}) {
  probeDiag = { responses: 0, httpErrors: 0, transportErrors: 0 };
  // Two probe tiers:
  //  - quick/lean (steady state, popup refresh, activity check): race the fast
  //    rich providers (ipwho/ipinfo/ip.sb) with a short deadline and return the
  //    moment two of them agree on the same non-IR country. This turns a
  //    confirmation from up-to-6 s into a few hundred ms and stops waiting on
  //    the slowest/hung provider.
  //  - full (startup, failure, disagreement, leaked IR): ask every endpoint and
  //    apply the strict-majority leak rule.
  const useQuick = !!(opts.quick || opts.lean);
  const quickEps = quickExitEndpoints();
  // opts.fast: return the first coherent non-IR answer immediately when the
  // caller has just installed a fresh route and needs prompt UI feedback.
  // Safety invariant: an IR signature from a single provider is still never
  // trusted alone (full probe runs when that happens); steady-state and
  // failure cycles keep the normal two-provider agreement requirement.
  if (opts.fast) {
    const fastResult = await new Promise((resolve) => {
      let done = false;
      const finish = (v) => { if (!done) { done = true; clearTimeout(timer); resolve(v); } };
      const fastBudget = Math.max(1200, Math.min(timeoutMs, 3000));
      const timer = setTimeout(() => finish(null), fastBudget);
      for (const ep of quickEps) {
        fetchExitEndpoint(ep, fastBudget).then((r) => {
          if (done || !r || !r.countryCode) return;
          if (r.countryCode === "IR") { finish(null); return; }
          finish(r);
        }).catch(() => {});
      }
    });
    if (fastResult) {
      lastKnownVPNExit = fastResult;
      lastKnownVPNExitAt = Date.now();
      persistExitCache();
      return { ...fastResult, measuredAt: Date.now() };
    }
  }
  const runAll = async (eps, tmo) => {
    const r = (await Promise.all(eps.map((ep) => fetchExitEndpoint(ep, tmo)))).filter(Boolean);
    return r;
  };
  // Race the quick providers: resolve early on 2 agreeing non-IR countries.
  const runQuickEarly = (eps, tmo) => new Promise((resolve) => {
    const out = [];
    let done = false;
    const finish = () => { if (!done) { done = true; resolve(out.slice()); } };
    const timer = setTimeout(finish, tmo);
    for (const ep of eps) {
      fetchExitEndpoint(ep, tmo).then((r) => {
        if (done) return;
        if (r) out.push(r);
        // Two agreeing non-IR -> good enough for confirmation/geo.
        const nonIr = out.filter((x) => x && x.countryCode && x.countryCode !== "IR");
        if (nonIr.length >= 2 && nonIr[0].countryCode === nonIr[1].countryCode) {
          clearTimeout(timer);
          finish();
        }
      }).catch(() => {});
    }
  });
  let results;
  if (useQuick) {
    // A quick pass on a proven tunnel must be patient enough for a chained
    // residential exit (one hop to the HTTP forwarder + TLS handshake to the
    // provider): measured 3-4.5s through 39975 while lean mode capped it at
    // 2.2s, turning a healthy slow tunnel into a timeout -> full probe ->
    // failure flap. 4.5s is still well below the 6s full probe.
    const quickTmo = Math.min(timeoutMs, opts.lean ? 3500 : 4500);
    results = await runQuickEarly(quickEps, quickTmo);
  } else {
    results = await runAll(EXIT_ENDPOINTS, timeoutMs);
  }
  let withCountry = results.filter((r) => r.countryCode);
  let iran = withCountry.filter((r) => r.countryCode === "IR");
  if (useQuick) {
    // Need at least two agreeing non-IR answers to trust a quick pass (one
    // provider can be stale/wrong). Anything else => full probe. If the
    // providers disagree, a full pass with the standard deadline can still
    // confirm a foreign exit instead of treating one slow provider as "down".
    const nonIr = withCountry.filter((r) => r.countryCode !== "IR");
    const agree = nonIr.length >= 2 && nonIr[0].countryCode === nonIr[1].countryCode;
    if (iran.length || !agree) {
      const full = await runAll(EXIT_ENDPOINTS, timeoutMs);
      results = full;
      withCountry = results.filter((r) => r.countryCode);
      iran = withCountry.filter((r) => r.countryCode === "IR");
    }
  }
  // A single "IR" answer must not win: one provider that geolocated the exit
  // wrongly (or served a stale cache) could seal the whole browser. The leak is
  // only trusted when Iran is a STRICT MAJORITY of at least two respondents
  // (e.g. 3/3 or 2/3). A lone IR answer falls through, so a healthy tunnel is
  // never blocked by one bad geo answer, while a real leak (every respondent
  // says Iran) still seals.
  if (iran.length >= 2 && iran.length * 2 > withCountry.length) {
    return { ...iran[0], leak: true, measuredAt: Date.now() };
  }
  let best = null;
  if (withCountry.length) {
    // The country with the most reports wins; a tie keeps endpoint priority.
    // Choosing the first answer let one stale provider label a healthy tunnel
    // as another country while the other providers disagreed.
    const counts = new Map();
    for (const r of withCountry) {
      if (r.countryCode === "IR") continue;
      counts.set(r.countryCode, (counts.get(r.countryCode) || 0) + 1);
    }
    let winner = null;
    let winnerN = 0;
    for (const [cc, n] of counts) {
      if (n > winnerN) { winner = cc; winnerN = n; }
    }
    if (winner) best = coherentExit(winner, withCountry);
  } else {
    // Address-only answer: resolve the country for that address instead of
    // handing the caller an object it will read as "tunnel failed".
    const ipOnly = results.find((r) => r.ip);
    if (ipOnly) {
      const resolved = await lookupCountryForIp(ipOnly.ip, timeoutMs);
      if (resolved && resolved.countryCode === "IR") {
        return { ...resolved, ip: ipOnly.ip, leak: true, measuredAt: Date.now() };
      }
      if (resolved && resolved.countryCode) {
        best = coherentExit(resolved.countryCode, [resolved]);
        best.ip = ipOnly.ip;
      } else {
        best = { ...ipOnly, measuredAt: Date.now() };
      }
    }
  }
  if (best && best.countryCode) {
    lastKnownVPNExit = best;
    lastKnownVPNExitAt = Date.now();
    persistExitCache();
  }
  return best;
}

// The last measured exit, if it is recent enough to act on without asking
// the network again. Used to keep UI-driven re-applies instant.
function recentExit(maxAgeMs) {
  if (!lastKnownVPNExit || Date.now() - lastKnownVPNExitAt >= maxAgeMs) return null;
  return lastKnownVPNExit;
}
// Which route produced a measurement? A cached successful exit only proves
// that THIS route worked. If the proxy port, scheme, tunnel mode or master
// switch changed, the old measurement says nothing about the new route and
// must not suppress the fail-closed warm-up block.
function routeKeyFor(settings) {
  const p = (settings && settings.proxy) || {};
  return [
    settings && settings.enabled !== false ? "on" : "off",
    (settings && settings.tunnel && settings.tunnel.mode) || "system",
    settings && settings.vpnAutoAdapt !== false ? "auto" : "manual",
    String(p.scheme || ""),
    String(p.host || "").toLowerCase(),
    String(p.port || "")
  ].join("|");
}

// A persisted successful measurement is proof the route worked a moment ago.
// It may keep the tunnel "up" during a UI-only re-apply, but it must never
// override an observed failure, a stale measurement, a different route or an
// Iranian exit. This is what stops a switch flip from re-arming the DNR block
// for a whole probe interval while the tunnel is in fact healthy.
function cachedExitIsHealthy(rt, exit, settings) {
  if (!exit || !exit.countryCode || exit.countryCode === "IR") return false;
  if (!rt || rt.exitRouteKey !== routeKeyFor(settings)) return false;
  const measuredAt = (exit && exit.measuredAt) ||
    (rt && rt.measuredExit && rt.measuredExit.measuredAt) || 0;
  if (!measuredAt || Date.now() - measuredAt >= EXIT_CACHE_TTL_MS) return false;
  const state = rt && rt.tunnelState;
  if (state === "down" || state === "off" || state === "cfg") return false;
  if (rt && (rt.failCount || 0) > 0) return false;
  return true;
}

// Live first; the cache only stands in when every endpoint is unreachable, so
// a dead tunnel is never mistaken for a healthy one (the probe cycle passes
// useCache = false for exactly that reason).
async function probeVPNExitCountry(useCache = true) {
  const exit = await probeExitEndpoints();
  if (exit && exit.countryCode === "IR") {
    console.warn("[ASG] Tunnel exit resolves to Iran - traffic is not tunnelled");
    return exit;
  }
  if (exit && exit.countryCode) return exit;
  const cached = useCache ? recentExit(EXIT_CACHE_TTL_MS) : null;
  if (cached) return { ...cached, stale: true };
  console.warn("[ASG] Exit probe failed on every endpoint");
  return null;
}

// ================================================================
// PROXY & PROBE LOGIC
// ================================================================

function proxyConfigValid(p) {
  return p && PROXY_SCHEMES.includes(p.scheme) && validHost(p.host) && validPort(p.port);
}

// ================================================================
// TUNNEL ROUTE MODEL
// ================================================================
// The browser can reach the internet through a tunnel in exactly two ways:
//
//   system  the OS owns the route. This is EVERY kind of system-level VPN:
//           a TUN adapter (WireGuard, arman-vpn, Clash/mihomo, sing-box,
//           Hiddify, tun2socks…), an OS system-proxy (v2rayN / Clash / a
//           Shadowsocks client in "system proxy" mode, GNOME or Windows
//           Internet-Options proxy), or another extension holding chrome.proxy.
//           Chrome's mode:"system" means "use whatever the OS says", so it
//           carries ALL of these without the extension needing to know which.
//   pac     the extension itself routes every non-bypass request through the
//           SOCKS/HTTP proxy the user configured (the "proxy VPN" mode).
//
// The two modes map exactly onto the two controls the options page offers, and
// the fix is to STOP mixing them: the old engine, in system mode, installed a
// mandatory PAC pointing at the configured proxy (default 127.0.0.1:10808)
// whenever it could not see an adapter - and it can never see a TUN adapter on
// Linux/Windows, so it installed that PAC over a perfectly working system
// tunnel. Only a VPN that happened to listen on that exact port survived, which
// is why detection "worked for arman and nothing else". System mode now always
// uses mode:"system" and never overrides the OS route with the extension's own
// PAC; the configured proxy is used only in proxy mode (see proxyIsRoute).
function desiredRouteKind(settings, rt) {
  const mode = (settings && settings.tunnel && settings.tunnel.mode) || "system";
  return mode === "proxy" ? "pac" : "system";
}

// Does the extension's OWN proxy carry the tunnel? Only in proxy mode with a
// usable proxy configured. This is separate from proxyConfigValid() (a pure
// shape check): a *parseable* default port is not evidence that anything
// listens on it.
function proxyIsRoute(settings, rt) {
  if (desiredRouteKind(settings, rt) !== "pac") return false;
  return proxyConfigValid(settings && settings.proxy);
}

// Should the kill-switch be allowed to seal the browser? Sealing is only ever
// justified when the user MEANS to be tunnelled but the route is not carrying
// traffic, so the intent is:
//   - proxy mode: a usable proxy is configured;
//   - system mode: a system tunnel has been SEEN this session (rt.vpnDetected is
//     latched - see applyAllInner). The default proxy is shape-valid for every
//     user but listens on nothing, so it must never, by itself, seal a browser
//     that has no VPN at all.
function tunnelIntent(settings, rt) {
  if (proxyIsRoute(settings, rt)) return true;
  return !!(rt && (rt.vpnDetected === true || rt.vpnAdapterActive === true));
}

// Who controls chrome.proxy right now? Chrome will refuse a set() with
// "controlled_by_other_extensions"; reading the level first lets us surrender
// to the other route instead of throwing (a throw here used to arm the
// kill-switch permanently and seal a browser whose only sin was installing a
// second proxy extension).
async function proxyControlLevel() {
  try {
    if (!chrome.proxy?.settings?.get) return null;
    const cur = await chrome.proxy.settings.get({ incognito: false });
    return (cur && cur.levelOfControl) || null;
  } catch (e) {
    return null;
  }
}

// Is the browser proxy route one this extension itself installed? A proxy
// configuration error (onProxyError / ERR_PROXY_CONNECTION_FAILED) only proves
// OUR tunnel is broken when WE own the proxy route. In system mode the OS
// (Arman TUN, WireGuard, ...) or another extension (e.g. ZoneBlade's PAC) owns
// chrome.proxy; sealing the whole browser for its errors was the bug that kept
// a healthy Arman system tunnel permanently "down" with failCount in the
// hundreds. In unit tests chrome.proxy.settings.get omits levelOfControl, so
// null is treated as owned for compatibility; controlled_by_other_extensions
// is always rejected.
async function proxyOwnedByUs(settings, rt) {
  if (!proxyIsRoute(settings, rt)) return false;
  const level = await proxyControlLevel();
  return level === null || level === "controlled_by_this_extension";
}



// Last spoof config delivered to a frame, keyed by host. inject-loader.js
// asks for it synchronously at document_start so page scripts cannot run
// before the MAIN-world spoof is installed (Muse's region/timezone checks read
// navigator.language and Intl.DateTimeFormat during first paint). The cache is
// refreshed on every apply/broadcast and falls back to a fresh computeSiteCfg
// when a new host arrives.
let quickSpoofCfsCache = new Map(); // host -> { cfg, at }
function buildQuickSpoofCfg(host, settings, rt, installId) {
  const h = String(host || "").toLowerCase();
  const measuredExit = (rt && rt.measuredExit) || (rt && rt.exitIp ? { ip: rt.exitIp, countryCode: rt.exitCountry } : null);
  const profile = effectiveProfile(settings, measuredExit, installId);
  const siteCfg = computeSiteCfg(h, settings, rt);
  return {
    enabled: settings.enabled !== false,
    autoProfile: settings.spoof?.autoProfile !== false,
    timezone: siteCfg.timezone,
    language: siteCfg.language,
    languages: siteCfg.languages || buildLanguages(siteCfg.language),
    acceptLanguage: siteCfg.acceptLanguage,
    geolocation: siteCfg.geolocation,
    geoMode: siteCfg.geolocation,
    geoLat: siteCfg.geoLat,
    geoLng: siteCfg.geoLng,
    webrtcMask: siteCfg.webrtcMask,
    webrtcSpoofExit: siteCfg.webrtcSpoofExit,
    canvasNoise: siteCfg.canvasNoise,
    webglSpoof: siteCfg.webglSpoof,
    webglVendor: siteCfg.webglVendor,
    webglRenderer: siteCfg.webglRenderer,
    audioNoise: siteCfg.audioNoise,
    clientRectsNoise: siteCfg.clientRectsNoise,
    fontFingerprintNoise: siteCfg.fontFingerprintNoise,
    screenResolutionSpoof: siteCfg.screenResolutionSpoof,
    screenWidth: siteCfg.screenWidth,
    screenHeight: siteCfg.screenHeight,
    devicePixelRatio: siteCfg.devicePixelRatio,
    colorDepth: siteCfg.colorDepth,
    timezoneSpoof: siteCfg.timezoneSpoof,
    languageSpoof: siteCfg.languageSpoof,
    platformSpoof: siteCfg.platformSpoof,
    platform: siteCfg.platform,
    hardwareConcurrency: siteCfg.hardwareConcurrency,
    deviceMemory: siteCfg.deviceMemory,
    tunnelMode: settings.tunnel?.mode || "system",
    exitIp: measuredExit?.ip || profile.exitIp || null,
    exitCountry: measuredExit?.countryCode || profile.exitCountry || rt?.exitCountry || null,
    exitIpFamily: measuredExit?.ipFamily || profile.ipFamily || "IPv4",
    measuredExit: profile.measuredExit || null,
    host: h,
    installId: installId || null,
    disabled: siteCfg.disabled === true
  };
}
function rememberQuickSpoofCfg(host, cfg) {
  try {
    if (!host) return;
    if (quickSpoofCfsCache.size > 64) quickSpoofCfsCache.clear();
    quickSpoofCfsCache.set(String(host).toLowerCase(), { cfg, at: Date.now() });
  } catch (e) {}
}
async function getCachedSpoofCfg(host) {
  const h = String(host || "").toLowerCase();
  const hit = quickSpoofCfsCache.get(h);
  if (hit && Date.now() - hit.at < 60000) return hit.cfg;
  // No cached host yet: compute from the persisted runtime/settings (two
  // storage reads, no network round trip) so the page still gets a coherent
  // identity at document_start.
  try {
    const settings = await getSettings();
    const rt = await getRuntime();
    const installId = await getInstallId();
    const cfg = buildQuickSpoofCfg(h, settings, rt, installId);
    rememberQuickSpoofCfg(h, cfg);
    return cfg;
  } catch (e) {
    return null;
  }
}

// Local proxy auto-detect. MV3 exposes no raw socket API, so the only signal a
// service worker can gather is "did an HTTP request to 127.0.0.1:PORT get a
// response". That finds HTTP/mixed inbounds (Clash mixed port, v2rayN's HTTP
// inbound, Privoxy) but not a SOCKS-only listener, and an open port is never
// proof of a proxy - the UI must present the result as a guess, not a verdict.
// 11810/11820 are Vista's SOCKS/dashboard, 9060/9061 Aether WARP, and
// 19252/33685 are previously seen Residential VPN forwarder ports; the
// Residential VPN desktop app picks a fresh random localhost port on every
// launch (35649, 36213, 39705 seen), so the scanner below also sweeps the
// non-privileged dynamic range around the port gsettings reports when it can.
const LOCAL_PROXY_PORTS = [1080, 1081, 10808, 10809, 10810, 10820, 11810, 11820, 9060, 9061, 7890, 7891, 2080, 2081, 8889, 8118, 9050];
// Last-known live port of the Residential VPN local forwarder. Remembered in
// session storage so switching back to proxy mode reuses the exact port without
// re-scanning the whole ephemeral range every time.
const RESIDENTIAL_PROXY_CACHE_KEY = "asg-residential-proxy-port";
let lastResidentialProxy = null; // { host, port, scheme, at }
// Residential VPN / Vista local ports seen in practice. The desktop app
// allocates a fresh random localhost port per launch, so these are hints for
// the priority probe; a bounded parallel sweep of the ephemeral range covers
// a brand-new port when none of the remembered ones answers.
  // Residential VPN / Vista local ports seen in practice. The desktop app
  // allocates a fresh random localhost port per launch, so these are hints for
  // the priority probe; a bounded parallel sweep of the ephemeral range covers
  // a brand-new port when none of the remembered ones answers.
const RESIDENTIAL_KNOWN_PORTS = [19252, 33685, 35649, 36213, 39705, 39975, 34949, 18081];
// Every loopback port the extension has ever connected through or detected.
// The Residential/Vista/Arman forwarders pick a fresh random port each launch
// (e.g. 41055, 36361, 33093, 35803, 38867, 44565 in the user's history), so
// persisting the seen set lets the scanner and Residential auto-detect try the
// current launch's port first instead of sweeping 28k ports.
const SEEN_LOCAL_PORTS_KEY = "asg-seen-local-ports";
const SEEN_LOCAL_PORTS_MAX = 24;
let seenLocalPorts = [];
try {
  const _seen = chrome.storage && chrome.storage.local && chrome.storage.local.get;
  if (_seen) {
    Promise.resolve(chrome.storage.local.get(SEEN_LOCAL_PORTS_KEY)).then((d) => {
      const arr = d && Array.isArray(d[SEEN_LOCAL_PORTS_KEY]) ? d[SEEN_LOCAL_PORTS_KEY] : [];
      for (const p of arr) {
        const n = Number(p);
        if (Number.isFinite(n) && n >= 1024 && n <= 65535 && !seenLocalPorts.includes(n)) seenLocalPorts.push(n);
      }
    }).catch(() => {});
  }
} catch (e) {}
function rememberSeenLocalPort(port) {
  const n = Number(port);
  if (!Number.isFinite(n) || n < 1024 || n > 65535) return;
  if ([1080, 1081, 10808, 10809, 10810, 11810, 11820, 9060, 9061, 7890, 7891, 2080, 2081, 8889, 8118, 9050].includes(n)) return;
  seenLocalPorts = [n, ...seenLocalPorts.filter(x => x !== n)].slice(0, SEEN_LOCAL_PORTS_MAX);
  try {
    const set = chrome.storage.local.set({ [SEEN_LOCAL_PORTS_KEY]: [...seenLocalPorts] });
    if (set && typeof set.catch === "function") set.catch(() => {});
  } catch (e) {}
}
const RESIDENTIAL_SCAN_PORTS = (() => {
  const out = [];
  // Linux default ephemeral range 32768-60999. Every random forwarder port is
  // covered; the sweep below advances across runs and stops on first hit.
  for (let p = 32768; p <= 60999; p += 1) out.push(p);
  return out;
})();

// Residential forwarder answers an origin-form `GET /` with a bare 400:
// status 400, NO Content-Type, Content-Length 0 (or absent), no body. Other
// local proxies (sing-box 10808, Vista 11810, Aether) send text/plain or JSON.
function isResidentialProxyResponse(res) {
  // Candidate listener signature only; never a product identity. A bare 400
  // with no body-type metadata distinguishes forwarders from dashboards, but
  // 407 is merely an authentication challenge and must not be classified here.
  if (!res || res.status !== 400) return false;
  if (res.headers && typeof res.headers.get === "function") {
    const ct = res.headers.get("content-type");
    const cl = res.headers.get("content-length");
    if (ct && ct.trim() !== "") return false;
    if (cl && cl.trim() !== "" && cl.trim() !== "0") return false;
  }
  return true;
}
function looksLikeHttpProxyStatus(status) { return status === 400 || status === 407; }
function looksLikeResidentialSignature(res) { return isResidentialProxyResponse(res); }

// Classify an arbitrary local HTTP/mixed proxy listener response from a
// loopback origin-form `GET /`. Returns:
//   { alive, http, socks, scheme, family }
// - status 407: authenticated HTTP proxy
// - status 400 with text/plain: Arman/Vista/mixed proxy ("This is a proxy...")
// - status 400 with empty content-type: sing-box mixed (10808) or Residential
//   forwarder; both accept HTTP CONNECT and SOCKS5
// - status 200 text/plain: plain HTTP listener
// - HTML (dashboard 10820/11820 etc.) is NOT treated as a proxy port.
function classifyLocalPortResponse(r) {
  if (!r) return { alive: false, http: false, socks: false, scheme: null, family: null };
  const status = r.status;
  const ct = r.headers && typeof r.headers.get === "function" ? (r.headers.get("content-type") || "") : "";
  if (status === 407) {
    const realm = r.headers && typeof r.headers.get === "function" ? (r.headers.get("proxy-authenticate") || "") : "";
    return { alive: true, http: true, socks: false, scheme: "http", family: "auth-http", realm };
  }
  if (status === 400) {
    if (/text\/plain/i.test(ct)) {
      return { alive: true, http: true, socks: true, scheme: "http", family: "mixed-or-http400" };
    }
    if (ct.trim() === "") {
      return { alive: true, http: true, socks: true, scheme: "http", family: "bare400" };
    }
    return { alive: false, http: false, socks: false, scheme: null, family: "html400" };
  }
  if (status === 200) {
    if (/text\/plain/i.test(ct)) {
      return { alive: true, http: true, socks: false, scheme: "http", family: "plain200" };
    }
    return { alive: false, http: false, socks: false, scheme: null, family: "html200" };
  }
  return { alive: false, http: false, socks: false, scheme: null, family: "other" };
}

async function probePortAnyProxy(port, timeoutMs = 450) {
  if (!port || port < 1 || port > 65535) return { alive: false, http: false, socks: false, scheme: null, family: null };
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch("http://127.0.0.1:" + port + "/",
      { method: "GET", signal: ctl.signal, redirect: "manual", cache: "no-store" });
    return classifyLocalPortResponse(res);
  } catch (e) {
    return { alive: false, http: false, socks: false, scheme: null, family: null };
  } finally {
    clearTimeout(t);
  }
}

// True when the port looks like ANY local HTTP/mixed proxy listener. The old
// implementation only accepted bare-400, so a user-configured "http" or
// "socks5" pinned port on Arman (10810), Vista (11810), sing-box (10808) etc.
// was misclassified as dead and got overwritten by Residential auto-detect.
async function probePortHttpProxy(port, timeoutMs = 500) {
  const c = await probePortAnyProxy(port, timeoutMs);
  return c.alive === true;
}
async function probeAnyLocalProxyAlive(port, timeoutMs = 400) {
  const c = await probePortAnyProxy(port, timeoutMs);
  return c.alive === true;
}
async function probeResidentialPort(port, timeoutMs = 450) {
  const c = await probePortAnyProxy(port, timeoutMs);
  // Only a bare HTTP 400 is a candidate forwarder signature. 407 proves an
  // authenticated HTTP proxy, plain200 proves only a text endpoint; neither
  // identifies Residential VPN or any other product.
  const ok = c.alive === true && c.http === true && c.family === "bare400";
  return ok ? { port, scheme: c.scheme || "http", family: c.family } : null;
}


// Probe a small prioritised list of likely Residential VPN ports. The app's
// forwarder port is random per launch but always an ephemeral port; checking
// the last-known port first makes the common case a single 300 ms request.
// If none of the hints answer, a bounded background sweep of the ephemeral
// range runs in CONTINUABLE chunks across applies and stops on first hit, so
// a fresh random port is found within a few seconds without blocking the UI.
let residentialScanRunning = false;
let residentialScanState = null; // { next: number, done: boolean }
async function detectResidentialProxyPort(opts = {}) {
  const priority = [];
  const addPriority = (p) => {
    const n = Number(p);
    if (Number.isFinite(n) && n >= 1024 && n <= 65535 && !priority.includes(n)) priority.push(n);
  };
  if (lastResidentialProxy && lastResidentialProxy.port) addPriority(lastResidentialProxy.port);
  try {
    const cached = await chrome.storage.session.get(RESIDENTIAL_PROXY_CACHE_KEY);
    if (cached && cached[RESIDENTIAL_PROXY_CACHE_KEY]) addPriority(cached[RESIDENTIAL_PROXY_CACHE_KEY]);
  } catch (e) {}
  for (const p of seenLocalPorts) addPriority(p);
  for (const p of RESIDENTIAL_KNOWN_PORTS) addPriority(p);

  const remember = (port) => {
    lastResidentialProxy = { host: "127.0.0.1", port, scheme: "http", at: Date.now() };
    rememberSeenLocalPort(port);
    try {
      const set = chrome.storage.session.set({ [RESIDENTIAL_PROXY_CACHE_KEY]: port });
      if (set && typeof set.catch === "function") set.catch(() => {});
    } catch (e) {}
    return lastResidentialProxy;
  };

  // Round 1: prioritised ports in parallel (fast; usually resolves at once).
  const priorityResults = await Promise.all(priority.map(async (port) => (
    (await probeResidentialPort(port, 450)) ? port : 0
  )));
  const firstHit = priorityResults.find((p) => p);
  if (firstHit) {
    residentialScanState = null;
    return remember(firstHit);
  }

  // Round 2 (background, not awaited by a mode switch): bounded parallel scan
  // of the ephemeral range. State advances across runs so a fresh random port
  // is found within seconds without ever stalling the UI. When the budget
  // runs out before reaching the end, the next apply resumes from `next`
  // (not from 0 again) until the whole range has been checked once.
  if (!opts.allowScan || residentialScanRunning) return null;
  residentialScanRunning = true;
  const deadline = Date.now() + (opts.scanBudgetMs || 2500);
  if (!residentialScanState) residentialScanState = { next: 0, done: false };
  if (residentialScanState.done) {
    residentialScanRunning = false;
    return null;
  }
  let foundPort = 0;
  let cursor = residentialScanState.next;
  const workers = 256;
  const sweep = async () => {
    while (!foundPort && Date.now() < deadline) {
      const idx = cursor++;
      if (idx >= RESIDENTIAL_SCAN_PORTS.length) { residentialScanState.done = true; return; }
      const port = RESIDENTIAL_SCAN_PORTS[idx];
      // eslint-disable-next-line no-await-in-loop
      if (await probeResidentialPort(port, 200)) { foundPort = port; return; }
    }
  };
  await Promise.all(Array.from({ length: workers }, () => sweep()));
  residentialScanState.next = Math.min(cursor, RESIDENTIAL_SCAN_PORTS.length);
  residentialScanRunning = false;
  if (!foundPort) return null;
  residentialScanState = null;
  return remember(foundPort);
}

// Remember a proxy selected by the user (e.g. a working loopback port) so the
// Residential detector can prefer it. Generic default proxies (sing-box 10808,
// Vista 11810, Aether 9060) are never treated as Residential hints.
function rememberProxyChoice(proxy) {
  const p = proxy || {};
  const h = String(p.host || "").trim().toLowerCase();
  if (h !== "127.0.0.1" && h !== "localhost" && h !== "::1") return;
  const port = Number(p.port);
  if (!Number.isFinite(port) || port < 1 || port > 65535) return;
  rememberSeenLocalPort(port);
  // Keep generic local ports out of the Residential hint cache: only an
  // explicitly verified forwarder should set that hint.
}

// ── SYSTEM VPN PORT SCANNER ────────────────────────────────────────────
// Discovers local proxy/VPN ports (HTTP, SOCKS5/SOCKS4, mixed), measures the
// exit IP/country/provider through each working one, and returns a ranked
// list so the options page can let the user pick one and connect.
// MV3 has no per-request proxy option, so each candidate is probed by
// temporarily installing a PAC that routes ONLY the probe host through that
// candidate (everything else keeps the currently active route) and restoring
// the original chrome.proxy value afterwards.
const VPN_SCAN_ORIGIN_TIMEOUT_MS = 500;
const VPN_SCAN_EXIT_TIMEOUT_MS = 6000;
let proxyScanActive = false;
// While scanLocalVpnPorts is probing a candidate, webRequest.onAuthRequired must
// answer the candidate's 407 challenge too (the saved creds belong to the local
// VPN proxy the user runs, not just the currently saved port).
let scanAuthTarget = null;
const scanAuthRequiredPorts = new Set();

function pacDirectiveForProxy(proxyCfg) {
  const p = proxyCfg || {};
  const scheme = String(p.scheme || "http").toLowerCase();
  const keyword = scheme === "socks5" ? "SOCKS5"
    : scheme === "socks4" ? "SOCKS4"
    : scheme === "https" ? "HTTPS" : "PROXY";
  const host = String(p.host || "127.0.0.1");
  const port = Number(p.port);
  return keyword + " " + host + ":" + port;
}

function classifyProxyProvider(info, port) {
  const i = info || {};
  const org = String(i.org || i.isp || "");
  const domain = String(i.domain || "");
  const hostname = String(i.hostname || "");
  const text = (org + " " + domain + " " + hostname).toLowerCase();
  // Known local ports first: these carry their own client identity even when
  // the egress ISP is a shared transit provider such as Fastly/Mozilla.
  const knownPorts = {
    10808: "Aegis/VPN failover (Arman > Vista > WARP)",
    10810: "Arman VPN",
    11810: "Vista VPN",
    9060: "Aether WARP",
    9061: "Aether WARP",
    18081: "Aegis Residential bridge"
  };
  if (knownPorts[Number(port)]) return knownPorts[Number(port)];
  if (hostname && /\.vpn\.firefox\.com$/i.test(hostname)) return "Mozilla VPN (Firefox VPN)";
  if (text.includes("mozilla") || text.includes("firefox")) return "Mozilla VPN (Firefox VPN)";
  if (text.includes("cloudflare") || text.includes("warp")) return "Cloudflare WARP";
  const isResidentialIsp = String(i.connType || "") === "isp" ||
    /\.(ne\.jp|bbiq\.jp|home\.ne\.jp|comcast\.net|verizon\.net|cox\.net|ppp\.)/i.test(hostname) ||
    /j:com|qtnet|sony network|nuro|softbank|docomo|kddi|biglobe|so-net|home\.ne/i.test(org) ||
    /\.(ne\.jp|bbiq\.jp|home\.ne\.jp)$/i.test(domain);
  if (isResidentialIsp) return "Residential VPN (ISP exit)";
  if (org) return org;
  if (i.countryCode) return "Local proxy (" + i.countryCode + ")";
  return "Unknown provider";
}

async function probeExitViaPac(proxyCfg, fallbackDirective) {
  const directive = pacDirectiveForProxy(proxyCfg);
  const pac = "function FindProxyForURL(url, host) {\n" +
    "  if (host === \"ipwho.is\" || host === \"ipinfo.io\") return \"" + directive + "\";\n" +
    "  return \"" + fallbackDirective + "\";\n" +
    "}";
  try {
    selfProxyWriteAt = Date.now();
    await chrome.proxy.settings.set({
      value: { mode: "pac_script", pacScript: { data: pac, mandatory: false } },
      scope: "regular"
    });
    selfProxyWriteAt = Date.now();
  } catch (e) {
    return null;
  }
  try {
    const ctl = new AbortController();
    const to = setTimeout(() => ctl.abort(), VPN_SCAN_EXIT_TIMEOUT_MS);
    try {
      const r = await fetch("https://ipwho.is/", { signal: ctl.signal, cache: "no-store" });
      if (r && r.ok) {
        const d = await r.json();
        if (d && d.success !== false && d.ip && d.country_code) {
          const conn = d.connection || {};
          return {
            ip: d.ip, countryCode: d.country_code, country: d.country, city: d.city,
            region: d.region, isp: conn.isp || conn.org || "", domain: conn.domain || "",
            connType: conn.type || "", org: conn.org || "", hostname: ""
          };
        }
      }
    } finally {
      clearTimeout(to);
    }
    // Fallback provider (ipinfo gives hostname + org, useful for provider id).
    const ctl2 = new AbortController();
    const to2 = setTimeout(() => ctl2.abort(), 4000);
    try {
      const r2 = await fetch("https://ipinfo.io/json", { signal: ctl2.signal, cache: "no-store" });
      if (r2 && r2.ok) {
        const d2 = await r2.json();
        if (d2 && d2.ip && d2.country) {
          return {
            ip: d2.ip, countryCode: d2.country, country: d2.country, city: d2.city,
            region: d2.region, isp: d2.org || "", domain: "", connType: "",
            org: d2.org || "", hostname: d2.hostname || ""
          };
        }
      }
    } finally {
      clearTimeout(to2);
    }
    return null;
  } catch (e) {
    return null;
  }
}

async function deepScanProxyPorts(opts = {}) {
  const start = Number(opts.start) || 32768;
  // The Residential forwarder allocates random ephemeral ports anywhere in
  // 32768-60999 (41055, 36361, 44565 seen). Sweeping the whole range at once
  // stalls Chrome's per-host connection limit, so the caller can advance in
  // chunks; without explicit end, scan from start to 60999 within the budget.
  const end = Number(opts.end) || 60999;
  const found = [];
  let next = start;
  let completed = 0;
  const workers = Math.max(1, Math.min(256, Number(opts.workers) || 192));
  const deadline = Date.now() + (Number(opts.budgetMs) || 15000);
  const worker = async () => {
    while (next <= end && Date.now() < deadline) {
      const port = next++;
      const ctl = new AbortController();
      const to = setTimeout(() => ctl.abort(), Math.max(80, Number(opts.timeoutMs) || 180));
      try {
        const r = await fetch("http://127.0.0.1:" + port + "/",
          { method: "GET", signal: ctl.signal, redirect: "manual", cache: "no-store" });
        const cls = classifyLocalPortResponse(r);
        if (cls.alive) found.push(port);
      } catch (e) {
        // closed port / SOCKS-only: SOCKS-only listeners are covered by the
        // known-port list (9060 etc.) instead of scanning ephemeral range.
      } finally {
        completed++;
        clearTimeout(to);
      }
    }
  };
  await Promise.all(Array.from({ length: workers }, () => worker()));
  return found;
}

function scanSoftwareHint(port) {
  // A port hint only names the expected desktop app; it is never evidence that
  // the listener is alive, is a proxy, or belongs to that vendor.
  const known = { 10808: "Expected: multi-hop mixed inbound", 10810: "Expected: Arman VPN", 11810: "Expected: Vista VPN", 9060: "Expected: Aether SOCKS", 9061: "Expected: Aether HTTP", 18081: "Expected: local bridge" };
  return known[Number(port)] || null;
}

async function scanLocalVpnPorts(opts = {}) {
  // Discovery is read-only: it never writes chrome.proxy or storage. Exit
  // country/provider is checked only after the user explicitly connects, so a
  // scan cannot alter or leak the route currently in use.
  if (proxyScanActive) return { ok: false, error: "A port scan is already running", ports: [], tookMs: 0 };
  proxyScanActive = true;
  scanAuthRequiredPorts.clear();
  const startedAt = Date.now();
  try {
    await appliedStateReady;
    const settings = await getSettings();
    const candidates = new Map(); // port -> source list
    const add = (port, source) => {
      const n = Number(port);
      if (!Number.isInteger(n) || n < 1 || n > 65535) return;
      if (!candidates.has(n)) candidates.set(n, []);
      if (!candidates.get(n).includes(source)) candidates.get(n).push(source);
    };
    for (const p of LOCAL_PROXY_PORTS) add(p, "built-in hint");
    for (const p of seenLocalPorts) add(p, "previously seen");
    if (lastResidentialProxy && lastResidentialProxy.port) add(lastResidentialProxy.port, "last local profile");
    if (settings.proxy && settings.proxy.port) add(settings.proxy.port, "saved config");
    if (Number.isInteger(Number(opts.port)) && Number(opts.port) >= 1 && Number(opts.port) <= 65535) {
      add(opts.port, opts.onlyPort ? "entered port" : "form port");
    }
    if (opts.deep) {
      const deepFound = await deepScanProxyPorts(opts.deepRange || {});
      for (const p of deepFound) add(p, "optional deep sweep");
    }
    if (opts.onlyPort && !candidates.has(Number(opts.port))) {
      return { ok: false, error: "Enter a valid port from 1 to 65535", ports: [], tookMs: Date.now() - startedAt };
    }
    const wanted = opts.onlyPort ? [Number(opts.port)] : [...candidates.keys()];
    const explicitScheme = String(opts.scheme || "").trim().toLowerCase();
    const savedP = settings.proxy || {};
    const savedSame = wanted.length === 1 && Number(savedP.port) === wanted[0];
    const fallbackScheme = PROXY_SCHEMES.includes(explicitScheme) ? explicitScheme
      : (savedSame && PROXY_SCHEMES.includes(String(savedP.scheme || "").toLowerCase())
        ? String(savedP.scheme).toLowerCase() : "http");
    const timeoutMs = Math.max(80, Math.min(800, Number(opts.originTimeoutMs) || 320));
    const results = await Promise.all(wanted.map(async (port) => {
      const source = candidates.get(port).join(", ");
      const ctl = new AbortController();
      const to = setTimeout(() => ctl.abort(), timeoutMs);
      let cls;
      try {
        const r = await fetch("http://127.0.0.1:" + port + "/",
          { method: "GET", signal: ctl.signal, redirect: "manual", cache: "no-store", credentials: "omit" });
        cls = classifyLocalPortResponse(r);
      } catch (e) {
        // In Chrome a 407 challenge on a fetch without credentials rejects
        // before fetch resolves; wait briefly for webRequest's async auth
        // event so we can report AUTH honestly without sending credentials.
        if (!scanAuthRequiredPorts.has(port)) {
          await new Promise((r) => setTimeout(r, 35));
        }
        if (scanAuthRequiredPorts.has(port)) {
          cls = { alive: true, http: true, socks: false, scheme: "http", family: "auth-http", realm: "" };
        } else {
          // An HTTP fetch cannot speak SOCKS. A rejected connection is not proof
          // the port is dead: retain it as unverified when the user named it or
          // the saved profile expects a non-HTTP scheme.
          cls = { alive: false, http: false, socks: false, scheme: null, family: "unreachable-or-socks" };
        }
      } finally {
        clearTimeout(to);
      }
      const explicitOrSaved = source.includes("entered port") || source.includes("form port") || source.includes("saved config");
      const likelySocks = port === 9060;
      if (!cls.alive && !(explicitOrSaved || likelySocks)) return null;
      const authRequired = cls.family === "auth-http";
      const scheme = cls.scheme || fallbackScheme;
      const verified = cls.alive === true;
      const status = authRequired ? "auth-required" : (verified ? "discovered" : "unverified");
      const softwareHint = scanSoftwareHint(port);
      return {
        port, host: "127.0.0.1", scheme,
        // Only the protocol confirmed by this listener is declared here.
        // SOCKS5 is never claimed merely because an HTTP listener answered.
        protocols: verified && !authRequired ? [scheme] : [],
        ip: null, country: null, countryName: null, city: null, region: null,
        provider: softwareHint || "Local listener (identity unverified)",
        softwareHint,
        networkOperator: null,
        exitCountry: null,
        exitSource: null,
        org: null,
        latencyMs: null,
        authRequired,
        family: cls.family || null,
        status,
        source,
        probeNote: cls.family === "unreachable-or-socks" ? "No HTTP response from the browser fetch; could be closed or SOCKS-only." : null,
        verified: false, // exit path is verified only by CONNECT
        isIran: false,
        isResidential: false,
        timestamp: Date.now()
      };
    }));
    const ports = results.filter(Boolean)
      .sort((a, b) => (a.authRequired ? 1 : 0) - (b.authRequired ? 1 : 0) || a.port - b.port);
    if (!ports.length && opts.onlyPort) {
      return { ok: false, error: `No local proxy listener answered on port ${opts.port}. Check that the VPN client is running and the port/scheme are correct.`, ports: [], tookMs: Date.now() - startedAt };
    }
    return { ok: true, ports, incomplete: false, restoredActiveRoute: false, tookMs: Date.now() - startedAt };
  } catch (e) {
    return { ok: false, error: String(e && e.message ? e.message : e), ports: [], tookMs: Date.now() - startedAt };
  } finally {
    proxyScanActive = false;
  }
}

async function probeLocalProxyPorts() {
  const found = [];
  await Promise.all(LOCAL_PROXY_PORTS.map(async (port) => {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 700);
    try {
      await fetch("http://127.0.0.1:" + port + "/",
        { method: "GET", signal: ctl.signal, redirect: "manual", cache: "no-store" });
      found.push({ port, scheme: "http" });
    } catch (e) {
      // refused / reset / not HTTP / timeout: no evidence of a usable service
    } finally {
      clearTimeout(t);
    }
  }));
  return found.sort((a, b) => a.port - b.port);
}

async function getSettings() {
  const data = await chrome.storage.local.get(SETTINGS_KEY);
  const merged = deepMerge(DEFAULT_SETTINGS, data[SETTINGS_KEY] || {});
  return validateAndSanitizeSettings(merged);
}

// A stable, per-installation random string. Created once and reused; it never
// leaves the machine (it is only folded into the page-side noise seed). Two
// installs that measure the same exit therefore perturb canvas/audio
// differently, while a single install stays byte-identical across reloads -
// the two properties the noise layer needs to be both non-identifying and
// non-suspicious.
let installIdCache = null;
async function getInstallId() {
  if (installIdCache) return installIdCache;
  try {
    const data = await chrome.storage.local.get(INSTALL_ID_KEY);
    let id = data[INSTALL_ID_KEY];
    if (typeof id !== "string" || id.length < 16) {
      const bytes = new Uint8Array(16);
      crypto.getRandomValues(bytes);
      id = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
      await chrome.storage.local.set({ [INSTALL_ID_KEY]: id });
    }
    installIdCache = id;
    return id;
  } catch (e) {
    // If storage is unavailable, fall back to an ephemeral value: the noise is
    // still stable within this worker's lifetime, which is better than nothing
    // and never crashes the injection path.
    installIdCache = installIdCache || String(Date.now()) + "-" + Math.random().toString(36).slice(2);
    return installIdCache;
  }
}

// Does the concrete configuration still equal what this level promises? The
// dial is a preset, so a user who unticks a layer by hand has left the preset
// behind; the UI must be able to say "custom" instead of naming a level whose
// layers are not the ones in force. Tunnel cadence is deliberately not compared:
// tuning the probe interval does not change what is being hidden.
function levelMatchesSettings(settings, level) {
  const p = protectionPreset(level);
  const sp = settings.spoof || {};
  const w = settings.webrtc || {};
  const a = settings.advanced || {};
  if ((sp.canvasNoise !== false) !== p.canvasNoise) return false;
  if ((sp.audioNoise !== false) !== p.audioNoise) return false;
  if ((sp.clientRectsNoise !== false) !== p.clientRectsNoise) return false;
  if ((sp.fontFingerprintNoise !== false) !== p.fontNoise) return false;
  if ((sp.webglSpoof !== false) !== p.webglSpoof) return false;
  if ((sp.screenResolutionSpoof !== false) !== p.screenSpoof) return false;
  if ((sp.geolocation || "proxy") !== p.geolocation) return false;
  if ((w.maskCandidates !== false) !== p.webrtcMask) return false;
  if ((a.enforceProfileConsistency !== false) !== p.enforceProfile) return false;
  if ((a.zeroLeakMode === true) !== p.zeroLeakMode) return false;
  if ((a.strictMode === true) !== p.strictMode) return false;
  if (p.compatForcedOff && sp.compatMode === true) return false;
  return true;
}

function validateAndSanitizeSettings(s) {
  const out = { ...s };

  // Validate proxy port
  if (out.proxy && !validPort(out.proxy.port)) {
    out.proxy = { ...out.proxy, port: DEFAULT_SETTINGS.proxy.port };
  }

  // Validate proxy host
  if (out.proxy && !validHost(out.proxy.host)) {
    out.proxy = { ...out.proxy, host: DEFAULT_SETTINGS.proxy.host };
  }

  // Validate timezone
  if (out.spoof && out.spoof.timezone && !validTz(out.spoof.timezone)) {
    out.spoof = { ...out.spoof, timezone: "" };
  }
  // Reject Iranian timezone for security (prevent fingerprinting as Iranian)
  const iranTz = ["t", "e", "h", "r", "a", "n"].join("");
  if (out.spoof && out.spoof.timezone && out.spoof.timezone.toLowerCase().includes(iranTz)) {
    out.spoof = { ...out.spoof, timezone: "" };
  }

  // Validate language - properly handle non-string values
  if (out.spoof && out.spoof.language !== undefined && out.spoof.language !== null) {
    const lang = String(out.spoof.language).trim();
    // Reject Iranian locales for security (prevent fingerprinting as Iranian)
    const isIranianLang = lang.toLowerCase().startsWith("fa-") || lang.toLowerCase() === "fa" || lang.toLowerCase() === "persian";
    if (!lang || !validLang(lang) || isIranianLang) {
      out.spoof = { ...out.spoof, language: "" };
    }
  }

  // Validate tunnel settings
  if (out.tunnel) {
    if (!TUNNEL_MODES.includes(out.tunnel.mode)) {
      out.tunnel = { ...out.tunnel, mode: DEFAULT_SETTINGS.tunnel.mode };
    }
    if (typeof out.tunnel.probeIntervalSec !== "number" || out.tunnel.probeIntervalSec < 5) {
      out.tunnel = { ...out.tunnel, probeIntervalSec: DEFAULT_SETTINGS.tunnel.probeIntervalSec };
    }
    if (typeof out.tunnel.failTolerance !== "number" || out.tunnel.failTolerance < 1) {
      out.tunnel = { ...out.tunnel, failTolerance: DEFAULT_SETTINGS.tunnel.failTolerance };
    }
  }

  // Validate bypass list. The options page writes it as proxy.bypass (it
  // belongs to the proxy) while the engine reads the top-level bypass, so the
  // two live in different places; fold them into ONE normalised list on every
  // read. Without this the UI round-trips its own value while the PAC keeps
  // routing by the old one, i.e. the user's "tunnel this host" edit silently
  // does nothing. Normalising ("*.x" -> "x") also means the PAC text and the
  // kill-switch exemption list are built from exactly the same shapes.
  const proxyBypass = out.proxy && Array.isArray(out.proxy.bypass) ? out.proxy.bypass : null;
  const chosenBypass = proxyBypass && proxyBypass.length ? proxyBypass : out.bypass;
  const normalisedBypass = normalizeBypass(Array.isArray(chosenBypass) ? chosenBypass.join("\n") : "");
  out.bypass = normalisedBypass.length
    ? normalisedBypass
    : normalizeBypass(DEFAULT_SETTINGS.bypass.join("\n"));
  // Ensure Iranian domains are in bypass (including digikala.com)
  const hasIranBypass = out.bypass.some(b => b.includes(".ir") || b === "ir" || b === "digikala.com");
  if (!hasIranBypass) {
    const iranianDefaults = DEFAULT_SETTINGS.bypass.filter(b => b.includes(".ir") || b === "ir" || b === "digikala.com");
    out.bypass = [...out.bypass, ...normalizeBypass(iranianDefaults.join("\n"))];
  }
  // Keep the proxy copy in lockstep so the form shows what the engine uses.
  if (out.proxy) out.proxy.bypass = [...out.bypass];

  // Validate WebRTC policy
  if (out.webrtc && !WEBRTC_POLICIES.includes(out.webrtc.policy)) {
    out.webrtc = { ...out.webrtc, policy: DEFAULT_SETTINGS.webrtc.policy };
  }

  // Validate compat settings
  if (out.spoof) {
    if (typeof out.spoof.compatMode !== "boolean") {
      out.spoof = { ...out.spoof, compatMode: false };
    }
    if (!Array.isArray(out.spoof.compatSites) || out.spoof.compatSites.length === 0) {
      out.spoof = { ...out.spoof, compatSites: [...DEFAULT_COMPAT_SITES] };
    }
  }

  // Validate webrtc settings
  if (out.webrtc) {
    if (!WEBRTC_POLICIES.includes(out.webrtc.policy)) {
      out.webrtc = { ...out.webrtc, policy: DEFAULT_SETTINGS.webrtc.policy };
    }
    if (typeof out.webrtc.maskCandidates !== "boolean") {
      out.webrtc = { ...out.webrtc, maskCandidates: DEFAULT_SETTINGS.webrtc.maskCandidates };
    }
    if (typeof out.webrtc.spoofExit !== "boolean") {
      out.webrtc = { ...out.webrtc, spoofExit: DEFAULT_SETTINGS.webrtc.spoofExit };
    }
  }

  // Validate advanced switches: they gate security behaviour, so a missing or
  // non-boolean value must fall back to the documented default, never to
  // whatever truthiness the stored value happens to have.
  const adv = { ...DEFAULT_SETTINGS.advanced, ...(out.advanced || {}) };
  for (const key of Object.keys(DEFAULT_SETTINGS.advanced)) {
    if (typeof adv[key] !== "boolean") adv[key] = DEFAULT_SETTINGS.advanced[key];
  }
  out.advanced = adv;

  // Validate the protection dial. A corrupt level must fall back to the
  // documented default rather than silently meaning "undefined".
  const prot = { ...(out.protection || {}) };
  const lvl = Math.round(Number(prot.level));
  prot.level = Number.isFinite(lvl) && lvl >= 1 && lvl <= PROTECTION_PRESETS.length
    ? lvl : DEFAULT_PROTECTION_LEVEL;
  const overrides = {};
  if (prot.hostOverrides && typeof prot.hostOverrides === "object" && !Array.isArray(prot.hostOverrides)) {
    for (const [host, value] of Object.entries(prot.hostOverrides)) {
      const n = Math.round(Number(value));
      if (host && Number.isFinite(n) && n >= 1 && n <= PROTECTION_PRESETS.length) {
        overrides[String(host).toLowerCase()] = n;
      }
    }
  }
  prot.hostOverrides = overrides;
  // Whether the concrete toggles still equal the named level. Recomputed on
  // every read rather than stored, so it can never go stale: a level set by the
  // dial is aligned by construction, and any later hand-edit shows up here.
  prot.custom = !levelMatchesSettings(out, prot.level);
  out.protection = prot;

  return out;
}

// The level payload both UI pages draw from, so the table lives in exactly one
// place (PROTECTION_PRESETS) and neither popup nor options can drift from it.
function protectionPayload(settings, host) {
  return {
    level: settings.protection.level,
    defaultLevel: DEFAULT_PROTECTION_LEVEL,
    custom: settings.protection.custom === true,
    presets: PROTECTION_PRESETS.map((p) => ({ level: p.level, name: p.name, blurb: p.blurb })),
    hostOverride: host ? hostOverrideFor(host, settings) : null
  };
}

async function getRuntime() {
  const data = await chrome.storage.local.get(RUNTIME_KEY);
  return data[RUNTIME_KEY] || {
    tunnelState: "unknown",
    exitIp: null,
    exitCountry: null,
    exitCity: null,
    exitTimezone: null,
    exitLanguage: null,
    exitLat: null,
    exitLng: null,
    exitIsp: null,
    latencyMs: null,
    checks: [],
    webrtcTest: null,
    realIpLeak: false,
    realIp: null,
    vpnDetected: false,
    vpnAdapterActive: false,
    vpnInterface: null,
    vpnMethod: null,
    vpnExitCountry: null,
    profileMatched: null,
    lastProbe: 0
  };
}

async function setRuntime(rt) {
  await chrome.storage.local.set({ [RUNTIME_KEY]: rt });
}

// ================================================================
// KILL SWITCH (DNR)
// ================================================================

// Hosts the PAC sends DIRECT must never be blocked by the kill switch: a host
// that is meant to load over the real connection cannot be "protected" by
// blocking it, and blocking it would contradict FindProxyForURL on the same
// request. Derived from exactly the same inputs as the PAC itself:
//   - the native Iranian set (headerExemptDomains: IRANIAN_DOMAINS + "ir"),
//   - compat hosts (opt-in; empty by default),
//   - the user's bypass list.
// The old code rebuilt this list from the bypass list with a ".ir" substring
// test plus one hardcoded host, so varzesh3.com, torob.com, bamilo.com and
// sheypoor.com were PAC-DIRECT yet blocked whenever the tunnel was down.
function blockExemptDomains(bypass, compatList) {
  const out = new Set(headerExemptDomains());
  for (const d of (Array.isArray(compatList) ? compatList : [])) {
    if (typeof d === "string" && d) out.add(d.toLowerCase());
  }
  for (const raw of (Array.isArray(bypass) ? bypass : [])) {
    const d = String(raw == null ? "" : raw).trim().toLowerCase().replace(/^\*\./, "");
    if (!d) continue;
    // DNR rejects IP literals in excludedRequestDomains (proven with IPv6: the
    // whole rule is refused). PAC keeps IP literals and intranet names local
    // anyway, so dropping them here only avoids an invalid rule.
    // DNR rejects anything that is not a plain domain: IP literals, wildcards,
    // URLs and stray characters each invalidate the WHOLE rule (proven with
    // IPv6 - the update was refused and no block was installed at all). Dropping
    // them here can only cost an exemption, never the block itself.
    if (d.includes(":") || d.includes("*") || /^[\d.]+$/.test(d) || d.length > 253) continue;
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(d)) continue;
    out.add(d);
  }
  return [...out];
}

async function setBlock(block, bypass, compatList) {
  // Never let a rejected rule escape: an exception here aborts applyAll before
  // the proxy and the block are applied, which is the worst possible moment to
  // stop. A failure is logged and re-thrown only to the caller's catch, which
  // retries once with the minimal exemption set.
  //
  // Idempotence: applyAll calls setBlock several times per run and the probe
  // alarm calls applyAll every ~30 s, so the SAME block state was being written
  // to DNR repeatedly - each write is a rule update that re-evaluates in-flight
  // requests, which reads as constant reconfiguration. If the desired state
  // already holds, there is nothing to change.
  const want = !!block;
  if (appliedBlock !== null && appliedBlock === want) return true;
  try {
    if (block) {
      // Compat sites are only spared by the kill-switch when the user opted in.
      // Otherwise a dead tunnel must block them like everything else: an exemption
      // here means the page loads on the real connection while the tunnel is down.
      const allExcludedDomains = blockExemptDomains(bypass, compatList);
      // Remove any existing rule with our ID first; Chrome rejects duplicate IDs
      // in the same update. We do this atomically in a single call.
      await chrome.declarativeNetRequest.updateDynamicRules({
        addRules: [{
          id: DNR_BLOCK_ID,
          priority: 100000,
          action: { type: "block" },
          condition: {
            resourceTypes: DNR_RESOURCE_TYPES,
            excludedRequestDomains: allExcludedDomains.length ? allExcludedDomains : ["ir", "digikala.com"],
            excludedInitiatorDomains: [chrome.runtime.id]
          }
        },
        // A positive allow for the probe hosts, outranking the block, so the
        // recovery probes can never be caught by the very block they exist to
        // lift. blockExemptDomains can never add these: they are foreign hosts.
        {
          id: DNR_PROBE_ALLOW_ID,
          priority: 100001,
          action: { type: "allow" },
          condition: {
            resourceTypes: DNR_RESOURCE_TYPES,
            requestDomains: PROBE_DOMAINS
          }
        },
        // The PAC sends loopback/RFC1918/plain-host requests DIRECT; the block
        // must agree or a router admin page is sealed while the tunnel is down.
        ...localAllowRules()],
        // Only the block rule is ours to replace here. The header rule must
        // survive: nothing re-installs it on the probe-failure paths, so
        // removing it here left a page loading with the spoofed JS identity and
        // the machine's real Accept-Language until the next applyAll.
        removeRuleIds: [DNR_BLOCK_ID, DNR_PROBE_ALLOW_ID, ...localAllowRuleIds()]
      });
    } else {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [DNR_BLOCK_ID, DNR_PROBE_ALLOW_ID, ...localAllowRuleIds()]
      });
    }
    appliedBlock = want;
    return true;
  } catch (e) {
    console.error("[ASG] Kill-switch rule rejected:", e);
    if (block) {
      // Last resort: install the block with only the built-in Iranian set. A
      // missing user exemption is a minor annoyance; a missing block is a leak.
      try {
        await chrome.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: [DNR_BLOCK_ID, DNR_PROBE_ALLOW_ID, ...localAllowRuleIds()],
          addRules: [{
            id: DNR_BLOCK_ID,
            priority: 100000,
            action: { type: "block" },
            condition: {
              resourceTypes: DNR_RESOURCE_TYPES,
              excludedRequestDomains: headerExemptDomains(),
              excludedInitiatorDomains: [chrome.runtime.id]
            }
          }, {
            id: DNR_PROBE_ALLOW_ID,
            priority: 100001,
            action: { type: "allow" },
            condition: {
              resourceTypes: DNR_RESOURCE_TYPES,
              requestDomains: PROBE_DOMAINS
            }
          }, ...localAllowRules()]
        });
        appliedBlock = want;
        return true;
      } catch (e2) {
        console.error("[ASG] Kill-switch fallback also rejected:", e2);
      }
    }
    return false;
  }
}

// ================================================================
// APPLY ALL SETTINGS
// ================================================================

// The header rewrite has to exist before the first network round trip.
// applyAll probes the exit before it can know the target profile, and every
// request in that window would otherwise carry the machine's real
// Accept-Language - including a page the user opens during startup. So the
// rule is installed up-front with the best language already on hand, then
// corrected the moment the profile lands.
//
// "Best language on hand" is only ever one of three things, and each one is
// returned with its reason so the header can be traced back to a decision:
//
//   explicit  the user typed a language. Their choice, never the device's.
//   profile   the language of the country this extension last measured as the
//             exit. Derived from the network, not from the host system. This
//             is the value a running seal keeps across a re-measurement: a
//             user who switches VPN country sees the previous country's
//             language for the first probe round and nothing else, which is
//             exactly what a person who moves keeps doing.
//   bootstrap the generic header, used when nothing is known yet.
//
// The one thing that must never be returned is the host system's own locale,
// so a stored profile is trusted only when it was written by a measurement
// (spoofProfile.measured). Without that flag rt.spoofProfile can hold the
// manual fallback that effectiveProfile() builds out of the device's own
// settings - sealing with it would put the device locale on the wire, which
// is the single value the early seal exists to keep off it.
function preProfileSeal(settings, rt) {
  const explicit = settings && settings.spoof && settings.spoof.language;
  if (explicit) return { value: explicit, source: "explicit", cc: null };
  const cc = rt && rt.exitCountry ? String(rt.exitCountry).toUpperCase() : null;
  const geo = cc ? GEO_PROFILES[cc] : null;
  const sp = rt && rt.spoofProfile;
  if (sp && sp.measured === true && sp.acceptLanguage) {
    return { value: sp.acceptLanguage, source: "profile", cc };
  }
  // Derive the country header the SAME way the measured profile does
  // (geoAcceptLanguage), so the early seal and the post-measurement header are
  // byte-identical. Reading the static GEO_PROFILES.acceptLanguage here was what
  // made one exit alternate between two different Accept-Language strings.
  if (geo && geo.locale) return { value: geoAcceptLanguage(cc), source: "profile", cc };
  return { value: "en-US,en;q=0.9", source: "bootstrap", cc: null };
}

function preProfileAcceptLanguage(settings, rt) {
  return preProfileSeal(settings, rt).value;
}

// Install the pre-profile rule and append the decision to the seal trail.
// The trail is what lets an outside observer separate "the seal was still on
// the previous measured profile" from "the host locale leaked": every value
// that ever reached the wire before a profile existed is listed with its
// source and the country it came from. The array is mutated on `rt` so the
// caller's later runtime write persists it without an extra storage round
// trip. Identical consecutive seals are not duplicated.
function sealAcceptLanguage(settings, rt, enabled) {
  const seal = preProfileSeal(settings, rt);
  const hist = Array.isArray(rt.alSealHistory) ? rt.alSealHistory.slice(-7) : [];
  const last = hist[hist.length - 1];
  if (!last || last.value !== seal.value || last.source !== seal.source) {
    hist.push({ value: seal.value, source: seal.source, cc: seal.cc, at: Date.now() });
  }
  rt.alSealHistory = hist;
  return applyAcceptLanguage(seal.value, enabled);
}

// applyAll is the single writer of tunnel state, but several things can ask for
// it at the same moment: a probe result, a storage change, a switch flip, the
// alarm. Two overlapping runs would read the same runtime, then each write back
// its own view of it, so the later writer silently undoes the other - a probe
// that just failed can be overwritten by a stale "up" that read the runtime
// before the failure landed. Serialise them: calls keep the order they arrived
// in and never run two at once. A rejected run must not poison the queue, so the
// stored chain swallows the error while the caller still receives it.
//
// probeCycle is serialised through the SAME chain (see probeCycle). It used to
// run unsynchronised: the alarm, the PROBE_NOW message and a storage-change
// re-apply could all run it at once, each reading the same failCount and writing
// it back as +1 - so two real misses showed as one (delayed sealing) or two
// paths raced to the tolerance (premature sealing). One critical section fixes
// both. Inside it, probeCycle calls applyAllInner directly (not applyAll), so it
// never deadlocks waiting on the section it already holds.
let applyAllChain = Promise.resolve();
function withStateLock(fn) {
  const result = applyAllChain.then(fn, fn);
  applyAllChain = result.then(() => {}, () => {});
  return result;
}
// One write path for chrome.proxy. Every decision that needs a new route bumps
// the generation, so a stale probe/apply result can never overwrite the route
// or announce success for a connection the user already replaced.
let routeGeneration = 0;
let activeProxyRouteKey = null;
let interactiveApplyChain = Promise.resolve();
const activeProbeAborts = new Set();
function abortActiveProbes() {
  for (const c of activeProbeAborts) { try { c.abort(); } catch (e) {} }
  activeProbeAborts.clear();
}
function nextRouteGeneration() { routeGeneration++; abortActiveProbes(); return routeGeneration; }
async function applyChromeProxy(value) {
  try {
    await chrome.proxy.settings.set({ value, scope: "regular" });
    if (value && value.mode === "pac_script" && value.pacScript) {
      appliedProxyMode = "pac_script";
      appliedPacData = value.pacScript.data || null;
    } else {
      appliedProxyMode = (value && value.mode) || "system";
      appliedPacData = null;
    }
    persistAppliedProxy();
    return { ok: true };
  } catch (e) {
    const level = await proxyControlLevel();
    if (level === "controlled_by_other_extensions") return { ok: false, ownedByOther: true, error: "controlled_by_other_extensions" };
    return { ok: false, error: String(e && e.message ? e.message : e) };
  }
}
async function verifyAppliedProxy() {
  try {
    if (!chrome.proxy?.settings?.get) return null;
    const cur = await chrome.proxy.settings.get({ incognito: false });
    const value = cur && cur.value || {};
    return {
      mode: value.mode || null,
      data: value.pacScript && value.pacScript.data || null,
      levelOfControl: cur && cur.levelOfControl || null
    };
  } catch (e) { return null; }
}
function applyAll(settings, trigger = "init", probeMeasuredExit = null, rtPatch = null, skipInteractiveProbe = false) {
  const callGen = routeGeneration;
  return withStateLock(() => applyAllInner(settings, trigger, probeMeasuredExit, rtPatch, skipInteractiveProbe, callGen));
}

// Save and immediately install the selected route without waiting on a network
// probe. A generation-stamped background verification updates runtime/UI once
// the new exit answers; stale results from an earlier route are discarded.
async function commitSettingsAndApply(settings, trigger) {
  const routeKey = routeKeyFor(settings);
  const gen = nextRouteGeneration();
  activeProxyRouteKey = routeKey;
  await saveSettingsInternal(settings);
  // Install the new route on an interactive lane that never waits behind an
  // old network probe. The probe lane checks routeGeneration before every
  // runtime/block write, so its stale tail is a no-op.
  const runInteractive = () => applyAllInner(settings, trigger, null, {
    routePending: true,
    routeGeneration: gen,
    selectedRouteKey: routeKey
  }, true, gen);
  interactiveApplyChain = interactiveApplyChain.then(runInteractive, runInteractive);
  const immediate = await interactiveApplyChain;
  // Verify Chrome actually accepted the selected route before starting the
  // remote probe; if another extension owns the proxy, report it honestly.
  const appliedCheck = await verifyAppliedProxy();
  if (appliedCheck && appliedCheck.levelOfControl === "controlled_by_other_extensions") {
    await chrome.storage.local.set({ [RUNTIME_KEY]: { ...(await getRuntime()), tunnelState: "warmup", lastProbeError: "controlled_by_other_extensions", routePending: false } });
  }
  // Start verification immediately after PAC is installed. Do not await here:
  // the UI gets a prompt "saved/applied" acknowledgement and a second update on
  // confirmation or failure.
  (async () => {
    try {
      await probeCycle();
    } catch (e) {}
  })();
  return immediate;
}

async function applyAllInner(settings, trigger = "init", probeMeasuredExit = null, rtPatch = null, skipInteractiveProbe = false, expectedGen = null) {
  let applyGen = expectedGen == null ? routeGeneration : expectedGen;
  // Make sure the PAC/proxy-mode shadow has been hydrated from session storage
  // before the first proxy decision of this worker wake (see appliedStateReady),
  // and that a pre-eviction exit measurement is available to the cached-healthy
  // fast path (otherwise every MV3 wake re-probes and may warm-up-block).
  try { await appliedStateReady; } catch (e) {}
  try { await hydrateExitCache(); } catch (e) {}
  if (applyGen !== routeGeneration) return await getRuntime();
  // If settings not passed (test harness), fetch from storage
  if (!settings) {
    settings = await getSettings();
  }
  const rt = await getRuntime();
  // The popup's TUNNEL switch is a real hard pause, not decoration: with it
  // off the extension must not fake an identity over an untunnelled
  // connection, because that contradiction (real IP + foreign locale) is
  // worse than no spoof at all. Master enable still wins as the outer switch.
  const enabled = settings.enabled !== false && settings.tunnel?.enabled !== false;
  const vpnAutoAdapt = settings.vpnAutoAdapt !== false;
  const tunnel = settings.tunnel || {};
  const adv = settings.advanced || {};
  // Zero-leak mode makes the kill-switch non-optional: it exists to stop a
  // leak, so it must also apply when the seal is armed from this side.
  const killSwitch = tunnel.killSwitch !== false || adv.zeroLeakMode === true;
  let proxy = settings.proxy || {};
  const tunnelMode = tunnel.mode || "system";

  // Port selection is owned by the user's saved configuration (and the
  // explicit scanner action). Never replace it with another listener during
  // apply, and never silently downgrade an HTTPS proxy request to HTTP.
  if (enabled && tunnelMode === "proxy" && proxy && String(proxy.scheme || "").toLowerCase() === "https") {
    const h = String(proxy.host || "").trim().toLowerCase();
    if (h === "127.0.0.1" || h === "localhost" || h === "::1") {
      // A plaintext local listener rejects TLS-to-proxy. Keep the user's scheme
      // and let verification report a clear error instead of rewriting config.
      proxy = { ...proxy, scheme: "https" };
      settings = { ...settings, proxy };
    }
  }

  // Seal the language header before anything else can send a request; the
  // measured profile re-applies the exact value further down (see
  // preProfileSeal for why this cannot wait).
  await sealAcceptLanguage(settings, rt, enabled);

  // VPN Detection & Adaptation - PRIORITIZE SYSTEM VPN OVER USER PROXY
  let vpnDetected = false;
  let vpnAdapterActive = false;
  let vpnInterface = null;
  let vpnExitCountry = null;
  let measuredExit = null;
  // How the tunnel was recognised: "interface" (an adapter name matched) or
  // "exit-ip" (no adapter was visible, but the traffic already leaves from a
  // foreign address). Windows hides the second case completely - v2rayN and
  // Shadowsocks in system-proxy mode install no adapter at all - so the popup
  // can now say *how* a VPN was detected instead of claiming there is none.
  let vpnMethod = null;
  // True when the exit above was measured by a live probe in this call (or came
  // straight out of a probe-success cycle). Only then may it decide that the
  // tunnel is up: a cached exit describes the past, and the tunnel could have
  // died since.
  let exitFresh = false;
  // True only when this run actually measured the exit on the CURRENT route.
  // A cached value reused from an older route must never be stamped as fresh.
  let exitMeasuredNow = false;
  let latencyPatch = null;

  // The probe cycle already measured the exit; reusing it avoids a second
  // network round trip on every alarm tick. A reused measurement is live by
  // definition, whichever probe produced it.
  const reusedExit = probeMeasuredExit ? probeMeasuredExit : null;
  // ── MODE SWITCH FAST PATH ─────────────────────────────────────────────
  // Switching between system/proxy mode (or changing the proxy port) changes
  // the route key, so cachedExitIsHealthy() is false and the slow 7-provider
  // probe (6 s timeout) would run inside the interaction itself. Measure with
  // the lean probe once, BEFORE the route decision, so the rest of apply sees
  // a fresh exit and the popup gets an immediate answer.
  let quickModeExit = null;
  const isModeChangeTrigger = trigger === "patch" || trigger === "set-config" ||
    trigger === "storage-change" || trigger === "manual-apply";
  const routeChangedNow = !rt.exitRouteKey || rt.exitRouteKey !== routeKeyFor(settings);
  const routeKeyNow = routeKeyFor(settings);
  if (enabled && isModeChangeTrigger && routeChangedNow && !skipInteractiveProbe) {
    nextRouteGeneration();
    applyGen = routeGeneration;
    activeProxyRouteKey = routeKeyNow;
  }
  const interactiveFastApply = skipInteractiveProbe === true;
  if (enabled && isModeChangeTrigger && routeChangedNow && !reusedExit && !interactiveFastApply) {
    // Install the NEW route before measuring: a system -> proxy switch must
    // probe through the Residential PAC, not through the old OS route. This is
    // what makes both the exit spec and the mode switch correct on the first
    // pass, and keeps the probe lean (fast providers only, short deadline).
    try {
      const wantPac = tunnelMode === "proxy" && proxyConfigValid(proxy);
      if (wantPac) {
        const earlyPac = buildPacScript(proxy, settings.bypass || [], compatSitesFor(settings.spoof));
        if (appliedProxyMode !== "pac_script" || appliedPacData !== earlyPac) {
          await applyChromeProxy({ mode: "pac_script", pacScript: { data: earlyPac, mandatory: true } });
        }
      } else if (appliedProxyMode !== "system") {
        await applyChromeProxy({ mode: "system" });
      }
    } catch (e) {}
    try {
      const t0 = Date.now();
      const quick = await probeExitEndpoints(MODE_SWITCH_PROBE_TIMEOUT_MS, { lean: true, fast: true });
      if (quick && quick.countryCode) {
        quickModeExit = quick;
        probeMeasuredExit = quick;
        measuredExit = quick;
        exitFresh = quick.countryCode !== "IR";
        exitMeasuredNow = true;
        lastKnownVPNExit = quick;
        lastKnownVPNExitAt = Date.now();
        persistExitCache();
        if (exitFresh && tunnelMode === "system") {
          vpnDetected = true;
          vpnMethod = "exit-ip";
          vpnExitCountry = quick.countryCode;
          vpnAdapterActive = true;
        }
        if (latencyPatch == null) latencyPatch = Date.now() - t0;
      }
    } catch (e) {}
  }
  const effectiveReused = reusedExit || quickModeExit;
  if (effectiveReused) {
    if (reusedExit) {
      measuredExit = reusedExit;
      exitFresh = true;
      exitMeasuredNow = true;
    }
    // A successful probe does not undo interface evidence from the previous
    // cycle. Clearing it here made the "VPN" check warn on every tick and
    // dropped a system tunnel back to warmup (and therefore back under the
    // kill-switch block) even though the probe had just succeeded.
    vpnDetected = rt.vpnDetected === true;
    vpnAdapterActive = rt.vpnAdapterActive === true;
    vpnInterface = rt.vpnInterface || null;
    vpnMethod = rt.vpnMethod || null;
    vpnExitCountry = effectiveReused.countryCode || rt.vpnExitCountry || null;
    // Linux fix: `chrome.system.network.getNetworkInterfaces` is not usable by
    // an ordinary MV3 extension on Linux/Windows (the system.network permission
    // is allowlisted to platform apps), so the interface scan can NEVER see a
    // TUN there and vpnDetected would stay false forever. But a live probe that
    // just measured a FOREIGN exit while the browser is on the OS route is
    // itself proof a system tunnel is carrying the traffic - the same fact the
    // "exit-ip" method names. Record it so the popup banner and the VPN check
    // reflect reality.
    if (enabled && tunnelMode === "system" &&
        effectiveReused.countryCode && effectiveReused.countryCode !== "IR") {
      vpnDetected = true;
      if (!vpnMethod || vpnMethod === "interface-unverified") {
        vpnMethod = vpnInterface ? "interface" : "exit-ip";
      }
      vpnExitCountry = effectiveReused.countryCode;
      // In system mode the OS owns the route, so a live foreign exit measured on
      // that route means the OS tunnel IS carrying traffic: mark it active so the
      // block stays lifted and the popup/checks agree for this whole cycle. This
      // never changes routing (system mode is already mode:"system"); it only
      // stops the tunnel being reported as merely "detected" between cycles.
      vpnAdapterActive = true;
    }
  } else if (enabled && vpnAutoAdapt && tunnelMode === "system") {
    // System VPN mode: detect and use system VPN interface
    // A live tunnel outranks the configured proxy. Only the triggers that
    // must see the current network force a fresh scan; everything else uses
    // the 60 s cache so opening the popup or flipping a switch stays instant.
    const isModeSwitch = trigger === "patch" || trigger === "set-config" || trigger === "storage-change";
    const vpnInfo = await detectSystemVPN(VPN_FRESH_TRIGGERS.has(trigger));
    if (vpnInfo.detected) {
      vpnMethod = "interface";
      const useLiveProbe = VPN_FRESH_TRIGGERS.has(trigger);
      const rawCached = useLiveProbe ? null : recentExit(EXIT_CACHE_TTL_MS);
      // Only a cache entry that passes cachedExitIsHealthy (same route key,
      // fresh timestamp, zero failures) may stand in for a live probe. Using a
      // stale/poisoned cache here stamped measuredExit with source proxy-probe
      // even in system mode and then treated the tunnel as interface-unverified,
      // arming the kill-switch over a healthy Arman tunnel.
      const cached = rawCached && cachedExitIsHealthy(rt, rawCached, settings) ? rawCached : null;
      const exitInfo = cached || (isModeSwitch
        ? await probeExitEndpoints(MODE_SWITCH_PROBE_TIMEOUT_MS, { lean: true })
        : await probeVPNExitCountry(false));
      exitFresh = cached ? true : !!(exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR");
      exitMeasuredNow = !cached && !!exitInfo;
      if (exitInfo && exitInfo.countryCode === "IR") {
        // Interface may be up, but the traffic still leaves from Iran. Do not
        // fall through to the proxy either - that would just relabel a leak.
        console.warn("[ASG] Tunnel interface up but exit is Iran - not tunnelled");
        vpnDetected = true;
        vpnInterface = vpnInfo.primaryInterface?.name || "unknown";
        vpnMethod = "interface-leak";
      } else if (exitInfo && exitInfo.countryCode && exitFresh) {
        vpnDetected = true;
        vpnAdapterActive = true;
        vpnInterface = vpnInfo.primaryInterface?.name || "unknown";
        vpnExitCountry = exitInfo.countryCode;
        measuredExit = { ...exitInfo, source: "vpn-probe" };
      } else {
        // An adapter whose name looks like a tunnel is only a HINT. If the exit
        // probe failed or only produced a stale/unknown answer, claiming the
        // tunnel is "up" removes the kill-switch on faith: a disconnected
        // WireGuard/Clash adapter then leaks every request with the real IP
        // while the popup says "adapted". Keep it detected but unverified, let
        // the warm-up/down branch keep the block armed, and retry next cycle.
        console.warn("[ASG] Tunnel adapter found but exit is unverified - staying fail-closed");
        vpnDetected = true;
        vpnInterface = vpnInfo.primaryInterface?.name || "unknown";
        vpnMethod = "interface-unverified";
      }
    } else {
      // No adapter is visible. Ask Chrome who governs the proxy setting before
      // concluding there is no route: another extension holding it is route
      // evidence (see detectSystemProxyControl). A plain OS proxy is not
      // reported by this API and stays the exit-IP probe's job.
      const sysProxy = await detectSystemProxyControl();
      if (sysProxy.controlledByOther) {
        vpnDetected = true;
        vpnMethod = "system-proxy-extension";
      }
    }
  }

  // No tunnel of its own: measure the exit through whatever is configured.
  let realIp = rt.realIp || null;
  let realIpLeak = false;
  if (!vpnAdapterActive && enabled && !measuredExit) {
    // Flipping a switch or saving options must not wait on the network; the
    // probe alarm keeps the cached exit current anyway. A cached exit that
    // does not match the current route / has stale failures must be replaced
    // by a live probe rather than treated as an unverified adapter.
    const rawCached = VPN_FRESH_TRIGGERS.has(trigger) ? null : recentExit(EXIT_CACHE_TTL_MS);
    const cached = rawCached && cachedExitIsHealthy(rt, rawCached, settings) ? rawCached : null;
    // Mode/settings patches are interactive: use the lean probe (fast rich
    // providers only, short deadline) so switching system <-> proxy answers in
    // a few hundred ms instead of waiting on the full 7-provider 6 s probe.
    // Startup/failure paths still use the full provider set.
    const isInteractiveChange = trigger === "patch" || trigger === "set-config" ||
      trigger === "storage-change" || trigger === "manual-apply";
    const exitInfo = cached || (interactiveFastApply ? null : (isInteractiveChange
      ? await probeExitEndpoints(MODE_SWITCH_PROBE_TIMEOUT_MS, { lean: true, fast: routeChangedNow })
      : await probeExitEndpoints()));
    exitFresh = cached ? true : !!(exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR");
    exitMeasuredNow = !cached && !!exitInfo;
    if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
      measuredExit = { ...exitInfo, source: proxyIsRoute(settings, rt) ? "proxy-probe" : "direct-probe" };
      if (tunnelMode === "system" && !proxyIsRoute(settings, rt)) {
        // A foreign exit measured while the browser is on the OS route (no PAC
        // installed) is proof a system-level tunnel is carrying the traffic -
        // an adapter (TUN), an OS system-proxy, or another extension. This is
        // the honest "exit-ip" method, and it is the ONLY reliable detector on
        // Linux/Windows where the interface scan cannot see the TUN. It never
        // implies we should install the extension's own PAC: the OS route is
        // already working, so layering a proxy on top would break it.
        vpnDetected = true;
        vpnMethod = "exit-ip";
        vpnExitCountry = exitInfo.countryCode;
        // A working OS route is exactly what the kill-switch waits for: mark the
        // adapter "active" so the block stays lifted for the whole cycle. This
        // is safe because measuredExit is a live, non-Iranian measurement.
        if (!vpnAdapterActive) vpnAdapterActive = true;
      }
    } else if (exitInfo && exitInfo.countryCode === "IR") {
      realIp = exitInfo.ip || realIp;
      realIpLeak = true;
    }
  }

  // Build effective spoof profile (salted by the install id so the GPU/hardware
  // tuple is unique per install, not shared by every user of a country).
  const profile = effectiveProfile(settings, measuredExit, await getInstallId());

  // Determine tunnel state
  let tunnelState = "off";
  if (!enabled) {
    tunnelState = "off";
  } else if (vpnAdapterActive) {
    tunnelState = "up";
  } else if (measuredExit && exitFresh && measuredExit.countryCode && measuredExit.countryCode !== "IR") {
    // A live, non-Iranian exit is a running tunnel whatever the trigger was.
    // The old code only trusted the "probe-success" trigger, so the first apply
    // after startup stayed in "warmup" and kept the kill-switch block armed for
    // a whole probe interval even though the exit had just been measured
    // successfully - the browser was fully blocked on a healthy tunnel, which is
    // exactly what "sites suddenly error right after enabling" looked like.
    tunnelState = "up";
  } else if (vpnDetected) {
    // An adapter was seen but its exit was not confirmed (or it resolved to
    // Iran). That is a "connecting/blocked" state, never "up".
    tunnelState = "warmup";
  } else if (proxyConfigValid(proxy)) {
    tunnelState = "warmup"; // Will be updated by probe cycle
  } else {
    tunnelState = "cfg";
  }

  // A failed / timed-out verification on a newly selected route is not stale
  // evidence for the OLD route. Clear the previous exit identity and route key
  // so the UI cannot display "UP + old country" while the new port is broken.
  if (enabled && tunnelMode === "proxy" && routeChangedNow && !measuredExit) {
    tunnelState = "warmup";
    measuredExit = null;
    exitFresh = false;
    exitMeasuredNow = false;
    realIpLeak = false;
  }
  // A proxy-mode save must never inherit "up" or the old exit from another
  // route. Only a live measurement of the CURRENT route may lift warm-up.
  if (enabled && tunnelMode === "proxy" && (routeChangedNow || rt.routePending === true)) {
    if (!measuredExit || !exitMeasuredNow || !exitFresh) {
      tunnelState = "warmup";
      measuredExit = null;
      exitFresh = false;
      exitMeasuredNow = false;
      vpnAdapterActive = false;
      realIpLeak = false;
    }
  }

  if (applyGen !== routeGeneration) return await getRuntime();
  // FAIL-CLOSED kill-switch, decided ONCE. The old code armed the block here
  // unconditionally and then disarmed it further down whenever the tunnel was
  // "up": two declarativeNetRequest writes per applyAll run (every ~30 s). The
  // idempotence guard cannot suppress either write because each one *changes*
  // the state, and between the arm and the disarm sit several awaited
  // reconfigurations (proxy, WebRTC, geolocation, header rules). That window is
  // a real ~sub-second blanket block of every non-exempt request on a healthy
  // tunnel - exactly the "it keeps dropping and blocking for no reason"
  // signature. The final desired state depends only on tunnelState (already
  // computed above) and whether there is an intended tunnel to protect, so
  // compute it here and write it once. It is still written BEFORE the
  // proxy/probes, preserving the fail-closed ordering. A PAC failure path below
  // re-arms explicitly if it flips us to "cfg" (see the !proxyApplied guard).
  //
  // hasTunnelToProtect uses tunnelIntent (NOT proxyConfigValid) so the default
  // proxy - which is shape-valid for every user but listens on nothing - can no
  // longer seal a browser that has no VPN at all.
  const hasTunnelToProtect = tunnelIntent(settings, rt);
  const blockDesired = killSwitch && enabled && hasTunnelToProtect &&
    (tunnelState === "warmup" || tunnelState === "down" || tunnelState === "cfg");
  await setBlock(blockDesired, settings.bypass, compatSitesFor(settings.spoof));

  if (applyGen !== routeGeneration) return await getRuntime();
  let proxyApplied = false;
  if (enabled && hasTunnelToProtect) {
    // A live system tunnel already carries every connection. Layering the
    // extension's proxy on top would route a tunnelled connection through a
    // second hop - slower, and it defeats the exit the profile is built for.
    // The route is decided by desiredRouteKind (sticky), never by a single
    // transient probe: that is what stops the pac_script <-> system flapping.
    const effectiveProxy = proxyIsRoute(settings, rt) ? proxy : null;

    if (effectiveProxy) {
      const pac = buildPacScript(effectiveProxy, settings.bypass || [], compatSitesFor(settings.spoof));
      try {
        // mandatory: true is what makes this fail-closed. A PAC script that
        // fails to evaluate (or a config Chrome rejects) otherwise makes the
        // network stack silently fall back to DIRECT for every request - a
        // complete real-IP leak while the popup still says "protected". With
        // this flag the fallback is refused and proxy.onProxyError fires, which
        // sealNow() turns into an immediate kill-switch block.
        //
        // Re-install only when the PAC or the mode actually changed. This runs
        // every probe cycle (~30 s); rewriting an identical PAC reconfigures the
        // proxy while requests are in flight, which looks like the connection
        // dropping and recovering for no reason.
        if (appliedProxyMode !== "pac_script" || appliedPacData !== pac) {
          const applied = await applyChromeProxy({ mode: "pac_script", pacScript: { data: pac, mandatory: true } });
          if (!applied.ok) throw new Error(applied.error || "proxy apply failed");
        }
        proxyApplied = true;
      } catch (e) {
        console.error("[ASG] Proxy set failed:", e);
        // Chrome refuses a set() while another extension owns chrome.proxy. That
        // is not a failure of OUR route - it is proof that some other proxy/VPN
        // owns the connection. Surrender to it (mode:"system" already reflects
        // it) and keep the tunnel "up" instead of throwing: the old code set
        // tunnelState="cfg" here, which armed the kill-switch permanently on a
        // browser whose only sin was having a second proxy extension installed.
        const level = await proxyControlLevel();
        if (level === "controlled_by_other_extensions") {
          console.warn("[ASG] Another extension controls the proxy - surrendering to it");
          appliedProxyMode = "system";
          appliedPacData = null;
          proxyApplied = true;
          tunnelState = "up";
        } else {
          // Keep tunnelState as cfg; do NOT clear the early block - fail-closed
          tunnelState = "cfg";
        }
      }
    } else {
      // No extension proxy is in charge: the system network layer is carrying
      // the traffic (a TUN adapter, or the OS proxy that makes system VPN work).
      // "system" is the only correct mode here. Setting "direct" overrides the
      // OS proxy for this browser profile, which silently turns a working
      // v2rayN/Clash system-proxy setup into a direct connection with the Real
      // IP while the UI still says protected. "system" means "whatever the OS
      // says", so a TUN route and an OS proxy both keep working.
      try {
        // Reconcile with the route Chrome is ACTUALLY using, not only our own
        // shadow: another extension (e.g. ZoneBlade) may have installed a
        // broken mandatory PAC while our shadow still said "system", which
        // hijacks every foreign request away from the OS tunnel (Arman TUN)
        // and makes muse.ai unreachable. Re-assert mode:"system" so the OS
        // route wins; the other extension sees controlled_by_other_extensions
        // and stands down.
        let needSystem = appliedProxyMode !== "system";
        if (!needSystem && chrome.proxy?.settings?.get) {
          try {
            const cur = await chrome.proxy.settings.get({ incognito: false });
            const curMode = cur && cur.value && cur.value.mode;
            const curLevel = cur && cur.levelOfControl;
            if (curMode !== "system" || curLevel === "controlled_by_other_extensions") {
              needSystem = true;
            }
          } catch (e) {}
        }
        if (needSystem) {
          const applied = await applyChromeProxy({ mode: "system" });
          if (!applied.ok) throw new Error(applied.error || "system apply failed");
        }
        proxyApplied = true;
      } catch (e) {
        console.error("[ASG] Proxy system mode failed:", e);
        // Another extension owning the setting is the one benign cause: it is
        // already carrying traffic, so there is nothing to seal.
        const level = await proxyControlLevel();
        if (level === "controlled_by_other_extensions") {
          proxyApplied = true;
          tunnelState = "up";
        } else {
          tunnelState = "cfg";
        }
      }
    }
  } else {
    try {
      // Disabled or paused: hand control back to the OS instead of pinning the
      // browser to DIRECT and breaking a system proxy the user relies on.
      if (appliedProxyMode !== "system") {
        await applyChromeProxy({ mode: "system" });
      }
      proxyApplied = true;
    } catch (e) {
      console.error("[ASG] Proxy system mode failed:", e);
    }
  }

  // If proxy setup failed and killSwitch is active, ensure block stays on
  // (fail-closed: no tunnel = block traffic)
  if (!proxyApplied && killSwitch && enabled && hasTunnelToProtect) {
    await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
  }
  // Apply WebRTC policy. Blocking non-proxied UDP is the only policy that
  // prevents the STUN path from revealing the real address, so the hardening
  // switch overrides a weaker choice instead of sitting in storage unused.
  const w = settings.webrtc || {};
  const policy = adv.blockNonProxiedUDP === false
    ? (WEBRTC_POLICIES.includes(w.policy) ? w.policy : "disable_non_proxied_udp")
    : "disable_non_proxied_udp";
  try {
    if (enabled) {
      await chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: policy, scope: "regular" });
    } else {
      await chrome.privacy.network.webRTCIPHandlingPolicy.clear({ scope: "regular" });
    }
  } catch (e) {
    console.error("[ASG] WebRTC policy failed:", e);
  }

  // Apply geolocation policy - use privacy API if available
  try {
    await chrome.privacy.network.geolocationEnabled.set({ value: profile.geolocation !== "block", scope: "regular" });
  } catch (e) {
    console.debug("[ASG] Geolocation privacy API not available, skipping:", e.message);
  }

  // Kill-switch: the single authoritative write happened above (blockDesired).
  // Here we only CORRECT it if the proxy apply just changed tunnelState to
  // "cfg" (a rejected PAC / a refused config) - at that moment the browser is
  // not using the proxy the user configured, so clearing the block would drop
  // straight to DIRECT with the real IP, the exact fail-open the mandatory PAC
  // is meant to prevent. In the normal case this recomputes the same value and
  // setBlock is a no-op, so no rule is rewritten. "cfg" is safe to block on
  // because the branch still requires an INTENDED tunnel (tunnelIntent) to
  // protect - never the bare, shape-valid default proxy.
  const isWarmupOrDown = tunnelState === "warmup" || tunnelState === "down" || tunnelState === "cfg";
  const blockFinal = killSwitch && enabled && isWarmupOrDown && hasTunnelToProtect;
  if (blockFinal !== blockDesired) {
    await setBlock(blockFinal, settings.bypass, compatSitesFor(settings.spoof));
  }

  // Apply Accept-Language header after kill-switch
  await applyAcceptLanguage(profile.acceptLanguage, enabled);
  // Align the on-the-wire User-Agent with the JS value the page sees. The page
  // world rewrites navigator.userAgent to the profile's platform family; if the
  // header keeps the host browser's family (e.g. Linux while the profile claims
  // Windows), every server sees the two views disagree.
  await applyUserAgentHeader(profile, enabled);

  // Update runtime - compute checks before creating newRt to avoid circular reference
  const rtForChecks = { ...rt, tunnelState, vpnDetected, vpnAdapterActive, vpnMethod };
  const checks = buildChecks(settings, profile, measuredExit, vpnDetected, vpnAdapterActive, rtForChecks);
  if (measuredExit && realIp && measuredExit.ip === realIp) realIpLeak = true;
  // Which identity should the popup show? With a measurement, exactly the
  // profile the pages and the header received. Without one, keep the last
  // measured values (a disabled interlude must not relabel the exit "UTC"),
  // unless the user is running an explicit manual profile.
  const autoProfile = settings.spoof?.autoProfile !== false;
  const shownTimezone = measuredExit ? profile.timezone
    : (autoProfile && rt.exitTimezone ? rt.exitTimezone : profile.timezone);
  const shownLanguage = measuredExit ? profile.language
    : (autoProfile && rt.exitLanguage ? rt.exitLanguage : profile.language);
  // Preserve last known exit data when disabled or no new measurement
  if (applyGen !== routeGeneration) return await getRuntime();
  const newRt = {
    ...rt,
    // Measurements carried by the caller (latency, fail count) are applied
    // here: applyAll deliberately re-reads runtime to avoid stale writes, so
    // mutating the local `rt` in probeCycle used to be silently discarded.
    ...(rtPatch || {}),
    // A fresh healthy foreign exit proves the route is working again; stale
    // failCount from an earlier broken proxy-config state must not keep
    // cachedExitIsHealthy() false and the kill-switch armed forever.
    ...((measuredExit && exitFresh && measuredExit.countryCode && measuredExit.countryCode !== "IR")
      ? { failCount: 0, lastProbeError: null }
      : {}),
    tunnelState,
    exitIp: measuredExit?.ip || (enabled && tunnelMode === "proxy" && routeChangedNow ? null : rt.exitIp),
    exitCountry: measuredExit?.countryCode || (enabled && tunnelMode === "proxy" && routeChangedNow ? null : rt.exitCountry),
    exitCity: measuredExit?.city || (enabled && tunnelMode === "proxy" && routeChangedNow ? null : rt.exitCity),
    // The clock and the language shown in the popup must be the identity the
    // pages and the wire header actually receive, not a different stored
    // value that happens to describe an older measurement.
    exitTimezone: shownTimezone,
    exitLanguage: shownLanguage,
    exitLat: measuredExit?.lat || rt.exitLat,
    exitLng: measuredExit?.lng || rt.exitLng,
    exitIsp: measuredExit?.isp || rt.exitIsp,
    ...(latencyPatch != null ? { latencyMs: latencyPatch } : {}),
    // The identity the page is actually being served. Stored so the popup, the
    // audit harness and the user can compare "what the extension claims" with
    // "what the page sees" without trusting either side's word for it.
    spoofProfile: {
      timezone: profile.timezone,
      language: profile.language,
      acceptLanguage: profile.acceptLanguage,
      // Provenance matters as much as the value: only a profile that came out
      // of a live exit measurement may ever be reused to seal a later probe
      // (see preProfileSeal). A fallback profile built from the device's own
      // settings must never be treated as a spoofed identity.
      measured: !!measuredExit,
      geoLat: profile.geoLat ?? null,
      geoLng: profile.geoLng ?? null,
      platform: profile.platform,
      hardwareConcurrency: profile.hardwareConcurrency,
      deviceMemory: profile.deviceMemory,
      screenWidth: profile.screenWidth,
      screenHeight: profile.screenHeight,
      colorDepth: profile.colorDepth,
      webglVendor: profile.webglVendor,
      webglRenderer: profile.webglRenderer,
      canvasNoise: profile.canvasNoise,
      webglSpoof: profile.webglSpoof,
      audioNoise: profile.audioNoise
    },
    checks,
    // The DNR block state actually installed (see setBlock). The popup's seal
    // tag reads this instead of guessing from tunnelState, so a sealed browser
    // is always labelled and a transient failure that kept the tunnel "up" does
    // not hide a block that is really armed.
    blockArmed: appliedBlock === true,
    // Persist the full measurement (with the exit's own city/timezone), not just
    // the country: the popup's status path rebuilds the site config from here,
    // and a country alone would fall back to the capital's zone and contradict
    // the exit the profile was actually built from.
    measuredExit: measuredExit || rt.measuredExit || null,
    // Route whose measurement the exit fields above describe. Guards the
    // cached-healthy fast path against a changed proxy port/mode.
    exitRouteKey: measuredExit && exitMeasuredNow ? routeKeyNow : (enabled && tunnelMode === "proxy" ? null : (rt.exitRouteKey || null)),
    selectedRouteKey: routeKeyNow,
    appliedProxyMode: appliedProxyMode || null,
    routeVerifiedAt: measuredExit && exitMeasuredNow ? Date.now() : (enabled && tunnelMode === "proxy" && routeChangedNow ? null : (rt.routeVerifiedAt || null)),
    routeGeneration,
    routePending: !!(rt.routePending === true && enabled && tunnelMode === "proxy" && !measuredExit),
    routeAppliedAt: (routeChangedNow || rt.routePending) ? Date.now() : (rt.routeAppliedAt || null),
    lastProbeError: measuredExit && exitFresh && measuredExit.countryCode !== "IR" ? null : (enabled && tunnelMode === "proxy" && (routeChangedNow || rt.routePending) ? (rt.lastProbeError || "unverified") : rt.lastProbeError),
    vpnDetected,
    vpnAdapterActive,
    vpnInterface,
    vpnMethod,
    vpnExitCountry,
    alSealHistory: Array.isArray(rt.alSealHistory) ? rt.alSealHistory : [],
    profileMatched: measuredExit ? profileConsistent(settings, profile, measuredExit) : null,
    lastProbe: Date.now(),
    realIp: realIp || rt.realIp || null,
    // The popup's leak banner reads this flag; it was never written, so a
    // not-tunnelled exit stayed invisible in the UI even while the kill-switch
    // was sealing the browser.
    realIpLeak: enabled ? realIpLeak : false
  };
  await setRuntime(newRt);

  // Notify popup FIRST: chrome.storage.local.set already wakes the popup, but
  // the explicit message lets an open popup repaint immediately, before the
  // per-tab spoof broadcast loop (which can await many frames) finishes.
  try {
    chrome.runtime.sendMessage({ type: "RUNTIME_UPDATED", runtime: newRt }).catch(() => {});
    chrome.runtime.sendMessage({ type: "VPN_STATUS", ...newRt }).catch(() => {});
  } catch (e) {}

  // Broadcast spoof config to all content scripts (MAIN world via executeScript).
  // Only inject frames for documents not yet configured (the common case is a
  // no-op); run it after notifying the UI and never let it delay the return.
  try { broadcastSpoofConfig(profile, settings, measuredExit); } catch (e) {}

  return newRt;
}

// ================================================================
// BROADCAST SPOOF CONFIG TO CONTENT SCRIPTS (executeScript)
// ================================================================

// Track injected document IDs in session storage to avoid duplicate injection
// and survive page reloads. Key format: "asg-injected-docs:{tabId}"
async function getInjectedDocuments(tabId) {
  try {
    const data = await chrome.storage.session.get(`asg-injected-docs:${tabId}`);
    return data[`asg-injected-docs:${tabId}`] || [];
  } catch (e) {
    return [];
  }
}

async function markDocumentInjected(tabId, documentId) {
  try {
    const docs = await getInjectedDocuments(tabId);
    if (!docs.includes(documentId)) {
      docs.push(documentId);
      await chrome.storage.session.set({ [`asg-injected-docs:${tabId}`]: docs });
    }
  } catch (e) {
    console.debug("[ASG] Failed to mark document injected:", e);
  }
}

// The ledger is keyed by tab id, so a closed tab would otherwise leave its
// document ids in session storage for the rest of the browser session. That is
// unbounded growth with no way back except a restart, so a closed tab drops its
// key. Losing it at worst re-injects a frame that is already gone.
if (chrome.tabs && chrome.tabs.onRemoved &&
    typeof chrome.tabs.onRemoved.addListener === "function") {
  chrome.tabs.onRemoved.addListener((tabId) => {
    try {
      const p = chrome.storage.session.remove(`asg-injected-docs:${tabId}`);
      if (p && typeof p.catch === "function") p.catch(() => {});
    } catch (e) {}
  });
}

async function broadcastSpoofConfig(profile, settings, measuredExit) {
  const enabled = settings.enabled !== false;

  try {
    // Query active HTTP(S) tabs with their frames to inject per-frame
    const tabs = await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] });
    // Fetch the runtime and install id ONCE per broadcast, not per frame; the
    // old per-frame getRuntime()/storage.session round trips made a single
    // apply take seconds on browsers with many tabs/frames.
    let rt = null, installId = null;
    try { rt = await getRuntime(); } catch (e) { rt = {}; }
    try { installId = await getInstallId(); } catch (e) { installId = null; }
    const seenDocs = new Set();

    for (const tab of tabs) {
      if (!tab.id || !tab.url || !/^https?:/.test(tab.url)) continue;

      // Get frames for this tab to inject individually
      const frames = await chrome.webNavigation.getAllFrames({ tabId: tab.id });
      if (!frames || frames.length === 0) continue;

      const injectedDocs = await getInjectedDocuments(tab.id);

      for (const frame of frames) {
        // Skip if already injected in this document
        if (frame.documentId && (injectedDocs.includes(frame.documentId) || seenDocs.has(frame.documentId))) {
          continue;
        }

        // Compute site-specific config for this frame's URL
        let frameHost = "";
        if (frame.url) {
          try { frameHost = new URL(frame.url).hostname; } catch (_) {}
        }
        const siteCfg = enabled ? computeSiteCfg(frameHost, settings, rt) : { disabled: true, host: frameHost };

        // Build frame-specific config with site-specific adjustments
        const frameCfg = {
          enabled: enabled,
          autoProfile: settings.spoof?.autoProfile !== false,
          timezone: siteCfg.timezone,
          language: siteCfg.language,
          languages: siteCfg.languages || buildLanguages(siteCfg.language),
          acceptLanguage: siteCfg.acceptLanguage,
          geolocation: siteCfg.geolocation,
          geoLat: siteCfg.geoLat,
          geoLng: siteCfg.geoLng,
          geoMode: siteCfg.geolocation,
          webrtcMask: siteCfg.webrtcMask,
          webrtcSpoofExit: siteCfg.webrtcSpoofExit,
          canvasNoise: siteCfg.canvasNoise,
          webglSpoof: siteCfg.webglSpoof,
          webglVendor: siteCfg.webglVendor,
          webglRenderer: siteCfg.webglRenderer,
          audioNoise: siteCfg.audioNoise,
          clientRectsNoise: siteCfg.clientRectsNoise,
          fontFingerprintNoise: siteCfg.fontFingerprintNoise,
          screenResolutionSpoof: siteCfg.screenResolutionSpoof,
          screenWidth: siteCfg.screenWidth,
          screenHeight: siteCfg.screenHeight,
          devicePixelRatio: siteCfg.devicePixelRatio,
          colorDepth: siteCfg.colorDepth,
          timezoneSpoof: siteCfg.timezoneSpoof,
          languageSpoof: siteCfg.languageSpoof,
          platformSpoof: siteCfg.platformSpoof,
          platform: siteCfg.platform,
          hardwareConcurrency: siteCfg.hardwareConcurrency,
          deviceMemory: siteCfg.deviceMemory,
          // Tunnel info for WebRTC exit-node spoofing
          tunnelMode: settings.tunnel?.mode || "system",
          exitIp: measuredExit?.ip || profile.exitIp,
          exitCountry: measuredExit?.countryCode || profile.exitCountry,
          exitIpFamily: measuredExit?.ipFamily || "IPv4",
          // Per-install salt for the page-side noise seed. Additive: a config
          // without it keeps the old (profile-only) seed, so older callers and
          // the test harness are unaffected.
          installId: installId,
          disabled: siteCfg.disabled
        };
        try { rememberQuickSpoofCfg(frameHost, { ...frameCfg, host: String(frameHost || "").toLowerCase() }); } catch (e) {}

        try {
          // spoof.js is already running in this frame from the manifest
          // content script (document_start, MAIN world). Its single-use config
          // slot is the only channel: assigning the object makes it install and
          // delete the slot. We never inject the file again - a second copy
          // would be a second closure re-patching its own patches.
          await chrome.scripting.executeScript({
            target: { tabId: tab.id, frameIds: [frame.frameId] },
            func: (cfg) => {
              // Only ever write through the armed setter. A plain assignment on
              // a document without the slot would leave an own window property
              // with the whole config in it - worse than not spoofing at all.
              // The slot is Symbol-keyed so it never appears in
              // Object.getOwnPropertyNames(window); Symbol.for reaches the same
              // shared symbol the MAIN-world spoof.js registered.
              const slot = Symbol.for("__asgBootstrap");
              const d = Object.getOwnPropertyDescriptor(window, slot);
              if (d && typeof d.set === "function") window[slot] = cfg;
            },
            args: [frameCfg],
            world: "MAIN"
          });
          // Mark this document as configured (fire-and-forget: the ledger is
          // an optimisation, waiting on storage here serialises every frame).
          if (frame.documentId) {
            seenDocs.add(frame.documentId);
            markDocumentInjected(tab.id, frame.documentId).catch(() => {});
          }
        } catch (e) {
          // Ignore errors for restricted URLs (chrome://, extension pages, etc.)
          if (!String(e).includes("Cannot access") && !String(e).includes("Invalid tab") && !String(e).includes("frame")) {
            console.debug("[ASG] Spoof injection skipped for tab", tab.id, "frame", frame.frameId, e);
          }
        }
      }
    }
  } catch (e) {
    console.error("[ASG] Spoof broadcast failed:", e);
  }
}

// ================================================================
// PROBE CYCLE
// ================================================================

async function probeCycle() {
  return withStateLock(() => probeCycleInner());
}

async function probeCycleInner() {
  const settings = await getSettings();
  if (!settings.enabled || settings.tunnel?.enabled === false) return;
  const cycleGen = routeGeneration;
  const cycleRouteKey = routeKeyFor(settings);
  try { await hydrateExitCache(); } catch (e) {}
  if (cycleGen !== routeGeneration) return;
  const rt = await getRuntime();
  const proxy = settings.proxy || {};
  const tunnel = settings.tunnel || {};
  const adv = settings.advanced || {};
  const killSwitch = tunnel.killSwitch !== false || adv.zeroLeakMode === true;
  // Strict mode does NOT tighten the TIMEOUT tolerance here: a bare probe
  // timeout through a chained exit is routine, and sealing the browser on one
  // miss is the flap this file now avoids (see the level 10 preset note).
  // strictMode's zero tolerance lives where the signal is unambiguous - a
  // CONFIRMED proxy failure in noteProxyFailure()/sealNow().
  const failTolerance = tunnel.failTolerance || 2;
  // POLICY (fail-closed): the block is armed from the first unconfirmed cycle -
  // every failure branch below calls setBlock(true). failTolerance therefore
  // does NOT delay the block; it only decides how many consecutive failures
  // before the tunnel is declared "down" and the user is notified. The options
  // page labels the field with exactly that meaning so it cannot mislead.
  //
  // hasRoute decides whether there is an INTENDED tunnel worth sealing. It must
  // NOT be proxyConfigValid alone: the default proxy (127.0.0.1:10808) is
  // shape-valid for every user but listens on nothing, so treating it as a route
  // sealed browsers that had no VPN at all - the "sites all error" trap. Sealing
  // is justified only when the user means to be tunnelled (a real proxy route in
  // proxy mode, or a system tunnel already seen this session).
  const hasRoute = tunnelIntent(settings, rt);
  // Which route does the extension itself own this cycle? In system mode this is
  // always "system" - the OS (TUN / system-proxy / another extension) carries the
  // traffic and the extension must never override it with its own PAC. In proxy
  // mode it is "pac". This is the sticky decision that stops the flapping.
  const usingPac = proxyIsRoute(settings, rt);
  // Was the tunnel PROVEN up before this cycle? With mandatory:true a dead proxy
  // fails closed by itself (requests error, they never fall back to DIRECT), so
  // arming the DNR block on the first transient probe miss adds no protection but
  // turns a one-off blip into "the whole browser is blocked". On a proven tunnel
  // we therefore let failTolerance decide before sealing.
  const wasUp = rt.tunnelState === "up";

  // The probes below are the first requests of the cycle, and they leave the
  // machine before any new profile exists. Without this the measurement itself
  // carried the system locale (see preProfileSeal).
  if (cycleGen !== routeGeneration) return;
  await sealAcceptLanguage(settings, rt, settings.enabled !== false);
  if (cycleGen !== routeGeneration) return;

  // ── FAILURE BOOKKEEPING ───────────────────────────────────────────────
  // One helper for every failure path, so failCount is updated identically and
  // the block decision cannot drift between the proxy and system branches.
  const recordFailure = async (reason, extra = {}) => {
    // A provider-side outage is NOT tunnel evidence. With a mandatory PAC every
    // request only leaves through the tunnel, so an HTTP response (even a
    // 429/5xx) from ipapi/ipwho proves the route is ALIVE. Counting that as a
    // failure armed the DNR block while the tunnel was healthy, and the next
    // navigation to Cloudflare/Reddit returned ERR_BLOCKED_BY_CLIENT - visually
    // identical to a failed bot challenge. Such a cycle is a no-op: keep the
    // last-good state, do not arm, do not advance toward the seal.
    if (cycleGen !== routeGeneration || routeKeyFor(await getSettings()) !== cycleRouteKey) return;
    if (extra.providerOutage) {
      rt.lastProbeError = "provider-outage";
      rt.providerOutageAt = Date.now();
      await setRuntime(rt);
      return;
    }
    if (cycleGen !== routeGeneration || routeKeyFor(await getSettings()) !== cycleRouteKey) return;
    const wasRoutePending = rt.routePending === true;
    rt.failCount = (rt.failCount || 0) + 1;
    rt.lastProbeError = reason;
    rt.routePending = false;
    rt.selectedRouteKey = cycleRouteKey;
    if (usingPac && (wasRoutePending || rt.exitRouteKey !== cycleRouteKey)) {
      // A failed verification of a newly selected proxy route must not leave
      // the old route's exit / country / key visible as if the new port were up.
      rt.exitRouteKey = null;
      rt.exitIp = null;
      rt.exitCountry = null;
      rt.exitCity = null;
      rt.exitIsp = null;
      rt.measuredExit = null;
      rt.routeVerifiedAt = null;
      rt.profileMatched = null;
      rt.vpnAdapterActive = false;
    }
    Object.assign(rt, extra);
    // A CONFIRMED real-IP exposure (the exit answered with the user's real
    // Iranian address over a route that is supposed to be tunnelled) is not a
    // transient miss: it must seal on the very first detection, regardless of
    // failTolerance, or traffic keeps leaving on the real IP for one more probe
    // interval while the popup still reads "up".
    const immediate = extra.realIpLeak === true;
    const wasAlreadyDown = rt.tunnelState === "down";
    if ((immediate || rt.failCount >= failTolerance) && killSwitch && hasRoute) {
      rt.tunnelState = "down";
      await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
      if (tunnel.notify && !wasAlreadyDown) {
        rt.downNotifiedAt = Date.now();
      }
      if (cycleGen !== routeGeneration) return;
      await setRuntime(rt);
      if (tunnel.notify && !wasAlreadyDown) {
        chrome.notifications.create("asg-killswitch", {
          type: "basic",
          iconUrl: "icons/icon48.png",
          title: "AntiSanction Guard — Kill Switch Activated",
          message: "Tunnel down. All traffic blocked for your safety."
        });
      }
    } else {
      // A proven tunnel keeps its last-good status through a single miss (this is
      // the no-flap grace window); an unproven one stays in warm-up with the
      // block armed.
      rt.tunnelState = (wasUp && !wasRoutePending) ? "up" : "warmup";
      if (rt.routePending) {
        rt.exitIp = null; rt.exitCountry = null; rt.exitCity = null; rt.exitIsp = null;
        rt.measuredExit = null; rt.routeVerifiedAt = null;
      }
      if (!wasUp && killSwitch && hasRoute) {
        await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
      }
      if (cycleGen !== routeGeneration) return;
      await setRuntime(rt);
    }
  };

  // A successful measurement of a foreign exit: record it and let applyAll write
  // the full state (profile, header, block lift) exactly once. applyAllInner is
  // called directly because probeCycle already holds the state lock.
  const recordSuccess = async (exitInfo, extra = {}) => {
    if (cycleGen !== routeGeneration || routeKeyFor(await getSettings()) !== cycleRouteKey) {
      return; // stale probe result for a route the user has already left
    }
    const wasDown = rt.tunnelState === "down";
    const shouldNotifyRestore = wasDown && !!rt.downNotifiedAt;
    await applyAllInner(settings, usingPac ? "probe-success" : "vpn-probe",
      { ...exitInfo, source: usingPac ? "probe-success" : "vpn-probe" },
      { failCount: 0, lastProbeError: null, realIpLeak: false, downNotifiedAt: null, ...extra },
      false, cycleGen);
    if (shouldNotifyRestore) await notifyRestore();
  };

  // ── PROXY (PAC) ROUTE ─────────────────────────────────────────────────
  if (usingPac) {
    if (!proxyConfigValid(proxy)) {
      // Proxy mode with no usable proxy config: there is no route to protect.
      await recordFailure("no-proxy");
      scheduleProbe(settings);
      return;
    }
    if (cycleGen !== routeGeneration) return;
    if (cycleGen !== routeGeneration) return;
    const start = Date.now();
    // A tunnel already proven up only needs a confirmation, so a steady cycle can
    // ask the top two providers instead of all seven (providerOutage/full
    // fallback still applies). A warm-up cycle, or any failed/down state, asks
    // everything.
    const pendingRoute = rt.routePending === true;
    const exitInfo = await probeExitEndpoints(
      pendingRoute ? 3200 : EXIT_PROBE_TIMEOUT_MS,
      pendingRoute ? { quick: true, lean: true, fast: true } : { quick: wasUp && rt.tunnelState === "up" }
    );
    const latency = Date.now() - start;
    if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
      await recordSuccess(exitInfo, { latencyMs: latency });
      scheduleProbe(settings);
      return;
    }
    if (exitInfo && exitInfo.countryCode === "IR" && exitInfo.ip) {
      // Not-tunneled: the proxy answers but traffic still leaves from Iran. This
      // is a confirmed real-IP leak, not a transient miss, so it seals on the
      // FIRST detection regardless of failTolerance (see recordFailure's
      // realIpLeak fast-path) and the status goes straight to down.
      console.warn("[ASG] Not-tunneled detected - exit is Iran");
      await recordFailure("not-tunneled", { realIpLeak: true, realIp: exitInfo.ip || rt.realIp });
      scheduleProbe(settings);
      return;
    }
    // At least one endpoint answered over the wire but produced no country: a
    // provider outage on a live tunnel, not a dead route. Do not seal.
    await recordFailure("down", probeDiag.responses > 0 ? { providerOutage: true } : {});
    scheduleProbe(settings);
    return;
  }

  // ── SYSTEM (OS) ROUTE ─────────────────────────────────────────────────
  // The OS owns the route: a TUN adapter, an OS system-proxy, or another
  // extension. The extension never installs a PAC here, so the probe goes out
  // through whatever the OS carries. A foreign exit is proof a system tunnel is
  // live; an Iranian exit is proof it is not (or it leaked). This is the only
  // reliable detector on Linux/Windows, where the interface scan cannot see a
  // TUN (chrome.system.network is effectively ChromeOS-only / allowlisted).
  if (cycleGen !== routeGeneration) return;
  if (cycleGen !== routeGeneration) return;
  const startSys = Date.now();
  // A proven system tunnel needs only a quick confirmation, exactly like the
  // PAC branch; a warm-up/failed state asks the full provider set.
  const exitInfo = wasUp
    ? await probeExitEndpoints(EXIT_PROBE_TIMEOUT_MS, { quick: true })
    : await probeVPNExitCountry(false);
  const latencySys = Date.now() - startSys;
  if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
    // Mark the route as carrying traffic so the block lifts for this cycle and
    // the next apply knows a system tunnel is present. applyAllInner is called
    // directly because probeCycle already holds the state lock. Record the
    // OS interface name when visible (Arman TUN etc.) so the popup names the
    // real adapter instead of only "foreign exit IP".
    let vpnIf = rt.vpnInterface || null;
    let vpnMeth = rt.vpnMethod || "exit-ip";
    try {
      const vpnInfo = await detectSystemVPN(true);
      if (vpnInfo.detected && vpnInfo.primaryInterface?.name) {
        vpnIf = vpnInfo.primaryInterface.name;
        vpnMeth = "interface";
      }
    } catch (e) {}
    await applyAllInner(settings, "vpn-probe",
      { ...exitInfo, source: "vpn-probe" },
      { failCount: 0, lastProbeError: null, realIpLeak: false, vpnDetected: true,
        vpnAdapterActive: true, vpnInterface: vpnIf, vpnMethod: vpnMeth,
        latencyMs: latencySys },
      false, cycleGen);
    scheduleProbe(settings);
    return;
  }
  if (exitInfo && exitInfo.countryCode === "IR" && exitInfo.ip) {
    // The OS route is delivering traffic, but from Iran: nothing is tunnelled.
    // This is a confirmed real-IP leak: it must also CLEAR the latched system-
    // tunnel evidence, or later cycles keep treating the (now local) route as a
    // protected tunnel while traffic leaves on the real IP. recordFailure seals
    // on the first detection (realIpLeak) and applyAll persists these clears.
    console.warn("[ASG] System route exit is Iran - not tunnelled");
    rt.vpnAdapterActive = false;
    rt.vpnDetected = false;
    rt.vpnMethod = null;
    await recordFailure("not-tunneled", { realIpLeak: true, realIp: exitInfo.ip || rt.realIp, vpnExitCountry: null });
    scheduleProbe(settings);
    return;
  }
  // Probe failed entirely: the route may be dead. Drop the "active" claim so the
  // VPN check reflects reality, then count the failure.
  rt.vpnAdapterActive = false;
  rt.vpnExitCountry = null;
  // Same provider-vs-route distinction as the PAC branch: a foreign server
  // answered, so the OS route is carrying traffic; a blank result is a provider
  // outage, not a dead tunnel.
  await recordFailure("down", probeDiag.responses > 0 ? { providerOutage: true } : {});
  scheduleProbe(settings);
}

// Restore notification when tunnel recovers from down state
async function notifyRestore() {
  const settings = await getSettings();
  if (settings.tunnel?.notify) {
    chrome.notifications.create("asg-restore", {
      type: "basic",
      iconUrl: "icons/icon48.png",
      title: "AntiSanction Guard — Tunnel Restored",
      message: "Tunnel is up. Traffic protection restored."
    });
  }
}

function scheduleProbe(settings) {
  // Chrome fires alarms at most every 30 s (0.5 min since Chrome 120, a full
  // minute before that), so any faster request is clamped here instead of being
  // written in the settings as a value the browser would never honour.
  //
  // periodInMinutes - not a bare one-shot delay - is what makes the tick
  // unlosable. A one-shot alarm that any probe path forgets to reschedule ends
  // all probing for good, silently; a repeating one comes back by itself. It is
  // still re-armed on every settings change, which is what makes an interval
  // change take effect immediately.
  const intervalMs = Math.max(5, Number(settings.tunnel?.probeIntervalSec) || 30) * 1000;
  // Before Chrome 120 the minimum alarm period is a full minute; asking for
  // 0.5 there either throws or is silently clamped, and a rejected create()
  // would stop probing altogether. Read the major version and use the floor
  // that build actually supports.
  let chromeMajor = 120;
  try {
    const m = String(navigator.userAgent || "").match(/Chrome\/(\d+)/);
    if (m) chromeMajor = Number(m[1]) || 120;
  } catch (e) {}
  const floor = chromeMajor >= 120 ? 0.5 : 1;
  const period = Math.max(floor, intervalMs / 60000);
  chrome.alarms.create(PROBE_ALARM, { delayInMinutes: period, periodInMinutes: period });
}

// A popup click must never wait for five third-party geo APIs. The message
// handler answers from the persisted measurement at once and this coalesced
// background task re-measures afterwards; its runtime write broadcasts the
// fresher identity to the popup naturally.
let geoRefreshChain = Promise.resolve();
let lastGeoRefreshAt = 0;
function scheduleGeoRefresh(force = false) {
  const now = Date.now();
  if (!force && now - lastGeoRefreshAt < 600) return geoRefreshChain;
  lastGeoRefreshAt = now;
  geoRefreshChain = geoRefreshChain.then(async () => {
    try {
      const settings = await getSettings();
      if (!settings.enabled || settings.tunnel?.enabled === false) return;
      // Give the route a moment to settle after a VPN switch; use the full
      // probe deadline so chained exits (home -> relay -> exit) still answer
      // instead of hitting the 900 ms popup fast path and timing out.
      lastActivityExitCheckAt = Date.now();
      const exit = await probeExitEndpoints(Math.max(FAST_GEO_TIMEOUT_MS, 1800), { lean: true });
      if (!exit || !exit.countryCode) return;
      if (exit.countryCode === "IR") {
        // The route now exits from Iran (VPN off/leaked). Do not keep showing
        // the old foreign IP spec: run the full cycle so the kill-switch and
        // runtime state update on the spot.
        await probeCycle();
        return;
      }
      // A fresh measurement is passed to applyAll as the live exit: no extra
      // network round trip, no cached country, and the profile that gets
      // broadcast to pages is the one the popup will display.
      await applyAll(settings, "geo-probe", exit);
    } catch (e) {
      console.debug("[ASG] background geo refresh failed:", e);
    }
  }, () => {});
  return geoRefreshChain;
}

// Event-driven quick exit check: a system TUN VPN switch (Arman, WireGuard…)
// changes neither chrome.proxy nor fires any Chrome event, so the 30 s probe
// alarm was the first chance to notice a new IP/country. Navigating, loading a
// tab or switching tabs now triggers a throttled quick probe so the IP spec
// updates within a second or two instead of up to half a minute later.
let lastActivityExitCheckAt = 0;
let activityExitChain = Promise.resolve();
function exitSpecChanged(rt, exit) {
  if (!rt || !exit) return false;
  if (exit.countryCode && rt.exitCountry && exit.countryCode !== rt.exitCountry) return true;
  if (exit.ip && rt.exitIp && exit.ip !== rt.exitIp) return true;
  return false;
}
function refreshExitOnActivity() {
  const now = Date.now();
  if (now - lastActivityExitCheckAt < 1500) return activityExitChain;
  lastActivityExitCheckAt = now;
  activityExitChain = activityExitChain.then(async () => {
    try {
      const settings = await getSettings();
      if (!settings.enabled || settings.tunnel?.enabled === false) return;
      const rt = await getRuntime();
      // A quick 2-provider probe is enough to spot a changed IP/country; if the
      // two disagree or fail it falls back to the full endpoint set (see
      // probeExitEndpoints), so a subtle switch cannot hide behind one provider.
      const exit = await probeExitEndpoints(1800, { lean: true });
      if (!exit || !exit.countryCode) return;
      if (exit.countryCode === "IR") {
        // Route now exits from Iran: let the full cycle seal/update state.
        await probeCycle();
        return;
      }
      const changed = exitSpecChanged(rt, exit);
      if (changed || !rt.measuredExit) {
        await applyAll(settings, "geo-probe", exit);
      }
    } catch (e) {
      console.debug("[ASG] activity exit refresh failed:", e);
    }
  }, () => {});
  return activityExitChain;
}

function scheduleVPNCheck(settings) {
  if (settings.vpnAutoAdapt) {
    // A repeating alarm, for the same reason as the probe: a one-shot that is
    // not rescheduled after one failed cycle would stop VPN detection silently
    // until the next browser restart.
    chrome.alarms.create(VPN_CHECK_ALARM, { delayInMinutes: 1, periodInMinutes: 1 });
  } else {
    chrome.alarms.clear(VPN_CHECK_ALARM);
  }
}

// ================================================================
// CHECKS BUILDER
// ================================================================

// A profile is consistent when its timezone and language are the ones the
// measured exit country implies. A manual profile is the user's explicit
// choice, so only a valid timezone is required there.
function profileConsistent(settings, profile, measuredExit) {
  if (settings.spoof?.autoProfile === false) {
    return !!profile.timezone && validTz(profile.timezone);
  }
  const cc = measuredExit?.countryCode;
  if (!cc || cc === "IR") return false;
  const expected = getGeoProfile(cc);
  // The exit's own zone, when it reported one, is the zone the profile was
  // built from - the capital fallback is only in play without it.
  const expectedTz = measuredExit.timezone && validTz(measuredExit.timezone)
    ? measuredExit.timezone : expected.timezone;
  return profile.timezone === expectedTz && profile.language === expected.locale;
}

function buildChecks(settings, profile, measuredExit, vpnDetected, vpnAdapterActive, rt) {
  const tunnelOk = vpnAdapterActive || rt.tunnelState === "up";
  const enforceProfile = settings.advanced?.enforceProfileConsistency !== false;
  const checks = [
    { id: "tunnel", ok: tunnelOk },
    { id: "ip", ok: !!measuredExit?.ip && measuredExit.countryCode !== "IR" },
    // Non-proxied UDP is the WebRTC leak path: with the switch on, only the
    // "disable_non_proxied_udp" policy counts as protected.
    { id: "webrtc", ok: settings.advanced?.blockNonProxiedUDP === false
      ? settings.webrtc?.policy !== "default"
      : settings.webrtc?.policy === "disable_non_proxied_udp" },
    { id: "timezone", ok: !!profile.timezone && validTz(profile.timezone) },
    { id: "language", ok: !!profile.language && validLang(profile.language) },
    { id: "acceptLanguage", ok: !!profile.acceptLanguage },
    // DNS is not "assumed": with a proxy route the browser hands the hostname
    // to the proxy and the proxy resolves it, so the local resolver never sees
    // the name. socks4 is the one scheme that cannot do that - it resolves
    // locally and then sends a bare IP - and no route at all means nothing is
    // protected. A system VPN resolves off-machine by construction.
    //
    // This is a STRUCTURAL guarantee, not a live measurement - the live
    // consistency audit flags it as such (selfcheck.dns-unverified). Marked
    // `structural:true` so the UI can say "enforced by the route" rather than
    // implying a DNS request was observed. The one real DNS-leak vector the
    // extension cannot structurally rule out - unproxied UDP - is covered by
    // the WebRTC check, which is the actual leak path.
    { id: "dns", structural: true, ok: vpnAdapterActive ||
      (proxyConfigValid(settings.proxy) && settings.proxy.scheme !== "socks4") },
    // "allow" is the only value that leaves the real position readable; both
    // "proxy" (spoofed to the exit) and "block" (API denied) hide it, and the
    // stricter level must not be reported as a failure.
    { id: "geolocation", ok: (profile.geolocation || "proxy") !== "allow" },
    // Zero-leak mode arms the seal regardless of the tunnel switch, so the
    // check must report it armed too.
    { id: "killSwitch", ok: settings.tunnel?.killSwitch !== false || settings.advanced?.zeroLeakMode === true },
    { id: "canvas", ok: settings.spoof?.canvasNoise !== false },
    { id: "webgl", ok: settings.spoof?.webglSpoof !== false },
    { id: "audio", ok: settings.spoof?.audioNoise !== false },
    // A detected system tunnel is a pass when an adapter is active OR when it
    // was recognised honestly from the exit IP (the only signal available on
    // Linux, where chrome.system.network does not exist). Only a detected-but-
    // unverified interface stays a warning.
    { id: "vpn", ok: !vpnDetected || vpnAdapterActive || rt.vpnMethod === "exit-ip",
      warn: vpnDetected && !vpnAdapterActive && rt.vpnMethod !== "exit-ip" },
    { id: "profile", ok: enforceProfile
      ? profileConsistent(settings, profile, measuredExit)
      : (vpnAdapterActive || measuredExit !== null) }
  ];
  return checks;
}

// ================================================================
// ACCEPT-LANGUAGE HEADER
// ================================================================

async function applyAcceptLanguage(lang, enabled = true) {
  try {
    // Exempt exactly the hosts whose page keeps the real locale (see
    // headerExemptDomains). Anything else - compat hosts included - is spoofed
    // in JS, so the header has to agree with it.
    const allExcludedDomains = headerExemptDomains();
    // An identical rule is not re-written: each DNR update re-evaluates in-flight
    // requests. Seeded from the serialized (lang + exemptions) payload so a
    // settings or exemption change still rewrites it. Left null on wake, so the
    // rule is re-asserted once per service-worker lifetime.
    const alKey = enabled ? (lang + "|" + allExcludedDomains.join(",")) : null;
    if (appliedAlRule !== null && appliedAlRule === alKey) return;
    await chrome.declarativeNetRequest.updateDynamicRules({
      addRules: enabled ? [{
        id: DNR_AL_ID,
        priority: 50000,
        action: {
          type: "modifyHeaders",
          requestHeaders: [{ header: "accept-language", operation: "set", value: lang }]
        },
        condition: {
          // resourceTypes is mandatory here, and it has to name main_frame.
          // Proven against a throwaway extension in Chrome 153: with the
          // resourceTypes list omitted, a modifyHeaders rule was applied to
          // favicon and XHR requests but NOT to the top-level document - which
          // is the one request every site sees. The document then carried the
          // browser's real "en-US,en;q=0.9" while navigator.language said
          // ja-JP: a complete, trivially detectable contradiction. Two rules in
          // that probe (urlFilter only, and excludedRequestDomains only) both
          // failed on the document and both worked on subresources; the two
          // that listed main_frame in resourceTypes worked on the document.
          resourceTypes: DNR_RESOURCE_TYPES,
          excludedRequestDomains: allExcludedDomains.length ? allExcludedDomains : ["ir"],
          // A page served natively by an Iranian host must not have a foreign
          // Accept-Language injected into the subresources IT initiates: the
          // page's JS reports the real locale, so the wire must agree. The old
          // rule only exempted the request domain, not the initiator.
          ...(allExcludedDomains.length ? { excludedInitiatorDomains: allExcludedDomains } : {})
        }
      }] : [],
      removeRuleIds: [DNR_AL_ID]
    });
    appliedAlRule = alKey;
  } catch (e) {
    console.error("[ASG] Accept-Language apply failed:", e);
  }
}

// ================================================================
// USER-AGENT HEADER (wire <-> page alignment)
// ================================================================
// spoof.js rewrites navigator.userAgent when the profile's platform family
// differs from the real one, but a DNR-free browser still sends the host's
// real User-Agent header: a Linux host then advertises "X11; Linux ..." on the
// wire while the page reports Windows. This rule puts the same string on the
// wire. When the families already agree, it deliberately does nothing: the
// native header carries the full version, and replacing it with the truncated
// "N.0.0.0" form would be a downgrade, not an alignment.
async function applyUserAgentHeader(profile, enabled = true) {
  try {
    const realUA = (typeof navigator !== "undefined" && navigator.userAgent) || "";
    const realMajor = (String(realUA).match(/Chrome\/(\d+)/) || [])[1] || "";
    const wantWindows = /Win32|Win64|Windows/i.test(String(profile && profile.platform));
    const isWindows = /Windows NT/i.test(realUA);
    const platformMatches = wantWindows === isWindows;
    // The page world only rewrites the UA family when the GPU string moves with
    // it (see spoof.js), because a Windows UA beside the host's real Linux GPU
    // is the classic bot tell. The header rule must follow exactly the same
    // gate: if navigator.userAgent stays native on the wire too, the two views
    // agree. Without this the header said "Windows" while the page still said
    // "Linux" - a fresh contradiction on the very request a site inspects.
    const gpuSpoofed = !!(profile && profile.webglSpoof && profile.webglVendor && profile.webglRenderer);
    const mayRewriteFamily = gpuSpoofed;

    if (!mayRewriteFamily || platformMatches || !realMajor || !enabled) {
      if (appliedUaRule === null) return;   // nothing installed this lifetime
      await chrome.declarativeNetRequest.updateDynamicRules({ addRules: [], removeRuleIds: [DNR_UA_ID] });
      appliedUaRule = null;
      return;
    }
    // Rewrite only the platform tokens of the real UA; the real Chrome version
    // stays, so the header and userAgentData.uaFullVersion cannot drift apart.
    const ua = wantWindows
      ? realUA.replace(/\([^)]*\)/, "(Windows NT 10.0; Win64; x64)")
      : realUA.replace(/\([^)]*\)/, "(Macintosh; Intel Mac OS X 10_15_7)");
    const allExcludedDomains = headerExemptDomains();
    // An identical rule is not re-written: each DNR update re-evaluates in-flight
    // requests (applyAll runs on every probe success, ~every 30 s). Seeded from
    // the serialized (UA + platforms + exemptions) payload. Left null on wake.
    const uaKey = [ua, wantWindows ? "Windows" : "macOS", allExcludedDomains.join(",")].join("|");
    if (appliedUaRule !== null && appliedUaRule === uaKey) return;
    await chrome.declarativeNetRequest.updateDynamicRules({
      addRules: [{
        id: DNR_UA_ID,
        priority: 50000,
        action: {
          type: "modifyHeaders",
          // Client Hints must move with the UA, or the fix creates a new
          // contradiction: on HTTPS Chrome always sends Sec-CH-UA-Platform
          // (low-entropy, no Accept-CH needed) with the REAL OS, so a Windows
          // UA beside a "Linux" hint is worse than no fix. sec-ch-ua itself is
          // left alone: the page's brands are genuine and already match this
          // header. Sec-CH-UA-Platform-Version is high-entropy and only sent
          // when a site asks; no profile version is known to set honestly, so
          // it is deliberately not faked here.
          requestHeaders: [
            { header: "user-agent", operation: "set", value: ua },
            { header: "sec-ch-ua-platform", operation: "set", value: "\"" + (wantWindows ? "Windows" : "macOS") + "\"" },
            { header: "sec-ch-ua-mobile", operation: "set", value: "?0" }
          ]
        },
        condition: {
          resourceTypes: DNR_RESOURCE_TYPES,
          excludedRequestDomains: allExcludedDomains.length ? allExcludedDomains : ["ir"],
          ...(allExcludedDomains.length ? { excludedInitiatorDomains: allExcludedDomains } : {})
        }
      }],
      removeRuleIds: [DNR_UA_ID]
    });
    appliedUaRule = uaKey;
  } catch (e) {
    console.error("[ASG] User-Agent header apply failed:", e);
  }
}

// ================================================================
// SITE-SPECIFIC CONFIG (compat mode, Iranian domains, etc.)
// ================================================================

const DEFAULT_COMPAT_SITES = [
  // Google / YouTube - known to break with aggressive fingerprinting
  "google.com",
  "www.google.com",
  "accounts.google.com",
  "signin.google.com",
  "myaccount.google.com",
  "security.google.com",
  "youtube.com",
  "www.youtube.com",
  "m.youtube.com",
  "youtu.be",
  "youtube-nocookie.com",
  "youtubeeducation.com",
  "googlevideo.com",
  "ytimg.com",
  "yt3.ggpht.com",
  "i.ytimg.com",
  "youtubei.googleapis.com",
  "youtube.googleapis.com",
  "s.youtube.com",
  "studio.youtube.com",
  "tv.youtube.com",
  "music.youtube.com",
  "kids.youtube.com",
  "fonts.gstatic.com",
  "fonts.googleapis.com",
  "googleapis.com",
  "googleusercontent.com",
  "gstatic.com",
  // Microsoft
  "login.microsoftonline.com",
  "account.microsoft.com",
  "login.live.com",
  // Apple
  "appleid.apple.com",
  "idmsa.apple.com",
  // Atlassian
  "auth.atlassian.com",
  // Development platforms
  "github.com",
  "bitbucket.org",
  "gitlab.com",
  "stackoverflow.com",
  "stackauth.com",
  // Cloud providers
  "accounts.cloudflare.com",
  "dash.cloudflare.com",
  "login.aws.amazon.com",
  "console.aws.amazon.com",
  "portal.azure.com",
  // Salesforce
  "login.salesforce.com"
];

function computeSiteCfg(host, settings, runtime) {
  const s = settings || {};
  const rt = runtime || {};
  const enabled = s.enabled !== false;
  const spoof = s.spoof || {};

  // Check if Iranian domain (always DIRECT, no spoof)
  if (isIranianHost(host)) {
    return { disabled: true, reason: "direct", host };
  }

  // Master switch disabled
  if (!enabled) {
    return { disabled: true, reason: "disabled", host };
  }

  // Get effective profile (with measured exit if available)
  // Use rt.measuredExit if it has valid countryCode, otherwise fall back to rt.exitCountry
  let measuredExit = rt.measuredExit;
  if (!measuredExit || !measuredExit.countryCode) {
    measuredExit = rt.exitCountry ? {
      countryCode: rt.exitCountry,
      timezone: rt.exitTimezone,
      language: rt.exitLanguage,
      lat: rt.exitLat,
      lng: rt.exitLng,
      ip: rt.exitIp,
      city: rt.exitCity
    } : null;
  }
  // The install id may not be attached to the runtime snapshot; fall back to the
  // cached value getInstallId() has already populated this worker lifetime. A
  // null id degrades gracefully to pool index 0.
  const profile = effectiveProfile(s, measuredExit, (rt && rt.installId) || installIdCache);

  // Compat relaxation is opt-in and host-scoped: with compat mode off this is an
  // empty list, so every host keeps the full fingerprint. The old code matched
  // the raw DEFAULT_COMPAT_SITES list regardless of the switch, which meant a
  // visit to google.com silently got canvas/WebGL/audio noise switched off and
  // the unmasked WebGL renderer handed to the page - a direct hardware leak on
  // top of the PAC's DIRECT route for the same host.
  const compatSites = compatSitesFor(spoof);
  const compatHostMatches = compatSites.some(site => host === site || host.endsWith("." + site));
  const isCompat = compatHostMatches;

  // Build site config
  const siteCfg = {
    host,
    disabled: false,
    compat: isCompat,
    timezone: profile.timezone,
    language: profile.language,
    languages: profile.languages,
    acceptLanguage: profile.acceptLanguage,
    // A page-side consumer reads BOTH names. computeSiteCfg used to publish
    // only `geoMode`, so every `siteCfg.geolocation` lookup (the two config
    // broadcasters) came back undefined and the injected spoof.js never saw
    // "block"/"allow" - it silently kept the "proxy" default and handed a
    // real-looking position to a page the user had asked to block geolocation
    // for. Publish the canonical name too so the two views cannot diverge.
    geolocation: profile.geolocation,
    geoMode: profile.geolocation,
    geoLat: profile.geoLat,
    geoLng: profile.geoLng,
    webrtcMask: profile.webrtcMask,
    // Coherent across both delivery paths (document-start config and the later
    // broadcast): the SDP is either rewritten to the exit address (true) or
    // stripped (false). Defaults to the settings switch.
    webrtcSpoofExit: s.webrtc?.spoofExit !== false,
    canvasNoise: profile.canvasNoise,
    webglSpoof: profile.webglSpoof,
    webglVendor: profile.webglVendor,
    webglRenderer: profile.webglRenderer,
    audioNoise: profile.audioNoise,
    clientRectsNoise: profile.clientRectsNoise,
    fontFingerprintNoise: profile.fontFingerprintNoise,
    screenResolutionSpoof: profile.screenResolutionSpoof,
    screenWidth: profile.screenWidth,
    screenHeight: profile.screenHeight,
    devicePixelRatio: profile.devicePixelRatio,
    colorDepth: profile.colorDepth,
    timezoneSpoof: profile.timezoneSpoof,
    languageSpoof: profile.languageSpoof,
    platformSpoof: profile.platformSpoof,
    platform: profile.platform,
    hardwareConcurrency: profile.hardwareConcurrency,
    deviceMemory: profile.deviceMemory,
    measuredExit: profile.measuredExit || null
  };

  // If compat mode, disable aggressive spoofing layers but keep geo alignment
  if (isCompat) {
    siteCfg.canvasNoise = false;
    siteCfg.webglSpoof = false;
    siteCfg.webglVendor = null;
    siteCfg.webglRenderer = null;
    siteCfg.audioNoise = false;
    siteCfg.clientRectsNoise = false;
    siteCfg.fontFingerprintNoise = false;
    siteCfg.screenResolutionSpoof = false;
    siteCfg.webrtcMask = false;
    siteCfg.webrtcSpoofExit = false;
    // Keep timezone, language, geolocation aligned with exit
  }

  // Per-host relaxation ("this site broke"): drop the aggressive JS noise for
  // this one host, but keep the tunnel and the whole identity alignment. Unlike
  // compat mode this never changes routing, so it can never send the request
  // DIRECT and leak the real IP - it only stops the layers a broken site is
  // actually reacting to (layout geometry, GPU strings, screen size).
  const overrideLevel = hostOverrideFor(host, s);
  if (overrideLevel != null) {
    const p = protectionPreset(overrideLevel);
    siteCfg.soft = true;
    siteCfg.softLevel = p.level;
    siteCfg.canvasNoise = p.canvasNoise;
    siteCfg.webglSpoof = p.webglSpoof;
    if (!p.webglSpoof) { siteCfg.webglVendor = null; siteCfg.webglRenderer = null; }
    siteCfg.audioNoise = p.audioNoise;
    siteCfg.clientRectsNoise = p.clientRectsNoise;
    siteCfg.fontFingerprintNoise = p.fontNoise;
    siteCfg.screenResolutionSpoof = p.screenSpoof;
    if (!p.screenSpoof) {
      siteCfg.screenWidth = null;
      siteCfg.screenHeight = null;
      siteCfg.devicePixelRatio = null;
      siteCfg.colorDepth = null;
      siteCfg.screenResolution = null;
    }
  }

  return siteCfg;
}

// The per-host override for a host, if any. A stored override for "example.com"
// also covers "www.example.com", the same way every other host list in this
// file matches subdomains.
function hostOverrideFor(host, settings) {
  const ov = settings && settings.protection && settings.protection.hostOverrides;
  if (!ov || !host) return null;
  const h = String(host).toLowerCase();
  if (Number.isFinite(Number(ov[h]))) return Number(ov[h]);
  for (const key of Object.keys(ov)) {
    if (h === key || h.endsWith("." + key)) return Number(ov[key]);
  }
  return null;
}

// ================================================================
// SETTINGS PATCH HELPER (for partial updates)
// ================================================================

async function saveSettingsInternal(settings) {
  lastSettingsWrittenJson = stableStringify(settings);
  await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
}
async function patchSettings(patch) {
  const current = await getSettings();
  // deepMerge already preserves nested objects, but we need to ensure
  // Iranian domains in bypass are not removed (including digikala.com)
  const merged = deepMerge(current, patch || {});
  // Ensure Iranian bypass domains survive partial patches
  const hasIranBypass = merged.bypass.some(b => b.includes(".ir") || b === "ir" || b === "digikala.com");
  if (!hasIranBypass) {
    merged.bypass = [...merged.bypass, ...DEFAULT_SETTINGS.bypass.filter(b => b.includes(".ir") || b === "ir" || b === "digikala.com")];
  }
  rememberProxyChoice(merged.proxy);
  await commitSettingsAndApply(merged, "patch");
  return merged;
}

// ================================================================
// MESSAGE HANDLER
// ================================================================

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      switch (msg.type) {
        case "GET_CACHED_SPOOF_CFG": {
          // inject-loader.js asks for this at document_start (ISOLATED) and
          // relays it to spoof.js in MAIN before the page's first paint.
          try {
            const cfg = await getCachedSpoofCfg(msg.host || "");
            sendResponse({ ok: !!cfg, cfg });
          } catch (e) {
            sendResponse({ ok: false, cfg: null });
          }
          break;
        }
        case "GET_STATUS": {
          const settings = await getSettings();
          let rt = await getRuntime();
          const host = msg.host || "";
          const siteCfg = settings.enabled ? effectiveProfile(settings, rt.measuredExit || { countryCode: rt.exitCountry }) : { disabled: true };
          // Opening the popup asks for status: if the cached measurement is
          // older than 10 s, kick a lean background re-measure so the geo/spec
          // shown refreshes without the user pressing refresh.
          if (settings.enabled && settings.tunnel?.enabled !== false &&
              (!rt.lastProbe || Date.now() - rt.lastProbe > 10000)) {
            try { refreshExitOnActivity(); } catch (e) {}
          }
          siteCfg.host = host;
          sendResponse({
            ok: true,
            settings,
            runtime: rt,
            siteCfg,
            // Everything the UI needs to draw the dial without duplicating the
            // table in popup.js: level number, human name, and the one-line
            // summary of what that level adds.
            protection: protectionPayload(settings, host)
          });
          break;
        }
        case "SET_PROTECTION_LEVEL": {
          const current = await getSettings();
          const merged = applyProtectionPreset(current, msg.level);
          await saveSettingsInternal(merged);
          await applyAll(merged, "level-change");
          scheduleProbe(merged);
          sendResponse({ ok: true, level: merged.protection.level });
          break;
        }
        case "SOFTEN_HOST": {
          // The "this site broke" button. It records a per-host override that
          // drops the aggressive JS noise for that one host and keeps every
          // other promise (tunnel, timezone, language, geolocation, WebRTC)
          // intact, so adding a site can never turn into a real-IP leak.
          const current = await getSettings();
          const host = String(msg.host || "").toLowerCase().trim();
          if (!host || !validHost(host)) {
            sendResponse({ ok: false, error: "invalid host" });
            break;
          }
          const level = Math.min(DEFAULT_PROTECTION_LEVEL, Math.max(1, Number(msg.level) || 1));
          const hostOverrides = { ...(current.protection.hostOverrides || {}), [host]: level };
          const merged = { ...current, protection: { ...current.protection, hostOverrides } };
          await saveSettingsInternal(merged);
          await applyAll(merged, "soften-host");
          sendResponse({ ok: true, host, level });
          break;
        }
        case "RESTORE_HOST": {
          const current = await getSettings();
          const host = String(msg.host || "").toLowerCase().trim();
          const hostOverrides = { ...(current.protection.hostOverrides || {}) };
          delete hostOverrides[host];
          const merged = { ...current, protection: { ...current.protection, hostOverrides } };
          await saveSettingsInternal(merged);
          await applyAll(merged, "restore-host");
          sendResponse({ ok: true, host });
          break;
        }
        case "PROBE_NOW": {
          await probeCycle();
          const rt = await getRuntime();
          sendResponse({ ok: true, runtime: rt });
          break;
        }
        case "EXIT_QUALITY": {
          // Runs on demand from the popup: asks RDAP + an org endpoint about the
          // current exit IP and reports what a site can learn from public
          // records alone. Never cached in runtime - it is an explicit check.
          const rtNow = await getRuntime();
          const ip = msg.ip || rtNow.exitIp || null;
          const quality = await exitNodeQuality(ip, rtNow.exitCountry || null);
          sendResponse({ ok: true, quality });
          break;
        }
        case "SCAN_VPN_PORTS": {
          const result = await scanLocalVpnPorts({
            deep: msg.deep === true,
            deepRange: msg.deepRange || null,
            port: msg.port || null,
            onlyPort: msg.onlyPort === true,
            scheme: msg.scheme || null
          });
          sendResponse(result);
          break;
        }
        case "FORGET_LOCAL_PORTS": {
          seenLocalPorts = [];
          lastResidentialProxy = null;
          residentialScanState = null;
          try { await chrome.storage.local.remove(SEEN_LOCAL_PORTS_KEY); } catch (e) {}
          try { await chrome.storage.session.remove(RESIDENTIAL_PROXY_CACHE_KEY); } catch (e) {}
          sendResponse({ ok: true });
          break;
        }
        case "SCAN_LOCAL_PROXY": {          const ports = await probeLocalProxyPorts();
          sendResponse({
            ok: true,
            ports,
            guess: true,
            note: "A listening HTTP service answered on these local ports. Guess only: a SOCKS-only listener will not answer, an open port is not proof of a proxy, and in SYSTEM VPN mode the request may traverse the OS proxy - so treat it as weaker evidence still."
          });
          break;
        }
        case "REFRESH_GEO": {
          const rt = await getRuntime();
          // Answer from the persisted measurement in the same tick. The live
          // re-measurement runs after the response; when it lands it writes
          // runtime and the popup re-renders through storage.onChanged.
          sendResponse({ ok: true, runtime: rt, refreshing: true });
          scheduleGeoRefresh(true);
          break;
        }
        case "APPLY_NOW": {
          const settings = await getSettings();
          await applyAll(settings, "manual-apply");
          sendResponse({ ok: true });
          break;
        }
        case "RESET_SETTINGS": {
          await saveSettingsInternal(DEFAULT_SETTINGS);
          await applyAll(DEFAULT_SETTINGS, "reset");
          sendResponse({ ok: true });
          break;
        }
        case "PATCH_SETTINGS": {
          const current = await getSettings();
          let merged = deepMerge(current, msg.patch || {});
          // A level change is a preset, not just a number: it has to write the
          // concrete toggles too, or the stored level and the layers actually in
          // force would disagree the moment the user moves the dial.
          if (msg.patch && msg.patch.protection && msg.patch.protection.level !== undefined) {
            merged = applyProtectionPreset(merged, msg.patch.protection.level);
          }
          rememberProxyChoice(merged.proxy);
          await commitSettingsAndApply(merged, "patch");
          scheduleProbe(merged);
          scheduleVPNCheck(merged);
          sendResponse({ ok: true, settings: merged });
          break;
        }
        case "GET_CONFIG": {
          const settings = await getSettings();
          const rt = await getRuntime();
          // The level table ships with the config too, so the options page draws
          // the dial from the same source as the popup.
          sendResponse({ ok: true, cfg: settings, runtime: rt, protection: protectionPayload(settings, "") });
          break;
        }
        case "SET_CONFIG": {
          const cfg = msg.cfg || {};
          // Validate required fields
          if (cfg.proxy && !validPort(cfg.proxy.port)) {
            sendResponse({ ok: false, error: "Invalid port" });
            break;
          }
          if (cfg.proxy && !validHost(cfg.proxy.host)) {
            sendResponse({ ok: false, error: "Invalid host" });
            break;
          }
          // Merge with current to preserve unspecified fields
          const current = await getSettings();
          const merged = deepMerge(current, cfg);
          merged.version = SETTINGS_VERSION;
          rememberProxyChoice(merged.proxy);
          await commitSettingsAndApply(merged, "set-config");
          scheduleProbe(merged);
          scheduleVPNCheck(merged);
          sendResponse({ ok: true, settings: merged, applied: true, verifying: true });
          break;
        }
        case "RESET_CONFIG": {
          await saveSettingsInternal(DEFAULT_SETTINGS);
          await applyAll(DEFAULT_SETTINGS, "reset");
          sendResponse({ ok: true });
          break;
        }
                default:
          sendResponse({ ok: false, error: "Unknown message type" });
      }
    } catch (e) {
      console.error("[ASG] Message handler error:", e);
      sendResponse({ ok: false, error: String(e) });
    }
  })();
  return true; // async response
});

// ================================================================
// ALARMS
// ================================================================

chrome.alarms.onAlarm.addListener(async (alarm) => {
  const settings = await getSettings();
  if (alarm.name === PROBE_ALARM) {
    await probeCycle();
  } else if (alarm.name === VPN_CHECK_ALARM) {
    // VPN check alarm only relevant in system mode. Detection is BEHAVIOURAL
    // here, not adapter-based: chrome.system.network cannot see a Linux/Windows
    // TUN, so the interface scan is only a cheap hint. The authoritative signal
    // is a fresh exit probe - a foreign exit means a system tunnel is carrying
    // traffic; an Iranian/no answer means it is not. This is what makes a VPN
    // that installs no visible adapter (system-proxy mode) work at all.
    if (settings.vpnAutoAdapt && (settings.tunnel?.mode || "system") === "system") {
      const rt = await getRuntime();
      // Force a fresh interface scan too (the cache is 60 s); it can only ADD a
      // detection, never remove the behavioural one.
      invalidateVPNCache();
      const vpnInfo = await detectSystemVPN(true);
      // Reuse the probe alarm's recent measurement when it is still fresh; the
      // 30 s probe cycle is the primary detector, so the 1 min VPN check must
      // not double the network traffic with a second full probe.
      const recentMaxAge = Math.max(EXIT_CACHE_TTL_MS, (settings.tunnel?.probeIntervalSec || 30) * 1000);
      const recent = recentExit(recentMaxAge);
      const exitInfo = recent || (await probeVPNExitCountry(false));
      const exitForeign = !!(exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR");
      const nowDetected = vpnInfo.detected || exitForeign;
      // Also react to a same-country IP change (VPN server rotation) so the
      // displayed exit IP is not stale until the next probe alarm.
      const exitChanged = exitForeign && (
        exitInfo.countryCode !== rt.vpnExitCountry ||
        (exitInfo.countryCode !== rt.exitCountry) ||
        (exitInfo.ip && rt.exitIp && exitInfo.ip !== rt.exitIp));
      if (nowDetected !== rt.vpnDetected || exitChanged) {
        console.log("[ASG] VPN state change:", {
          before: { detected: rt.vpnDetected, country: rt.vpnExitCountry },
          after: { detected: nowDetected, country: exitForeign ? exitInfo.countryCode : null }
        });
        await applyAll(settings, "vpn-change");
      }
    }
    // Reschedule
    scheduleVPNCheck(settings);
  }
});

// ================================================================
// PROXY CHANGE -> FAST EXIT RE-MEASURE
// ================================================================
// Switching the OS/VPN route (or another extension taking/leaving chrome.proxy)
// emits proxy.settings.onChange. The 30 s probe alarm would otherwise leave the
// stale exit IP / country on screen for up to half a minute. Coalesce through
// scheduleGeoRefresh (600 ms debounce) so a switch is reflected within ~1-2 s.
if (chrome.proxy && chrome.proxy.settings && chrome.proxy.settings.onChange &&
    typeof chrome.proxy.settings.onChange.addListener === "function") {
  try {
    chrome.proxy.settings.onChange.addListener(async () => {
      // Our own chrome.proxy.settings.set(...) calls fire this event too; skip
      // them so a settings apply does not trigger an extra network probe.
      if (proxyScanActive) return;
      if (Date.now() - selfProxyWriteAt < 1500) return;
      try {
        const settings = await getSettings();
        if (!settings.enabled || settings.tunnel?.enabled === false) return;
        if ((settings.tunnel?.mode || "system") === "system") {
          // Another extension (e.g. ZoneBlade) took/released chrome.proxy.
          // Re-assert mode:"system" so the OS Arman tunnel wins, then refresh.
          const now = Date.now();
          if (now - lastProxyReconcileAt > 2000) {
            lastProxyReconcileAt = now;
            await applyAll(settings, "vpn-change");
          }
        }
        scheduleGeoRefresh();
      } catch (e) {}
    });
  } catch (e) {
    console.warn("[ASG] proxy.settings.onChange unavailable:", e);
  }
}

// ================================================================
// STORAGE CHANGES
// ================================================================

chrome.storage.onChanged.addListener(async (changes, area) => {
  if (area !== "local") return;
  if (changes.settings) {
    // A message handler (PATCH_SETTINGS / SET_CONFIG / patchSettings / RESET)
    // already writes storage and runs applyAll inline. Chrome still delivers
    // storage.onChanged for that same write; running applyAll a second time
    // serialised behind the first was a major source of the mode-switch delay
    // (two chained applies, two probes). Skip our own echo; external writes
    // (e.g. another context writing storage directly) still apply.
    const incoming = changes.settings.newValue;
    if (lastSettingsWrittenJson && incoming && stableStringify(incoming) === lastSettingsWrittenJson) return;
    const settings = await getSettings();
    await applyAll(settings, "storage-change");
    scheduleProbe(settings);
    scheduleVPNCheck(settings);
  }
});

// ================================================================
// INSTANT FAILURE DETECTION (webRequest)
// ================================================================
// Waiting for the next probe means up to a full interval of a dead tunnel while
// the browser keeps trying. Chrome already reports the exact moment a document
// dies on the proxy, so the kill-switch can be armed from real failures instead
// of from a poll. Only proxy-specific errors count, only for top-level
// documents, and never more than once every few seconds, so a single broken
// site cannot seal the browser.
const PROXY_ERROR_CODES = [
  "net::ERR_PROXY_CONNECTION_FAILED",
  "net::ERR_TUNNEL_CONNECTION_FAILED",
  "net::ERR_MANDATORY_PROXY_CONFIGURATION_FAILED",
  "net::ERR_PROXY_AUTH_UNSUPPORTED"
];
let lastProxyFailureAt = 0;
// Tracks the block state actually installed, so applyAll and the probe alarm do
// not rewrite the same DNR rule on every run (see setBlock). Left null on worker
// restart ON PURPOSE: the block is the security-critical rule, so re-asserting
// it once after a wake is the fail-closed choice (a hydrating value that did not
// match Chrome's real rule state could otherwise skip a needed arm).
let appliedBlock = null;
// The PAC text last handed to Chrome. Re-installing an identical PAC every
// cycle reconfigures the proxy while requests are in flight, which is a real
// source of visible flapping; an unchanged PAC is a no-op. Unlike the block,
// this is a pure optimisation, so it is persisted across the frequent MV3
// service-worker evictions (below) - otherwise every wake re-installed the same
// PAC. chrome.proxy config survives an SW restart, so a restored value reflects
// what Chrome still holds.
let appliedPacData = null;
let appliedProxyMode = null;
// The last Accept-Language / User-Agent header rule actually written. These two
// rules used to be rewritten on EVERY apply (applyAll runs on each probe
// success, ~every 30 s, plus at the top of each probe cycle). Each write is a
// DNR update that re-evaluates in-flight requests, which reads as constant
// reconfiguration - the same harm the PAC and block shadows exist to prevent.
// They are pure optimisations (the header value is deterministic), so an
// unchanged payload is a no-op.
let appliedAlRule = null;
let appliedUaRule = null;
// Hydrate the PAC/proxy-mode shadow from session storage once per worker wake.
// chrome.storage.session is in-memory and is cleared when the browser closes,
// which is exactly when a fresh apply is due.
let appliedStateReady = (async () => {
  try {
    const d = await chrome.storage.session.get("asg-applied-proxy");
    const a = d && d["asg-applied-proxy"];
    if (a) {
      if (typeof a.pac === "string" || a.pac === null) appliedPacData = a.pac;
      if (typeof a.mode === "string" || a.mode === null) appliedProxyMode = a.mode;
    }
  } catch (e) {}
})();
function persistAppliedProxy() {
  try {
    const p = chrome.storage.session.set({
      "asg-applied-proxy": { pac: appliedPacData, mode: appliedProxyMode }
    });
    if (p && typeof p.catch === "function") p.catch(() => {});
  } catch (e) {}
}
// Debounce for proxy-config errors (see sealNow): one profile-wide event must
// not seal the browser on its own.
let lastSealAt = 0;
// Timestamp of our own chrome.proxy.settings.set calls (so proxy.settings.onChange
// can tell self-writes from a VPN/other-extension route change) and debounce for
// re-asserting system mode when a foreign proxy change arrives.
let selfProxyWriteAt = 0;
let lastProxyReconcileAt = 0;

async function noteProxyFailure() {
  if (proxyScanActive) return;
  const now = Date.now();
  if (now - lastProxyFailureAt < 3000) return;
  lastProxyFailureAt = now;

  // Serialised with applyAll/probeCycle so a failure counted here cannot be
  // clobbered by a stale snapshot an in-flight applyAll took before it landed.
  return withStateLock(async () => {
    const settings = await getSettings();
    if (!settings.enabled) return;
    // Tunnel paused: a proxy error belongs to the OS/another extension, not to a
    // route this extension is enforcing. Do not count it and do not block.
    if (settings.tunnel?.enabled === false) return;
    const adv = settings.advanced || {};
    const killSwitch = settings.tunnel?.killSwitch !== false || adv.zeroLeakMode === true;
    if (!killSwitch) return;

    const rt = await getRuntime();
    // A document proxy error only belongs to US when we installed the proxy
    // route ourselves (proxy mode + controlled_by_this_extension). In system
    // mode Arman TUN / OS owns the route and another extension's PAC error must
    // never seal the browser.
    if (!(await proxyOwnedByUs(settings, rt))) return;

    const failTolerance = adv.strictMode === true ? 1 : (settings.tunnel?.failTolerance || 2);
    rt.failCount = (rt.failCount || 0) + 1;
    rt.lastProbeError = "proxy-error";
    if (rt.failCount >= failTolerance) {
      if (adv.strictMode === true) {
        // Strict mode: zero tolerance on a confirmed proxy error is explicit
        // user policy, so seal immediately as before.
        rt.tunnelState = "down";
        console.warn("[ASG] Proxy failure seen on a document - sealing the tunnel");
        await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
      } else {
        // Normal mode: proxy errors on individual documents are common on slow
        // residential exits (one page load times out -> ERR_PROXY_CONNECTION_FAILED).
        // Counting them toward a seal here caused a down/up flap every probe
        // cycle (and a "Tunnel Restored" notification each time) even though the
        // tunnel itself was healthy. Let the probe cycle confirm real outages;
        // the mandatory PAC already fails closed per request.
        rt.proxyErrorCount = (rt.proxyErrorCount || 0) + 1;
      }
    }
    await setRuntime(rt);
  });
}

if (chrome.webRequest && chrome.webRequest.onErrorOccurred &&
    typeof chrome.webRequest.onErrorOccurred.addListener === "function") {
  try {
    chrome.webRequest.onErrorOccurred.addListener((details) => {
      if (!details || details.type !== "main_frame") return;
      if (!PROXY_ERROR_CODES.includes(details.error)) return;
      noteProxyFailure().catch(() => {});
    }, { urls: ["http://*/*", "https://*/*"] });
  } catch (e) {
    console.warn("[ASG] webRequest listener unavailable:", e);
  }
}

// A proxy CONFIGURATION error is different in kind from a connection error:
// Chrome answers a PAC script that fails to load with "DIRECT" for every
// request, i.e. a silent, complete real-IP leak while the UI still says
// "protected". There is nothing to wait for and no tolerance to count - the
// block goes up on the spot. The block rule is evaluated by DNR, not by the
// PAC, so it still stops the request that the PAC just sent DIRECT.
async function sealNow(reason) {
  if (proxyScanActive) return;
  // Serialised with applyAll/probeCycle (see noteProxyFailure).
  return withStateLock(async () => {
    const settings = await getSettings();
    if (!settings.enabled) return;
    if (settings.tunnel?.enabled === false) {
      // Tunnel explicitly paused: onProxyError is a profile-wide event and may be
      // the OS/another extension, not our PAC. Never arm the block here, and
      // clear any stale block so "paused" really means unblocked.
      await setBlock(false, settings.bypass, compatSitesFor(settings.spoof));
      return;
    }
    // onProxyError can fire for a profile-wide reason that has nothing to do with
    // our PAC (another extension, the OS). Count it like a probe failure instead
    // of sealing on the very first event, so a one-off does not drop the whole
    // browser. The mandatory PAC still fails closed on its own in the meantime.
    const adv = settings.advanced || {};
    const rt = await getRuntime();
    // onProxyError is profile-wide: only seal when this extension owns the
    // proxy route. In system mode (Arman TUN / OS / another extension's PAC)
    // our own proxy is not in use, so an error here is not our tunnel failure.
    // Check ownership before updating the debounce timestamp so a foreign error
    // cannot swallow our own error in the following 3 seconds.
    if (!(await proxyOwnedByUs(settings, rt))) return;
    const now = Date.now();
    if (now - lastSealAt < 3000) return;
    lastSealAt = now;
    const failTolerance = adv.strictMode === true ? 1 : (settings.tunnel?.failTolerance || 2);
    rt.failCount = (rt.failCount || 0) + 1;
    rt.lastProbeError = reason;
    if (rt.failCount >= failTolerance) {
      if (adv.strictMode === true) {
        // Strict mode: user explicitly asked for zero tolerance on a confirmed
        // proxy error -> seal immediately.
        rt.tunnelState = "down";
        await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
      } else {
        // Normal mode: onProxyError fires for individual requests (slow
        // residential exits routinely time out one connection). Do not flip the
        // whole tunnel "down" here - that caused an up/down flap every probe
        // cycle with repeated restore notifications. The probe cycle confirms
        // real outages and seals fail-closed; the mandatory PAC already refuses
        // DIRECT fallback for the failed request.
        rt.proxyConfigErrorCount = (rt.proxyConfigErrorCount || 0) + 1;
      }
    }
    await setRuntime(rt);
  });
}

if (chrome.proxy && chrome.proxy.onProxyError &&
    typeof chrome.proxy.onProxyError.addListener === "function") {
  try {
    chrome.proxy.onProxyError.addListener((details) => {
      console.warn("[ASG] Proxy configuration error:", details && details.error);
      sealNow("proxy-config-error").catch(() => {});
    });
  } catch (e) {
    console.warn("[ASG] proxy.onProxyError unavailable:", e);
  }
}

// ================================================================
// PROXY AUTHENTICATION (webRequest.onAuthRequired)
// ================================================================
// An authenticated upstream proxy challenges the browser with 401/407. This
// listener answers that challenge with the saved credentials - and nothing
// else. Three guards keep it from becoming a credential leak:
//   1. details.isProxy must be true, so a website's own 401 is never answered;
//   2. the challenge host:port must equal the proxy we actually configured;
//   3. no username means no answer (nothing to give).
// The permission that makes asyncBlocking legal without webRequestBlocking is
// webRequestAuthProvider (already in manifest.json).
if (chrome.webRequest && chrome.webRequest.onAuthRequired &&
    typeof chrome.webRequest.onAuthRequired.addListener === "function") {
  try {
    chrome.webRequest.onAuthRequired.addListener((details, callback) => {
      (async () => {
        try {
          if (!details || details.isProxy !== true) { callback({}); return; }
          // A proxy 407 proves the listener exists and requires credentials.
          // Record it whenever it is a loopback candidate (including during a
          // read-only scan), but during a scan never send credentials.
          const chal0 = details.challenger || {};
          if (chal0.host && (String(chal0.host).toLowerCase() === "127.0.0.1" || String(chal0.host).toLowerCase() === "localhost") && chal0.port) {
            scanAuthRequiredPorts.add(Number(chal0.port));
          }
          if (proxyScanActive) { callback({}); return; }
          const settings = await getSettings();
          const p = settings.proxy || {};
          if (!p.username || !validHost(p.host) || !validPort(p.port)) { callback({}); return; }
          const chal = details.challenger || {};
          const norm = (h) => String(h == null ? "" : h).replace(/^\[|\]$/g, "").toLowerCase();
          if (!chal.host || !chal.port) { callback({}); return; }
          const matchSaved = norm(chal.host) === norm(p.host) && Number(chal.port) === Number(p.port);
          const matchScan = !!(scanAuthTarget && norm(chal.host) === norm(scanAuthTarget.host) && Number(chal.port) === Number(scanAuthTarget.port));
          if (!matchSaved && !matchScan) { callback({}); return; }
          callback({ authCredentials: { username: String(p.username), password: String(p.password || "") } });
        } catch (e) {
          try { callback({}); } catch (e2) {}
        }
      })();
    }, { urls: ["<all_urls>"] }, ["asyncBlocking"]);
  } catch (e) {
    console.warn("[ASG] onAuthRequired listener unavailable:", e);
  }
}

// ================================================================
// CONTENT SCRIPT INJECTION (webNavigation)
// ================================================================

async function injectContentScript(tabId, frameId = 0, frameUrl = null) {
  try {
    // Config delivery only - no file injection here. manifest.json already runs
    // inject-loader.js (ISOLATED) and spoof.js (MAIN, document_start) in every
    // frame, so the code side is guaranteed to be armed before any page script.
    const settings = await getSettings();
    const rt = await getRuntime();
    // Use the frame URL if provided, otherwise get it from the tab
    let host = "";
    if (frameUrl) {
      try { host = new URL(frameUrl).hostname; } catch (_) {}
    }
    // Compute site-specific config (handles compat sites like YouTube)
    const siteCfg = settings.enabled !== false ? computeSiteCfg(host, settings, rt) : { disabled: true, host };
    // The document-start config must carry the same exit facts as the later
    // broadcast, otherwise a page configured here filters its WebRTC SDP with
    // no exit IP and simply strips the candidate instead of replacing it with
    // the tunnel's address. That made the first load and every later reload
    // disagree on the same site.
    const measured = rt.measuredExit || (rt.exitIp ? {
      ip: rt.exitIp, countryCode: rt.exitCountry
    } : null);
    const spoofCfg = {
      enabled: settings.enabled !== false,
      autoProfile: settings.spoof?.autoProfile !== false,
      timezone: siteCfg.timezone,
      language: siteCfg.language,
      languages: siteCfg.languages || buildLanguages(siteCfg.language),
      acceptLanguage: siteCfg.acceptLanguage,
      geolocation: siteCfg.geolocation,
      geoLat: siteCfg.geoLat,
      geoLng: siteCfg.geoLng,
      geoMode: siteCfg.geolocation,
      webrtcMask: siteCfg.webrtcMask,
      canvasNoise: siteCfg.canvasNoise,
      webglSpoof: siteCfg.webglSpoof,
      webglVendor: siteCfg.webglVendor,
      webglRenderer: siteCfg.webglRenderer,
      audioNoise: siteCfg.audioNoise,
      clientRectsNoise: siteCfg.clientRectsNoise,
      fontFingerprintNoise: siteCfg.fontFingerprintNoise,
      screenResolutionSpoof: siteCfg.screenResolutionSpoof,
      screenWidth: siteCfg.screenWidth,
      screenHeight: siteCfg.screenHeight,
      devicePixelRatio: siteCfg.devicePixelRatio,
      colorDepth: siteCfg.colorDepth,
      timezoneSpoof: siteCfg.timezoneSpoof,
      languageSpoof: siteCfg.languageSpoof,
      platformSpoof: siteCfg.platformSpoof,
      platform: siteCfg.platform,
      hardwareConcurrency: siteCfg.hardwareConcurrency,
      deviceMemory: siteCfg.deviceMemory,
      // Per-install salt: the document-start config must carry the same noise
      // salt as the later broadcast, or the first load and every reload would
      // perturb the canvas/audio differently on the same site.
      installId: await getInstallId(),
      // Exit facts + WebRTC exit spoofing have to reach the document-start
      // config too, not only the later broadcast. Without them spoof.js strips
      // the SDP candidates instead of replacing them with the exit address, and
      // redactGetStats() bails - so the first load and the later reload of the
      // same site behaved differently. Adding them makes the two paths agree.
      webrtcSpoofExit: siteCfg.webrtcSpoofExit,
      tunnelMode: settings.tunnel?.mode || "system",
      exitIp: measured?.ip || null,
      exitCountry: measured?.countryCode || rt.exitCountry || null,
      exitIpFamily: measured?.ipFamily || "IPv4",
      disabled: siteCfg.disabled
    };
    // Cache this host's config for the document_start fast bridge.
    rememberQuickSpoofCfg(host, { ...spoofCfg, host: String(host || "").toLowerCase() });

    // First load spoof.js (it defines installSpoofs on window)
    // Delivery only: the manifest content script has already run spoof.js in
    // this frame at document_start. Re-injecting the file here would create a
    // second closure that re-patches the first one's work.
    await chrome.scripting.executeScript({
      target: { tabId, frameIds: [frameId] },
      func: (cfg) => {
        // Symbol-keyed slot (see spoof.js): never visible to
        // Object.getOwnPropertyNames(window).
        const slot = Symbol.for("__asgBootstrap");
        const d = Object.getOwnPropertyDescriptor(window, slot);
        if (d && typeof d.set === "function") window[slot] = cfg;
      },
      args: [spoofCfg],
      world: "MAIN"
    });

    console.log("[ASG] Injected content script into tab", tabId, "frame", frameId);
  } catch (e) {
    // Ignore errors for chrome:// URLs, extension pages, etc.
    if (!String(e).includes("Cannot access") && !String(e).includes("Invalid tab")) {
      console.warn("[ASG] Content script injection failed:", e);
    }
  }
}

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (!/^https?:/.test(details.url)) return;
  // Top-level navigation: refresh exit spec if the VPN IP/country changed
  // while the user was idle or after a server switch (TUN switches emit no
  // chrome.proxy event). Throttled in refreshExitOnActivity.
  if (details.frameId === 0) refreshExitOnActivity();

  // Sub-frames are configured too, not just the top document. The manifest arms
  // spoof.js in every frame, but a frame without a config stays unspoofed - an
  // embedded player or a payment iframe reporting the machine's real timezone
  // and language is exactly as telling as the top page doing it.
  await injectContentScript(details.tabId, details.frameId || 0, details.url);
});

// Also inject for sub-frames
chrome.webNavigation.onCreatedNavigationTarget.addListener(async (details) => {
  // Wait a bit for the new tab to be ready, then inject
  setTimeout(() => injectContentScript(details.tabId, 0, details.url), 100);
});

// Inject into existing tabs on startup/install
async function injectIntoAllTabs() {
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (tab.url && /^https?:/.test(tab.url)) {
        await injectContentScript(tab.id, 0, tab.url);
      }
    }
  } catch (e) {
    console.warn("[ASG] Bulk injection failed:", e);
  }
}

// Tab activation/focus: user is about to look at the popup or a page; refresh
// the exit spec in the background if it changed (throttled, cheap quick probe).
if (chrome.tabs && chrome.tabs.onActivated && typeof chrome.tabs.onActivated.addListener === "function") {
  try {
    chrome.tabs.onActivated.addListener(() => { refreshExitOnActivity(); });
  } catch (e) {}
}
if (chrome.windows && chrome.windows.onFocusChanged && typeof chrome.windows.onFocusChanged.addListener === "function") {
  try {
    chrome.windows.onFocusChanged.addListener((winId) => {
      if (winId !== chrome.windows.WINDOW_ID_NONE) refreshExitOnActivity();
    });
  } catch (e) {}
}

// ================================================================
// STARTUP
// ================================================================

chrome.runtime.onStartup.addListener(async () => {
  try {
    const settings = await getSettings();
    await applyAll(settings, "startup");
    scheduleProbe(settings);
    scheduleVPNCheck(settings);
    await injectIntoAllTabs();
  } catch (e) {
    console.error("[ASG] Startup failed:", e);
  }
});

chrome.runtime.onInstalled.addListener(async (details) => {
  try {
    const settings = await getSettings();
    await applyAll(settings, details.reason === "install" ? "install" : "update");
    scheduleProbe(settings);
    scheduleVPNCheck(settings);
  } catch (e) {
    console.error("[ASG] Install/update failed:", e);
  }
});

// Handle service worker errors to prevent silent crashes (browser only)
if (typeof self !== "undefined" && typeof self.addEventListener === "function") {
  self.addEventListener("error", (e) => {
    console.error("[ASG] Uncaught error:", e.error || e.message);
  });

  self.addEventListener("unhandledrejection", (e) => {
    console.error("[ASG] Unhandled rejection:", e.reason);
    e.preventDefault(); // Prevent default handling that could terminate the worker
  });
}

// Export for testing (Node harness)
function __hooks() {
  return {
    SETTINGS_KEY,
    RUNTIME_KEY,
    DEFAULT_SETTINGS,
    GEO_PROFILES,
    TZ_BY_COUNTRY,
    LANG_BY_COUNTRY,
    IRANIAN_DOMAINS,
    DNR_BLOCK_ID,
    DNR_AL_ID,
    DNR_PROBE_ALLOW_ID,
    PROBE_DOMAINS,
    getInstallId,
    registeredCountryFromRdap,
    classifyExitQuality,
    challengeRisk,
    exitNodeQuality,
    probeRegistry,
    PROBE_ALARM,
    VPN_CHECK_ALARM,
    DNR_RESOURCE_TYPES,
    PROXY_SCHEMES,
    WEBRTC_POLICIES,
    GEO_MODES,
    deepMerge,
    validTz,
    validPort,
    validHost,
    validLang,
    normalizeBypass,
    hostMatches,
    isIranianHost,
    buildPacScript,
    effectiveProfile,
    getGeoProfile,
    alignProfileToHost,
    hostOsFamily,
    buildAcceptLanguage,
    acceptLanguageHeader,
    buildLanguages,
    getSettings,
    getRuntime,
    applyAll,
    probeCycle,
    probeExitEndpoints,
    coherentExit,
    agreedValue,
    invalidateVPNCache,
    scheduleGeoRefresh,
    buildChecks,
    setBlock,
    applyAcceptLanguage,
    preProfileAcceptLanguage,
    preProfileSeal,
    sealAcceptLanguage,
    headerExemptDomains,
    blockExemptDomains,
    detectSystemVPN,
    probeVPNExitCountry,
    desiredRouteKind,
    proxyIsRoute,
    tunnelIntent,
    proxyOwnedByUs,
    sealNow,
    noteProxyFailure,
    isRealCountryCode,
    scheduleProbe,
    scheduleVPNCheck,
    computeSiteCfg,
    patchSettings,
    isIranianHost,
    DEFAULT_COMPAT_SITES,
    compatSitesFor,
    validateAndSanitizeSettings,
    PROTECTION_PRESETS,
    DEFAULT_PROTECTION_LEVEL,
    protectionPreset,
    applyProtectionPreset,
    hostOverrideFor,
    levelMatchesSettings,
    protectionPayload,
    recentExit,
    hydrateExitCache,
    EXIT_CACHE_TTL_MS,
    exitSpecChanged,
    refreshExitOnActivity,
    getCachedSpoofCfg,
    rememberQuickSpoofCfg,
    detectResidentialProxyPort,
    probePortHttpProxy,
    probePortAnyProxy,
    classifyLocalPortResponse,
    probeExitViaPac,
    deepScanProxyPorts,
    scanLocalVpnPorts,
    classifyProxyProvider,
    pacDirectiveForProxy,
    SELF_SETTINGS_ECHO_MS,
    MODE_SWITCH_PROBE_TIMEOUT_MS,
    probeResidentialPort,
    isResidentialProxyResponse,
    commitSettingsAndApply,
    applyChromeProxy,
    verifyAppliedProxy,
    get routeGeneration() { return routeGeneration; },
    abortActiveProbes,
    get activeProbeCount() { return activeProbeAborts.size; },
    get selfSettingsWriteAt() { return selfSettingsWriteAt; }
  };
}

// Also export on self for browser context
self.ASG = __hooks();