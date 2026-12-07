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
//  - chrome.proxy.settings NEVER uses clear(); disabled => {mode:"direct"}.
//  - VPN detection takes precedence over configured proxy when active.
//  - chrome.scripting.executeScript installs spoof via installSpoofs(cfg)
//    in MAIN world (one-shot closure, no message bridge).
// ================================================================

"use strict";

const SETTINGS_KEY = "settings";
const RUNTIME_KEY = "runtime";
const SETTINGS_VERSION = 2;

const DNR_BLOCK_ID = 100;
const DNR_AL_ID = 101;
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9"],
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 16,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 16,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "80.67.169.12"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce GTX 1070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 16,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "212.159.6.9"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 16,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "185.95.218.42"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [2560, 1440],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 32,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "194.18.255.1"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 16,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "1.2.3.4"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 12,
    deviceMemory: 32,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "1.1.1.2"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 16,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 16,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "1.1.1.2"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 16,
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
    dnsServers: ["8.8.8.8", "1.1.1.1", "9.9.9.9", "77.88.8.8"],
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11 vs_5_0 ps_5_0, D3D11)",
    screenResolution: [1920, 1080],
    devicePixelRatio: 1,
    colorDepth: 24,
    hardwareConcurrency: 8,
    deviceMemory: 16,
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
//     nothing that changes layout, geometry or GPU strings is switched on
//     until 6/7, and the strict probe tolerance only appears at 9/10.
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
  { level: 1, name: "سبک", webrtcMask: false, canvasNoise: false, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 4, probeIntervalSec: 30,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 2 - + ماسک کاندیداهای WebRTC
  { level: 2, name: "سبک+", webrtcMask: true, canvasNoise: false, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 4, probeIntervalSec: 30,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 3 - + نویز کانواس
  { level: 3, name: "پایه", webrtcMask: true, canvasNoise: true, audioNoise: false,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 3, probeIntervalSec: 25,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 4 - + نویز صدا
  { level: 4, name: "پایه+", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 3, probeIntervalSec: 20,
    enforceProfile: false, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 5 - پیش‌فرض: + الزام هم‌خوانی پروفایل (بدون شکستن سایت)
  { level: 5, name: "متعادل", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: false, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 15,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 6 - + نویز ابعاد عناصر
  { level: 6, name: "متعادل+", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: true, fontNoise: false, webglSpoof: false, screenSpoof: false,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 15,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 7 - + نویز فونت و اسپوف WebGL
  { level: 7, name: "قوی", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: true, fontNoise: true, webglSpoof: true, screenSpoof: false,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 12,
    enforceProfile: true, zeroLeakMode: false, strictMode: false, compatForcedOff: false },
  // level 8 - + اسپوف رزولوشن صفحه + بستن حفرهٔ compat
  { level: 8, name: "قوی+", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: true, fontNoise: true, webglSpoof: true, screenSpoof: true,
    geolocation: "proxy", failTolerance: 2, probeIntervalSec: 10,
    enforceProfile: true, zeroLeakMode: true, strictMode: false, compatForcedOff: true },
  // level 9 - + بلاک جئولوکیشن + تحمل صفر خطا
  { level: 9, name: "حداکثری", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: true, fontNoise: true, webglSpoof: true, screenSpoof: true,
    geolocation: "block", failTolerance: 1, probeIntervalSec: 6,
    enforceProfile: true, zeroLeakMode: true, strictMode: false, compatForcedOff: true },
  // level 10 - پارانویا: + حالت سخت + تازه‌سازی تهاجمی
  { level: 10, name: "پارانویا", webrtcMask: true, canvasNoise: true, audioNoise: true,
    clientRectsNoise: true, fontNoise: true, webglSpoof: true, screenSpoof: true,
    geolocation: "block", failTolerance: 1, probeIntervalSec: 4,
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

// The plain, non-level parts of the configuration. Level-controlled keys are
// deliberately absent here: applyProtectionPreset() writes them, which keeps
// DEFAULT_SETTINGS and PROTECTION_PRESETS from ever disagreeing.
const BASE_SETTINGS = {
  version: SETTINGS_VERSION,
  enabled: true,
  vpnAutoAdapt: true,
  tunnel: {
    mode: "system",
    killSwitch: true,
    notify: true,
    probeIntervalSec: 15,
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
    // Compat mode is a breach in the uniform story (listed sites go DIRECT and
    // keep the real Accept-Language), so it is off unless the user asks for it.
    compatMode: false
  },
  webrtc: {
    policy: "disable_non_proxied_udp"
  },
  advanced: {}
};

const DEFAULT_SETTINGS = applyProtectionPreset(BASE_SETTINGS, DEFAULT_PROTECTION_LEVEL);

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
function validPort(p) { const n = Number(p); return Number.isInteger(n) && n > 0 && n < 65536; }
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

function buildPacScript(proxyCfg, bypassList, compatSites) {
  const { scheme, host, port } = proxyCfg;
  // PAC proxy-list grammar is "<KEYWORD> host:port" - NOT a URL. Chrome splits
  // the returned string on ";", reads the first token as a scheme keyword and
  // the second as host:port. "socks5://127.0.0.1:10808" therefore parses as an
  // unknown keyword with no argument, the entry is dropped, the proxy list ends
  // up empty and the request goes DIRECT - a silent leak, the opposite of the
  // fail-closed design. Verified empirically in test/pac-proxy-proof.mjs.
  const PAC_KEYWORD = { socks5: "SOCKS5", socks4: "SOCKS4", socks: "SOCKS", http: "PROXY", https: "PROXY", quic: "QUIC" };
  const keyword = PAC_KEYWORD[String(scheme || "").toLowerCase()] || "PROXY";
  const pacHost = String(host || "").indexOf(":") !== -1 && !/^\[.+\]$/.test(String(host))
    ? `[${host}]` : String(host);
  const proxyDirective = `${keyword} ${pacHost}:${port}`;
  const bypass = (bypassList || []).map(h => `"${h.replace(/"/g, '\\"')}"`).join(", ");
  // COMPAT-OPT-IN: this list used to be baked in unconditionally, which sent
  // Google/YouTube/GitHub/Microsoft-login DIRECT while every other request went
  // through the tunnel. On the wire that is a real-IP leak on exactly the sites
  // most likely to correlate it with the spoofed language, and it contradicts
  // the promise that every host sees the same geo story. It is now empty unless
  // the user turns compat mode on, so the default PAC has no hole in it.
  const compat = (Array.isArray(compatSites) ? compatSites : []).map(d => `"${d}"`).join(",\n    ");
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

  // Plain hostnames (no dots) -> DIRECT (local intranet)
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

function getGeoProfile(countryCode) {
  const cc = (countryCode || "").toUpperCase();
  if (GEO_PROFILES[cc]) return { ...GEO_PROFILES[cc] };

  // Fallback: build minimal profile from legacy maps
  const tz = TZ_BY_COUNTRY[cc] || "UTC";
  const lang = LANG_BY_COUNTRY[cc] || "en-US";
  return {
    timezone: tz,
    locale: lang,
    acceptLanguage: buildAcceptLanguage(lang),
    coordinates: { lat: 0, lng: 0 },
    city: "Unknown",
    country: cc,
    countryCode: cc,
    ispPatterns: [],
    asnPatterns: [],
    dnsServers: ["8.8.8.8", "1.1.1.1"],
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

function effectiveProfile(settings, measuredExit) {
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
    return {
      timezone: sp.timezone || geo.timezone,
      language: sp.language || geo.locale,
      languages: sp.language ? [sp.language] : [geo.locale, "en-US"],
      acceptLanguage: sp.language ? buildAcceptLanguage(sp.language) : geo.acceptLanguage,
      geolocation: geoMode,
      geoLat: geoMode === "proxy" && geo.coordinates ? geo.coordinates.lat : null,
      geoLng: geoMode === "proxy" && geo.coordinates ? geo.coordinates.lng : null,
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
    };
  }
  // Manual profile - fallback to neutral defaults when no geo
  const tz = sp.timezone || "UTC";
  const lang = sp.language || "en-US";
  return {
    timezone: validTz(tz) ? tz : "UTC",
    language: validLang(lang) ? lang : "en-US",
    languages: validLang(lang) ? [lang, "en-US"] : ["en-US"],
    acceptLanguage: buildAcceptLanguage(validLang(lang) ? lang : "en-US"),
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
  };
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
const EXIT_PROBE_TIMEOUT_MS = 2500;
// A measured exit stays usable for this long. The probe alarm re-measures
// every few seconds anyway; this only exists so a toggle or popup open
// never has to wait for a network round trip.
const EXIT_CACHE_TTL_MS = 10 * 60 * 1000;

// Interface names are the reliable VPN signal across platforms. Address
// prefixes are limited to subnets that never appear on a normal LAN:
// OpenVPN's 10.8.0.0/24 and the 198.18.0.0/15 benchmarking range used by
// tun-mode proxies. Broad 10.x/172.16.x checks misread home networks.
const VPN_NAME_PATTERNS = [
  "tun", "tap", "vpn", "wireguard", "wintun", "utun", "ipsec", "openvpn",
  "proton", "mullvad", "nord", "expressvpn", "surfshark", "cyberghost",
  "tailscale", "zerotier", "hamachi", "softether", "l2tp", "pptp",
  "clash", "sing-box", "singbox", "nekoray", "v2ray", "outline", "shadowsocks", "psiphon"
];
const VPN_ADDRESS_PREFIXES = ["10.8.", "198.18.", "198.19."];
// Triggers that must observe the live network instead of the cache.
const VPN_FRESH_TRIGGERS = new Set([
  "startup", "install", "update", "vpn-change", "vpn-exit-change", "geo-refresh", "manual-apply"
]);

// Last measured exit and when it was measured, for instant re-application.
let lastKnownVPNExit = null;
let lastKnownVPNExitAt = 0;

async function detectSystemVPN(forceFresh = false) {
  // Return cached result if valid and not forced
  if (!forceFresh && vpnDetectionCache.result && (Date.now() - vpnDetectionCache.timestamp) < vpnDetectionCache.ttl) {
    return vpnDetectionCache.result;
  }

  try {
    // On Windows, chrome.system.network.getNetworkInterfaces may not be available
    // We'll also check for VPN by probing the exit IP directly
    let interfaces = [];

    if (chrome.system?.network?.getNetworkInterfaces) {
      interfaces = await new Promise((resolve) => {
        chrome.system.network.getNetworkInterfaces(resolve);
      });
    }

    const vpnInterfaces = [];
    for (const iface of interfaces) {
      const name = (iface.name || "").toLowerCase();
      const type = (iface.type || "").toLowerCase();
      const address = iface.address || "";

      const isVPN =
        type === "vpn" ||
        VPN_NAME_PATTERNS.some((p) => name.includes(p)) ||
        VPN_ADDRESS_PREFIXES.some((p) => address.startsWith(p));

      if (isVPN && address && iface.prefixLength) {
        vpnInterfaces.push({
          name: iface.name,
          address: address,
          prefixLength: iface.prefixLength,
          type: iface.type
        });
      }
    }

    let result;
    if (vpnInterfaces.length === 0) {
      result = { detected: false, interfaces: [] };
    } else {
      result = {
        detected: true,
        interfaces: vpnInterfaces,
        primaryInterface: vpnInterfaces[0]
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
    return { detected: false, interfaces: [], error: String(e) };
  }
}

// Invalidate VPN detection cache (call when network changes)
function invalidateVPNCache() {
  vpnDetectionCache = { timestamp: 0, result: null, ttl: 60000 };
}

// Exit-geo endpoints, richest first. ipify is last because it only reports
// the address, which cannot identify a country on its own.
const EXIT_ENDPOINTS = [
  {
    url: "https://ipapi.co/json/",
    parse: (d) => ({ cc: d.country_code || d.countryCode, country: d.country_name, city: d.city, ip: d.ip, isp: d.org || d.isp, lat: d.latitude, lng: d.longitude })
  },
  {
    url: "https://ipinfo.io/json",
    parse: (d) => {
      const loc = String(d.loc || "").split(",");
      return { cc: d.country, country: d.country, city: d.city, ip: d.ip, isp: d.org, lat: loc[0], lng: loc[1] };
    }
  },
  {
    url: "https://ifconfig.me/all.json",
    parse: (d) => ({ cc: d.country_code, country: d.country, city: d.city, ip: d.ip_addr, isp: d.isp, lat: d.latitude, lng: d.longitude })
  },
  { url: "https://api.ipify.org?format=json", parse: (d) => ({ ip: d.ip }) }
];

function toFiniteOrNull(value) {
  const n = parseFloat(value);
  return Number.isFinite(n) ? n : null;
}

async function fetchExitEndpoint(ep) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), EXIT_PROBE_TIMEOUT_MS);
  try {
    const resp = await fetch(ep.url, { signal: controller.signal, cache: "no-store", credentials: "omit" });
    if (!resp.ok) return null;
    const parsed = ep.parse(await resp.json());
    return {
      countryCode: (parsed.cc || "").toUpperCase() || null,
      country: parsed.country || parsed.cc || null,
      city: parsed.city || "",
      ip: parsed.ip || "",
      isp: parsed.isp || "",
      lat: toFiniteOrNull(parsed.lat),
      lng: toFiniteOrNull(parsed.lng),
      source: ep.url
    };
  } catch (e) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// All endpoints are queried in parallel, so a dead or blocked provider costs
// nothing beyond the shared deadline. An Iranian answer wins outright: if any
// endpoint sees the real address, nothing is being tunnelled and we must not
// teach the profile a foreign country.
async function probeExitEndpoints() {
  const results = (await Promise.all(EXIT_ENDPOINTS.map(fetchExitEndpoint))).filter(Boolean);
  const iranian = results.find((r) => r.countryCode === "IR");
  if (iranian) return { ...iranian, leak: true };
  const best = results.find((r) => r.countryCode) || results.find((r) => r.ip) || null;
  if (best && best.countryCode) {
    lastKnownVPNExit = best;
    lastKnownVPNExitAt = Date.now();
  }
  return best;
}

// The last measured exit, if it is recent enough to act on without asking
// the network again. Used to keep UI-driven re-applies instant.
function recentExit(maxAgeMs) {
  if (!lastKnownVPNExit || Date.now() - lastKnownVPNExitAt >= maxAgeMs) return null;
  return lastKnownVPNExit;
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

async function getSettings() {
  const data = await chrome.storage.local.get(SETTINGS_KEY);
  const merged = deepMerge(DEFAULT_SETTINGS, data[SETTINGS_KEY] || {});
  return validateAndSanitizeSettings(merged);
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

  // Validate bypass list
  if (!Array.isArray(out.bypass) || out.bypass.length === 0) {
    out.bypass = [...DEFAULT_SETTINGS.bypass];
  }
  // Ensure Iranian domains are in bypass (including digikala.com)
  const hasIranBypass = out.bypass.some(b => b.includes(".ir") || b === "ir" || b === "digikala.com");
  if (!hasIranBypass) {
    const iranianDefaults = DEFAULT_SETTINGS.bypass.filter(b => b.includes(".ir") || b === "ir" || b === "digikala.com");
    out.bypass = [...out.bypass, ...iranianDefaults];
  }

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
  out.protection = prot;

  return out;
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
    if (d.includes(":") || /^[\d.]+$/.test(d)) continue;
    out.add(d);
  }
  return [...out];
}

async function setBlock(block, bypass, compatList) {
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
      }],
      // Only the block rule is ours to replace here. The header rule must
      // survive: nothing re-installs it on the probe-failure paths, so
      // removing it here left a page loading with the spoofed JS identity and
      // the machine's real Accept-Language until the next applyAll.
      removeRuleIds: [DNR_BLOCK_ID]
    });
  } else {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [DNR_BLOCK_ID]
    });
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
  if (geo && geo.acceptLanguage) return { value: geo.acceptLanguage, source: "profile", cc };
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

async function applyAll(settings, trigger = "init", probeMeasuredExit = null) {
  // If settings not passed (test harness), fetch from storage
  if (!settings) {
    settings = await getSettings();
  }
  const rt = await getRuntime();
  const enabled = settings.enabled !== false;
  const vpnAutoAdapt = settings.vpnAutoAdapt !== false;
  const tunnel = settings.tunnel || {};
  const adv = settings.advanced || {};
  // Zero-leak mode makes the kill-switch non-optional: it exists to stop a
  // leak, so it must also apply when the seal is armed from this side.
  const killSwitch = tunnel.killSwitch !== false || adv.zeroLeakMode === true;
  const proxy = settings.proxy || {};
  const tunnelMode = tunnel.mode || "system";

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
  // True when the exit above was measured by a live probe in this call (or came
  // straight out of a probe-success cycle). Only then may it decide that the
  // tunnel is up: a cached exit describes the past, and the tunnel could have
  // died since.
  let exitFresh = false;

  // The probe cycle already measured the exit; reusing it avoids a second
  // network round trip on every alarm tick.
  const reusedExit = (trigger === "probe-success" || trigger === "vpn-probe") && probeMeasuredExit ? probeMeasuredExit : null;

  if (reusedExit && trigger === "probe-success") {
    measuredExit = reusedExit;
    exitFresh = true;
    vpnAdapterActive = false;
    vpnDetected = rt.vpnDetected || false;
    vpnInterface = rt.vpnInterface;
    vpnExitCountry = rt.vpnExitCountry;
  } else if (enabled && vpnAutoAdapt && tunnelMode === "system") {
    // System VPN mode: detect and use system VPN interface
    // A live tunnel outranks the configured proxy. Only the triggers that
    // must see the current network force a fresh scan; everything else uses
    // the 60 s cache so opening the popup or flipping a switch stays instant.
    const vpnInfo = await detectSystemVPN(VPN_FRESH_TRIGGERS.has(trigger));
    if (vpnInfo.detected) {
      const exitInfo = reusedExit || (await probeVPNExitCountry());
      if (!reusedExit) exitFresh = true;
      if (exitInfo && exitInfo.countryCode === "IR") {
        // Interface may be up, but the traffic still leaves from Iran. Do not
        // fall through to the proxy either - that would just relabel a leak.
        console.warn("[ASG] Tunnel interface up but exit is Iran - not tunnelled");
        vpnDetected = true;
        vpnInterface = vpnInfo.primaryInterface?.name || "unknown";
      } else {
        vpnDetected = true;
        vpnAdapterActive = true;
        vpnInterface = vpnInfo.primaryInterface?.name || "unknown";
        vpnExitCountry = exitInfo?.countryCode || lastKnownVPNExit?.countryCode || null;
        if (exitInfo) measuredExit = { ...exitInfo, source: "vpn-probe" };
      }
    }
  }

  // No tunnel of its own: measure the exit through whatever is configured.
  let realIp = rt.realIp || null;
  if (!vpnAdapterActive && enabled && !measuredExit) {
    // Flipping a switch or saving options must not wait on the network; the
    // probe alarm keeps the cached exit current anyway.
    const cached = VPN_FRESH_TRIGGERS.has(trigger) ? null : recentExit(EXIT_CACHE_TTL_MS);
    const exitInfo = reusedExit || cached || (await probeExitEndpoints());
    if (!reusedExit && !cached) exitFresh = true;
    if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
      measuredExit = { ...exitInfo, source: proxyConfigValid(proxy) ? "proxy-probe" : "direct-probe" };
      if (!proxyConfigValid(proxy) && tunnelMode === "system") {
        // Foreign exit with no proxy configured: a system tunnel is carrying
        // the traffic even though no VPN interface was visible.
        vpnDetected = true;
        vpnAdapterActive = true;
        vpnExitCountry = exitInfo.countryCode;
      }
    } else if (exitInfo && exitInfo.countryCode === "IR") {
      realIp = exitInfo.ip || realIp;
    }
  }

  // Build effective spoof profile
  const profile = effectiveProfile(settings, measuredExit);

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
  } else if (proxyConfigValid(proxy)) {
    tunnelState = "warmup"; // Will be updated by probe cycle
  } else {
    tunnelState = "cfg";
  }

  // FAIL-CLOSED: Install kill-switch block BEFORE proxy/probes when proxy is configured
  // This ensures no traffic leaks during warmup
  const hasProxyOrVPN = vpnAdapterActive || proxyConfigValid(proxy);
  if (killSwitch && enabled && hasProxyOrVPN) {
    await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
  } else {
    await setBlock(false, settings.bypass, compatSitesFor(settings.spoof));
  }

  let proxyApplied = false;
  if (enabled && hasProxyOrVPN) {
    // A live system tunnel already carries every connection. Layering the
    // extension's proxy on top would route a tunnelled connection through a
    // second hop - slower, and it defeats the exit the profile is built for.
    let effectiveProxy = null;

    if (tunnelMode === "proxy") {
      // Proxy VPN mode: always use configured proxy if valid
      effectiveProxy = proxyConfigValid(proxy) ? proxy : null;
    } else {
      // System VPN mode: system VPN takes precedence
      effectiveProxy = vpnAdapterActive ? null : proxyConfigValid(proxy) ? proxy : null;
    }

    if (effectiveProxy) {
      const pac = buildPacScript(effectiveProxy, settings.bypass || [], compatSitesFor(settings.spoof));
      try {
        await chrome.proxy.settings.set({ value: { mode: "pac_script", pacScript: { data: pac } }, scope: "regular" });
        proxyApplied = true;
      } catch (e) {
        console.error("[ASG] Proxy set failed:", e);
        // Keep tunnelState as cfg; do NOT clear the early block - fail-closed
        tunnelState = "cfg";
      }
    } else {
      // VPN active but no user proxy configured - use direct (system VPN handles routing)
      try {
        await chrome.proxy.settings.set({ value: { mode: "direct" }, scope: "regular" });
        proxyApplied = true;
      } catch (e) {
        console.error("[ASG] Proxy direct failed:", e);
        tunnelState = "cfg";
      }
    }
  } else {
    try {
      await chrome.proxy.settings.set({ value: { mode: "direct" }, scope: "regular" });
      proxyApplied = true;
    } catch (e) {
      console.error("[ASG] Proxy direct failed:", e);
    }
  }

  // If proxy setup failed and killSwitch is active, ensure block stays on
  // (fail-closed: no tunnel = block traffic)
  if (!proxyApplied && killSwitch && enabled && hasProxyOrVPN) {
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

  // Kill-switch state already set above; update based on tunnel state
  const isWarmupOrDown = tunnelState === "warmup" || tunnelState === "down";
  if (killSwitch && enabled && isWarmupOrDown && hasProxyOrVPN) {
    await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
  } else {
    await setBlock(false, settings.bypass, compatSitesFor(settings.spoof));
  }

  // Apply Accept-Language header after kill-switch
  await applyAcceptLanguage(profile.acceptLanguage, enabled);

  // Update runtime - compute checks before creating newRt to avoid circular reference
  const rtForChecks = { ...rt, tunnelState };
  const checks = buildChecks(settings, profile, measuredExit, vpnDetected, vpnAdapterActive, rtForChecks);
  // Preserve last known exit data when disabled or no new measurement
  const newRt = {
    ...rt,
    tunnelState,
    exitIp: measuredExit?.ip || rt.exitIp,
    exitCountry: measuredExit?.countryCode || rt.exitCountry,
    exitCity: measuredExit?.city || rt.exitCity,
    exitTimezone: measuredExit?.timezone || profile.timezone || rt.exitTimezone,
    exitLanguage: measuredExit?.language || profile.language || rt.exitLanguage,
    exitLat: measuredExit?.lat || rt.exitLat,
    exitLng: measuredExit?.lng || rt.exitLng,
    exitIsp: measuredExit?.isp || rt.exitIsp,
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
    vpnDetected,
    vpnAdapterActive,
    vpnInterface,
    vpnExitCountry,
    alSealHistory: Array.isArray(rt.alSealHistory) ? rt.alSealHistory : [],
    profileMatched: measuredExit ? true : null,
    lastProbe: Date.now(),
    realIp: realIp || rt.realIp || null
  };
  await setRuntime(newRt);

  // Broadcast spoof config to all content scripts (MAIN world via executeScript)
  await broadcastSpoofConfig(profile, settings, measuredExit);

  // Notify popup if open
  try {
    chrome.runtime.sendMessage({ type: "RUNTIME_UPDATED", runtime: newRt }).catch(() => {});
    chrome.runtime.sendMessage({ type: "VPN_STATUS", ...newRt }).catch(() => {});
  } catch (e) {}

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

async function broadcastSpoofConfig(profile, settings, measuredExit) {
  const enabled = settings.enabled !== false;

  try {
    // Query active HTTP(S) tabs with their frames to inject per-frame
    const tabs = await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] });
    for (const tab of tabs) {
      if (!tab.id || !tab.url || !/^https?:/.test(tab.url)) continue;

      // Get frames for this tab to inject individually
      const frames = await chrome.webNavigation.getAllFrames({ tabId: tab.id });
      if (!frames || frames.length === 0) continue;

      const injectedDocs = await getInjectedDocuments(tab.id);

      for (const frame of frames) {
        // Skip if already injected in this document
        if (frame.documentId && injectedDocs.includes(frame.documentId)) {
          continue;
        }

        // Compute site-specific config for this frame's URL
        let frameHost = "";
        if (frame.url) {
          try { frameHost = new URL(frame.url).hostname; } catch (_) {}
        }
        const rt = await getRuntime();
        const siteCfg = enabled ? computeSiteCfg(frameHost, settings, rt) : { disabled: true, host: frameHost };

        // Build frame-specific config with site-specific adjustments
        const frameCfg = {
          enabled: enabled,
          autoProfile: settings.spoof?.autoProfile !== false,
          timezone: siteCfg.timezone,
          language: siteCfg.language,
          languages: siteCfg.languages || [siteCfg.language, "en-US"],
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
          disabled: siteCfg.disabled
        };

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
              const d = Object.getOwnPropertyDescriptor(window, "__asgBootstrap");
              if (d && typeof d.set === "function") window.__asgBootstrap = cfg;
            },
            args: [frameCfg],
            world: "MAIN"
          });
          // Mark this document as configured
          if (frame.documentId) {
            await markDocumentInjected(tab.id, frame.documentId);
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
  const settings = await getSettings();
  if (!settings.enabled) return;

  const rt = await getRuntime();
  const proxy = settings.proxy || {};
  const tunnel = settings.tunnel || {};
  const adv = settings.advanced || {};
  const killSwitch = tunnel.killSwitch !== false || adv.zeroLeakMode === true;
  const tunnelMode = tunnel.mode || "system";
  // Strict mode has zero tolerance: the first failed probe seals the tunnel.
  const failTolerance = adv.strictMode === true ? 1 : (tunnel.failTolerance || 2);

  // The probes below are the first requests of the cycle, and they leave the
  // machine before any new profile exists. Without this the measurement itself
  // carried the system locale (see preProfileSeal).
  await sealAcceptLanguage(settings, rt, settings.enabled !== false);

  // In proxy mode, probe through the configured proxy
  if (tunnelMode === "proxy") {
    if (proxyConfigValid(proxy)) {
      const start = Date.now();
      const exitInfo = await probeExitEndpoints();
      const latency = Date.now() - start;
      if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
        const wasDown = rt.tunnelState === "down";
        rt.failCount = 0;
        rt.lastProbeError = null;
        rt.latencyMs = latency;
        await applyAll(settings, "probe-success", { ...exitInfo, source: "probe-success" });
        if (wasDown) await notifyRestore();
        scheduleProbe(settings);
        return;
      }
      if (exitInfo && exitInfo.countryCode === "IR" && exitInfo.ip) {
        // Not-tunneled: the proxy answers but traffic still leaves from Iran
        console.warn("[ASG] Not-tunneled detected - exit is Iran");
        rt.failCount = (rt.failCount || 0) + 1;
        rt.lastProbeError = "not-tunneled";
        if (rt.failCount >= failTolerance && killSwitch) {
          rt.tunnelState = "down";
          await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
        } else {
          rt.tunnelState = "warmup";
        }
        await setRuntime(rt);
        scheduleProbe(settings);
        return;
      }
    } else {
      // Proxy mode but no valid proxy config
      rt.failCount = (rt.failCount || 0) + 1;
      rt.lastProbeError = "no-proxy";
      if (rt.failCount >= failTolerance && killSwitch) {
        rt.tunnelState = "down";
        await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
      } else {
        rt.tunnelState = "warmup";
      }
      await setRuntime(rt);
      scheduleProbe(settings);
      return;
    }
  } else {
    // System VPN mode: probe through system VPN
    // A live tunnel is the route in use, so it is the only thing worth probing.
    // The cache is ignored here: a dead tunnel must not look healthy.
    if (rt.vpnAdapterActive) {
      const exitInfo = await probeVPNExitCountry(false);
      if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
        rt.failCount = 0;
        rt.lastProbeError = null;
        await applyAll(settings, "vpn-probe", { ...exitInfo, source: "vpn-probe" });
        scheduleProbe(settings);
        return;
      }
      console.warn("[ASG] Tunnel probe failed or leaked - falling back to kill-switch logic");
    }

    // Probe through whatever route the browser is currently using
    if (proxyConfigValid(proxy)) {
      const start = Date.now();
      const exitInfo = await probeExitEndpoints();
      const latency = Date.now() - start;
      if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
        const wasDown = rt.tunnelState === "down";
        rt.failCount = 0;
        rt.lastProbeError = null;
        rt.latencyMs = latency;
        await applyAll(settings, "probe-success", { ...exitInfo, source: "probe-success" });
        if (wasDown) await notifyRestore();
        scheduleProbe(settings);
        return;
      }
      if (exitInfo && exitInfo.countryCode === "IR" && exitInfo.ip) {
        // Not-tunneled: the proxy answers but traffic still leaves from Iran
        console.warn("[ASG] Not-tunneled detected - exit is Iran");
        rt.failCount = (rt.failCount || 0) + 1;
        rt.lastProbeError = "not-tunneled";
        if (rt.failCount >= failTolerance && killSwitch) {
          rt.tunnelState = "down";
          await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
        } else {
          rt.tunnelState = "warmup";
        }
        await setRuntime(rt);
        scheduleProbe(settings);
        return;
      }
    }
  }

  // Probe failed (connection error or other)
  rt.failCount = (rt.failCount || 0) + 1;
  if (rt.failCount >= failTolerance && killSwitch) {
    rt.tunnelState = "down";
    rt.lastProbeError = "down";
    await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
    await setRuntime(rt);
    if (tunnel.notify) {
      chrome.notifications.create("asg-killswitch", {
        type: "basic",
        iconUrl: "icons/icon48.png",
        title: "AntiSanction Guard — Kill Switch Activated",
        message: "Tunnel down. All traffic blocked for your safety."
      });
    }
  } else {
    rt.tunnelState = "warmup";
    await setRuntime(rt);
  }

  // Always reschedule next probe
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
  const interval = (settings.tunnel?.probeIntervalSec || 15) * 1000;
  chrome.alarms.create(PROBE_ALARM, { delayInMinutes: interval / 60000 });
}

function scheduleVPNCheck(settings) {
  if (settings.vpnAutoAdapt) {
    chrome.alarms.create(VPN_CHECK_ALARM, { delayInMinutes: 1 }); // Check every minute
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
  return profile.timezone === expected.timezone && profile.language === expected.locale;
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
    { id: "dns", ok: true }, // Assumed via proxy
    { id: "geolocation", ok: profile.geolocation !== "block" },
    // Zero-leak mode arms the seal regardless of the tunnel switch, so the
    // check must report it armed too.
    { id: "killSwitch", ok: settings.tunnel?.killSwitch !== false || settings.advanced?.zeroLeakMode === true },
    { id: "canvas", ok: settings.spoof?.canvasNoise !== false },
    { id: "webgl", ok: settings.spoof?.webglSpoof !== false },
    { id: "audio", ok: settings.spoof?.audioNoise !== false },
    { id: "vpn", ok: !vpnDetected || vpnAdapterActive, warn: vpnDetected && !vpnAdapterActive },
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
          excludedRequestDomains: allExcludedDomains.length ? allExcludedDomains : ["ir"]
        }
      }] : [],
      removeRuleIds: [DNR_AL_ID]
    });
  } catch (e) {
    console.error("[ASG] Accept-Language apply failed:", e);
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
  const profile = effectiveProfile(s, measuredExit);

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
    geoMode: profile.geolocation,
    geoLat: profile.geoLat,
    geoLng: profile.geoLng,
    webrtcMask: profile.webrtcMask,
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
  await chrome.storage.local.set({ [SETTINGS_KEY]: merged });
  await applyAll(merged, "patch");
  return merged;
}

// ================================================================
// MESSAGE HANDLER
// ================================================================

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      switch (msg.type) {
        case "GET_STATUS": {
          const settings = await getSettings();
          const rt = await getRuntime();
          const host = msg.host || "";
          const siteCfg = settings.enabled ? effectiveProfile(settings, rt.measuredExit || { countryCode: rt.exitCountry }) : { disabled: true };
          siteCfg.host = host;
          sendResponse({
            ok: true,
            settings,
            runtime: rt,
            siteCfg,
            // Everything the UI needs to draw the dial without duplicating the
            // table in popup.js: level number, human name, and the one-line
            // summary of what that level adds.
            protection: {
              level: settings.protection.level,
              presets: PROTECTION_PRESETS.map((p) => ({ level: p.level, name: p.name })),
              hostOverride: host ? hostOverrideFor(host, settings) : null
            }
          });
          break;
        }
        case "SET_PROTECTION_LEVEL": {
          const current = await getSettings();
          const merged = applyProtectionPreset(current, msg.level);
          await chrome.storage.local.set({ [SETTINGS_KEY]: merged });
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
          await chrome.storage.local.set({ [SETTINGS_KEY]: merged });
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
          await chrome.storage.local.set({ [SETTINGS_KEY]: merged });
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
        case "REFRESH_GEO": {
          const settings = await getSettings();
          await applyAll(settings, "geo-refresh");
          sendResponse({ ok: true });
          break;
        }
        case "APPLY_NOW": {
          const settings = await getSettings();
          await applyAll(settings, "manual-apply");
          sendResponse({ ok: true });
          break;
        }
        case "RESET_SETTINGS": {
          await chrome.storage.local.set({ [SETTINGS_KEY]: DEFAULT_SETTINGS });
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
          await chrome.storage.local.set({ [SETTINGS_KEY]: merged });
          await applyAll(merged, "patch");
          scheduleProbe(merged);
          sendResponse({ ok: true, settings: merged });
          break;
        }
        case "GET_CONFIG": {
          const settings = await getSettings();
          const rt = await getRuntime();
          sendResponse({ ok: true, cfg: settings, runtime: rt });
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
          await chrome.storage.local.set({ [SETTINGS_KEY]: merged });
          await applyAll(merged, "set-config");
          sendResponse({ ok: true });
          break;
        }
        case "RESET_CONFIG": {
          await chrome.storage.local.set({ [SETTINGS_KEY]: DEFAULT_SETTINGS });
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
    // VPN check alarm only relevant in system mode
    if (settings.vpnAutoAdapt && (settings.tunnel?.mode || "system") === "system") {
      const rt = await getRuntime();
      // The interface list is cheap and cached for 60 s; the exit country is
      // what actually changes when a user switches servers, so only that is
      // re-measured every tick.
      const vpnInfo = await detectSystemVPN();
      if (vpnInfo.detected !== rt.vpnDetected) {
        await applyAll(settings, "vpn-change");
      } else if (vpnInfo.detected && rt.vpnAdapterActive) {
        const exitInfo = await probeVPNExitCountry(false);
        if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== rt.vpnExitCountry) {
          console.log("[ASG] VPN exit country changed:", rt.vpnExitCountry, "->", exitInfo.countryCode);
          await applyAll(settings, "vpn-exit-change");
        }
      }
    }
    // Reschedule
    scheduleVPNCheck(settings);
  }
});

// ================================================================
// STORAGE CHANGES
// ================================================================

chrome.storage.onChanged.addListener(async (changes, area) => {
  if (area !== "local") return;
  if (changes.settings) {
    const settings = await getSettings();
    await applyAll(settings, "storage-change");
    scheduleProbe(settings);
    scheduleVPNCheck(settings);
  }
});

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
    const spoofCfg = {
      enabled: settings.enabled !== false,
      autoProfile: settings.spoof?.autoProfile !== false,
      timezone: siteCfg.timezone,
      language: siteCfg.language,
      languages: siteCfg.languages || [siteCfg.language, "en-US"],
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
      disabled: siteCfg.disabled
    };

    // First load spoof.js (it defines installSpoofs on window)
    // Delivery only: the manifest content script has already run spoof.js in
    // this frame at document_start. Re-injecting the file here would create a
    // second closure that re-patches the first one's work.
    await chrome.scripting.executeScript({
      target: { tabId, frameIds: [frameId] },
      func: (cfg) => {
        const d = Object.getOwnPropertyDescriptor(window, "__asgBootstrap");
        if (d && typeof d.set === "function") window.__asgBootstrap = cfg;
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
  // Only inject for main frame navigations to http/https URLs
  if (details.frameId !== 0) return;
  if (!/^https?:/.test(details.url)) return;

  // Always inject - injectContentScript handles disabled state by passing disabled config to clear patches
  await injectContentScript(details.tabId, 0, details.url);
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
    buildAcceptLanguage,
    getSettings,
    getRuntime,
    applyAll,
    probeCycle,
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
    scheduleProbe,
    scheduleVPNCheck,
    computeSiteCfg,
    patchSettings,
    isIranianHost,
    DEFAULT_COMPAT_SITES,
    compatSitesFor,
    validateAndSanitizeSettings
  };
}

// Also export on self for browser context
self.ASG = __hooks();