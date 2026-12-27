// ================================================================
// AntiSanction Guard v2 — options.js
// Settings UI logic with full synchronization to background
// ================================================================

(function () {
  "use strict";

  // ─── DOM Elements ───
  const els = {
    // Core
    enabled: document.getElementById("optEnabled"),
    vpnAutoAdapt: document.getElementById("optVpnAutoAdapt"),
    tunnelState: document.getElementById("optTunnelState"),
    exitCountry: document.getElementById("optExitCountry"),
    profileMatch: document.getElementById("optProfileMatch"),
    vpnStatus: document.getElementById("optVpnStatus"),
    enabledLabel: document.getElementById("enabledLabel"),
    vpnAdaptLabel: document.getElementById("vpnAdaptLabel"),

    // Proxy
    scheme: document.getElementById("optScheme"),
    host: document.getElementById("optHost"),
    port: document.getElementById("optPort"),
    user: document.getElementById("optUser"),
    pass: document.getElementById("optPass"),
    bypass: document.getElementById("optBypass"),
    scanProxy: document.getElementById("optScanProxy"),
    scanResult: document.getElementById("optScanResult"),
    scanVpnPorts: document.getElementById("optScanVpnPorts"),
    scanVpnPortsDeep: document.getElementById("optScanVpnPortsDeep"),
    scanVpnStatus: document.getElementById("optScanVpnStatus"),
    vpnPortList: document.getElementById("optVpnPortList"),
    checkTypedPort: document.getElementById("optCheckTypedPort"),
    forgetPorts: document.getElementById("optForgetPorts"),
    portError: document.getElementById("optPortError"),
    routeSummary: document.getElementById("optRouteSummary"),

    // Spoofing
    autoProfile: document.getElementById("optAutoProfile"),
    autoProfileLabel: document.getElementById("autoProfileLabel"),
    manualProfile: document.getElementById("manualProfile"),
    timezone: document.getElementById("optTimezone"),
    language: document.getElementById("optLanguage"),
    geolocation: document.getElementById("optGeolocation"),
    canvasNoise: document.getElementById("optCanvasNoise"),
    webglSpoof: document.getElementById("optWebglSpoof"),
    audioNoise: document.getElementById("optAudioNoise"),
    clientRectsNoise: document.getElementById("optClientRectsNoise"),
    fontNoise: document.getElementById("optFontNoise"),
    screenSpoof: document.getElementById("optScreenSpoof"),
    timezoneSpoof: document.getElementById("optTimezoneSpoof"),
    languageSpoof: document.getElementById("optLanguageSpoof"),
    platformSpoof: document.getElementById("optPlatformSpoof"),
    compatMode: document.getElementById("optCompatMode"),

    // WebRTC
    webrtcPolicy: document.getElementById("optWebrtcPolicy"),
    webrtcMask: document.getElementById("optWebrtcMask"),
    webrtcMaskLabel: document.getElementById("webrtcMaskLabel"),
    webrtcSpoofExit: document.getElementById("optWebrtcSpoofExit"),
    webrtcSpoofExitLabel: document.getElementById("webrtcSpoofExitLabel"),

    // Tunnel
    tunnelModeSystem: document.getElementById("optTunnelModeSystem"),
    tunnelModeProxy: document.getElementById("optTunnelModeProxy"),
    killSwitch: document.getElementById("optKillSwitch"),
    killSwitchLabel: document.getElementById("killSwitchLabel"),
    probeInterval: document.getElementById("optProbeInterval"),
    failTolerance: document.getElementById("optFailTolerance"),
    notify: document.getElementById("optNotify"),
    notifyLabel: document.getElementById("notifyLabel"),

    // Advanced
    strictMode: document.getElementById("optStrictMode"),
    blockNonProxiedUDP: document.getElementById("optBlockNonProxiedUDP"),
    enforceProfile: document.getElementById("optEnforceProfile"),
    zeroLeak: document.getElementById("optZeroLeak"),

    // Protection level dial
    levelNow: document.getElementById("optLevelNow"),
    levelTrack: document.getElementById("optLevelTrack"),
    levelBlurb: document.getElementById("optLevelBlurb"),
    softenHost: document.getElementById("optSoftenHost"),
    btnSoften: document.getElementById("optBtnSoften"),
    hostTable: document.getElementById("optHostTable"),

    // Actions
    btnApply: document.getElementById("btnApply"),
    btnReset: document.getElementById("btnReset"),
    btnTest: document.getElementById("btnTest"),

    // Visual
    fieldCanvas: document.getElementById("asgField"),
    ring: document.getElementById("optRing"),
    sideState: document.getElementById("sideState")
  };

  // ─── State ───
  let currentCfg = null;
  // The last runtime snapshot (tunnel state / VPN status). Declared here because
  // the storage-change handler assigns it; without a declaration, strict mode
  // made every runtime write throw "currentRuntime is not defined" inside the
  // listener (caught by the page-error harness), so the options page's status
  // indicator silently stopped updating.
  let currentRuntime = null;
  let fieldInstance = null;
  let ringInstance = null;
  // Level dial: the table ships from background.js so neither UI keeps a copy
  // that can drift from PROTECTION_PRESETS.
  let levelPresets = [];
  let levelCustom = false;
  let currentLevel = null;

  // ─── Initialize Visual Engine ───
  function initVisuals() {
    if (els.fieldCanvas && window.ASGField) {
      fieldInstance = window.ASGField.boot(els.fieldCanvas, { state: "cfg" });
    }

    // Initialize the sidebar scope
    if (els.ring && window.ASGRing) {
      window.ASGRing.build(els.ring);
      window.ASGRing.setState(els.ring, "cfg");
      ringInstance = els.ring;
    }
  }

  // ─── Load Current Config ───
  async function loadConfig() {
    try {
      const response = await chrome.runtime.sendMessage({ type: "GET_CONFIG" });
      if (response && response.cfg) {
        currentCfg = response.cfg;
        cacheLevelPresets(response.protection);
        applyConfigToUI(currentCfg);
        updateVisualState(response.runtime?.tunnelState || "unknown");
        updateVPNStatus(response.runtime);
      }
    } catch (e) {
      console.error("[ASG Options] Failed to load config:", e);
      // Fallback to storage
      chrome.storage.local.get("settings", (res) => {
        if (res.settings) {
          currentCfg = res.settings;
          applyConfigToUI(currentCfg);
        }
      });
    }
  }

  // ─── Apply Config to UI ───
  let formDirty = false;
  function applyConfigToUI(cfg) {
    const p = cfg.proxy || {};
    const s = cfg.spoof || {};
    const w = cfg.webrtc || {};
    const t = cfg.tunnel || {};
    const a = cfg.advanced || {};

    // Core
    els.enabled.checked = cfg.enabled !== false;
    els.vpnAutoAdapt.checked = cfg.vpnAutoAdapt !== false;
    updateSwitchLabel(els.enabledLabel, cfg.enabled !== false);
    updateSwitchLabel(els.vpnAdaptLabel, cfg.vpnAutoAdapt !== false);

    // Proxy: keep an unsaved edit in place when a background runtime refresh
    // arrives; only overwrite after an explicit save/reload.
    if (!formDirty) {
      els.scheme.value = p.scheme || "socks5";
      els.host.value = p.host || "127.0.0.1";
      els.port.value = p.port || 10808;
      els.user.value = p.username || "";
      els.pass.value = p.password || "";
      els.bypass.value = (p.bypass || []).join("\n");
    }

    // Spoofing
    els.autoProfile.checked = s.autoProfile !== false;
    updateSwitchLabel(els.autoProfileLabel, s.autoProfile !== false);
    els.manualProfile.hidden = s.autoProfile !== false;

    // Empty means "derive from the exit country"; only a manual profile pins
    // a fixed value here.
    els.timezone.value = s.timezone || "";
    els.language.value = s.language || "";
    els.geolocation.value = s.geolocation || "proxy";

    els.canvasNoise.checked = s.canvasNoise !== false;
    els.webglSpoof.checked = s.webglSpoof !== false;
    els.audioNoise.checked = s.audioNoise !== false;
    els.clientRectsNoise.checked = s.clientRectsNoise !== false;
    els.fontNoise.checked = s.fontFingerprintNoise !== false;
    els.screenSpoof.checked = s.screenResolutionSpoof !== false;
    els.timezoneSpoof.checked = s.timezoneSpoof !== false;
    els.languageSpoof.checked = s.languageSpoof !== false;
    els.platformSpoof.checked = s.platformSpoof !== false;
    // Opt-in breach: default off, no "truthy unless false" here.
    els.compatMode.checked = s.compatMode === true;

    // WebRTC
    els.webrtcPolicy.value = w.policy || "disable_non_proxied_udp";
    els.webrtcMask.checked = w.maskCandidates !== false;
    updateSwitchLabel(els.webrtcMaskLabel, w.maskCandidates !== false);
    els.webrtcSpoofExit.checked = w.spoofExit !== false;
    updateSwitchLabel(els.webrtcSpoofExitLabel, w.spoofExit !== false);

    // Tunnel
    const tunnelMode = t.mode || "system";
    els.tunnelModeSystem.checked = tunnelMode === "system";
    els.tunnelModeProxy.checked = tunnelMode === "proxy";
    els.killSwitch.checked = t.killSwitch !== false;
    updateSwitchLabel(els.killSwitchLabel, t.killSwitch !== false);
    els.probeInterval.value = t.probeIntervalSec || 15;
    els.failTolerance.value = t.failTolerance || 3;
    els.notify.checked = t.notify !== false;
    updateSwitchLabel(els.notifyLabel, t.notify !== false);

    // Advanced
    els.strictMode.checked = a.strictMode || false;
    els.blockNonProxiedUDP.checked = a.blockNonProxiedUDP !== false;
    els.enforceProfile.checked = a.enforceProfileConsistency !== false;
    els.zeroLeak.checked = a.zeroLeakMode === true;

    // Protection level dial (last, so it reflects the settings just applied).
    renderLevel(cfg.protection);
  }

  // ─── Protection Level Dial ───
  // The dial is a preset: picking a level writes concrete settings through the
  // worker, and the options page is reloaded afterwards so every switch below
  // shows what the level actually turned on.
  function cacheLevelPresets(protection) {
    if (protection && Array.isArray(protection.presets) && protection.presets.length) {
      levelPresets = protection.presets;
    }
  }

  function renderLevel(protection) {
    if (!protection) return;
    cacheLevelPresets(protection);
    levelCustom = protection.custom === true;
    const level = protection.level;
    if (!level) return;
    buildLevelTrack();
    paintLevel(level);
    renderHostTable(protection.hostOverrides || (currentCfg && currentCfg.protection && currentCfg.protection.hostOverrides));
  }

  function buildLevelTrack() {
    if (!els.levelTrack || !levelPresets.length) return;
    // Rebuild only when the table changed, so a repaint never recreates the
    // button under the user's cursor.
    const stamp = levelPresets.length + ":" + levelPresets.map((p) => p.level).join(",");
    if (els.levelTrack.dataset.built === stamp) return;
    els.levelTrack.dataset.built = stamp;
    els.levelTrack.innerHTML = "";
    for (const p of levelPresets) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "level-step";
      b.dataset.level = String(p.level);
      b.setAttribute("role", "radio");
      b.title = `${p.level} · ${p.name} — ${p.blurb}`;
      b.setAttribute("aria-label", `${p.level} ${p.name}`);
      const num = document.createElement("span");
      num.className = "level-step-num";
      num.textContent = String(p.level);
      b.appendChild(num);
      b.addEventListener("click", () => setLevel(p.level));
      els.levelTrack.appendChild(b);
    }
  }

  function paintLevel(level) {
    currentLevel = level;
    const preset = levelPresets.find((p) => p.level === level) || null;
    if (els.levelNow) {
      els.levelNow.textContent = preset
        ? (levelCustom ? `${preset.name} · ${level} · سفارشی` : `${preset.name} · ${level}`)
        : String(level);
    }
    if (els.levelBlurb) {
      els.levelBlurb.textContent = levelCustom
        ? "تنظیمات دستی با این سطح همخوان نیست؛ برای بازگشت، یکی از پله‌ها را بزن."
        : (preset ? preset.blurb : "");
    }
    if (!els.levelTrack) return;
    for (const b of els.levelTrack.querySelectorAll(".level-step")) {
      const lv = Number(b.dataset.level);
      b.classList.toggle("is-on", lv === level);
      b.classList.toggle("is-below", lv < level);
      b.setAttribute("aria-checked", lv === level ? "true" : "false");
      b.tabIndex = lv === level ? 0 : -1;
    }
  }

  async function setLevel(level) {
    if (!level || level === currentLevel) return;
    if (els.levelTrack) els.levelTrack.classList.add("is-busy");
    try {
      const r = await chrome.runtime.sendMessage({ type: "SET_PROTECTION_LEVEL", level });
      if (r && r.ok) {
        showToast(`Level ${level} applied`, "ok");
        await loadConfig();
      } else {
        throw new Error((r && r.error) || "level change failed");
      }
    } catch (e) {
      showToast("Level change failed: " + e.message, "err");
    } finally {
      if (els.levelTrack) els.levelTrack.classList.remove("is-busy");
    }
  }

  async function softenHost() {
    const raw = (els.softenHost && els.softenHost.value) || "";
    const host = raw.trim().replace(/^https?:\/\//i, "").replace(/[/?#].*$/, "").toLowerCase();
    if (!host) { showToast("یک دامنه بنویس", "warn"); return; }
    const level = Math.max(1, (currentLevel || 5) - 2);
    try {
      const r = await chrome.runtime.sendMessage({ type: "SOFTEN_HOST", host, level });
      if (r && r.ok) {
        els.softenHost.value = "";
        showToast(`${host} → L${level}`, "ok");
        await loadConfig();
      } else {
        throw new Error((r && r.error) || "soften failed");
      }
    } catch (e) {
      showToast("ثبت استثنا ناموفق بود: " + e.message, "err");
    }
  }

  async function restoreHost(host) {
    try {
      const r = await chrome.runtime.sendMessage({ type: "RESTORE_HOST", host });
      if (r && r.ok) { showToast(`${host} restored`, "ok"); await loadConfig(); }
      else throw new Error((r && r.error) || "restore failed");
    } catch (e) {
      showToast("بازگردانی ناموفق بود: " + e.message, "err");
    }
  }

  function renderHostTable(overrides) {
    if (!els.hostTable) return;
    const entries = overrides && typeof overrides === "object" && !Array.isArray(overrides)
      ? Object.entries(overrides) : [];
    els.hostTable.innerHTML = "";
    if (!entries.length) {
      const empty = document.createElement("span");
      empty.className = "host-empty";
      empty.textContent = "—";
      els.hostTable.appendChild(empty);
      return;
    }
    entries.sort((a, b) => a[0].localeCompare(b[0]));
    for (const [host, lvl] of entries) {
      const row = document.createElement("div");
      row.className = "host-row";
      const name = document.createElement("span");
      name.className = "host-name";
      name.textContent = host;
      const lv = document.createElement("span");
      lv.className = "host-lvl";
      lv.textContent = "L" + lvl;
      const del = document.createElement("button");
      del.type = "button";
      del.className = "btn btn-mini";
      del.textContent = "بازگردانی";
      del.addEventListener("click", () => restoreHost(host));
      row.append(name, lv, del);
      els.hostTable.appendChild(row);
    }
  }

  // ─── Collect UI to Config ───
  function parseStrictPort(raw) {
    const s = String(raw == null ? "" : raw).trim();
    if (!/^[0-9]+$/.test(s)) return null;
    const n = Number(s);
    return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
  }
  function parseStrictHost(raw) {
    const h = String(raw == null ? "" : raw).trim();
    return /^([a-z0-9.-]+|\[[0-9a-f:]+\])$/i.test(h) ? h.toLowerCase() : null;
  }
  function validateFormProxy() {
    const port = parseStrictPort(els.port.value);
    const host = parseStrictHost(els.host.value);
    let err = "";
    if (!host) err = "HOST معتبر وارد کنید (نام یا IP، بدون مسیر).";
    else if (port === null) err = "PORT باید عدد صحیح بین 1 تا 65535 باشد.";
    if (els.portError) els.portError.textContent = err;
    if (els.portError) els.portError.hidden = !err;
    return err ? { ok: false, error: err } : { ok: true, host, port };
  }
  function collectConfig() {
    const checked = validateFormProxy();
    const port = checked.ok ? checked.port : parseStrictPort(els.port.value);
    const host = checked.ok ? checked.host : els.host.value.trim();
    return {
      enabled: els.enabled.checked,
      vpnAutoAdapt: els.vpnAutoAdapt.checked,
      proxy: {
        scheme: els.scheme.value,
        host,
        port,
        username: els.user.value.trim(),
        password: els.pass.value || "",
        pinned: true,
        bypass: els.bypass.value
          .split("\n")
          .map(l => l.trim())
          .filter(l => l && !l.startsWith("#"))
      },
      spoof: {
        autoProfile: els.autoProfile.checked,
        // A pinned value wins over the measured exit in effectiveProfile, so
        // auto mode must save empty strings - otherwise saving the form
        // freezes the timezone at whatever was in the box.
        timezone: els.autoProfile.checked ? "" : els.timezone.value.trim(),
        language: els.autoProfile.checked ? "" : els.language.value.trim(),
        geolocation: els.geolocation.value,
        canvasNoise: els.canvasNoise.checked,
        webglSpoof: els.webglSpoof.checked,
        audioNoise: els.audioNoise.checked,
        clientRectsNoise: els.clientRectsNoise.checked,
        fontFingerprintNoise: els.fontNoise.checked,
        screenResolutionSpoof: els.screenSpoof.checked,
        timezoneSpoof: els.timezoneSpoof.checked,
        languageSpoof: els.languageSpoof.checked,
        platformSpoof: els.platformSpoof.checked,
        compatMode: els.compatMode.checked === true
      },
      webrtc: {
        policy: els.webrtcPolicy.value,
        maskCandidates: els.webrtcMask.checked,
        spoofExit: els.webrtcSpoofExit.checked
      },
      tunnel: {
        mode: els.tunnelModeSystem.checked ? "system" : "proxy",
        killSwitch: els.killSwitch.checked,
        probeIntervalSec: Math.max(5, Math.min(300, parseInt(els.probeInterval.value, 10) || 15)),
        failTolerance: Math.max(1, Math.min(10, parseInt(els.failTolerance.value, 10) || 3)),
        notify: els.notify.checked
      },
      advanced: {
        strictMode: els.strictMode.checked,
        blockNonProxiedUDP: els.blockNonProxiedUDP.checked,
        enforceProfileConsistency: els.enforceProfile.checked,
        zeroLeakMode: els.zeroLeak.checked
      }
    };
  }

  // ─── Save Config ───
  async function saveConfig(cfg) {
    try {
      formDirty = false;
      const response = await chrome.runtime.sendMessage({ type: "SET_CONFIG", cfg });
      if (response && response.ok) {
        showToast("Saved; applying selected route, verifying exit…", "info");
        await loadConfig();
        if (els.scanVpnStatus) els.scanVpnStatus.textContent = "تنظیمات ذخیره و مسیر اعمال شد؛ تأیید خروج در حال انجام است.";
        return true;
      } else {
        throw new Error(response?.error || "Unknown error");
      }
    } catch (e) {
      console.error("[ASG Options] Save failed:", e);
      showToast("Failed: " + e.message, "err");
      return false;
    }
  }

  // ─── Reset to Defaults ───
  async function resetConfig() {
    if (!confirm("Reset all settings to defaults? This cannot be undone.")) return;

    try {
      const response = await chrome.runtime.sendMessage({ type: "RESET_CONFIG" });
      if (response && response.ok) {
        showToast("Reset complete", "ok");
        loadConfig();
      } else {
        throw new Error(response?.error || "Reset failed");
      }
    } catch (e) {
      showToast("Reset failed: " + e.message, "err");
    }
  }

  // ─── Test Fingerprint ───
  function testFingerprint() {
    // Open fingerprint test page
    chrome.tabs.create({ url: "https://browserleaks.com/" });
    showToast("Opened browserleaks.com", "info");
  }

  // ─── Update VPN Status UI ───
  function updateVPNStatus(runtime) {
    if (!runtime) return;

    setReadout(els.tunnelState, formatTunnelState(runtime.tunnelState),
      runtime.tunnelState === "up" ? "ok" : runtime.tunnelState === "down" ? "bad" : "warn");

    if (els.routeSummary) {
      const p = (currentCfg && currentCfg.proxy) || {};
      const selected = `${String(p.scheme || "?").toUpperCase()} ${p.host || "?"}:${p.port || "?"}`;
      const state = runtime.tunnelState || "unknown";
      const verifiedAt = runtime.routeVerifiedAt ? new Date(runtime.routeVerifiedAt).toLocaleTimeString("en-GB") : "—";
      const why = runtime.lastProbeError ? ` · ${runtime.lastProbeError}` : "";
      els.routeSummary.textContent = state === "up"
        ? `مسیر انتخاب‌شده: ${selected} · تأیید خروج: ${runtime.exitCountry || "?"} (${verifiedAt})`
        : `مسیر انتخاب‌شده: ${selected} · وضعیت: ${formatTunnelState(state)}${why}`;
    }
    setReadout(els.exitCountry, runtime.exitCountry || "—", runtime.exitCountry ? "ok" : "muted");

    setReadout(els.profileMatch, runtime.profileMatched === true ? "MATCHED" : "PENDING",
      runtime.profileMatched === true ? "ok" : "warn");

    if (runtime.vpnDetected !== undefined) {
      setReadout(els.vpnStatus, runtime.vpnDetected ? "DETECTED" : "NONE",
        runtime.vpnDetected ? "ok" : "muted");
    }
  }

  function setReadout(el, text, tone) {
    if (!el) return;
    el.textContent = text;
    el.className = "geo-readout-value " + tone;
  }

  function formatTunnelState(state) {
    const map = {
      up: "SECURE",
      down: "BLOCKED",
      warmup: "CONNECTING",
      cfg: "CONFIG",
      off: "STANDBY",
      unknown: "STANDBY"
    };
    return map[state] || "STANDBY";
  }

  // ─── Update Visual State ───
  function updateVisualState(state) {
    if (fieldInstance) fieldInstance.setState(state);
    if (ringInstance) window.ASGRing.setState(ringInstance, state);
    if (els.sideState) els.sideState.textContent = formatTunnelState(state);
  }

  // ─── Switch Label Helper ───
  function updateSwitchLabel(el, on) {
    if (el) el.textContent = on ? "ENABLED" : "DISABLED";
  }

  // ─── Toast Notification ───
  function showToast(msg, type = "info") {
    const toast = document.createElement("div");
    toast.className = `asg-toast ${type}`;
    toast.textContent = msg;
    toast.style.cssText = `
      position: fixed; bottom: 24px; right: 24px; z-index: 10000;
      padding: 12px 20px; border-radius: var(--r-md);
      font-family: var(--font-mono); font-size: 11px; font-weight: 600;
      border: 1px solid var(--line);
      background: var(--glass-strong);
      backdrop-filter: blur(16px) saturate(140%);
      box-shadow: var(--shadow-card);
      animation: asg-toast-in 0.3s ease;
    `;

    const colors = {
      ok: "var(--ok)",
      err: "var(--err)",
      warn: "var(--warn)",
      info: "var(--cyan)"
    };
    toast.style.borderColor = colors[type] || colors.info;

    document.body.appendChild(toast);
    setTimeout(() => {
      toast.style.animation = "asg-toast-out 0.3s ease forwards";
      setTimeout(() => toast.remove(), 300);
    }, 3000);
  }

  // ─── Local proxy auto-detect (guess, never a verdict) ───
  async function scanLocalProxy() {
    if (!els.scanResult) return;
    els.scanResult.textContent = "Scanning local ports…";
    try {
      const r = await chrome.runtime.sendMessage({ type: "SCAN_LOCAL_PROXY" });
      const ports = (r && r.ports) || [];
      if (!ports.length) {
        els.scanResult.textContent = "سرویس HTTP محلی‌ای پیدا نشد — این فقط یک حدس است، نه اثبات. در حالت SYSTEM VPN هم قطعی نیست.";
        return;
      }
      els.scanResult.textContent = "حدس: سرویس HTTP روی پورت " +
        ports.map((p) => p.port).join(", ") +
        " — پورت باز اثبات پروکسی نیست (و در حالت SYSTEM VPN نامطمئن‌تر است)؛ پیش از ذخیره تأیید کنید.";
      if (ports.length === 1) {
        els.port.value = ports[0].port;
        els.scheme.value = "http";
      }
    } catch (e) {
      els.scanResult.textContent = "Scan failed: " + (e && e.message ? e.message : e);
    }
  }

  // ─── Local port inventory / scanner (no automatic route change) ───
  const STATUS_TEXT = {
    discovered: "پروکسی محلی پاسخ داد؛ خروج فقط پس از CONNECT تأیید می‌شود",
    "auth-required": "نیازمند اعتبارنامه (407) — پروتکل خروج تأیید نشده",
    unverified: "پاسخ HTTP نداد — ممکن است SOCKS باشد یا سرویس در دسترس نباشد",
  };
  function renderVpnPorts(ports) {
    if (!els.vpnPortList) return;
    els.vpnPortList.textContent = "";
    if (!ports || !ports.length) {
      els.vpnPortList.hidden = true;
      return;
    }
    els.vpnPortList.hidden = false;
    ports.forEach((p) => {
      const row = document.createElement("div");
      row.className = "vpn-port-row";
      const main = document.createElement("div");
      main.className = "vpn-port-main";
      const title = document.createElement("span");
      title.className = "vpn-port-title";
      const proto = Array.isArray(p.protocols) && p.protocols.length ? p.protocols.join("/").toUpperCase() : String(p.scheme || "?").toUpperCase() + " (unverified)";
      title.textContent = `:${p.port}  ${proto}  ${p.status === "auth-required" ? "AUTH REQUIRED" : p.status === "discovered" ? "LOCAL LISTENER" : "UNVERIFIED"}`;
      const meta = document.createElement("span");
      meta.className = "vpn-port-meta";
      meta.textContent = [
        p.softwareHint || p.provider || "هویت نرم‌افزار نامشخص",
        p.source ? "منبع: " + p.source : "",
        p.country ? `کشور خروج: ${p.country}` : "کشور خروج: پس از اتصال",
        STATUS_TEXT[p.status] || ""
      ].filter(Boolean).join(" · ");
      main.append(title, meta);
      const badge = document.createElement("span");
      badge.className = "vpn-port-tag";
      badge.textContent = p.status === "auth-required" ? "AUTH" : (p.verified ? "VERIFIED" : "CANDIDATE");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-mini vpn-port-btn";
      btn.textContent = "CONNECT";
      btn.setAttribute("aria-label", `اتصال به پورت ${p.port}`);
      btn.addEventListener("click", async () => {
        els.scheme.value = p.scheme || "http";
        els.host.value = p.host || "127.0.0.1";
        els.port.value = String(p.port);
        if (els.tunnelModeProxy) {
          els.tunnelModeProxy.checked = true;
          if (els.tunnelModeSystem) els.tunnelModeSystem.checked = false;
        }
        const cfg = collectConfig();
        cfg.proxy.scheme = p.scheme || "http";
        cfg.proxy.host = p.host || "127.0.0.1";
        cfg.proxy.port = p.port;
        cfg.proxy.pinned = true;
        if (els.tunnelModeProxy) cfg.tunnel.mode = "proxy";
        const ok = await saveConfig(cfg);
        if (ok && els.scanVpnStatus) {
          els.scanVpnStatus.textContent = `انتخاب شد: پورت ${p.port} (${p.scheme || "http"}) — نتیجهٔ واقعی خروج در نوار مسیر دیده می‌شود.`;
        }
      });
      row.append(main, badge, btn);
      els.vpnPortList.appendChild(row);
    });
  }

  function setScanBusy(busy) {
    if (els.scanVpnPorts) els.scanVpnPorts.disabled = busy;
    if (els.scanVpnPortsDeep) els.scanVpnPortsDeep.disabled = busy;
    if (els.checkTypedPort) els.checkTypedPort.disabled = busy;
  }

  async function scanVpnPorts(deep, onlyTyped) {
    if (!els.scanVpnStatus) return;
    const checked = validateFormProxy();
    if ((onlyTyped || deep) && !checked.ok && onlyTyped) {
      els.scanVpnStatus.textContent = checked.error;
      renderVpnPorts([]);
      return;
    }
    setScanBusy(true);
    els.scanVpnStatus.textContent = onlyTyped
      ? `در حال بررسی پورت ${checked.port} بدون تغییر مسیر فعال…`
      : deep ? "اسکن عمیق اختیاری پورت‌های محلی؛ مسیر فعال تغییر نمی‌کند…" : "بررسی فهرست محدود پورت‌های محلی؛ مسیر فعال تغییر نمی‌کند…";
    try {
      const msg = { type: "SCAN_VPN_PORTS", deep: deep === true, port: checked.ok ? checked.port : null };
      if (onlyTyped) { msg.onlyPort = true; msg.scheme = els.scheme.value; }
      const r = await chrome.runtime.sendMessage(msg);
      if (!r || !r.ok) {
        els.scanVpnStatus.textContent = r && r.error ? r.error : "بررسی پورت ناموفق بود (پاسخ معتبری از افزونه نرسید).";
        renderVpnPorts([]);
        return;
      }
      const ports = r.ports || [];
      if (!ports.length) {
        els.scanVpnStatus.textContent = onlyTyped
          ? "پروکسی محلی روی این پورت پاسخ نداد؛ روشن بودن کلاینت، شمارهٔ پورت و پروتکل را بررسی کنید."
          : "در فهرست اولیه پاسخ پروکسی محلی دیده نشد؛ پورت واقعی کلاینت را وارد و CHECK TYPED PORT را بزنید، یا اگر فهرست کامل‌تر می‌خواهید Deep Scan را اجرا کنید.";
        renderVpnPorts([]);
        return;
      }
      els.scanVpnStatus.textContent = `${ports.length} مورد در ${Math.round((r.tookMs || 0) / 100) / 10}s · فقط پروتکل تأییدشده نمایش داده می‌شود؛ کشور و خروج پس از CONNECT سنجیده می‌شود.`;
      renderVpnPorts(ports);
    } catch (e) {
      els.scanVpnStatus.textContent = "بررسی پورت ناموفق بود: " + (e && e.message ? e.message : e);
    } finally {
      setScanBusy(false);
    }
  }

  // ─── Event Listeners ───
  function bindEvents() {
    // Core switches
    els.enabled.addEventListener("change", () => updateSwitchLabel(els.enabledLabel, els.enabled.checked));
    els.vpnAutoAdapt.addEventListener("change", () => updateSwitchLabel(els.vpnAdaptLabel, els.vpnAutoAdapt.checked));

    // Spoofing
    els.autoProfile.addEventListener("change", () => {
      updateSwitchLabel(els.autoProfileLabel, els.autoProfile.checked);
      els.manualProfile.hidden = els.autoProfile.checked;
    });

    // WebRTC
    els.webrtcMask.addEventListener("change", () => updateSwitchLabel(els.webrtcMaskLabel, els.webrtcMask.checked));
    els.webrtcSpoofExit.addEventListener("change", () => updateSwitchLabel(els.webrtcSpoofExitLabel, els.webrtcSpoofExit.checked));

    // Tunnel
    els.tunnelModeSystem.addEventListener("change", () => {
      if (els.tunnelModeSystem.checked) els.tunnelModeProxy.checked = false;
    });
    els.tunnelModeProxy.addEventListener("change", () => {
      if (els.tunnelModeProxy.checked) els.tunnelModeSystem.checked = false;
    });
    els.killSwitch.addEventListener("change", () => updateSwitchLabel(els.killSwitchLabel, els.killSwitch.checked));
    els.notify.addEventListener("change", () => updateSwitchLabel(els.notifyLabel, els.notify.checked));

    // Mark manual form edits dirty; never auto-connect on partial typing.
    const markDirty = () => { formDirty = true; };
    [els.scheme, els.host, els.port, els.user, els.pass, els.bypass].forEach((el) => {
      if (!el) return;
      el.addEventListener("input", markDirty);
      el.addEventListener("change", markDirty);
    });
    [els.host, els.port].forEach((el) => {
      if (!el) return;
      el.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          els.btnApply.click();
        }
      });
    });
    // Actions
    els.btnApply.addEventListener("click", async () => {
      const checked = validateFormProxy();
      if (!checked.ok) {
        showToast(checked.error, "err");
        if (els.portError) els.portError.focus && els.portError.focus();
        return;
      }
      const cfg = collectConfig();
      cfg.proxy.pinned = true;
      await saveConfig(cfg);
    });

    els.btnReset.addEventListener("click", resetConfig);
    els.btnTest.addEventListener("click", testFingerprint);
    if (els.scanProxy) els.scanProxy.addEventListener("click", scanLocalProxy);
    if (els.scanVpnPorts) els.scanVpnPorts.addEventListener("click", () => scanVpnPorts(false, false));
    if (els.scanVpnPortsDeep) els.scanVpnPortsDeep.addEventListener("click", () => scanVpnPorts(true, false));
    if (els.checkTypedPort) els.checkTypedPort.addEventListener("click", () => scanVpnPorts(false, true));
    if (els.forgetPorts) els.forgetPorts.addEventListener("click", async () => {
      try {
        await chrome.runtime.sendMessage({ type: "FORGET_LOCAL_PORTS" });
        if (els.scanVpnStatus) els.scanVpnStatus.textContent = "سابقهٔ پورت‌های محلی پاک شد.";
      } catch (e) {
        if (els.scanVpnStatus) els.scanVpnStatus.textContent = "پاک‌کردن سابقه ناموفق بود.";
      }
    });

    // Protection level
    if (els.btnSoften) els.btnSoften.addEventListener("click", softenHost);
    if (els.softenHost) {
      els.softenHost.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); softenHost(); }
      });
    }

    // Listen for runtime updates from background
    chrome.runtime.onMessage.addListener((msg) => {
      if (msg.type === "RUNTIME_UPDATED") {
        updateVisualState(msg.runtime?.tunnelState || "unknown");
        updateVPNStatus(msg.runtime);
      }
      if (msg.type === "VPN_STATUS") {
        updateVPNStatus(msg);
      }
    });

    // Sidebar navigation - panel switching
    const sideItems = document.querySelectorAll(".side-item[data-target]");
    const panels = document.querySelectorAll(".panel-card[id^='p-']");
    sideItems.forEach(item => {
      item.addEventListener("click", (e) => {
        e.preventDefault();
        const targetId = item.dataset.target;
        sideItems.forEach(i => i.classList.toggle("is-active", i === item));
        panels.forEach(p => {
          const isTarget = p.id === targetId;
          p.hidden = !isTarget;
          if (isTarget) p.scrollIntoView({ behavior: "smooth", block: "start" });
        });
      });
    });

    // Listen for storage changes (fallback)
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && changes.settings) {
        currentCfg = changes.settings.newValue;
        applyConfigToUI(currentCfg);
        // The runtime (tunnel state / VPN status) is a SEPARATE storage key.
        // Reading it off `changes.settings` always produced undefined, so the
        // page reset its indicator to STANDBY on every settings write.
        if (changes.runtime) {
          currentRuntime = changes.runtime.newValue || currentRuntime;
          updateVisualState(currentRuntime?.tunnelState || "unknown");
          updateVPNStatus(currentRuntime);
        }
      } else if (area === "local" && changes.runtime) {
        currentRuntime = changes.runtime.newValue || null;
        updateVisualState(currentRuntime?.tunnelState || "unknown");
        updateVPNStatus(currentRuntime);
      }
    });
  }

  // ─── Inject Toast Styles ───
  function injectToastStyles() {
    const style = document.createElement("style");
    style.textContent = `
      @keyframes asg-toast-in {
        from { opacity: 0; transform: translateY(20px) scale(0.95); }
        to { opacity: 1; transform: translateY(0) scale(1); }
      }
      @keyframes asg-toast-out {
        from { opacity: 1; transform: translateY(0) scale(1); }
        to { opacity: 0; transform: translateY(-10px) scale(0.95); }
      }
    `;
    document.head.appendChild(style);
  }

  // ─── Init ───
  function init() {
    injectToastStyles();
    initVisuals();
    bindEvents();
    loadConfig();

    // Periodic status refresh
    setInterval(() => {
      chrome.runtime.sendMessage({ type: "GET_STATUS" }).catch(() => {});
    }, 5000);
  }

  // Start when DOM ready
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }

})();