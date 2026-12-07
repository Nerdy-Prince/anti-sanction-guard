# AntiSanction Guard v3 — Design Contract

This file is the inventory the redesign was built against. Everything the
frozen logic (`background.js`, `spoof.js`, `manifest.json`, `test/`) depends on
is listed here and is preserved by name.

## 1. Visual language

| Decision | Reason |
|---|---|
| One cyan signal `#3ee8d2`, one royal gold reserved for the Nerdy Prince crown | A single signal colour reads as a security instrument; gold marks the maker, not an alarm. |
| Base `#05090e`, surfaces `#0b141d` | Cold obsidian, never pure black; keeps hairlines readable. |
| Real 3D: three tilted CSS orbital rings, a perspective grid floor in the hero, and a depth-projected WebGL particle tunnel | The status orb reads as a live holographic instrument, not a painted circle. |
| Radius scale `5/8/12/16px` | Small radii keep controls tool-like and dense. |
| Two system font stacks | Zero downloads; `--font-mono` reserved for machine data. |
| Hairlines + bevel light on card top edges | Structure and depth without visual weight. |
| Crowned NP crest in both headers and both signatures | The Nerdy Prince mark appears in the product, not only in the manifest. |

## 2. Tokens (names are a contract)

Kept and defined in `theme.css`:

`--void --void-2 --panel --panel-2 --panel-hot --line --line-2 --line-3 --grid
--text --text-2 --muted --faint --cyan --cyan-2 --cyan-dim --amber --amber-2
--red --red-2 --magenta --magenta-2 --violet --ok --ok-soft --warn --warn-soft
--bad --bad-soft --err --idle --idle-soft --shadow-deep --shadow-card
--shadow-inset --r-xs --r-sm --r-md --r-lg --r-pill --sp-1..--sp-6 --font-ui
--font-fa --font-mono --track --track-2 --track-3 --bg --bg-2 --bg-elevated
--ink --glass --glass-2 --glass-strong --cyan-hot --cyan-deep --amber-hot
--amber-dim --red-hot --red-dim --violet-hot --fuchsia --ok-glow --warn-glow
--bad-glow`

Written inline by JS (must exist): `--cyan --red --amber --faint --ok --warn
--err --glass-strong --r-md --font-mono --line --shadow-card`.

## 3. JS <-> DOM contract

### `popup.js`
IDs read: `asgField protectRing statusPill statusText toggleLabel masterToggle
geoCountry geoCity exitClock profileMatch exitIp latency tz lang coords isp
realIpLine realIpVal scanCount scanFill checkList webrtcResult vpnBanner
vpnDetail vpnChip vpnAutoAdapt tunnelEnabled tunnelModeState tunnelModeSelector
btnModeSystem btnModeProxy btnProbe btnGeo btnOptions killSwitchTag`.
Selector read: `.tunnel-mode-btn[data-mode]`, `vpnChip .dot`,
`vpnChip span:last-child`, `scanFill.parentElement` (`.scan-bar`).
Classes written: `chip up|warmup|down|cfg|off|unknown`, `check-item
pass|warn|fail`, `check-icon`, `check-status`, `scan-bar bad|warn`.

### `options.js`
IDs read: `optEnabled optVpnAutoAdapt optTunnelState optExitCountry
optProfileMatch optVpnStatus enabledLabel vpnAdaptLabel optScheme optHost
optPort optUser optPass optBypass optAutoProfile autoProfileLabel manualProfile
optTimezone optLanguage optGeolocation optCanvasNoise optWebglSpoof optAudioNoise
optClientRectsNoise optFontNoise optScreenSpoof optTimezoneSpoof
optLanguageSpoof optPlatformSpoof optCompatMode optWebrtcPolicy optWebrtcMask
webrtcMaskLabel optWebrtcSpoofExit webrtcSpoofExitLabel optTunnelModeSystem
optTunnelModeProxy optKillSwitch killSwitchLabel optProbeInterval
optFailTolerance optNotify notifyLabel optStrictMode optBlockNonProxiedUDP
optEnforceProfile optZeroLeak btnApply btnReset btnTest asgField optRing
sideState`.
Selectors read: `.side-item[data-target]`, `.panel-card[id^='p-']`.
Classes written: `geo-readout-value ok|warn|bad|muted`, `is-active`.

### `theme.js`
Public API used by both pages: `window.ASGField.boot(canvas,{state})`,
`.setState`, `.pulse`, `.destroy`; `window.ASGRing.build(el)`,
`.setState(el,state)`. Ring states: `up down warmup cfg off unknown`.

## 4. Structure

- **Popup** (384px): header → status hero (ring + chip + exit/city/clock/profile)
  → real-IP warning → system-VPN banner → tunnel mode → 6 KPI tiles → leak
  checklist (14 rows) → actions → footer + signature.
- **Options**: header + signature → sidebar (ring, `#sideState`, 6 nav items,
  footer mark) → 6 `.panel-card` (`p-general p-proxy p-print p-rtc p-tunnel
  p-hard`), one visible at a time.

## 5. RTL / bidi

`html dir="rtl"`. Latin machine data is `direction:ltr; unicode-bidi:isolate`
(`.k-value .hm-val .check-status .vpn-detail .warn-val .webrtc-row b
.geo-readout-value .side-state .ctrl-state`). Form fields are `direction:ltr;
text-align:left`.

## 6. Watermarks

`.np-watermark-layer` is `position:fixed; z-index:0` behind `.shell` (`z-index:1`)
and holds four `.np-watermark` corner marks. They sit in the shell's top/bottom
padding, so no mark is ever geometrically over a translucent control.

## 7. Icon

`icons/build.mjs` renders `icon16/48/128.svg` + `.png` with `sharp` from
independently authored per-size SVG sources. The mark is **"The Sentinel
Crown"**: a prince's three-point crown fused into the top edge of a
security shield, with a keyhole carved out of its core. The 16px master
is pure filled mass (no `<text>`, no strokes, no filters) so it survives
a browser toolbar; 48 and 128 add engraved circuit traces, nodes and an
NP monogram. Two colours only: teal mark on a deep slate tile; all hard
edges use integer or half-pixel coordinates with `crispEdges`.
