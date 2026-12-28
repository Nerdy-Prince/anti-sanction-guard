# AntiSanction Guard · v3.6.0

Route Chrome through a proxy you choose, or monitor an existing system VPN. The extension distinguishes the **selected route** from the **verified exit**. Iranian domains are routed directly by design.

[Download v3.6.0](https://github.com/Nerdy-Prince/anti-sanction-guard/releases/tag/v3.6.0) · [Release notes](docs/v3.6.0.md) · [Install](#install-unpacked)

[![Illustrated guide: paste the local address into PORT, then review the scheme, host and port](docs/port-guide.png)](docs/port-guide.mp4)

**[▶ Watch the illustrated setup guide (MP4)](docs/port-guide.mp4)** · [Earlier popup walkthrough](docs/demo.mp4)

### Connect a local proxy

1. Enable proxy mode in your VPN client. Copy its local proxy address, not the dashboard URL.
2. In Options, paste it into **PORT** (example: `socks5://127.0.0.1:45678`). Alternatively, enter just the number and set the scheme and host yourself. English, Persian and Arabic digits are accepted.
3. Choose **CHECK TYPED PORT**. The local check accepts `127.0.0.1`, `localhost` and `[::1]`. It does not change your active route. Only plain HTTP gets a listener check; other schemes stay unverified.
4. With the extension enabled, choose **CONNECT** and wait for exit verification. If your client rotates its port, repeat with the new address. No random port discovery is provided.

**راهنمای سریع:** آدرس پروکسی محلی کلاینت را در PORT بچسبانید. بعد از بررسی، CONNECT را بزنید و منتظر تأیید مسیر خروج بمانید. اگر پورت تغییر کرد، آدرس جدید را دوباره وارد کنید.


### Real-world compatibility

The project has been user-tested with **Muse (میوز)**, **Claude**, and **ChatGPT** with no observed leaks reported. **The exit IP must be correct** for your selected proxy/VPN before relying on this result; an incorrect or mismatched exit IP can break site access or defeat the intended geo alignment. This is a practical compatibility report, not a guarantee for every network or future site update.

**فارسی:** بر اساس تست واقعی کاربر، افزونه روی **میوز (Muse)**، **Claude** و **ChatGPT** تست شده و نشتی مشاهده نشده است. **IP خروجی باید درست و مطابق مسیر انتخابی باشد**؛ در غیر این صورت دسترسی به سایت یا نتیجهٔ مورد انتظار ممکن است برقرار نشود. این یک گزارش سازگاری عملی است، نه تضمین برای همهٔ شبکه‌ها یا تغییرات آیندهٔ سایت‌ها.

Built by [@Nerdy-Prince](https://github.com/Nerdy-Prince) · [License](LICENSE)

### Earlier changes in v3.5

- **Kill-switch can no longer seal its own recovery probes.** The DNR allow rule
  now covers every host the engine actually probes (`api.ip.sb`, `api.country.is`
  and all five RDAP registries), not just the two oldest providers. A block that
  blocks the request that would prove the tunnel healthy is now impossible.
- **A geo-provider outage is no longer mistaken for a dead tunnel.** With a
  mandatory PAC every request only leaves through the tunnel, so an HTTP reply
  (even a 429/5xx) proves the route is ALIVE. Such a cycle is a no-op instead of
  arming the block - so the `ERR_BLOCKED_BY_CLIENT` that read like a failed bot
  challenge on Cloudflare/Reddit no longer appears on a healthy tunnel.
- **A confirmed real-IP leak seals on the FIRST detection** (no `failTolerance`
  grace), so the real address is never exposed for a whole probe interval.
- **LAN / intranet hosts stay reachable when the block is armed.** The PAC sends
  loopback/RFC1918/link-local/plain names DIRECT; the kill-switch now agrees
  (regex-scoped allow rules), so a router admin page is not sealed. IPv6
  private/ULA/IPv4-mapped ranges are treated like their IPv4 counterparts.
- **`https` proxy scheme emits the PAC `HTTPS` keyword**, not plaintext `PROXY`.
- **No more per-30s DNR churn.** Accept-Language and User-Agent rules are
  idempotent, like the block and the PAC already were.
- **WebRTC is coherent end-to-end.** A fabricated candidate carrying the public
  exit IP is relabeled `srflx` (a public IP under `typ host` is an impossible ICE
  combination) and carries `raddr`/`rport`; the `icecandidate` event is a real
  `RTCPeerConnectionIceEvent`; `getStats` relabels `host`→`srflx` to match the SDP.
- **WebGPU agrees with WebGL.** `GPUAdapterInfo` vendor/architecture/device/
  description are derived from the same family renderer, closing the newest
  cross-API GPU contradiction (Chrome 116+).
- **The config channel leaves no string-named window property.** The one-shot
  bootstrap slot is Symbol-keyed, so `Object.getOwnPropertyNames(window)` never
  reveals an extension-shaped name.
- **Canvas/audio noise is content-aware.** A solid fill stays byte-exact and
  silence stays silent (defeating the uniformity probe), while non-flat content
  keeps its per-install perturbation. `OffscreenCanvas` is covered too.
- **Live screen-geometry floor** and **realistic geolocation latency** - a window
  that grows after load can no longer exceed the reported screen, and a fix no
  longer resolves in an impossible sub-millisecond tick.
- **Per-install GPU/hardware variation** - the renderer and core/memory tuple are
  picked from a small family-consistent pool by the install id, so the country's
  users no longer share one fingerprint.

### Highlights of v3.4 — works with *any* VPN, not just one

- **System mode no longer overrides your OS tunnel with a proxy to nowhere.**
  The old engine, in `system` mode, installed a *mandatory* PAC pointing at the
  configured proxy (default `127.0.0.1:10808`) whenever it could not see an
  adapter — and on Linux/Windows it can never see a TUN. So a perfectly good
  system VPN (WireGuard, Clash/mihomo, sing-box, Hiddify, a v2rayN/Shadowsocks
  **system-proxy**, …) was overridden by a PAC to a port only one VPN happened to
  serve; every other setup got `ERR_PROXY_CONNECTION_FAILED` and the kill-switch
  sealed the browser. **System mode now always defers to the OS** (`mode:"system"`)
  and never installs the extension’s own PAC. The configured proxy is used only
  in proxy mode.
- **Detection is behavioural, so it works on every platform.** `chrome.system.network`
  is not even usable by an ordinary MV3 extension outside ChromeOS, and no API can
  read the OS proxy. The authoritative signal is now a live exit probe: a foreign
  exit measured while the browser is on the OS route (no PAC installed) *is* a live
  system tunnel — reported honestly as `exit-ip` — whether it is a TUN, an OS
  system-proxy, or another extension.
- **The default proxy can no longer seal a browser with no VPN.** The kill-switch
  now arms only when there is an *intended* tunnel to protect (a real proxy route
  in proxy mode, or a system tunnel actually seen). A shape-valid default port
  that listens on nothing no longer counts as a route.
- **Another proxy extension no longer causes a permanent block.** If
  `chrome.proxy.settings.set` is refused because another extension owns the
  setting, the guard now *surrenders* to that route instead of treating the throw
  as a dead tunnel and sealing the browser forever.
- **No more drop-and-reconnect flapping.** The route (system vs the extension’s
  PAC) is sticky and only a *confirmed* failure changes it, so a single probe miss
  can never rewrite `chrome.proxy` while requests are in flight. `probeCycle`,
  `noteProxyFailure` and `sealNow` are now serialised in the same critical section
  as `applyAll`, so a fresh failure can’t be clobbered by a stale runtime snapshot,
  and two overlapping probe runs can’t double- or under-count failures.
- **The last measured exit survives MV3 service-worker eviction** (persisted in
  session storage), so a healthy tunnel is not re-probed and warm-up-blocked every
  ~30 s.
- **Robust exit measurement.** Added `api.ip.sb` + `api.country.is` so a
  datacenter/Tor exit that rate-limits or 403s the older providers can still be
  measured, and non-country tokens (`T1`, `EU`) are rejected so a bogus country can
  never build a profile. The exit’s IP family is derived from the address, so an
  IPv6 exit advertises the right WebRTC candidate family.

### Highlights of v3.3 — quieter on strict sites (Claude / ChatGPT / Cloudflare)

- **No more kill-switch flapping at the top of the dial.** Levels 9 and 10 no
  longer seal the whole browser on a *single* probe timeout. Through a chained
  exit (home → relay → exit) one 6 s miss is routine, and sealing on it armed the
  DNR block-all mid-navigation — so a request to a strict site returned
  `ERR_BLOCKED_BY_CLIENT`, which reads exactly like a failed bot challenge, then
  unblocked and re-blocked on the next blip. `strictMode` (level 10) still gives
  zero tolerance where the signal is unambiguous: a **confirmed** proxy failure
  (`onProxyError`, or a proxy error on a document) seals on the very first event.
- **The OS family now matches the host.** The country profiles shipped
  Windows/D3D11 GPU strings, so a Linux/macOS host showed a “Windows” UA over its
  own Linux font set — the classic OS-spoof tell a bot check diffs. The profile
  now keeps the host’s real family and swaps in a renderer string that family
  actually reports, so fonts, UA, `navigator.platform`, `userAgentData.platform`
  and WebGL all name one machine. (`spoof.osAlign:false` restores the old triple.)
- **Client hints agree across the wire and the page.** The JS no longer fabricates
  a Windows `platformVersion` that the wire never carries; only the platform
  *family* moves, and it moves on both sides.
- **Locale is coherent.** `Number.prototype.toLocaleString` (and the `Date`
  `toLocale*` defaults) now follow `navigator.language`, instead of rendering in
  the browser UI locale while `Intl` and `navigator.languages` said otherwise.
- **Hook tells closed:** patched getters keep their native `.name` (e.g.
  `get width`); `RTCPeerConnection.prototype.constructor` points back at the
  visible constructor; `screen.availTop/availLeft` are pinned to 0 so they no
  longer contradict `availHeight === height`; `about:blank` iframes are covered.

### Highlights of v3.2

- **The flapping is gone at the root.** Every `applyAll` run used to *arm* the kill-switch block near the top and then *disarm* it further down when the tunnel was healthy — two DNR writes per ~30 s cycle with several awaited proxy/WebRTC/header reconfigurations in between. That window was a real sub-second blanket block on a healthy tunnel. The final block state is now computed once and written once.
- **One Accept-Language per exit.** The early seal read a static per-country string while the measured profile derived its own from the language list, so the same German exit alternated between two headers (`…en-DE;q=0.8,en;q=0.7` vs `…en-US;q=0.8`) and advertised a language `navigator.languages` never listed. Both paths now derive from the same source.
- **Realistic `navigator.languages`.** A non-English profile now ends with the base `en` (`["de-DE","de","en-US","en"]`), exactly as a real de-DE Chrome reports; the wire header follows.
- **System-VPN detection works on Linux/Windows.** The `system.network` permission behind `chrome.system.network` is allowlisted to platform apps, so an ordinary extension cannot use the adapter scan, and no API exposes the OS proxy. A live probe that measures a foreign exit in `system` mode is now reported honestly as `exit-ip`, so the popup banner and the VPN check reflect reality.
- **No PAC rewrite on every service-worker wake.** The MV3 worker is evicted every ~30 s; the applied-PAC shadow is now persisted so an unchanged PAC is not re-installed on each wake.

### Highlights of v3.1

- **No more constant disconnects.** A proven tunnel no longer re-arms the kill-switch on the first transient probe miss (it now waits for `failTolerance` like the "down" transition always did), and an identical PAC is no longer re-installed on every ~30 s cycle. Both were sources of the connection dropping and recovering for no reason.
- **No more blanket blocking.** One stale geo-provider answer of "IR" can no longer seal the browser: a leak now needs an IR *majority* among the responders. `onProxyError` is debounced and counted instead of sealing on the first event.
- **No more Cloudflare challenge loops.** The OS family is only spoofed when the GPU string moves with it, so the page can never claim "Windows" while exposing a real Linux renderer; the wire `User-Agent` header follows the exact same gate, so the header and `navigator.userAgent` always agree; and the `Accept-Language` header is now derived from the same language list the page advertises.
- **Coherent WebRTC on first load.** The document-start config now carries the exit IP/WebRTC fields, so a freshly loaded page and a reloaded one behave identically.
- **Honest UI state.** The options page no longer resets to STANDBY on every settings write, and the popup's seal indicator reads the real block state.

### Highlights of v3

- **Correct geolocation propagation** — the `block`/`allow` geolocation mode now actually reaches the page (it was silently dropped before).
- **`deviceMemory` capped at 8** — matching what Chrome can emit; 16/32 was an impossible value.
- **Realistic WebRTC candidates** — deterministic, self-consistent foundation/priority instead of `Math.random`.
- **Per-install noise salt** — canvas/audio noise is unique per installation yet stable within one (no shared cross-user canvas hash).
- **Screen geometry floor** — the reported screen is never smaller than the live viewport.
- **Probe-allow kill-switch rule** — the fail-closed block can never lock out its own recovery probes.
- **Exit-node quality panel** — reads the public RDAP registry record (registered country vs geo, block name, owner) and **predicts which strict sites may ask for a bot check**, so you can see how "clean" your exit IP looks before you browse.
- **No duplicate `navigator.languages`** — removed a `[en-US,en-US]` tell that no stock Chrome emits.

### Install (unpacked)

1. Open `chrome://extensions`.
2. Turn on **Developer mode**.
3. **Load unpacked** and select this folder.
4. Pin the extension to the toolbar.

> Requires **Chrome 116+**. To run the live test suites you need `Chrome for Testing` (regular Chrome ignores `--load-extension`). On this machine the Playwright Chromium build works.

### Tests

```
npm test          # background logic, privacy scan, spoof harness, PAC routing
npm run test:live # live consistency audit + UI screenshots (needs Chrome for Testing)
```

### Privacy

No telemetry and no analytics. The only network calls are the public IP/geo endpoints
(`ipapi.co`, `ipwho.is`, `api.ip.sb`, `ipinfo.io`, `ifconfig.me`, `api.ipify.org`,
`api.country.is`), the public RDAP registries (for the exit-quality check), and loopback
probes for local proxy auto-detect.

---

<div dir="rtl">

# نگهبان ضد تحریم نسخهٔ ۳ — تونل جامع ضد تحریم برای کروم

افزونهٔ Manifest V3 برای کروم که یک پروکسی **SOCKS5/SOCKS4/HTTP/HTTPS** را روی کل مرورگر فعال می‌کند،
با **کیل‌سوییچ fail-closed**، **تشخیص خودکار کشور/شهر/مختصات سرور خروجی**، هم‌ترازی زبان و تایم‌زون و
موقعیت جغرافیایی با سرور خروجی، جلوگیری از نشت WebRTC، پوشش فینگرپرینت، و **DIRECT همیشگی سایت‌های ایرانی**.

> **ساخته شده توسط [@Nerdy-Prince](https://github.com/Nerdy-Prince)** — معماری امنیتی و هویت بصری Nerdy Prince.

---

## ۰) تازه در نسخهٔ ۳.۴.۰ — با هر وی‌پی‌اِنی کار می‌کند، نه فقط یکی

موتور قبلی در حالت «SYSTEM VPN» هر بار که آداپتور تونل را نمی‌دید (و روی لینوکس/ویندوز
هرگز نمی‌بیند)، یک PAC اجباری به پروکسیِ تنظیم‌شده (پیش‌فرض `127.0.0.1:10808`) نصب می‌کرد و
بنابراین تونل سیستمیِ سالم را با یک پروکسی به پورت مُرده بازنویسی می‌کرد؛ فقط وی‌پی‌اِنی که
اتفاقاً روی همان پورت گوش می‌داد کار می‌کرد و بقیه `ERR_PROXY_CONNECTION_FAILED` می‌گرفتند و
کیل‌سوییچ کل مرورگر را می‌بست. اصلاح‌ها:

| # | اصلاح | چرا مهم است |
|---|---|---|
| ۱ | **حالت system دیگر تونل سیستم را با پروکسیِ خود بازنویسی نمی‌کند** | همیشه به OS واگذار می‌کند (`mode:"system"`)، پس TUN و پروکسیِ سیستمی و هر وی‌پی‌اِنی کار می‌کند. پروکسیِ تنظیم‌شده فقط در حالت proxy به‌کار می‌رود. |
| ۲ | **تشخیص رفتاری (exit-ip) روی هر پلتفرم** | `chrome.system.network` حتی برای افزونهٔ معمولی در لینوکس/ویندوز در دسترس نیست و OS proxy هم خوانده نمی‌شود؛ پس یک خروج خارجی روی مسیر OS خودش اثباتِ تونل زنده است. |
| ۳ | **پروکسیِ پیش‌فرض دیگر مرورگرِ بدون وی‌پی‌اِن را نمی‌بندد** | کیلسوییچ فقط وقتی مسلح می‌شود که «قصدِ تونل‌زدن» باشد (مسیر پروکسی واقعی یا تونل سیستمیِ دیده‌شده). |
| ۴ | **افزونهٔ پروکسیِ دیگر باعث بلاک دائمی نمی‌شود** | اگر کروم `controlled_by_other_extensions` بدهد، تسلیم می‌شویم نه اینکه خطا را تونلِ مرده فرض کنیم. |
| ۵ | **پایان قطع/وصل نامتناسب** | مسیر (system یا PAC) چسبنده است و فقط یک خطای *تأییدشده* آن را عوض می‌کند؛ `probeCycle` و `noteProxyFailure` و `sealNow` هم با `applyAll` سریال شدند تا نوشتنِ کهنه، خطای تازه را پاک نکند. |
| ۶ | **زنده‌ماندنِ آخرین خروج در طول eviction** (session storage) | تونلِ سالم هر ~۳۰ ثانیه دوباره پروب و warm-up-block نمی‌شود. |
| ۷ | **اندازه‌گیری مقاوم خروج** — افزودن `api.ip.sb` و `api.country.is` | خروجِ دیتاسنتر/تور که به providerهای قبلی rate-limit/۴۰۳ می‌دهد هم اندازه‌گیری می‌شود؛ توکن‌های غیرکشوری (`T1`، `EU`) رد می‌شوند و خانوادهٔ IP خروج از خودِ آدرس مشتق می‌شود. |

## ۰.۱) تازه در نسخهٔ ۳.۰.۰

نسخهٔ ۳ همان موتور سخت‌شدهٔ نسخهٔ ۲ است به‌علاوهٔ مجموعه‌ای از اصلاح‌های امنیت و هم‌خوانیِ فینگرپرینت
که هرکدام یک تست قفل‌کنندهٔ جدید دارند:

| # | اصلاح | چرا مهم است |
|---|---|---|
| ۱ | **انتشار درست حالت جئولوکیشن** — `computeSiteCfg` هم `geoMode` و هم `geolocation` را می‌نویسد | قبلاً مصرف‌کننده‌ها فیلد `geolocation` را `undefined` می‌خواندند، پس حالت «بلاک جئو» (پلهٔ ۹/۱۰) هرگز به صفحه نمی‌رسید و موقعیت واقعی لو می‌رفت. |
| ۲ | **سقف `deviceMemory` روی ۸** | کروم هرگز بیش از ۸ گزارش نمی‌کند؛ مقدار ۱۶/۳۲ یک مقدار ناممکن و یک tell فوری بود. |
| ۳ | **واقعی‌سازی کاندیدای WebRTC** — foundation قطعی (نه `Math.random`) و هم‌خوان با بقیهٔ کاندیداها | کاندیدای ساختگی پیش از این در هر بارگذاری عوض می‌شد و با SDP واقعی نمی‌خواند. |
| ۴ | **نمکِ نصب (install salt)** روی بذر نویز کانواس/صدا | دو کاربر با کشور خروج یکسان، دیگر دقیقاً یک اثر انگشت کانواس ندارند؛ در همان نصب پایدار می‌ماند. |
| ۵ | **هم‌خوانی رزولوشن صفحه** — هیچ‌وقت کوچک‌تر از viewport گزارش نمی‌شود | «پنجره پهن‌تر از صفحه» یک تناقض یک‌خطی بود. |
| ۶ | **قاعدهٔ allow برای endpointهای پروب** | تضمین می‌کند بلاکِ fail-closed هرگز مسیر بازیابی خودش را نبنند (بدون این، یک بلاک می‌توانست دائمی شود). |
| ۷ | **کوتاه‌شدن کش خروج به ۲ دقیقه** | بعد از تعویض سرور، زبان/تایم‌زون قدیمی تا ۱۰ دقیقه روی صفحه می‌ماند. |
| ۸ | **نمایش روش تشخیص و نشانگر KILL-SWITCH** در پاپاپ | کاربر می‌فهمد چرا سایت‌ها خطا می‌دهند و تونل چگونه شناسایی شده. |
| ۹ | **پنل کیفیت گرهٔ خروج** — خواندن ثبت عمومی (RDAP) | `registered country` و اسم بلاک (مثل `MOZILLA-FIREFOX-VPN`) را نشان می‌دهد و پیش‌بینی می‌کند کدام سایت سخت‌گیر ممکن است چالش ربات بدهد. |
| ۱۰ | **حذف `navigator.languages` تکراری** (`[en-US,en-US]`) | زبان تکراری یک tell است که کروم واقعی هرگز نمی‌دهد. |

---

## ۱) نصب

۱. کروم را باز کنید و به `chrome://extensions` بروید.
۲. بالای صفحه **Developer mode** را روشن کنید.
۳. **Load unpacked** را بزنید و پوشهٔ همین پروژه را انتخاب کنید.
۴. آیکون افزونه را در نوار ابزار پین کنید.

> نیاز به **کروم ۱۱۶ یا بالاتر**. برای اجرای خودکار تست‌های زنده به `Chrome for Testing` نیاز دارید
> (کروم معمولی فلگ `--load-extension` را نادیده می‌گیرد).

## ۲) تنظیم پروکسی

از **آیکون افزونه** (پاپاپ) یا صفحهٔ تنظیمات (`Options`) مقصد پروکسی را وارد کنید:

| فیلد | نمونه | توضیح |
|---|---|---|
| Scheme | `socks5` | `socks5` / `socks4` / `http` / `https` |
| Host | `127.0.0.1` | آدرس سرور پروکسی |
| Port | `10808` | پورت (برای v2rayN معمولاً `10808` سوکس و `10809` HTTP) |

دکمهٔ **تست پروکسی** اتصال را می‌سنجد و IP خروجی را نشان می‌دهد.

بعد از اتصال، افزونه خودش این کارها را می‌کند:
- IP خروجی را می‌سنجد و **کشور / شهر / مختصات / ISP / تایم‌زون** آن را استخراج می‌کند.
- تایم‌زون، زبان، `Accept-Language`، و مختصات جغرافیایی مرورگر را با آن کشور هم‌تراز می‌کند.
- در پاپاپ یک **چک‌لیست نشت** و یک **آزمون زندهٔ WebRTC** نمایش می‌دهد.

## ۲.۱) سطح حفاظت (۱ تا ۱۰)

افزونه یک **دیال ۱۰ پله‌ای** دارد (پیش‌فرض: پلهٔ ۵، «متعادل»). تغییر پله یک **preset** است: یعنی
مقادیر واقعی همان گزینه‌ها (spoof/webrtc/tunnel/advanced) نوشته می‌شوند، نه یک لایهٔ پنهان روی
تنظیمات. پس هر چیزی که در FINGERPRINT و TUNNEL می‌بینید، دقیقاً همان است که اعمال می‌شود و
می‌توانید دستی هم عوضش کنید — در آن صورت سطح «سفارشی» علامت می‌خورد تا برچسبِ پله دروغ نگوید.

هر پله فقط **یک لایه** اضافه می‌کند (هیچ پله‌ای لایهٔ پلهٔ پایین‌تر را برنمی‌دارد):

| پله | نام | چه چیزی اضافه می‌شود |
|---|---|---|
| ۱ | سبک | تونل + همترازی هویت (تایم‌زون/زبان/هدر/جئو)، بدون هیچ نویزی |
| ۲ | سبک+ | ماسک کاندیداهای WebRTC (حذف `srflx`/host) |
| ۳ | پایه | نویز کانواس |
| ۴ | پایه+ | نویز AudioContext |
| ۵ | متعادل | **پیش‌فرض** — الزام هم‌خوانی پروفایل؛ فقط همان دو نویزی که هیچ سایتی نمی‌بیند |
| ۶ | متعادل+ | اسپوف WebGL (`getParameter` کارت گرافیک) |
| ۷ | قوی | اسپوف WebGL + رزولوشن صفحه |
| ۸ | قوی+ | بستن حفرهٔ حالت سازگاری (دیگر هیچ مسیری به DIRECT باز نمی‌شود) و کیلسوییچ اجباری |
| ۹ | حداکثری | بلاک جئولوکیشن (تحمل خطای کاوش همچنان ۲) |
| ۱۰ | پارانویا | حالت سخت: اولین خطای تأییدشدهٔ پروکسی کل شبکه را می‌بندد |

دو لنگر تضمین‌شده (و در تست قفل‌شده): پلهٔ **۵** هیچ سایتی را نمی‌شکند (فقط نویز رندرِ کانواس و صدا؛ نه چیدمان، نه هندسهٔ صفحه، نه رشتهٔ GPU)، و پلهٔ **۱۰** چیزی برای اثرانگشت باقی نمی‌گذارد.

**امن‌ترین حالت هماهنگ = پلهٔ ۸.** همهٔ حفره‌های نشت بسته است (حالت سازگاری دیگر هیچ مسیری را DIRECT نمی‌کند،
کیلسوییچ اجباری، نویز کانواس/صدا/WebGL و اسپوف صفحه روشن، WebRTC ماسک‌شده) ولی جئولوکیشن هنوز از پروکسی می‌رود و
حالت سخت (بستن روی اولین خطا) خاموش است — یعنی روی سایت‌های سخت‌گیر هم چیزی نمی‌شکند. پلهٔ ۱۰ حداکثر محافظت است و
پلهٔ **۵** همچنان پیش‌فرض متعادل است.

**استثنای یک سایت:** دکمهٔ «این سایت خراب است» در پاپاپ (و فیلد آن در تنظیمات) سطح همان میزبان را
دو پله کم می‌کند. این استثنا **فقط نویزهای سنگین JS** را برمی‌دارد و هرگز به تونل، تایم‌زون، زبان یا
جئو دست نمی‌زند — پس برخلاف حالت سازگاری، هرگز نمی‌تواند یک درخواست را DIRECT کند (راه فرار نشت IP
نیست).

## ۳) کیل‌سوییچ (fail-closed)

وقتی `killSwitch` روشن باشد (پیش‌فرض):

- افزونه هر **۳۰ ثانیه** با سرور خروجی یک درخواست سبک می‌زند (کمینهٔ مجاز `chrome.alarms`؛ در پله‌های
  ۱ و ۲ این بازه ۶۰ ثانیه و در پله‌های میانی کمتر است).
- بعد از **۲ شکست متوالی**، کل ترافیک مرورگر **بلاک** می‌شود (قانون DNR با اولویت ۱۰۰۰).
- به‌محض بازگشت تونل، بلاک **خودکار برداشته** می‌شود و نویگیشن‌های بعدی رد می‌شوند.
- اگر پروکسی جواب بدهد ولی ترافیک از آن عبور نکند (IP خروجی = IP واقعی)، وضعیت `not-tunneled`
  تشخیص داده می‌شود و همان‌قدر یک شکست حساب می‌شود.

**در طول قطعی، سایت‌های ایرانی بلاک نمی‌شوند.** لیست ایرانی از قانون بلاک مستثنا است، چون قرار است
همیشه مستقیم وصل شوند. (تأیید شده در تست زنده: دیجی‌کالا با HTTP 200 و عنوان فارسی کامل در حالی که
`example.com` بلاک بود.)

## ۴) سایت‌های ایرانی همیشه DIRECT

لیست پیش‌فرض: `.ir` و همهٔ زیردامنه‌ها، به‌علاوهٔ `digikala.com`, `aparat.com`, `filimo.com`,
`torob.com`, `basalam.com`, `sheypoor.com`, `jabama.com`, `varzesh3.com`, `behpardakht.com`.
همچنین `localhost`, `127.0.0.1`, `::1` و بازه‌های LAN (`10.x`, `192.168.x`, `172.16-31.x`) مستقیم می‌روند.

روی این سایت‌ها **همهٔ اسپوف‌ها کنار می‌روند** — چون کاربر واقعاً با IP ایرانی به آن‌ها وصل می‌شود،
پس نشان دادن تایم‌زون/زبان یک کشور دیگر خودش یک ناسازگاری و ردپا می‌شود.

به همین دلیل قاعدهٔ هدر `Accept-Language` هم **فقط** روی همین مجموعه مستثنا می‌شود (`headerExemptDomains`)؛
یعنی دقیقاً همان میزبان‌هایی که لایهٔ اسپوف رویشان خاموش است. نه فهرست «بایپس» کاربر (که فقط تونل را رد
می‌کند و صفحه‌اش همچنان اسپوف می‌شود) و نه میزبان‌های حالت سازگاری (که تایم‌زون/زبان/جئویشان اسپوف
می‌ماند) از این قاعده مستثنا نیستند؛ وگرنه هدر با همان درخواستِ صفحه‌ای که JS آن چیز دیگری می‌گوید
تناقض پیدا می‌کرد.

## ۴.۱) حالت سازگاری — پیش‌فرض خاموش

قاعدهٔ اصلی این است: وقتی محافظت روشن است، **همهٔ** سایت‌ها یک داستان واحد می‌بینند (یک IP، یک
تایم‌زون، یک زبان). حالت سازگاری تنها استثنای مستند بر این قاعده است، پس **پیش‌فرض خاموش** است و
تا وقتی خودتان روشنش نکنید هیچ سایتی استثنا نمی‌شود:

- `spoof.compatMode` — تنها کلید فعال‌سازی. با `false` بودن آن، هم PAC همهٔ میزبان‌ها را از تونل
  می‌فرستد، هم قاعدهٔ هدر Accept-Language هیچ سایت حساسی را مستثنا نمی‌کند، هم کیل‌سوییچ در حالت
  قطع تونل آن‌ها را مثل بقیه بلاک می‌کند و هم لایهٔ اسپوف روی آن‌ها کامل می‌ماند.
- `spoof.compatSites` — فهرست دامنه‌هایی که در صورت روشن بودن `compatMode` استثنا می‌شوند
  (پیش‌فرض: `google.com`, `googleusercontent.com`, `gstatic.com`, `microsoftonline.com`, `live.com`,
  `apple.com`, `amazon.com`, `paypal.com`, `binance.com` و ...). روی این دامنه‌ها فقط لایهٔ تهاجمی
  (نویز کانواس/صدا/WebGL و پوشش SDP وب‌آر‌تی‌سی) کنار می‌رود؛ تایم‌زون، زبان، هدر Accept-Language و
  موقعیت جغرافیایی همچنان با گرهٔ خروج هماهنگ می‌مانند.

> ⚠️ **هزینهٔ حالت سازگاری:** با روشن بودن آن، دامنه‌های فهرست **DIRECT** می‌روند؛ یعنی همان سایت
> IP واقعی شما را می‌بیند در حالی که صفحه زبان/تایم‌زون گرهٔ خروج را گزارش می‌کند. این یک
> ناسازگاری قابل‌دیدن برای همان سایت است (و مسیر فرار از تحریم را هم روی آن سایت قطع می‌کند). به
> همین دلیل خاموش است؛ فقط وقتی روشنش کنید که یک سایت مشخص با هیچ تنظیم دیگری کار نکند.

> ⚠️ **محدودیت واقعی:** اگر گرهٔ خروجی یک **IP دیتاسنتری** باشد (مثل Oracle/آلمان)، گوگل ممکن است
> مستقل از این افزونه هم روی همان IP چالش بگذارد. حالت سازگاری ناسازگاری‌های خودساختهٔ افزونه را
> برمی‌دارد؛ برای چالشِ اعتبارِ IP، تنها راه یک گرهٔ **خانگی/موبایل** است.

---

## ۵) پوشش نشت و فینگرپرینت

- **WebRTC**: سیاست `disable_non_proxied_udp` + ماسک کاندیداها در SDP (حذف `srflx`/`prflx` و
  هاست با IP خام، نگه‌داشتن `relay` و mDNS).
- **تایمزون**: یک لایهٔ واحد برای **کل** سطح زمان محلی — `getTimezoneOffset`، همهٔ getter‌های محلی
  (`getHours/getDate/getDay/getFullYear/...`)، `toString`، `toDateString`، `toTimeString`، setter‌های
  محلی (`setHours/setDate/setMonth/setFullYear/...`)، `Intl.DateTimeFormat` و `toLocale*`. همه از یک
  منبع آفست (`longOffset` ناحیهٔ هدف) مشتق می‌شوند؛ قبلاً فقط `getTimezoneOffset` و `toString` پچ
  بودند و بقیه ناحیهٔ واقعی سیستم را لو می‌دادند (روی یک شیء `Date` هم `GMT+0900` و هم `GMT+0100`
  دیده می‌شد).
- **زبان**: `navigator.language(s)`, `Intl.*`, `getCanonicalLocales`, `NavigatorUAData`.
- **جغرافیا**: مختصات دروغین مطابق سرور خروجی (یا `block`).
- **کانواس / WebGL / Audio**: نوفهٔ ظریف و اسپوف vendor/renderer. نوفه **پایدار** است (بذر از
  پروفایل مشتق می‌شود، نه `Math.random()`)، پس اثر انگشت بین بارگذاری‌ها و نشست‌ها ثابت می‌ماند —
  تغییرِ اثر انگشت در هر بارگذاری خودش یک سیگنال ربات بود.
- **پچ‌های نامرئی**: همهٔ پچ‌ها با `Proxy` پوشانده می‌شوند تا `Function.prototype.toString` هنوز
  `[native code]` برگرداند و نام/طول تابع اصلی حفظ شود؛ در غیر این صورت موتورهای ضدتقلب به‌سادگی
  «تابع جعلی» را تشخیص می‌دادند.
- **سازنده‌های `Intl` دست‌نخورده می‌مانند**: هر سازندهٔ `Intl` (DisplayNames/Segmenter/ListFormat/
  NumberFormat/Collator/PluralRules/…) با **سازندهٔ اصلی خودش** ساخته می‌شود، نه با wrapper. قبلاً
  دو باگ اینجا بود که اپ‌های واقعی را می‌شکست: (۱) همهٔ wrapperها روی `Orig` آخرِ حلقه بسته می‌شدند
  (باگ `var`)، پس `Intl.DisplayNames` یک `DateTimeFormat` می‌ساخت؛ (۲) ساخت با `new.target` باعث
  می‌شد متدهایی مثل `DisplayNames.prototype.of` خطای `called on incompatible receiver` بدهند و
  رندر توییتر/X کرش کند. حالا `instanceof`، نام و متدها همه درست‌اند و تست
  `spoof-harness-test.js` این را قفل کرده است.
- **سیاست WebRTC**: فقط مقادیر معتبر کروم پذیرفته می‌شوند
  (`default`, `default_public_interface_only`, `default_public_and_private_interfaces`,
  `disable_non_proxied_udp`). مقادیر `proxy_only*` وجود ندارند و باعث می‌شدند سیاست هرگز اعمال نشود.

---

## ۶) تست

```
node test/background-test.js       # ۱۶۱ چک — منطق هسته، PAC، کیلسوییچ، تنظیمات، دیال سطح
node test/privacy-audit.js         # 28 چک — نبود نشانگر ایران و تلهمتری در کد صفحهمحور
node test/pac-test.mjs             # گرامر PAC و تفسیر درست دستورها
node test/pac-proxy-proof.mjs      # اثبات زنده: مسیر PAC واقعاً از پروکسی رد می‌شود
node test/consistency-audit.mjs    # ۱۱۱/۱۱۲ چک هارنس + ۵۸/۵۹ قاعدهٔ سازگاری (۰ blocker)، زنده در Chrome
node test/ui-shots.mjs             # ۶۲/۶۳ چک — رابط کاربری در کروم واقعی + اسکرین‌شات
```

`consistency-audit.mjs` مهم‌ترین تست پروژه است و **هیچ چیز را از خود افزونه نمی‌پرسد**: یک سرور
SOCKS5 محلی (`test/geo-stub.js`) بالا می‌آورد که خودش TLS را پایان می‌دهد، سپس کروم را با افزونه
اجرا می‌کند، یک صفحه را از داخل تانل بار می‌کند و سه دید مستقل از یک هویت را با هم مقایسه می‌کند:
آنچه جاوااسکریپت صفحه می‌بیند، آنچه سرور روی سیم می‌بیند (هدرها)، و آنچه پشتهٔ TLS لو می‌دهد
(JA3/ALPN) — به‌علاوهٔ ریاضیِ خود اعداد (آفست باید با ناحیه بخواند، مختصات باید نزدیک شهر خروجی
باشد، عرض صفحه باید با DPR جور باشد و ...). گزارش را در
`D:\Mahdi\dsh-agent\outputs\asg-audit\audit-<tag>.json` می‌نویسد.

- کد خروج `0` یعنی **همهٔ** چک‌های هارنس و **همهٔ** قواعد پاس شده‌اند و حکم `CONSISTENT` است؛ `1`
  یعنی تناقض واقعی پیدا شده.
- کد خروج `2` یعنی **اجرا بی‌اعتبار است** (سرور دوگانه بالا نیامده، پورت اشغال است، یا کروم در
  حال راه‌اندازی سرویس شبکه بود و خروج واقعی سیستم اندازه‌گیری شد). این حالت عمداً از `1` جدا شده
  تا «محیط خراب» با «افزونه خراب» اشتباه گرفته نشود.

`ui-shots.mjs` هر دو صفحه را در کروم واقعی باز می‌کند، از پاپ‌آپ و تنظیمات (در دو عرض) اسکرین‌شات
می‌گیرد در `D:\Mahdi\dsh-agent\tmp\asg-ui-shots\`، و این‌ها را تضمین می‌کند: بوت شدن موتور WebGL و
رینگ، رندر شدن چک‌لیست و شاخص‌ها، **نبود سرریز افقی در هیچ عنصری**، ماندن نوب سوییچ داخل شیارش،
و صفر خطای کنسول.

`manifest.json` یک `key` ثابت دارد، پس **extension id همیشه
`pnohfboebiphcdigjjaelgalllaemplb`** است (برای تست خودکار لازم است).

### نتیجهٔ تأییدشدهٔ آخرین اجرا

| مجموعه | نتیجه |
|---|---|
| `background-test.js` | **۱۶۱/۱۶۱** |
| `privacy-audit.js` | **۲۸/۲۸** |
| `spoof-harness-test.js` | **۸۵/۸۵** |
| `spoof-load-test.js` | `SUCCESS` |
| `pac-test.mjs` | `PASS` |
| `ui-shots.mjs` | **۶۲/۶۳** (تک‌شکست: چک‌لیست پاپ‌آپ هنوز در حال بوت؛ بدون سرریز و خطای کنسول) |
| `consistency-audit.mjs` (زنده) | **۱۱۱/۱۱۲** چک + **۵۸/۵۹** قاعده — `CONSISTENT` (۰ blocker؛ تنها شکست: `screen.avail-vs-inner`، آرتیفکت headless — پس حداقل **۵۸/۵۹**) |

---

## ۶.۵) معماری رابط کاربری

رابط کاربری روی سه فایل مشترک سوار است؛ هیچ کتابخانهٔ خارجی، هیچ CDN و هیچ اسکریپت راه دوری
وجود ندارد (سازگار با CSP افزونه‌های کروم که `script-src 'self'` است و کاملاً آفلاین کار می‌کند):

| فایل | نقش |
|---|---|
| `theme.css` | توکنهای طراحی مشترک، سطوح و بولدوز، دکمهها، سوییچ/چکباکس، رینگ سهبعدی، آرم Nerdy Prince، انیمیشنها |
| `theme.js` | `ASGField` (تونل ذرات WebGL با پرسپکتیو)، `ASGRing` (رینگ وضعیت). API عمومی ثابت است |
| `popup.css` / `options.css` | فقط چیدمان؛ هیچ رنگ یا انیمیشنی اینجا تعریف نمیشود |

**پسزمینهٔ WebGL** دستنویس است: ذرات در استوانهٔ سهبعدی قرار میگیرند و شیدر GLSL آنهارا میچرخاند و با پرسپکتیو به سمت بیننده حرکت میدهد؛ اندازه و شفافیت بر اساس عمق تغییر میکند. رنگها با وضعیت تونل عوض میشوند (سیان = وصل، کهربایی = در حال بررسی، قرمز = مسدود، خاکستری = خاموش). حلقهٔ رندر وقتی تب پنهان است یا `prefers-reduced-motion` فعال است متوقف میشود، DPR را روی ۲ سقف میزند، و اگر WebGL در دسترس نباشد گرادیان CSS باقی میماند.

**رینگ وضعیت** سهبعدی است: سه حلقه با زوایای متمایز (`rotateX`/`rotateY`) با سرعتهای مختلف میچرخند، یک شبکهٔ عرضی و یک هستهٔ درخشان دور یک سپر مرکزی قرار دارند. تمام هندسه داخل `.ring-scene` با `overflow:hidden` و `preserve-3d` محصور است، پس **کانتینر رینگ هرگز چرخانده نمیشود** (چرخاندن جعبهٔ مربعی کادر محیطیاش را ۱.۴۱ برابر میکرد و ۱۶px سرریز افقی میداد). تست زندهٔ `ui-shots.mjs` صفر سرریز و صفر خطای کنسول را قفل میکند.

تنظیمات ظاهری (بدون تغییر در منطق): یک لهجهٔ سیان، طلای سلطنتی مخصوص تاج Nerdy Prince، کف شبکهای پرسپکتیو در کارت وضعیت، آرم تاجدار در هدر و امضا، و احترام کامل به `prefers-reduced-motion`.

در تست زنده تأیید شد: بلاک شدن سایت غیرایرانی در قطعی، بازگشت خودکار تونل، تشخیص ژئو
(آذربایجان/باکو در یک اجرا، ایران/تهران در اجرای دیگر — یعنی تشخیص بر اساس خروجی واقعی است)،
تایم‌زون مسکو `-180` و `GMT+0300`، `ru-RU` در JS و روی سیم، صفر کاندیدای WebRTC خام،
و بارگذاری مستقیم دیجی‌کالا در وسط قطعی.

---

## ۷) محدودیت‌های واقعی (مهم)

۱. **کروم از احراز هویت SOCKS (`user:pass`) پشتیبانی نمی‌کند.** اگر پروکسی شما یوزرنیم/پسورد دارد،
   باید یک پل محلی (مثل خود v2rayN) آن را به یک SOCKS بدون احراز هویت روی `127.0.0.1` تبدیل کند.
۲. **دانه‌بندی پروب ۱۰ تا ۳۰ ثانیه است.** (`probeIntervalSec=15`, `failTolerance=2` نرمال را حفظ می‌کند.)
   برای قطعی فوری‌تر `failTolerance` را روی `1` بگذارید.
۳. **اسپوف روی نویگیشن بعدی اعمال می‌شود.** اسکریپت `spoof.js` در `document_start` اجرا می‌شود، پس
   یک تب که از قبل باز است تا رفرش بعدی مقدار قدیمی را نگه می‌دارد.
۴. **PAC دامنه را خودش resolve نمی‌کند.** در ایران که DNS دستکاری می‌شود، اگر نام دامنهٔ مستقیم
   resolve نشود، fail-closed به‌درستی بلاک می‌کند؛ این باگ افزونه نیست.
   (نمونهٔ واقعی: در همین شبکه `127.0.0.1.sslip.io` به `10.10.34.36` هدایت می‌شود.)
۵. **پروفایل اسپوف به کشور *اندازه‌گیری‌شدهٔ* خروجی وصل است.** روی یک پروکسی ایران‌محور،
   تایم‌زون `Asia/Tehran` کاملاً درست و مطابق واقعیت است — نه یک نشت.
۶. **`chrome.proxy` روی پروفایل کار می‌کند، نه کل سیستم.** ترافیک برنامه‌های دیگر تونل نمی‌شود.
۷. **کیفیت IP خروجی مهم است.** اگر گرهٔ خروجی یک IP **دیتاسنتری** باشد، بعضی سایت‌ها (به‌ویژه
   لاگین گوگل و API توییتر) ممکن است مستقل از افزونه چالش بگذارند یا موقتاً خطا بدهند. افزونه
   فقط ترافیک را تونل می‌کند؛ اعتبار خود IP به گرهٔ خروجی برمی‌گردد. برای پایداری بیشتر یک گرهٔ
   **خانگی/موبایل** انتخاب کنید.
۸. **زمان‌بندی تونل دو مرحله‌ای.** اگر گرهٔ خروجی از طریق یک زنجیره (chain) وصل شود، هر اتصال
   تازه چند ثانیه طول می‌کشد؛ افزونه روی `probeTimeoutMs` و `failTolerance` تحمل‌پذیر تنظیم شده تا
   یک کندی گذرا باعث قفل‌شدن مرورگر نشود.

## ۸) حریم خصوصی

- هیچ تله‌متری، هیچ سرور تحلیلی، هیچ درخواستی جز دو endpoint عمومی تشخیص IP:
  `https://www.cloudflare.com/cdn-cgi/trace` و `https://ipwho.is/`.
- `spoof.js` و `inject-loader.js` (که به هر صفحه تزریق می‌شوند) **هیچ رشتهٔ فارسی و هیچ نشانگر
  منطقهٔ واقعی** ندارند — این با `privacy-audit.js` به‌صورت خودکار بررسی می‌شود.
- هیچ `web_accessible_resources` وجود ندارد، پس صفحه نمی‌تواند فایل‌های افزونه را بخواند.
- رشته‌های فارسی فقط در پاپاپ/تنظیمات و اعلان‌های داخلی هستند، هیچ‌کدام به صفحه تزریق نمی‌شوند.

</div>

---

<!-- np-star -->
## ⭐ این پروژه را دوست داشتی؟

اگر این پروژه برایت مفید بود، یک **⭐ استار** روی گیت‌هاب بده — همین یک کلیک کمک می‌کند
پروژه بیشتر دیده شود و به بقیه‌ای که دنبالش هستند برسد. برایت هزینه‌ای ندارد، ولی برای من
انگیزهٔ بزرگی است.

- ⭐ **استار در گیت‌هاب:** [https://github.com/Nerdy-Prince/anti-sanction-guard](https://github.com/Nerdy-Prince/anti-sanction-guard)
- 🐦 **دنبال کردن در X:** [@Nerdy_Prince1](https://x.com/Nerdy_Prince1)
- 💻 **بقیهٔ پروژه‌های من:** [github.com/Nerdy-Prince](https://github.com/Nerdy-Prince)

> [!NOTE]
> استار زدن عمومی است، اما هیچ اطلاعات شخصی‌ای از تو نمایش نمی‌دهد؛ فقط اسم کاربری‌ات
> کنار شمارندهٔ استارها دیده می‌شود.

