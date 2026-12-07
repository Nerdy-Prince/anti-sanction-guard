# گزارش تفصیلی ممیزی `background.js`

**پروژه:** AntiSanction Guard v2 — نسخهٔ ۲.۰.۰
**دامنهٔ ممیزی:** فقط `background.js` (خطوط ۱ تا ۲۳۷۱). فایل‌های `spoof.js`، `inject-loader.js`، `popup.js` و `options.js` بررسی نشده‌اند و هیچ ادعایی دربارهٔ آن‌ها مطرح نمی‌شود.
**روش:** خواندن کامل فایل، مقابلهٔ ادعاهای کامنت‌ها با کد، و راستی‌آزمایی دو واقعیت پلتفرمی با مستندات رسمی کروم:
- `chrome.system.network.NetworkInterface` فقط سه فیلد دارد: `address`, `name`, `prefixLength` — **هیچ فیلد `type` وجود ندارد**.
- `chrome.proxy.PacScript.mandatory` («اگر true باشد، PAC نامعتبر باعث fallback به اتصال مستقیم نمی‌شود؛ پیش‌فرض false است») و رویداد `chrome.proxy.onProxyError`.

**آنچه تست‌ها پوشش می‌دهند (و بنابراین این یافته‌ها «تست‌شده» نیستند):** `test/background-test.js` عمدتاً *ساختار* را می‌سنجد (محتوای رشتهٔ PAC، اعضای قاعدهٔ DNR، ترتیب رخدادها با fetch شبیه‌سازی‌شده). رفتار واقعی PAC نامعتبر، `mandatory=false`، `onProxyError`، معناشناسی `excludedInitiatorDomains`، هویت آداپتورهای ویندوز، و همزمانی (concurrency) تست نشده‌اند.

---

## بخش ۱ — نشت / شکاف‌های fail-closed (اولویت اول)

### F1 — PAC نامعتبر بی‌سروصدا به DIRECT سقوط می‌کند، چون `mandatory: true` تنظیم نشده است
**مکان:** `background.js:1345-1354`

```js
if (effectiveProxy) {
  const pac = buildPacScript(effectiveProxy, settings.bypass || [], compatSitesFor(settings.spoof));
  try {
    await chrome.proxy.settings.set({ value: { mode: "pac_script", pacScript: { data: pac } }, scope: "regular" });
```

**چرا مهم است:** `PacScript.mandatory` پیش‌فرض `false` است. یعنی اگر PAC پارس نشود یا اجرای `FindProxyForURL` خطا بدهد، هستهٔ شبکهٔ کروم **fallback به DIRECT** می‌کند. در همان بازه، بلاک DNR خاموش است (چون `tunnelState = "up"` و در خطوط ۱۴۰۴-۱۴۱۰ بلاک برداشته می‌شود). نتیجه: مرورگر با IP واقعی به اینترنت وصل می‌شود در حالی که UI می‌گوید «محافظت فعال است» — دقیقاً همان نشت IP واقعی که این پروژه برای جلوگیری از آن ساخته شده. این نقطهٔ صفرِ معماری fail-closed است.
**اصلاح حداقلی:** `pacScript: { data: pac, mandatory: true }`. با این یک کلمه، PAC نامعتبر ترافیک را می‌بلعد (fail-closed) به‌جای اینکه به مسیر مستقیم فرار کند.
**اطمینان:** قطعی.

### F2 — هیچ شنونده‌ای برای `chrome.proxy.onProxyError` وجود ندارد
**مکان:** غایب. در کل فایل (جست‌وجو) نه `onProxyError` هست و نه هیچ مسیر رویدادی برای خطای پروکسی. تنها کشف خرابی، چرخهٔ پولینگ خطوط ۱۶۱۵-۱۷۴۹ است.
**چرا مهم است:** کروم برای هر خطای پروکسی رویداد `onProxyError` با فیلدهای `{details, error, fatal}` می‌فرستد و مستندات صریح می‌گوید «اگر `fatal` درست باشد، تراکنش شبکه قطع شده است؛ در غیر این‌صورت اتصال مستقیم استفاده می‌شود» — یعنی مسیر مستقیم/نشت واقعاً وجود دارد. «لحظهٔ بین خرابی پروکسی و بلاک» که در صورت مسئله آمده، همین‌جاست: با `failTolerance = 2` و بازهٔ پیش‌فرض ۱۵ ثانیه، تا دو چرخه (~۳۰ ثانیه) هیچ بلاکی اعمال نمی‌شود و Chrome حتی ممکن است در همین بازه به DIRECT سقوط کند.
**اصلاح حداقلی:** ثبت `chrome.proxy.onProxyError.addListener(({fatal, error}) => { if (fatal) setBlock(true, …); invalidateVPNCache(); })` و در کنارش کاهش `failTolerance` در `strictMode`.
**اطمینان:** قطعی (نبود شنونده) / احتمالی (شدت نشت در عمل).

### F3 — رشته‌های کنترل‌شده توسط کاربر بدون escape داخل PAC تزریق می‌شوند → PAC خراب → fallback به DIRECT
**مکان:** `background.js:560` و `background.js:567`

```js
const bypass = (bypassList || []).map(h => `"${h.replace(/"/g, '\\"')}"`).join(", ");
...
const compat = (Array.isArray(compatSites) ? compatSites : []).map(d => `"${d}"`).join(",\n    ");
```

`validateAndSanitizeSettings` (خطوط ۱۰۱۳-۱۰۲۲ و ۱۰۲۹-۱۰۳۷) فقط «آرایه بودن» و «خالی نبودن» را بررسی می‌کند؛ محتوای عناصر پاک‌سازی نمی‌شود.
**چرا مهم است:** دو حفره:
1. `bypass`: فقط `"` escape می‌شود. کاراکتر `\` escape نمی‌شود؛ ورودی مثل `a\` رشته را می‌شکند (`"a\"` → کوتیشن پایانی escape می‌شود) و PAC را به syntax error می‌رساند.
2. `compat` (خط ۵۶۷): **حتی** `"` هم escape نمی‌شود؛ ورودی `a" ; …` مستقیماً داخل کد PAC تزریق می‌شود.
طبق F1 و مستندات، PAC خراب + `mandatory=false` = fallback سراسری به DIRECT = نشت کامل IP واقعی.
**اصلاح حداقلی:** به‌جای ساخت دستی رشته، از `JSON.stringify(entry)` برای هر عنصر استفاده کنید (هم `"` و هم `\` و هم newline را امن می‌کند)، و مقادیر را با یک الگوی سخت‌گیرانهٔ دامنه (مثل `validHost`) فیلتر کنید.
**اطمینان:** قطعی (نبود escape کامل) / احتمالی (بهره‌کشی عملی).

### F4 — `setBlock` هیچ `try/catch` ندارد؛ یک ورودی نامعتبر کل `applyAll` را نیمه‌کاره رها می‌کند و بلاک را حذف می‌کند
**مکان:** `background.js:1125-1155`، فراخوانی بدون محافظ در `background.js:1325`

```js
async function setBlock(block, bypass, compatList) {
  if (block) {
    const allExcludedDomains = blockExemptDomains(bypass, compatList);
    await chrome.declarativeNetRequest.updateDynamicRules({ addRules: [{ id: DNR_BLOCK_ID, … }] });
```

**چرا مهم است:** `excludedRequestDomains` باید دامنه‌های معتبر باشند. ورودی‌های bypass که توسط کاربر می‌آیند (و فقط `\*.` ابتدایی و IP-لیترال در `blockExemptDomains` خطوط ۱۱۰۸-۱۱۲۳ فیلتر می‌شوند) می‌توانند قاعده را نامعتبر کنند: مثلاً `*foo.com` (ستارهٔ وسط)، `http://x.com`، `example.com.` (نقطهٔ پایانی)، یا دامنهٔ دارای کاراکتر غیرمجاز. در این حالت `updateDynamicRules` reject می‌شود؛ چون `setBlock` در خط ۱۳۲۵ بیرون از `try` است، کل `applyAll` همان‌جا متوقف می‌شود: پروکسی تنظیم نمی‌شود، `runtime` به‌روز نمی‌شود، و **قاعدهٔ بلاک هم نصب نمی‌شود**. برخلاف `applyAcceptLanguage` (خطوط ۱۸۲۸-۱۸۶۲) که `try/catch` دارد.
**اصلاح حداقلی:** بدنهٔ `setBlock` را در `try/catch` بگذارید و در صورت شکست، قاعده را با لیست خالی/حداقلی دوباره تلاش کنید؛ همچنین در `validateAndSanitizeSettings` هر عنصر `bypass`/`compatSites` را با یک الگوی دامنه اعتبارسنجی کنید.
**اطمینان:** قطعی (نبود try/catch) / احتمالی (شدت عملی).

### F5 — هاست‌های IPv6 لیترال از پروکسی عبور نمی‌کنند و DIRECT می‌روند
**مکان:** `background.js:602-615`

```js
  // Plain hostnames (no dots) -> DIRECT (local intranet)
  if (isPlainHostName(host)) return "DIRECT";

  var ipv4Literal = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
```

**چرا مهم است:** `isPlainHostName` روی میزبان بدون نقطه `true` می‌دهد. یک لیترال IPv6 مثل `2001:db8::1` (و همچنین شکل براکت‌دار `[2001:db8::1]`) هیچ نقطه‌ای ندارد → DIRECT. گارد نشت فقط برای IPv4 نوشته شده (`ipv4Literal`). یعنی ناوبری به یک IPv6 لیترال عمومی، خارج از تونل و با IP واقعی انجام می‌شود، در حالی که بلاک DNR هم خاموش است (حالت up).
**اصلاح حداقلی:** قبل از `isPlainHostName`، لیترال IPv6 را تشخیص دهید (`/^\[?[0-9a-f:]+\]?$/i` همراه با حداقل دو `:`) و آن را «میزبان عمومی» تلقی کنید (به پروکسی بفرستید)، نه میزبان local.
**اطمینان:** احتمالی (شکل دقیق `host` در PAC برای IPv6 ممکن است با/بی‌براکت باشد؛ در هر دو حالت شرط بدون‌نقطه برقرار است).

### F6 — مسیرهای «semi-leak» عمدی: bypass کاربر و compatMode، IP واقعی را با اثر انگشت جعلی ترکیب می‌کنند
**مکان:** PAC خطوط ۵۸۵-۶۰۰؛ کامنت‌های ۵۱۰-۵۳۸ و ۵۶۱-۵۶۶ خودشان این را تأیید می‌کنند.
**چرا مهم است:** دامنه‌های compat (وقتی روشن باشد) و هر ورودی bypass، در PAC به `DIRECT` می‌روند، اما **پروفایل جعل زمانی/زبان/geo فعال می‌ماند** (`computeSiteCfg` خطوط ۱۹۹۹-۲۰۱۲ برای compat فقط canvas/webgl/audio/webrtc را خاموش می‌کند). یعنی روی همان میزبان، IP واقعی می‌رود ولی صفحه می‌گوید در آلمان است. برای bypass که کاربر خودش اضافه می‌کند (پیش‌فرض فقط `localhost`/`127.0.0.1`/`::1` است؛ ولی UI به کاربر اجازهٔ افزودن می‌دهد) این یک نشت واقعی IP است. ضمناً `normalizeBypass` (خطوط ۴۷۵-۴۸۱) که برای حذف پیشوند `*.` نوشته شده، **هیچ‌جا فراخوانی نمی‌شود**؛ پس ورودی `*.example.com`:
- در PAC بی‌اثر است (الگوی `*.*` با `dnsDomainIs`/`shExpMatch` روی `example.com` نمی‌خورد → تونل می‌شود)،
- اما در `blockExemptDomains` (خط ۱۱۱۴) پیشوند `*.` حذف می‌شود → از بلاک مستثنا می‌شود.
نتیجه: ناهم‌راستایی بین PAC و kill-switch، و باگ کارکردی «میزبانی که کاربر bypass کرده ولی تونل می‌شود».
**اصلاح حداقلی:** `normalizeBypass` را روی لیست bypass پیش از `buildPacScript` و `blockExemptDomains` اعمال کنید تا هر دو از یک منبع واحد بخوانند؛ و در UI برای دامنه‌های bypass هشدار «IP واقعی روی این دامنه؛ پروفایل جعل شده» نشان دهید.
**اطمینان:** قطعی (مرگِ کد `normalizeBypass`) / قطعی (ناهم‌راستایی PAC و DNR).

### F7 — قاعدهٔ Accept-Language (DNR) می‌تواند برخی سایت‌ها را بشکند و برای صفحات ایرانی-initiated اعمال می‌شود
**مکان:** `background.js:1834-1858`

```js
      addRules: enabled ? [{
        id: DNR_AL_ID,
        priority: 50000,
        action: { type: "modifyHeaders", requestHeaders: [{ header: "accept-language", operation: "set", value: lang }] },
        condition: {
          resourceTypes: DNR_RESOURCE_TYPES,
          excludedRequestDomains: allExcludedDomains.length ? allExcludedDomains : ["ir"]
        }
      }] : [],
```

**چرا مهم است:**
- **بایپس‌پذیری:** صفحه نمی‌تواند هدر ست‌شده توسط DNR را بازنویسی کند (DNR بر هدر صفحه مقدم است)؛ پس از سمت وب‌سایت بایپس‌پذیر نیست. اما یک افزونهٔ دیگر با قاعدهٔ `modifyHeaders` و priority بالاتر می‌تواند مقدار را عوض کند — و این پروژه هیچ مسیری برای تشخیص/بازگرداندن آن ندارد.
- **شکستن سایت‌ها:** هدر روی **همهٔ** انواع منبع از جمله sub-resource/XHR/websocket ست می‌شود. سایت‌هایی که با `Vary: Accept-Language` کش می‌شوند یا محتوا را با این هدر مذاکره می‌کنند، ممکن است نسخهٔ کش‌شدهٔ زبانی دیگر را سرو کنند.
- **ناهم‌راستایی initiator:** قاعده `excludedInitiatorDomains` ندارد. یعنی درخواستی که یک صفحهٔ ایرانی (که خودش native/unspoofed است) به یک دامنهٔ خارجی می‌زند، هدر زبان جعلی می‌گیرد؛ در حالی که Promise همان صفحه native است. برای مقایسه، قاعدهٔ بلاک (خط ۱۱۴۱) فقط `excludedInitiatorDomains: [chrome.runtime.id]` دارد. اگر هدف «هم‌راستایی کامل» است، حداقل باید میزبان‌های IR به‌عنوان initiator هم مستثنا شوند.
- **کارایی:** در هر `applyAll` این قاعده تا سه بار نوشته/بازنویسی می‌شود (`sealAcceptLanguage` خط ۱۲۱۸ + خط ۱۴۱۳، و خود applyAll) که نوشتن مکرر DNR است.
**اصلاح حداقلی:** `excludedInitiatorDomains: headerExemptDomains()` را اضافه کنید و `resourceTypes` را به آن‌چه نیاز دارید محدود کنید (اصلاً چرا websocket/csp_report؟).
**اطمینان:** قطعی (نبود exclusion و بایپس‌ناپذیری از سمت صفحه) / حدسی (شکستن واقعی در سایت‌های خاص).

### F8 — در حالت system بدون پروکسی معتبر، `probeCycle` بلاک را روشن می‌کند ولی `applyAll` آن را خاموش می‌کند (حالت متناقض)
**مکان:** `applyAll` خطوط ۱۳۲۳-۱۳۲۸ در برابر `probeCycle` خطوط ۱۷۲۷-۱۷۳۲

```js
// applyAll
const hasProxyOrVPN = vpnAdapterActive || proxyConfigValid(proxy);
if (killSwitch && enabled && hasProxyOrVPN) { await setBlock(true, …); } else { await setBlock(false, …); }
...
// probeCycle
rt.failCount = (rt.failCount || 0) + 1;
if (rt.failCount >= failTolerance && killSwitch) {
  rt.tunnelState = "down";
  await setBlock(true, settings.bypass, compatSitesFor(settings.spoof));
```

**چرا مهم است:** `probeCycle` برای روشن‌کردن بلاک فقط `killSwitch` را می‌سنجد و `hasProxyOrVPN` را نمی‌سنجد. در نتیجه در حالت `system` که هیچ VPN شناسایی نشده و پروکسی هم نامعتبر است، بلاک روشن می‌شود و کل مرورگر قفل می‌شود، در حالی که `applyAll` روی همان تنظیمات مسیر «DIRECT و بدون بلاک» را انتخاب می‌کند. دو ماشین حالت متناقض روی یک منبع. همچنین `probeCycle` بلاک را روشن می‌کند ولی هرگز آن را در مسیر موفقیتِ system برنمی‌دارد مگر با `applyAll` بعدی.
**اصلاح حداقلی:** شرط `probeCycle` را با `hasProxyOrVPN` هم‌راستا کنید یا بهتر، مسیر تصمیم «بلاک» را به یک تابع واحد ببرید که هر دو مسیر از آن استفاده کنند.
**اطمینان:** قطعی.

### F9 — پنجرهٔ بین خرابی پروکسی و بلاک + ریسک گم‌شدن آلارم یک‌باره
**مکان:** `background.js:1764-1767`

```js
function scheduleProbe(settings) {
  const interval = (settings.tunnel?.probeIntervalSec || 15) * 1000;
  chrome.alarms.create(PROBE_ALARM, { delayInMinutes: interval / 60000 });
}
```

**چرا مهم است:** آلارم **یک‌باره** است و فقط در انتهای هر `probeCycle` دوباره ساخته می‌شود. اگر service worker در میانهٔ `probeCycle` (بین `await`ها) توسط کروم خاموش شود، آلارم بعدی هرگز ساخته نمی‌شود → دیگر هیچ پولینگی اجرا نمی‌شود → اگر بعداً تونل بمیرد، بلاک **هرگز** روشن نمی‌شود و nشت رخ می‌دهد. (توجه: بر خلاف تصور رایج، سقف حداقلی کروم در حال حاضر ۱ ثانیه است، پس ۱۵ ثانیه کلمپ نمی‌شود؛ اما یک‌باره‌بودن آلارم پابرجاست.)
**اصلاح حداقلی:** از `periodInMinutes` با کف ۱ دقیقه استفاده کنید و در `onStartup`/`onInstalled` با `chrome.alarms.get` وجود آن را تضمین کنید (الگوی رسمی خود مستندات).
**اطمینان:** احتمالی.

### F10 — استثنای initiator در قاعدهٔ بلاک به‌رفتار نامطمئن تکیه دارد
**مکان:** `background.js:1141`

```js
          excludedInitiatorDomains: [chrome.runtime.id]
```

**چرا مهم است:** این استثنا باید بگذارد پولینگ‌های خود افزونه (`fetchExitEndpoint`) در حالی که بلاک روشن است اجرا شوند تا تونل دوباره «up» شود. اگر معناشناسی `excludedInitiatorDomains` برای درخواست‌های سرویس‌ورکر افزونه برقرار نباشد، درخواست‌های خود افزونه هم بلاک می‌شوند → **بلاک هرگز برداشته نمی‌شود** (قفل دائمی پس از اولین down). این رفتار در تست پوشش داده نشده (تست فقط محتوای قاعده را چک می‌کند).
**اصلاح حداقلی:** یک تست یکپارچهٔ واقعی (e2e با `puppeteer`/`e2e-cdp.mjs`) که بلاک را روشن کند و ببیند پولینگ‌ها سبز می‌شوند؛ در صورت شکست، به‌جای استثنای initiator از یک allow-rule با priority بالاتر برای دامنه‌های endpoint استفاده کنید.
**اطمینان:** حدسی.

---

## بخش ۲ — تشخیص VPN ویندوز (شکایت صریح کاربر)

### F11 — کلید `type === "vpn"` **کد مرده** است؛ API فیلد `type` ندارد
**مکان:** `background.js:814-822`

```js
    for (const iface of interfaces) {
      const name = (iface.name || "").toLowerCase();
      const type = (iface.type || "").toLowerCase();
      const address = iface.address || "";

      const isVPN =
        type === "vpn" ||
        VPN_NAME_PATTERNS.some((p) => name.includes(p)) ||
        VPN_ADDRESS_PREFIXES.some((p) => address.startsWith(p));
```

**چرا مهم است:** مستندات رسمی `chrome.system.network.NetworkInterface` فقط `address`, `name`, `prefixLength` را تعریف می‌کند. `type` همیشه `undefined` است، پس شرط `type === "vpn"` هرگز true نمی‌شود — یعنی «سیگنال اول» که کامنت خطوط ۷۷۶-۷۷۹ ادعا می‌کند «نام‌ها سیگنال قابل‌اعتماد سراسری هستند» عملاً فقط تطبیق زیررشتهٔ نام باقی می‌ماند. این ریشهٔ «گاهی VPN فعال را تشخیص نمی‌دهد» است.
**اصلاح حداقلی:** شرط مرده را حذف و منطق را روی `name` + «تطبیق مجموعهٔ آداپتورهای پایه» (F14) بنا کنید.
**اطمینان:** قطعی.

### F12 — فهرست نام‌ها، آداپتورهای واقعیِ رایج ویندوز را از دست می‌دهد
**مکان:** `background.js:780-786`

```js
const VPN_NAME_PATTERNS = [
  "tun", "tap", "vpn", "wireguard", "wintun", "utun", "ipsec", "openvpn",
  "proton", "mullvad", "nord", "expressvpn", "surfshark", "cyberghost",
  "tailscale", "zerotier", "hamachi", "softether", "l2tp", "pptp",
  "clash", "sing-box", "singbox", "nekoray", "v2ray", "outline", "shadowsocks", "psiphon"
];
const VPN_ADDRESS_PREFIXES = ["10.8.", "198.18.", "198.19."];
```

**چرا مهم است (موارد قطعیِ ازدست‌رفته روی ویندوز):**
1. **VPN داخلی ویندوز (IKEv2/L2TP/SSTP/PPTP)** که با «Add VPN connection» ساخته می‌شود: نام آداپتور = **نامی که کاربر تایپ کرده** (مثلاً `office` یا `Work`) → هیچ الگویی نمی‌خورد.
2. **Cisco AnyConnect**: نام آداپتور «Cisco AnyConnect Virtual Miniport Adapter» — نه `vpn` دارد نه `tap`/`tun` → از دست می‌رود. (همین برای **Palo Alto GlobalProtect** با «PANGP Virtual Ethernet Adapter».)
3. **WireGuard رسمی** اگر تونل را `wg0` بنامید: آداپتور `wg0` → الگویی نمی‌خورد (فقط اگر «WireGuard» در نام باشد می‌گیرد).
4. **Clash Meta / Mihomo در حالت TUN**: آداپتور اغلب `Mihomo` یا `Meta` نام دارد؛ الگوی `clash` آن را نمی‌گیرد.
5. **v2rayN / Shadowsocks-Windows در حالت «system proxy» (پیش‌فرض)**: **هیچ آداپتوری ساخته نمی‌شود.** `getNetworkInterfaces` چیزی نشان نمی‌دهد؛ ولی ترافیک واقعاً از پروکسی سیستم می‌رود. این مورد «قطعاً» در طراحی فعلی نامرئی است.
6. **نام دلخواه برای هر کلاینت** (NordLynx/Mullvad/Tailscale معمولاً می‌گیرند، ولی نام‌های دلخواه نه).
**اصلاح حداقلی (کوتاه‌مدت):** افزودن `anyconnect`, `pangp`, `globalprotect`, `mihomo`, `meta`, `sing-tun`, `proxifier`, `nordlynx`، و مهم‌تر: تشخیص نام‌های دلخواه با روش F14.
**اطمینان:** احتمالی (قوی) — زنجیرهٔ نام‌گذاری آداپتور ویندوز در نسخه‌ها تغییر می‌کند، ولی موارد ۱، ۲، ۵ قطعی‌اند.

### F13 — پیشوند `10.8.` روی LAN معمولی false positive می‌دهد و پروکسی را حذف می‌کند
**مکان:** خط ۷۸۶ + اثرش در `applyAll` خطوط ۱۳۴۰-۱۳۴۳ و ۱۳۵۵-۱۳۵۸

```js
      effectiveProxy = vpnAdapterActive ? null : proxyConfigValid(proxy) ? proxy : null;
...
      // VPN active but no user proxy configured - use direct (system VPN handles routing)
      await chrome.proxy.settings.set({ value: { mode: "direct" }, scope: "regular" });
```

**چرا مهم است:** هر شبکهٔ خانگی/اداری روی `10.8.0.0/24` (که کاملاً رایج است) `VPN_ADDRESS_PREFIXES` را فعال می‌کند → `vpnAdapterActive = true` → افزونه **PAC را کاملاً حذف** و `mode: "direct"` می‌گذارد، با این باور که «تونل سیستم مسیر را می‌کشد». اگر در همان لحظه ISP مبدأ ایرانی باشد، پولینگ IR را می‌بیند و مسیر اصلاح می‌شود؛ اما اگر پروب geo شکست بخورد یا egress غیرایرانی دیده شود، مرورگر DIRECT می‌رود و افزونه «محافظت‌شده» گزارش می‌کند.
**اصلاح حداقلی:** پیشوند `10.8.` را حذف کنید (این پیشوند فقط وقتی معنا دارد که نام آداپتور هم VPN باشد) و شرط را به «نام مشکوک **AND** آدرس در محدودهٔ غیر-LAN یا جدید» تبدیل کنید (F14).
**اطمینان:** احتمالی.

### F14 — شرط `iface.prefixLength` و بلعیدن خطا، سیگنال‌های معتبر را دور می‌ریزند
**مکان:** `background.js:824` و `background.js:853-856`

```js
      if (isVPN && address && iface.prefixLength) {
...
  } catch (e) {
    console.warn("[ASG] VPN detection failed:", e);
    return { detected: false, interfaces: [], error: String(e) };
  }
```

**چرا مهم است:** اگر `prefixLength` صفر یا `undefined` باشد (سازگاری نسخه‌ها)، آداپتور VPN معتبر دور ریخته می‌شود. و اگر خود API خطا بدهد، به‌جای «نامعلوم/مشکوک»، «VPN ندارد» برگردانده می‌شود — سمت ناامن خطا می‌افتد (fail-open).
**اصلاح حداقلی:** شرط `prefixLength` را حذف یا به `prefixLength ?? 0` تبدیل کنید؛ در `catch` نتیجه را `{detected: null, error}` علامت بزنید تا مصرف‌کننده بتواند «نامعلوم» را از «قطعاً نیست» تفکیک کند.
**اطمینان:** قطعی.

### F15 — طراحی پیشنهادی تشخیص مطمئن VPN روی ویندوز (با APIهای واقعاً موجود)

ترکیب سه سیگنال مستقل، چون هیچ‌کدام تنها کافی نیست:

**(الف) تشخیص پروکسی/تونل سطح سیستم از طریق خود API پروکسی.** اگر افزونه کنترل‌کننده نباشد، `chrome.proxy.settings.get({incognito:false})` پیکربندی **مؤثر** (شامل تنظیمات سیستم) را برمی‌گرداند و `levelOfControl` می‌گوید چه کسی کنترل می‌کند (`controllable_by_this_extension`, `controlled_by_other_extensions`, `not_controllable`, `controlled_by_this_extension`). اگر `levelOfControl !== "controlled_by_this_extension"` و `value.mode` یکی از `pac_script`/`fixed_servers`/`auto_detect` باشد، یعنی یک کلاینت (v2rayN system-proxy، Clash system proxy، …) پروکسی سیستم را ست کرده — همان موردی که `getNetworkInterfaces` اصلاً نمی‌بیند.

**(ب) خط پایهٔ آداپتورها + تشخیص «آداپتور تازه».** در نصب/اجرای اول، مجموعهٔ `name`های آداپتورهای فیزیکی و آدرس‌هایشان را در `storage.local` ذخیره کنید. در هر پولینگ، هر آداپتور **تازه** با آدرس خصوصی (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`) که در خط پایه نیست را «مشکوک به VPN» بدانید. این روش مستقل از نام، مورد ۱ و ۴ و ۵ از F12 را می‌پوشاند (نام دلخواه، Mihomo، …).

**(ج) آزمون هم‌خوانی egress.** یک مجموعهٔ ثابت از میزبان‌های «پروب» را در PAC با `DIRECT` مسیردهی کنید (مثلاً `if (host === "probe1.example") return "DIRECT";`) و IP/کشور واقعی را از مسیر مستقیم اندازه بگیرید؛ همزمان egress فعلی را اندازه بگیرید. اگر کشور egress فعلی با کشور خط پایه متفاوت بود، در حالی که پروکسی خودِ افزونه دخیل نیست، یک تونل شخص‌ثالث فعال است → `vpnAdapterActive = true`. این روش **به نام آداپتور وابسته نیست** و برای حالت TUN و Non-TUN هر دو کار می‌کند.

**(د) واکنش فوری:** `chrome.proxy.onProxyError` (F2) برای خطای پروکسی، و بازخوانی سبک `getNetworkInterfaces` روی همان آلارم یک‌دقیقه‌ای موجود (Chrome در MV3 رویداد «تغییر شبکه» ندارد، پس پولینگ رشتهٔ آداپتورها لازم است).

---

## بخش ۳ — تشخیص geo / exit (شکایت «تشخیص موقعیت/کشور گاهی خراب است»)

### F16 — اگر فقط `api.ipify.org` جواب بدهد، هیچ کشوری وجود ندارد → خطا تلقی می‌شود → kill-switch با پروکسی سالم
**مکان:** `background.js:918-928` و مصرف‌کننده‌ها خطوط ۱۶۳۹ و ۱۶۹۹

```js
  const best = results.find((r) => r.countryCode) || results.find((r) => r.ip) || null;
  if (best && best.countryCode) { lastKnownVPNExit = best; lastKnownVPNExitAt = Date.now(); }
  return best;
...
      if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {   // probeCycle:1639
```

و تعریف endpoint چهارم: خط ۸۸۲ `{ url: "https://api.ipify.org?format=json", parse: (d) => ({ ip: d.ip }) }`.

**چرا مهم است:** سه از چهار endpoint سرویس ثالث‌اند و مستعد محدودیت نرخ (۴۲۹) و IP-block هستند. اگر آن سه شکست بخورند و فقط ipify بماند، `best` فقط `ip` دارد و `countryCode` ندارد → در `probeCycle` شرط خط ۱۶۳۹ برقرار نمی‌شود → `rt.failCount++` → پس از `failTolerance` **بلاک کامل مرورگر، در حالی که پروکسی کاملاً سالم است**. این دقیقاً «خرابی تشخیص geo» است که کاربر گزارش کرده: PID نتیجهٔ geo ندارد و کد مسیر «IP-فقط» را به‌عنوان موفقیت نمی‌شناسد.
**اصلاح حداقلی:** وقتی IP اندازه‌گیری شد ولی کشور معلوم نیست، تونل را up نگه دارید: یا یک مسیر «IP-only success» اضافه کنید (تونل بالاست، پروفایل از آخرین مقدار معلوم استفاده کند)، یا یک منبع دوم کشور (مثلاً DNS-over-HTTPS به `1.1.1.1` با `chrome.dns`؟ در دسترس نیست) و در نهایت یک نقشهٔ محلیِ netblock→country برای موارد بدیهی. حداقل کار: `countryCode` گمشده را «نتیجهٔ نامعلوم» بدانید، نه «خرابی تونل».
**اطمینان:** قطعی.

### F17 — «هر پاسخ IR برنده است»: یک پاسخ اشتباه/بدجغرافیا، کل مرورگر را قفل می‌کند و در عوض یک IR واقعیِ بدجغرافیا را از دست می‌دهد
**مکان:** `background.js:914-927`

```js
  const iranian = results.find((r) => r.countryCode === "IR");
  if (iranian) return { ...iranian, leak: true };
```

**چرا مهم است:** بدون هیچ رأی‌گیری/توافقی، اگر یکی از چهار سرویس، IP خروجی شما را به‌اشتباه «IR» ببیند (خطای رایج دادهٔ geo برای IPهای پروکسی/اسپم‌بلوک‌شده)، افزونه تصمیم «لو رفتن» می‌گیرد → بلاک کامل و false-positive. و بالعکس: اگر یک egress واقعاً ایرانی از نگاه **همهٔ** سرویس‌ها غیرایرانی دیده شود، نشت تشخیص داده نمی‌شود. ضمناً `leak: true` که ست می‌شود هیچ‌جا خوانده نمی‌شود.
**اصلاح حداقلی:** رأی اکثریت (۲ از ۳ بخش مستقل) و در کنار آن مقایسهٔ IP با خط پایهٔ IP واقعی (F19) به‌عنوان سیگنال اصلی نشت.
**اطمینان:** احتمالی (availability) / حدسی (false IR).

### F18 — geo در سطح «کشور» است و همان مختصات/شهر پایتخت را تحمیل می‌کند؛ برای کشورهای ناموجود، مختصات `(0,0)` می‌دهد
**مکان:** `GEO_PROFILES` خطوط ۶۳-۳۳۹ (فقط ۱۲ کشور)؛ `getGeoProfile` خطوط ۶۲۸-۶۵۶؛ `effectiveProfile` خطوط ۶۸۳-۶۹۲

```js
  if (sp.autoProfile && measuredExit && measuredExit.countryCode) {
    const geo = getGeoProfile(measuredExit.countryCode);
    return {
      timezone: sp.timezone || geo.timezone,
      ...
      geoLat: geoMode === "proxy" && geo.coordinates ? geo.coordinates.lat : null,
      geoLng: geoMode === "proxy" && geo.coordinates ? geo.coordinates.lng : null,
```

و fallback خطوط ۶۳۳-۶۳۵: `const tz = TZ_BY_COUNTRY[cc] || "UTC"; … coordinates: { lat: 0, lng: 0 }`.

**چرا مهم است:**
1. `measuredExit.lat/lng/city` (که endpoint خط ۸۶۹/۸۷۵/۸۸۰ برمی‌گرداند و در `rt.exitLat/exitCity` ذخیره می‌شود) **نادیده گرفته می‌شود**؛ پروفایل همیشه از `GEO_PROFILES[cc]` یعنی پایتخت ساخته می‌شود. برای کشورهای چندمنطقه‌ای (US، CA، AU، RU، BR) نتیجه: IP در لس‌آنجلس، اما `timezone: America/New_York` و مختصات نیویورک و `rt.exitCity: "Los Angeles"` → «اثر انگشتِ ناسازگار» که هدف اصلی پروژه نقض آن است و یک بردار تشخیص فوری.
2. برای کشوری که در `TZ_BY_COUNTRY` هست ولی در `GEO_PROFILES` نیست (مثلاً `ES`, `TR`, `IN`)، مختصات `(0,0)` است؛ `effectiveProfile` هنگام `geoMode === "proxy"` همان `lat:0, lng:0` را به صفحه می‌دهد → Geolocation API می‌گوید «خلیج گینه». این نه‌تنها نشت نیست، بلکه جعل را لو می‌دهد.
3. ۱۲ کشور در `GEO_PROFILES` و ~۵۰ کشور در `TZ_BY_COUNTRY`؛ بقیه به `UTC`/`en-US` سقوط می‌کنند (کم‌خطر ولی بدون geo).
**اصلاح حداقلی:** در `effectiveProfile`، اگر `measuredExit.lat/lng` معتبرند، همان‌ها را ترجیح دهید؛ و اگر مختصات `0,0` است، geolocation spoof را خاموش کنید تا حداقل ادعای دروغ مکان نکنید. یک نگاشت شهر→منطقهٔ زمانی هم برای کشورهای چندمنطقه‌ای لازم است.
**اطمینان:** قطعی.

### F19 — «IP واقعی» در واقع IP واقعی نیست: پولینگ‌های خود سرویس‌ورکر هم از PAC عبور می‌کنند
**مکان:** `background.js:1284-1301`

```js
  let realIp = rt.realIp || null;
  if (!vpnAdapterActive && enabled && !measuredExit) {
    const cached = VPN_FRESH_TRIGGERS.has(trigger) ? null : recentExit(EXIT_CACHE_TTL_MS);
    const exitInfo = reusedExit || cached || (await probeExitEndpoints());
    if (exitInfo && exitInfo.countryCode && exitInfo.countryCode !== "IR") {
      measuredExit = { ...exitInfo, source: proxyConfigValid(proxy) ? "proxy-probe" : "direct-probe" };
```

**چرا مهم است:** `chrome.proxy.settings` با `scope:"regular"` شامل `fetch` خود سرویس‌ورکر افزونه هم می‌شود. پس `probeExitEndpoints()` در این بلوک، درخواست را از همان PAC موجود می‌فرستد. در `onStartup`، PAC ذخیره‌شدهٔ نشست قبل هنوز فعال است → «خط پایهٔ IP واقعی» عملاً خروجی پروکسی را اندازه می‌گیرد، نه IP واقعی ISP. در نتیجه `realIp`/`direct-probe` گمراه‌کننده است و مقایسهٔ «IP واقعی در برابر IP خروج» (که کل منطق ضد نشت باید روی آن بنا شود) وجود ندارد. تنها سیگنال نشت، `countryCode === "IR"` است.
**اصلاح حداقلی:** برای اندازه‌گیری IP واقعی، باید آگاهانه مسیر DIRECT تحمیل شود: یک مجموعهٔ میزبان‌پروب در PAC که `DIRECT` می‌گیرند (همان ایدهٔ F15-ج)، یا یک `bypassList` موقتی برای فقط میزبان پروب. سپس `exitIp === realIp` را به‌عنوان شرط «نشت» قرار دهید.
**اطمینان:** قطعی (عبور fetch افزونه از PAC) / احتمالی (گمراه‌بودن خط پایه در همهٔ مسیرها).

### F20 — جزئیات endpointها و کش ۱۰ دقیقه‌ای
**مکان:** خطوط ۸۶۶-۸۸۳، ۹۴۰-۹۵۱، ۱۲۸۸

```js
  { url: "https://ipinfo.io/json", parse: (d) => { const loc = String(d.loc || "").split(",");
      return { cc: d.country, country: d.country, city: d.city, ip: d.ip, isp: d.org, lat: loc[0], lng: loc[1] }; } },
...
    const cached = VPN_FRESH_TRIGGERS.has(trigger) ? null : recentExit(EXIT_CACHE_TTL_MS);
```

**چرا مهم است:** (الف) در ipinfo، `country` با کد دوتایی پر می‌شود نه نام کشور (خط ۸۷۵) → در `rt.exitCountry` نام درست درمی‌آید ولی `country` منبع، کد است (کازمتیک). (ب) `ifconfig.me/all.json` مستعد ۴۲۹/۵۰۳ است. (ج) برای triggerهایی مثل `storage-change`/`patch`/`set-config` که در `VPN_FRESH_TRIGGERS` (خطوط ۷۸۸-۷۹۰) نیستند، پروفایل از کش تا ۱۰ دقیقهٔ کهنه ساخته می‌شود؛ اگر کاربر سرور را عوض کرده باشد، تا ۱۰ دقیقه کشور/زبان/منطقهٔ زمانی قدیمی روی صفحه می‌ماند.
**اصلاح حداقلی:** `EXIT_CACHE_TTL_MS` را به ۶۰-۱۲۰ ثانیه کاهش دهید و `patch`/`storage-change` را هم «fresh» تلقی کنید.
**اطمینان:** قطعی.

---

## بخش ۴ — شرایط رقابتی / وضعیت کهنه

### R1 — `applyAll` هیچ mutex ندارد و کل `runtime` را read-modify-write می‌کند → از دست رفتن به‌روزرسانی
**مکان:** `background.js:1219-1226` و `background.js:1466`

```js
async function applyAll(settings, trigger = "init", probeMeasuredExit = null) {
  if (!settings) { settings = await getSettings(); }
  const rt = await getRuntime();
...
  await setRuntime(newRt);
```

**چرا مهم است:** `applyAll` در پاسخ به آلارم پولینگ، `storage.onChanged`، پیام‌های popup و `patchSettings` به‌طور موازی اجرا می‌شود. هر اجرا یک `rt` قدیمی می‌خواند و در انتها **کل** شیء را می‌نویسد. اگر `probeCycle` در همان لحظه `rt.failCount` را افزایش داده یا `rt.tunnelState = "down"` کرده باشد، اجرای دیگرِ `applyAll` می‌تواند آن را با مقدار کهنه بازنویسی کند → شمارندهٔ شکست پاک می‌شود → **بلاک fail-closed دیرتر (یا هرگز) روشن می‌شود**. این مسابقه مستقیماً امنیت را هدف می‌گیرد.
**اصلاح حداقلی:** یک صف/قفل (مثلاً `let applyChain = Promise.resolve(); function applyAll(...) { applyChain = applyChain.then(() => _applyAll(...)); return applyChain; }`) یا نوشتن اتمی فیلدها (`chrome.storage.local.set({runtime: {…فقط فیلدهای تغییرکرده}})` با منطق merge).
**اطمینان:** احتمالی (قوی).

### R2 — هر تغییر تنظیمات، `applyAll` را دو بار اجرا می‌کند
**مکان:** `patchSettings` خطوط ۲۰۲۱-۲۰۳۴، `PATCH_SETTINGS` خطوط ۲۰۷۷-۲۰۸۴، و `storage.onChanged` خطوط ۲۱۶۳-۲۱۷۱

```js
  await chrome.storage.local.set({ [SETTINGS_KEY]: merged });
  await applyAll(merged, "patch");          // پچ
...
    if (changes.settings) { const settings = await getSettings(); await applyAll(settings, "storage-change"); … }  // onChanged
```

**چرا مهم است:** نوشتن در storage خودش `onChanged` را فایر می‌کند، پس برای هر پچ دو `applyAll` موازی اجرا می‌شود (و هر کدام چندین `setBlock`/`updateDynamicRules`). این هم R1 را تشدید می‌کند و هم نویز نوشتن DNR/proxy ایجاد می‌کند.
**اصلاح حداقلی:** یک dedupe/coalesce کوتاه (debounce) در `onChanged` و حذف `applyAll` صریح از مسیرهای پچ.
**اطمینان:** قطعی.

### R3 — `setBlock` تا شش بار در یک `applyAll` صدا زده می‌شود
**مکان:** خطوط ۱۳۲۵، ۱۳۲۷، ۱۴۰۷، ۱۴۰۹ (و در `probeCycle` ۱۶۵۶، ۱۶۷۰، ۱۷۱۶، ۱۷۳۲)

**چرا مهم است:** هر فراخوانی یک رفت‌وبرگشت async به DNR است. با R1/R2، ترتیب نهایی «آخرین نویسنده برنده» است و ممکن است وضعیت بلاک با `tunnelState`ِ log‌شده ناهم‌راستا بماند.
**اصلاح حداقلی:** محاسبهٔ یک‌بارهٔ `shouldBlock` و یک فراخوانی واحد `setBlock(shouldBlock, …)` در انتهای `applyAll`.
**اطمینان:** قطعی.

### R4 — دفتر `documentId` در `storage.session` هرگز پاک نمی‌شود و با شناسهٔ تبِ بازاستفاده‌شده اشتباه می‌گیرد
**مکان:** `background.js:1486-1505` و `background.js:1520-1526`

```js
async function getInjectedDocuments(tabId) {
  try { const data = await chrome.storage.session.get(`asg-injected-docs:${tabId}`); return data[...] || []; } catch (e) { return []; }
}
```

**چرا مهم است:** (الف) `storage.session` با بستن مرورگر پاک می‌شود ولی در طول اجرا، ورودی هر تب تا ابد می‌ماند؛ هیچ شنوندهٔ `chrome.tabs.onRemoved` وجود ندارد (جست‌وجو: صفر مورد). (ب) چون کلید بر اساس `tabId` است و کروم شناسهٔ تب را بازاستفاده می‌کند، ممکن است یک سند جدید «قبلاً تزریق‌شده» تلقی شود → **پروفایل جعل به آن سند تحویل نمی‌شود** و صفحه بدون جعل بالا می‌آید در حالی که افزونه فکر می‌کند جعل شده است. (ج) الگوی read-modify-write روی آرایه هم بین دو broadcast موازی می‌تواند گم شود.
**اصلاح حداقلی:** افزودن `chrome.tabs.onRemoved.addListener(id => chrome.storage.session.remove(`asg-injected-docs:${id}`))`؛ و کلیدگذاری بر اساس `documentId` (که یکتاست) به‌جای `tabId`.
**اطمینان:** احتمالی.

### R5 — ناوبری sub-frame در `onCommitted` نادیده گرفته می‌شود؛ iframeهای دیرهنگام تا ۳۰ ثانیه بی‌جعل می‌مانند
**مکان:** `background.js:2247-2254`

```js
chrome.webNavigation.onCommitted.addListener(async (details) => {
  // Only inject for main frame navigations to http/https URLs
  if (details.frameId !== 0) return;
  if (!/^https?:/.test(details.url)) return;
  await injectContentScript(details.tabId, 0, details.url);
});
```

**چرا مهم است:** تحویل config به sub-frameها فقط از طریق `broadcastSpoofConfig` انجام می‌شود که تنها در `applyAll` اجرا می‌شود. یک iframe که بعد از آخرین `applyAll` بارگذاری شود (تا بازهٔ پولینگ بعدی، پیش‌فرض ۱۵-۳۰ ثانیه) پروفایل جعلی نمی‌گیرد، در حالی که `spoof.js` در همهٔ فریم‌ها `document_start` اجرا شده است. این یک شکاف جعل است (فقط `background.js` بررسی شده؛ رفتار داخلی `spoof.js` بدون config تأیید نشده).
**اصلاح حداقلی:** در `onCommitted` همهٔ فریم‌ها را بپذیرید (`frameId` را محدود به ۰ نکنید) و `injectContentScript(details.tabId, details.frameId, details.url)` را صدا بزنید.
**اطمینان:** احتمالی.

### R6 — نوشتن‌های پرتعداد DNR در `applyAcceptLanguage` و از دست رفتن `alSealHistory` در مسیرهای زودهنگام `probeCycle`
**مکان:** `background.js:1631` (seal در probeCycle) و بازگشت‌های زودهنگام خطوط ۱۶۴۴-۱۶۴۸ بدون `setRuntime(rt)`

**چرا مهم است:** `sealAcceptLanguage` تاریخچه را روی شیء `rt`ِ محلی mutate می‌کند (خط ۱۲۱۷) اما در مسیر موفقِ `probeCycle`، `applyAll` نسخهٔ خودش را می‌خواند/می‌نویسد و `rt` محلیِ probeCycle هرگز persist نمی‌شود → رکورد `alSealHistory` گم می‌شود. همچنین `applyAcceptLanguage` در هر `applyAll` چند بار اجرا می‌شود.
**اصلاح حداقلی:** `sealAcceptLanguage` خودش نتیجه را persist کند؛ و `applyAcceptLanguage` را مفهومی «idempotent» کنید و فقط وقتی مقدار عوض شد بنویسید.
**اطمینان:** احتمالی.

---

## بخش ۵ — نبود سیستم «سطح حفاظت» (grade)

در کد فعلی به‌جای یک مفهوم واحد «سطح»، پرچم‌های پراکنده زیر وجود دارند که هر یک بخشی از امنیت را کنترل می‌کنند:

| محل | پرچم موجود | نقش فعلی |
|---|---|---|
| `tunnel.killSwitch` (۳۹۹) | بله/خیر | روشن‌کردن بلاک DNR |
| `advanced.zeroLeakMode` (۴۴۸) | بله/خیر | killSwitch اجباری + خنثی‌کردن `geolocation:"allow"` (خط ۶۸۰) |
| `advanced.strictMode` (۴۴۵) | بله/خیر | `failTolerance = 1` (خط ۱۶۲۶) |
| `advanced.blockNonProxiedUDP` (۴۴۶) | بله/خیر | سیاست WebRTC (خطوط ۱۳۸۴-۱۳۸۶) |
| `advanced.enforceProfileConsistency` (۴۴۷) | بله/خیر | چک `profile` (خطوط ۱۸۱۷-۱۸۱۹) |
| `spoof.compatMode` (۴۳۵) | بله/خیر | معافیت DIRECT + خاموش‌کردن نویز |
| `webrtc.policy` (۴۳۸) | enum | سیاست UDP |
| `spoof.geolocation` | enum `GEO_MODES` | geo |

**جای درست تزریق یک مفهوم «سطح»:**
1. **شکل تنظیمات:** `settings.protection = { level: "maximum" | "balanced" | "compat" }` در `DEFAULT_SETTINGS` (خط ۳۹۴ به بعد) + اعتبارسنجی در `validateAndSanitizeSettings` (خطوط ۹۶۷-۱۰۶۲).
2. **یک تابع واحد `deriveLevel(settings)`** که از `level` همهٔ پرچم‌های جدول بالا را به‌طور سازگار مشتق کند (منبع واحد حقیقت) — همان الگویی که الان `compatSitesFor` (۵۱۹-۵۲۶) و `headerExemptDomains` (۵۳۹-۵۴۵) برای compat دارند.
3. **`computeSiteCfg` (۱۹۲۳-۲۰۱۵)** مصرف‌کنندهٔ طبیعی سطح است: در `maximum` هیچ میزبانی compat نمی‌شود و `screenResolutionSpoof/webrtcMask` هرگز خاموش نمی‌شود؛ در `balanced` رفتار امروز؛ در `compat` لیست کامپت فعال.
4. **`effectiveProfile` (۶۷۴-۷۵۵)** برای شدت جعل (مثلاً در `maximum` مختصات واقعی‌تر از کشور + اجبار `geolocation:"proxy"`).
5. **`buildPacScript` (۵۴۷-۶۲۲)** برای سیاست مسیر: `maximum` = «هیچ DIRECT جز IR/local»؛ `balanced` = اجازهٔ کامپت؛ `compat` = اجازهٔ کامل لیست سفید.
6. **`setBlock`/kill-switch (۱۱۲۵-۱۱۵۵) و `applyAcceptLanguage` (۱۸۲۸)** برای سیاست fail-closed و سرسختی هدر.
7. **`broadcastSpoofConfig` (۱۵۰۷-۱۶۰۹)** برای تحویل `level` به `spoof.js` (در حال حاضر این پیام چیزی به نام سطح ندارد).
8. **`buildChecks` (۱۷۹۴-۱۸۲۲)** می‌تواند سطح فعلی را به‌عنوان یک چک برگرداند تا popup یک «امتیاز/سطح» نشان دهد.

**نکتهٔ مهم:** `zeroLeakMode`/`strictMode`/`killSwitch` امروز می‌توانند در ترکیب‌های متناقض باشند (مثال: `zeroLeakMode = true` ولی `tunnel.killSwitch = false` → killSwitch اجباری می‌شود، خط ۱۲۳۳؛ اما `probeCycle` هم `killSwitch` را جداگانه می‌خواند، خط ۱۶۲۳، که همان فرمول است — خوب؛ ولی در برابر `advanced.blockNonProxiedUDP=false` + `webrtc.policy="default"`، چک `webrtc` در `buildChecks` (۱۸۰۲-۱۸۰۴) بدرفتار می‌کند). یک سطح واحد این ناهم‌راستایی‌ها را حذف می‌کند.

---

## بخش ۶ — باگ‌های دیگرِ اثبات‌پذیر

### O1 — چک `dns` همیشه سبز است (چک جعلی)
**مکان:** `background.js:1808`

```js
    { id: "dns", ok: true }, // Assumed via proxy
```
**چرا مهم است:** به کاربر «DNS امن» نمایش داده می‌شود بدون هیچ اندازه‌گیری. برای پروکسی SOCKS5 واقعاً DNS دور انجام می‌شود، اما برای پروکسی HTTP این‌قدر قطعی نیست و هیچ تستی وجود ندارد.
**اصلاح حداقلی:** یا یک تست واقعی (مقایسهٔ پاسخ resolver از مسیر پروکسی/مستقیم) اضافه کنید، یا `ok: null` («نامعلوم») برگردانید.
**اطمینان:** قطعی.

### O2 — `profileMatched` همیشه `true` است (ادعای بدون سنجش)
**مکان:** `background.js:1462`

```js
    profileMatched: measuredExit ? true : null,
```
**چرا مهم است:** در حالی که `profileConsistent` (۱۷۸۴-۱۷۹۲) دقیقاً برای همین ساخته شده، این فیلد هیچ‌گاه تطابق واقعی را گزارش نمی‌کند → popup/audit ممکن است «profile matched» را بدون تضمین نشان دهد.
**اصلاح حداقلی:** `profileMatched: profileConsistent(settings, profile, measuredExit)`.
**اطمینان:** قطعی.

### O3 — `realIpLeak` و مقایسهٔ `realIp` با `exitIp` هرگز استفاده نمی‌شوند
**مکان:** `getRuntime` خط ۱۰۷۹ `realIpLeak: false` (تنها تعریف)؛ `applyAll` خط ۱۳۰۰ `realIp = exitInfo.ip || realIp` و خط ۱۴۶۴ `realIp: realIp || rt.realIp || null`.
**چرا مهم است:** مکانیزم اصلی کشف نشت (IP خروج == IP واقعی) پیاده‌سازی نشده؛ فقط «کشور == IR» باعث تشخیص می‌شود. چون خط پایهٔ IP واقعی هم طبق F19 قابل‌اعتماد نیست، نشت‌های غیرایرانی (ISP خارجی با egress بدجغرافیا) کشف نمی‌شوند.
**اصلاح حداقلی:** در `probeExitEndpoints`، IP فعلی را با `rt.realIp` (خط پایهٔ مستقیم) مقایسه کنید و `realIpLeak` را پر کنید؛ در `buildChecks` یک چک `realIpLeak` اضافه کنید.
**اطمینان:** قطعی.

### O4 — کد مرده / داده‌های بی‌استفاده: `normalizeBypass`, `hostMatches`, و کل الگوهای ISP/ASN/DNS
**مکان:** `normalizeBypass` (۴۷۵-۴۸۱، فقط در `__hooks` خط ۲۳۳۸ export شده)، `hostMatches` (۴۸۳-۴۹۰، فقط export خط ۲۳۳۹)، `ispPatterns`/`asnPatterns`/`dnsServers`/`cpuClass` (خطوط ۷۳-۸۴ و …).
**چرا مهم است:** هدر فایل (خطوط ۱۲-۱۴) ادعای «comprehensive geo-profile database (… ISP patterns)» و «zero-leak fingerprint consistency enforcement» دارد؛ اما `ispPatterns`/`asnPatterns` هرگز با `measuredExit.isp` مقایسه نمی‌شوند → هیچ اعتبارسنجی ISP/ASN وجود ندارد. `normalizeBypass` به‌دلیل فراخوانی‌نشدن باعث ناهم‌راستایی F6 شده است.
**اصلاح حداقلی:** یا این داده‌ها را در یک چک «آیا ISP خروج با پروفایل کشور می‌خواند» به کار ببرید، یا مستندات را اصلاح کنید و کد مرده را حذف کنید.
**اطمینان:** قطعی.

### O5 — `GET_STATUS` آبجکتی می‌سازد که فروشندهٔ آن هرگز پر نشده و ممکن است کشور اشتباه بدهد
**مکان:** `background.js:2048`

```js
const siteCfg = settings.enabled ? effectiveProfile(settings, rt.measuredExit || { countryCode: rt.exitCountry }) : { disabled: true };
```
**چرا مهم است:** `rt.measuredExit` هیچ‌گاه در `applyAll`/`probeCycle` نوشته نمی‌شود (فقط در `computeSiteCfg` خوانده می‌شود) → همیشه falsy است؛ پس یک آبجکت `{countryCode: rt.exitCountry}` ساخته می‌شود که اگر `exitCountry` تهی یا `"IR"` باشد، پروفایل popup را به مسیر fallback/ایرانی می‌برد. ضمناً کانفیگ بر اساس `host` پیام ساخته نمی‌شود (فقط `siteCfg.host` ست می‌شود) → popup کانفیگ per-site را نمی‌بیند.
**اصلاح حداقلی:** از `computeSiteCfg(msg.host, settings, rt)` استفاده کنید تا همان تابعی که برای صفحه اجرا می‌شود، برای popup هم جواب بدهد.
**اطمینان:** احتمالی.

### O6 — `exitIpFamily` همیشه `"IPv4"` است
**مکان:** `background.js:1572` — `exitIpFamily: measuredExit?.ipFamily || "IPv4"` و هیچ‌جا `ipFamily` ست نمی‌شود.
**چرا مهم:** اگر خروجی IPv6 باشد، کلاینت WebRTC/جعل اطلاعات خانوادهٔ اشتباه می‌گیرد.
**اصلاح حداقلی:** تشخیص از خود `measuredExit.ip` (`includes(":")`).
**اطمینان:** قطعی (فیلد مرده) / احتمالی (اثر عملی).

### O7 — اعتبارسنجی APIها ناقص است: یک ورودی غیررشته‌ای، `getSettings` را می‌ترکاند
**مکان:** `background.js:1014-1022` و `background.js:560`

```js
  if (!Array.isArray(out.bypass) || out.bypass.length === 0) { out.bypass = [...DEFAULT_SETTINGS.bypass]; }
  const hasIranBypass = out.bypass.some(b => b.includes(".ir") || …);
```
**چرا مهم است:** اگر `bypass` (یا `spoof.compatSites`) عنصر غیررشته‌ای داشته باشد (مثلاً از یک پچ دستی/فایل)، `b.includes` و در پی آن `h.replace` در `buildPacScript` استثنا می‌دهند → `getSettings`/`applyAll` شکست می‌خورد. (هم‌راستا با F4.)
**اصلاح حداقلی:** `out.bypass = out.bypass.filter(x => typeof x === "string")` و در `compatSitesFor` هم فیلتر رشته (که هست) کافی است ولی پیش از `buildPacScript` هم اعمال کنید.
**اطمینان:** احتمالی.

---

## جدول خلاصه (اولویت × اطمینان)

| # | موضوع | محل | اطمینان | اثر |
|---|---|---|---|---|
| F1 | PAC بدون `mandatory:true` → fallback به DIRECT | ۱۳۴۵-۱۳۵۴ | قطعی | نشت کامل IP |
| F2 | نبود `onProxyError` | غایب | قطعی | تأخیر بلاک/DIrect |
| F3 | escape ناقص رشته‌های PAC | ۵۶۰، ۵۶۷ | قطعی/احتمالی | نشت از طریق PAC خراب |
| F4 | `setBlock` بدون try/catch | ۱۱۲۵ | قطعی/احتمالی | حذف بلاک |
| F11 | `type==="vpn"` کد مرده | ۸۱۶-۸۲۰ | قطعی | تشخیص VPN ناقص |
| F12 | نام‌های ازدست‌رفته ویندوز | ۷۸۰-۷۸۶ | احتمالی قوی | تشخیص VPN ناقص |
| F16 | ipify بدون کشور → kill-switch با پروکسی سالم | ۸۸۲، ۹۲۲ | قطعی | geo خراب/قفل |
| F18 | مختصات پایتخت تحمیلی، `(0,0)` برای کشور ناموجود | ۶۲۸-۶۵۶، ۶۸۳-۶۹۲ | قطعی | اثر انگشت ناسازگار |
| F19 | خط پایهٔ IP واقعی از مسیر پروکسی | ۱۲۸۴-۱۳۰۱ | قطعی/احتمالی | کشف نشت بی‌اعتبار |
| R1 | بدون mutex، از دست رفتن toسعهٔ runtime | ۱۲۱۹-۱۴۶۶ | احتمالی قوی | تأخیر بلاک |
| R4 | دفتر documentId بدون پاک‌سازی | ۱۴۸۶-۱۵۰۵ | احتمالی | جعل تحویل‌نشده |
| R5 | sub-frame در onCommitted نادیده | ۲۲۴۷-۲۲۵۴ | احتمالی | شکاف جعل iframe |
| O1/O2/O3 | چک dns جعلی، profileMatched ثابت، realIpLeak مرده | ۱۸۰۸، ۱۴۶۲، ۱۰۷۹ | قطعی | ادعای امنیتی بی‌سنجش |

---

## توصیهٔ ترتیب اصلاح

1. **F1** (یک کلمه: `mandatory: true`) — بیشترین اثر، کمترین ریسک.
2. **F2 + F4 + R1/R2/R3** — سخت‌کردن مسیر fail-closed و حذف مسابقه‌ها.
3. **F16 + F18 + F19/O3** — بازسازی منطق اندازه‌گیری خروج و پروفایل (ریشهٔ شکایت geo).
4. **F11-F15** — بازنویسی `detectSystemVPN` با رویکرد «خط پایهٔ آداپتور + پروکسی سیستم + هم‌خوانی egress».
5. **F5, F6, F7, F8, R4, R5, O1-O7** — پاک‌سازی رویه‌ای و حذف ادعاهای بی‌سنجش.
