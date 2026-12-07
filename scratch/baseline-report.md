# گزارش پایه — AntiSanction Guard v2

- تاریخ اجرا: 2026-11-26 (ساعت محلی، UTC+3:30)
- محیط: Windows، Node v22.23.2، Chrome for Testing `D:/Mahdi/tools/chrome-win64/chrome.exe` (Chrome 153.0.8010.36)
- **هشدار تغییر هم‌زمان:** `background.js` در طول این تحلیل توسط Agent Manager فعالانه بازنویسی می‌شد (اندازه از 93,757B به 107,857B رسید). همهٔ ارجاع‌های `background.js` در این گزارش به snapshot منجمد زیر است؛ شماره خط‌ها در فایل زنده ممکن است جابه‌جا شده باشد.
  - snapshot: `scratch/baseline-logs/snapshot/` — `background.js` 107,857B، mtime `2026-11-25T20:47:24Z`، `sha256:b26f7b6dac5f026a…` (سینتکس با `node --check` تأیید شد)
  - `spoof.js` `sha256:8198bb83…` و `manifest.json` `sha256:b1026ec3…` در طول کار تغییر نکردند.

## ۱) اجرای تست‌ها (خروجی خام در `scratch/baseline-logs/`)

| تست | فرمان | کد خروج | نتیجهٔ خلاصه | لاگ خام |
| --- | --- | --- | --- | --- |
| background-test | `node test/background-test.js` | **0** | 128/128 checks passed | `background-test.log` |
| privacy-audit | `node test/privacy-audit.js` | **0** | 28/28 checks passed | `privacy-audit.log` |
| pac-test | `node test/pac-test.mjs` | **0** | «All sites correctly routed: PASS» | `pac-test.log` |
| pac-proxy-proof | `node test/pac-proxy-proof.mjs` | **0** | فرم فعلی «`SOCKS5 host:port`» honour می‌شود؛ فرم قدیمی «`socks5://…`» BYPASS شد (باگ #3) | `pac-proxy-proof.log` |
| consistency-audit (زنده) | `node test/consistency-audit.mjs` | **0** | harness 111/111، rules 58/58، 0 blocker، **VERDICT: CONSISTENT** (۲۱ ثانیه) | `consistency-audit.log` |

هیچ تستی کد خروج ۲ («اجرا بی‌اعتبار») نداد؛ پورت‌های 11080/14443/9224/11082 آزاد و lock موجود نبود.
`test/ui-shots.mjs` طبق دستور اجرا نشد.

## ۲) خلاصهٔ گزارش consistency-audit

گزارش تازه در `D:/Mahdi/dsh-agent/outputs/asg-audit/audit-run1.md` و `.json` نوشته شد.

- exit شبیه‌سازی‌شده: JP / 203.0.113.9؛ پروفایل مؤثر Asia/Tokyo / ja-JP.
- ترافیک واقعاً از تونل رد شد (۱۳ اتصال SOCKS دیده شد)؛ PAC مقادیر `["DIRECT","SOCKS5 127.0.0.1:11080"]` را برمی‌گرداند و همه قابل‌پارس‌اند.
- Kill-switch مشاهده‌شده: با تونل مرده، state=`warmup`/`down` و block rule فعال شد؛ سند `net::ERR_BLOCKED_BY_CLIENT` خورد و درخواست‌های رسیده به double از 12 به 12 ماند (چیزی به wire نرسید).
- هویت صفحه: UA/platform/brands، timezone، language، geolocation، WebGL، canvas، WebRTC، TLS/JA3 همه با پروفایل هم‌خوان؛ `navigator.webdriver=false`؛ `window.chrome.runtime` برای صفحه دیده نمی‌شود؛ پچ‌ها `[native code]`؛ هیچ own-prop اضافه روی prototype/instance نبود.
- **Blind spots خودِ افزونه** (خودش healthy گزارش می‌کند ولی اندازه نمی‌گیرد): `dns-unverified`, `ip-shallow`, `canvas/webgl/audio-echoes-setting`, `no-post-apply-verify`.
- **پوشش‌نداده:** مسیرهای IPv6/dual-stack، شرایط واقعی شبکهٔ ایران، فینگرپرینت WebGPU/TLS-in-TLS/client-cert.

## ۳) ردیابی مستقل سه مسیر نشت

### الف) پنجرهٔ بین «قطع پروکسی» و «فعال‌شدن بلاک DNR»
**در حالت proxy: نشتیِ DIRECT ندارد (fail-closed واقعی).**
- در `applyAll` بلاک **قبل** از تنظیم پروکسی نصب می‌شود: `background.js:1473-1480` (setBlock(true)) پیش از `background.js:1497-1500` (set proxy).
- PAC برای هر هاست غیرمعاف همیشه دایرکتیو پروکسی برمی‌گرداند و هیچ فالبک DIRECT ندارد: `background.js:739`. پس حتی در پنجرهٔ قبل از نصب بلاک، ترافیک به پروکسیِ مرده می‌رود و شکست می‌خورد، نه مستقیم.
- در `probeCycle` وقتی down تشخیص داده شود، `setBlock(true)` صدا زده می‌شود: `background.js:1806-1808`, `1820-1822`, `1866-1868`, `1881-1884`.

**اما در حالت system VPN یک پنجرهٔ واقعی وجود دارد.**
- وقتی `vpnAdapterActive` باشد، `applyAll` پروکسی افزونه را `mode:"direct"` می‌کند (`background.js:1507-1510`) و چون `tunnelState="up"` است بلاک را برمی‌دارد (`background.js:1556-1562`). یعنی افزونه نه پروکسی خودش را نگه می‌دارد نه بلاک را و صرفاً به VPN سیستم تکیه می‌کند.
- اگر VPN سیستم بی‌صدا قطع شود، تا تشخیص در `probeCycle` بعدی ترافیک **مستقیم** می‌رود. با پیش‌فرض level 5 (`background.js:415`, preset در `438-442`: `failTolerance:2`, `probeIntervalSec:15`) یعنی تا حدود **۲ چرخه ≈ ۳۰ ثانیه** (به‌علاوهٔ تایم‌اوت probe) پنجره باز است. در level 10 (`464-467`: strict, tolerance 1, 4s) ≈ ۴ ثانیه.
- این پنجره با تست زنده اندازه‌گیری نشد (خروجی تست فقط حالت proxy را پوشش می‌دهد).

### ب) آیا PAC در خطا به DIRECT می‌افتد؟
**فالبک DIRECT عمومی ندارد؛ اما مسیرهای DIRECT عمدی و یک ریسک باقی‌مانده دارد.**
- آخرین return همیشه دایرکتیو پروکسی است: `background.js:739`.
- مسیرهای DIRECT عمدی: دامنه‌های ایرانی + TLD `.ir` (`691-700`)، سایت‌های compat فقط با opt-in (`705-712`؛ پیش‌فرض `compatMode:false` در `562`، پس حفرهٔ compat پیش‌فرض بسته است)، لیست bypass کاربر (`715-720`)، هاست تک‌برچسبی `isPlainHostName` (`723`)، و IPv4 خصوصی/loopback/link-local (`728-735`).
- داخل `FindProxyForURL` هیچ `try/catch` نیست. اگر اسکریپت PAC استثنا بدهد، کروم به DIRECT برمی‌گردد (رفتار استاندارد کروم؛ زنده تست نشد). شاهد غیرمستقیم: `pac-proxy-proof` نشان داد وقتی PAC مقدار غیرقابل‌پارس برگرداند (فرم قدیمی `socks5://`)، کروم DIRECT رفت (`socksHits=0`). با فرم فعلی «`SOCKS5 host:port`» (`679`) خروجی همیشه قابل‌پارس است، پس این مسیر فعال نیست.
- «هاست عجیب»: هر هاست تک‌برچسبی (بدون نقطه) عمداً DIRECT می‌شود (`723`)؛ بقیهٔ هاست‌ها (شامل IDN/`.ir`) به پروکسی می‌روند.

### ج) آیا صفحه می‌تواند بفهمد افزونه تزریق شده؟
**بله، در یک پنجرهٔ اولیه و قابل‌مشاهده — آرتیفکت `window.__asgBootstrap`.**
- `spoof.js` در `document_start` و در MAIN world اجرا می‌شود (`manifest.json:37-43`) و روی `window` یک اکسسور به نام `__asgBootstrap` می‌گذارد: `configurable:true`, `enumerable:false`, getter که `undefined` برمی‌گرداند، setter که خودش را حذف می‌کند: `spoof.js:1413` و `1423-1432`.
- تحویل config **غیرهمگام** است: از `webNavigation.onCommitted` → `executeScript` (`background.js:2428`, `2482-2486`, `2498`). پس بین arm شدن اسلات و رسیدن config، اسکریپت‌های اولیهٔ صفحه می‌توانند با `Object.getOwnPropertyNames(window)` یا `getOwnPropertyDescriptor(window,'__asgBootstrap')` وجودش را ببینند. اگر تحویل شکست بخورد، timeout ۳ ثانیه‌ای آن را حذف می‌کند (`spoof.js:1436-1440`).
- این با کامنت خود کد (`spoof.js:1386-1388`: «تا وقتی اسکریپت صفحه اجرا شود چیزی روی window نمی‌ماند») در تضاد است.
- audit زنده `spoof.no-config-object` را pass داده، ولی چون اندازه‌گیری بعد از load (و بعد از حذف اسلات) است، این پنجرهٔ اولیه را اندازه نمی‌گیرد.
- سایر آرتیفکت‌های پچ در audit پاس شدند: `natives-look-native`، `no-own-props-on-patched-protos/instances`، `descriptor-flags-native`، `chrome-runtime-hidden`، `webdriver-false`. یعنی بعد از نصب، آرتیفکت واضحی پیدا نشد.
- `inject-loader.js:18` یک `console.log` دارد؛ چون در ISOLATED world است، JS صفحه نمی‌تواند آن را بخواند (فقط در DevTools دیده می‌شود).

## ۴) چیزهایی که نتوانستم بررسی کنم

- `test/ui-shots.mjs` عمداً اجرا نشد (طراح رابط ممکن است هم‌زمان کار کند).
- پنجرهٔ اولیهٔ `__asgBootstrap` به‌صورت زنده مشاهده نشد؛ فقط تحلیل کد (نیاز به اسکریپت صفحه در `document_start` پیش از تحویل config).
- رفتار کروم هنگام **استثنا** در PAC (فالبک DIRECT) زنده تست نشد؛ استدلال از `pac-proxy-proof` و رفتار مستندشدهٔ کروم است.
- پنجرهٔ قطع بی‌صدای VPN سیستم (بند الف) در شرایط واقعی اندازه‌گیری نشد.
- `background.js` در حال تغییر بود؛ خط‌های بند الف/ب ممکن است در نسخهٔ زنده جابه‌جا شده باشند.
- IPv6/dual-stack، شبکهٔ واقعی ایران، و فینگرپرینت WebGPU/TLS-in-TLS بررسی نشد.

## ۵) فایل‌هایی که در این کار نوشتم (بقیهٔ فایل‌ها دست‌نخورده)

- `scratch/baseline-report.md` (همین گزارش)
- `scratch/baseline-logs/*.log` (خروجی خام پنج تست)
- `scratch/baseline-logs/snapshot/` (snapshot منجمد `background.js`/`spoof.js`/`manifest.json`/`inject-loader.js` + نقشهٔ خط + info)
- `scratch/baseline-logs/snap.mjs` (اسکریپت snapshot)
- گزارش‌های تست در `D:/Mahdi/dsh-agent/outputs/asg-audit/` (`audit-run1.md`/`.json`، `pac-proxy-proof.json`) توسط خود تست‌ها بازنویسی شدند.