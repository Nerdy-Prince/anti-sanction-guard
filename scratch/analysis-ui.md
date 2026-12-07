# گزارش بازبینی رابط کاربری و هویت بصری — AntiSanction Guard v2

دامنهٔ بازبینی: `popup.html/css/js`، `options.html/css/js`، `theme.css/js`، `signature.css` و `icons/icon16|48|128.svg` + PNGهای تولیدشده.
این گزارش فقط تحلیل است؛ هیچ فایلی جزهمین سند تغییر نکرده است.

---

## ۱) سیاههٔ وضعیت فعلی (آنچه هست، تا بازطراحی «افزایشی» باشد نه تخریبی)

### ۱.۱ توکن‌های رنگ — `theme.css:14-94`

| گروه | توکن | مقدار |
|---|---|---|
| پایه | `--void` | `#04070a` |
| | `--void-2` | `#070c11` |
| | `--panel` | `#080d13` |
| | `--panel-2` | `#0b1219` |
| | `--panel-hot` | `#0e1720` |
| خطوط | `--line` | `rgba(120,255,235,.10)` |
| | `--line-2` | `rgba(120,255,235,.18)` |
| | `--line-3` | `rgba(120,255,235,.30)` |
| | `--grid` | `rgba(120,255,235,.035)` |
| متن | `--text` | `#d7f7f2` |
| | `--text-2` | `#8fb3b6` |
| | `--muted` | `#5d7d82` |
| | `--faint` | `#38484e` |
| سیگنال | `--cyan` | `#00e9ff` |
| | `--cyan-2` | `#7ff8ff` |
| | `--cyan-dim` | `#0a5a66` |
| | `--amber` / `--amber-2` | `#ffb020` / `#ffd166` |
| | `--red` / `--red-2` | `#ff2b4a` / `#ff7a8c` |
| | `--magenta` / `--magenta-2` | `#ff2d95` / `#ff8ec8` |
| | `--violet` | `#9d6bff` |
| معنایی | `--ok/--warn/--bad/--idle` | alias به cyan/amber/red + `#4a6167` |
| سایه/درخشش | `--shadow-deep/-card/-inset`، `--ok-glow/--warn-glow/--bad-glow` | عمدتاً کم‌استفاده |

aliasهای قدیمی برای سازگاری نگه داشته شده‌اند: `--bg, --bg-2, --bg-elevated, --ink, --glass, --glass-2, --glass-strong, --cyan-hot, --cyan-deep, --amber-hot, --amber-dim, --red-hot, --red-dim, --violet-hot, --fuchsia` (`theme.css:75-93`).

**تعداد واقعی رنگ‌مایه: ~۱۵ هیو.** این خودش ریشهٔ مشکل «گیمینگ RGB» است. توجه: آیکون‌ها `#00ff88` (سبز) و `#0088ff` (آبی) را وارد می‌کنند که **اصلاً در پالت نیست** (`icon16.svg:11-14`، `icon48.svg:13-17`).

### ۱.۲ فونت‌ها — `theme.css:66-69`

```
--font-fa:   Vazirmatn, IRANSansX, IRANSans, Segoe UI, Tahoma, sans-serif
--font-mono: Cascadia Mono, JetBrains Mono, Fira Code, Consolas, ui-monospace
--font-ui:   = همان --font-mono  (کاملاً یکسان!)
```
یعنی عملاً دو فونت داریم ولی هر دو `mono`اند. `--font-fa` فقط روی `body` ست شده (`theme.css:98-101`) و تقریباً هیچ عنصری از آن استفاده نمی‌کند — همهٔ برچسب‌ها monoاند. **متن فارسی «نردی پرینس» با `--font-ui` (mono لاتین) رندر می‌شود** (`signature.css:128-135`) و به فونت fallback می‌افتد؛ ناسازگاری بصری جدی.

### ۱.۳ چندضلعی، فاصله، تایپوگرافی

- شعاع‌ها همه صفر مگر `--r-*`‌های ۱/۲px: `theme.css:60-64`. عملاً همه‌چیز مربع است. **استثناها:** `.check-input` چک‌باکس نیتیو با گوشهٔ گرد + `accent-color` (`options.css:358-364`)، `.tunnel-mode-indicator` دایرهٔ کامل (`options.css:493-502`)، `.ring-badge`/چیپ‌ها گرد نیستند ولی `protect-ring` دایره است.
- spacing: هیچ مقیاسی نیست؛ اعداد ۵،۶،۷،۸،۹،۱۰،۱۲،۱۳،۱۴ پراکنده (مثلاً `.shell` gap:9px، `popup.css:28`).
- `.asg-label` ۹px با tracking `0.26em` (`theme.css:224-231`) استاندارد برچسب است، اما در عمل overrideهای ۶–۸px رویش سوار می‌شود.

### ۱.۴ چیدمان

**پاپ‌آپ** — عرض ثابت `384px`، `min-height:560px`، `overflow-x:hidden` (`popup.css:6-11`). ستون `.shell` با `padding:18px 12px 12px` و `gap:9px` (`popup.css:23-33`). ترتیب بخش‌ها:
`topbar` (برند + سوییچ master) → `vpnBanner` (اختیاری) → `tunnelModePanel` → `hero` (رینگ + chip + متادیتا) → `kpi-grid` (۶ خانه) → `warn-strip` (اختیاری) → `panel` (۱۴ چک integrity + WebRTC + استمپ) → `actions` (۳ دکمه) → `asg-foot` (امضا).

**صفحهٔ تنظیمات** — یک‌ستونی با سایدبار sticky: `.opt-body` دو ستونه `208px + 1fr` (`options.css:106-111`). سایدبار nav با ۶ آیتم (`CORE/PROXY/FINGERPRINT/WEBRTC/TUNNEL/HARDENING`، `options.html:74-79`). **این‌ها تب نیستند؛ تبِ واقعی نیست** — همهٔ ۶ `section.panel-card` هم‌زمان در DOM هستند و ناوبری با `p.hidden = !isTarget` مخفی/نمایان می‌کند (`options.js:416-429`). بنابراین «سکشن‌های هم‌زمان، نمایش یکی در هر لحظه».

### ۱.۵ مجموعهٔ کامپوننت‌ها

switch مربع (`.asg-switch` + `.track > .knob`)، chip وضعیت (`.chip.up/.warmup/.down/.cfg/.off/.unknown`)، panel با bracketed، `.btn/.btn-primary/.btn-danger`، فیلد متن/select/textarea، grid چک‌باکس، رادیو-کارت تونل، readout چهارخانه‌ای، scan-bar، رینگ وضعیت، توست، واترمارک‌ها، امضای NP.

### ۱.۶ شش لایهٔ پس‌زمینه

`body::before` (z:-3، دو radial + gradient)، `body::after` (z:-2، grid 40px)، `#asgField` کانواس WebGL (z:-1)، `.asg-scanlines` + sweep (z:-1)، `.np-watermark-layer` با ۴ واترمارک و یک مارک مداری ۲۶۰px چرخان (z:0)، و `.shell` (z:1). (**`theme.css:110-161`, `theme.css:783-819`**).

---

## ۲) چرا ضعیف/ناامن به‌نظر می‌رسد — نقد مشخص

1. **رقابت رنگ‌ها:** ۱۵ هیو (`theme.css:33-42`) و «همه‌چیز سیان». وضعیت امن و تزئین هر دو `--cyan` هستند: ساعت (`popup.css:214`)، برند (`popup.css:60`)، `.k-value.accent` (`theme.css:635`)، `.idx` (`theme.css:248`). وقتی سیان همه‌جا باشد، **آلارم واقعی نمی‌تواند خودش را متمایز کند** — دقیقاً حس «اسباب‌بازی».
2. **اشباع افکت و گلو:** گلو روی چیپ‌دات (`theme.css:277`)، نوب سوییچ (`596`)، scan-bar (`657`)، هالهٔ رینگ (`388`)، رادیو-کارت (`popup.css:360`, `options.css:435,467`)، آیکون‌ها (`popup.css:378`). به‌علاوه WebGL با opacity 0.75 (`popup.css:20`)، scanline sweep، مارک مداری چرخان و ۴ واترمارک. نسبت سیگنال/نویز پایین است.
3. **تایپوگرافی ریز:** حجم زیادی متن ۶–۸px: `.tunnel-mode-desc 6.5px` (`popup.css:408`)، `.sign-role 6px` (`signature.css:141`)، واترمارک‌ها ۶–۸px (`theme.css:826-864`)، `.vpn-auto-label 7px` (`popup.css:136`). خیلی از این‌ها **کاربردی** هستند نه تزئینی (مثلاً `.scan-count` و `.check-status`) و زیر آستانهٔ خوانایی‌اند.
4. **کنتراست کافی نیست:** `--faint #38484e` روی `--void #04070a` ≈ **۲٫۱:۱** (باید ≥۴٫۵:۱). همین رنگ برای `#footerNote` (`popup.css:439-447`)، `.ctrl-hint`/`.note` (`options.css:286-291`, `524-531`) و `.check-status.pending` (`theme.css:711`) استفاده می‌شود. جملهٔ سیاست امنیتی («IRAN DOMAINS → DIRECT…») **کم‌خوان‌ترین متن صفحه** است.
5. **هندسه ناسازگار:** UI کاملاً مربع است، ولی آیکون گوشهٔ گرد `rx=24` دارد (`icon128.svg:73`)؛ چک‌باکس نیتیو گرد است ولی سوییچ مربع؛ `.tunnel-mode-indicator` دایره است. چهار زبان هندسی در یک محصول.
6. **بوردرهای مخلوط:** `1px solid var(--line)` + `border-left:2px cyan` (`popup.css:113,239`) + `dotted` (`popup.css:193`) + `dashed` (`theme.css:724`) + براکت‌های pseudo (`theme.css:203-218`) + بوردر دوگانهٔ `.brand-mark::after` (`popup.css:65-71`).
7. **کامیک/سایبرپانک به‌جای جدیت:** scanline CRT (`theme.css:137-161`)، «SIGINT CONSOLE»، «ZERO LEAK / ZERO TRUST» تکرارشده به‌عنوان واترمارک، «NP VERIFIED» (`popup.html:180`)، «NP2024»، و «V2.0 / ZL / ZT» داخل آیکون (`icon128.svg:150-159`). این مهرها **خودتعریف** هستند؛ ابزار امنیتی واقعی *عددِ تأییدشده* را نشان می‌دهد نه مهر لاستیکی. همین حس «جعلی/نمایشی» = «ناامن».
8. **سلسله‌مراتب ضعیف:** همه‌چیز uppercase mono با tracking پهن است؛ «آیا محافظت فعال است؟» با متادیتا هم‌وزن است.
9. **پاپ‌آپ بزرگ:** ۳۸۴×۵۶۰ (+ شش لایهٔ پس‌زمینه + ۱۴ ردیف چک) برای یک‌بار نگاه، زیاد است. حس «پنل شلوغ» می‌دهد نه «ابزار متمرکز».
10. **تناقض با بیانیهٔ خودش:** کامنت `theme.css:8` می‌گوید «no glassmorphism»، ولی `.asg-sign` از `backdrop-filter: blur(12px)` استفاده می‌کند (`signature.css:17`).
11. **سوییچ/چک‌باکس آماتور:** چک‌باکس‌های صفحهٔ تنظیمات کاملاً نیتیو با `accent-color` هستند (`options.css:358-364`) و در برابر سوییچ مربع سفارشی، tint متفاوت و گوشهٔ گرد دارند. تیک‌های پاپ‌آپ با SVG `currentColor` رنگ می‌گیرند (`popup.js:231-235`) که با چک‌باکس نیتیو هم‌خوان نیست.
12. **جهت حرکت سوییچ در RTL غلط:** نوب از `left:3px` شروع و در حالت روشن `translateX(22px)` می‌شود (`theme.css:579-597`)؛ در UI فارسی بهتر است روی `inset-inline-start` و آینه‌شده باشد. همین برای `.asg-switch-sm` (`popup.css:145-146`).

---

## ۳) سیستم طراحی مینیمال-حرفه‌ای-امنیتی پیشنهادی

هدف: «ابزار رصد» (instrument) نه «RGB gamer». یک لهجهٔ رنگ، تایپوگرافی خوانا، هندسهٔ واحد.

### ۳.۱ پالت (کاهش از ۱۵ به ۳ رنگ‌مایهٔ معنایی + ۱ لهجه)

```
/* پایه */
--bg-base:      #05070a;
--bg-panel:     #0a0f14;
--bg-elevated:  #0e151b;
--bg-input:     #060a0e;

/* خط و مرز — یک زبان واحد */
--line:         rgba(255,255,255,.07);
--line-strong:  rgba(0,229,255,.28);

/* متن — همه ≥ ۴٫۵:۱ */
--text:         #e6f2f3;   /* ~15:1  */
--text-2:       #9fb4b8;   /* ~9:1   */
--text-3:       #7c9296;   /* ~5:1   — جایگزین faint (۲:۱) */

/* لهجهٔ واحد */
--accent:       #00e5ff;   /* فقط برای سیگنال زنده و اکشن اصلی */
--accent-dim:   rgba(0,229,255,.14);

/* وضعیت‌ها — فقط سه‌تا */
--ok:           #00e5ff;   /* یا اگر تفکیک می‌خواهید: #34d399 */
--warn:         #f5b841;
--bad:          #ff4d5e;
```
**حذفِ قطعی:** `--magenta`, `--magenta-2`, `--violet`, `--amber-2`, `--red-2`, `--cyan-2` به‌عنوان رنگ متن. `magenta/violet` فعلاً فقط در پس‌زمینه/رینگ ظاهر می‌شوند (`theme.css:118,346`) و همان «حس گیمینگ» را می‌سازند.

### ۳.۲ تایپوگرافی

- **دو فونت:** یک sans برای UI و متن فارسی، یک mono فقط برای دادهٔ ماشینی.
  - `--font-ui: "Vazirmatn", "IRANSansX", "Segoe UI", Tahoma, sans-serif;` (بدون mono)
  - `--font-mono:` همان فعلی، اما **فقط** برای IP/مختصات/پورت/ساعت/زبان.
  - برای جلوگیری از وابستگی خارجی: زیرمجموعهٔ فارسی Vazirmatn به‌صورت فایل `fonts/*.woff2` داخل افزونه بسته‌بندی شود (مجاز و آفلاین؛ `font-src 'self'` مشکلی ندارد). در غیر این صورت حداقل `--font-ui` را از mono جدا کنید.
- **مقیاس:** `10px` برچسب uppercase (سقف حداقل)، `12px` متن بدنه، `13-14px` مقدار، `16px` تیتر بخش. **هیچ متنی زیر ۱۰px نماند** (واترمارک‌ها یا حذف شوند یا ≥۱۰px و کم‌رنگ).
- tracking را از `0.26em` به `0.08–0.12em` بیاورید؛ tracking پهن + mono = ظاهر «ترمینال فیک».

### ۳.۳ مقیاس شعاع، فاصله، بوردر

- **شعاع:** یکی را انتخاب کنید. توصیه: `--r: 0` برای همهٔ سطوح (زبان instrument) و `--r-pill: 999px` **فقط** برای LED دات. چک‌باکس نیتیو را با یک چک‌باکس سفارشی مربعی جایگزین کنید تا با سوییچ هم‌خانواده شود.
- **فاصله:** `4 / 8 / 12 / 16 / 24`. اعداد ۵،۷،۹،۱۳ حذف شوند.
- **بوردر:** فقط `1px solid var(--line)` + یک hairline بالا `var(--line-strong)`. حذف: `.brand-mark::after` (`popup.css:65-71`)، `border-left:2px` (دو مورد)، `dotted`، `dashed`. کورنر-تیک را فقط روی **یک** سطح (hero) نگه دارید.
- **لهجهٔ مهارشده:** glow فقط روی LED زندهٔ وضعیت و حلقهٔ رینگ. حذف glow از چیپ‌دات، نوب، scan-bar، آیکون‌ها، و کارت‌های رادیو.
- **نویز پس‌زمینه:** از شش لایه به **دو** کاهش: یک gradient ثابت + (اختیاری) کانواس با opacity ≤0.3. scanline sweep، مارک مداری چرخان و چهار واترمارک حذف شوند؛ یک واترمارک کوچک تک کافی است.

### ۳.۴ سلسله‌مراتب

سه سطح تایپ: «وضعیت» (بزرگ، یک جمله)، «دادهٔ کلیدی» (mono، چند عدد)، «متادیتا/برچسب» (کوچک، کم‌رنگ، فقط جای لازم). وضعیت محافظت باید **تنها** عنصر با لهجهٔ پررنگ باشد.

---

## ۴) آیکون

### ۴.۱ نقد فعلی

- **۱۶px کاملاً ناخوانا است.** در `icon16.png` فقط یک لکهٔ سیان/سبز دیده می‌شود: ترکیب متن ۵٫۵px (`icon16.svg:41`) + چهار فیلتر گاوسی (`icon16.svg:15-28`) + `stroke-dasharray` روی دایرهٔ شعاع ۶٫۵ (`icon16.svg:35`) + چهار گوشهٔ ۲px (`icon16.svg:44-47`) + دات glow (`icon16.svg:50`). این‌ها زیر پیکسل ابسورب می‌شوند.
- **۱۲۸px شلوغ است:** «NP» غول ۴۲px (`icon128.svg:97`)، سه حلقهٔ نقطه‌چین، براکت‌های سبز دوگانه (`icon128.svg:100-113`)، چهار لوزی، بج `V2.0` (`150-153`)، «ZL/ZT» (`156-159`) — هفت ایده در یک تایل.
- **رنگ متناقض:** سبز `#00ff88` و آبی `#0088ff` (`icon48.svg:9-17`) در پالت نیست؛ کنار `#00e9ff` رابط، زشت و «گیمینگ» است.
- **یکتایی:** برخلاف ادعا **سپر نیست**؛ مدار/سیاره است. اما در عمل کلیشهٔ «نانوشته سیان + NP + براکت» را دارد — از یک اسپر لندینگ ارزان قابل تشخیص نیست.
- **پایداری در نوار ابزار:** پس‌زمینهٔ تقریباً مشکی با glow، در نوار روشن کروم به لکهٔ تار تبدیل می‌شود.

### ۴.۲ مفهوم پیشنهادی: «گرهٔ بسته» (Sealed Node)

یک نشان **غیرگوگل‌شکل** که مستقیماً به کارکرد (تونل + مهر) اشاره دارد و با زبان براکت رابط هم‌خوان است:

- یک تایل مربع با شعاع کم و پس‌زمینهٔ `#0a0f14` و حاشیهٔ `1px` کم‌رنگ.
- در مرکز: یک **گره** به‌صورت نقطهٔ پر سیان (قطر ~۵px در ۱۶).
- دو **براکت** `[` و `]` در چپ/راست (نه چهار گوشه)، از جنس `#00e5ff`.
- یک **خط مسیر** نازک مورب که از یک براکت به گره می‌رسد (اشارهٔ «تونل»).
- حداکثر **۲ رنگ** (سیان + پایهٔ تیره/سفید)، بدون فیلتر، بدون متن، بدون gradient.

مزیت: در ۱۶px سه شکل ساده خوانده می‌شود (`[ • ]`)، از «سپر کلیشه‌ای» و از «NP + مدار» متمایز است، و دقیقاً همان براکت‌های کورنر رابط را بازتاب می‌دهد.

### ۴.۳ ساخت دقیق SVG برای ۱۶px کریسپ

قواعد الزامی:
1. `viewBox="0 0 16 16"` با مختصات **عدد صحیح یا نیم‌پیکسل** (۰٫۵، ۱٫۵ …) تا لبه‌ها روی پیکسل‌گرید بیفتند.
2. **بدون** `filter`، **بدون** `stroke-dasharray`، **بدون** `<text>`. هیچ glow در آیکون نباشد (glow فقط در UI).
3. `stroke-width: 1.5` در ۱۶، `2` در ۴۸، `3` در ۱۲۸ (نسبت ثابت، نه scale).
4. `shape-rendering="crispEdges"` را برای پس‌زمینه و براکت‌ها بگذارید، نه برای نقطه.
5. برای نوار ابزار، تایل مربع با شعاع `rx="2"` (نه ۳/۱۰/۲۴) و بدون سایه.

اسکلت پیشنهادی ۱۶px (نمونهٔ راهنما؛ قابل تنظیم):
```svg
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16">
  <rect x="0.5" y="0.5" width="15" height="15" rx="2" fill="#0a0f14" stroke="#1b2a30"/>
  <!-- براکت چپ -->
  <path d="M5 3.5 V12.5" stroke="#00e5ff" stroke-width="1.5" fill="none"/>
  <!-- براکت راست -->
  <path d="M11 3.5 V12.5" stroke="#00e5ff" stroke-width="1.5" fill="none"/>
  <!-- گرهٔ مرکزی -->
  <circle cx="8" cy="8" r="2" fill="#00e5ff"/>
</svg>
```
برای ۴۸ و ۱۲۸ همان هندسه را با ضریب مساوی بازتولید کنید (مختصات جدید روی همان شبکه) — **هرگز ۱۲۸ را به ۱۶ کوچک نکنید**، چون دقت کشتار پیکسلی را از دست می‌دهید.

PNGها با `sharp` (که در `package.json` هست) مستقیماً در اندازهٔ ۱۶/۴۸/۱۲۸ رندر شوند، نه از یک منبع اسکیل‌شده. `manifest.json:45-58` همین `icons/*.png` را می‌خواهد، پس نام‌ها ثابت بمانند.

---

## ۵) دسترس‌پذیری و استحکام

### ۵.۱ کنتراست
- `--faint #38484e` روی `#04070a` ≈ **۲٫۱:۱** (نقض WCAG AA). مصرف: `#footerNote` (`popup.css:439-447`)، `.ctrl-hint`/`.note` (`options.css:286-291,524-531`)، `.check-status.pending` (`theme.css:711`)، `.si-idx` (`options.css:174-176`). **راه‌حل:** `--faint` را به `#7c9296` (≈۵:۱) برسانید یا آن متن‌ها را حذف/ادغام کنید.
- `--muted #5d7d82` روی پنل ≈ **۴٫۵:۱** مرزی است؛ برای فونت زیر ۱۲px باید ≥۴٫۵ باشد — مرزی، ایمن‌ترش `#8fa6aa`.
- `.k-value` و `.check-status` رنگ‌های وضعیت را روی پس‌زمینهٔ تقریباً یکسان می‌گذارند؛ همه‌جا تست کنید.
- `@media (prefers-contrast: high)` فقط در `signature.css:179-182` وجود دارد؛ به `theme.css` هم بیاورید.

### ۵.۲ حالت فوکوس
موجود: `.btn:focus-visible` (`theme.css:495`)، `.asg-switch input:focus-visible + .track` (`598`)، رادیو-کارت (`popup.css:365`)، `.asg-sign:focus-visible` (`signature.css:26`).
**غایب و لازم:**
- `.side-item` (آیتم ناوبری، یک `<a>` کلیک‌پذیر) هیچ استایل فوکوسی ندارد (`options.css:152-173`) — کاربر کیبورد بازخورد نمی‌گیرد.
- `.check-input` نیتیو (`options.css:358`) و ردیفِ `.check-item` در grid هیچ `:focus-visible` ندارند.
- ضخامت رینگ فوکوس فعلی `1px` است (`box-shadow: 0 0 0 1px var(--cyan)`)؛ به `2px` و رنگ `--accent` با کنتراست کافی ارتقا دهید (`theme.css:495`, `598`, `popup.css:368`).

### ۵.۳ prefers-reduced-motion
پوشش: `theme.css:880-888`، `popup.css:471-474`، `signature.css:112-116`.
**شکاف واقعی:** موتور WebGL در `theme.js` با `requestAnimationFrame` **بدون هیچ بررسی reduced-motion** اجرا می‌شود (`theme.js:223,245`). کل صفحهٔ ذرات همچنان انیمیت می‌شود. راه‌حل: در `ASGField.boot` اگر `matchMedia('(prefers-reduced-motion: reduce)').matches` بود، رندر را متوقف یا روی یک فریم ثابت نگه دارید؛ همچنین یک listener برای تغییر زندهٔ تنظیم اضافه کنید.
همچنین README (`README.md:178-180`) ادعا می‌کند رندر با پنهان‌شدن تب متوقف می‌شود، ولی در `theme.js` هیچ `visibilitychange`/`IntersectionObserver` وجود ندارد — این یک ناهم‌خوانی مستند/کد و ریسک باتری است.

### ۵.۴ صحت RTL
موارد درست (باید حفظ شوند): `dir="rtl"` (`popup.html:2`, `options.html:2`)، جداسازی دادهٔ لاتین با `direction:ltr; unicode-bidi:isolate` (`popup.css:206-209`, `theme.css:629-633,692-696,713-715`).

موارد غلط (فیزیکی به‌جای منطقی):
- `.side-item` با `border-left:2px` و `is-active border-left-color` (`options.css:164,172`) — نشانگر فعال در RTL باید سمت **شروع (راست)** باشد، نه چپ.
- `.vpn-banner` / `.warn-strip` با `border-left:2px` (`popup.css:113,239`) → `border-inline-start`.
- `.tunnel-mode-btn::before` (`popup.css:338-345`) و `.btn::before` (`theme.css:482-490`) با `left:-1px` → `inset-inline-start`.
- سوییچ: `left:3px` و `translateX(22px)` (`theme.css:583,594`) → `inset-inline-start` + آینه‌سازی جهت حرکت در RTL.
- `.asg-switch-sm` نیز همان (`popup.css:145-146`).

### ۵.۵ سرریز افقی و متن
- تست `ui-shots.mjs` سرریز را کنترل می‌کند (`README.md:147-150`, `test/ui-shots.mjs:533-536`). ریشهٔ باگ گذشته: خطای CSS-3D رینگ که ۱۶px سرریز می‌داد (`README.md:182-188`). **هشدار برای بازطراحی:** `popup.css:159-165` و `theme.css:376-382` عناصری با آفست منفی (`-10px/-14px`) دارند؛ هر تغییر شعاع/چرخش/بزرگ‌نمایی می‌تواند سرریز را برگرداند. پس از هر تغییر، `node test/ui-shots.mjs` را اجرا کنید.
- متن: چون واحدها `px` است، تنظیم «اندازهٔ فونت» مرورگر بی‌تأثیر است و «حداقل اندازهٔ فونت» فقط نقض می‌شود. حداقل اندازه‌ها را بالا ببرید و `nowrap+ellipsis` را به بسته‌بندی (`overflow-wrap:anywhere`) تبدیل کنید جاهایی که بُرش معنا را از بین می‌برد (الگوی خوب فعلی: `.vpn-detail` در `popup.css:130`).
- `.panel-card` هیچ قاعدهٔ `[hidden]` ندارد؛ ناوبری با `p.hidden` کار می‌کند (`options.js:425`). اگر در بازطراحی `display:flex` روی `.panel-card` بگذارید، **باید** `.panel-card[hidden]{display:none}` اضافه شود وگرنه همهٔ پنل‌ها هم‌زمان ظاهر می‌شوند.

### ۵.۶ اعلام‌های ARIA
- `#statusText`/`#statusPill`، `#scanCount`، `#checkList` و `#webrtcResult` بدون `aria-live` تغییر می‌کنند → برای صفحه‌خوان اعلام نمی‌شوند. `aria-live="polite"` (و `role="status"`) اضافه کنید.
- ورودی‌های سوییچ در پاپ‌آپ هیچ نام دسترس‌پذیری ندارند (فقط `title` روی `<label>`، `popup.html:45,60,72`). از `aria-label` یا `aria-labelledby` استفاده کنید. در تنظیمات هم `.ctrl-label` یک `<span>` جدا است و به input گره نخورده (`options.html:101-107`).

---

## ۶) چیزهایی که باید حفظ شوند (قراردادها)

### ۶.۱ هیچ منبع خارجی/CDN
`README.md:167-168` تصریح می‌کند: بدون کتابخانه/ CDN / اسکریپت راه دور، سازگار با CSP `script-src 'self'`. پس:
- هیچ `@import`، فونت گوگل، یا اسکریپت آنلاین اضافه نشود.
- فونت بسته‌بندی‌شده (فایل محلی) مجاز است؛ لینک خارجی نه.
- کانواس WebGL دست‌نویس بماند (`theme.js`)، چون منبع خارجی جایش را نمی‌گیرد.

### ۶.۲ معماری مشترک theme
`theme.css` توکن‌ها/پرimitiveها و `theme.js` موتور بصری (`ASGField`, `ASGRing`) بین پاپ‌آپ و تنظیمات مشترک‌اند؛ `popup.css`/`options.css` فقط چیدمان (`README.md:170-174`). هر رنگ/انیمیشن جدید باید در `theme.css` باشد، نه در فایل‌های چیدمان.

### ۶.۳ شناسه‌ها و قراردادهای DOM مورد نیاز `popup.js`
- کانواس: `#asgField` (ورودی `ASGField.boot`، `popup.js:341`).
- رینگ: `#protectRing` باید یک `div` بماند چون `ASGRing.build` داخلش `.ring-scene` و فرزندان `.ring-o1/.ring-o2/.ring-o3/.ring-equator/.ring-core/.ring-halo/.ring-badge` می‌سازد و `setState` مقدار `data-state` و متن `.ring-badge` را می‌نویسد (`theme.js:296-321`). **کلاس‌های رینگ باید در CSS بمانند.**
- وضعیت: `#statusPill`, `#statusText` (`popup.js:146-148`) — `pill.className = "chip " + cls` بازنویسی می‌شود، پس کلاس `chip` و حالت‌ها (`up/warmup/down/cfg/off/unknown`) لازم‌اند و `.chip .dot` باید وجود داشته باشد.
- هدر: `#toggleLabel`, `#masterToggle`.
- VPN: `#vpnBanner` (با `hidden`)، `#vpnDetail`, `#vpnChip` — **`#vpnChip` باید فرزند `.dot` و یک `span:last-child` داشته باشد** (`popup.js:274-280`)؛ `#vpnAutoAdapt`.
- تونل: `#tunnelEnabled`, `#tunnelModeState`, `#tunnelModeSelector` (style.opacity/pointerEvents دستکاری می‌شود، `popup.js:326-329`), `#btnModeSystem`, `#btnModeProxy` (رادیو، CSS از `:checked +` استفاده می‌کند).
- هیرو: `#geoCountry`, `#geoCity`, `#exitClock`, `#profileMatch`.
- KPI: `#exitIp`, `#latency`, `#tz`, `#lang`, `#coords`, `#isp`.
- نشتی: `#realIpLine` (hidden), `#realIpVal`.
- چک‌ها: `#scanCount`, `#scanFill` (عنصر والدش باید `.scan-bar` باشد، کلاس `bad/warn` به والد اضافه می‌شود، `popup.js:217-221`), `#checkList` (یک `<ul>`؛ آیتم‌ها با ساختار `.check-item` → `.check-label` → `.check-icon.<state>` + `.check-text` و `.check-status.<state>` ساخته می‌شوند؛ آیکون SVG با `stroke="currentColor"` و رنگ از `.check-icon.pass/.warn/.fail` می‌آید، `popup.js:225-244` و `theme.css:682-710`).
- `#webrtcResult`.
- اکشن‌ها: `#btnProbe`, `#btnGeo`, `#btnOptions`؛ انتخابگر `.tunnel-mode-btn` با `data-mode` (`popup.js:383-393`).
- `#footerNote`.
- سوییچ‌ها قرارداد ساختاری دارند: `input` + `.track > .knob` (سلکتور `input:checked + .track` در `theme.css:589-597`)، و override سایز در `popup.css:144-146`.

### ۶.۴ شناسه‌ها و قراردادهای `options.js`
- `#optEnabled, #optVpnAutoAdapt, #optTunnelState, #optExitCountry, #optProfileMatch, #optVpnStatus, #enabledLabel, #vpnAdaptLabel`
- `#optScheme, #optHost, #optPort, #optUser, #optPass, #optBypass`
- `#optAutoProfile, #autoProfileLabel, #manualProfile` (با `hidden`)، `#optTimezone, #optLanguage, #optGeolocation, #optCanvasNoise, #optWebglSpoof, #optAudioNoise, #optClientRectsNoise, #optFontNoise, #optScreenSpoof, #optTimezoneSpoof, #optLanguageSpoof, #optPlatformSpoof, #optCompatMode`
- `#optWebrtcPolicy, #optWebrtcMask, #webrtcMaskLabel, #optWebrtcSpoofExit, #webrtcSpoofExitLabel`
- `#optTunnelModeSystem, #optTunnelModeProxy, #optKillSwitch, #killSwitchLabel, #optProbeInterval, #optFailTolerance, #optNotify, #notifyLabel`
- `#optStrictMode, #optBlockNonProxiedUDP, #optEnforceProfile, #optZeroLeak`
- `#btnApply, #btnReset, #btnTest`
- `#asgField, #optRing, #sideState`
- **کلاس‌ها:** `setReadout` مقدار `className = "geo-readout-value " + tone` را ست می‌کند (`options.js:308-312`)، پس `.geo-readout-value` و مدرها `.ok/.warn/.bad/.muted` باید در CSS بمانند (`options.css:321-335`).
- **ناوبری:** `.side-item[data-target]` و `.panel-card[id^='p-']` و رفتار `hidden` (`options.js:416-429`).
- **توست:** `showToast` استایل inline می‌سازد که به توکن‌های `--r-md, --glass-strong, --shadow-card, --line, --ok, --err, --warn, --cyan` ارجاع می‌دهد (`options.js:343-360`). پس این توکن‌ها (یا حداقل alias آن‌ها) باید باقی بمانند؛ اگر حذف می‌شوند، `options.js` هم به‌روزرسانی شود.
- **رنگ‌های inline از JS:** `popup.js` رنگ‌هایی مثل `var(--cyan)`, `var(--red)`, `var(--amber)`, `var(--faint)` را مستقیم ست می‌کند (`popup.js:153,183-192,255-262,324`). نام توکن‌ها باید حفظ شوند یا JS ویرایش شود.

### ۶.۵ قرارداد ترتیب بارگذاری CSS
ترتیب فعلی در هر دو صفحه: `theme.css` → `signature.css` → `popup.css`/`options.css` (`popup.html:7-9`, `options.html:7-9`). این ترتیب باید بماند تا cascade چیدمان روی توکن‌ها کار کند.

### ۶.۶ تست‌های بصری که باید سبز بمانند
`node test/ui-shots.mjs` (۳۲ چک؛ عرض ۳۸۴، نبود سرریز، بوت WebGL/رینگ، ماندن نوب داخل شیار، صفر خطای کنسول) — `README.md:147-150`. هر بازطراحی باید این را پاس کند.

---

## جمع‌بندی اجرایی
- **کم‌هزینه‌ترین بردها:** حذف magenta/violet و glowهای اضافه، بالا بردن `--faint` به ≥۴٫۵:۱، بزرگ‌کردن همهٔ متن‌های زیر ۱۰px، یکسان‌سازی شعاع صفر + چک‌باکس سفارشی، حذف scanline/مارک مداری/واترمارک‌های تکراری، و بازطراحی آیکون به «گرهٔ بسته».
- **بزرگ‌ترین برد ادراکی:** «آیکون» و «وضعیت امن» باید تمیز، خوانا و بی‌گلو باشند؛ باقی چیزها کم‌رنگ شوند. مهرهای `NP VERIFIED`, `SIGINT`, `ZERO-LEAK` متناقضِ ادعای حرفه‌ای‌بودن‌اند.
- **بدون تخریب:** همهٔ IDها، کلاس‌های رینگ/چیپ/سوییچ، معماری token-in-theme، و قاعدهٔ «بدون منبع خارجی» حفظ شوند.
