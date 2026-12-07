# ASG-V3 — Rules

## Project location (hard rule)

Every project on this machine lives under:

`/home/nerdy-prince/Documents/Default Project/`

This includes **this extension** (`anti-sanction-guard-v3`). Never create or keep
a project copy under `.gemini/antigravity/scratch/` — that is only for throwaway
work. The Antigravity artifact dir is for reports, not for projects.

Current layout (2026-12-07):
- `Documents/Default Project/anti-sanction-guard-v3`  ← this extension (v3.0.0)
- `Documents/Default Project/ad-blocker`              (anti-redirect-shield)
- `Documents/Default Project/antigravity-9router`
- `Documents/Default Project/nerdy-prince-aegis`
- `Documents/Default Project/video-grabber`

## Running it in a real browser (this machine)

- The user's normal Chrome (`/opt/google/chrome/chrome`, v158) **ignores
  `--load-extension`**. To load an unpacked extension use the Playwright
  Chromium build:
  `/home/nerdy-prince/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome`
- Never disturb the user's main Chrome/profile (it hosts the chrome-bridge).
  A second, isolated window with its own `--user-data-dir` is fine.
- Local proxy for live demos: `127.0.0.1:10810` (socks5 or http, arman-vpn-core).
