# Magma Security — Web Edition

Offline security toolkit for iPhone that runs in Safari. No App Store, no Apple ID, no Mac and no sideloading.

**Live app:** https://magma-frr.github.io/magma-security/

## What it does

- **Link checker** — typosquatting, brand impersonation, punycode/lookalike characters, URL shorteners, abused TLDs, redirects, tracking parameters, risky download extensions.
- **QR scanner** — live camera or a photo from Photos, decoded locally with `jsQR`, then optionally checked as a link.
- **Password tester** — length, entropy, common-password and pattern checks, estimated crack time, plus a secure password generator. Passwords are never stored.
- **Message checker** — urgency, OTP/PIN requests, money and crypto demands, prize bait, job scams, threats and impersonation wording. Embedded links are analyzed too.
- **File scanner** — double extensions, executable headers, macro documents, PDF JavaScript/launch actions, script patterns, high-entropy binaries and local SHA-256 blocklist matching. Files stay in the browser.
- **Device audit** — browser-verifiable checks plus an 8-step iPhone hardening checklist that feeds a weighted protection score.
- **Phone checkup** — a guided 14-check walkthrough covering updates, jailbreak, configuration profiles, sideloaded apps, Safari extensions, VPN/DNS, calendar spam, unknown apps, Apple Account devices and downloads. Saves a local report with a completion score. It is honest about iOS limits — no fake “full virus scan”.
- **Local history** — up to 300 reports, Markdown/JSON export, delete individual reports or erase everything.
- **Privacy** — no account, no server, no analytics and no network calls from any analysis engine. Reports live in this browser's local storage only.

## Install on iPhone (no computer needed)

1. Open **https://magma-frr.github.io/magma-security/** in **Safari** (not Chrome, not Instagram).
2. Tap the **Share** button.
3. Scroll down and tap **Add to Home Screen**.
4. Name it **Magma** and tap **Add**.
5. Open Magma from the Home Screen once while online. After that it works offline.

Safari may need a few seconds to cache the app. Use the built-in install sheet (More → Install on iPhone) if you need the steps again.

## Local development

Any static file server works. Service workers and the camera require a secure context (`https://` or `localhost`).

```powershell
cd D:\iShield\MagmaSecurityWeb
python -m http.server 8087 --bind 127.0.0.1
# open http://127.0.0.1:8087/
```

Files:

```
index.html            UI shell, SVG icon sprite, onboarding, tabs
styles.css            volcanic dark theme, responsive layout, safe areas
app.js                all engines, screens, storage, QR and install flow
manifest.webmanifest  PWA metadata
sw.js                 offline cache (update CACHE_VERSION on deploys)
vendor/jsQR.js        local QR decoder
icons/                PWA and Apple touch icons
```

When changing any cached file, bump `CACHE_VERSION` in `sw.js` so installed copies update. The service worker uses network-first navigation and cache-first assets.

## Deploy to GitHub Pages

The app is pure static files and uses only relative URLs, so it works from a repository subpath:

```powershell
git init
git add .
git commit -m "Magma Security web edition"
git branch -M main
git remote add origin https://github.com/magma-frr/magma-security.git
git push -u origin main
```

Then in the repository: **Settings → Pages → Build and deployment → Deploy from a branch → main / (root)**. The app will be at `https://magma-frr.github.io/magma-security/` (trailing slash matters).

## Browser limitations (important)

A website cannot read the device passcode, Face ID enrollment, jailbreak status, configuration profiles, VPN state or screen capture. Those items are presented as **manual** checklist steps in the Phone Checkup. The score is a browser-limited estimate, not a native audit.

More importantly: **no iPhone app can perform a true full-system virus scan.** iOS sandboxes every app, so no app can read other apps' data or the whole filesystem. Any product claiming “full iPhone virus scan” is misleading. The Phone Checkup verifies the warning signs a phone owner can actually inspect.

Also:

- The link checker uses local heuristics only. It does not query Google Safe Browsing, VirusTotal or any reputation service, and it never opens the link.
- File scans inspect metadata, headers and small content samples. A clean result is not proof that a file is harmless.
- Message checks match known scam patterns; a clean result is not proof that the sender is genuine.
- The camera and offline cache require HTTPS. `localhost` is treated as secure.
- Haptics are unavailable in iOS Safari; the toggle is there for browsers that support vibration.
- Service workers require iOS 11.3+; `jsQR` and the rest of the app target modern Safari (iOS 16.4+ recommended).

## Native iOS edition

The full SwiftUI edition lives in `D:\iShield\MagmaSecurity` (source) and can be built as an unsigned IPA. Installing a native IPA requires a Mac/Xcode or a signing service such as Sideloadly/GBox, so the web edition is the recommended route when the recipient has only an iPhone.

## Disclaimer

Magma Security provides heuristic guidance, not a guarantee. Never share OTPs, PINs, passwords or recovery phrases. Verify unexpected requests through an official app or a number you look up yourself.
