# ismypchacked

**Is your PC quietly working for someone else?**
Free, open-source tools for checking a Windows PC for hidden crypto miners, info-stealers and loaders, especially the kind that come bundled with cracked software.

It was built from a real infection: an XMRig miner hidden inside `cmd.exe`, a HijackLoader-style loader, and a sideloaded Everything.exe. All three were found and removed in December 2026.

## What's inside

| Feature | Where it runs |
|---|---|
| 60-second **risk quiz** | Browser |
| **Agent mode**: a safe investigative prompt for Claude Code | The visitor's Claude Code |
| **Read-only scanner** `scan/scan.ps1` | The visitor's PC |
| **Offline HTML report** written and opened by the scanner itself | The visitor's PC (never uploaded) |
| **Prompt builder** for Claude Code, Claude, ChatGPT or Gemini | Browser |
| **Manual 8-step checklist** with saved progress | Browser (localStorage) |
| **IOC lookup** against `assets/iocs.json` | Browser |
| **10-step cleanup guide** | Browser (localStorage) |

There is no backend, no cookies and no analytics.

```
index.html            the whole page
assets/styles.css     Material 3 Expressive design tokens + components
assets/app.js         all interactivity (CONFIG block at the top)
assets/prompts.js     every prompt text, single source of truth
assets/iocs.json      known indicators of compromise
assets/favicon.svg, assets/og.png
scan/scan.ps1         the read-only scanner
scan/scan.ps1.sha256  its published hash
```

## Before you deploy

1. Open `assets/app.js` and fill in the `CONFIG` block at the top: your WhatsApp community link, socials, GitHub repo URL, and the video embed URL once the video is live.
2. The site lives at https://ismypchacked.netlify.app/. If that ever changes, update the `canonical`, `og:url`, `og:image` and `twitter:image` URLs in `index.html` and `siteUrl` in `assets/app.js`. WhatsApp and X need an absolute URL for the preview image.
3. If the repo URL differs from `github.com/saintdannyyy/ismypchacked`, update line 3 of `scan/scan.ps1`, then **regenerate the hash** (see below).

## Deploy (all free, no build step)

- **GitHub Pages:** push this folder to a repo, then go to Settings → Pages → Deploy from branch → `main` / root.
- **Vercel / Netlify:** import the repo with framework "Other". There's no build command, and the output directory is `/`.
- **Custom domain:** add it in the host's settings and point your DNS at it as the host instructs.

The page fetches `scan/scan.ps1`, its `.sha256` and `assets/iocs.json`, so open it over **http(s)**, not by double-clicking the file. To preview locally:

```powershell
npx serve .
```

## The scanner

`scan/scan.ps1` is read-only. It never deletes, stops or changes anything, never runs the files it finds, never connects to the internet (signature checks run offline, with revocation lookups off), and masks the username, PC name and email addresses in its report. It writes three files to the Desktop and opens the first: `ismypchacked-report.html` (a self-contained report with no scripts, which loads nothing from the internet and includes a copy box for asking an AI), `ismypchacked-report.txt` (plain text) and `ismypchacked-report.json` (the same data for tools). Use `-NoOpen` to skip opening the report.

```powershell
powershell -ExecutionPolicy Bypass -File .\scan.ps1
```

### Regenerate the hash after ANY edit to scan.ps1

```powershell
(Get-FileHash .\scan\scan.ps1 -Algorithm SHA256).Hash.ToLower() + "  scan.ps1" | Set-Content -NoNewline -Encoding ascii .\scan\scan.ps1.sha256
```

The site computes the served file's hash live in the browser and shows a red warning if it doesn't match the published one. `.gitattributes` stops Git from changing the script's line endings, which would change its hash.

Keep `scan.ps1` pure ASCII. Windows PowerShell 5.1 reads scripts without a byte-order mark as ANSI, which garbles anything else.

## Adding indicators

Add an entry to `assets/iocs.json`:

```json
{"type":"sha256|domain|ip|task|path|filename|exclusion","value":"...","family":"...","description":"...","advice":"...","source":"..."}
```

If the scanner should catch it too, add it to the `$IOC` block near the top of `scan/scan.ps1` and regenerate the hash. Never commit malware samples, only names, paths and hashes.

## Disclaimer

An educational community project by saintdannyyy. It isn't a replacement for antivirus, and it isn't affiliated with Microsoft, Anthropic, OpenAI, Google or any security vendor. Use at your own risk. MIT licensed.
