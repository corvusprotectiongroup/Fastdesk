# FastDesk

Password-locked remote desktop. The host runs on the PC you want to control; connect from any browser.
See [SECURITY.md](SECURITY.md) for how it is protected.

## Install (new PC)
1. Download **[FastDesk-win.exe](https://github.com/corvusprotectiongroup/Fastdesk/releases/latest/download/FastDesk-win.exe)**
   (Windows SmartScreen may warn because the exe isn't code-signed: *More info -> Run anyway*).
2. Double-click it, choose a password (12+ characters) and optionally restrict which IPs may connect.
3. Open the address it shows (`https://<pc-ip>:8443`) in any browser and sign in.
4. Strongly recommended: click **Set up 2-step login** in the FastDesk window and scan the QR code.

Silent install: `FastDesk.exe --install --password "<12+ chars>" --port 8443 --allow 203.0.113.5`

## Copying files and text
- **Text** copied on either side shows up on the other (browser asks for clipboard permission once).
- **Files to the remote PC:** copy a file on your PC and press Ctrl+V in the viewer, or drag files onto the screen,
  or use *Send file*. They're saved in `Downloads\FastDesk` on the remote PC and put on its clipboard, so Ctrl+V in
  a folder there pastes them. Folders can't be sent (zip them first).
- **Files from the remote PC:** copy files or folders there (Ctrl+C in Explorer). A *Download* prompt appears in
  the viewer; one file downloads as is, anything else as a zip. Limit 2 GB / 20,000 files per copy.
- Turn off with `"allow_upload": false` (to the PC) and/or `"allow_download": false` (from the PC) in
  `%LOCALAPPDATA%\FastDesk\config.json`.

## Safeguards
Security log, sign-in report with new-address warning, automatic 6-hour bans after repeated failures, a tray
*Pause remote access* switch, flood limits and password rules. See [SECURITY.md](SECURITY.md). Command line:
`--audit` (recent events), `--pause` / `--resume`, `--unban`.

## Updates
Installed hosts check the latest GitHub Release at startup and every 6 hours (tray icon: *Check for updates*).
A release must contain `FastDesk-win.exe` and `FastDesk-win.exe.sig2`. Hosts refuse anything whose
signature doesn't verify against the public key built into them; `.sig2` also binds the version number, which
prevents old builds being replayed as new releases.

Ship an update: `.\release.ps1 -Version 1.4.0 -Publish` (builds, signs, and creates the release with `gh`).
Without `-Publish`, upload the two files `FastDesk-win.exe` and `FastDesk-win.exe.sig2` from `release\` to a release tagged `v1.4.0`.

Keep `%USERPROFILE%\.fastdesk-signing\private.pem` private and backed up. If it's lost, existing
installs can't be updated automatically and need a manual reinstall.

Disable auto-update on a PC: set `"autoupdate": false` in `%LOCALAPPDATA%\FastDesk\config.json`
(the tray still shows when an update exists).

## Upgrading a PC that is on 1.4.0 or older
Hosts up to 1.4.0 can't restart themselves after a self-update, so releases from 1.4.1 on are published under a
new file name (`FastDesk-win.exe`) that those versions ignore. Upgrade them once by hand; password, 2-step
login and settings are kept. In PowerShell on that PC:

```powershell
$e="$env:TEMP\FastDesk-win.exe"; iwr https://github.com/corvusprotectiongroup/Fastdesk/releases/latest/download/FastDesk-win.exe -OutFile $e; Start-Process $e -ArgumentList '--upgrade'
```

(Or download it, double-click, and press *Install this version over the existing one*.) From 1.4.1 on, hosts update
themselves, and *Check for updates* in the tray menu installs immediately.