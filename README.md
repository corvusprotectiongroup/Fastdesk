# FastDesk

Password-locked remote desktop. The host runs on the PC you want to control; connect from any browser.
See [SECURITY.md](SECURITY.md) for how it is protected.

## Install (new PC)
1. Download **[FastDesk.exe](https://github.com/corvusprotectiongroup/Fastdesk/releases/latest/download/FastDesk.exe)**
   (Windows SmartScreen may warn because the exe isn't code-signed: *More info -> Run anyway*).
2. Double-click it, choose a password (12+ characters) and optionally restrict which IPs may connect.
3. Open the address it shows (`https://<pc-ip>:8443`) in any browser and sign in.
4. Strongly recommended: click **Set up 2-step login** in the FastDesk window and scan the QR code.

Silent install: `FastDesk.exe --install --password "<12+ chars>" --port 8443 --allow 203.0.113.5`

## Updates
Installed hosts check the latest GitHub Release at startup and every 6 hours (tray icon: *Check for updates*).
A release must contain `FastDesk.exe`, `FastDesk.exe.sig` and `FastDesk.exe.sig2`. Hosts refuse anything whose
signature doesn't verify against the public key built into them; `.sig2` also binds the version number, which
prevents old builds being replayed as new releases.

Ship an update: `.\release.ps1 -Version 1.4.0 -Publish` (builds, signs, and creates the release with `gh`).
Without `-Publish`, upload the three files in `release\` to a release tagged `v1.4.0`.

Keep `%USERPROFILE%\.fastdesk-signing\private.pem` private and backed up. If it's lost, existing
installs can't be updated automatically and need a manual reinstall.

Disable auto-update on a PC: set `"autoupdate": false` in `%LOCALAPPDATA%\FastDesk\config.json`
(the tray still shows when an update exists).
