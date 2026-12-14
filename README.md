# FastDesk

Password-locked remote desktop. Host runs on the PC to control; connect from any browser.

## Install (new PC)
Download `FastDesk.exe` from the latest [Release](../../releases/latest), double-click, set a password.
Silent: `FastDesk.exe --install --password <pw> --port 8443`

## Updates
Installed hosts check this repo's latest GitHub Release at startup and every 6 hours. A release must
contain `FastDesk.exe` and `FastDesk.exe.sig` (Ed25519 signature). Hosts refuse any exe whose signature
doesn't verify against the public key built into them, so a compromised GitHub account alone can't push code.

Ship an update: `.\release.ps1 -Version 1.1.0` (builds + signs into `release\`), then create a release
tagged `v1.1.0` and attach both files (or add `-Publish` if the `gh` CLI is installed).

Keep `%USERPROFILE%\.fastdesk-signing\private.pem` private and backed up. If it's lost, existing
installs can't be updated automatically and need a manual reinstall.

Disable auto-update on a PC: set `"autoupdate": false` in `%LOCALAPPDATA%\FastDesk\config.json`.
