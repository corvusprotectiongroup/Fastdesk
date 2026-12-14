# FastDesk security model

FastDesk gives full control of a PC to whoever gets past the login, so it is built to be hard to get past.

## Login
- Password hashed with PBKDF2-SHA256 (600,000 rounds, random salt). New passwords must be 12+ characters.
- Optional **2-step login** (TOTP authenticator app, RFC 6238). Each code works once (replay-proof).
  Turn it on from the FastDesk window ("Set up 2-step login") or `FastDesk.exe --enable-2fa`.
- Rate limiting: 10 attempts/minute per address, escalating lockouts after 5 failures, and a global
  breaker that pauses all logins if 30 attempts fail within 10 minutes. Password hashing runs at most
  2 at a time so login spam can't exhaust the CPU.
- Sessions: 8-hour maximum, signed out after 30 idle minutes (`idle_minutes` in config), and bound to the
  IP address and browser that logged in, so a stolen cookie is useless elsewhere. The cookie is
  `__Host-` prefixed, `Secure`, `HttpOnly`, `SameSite=Strict`.

## Transport and browser protections
- TLS 1.3 only, with a per-PC self-signed certificate. Check the fingerprint shown at install time.
- Every state-changing request and the WebSocket must carry a same-origin `Origin` header (CSRF/hijack protection).
- Content-Security-Policy with a per-response script nonce, HSTS, `nosniff`, no framing, `no-store`.

## Network
- Optional IP allow-list (installer field / `--allow 203.0.113.5,10.0.0.0/24`): other addresses get a bare
  403 and the Windows firewall rule is scoped to the same addresses.
- Prefer a VPN (e.g. Tailscale/WireGuard) over exposing the port to the whole internet.

## On the PC
- Config, password hash, and TLS key live in `%LOCALAPPDATA%\FastDesk`, restricted to your user and SYSTEM.
- Uploaded files go to `Downloads\FastDesk` and are tagged as downloaded-from-internet (SmartScreen applies).
  Disable uploads with `"allow_upload": false` in `config.json`.
- Only one viewer at a time; the host restores the screen resolution it changed.

## Updates
- Hosts install only releases from this repository whose Ed25519 signature verifies against the public key
  built into the exe. The signature covers the **version and the file hash**, so an old signed build cannot be
  re-labelled as a newer release, and a hijacked GitHub account alone cannot push code.
- Keep `%USERPROFILE%\.fastdesk-signing\private.pem` private and backed up.

## Known limits
- Cannot control the Windows lock screen or UAC prompts (runs in your session).
- The exe is not Authenticode-signed, so SmartScreen warns on first run.
- Anyone who can run code as your Windows user can read FastDesk's settings.

Report vulnerabilities privately via the repository's Security tab.

## Safeguards added in 1.7.0
- **Security log** (`%LOCALAPPDATA%\FastDesk\audit.log`): every sign-in, failure, ban, pause, 2-step change and flood.
  Tray icon -> *Security log*, or `FastDesk.exe --audit`.
- **Sign-in report**: after you sign in the viewer shows when and from where the last sign-in was, how many failed
  attempts happened since, and warns if this address has never signed in before.
- **Automatic bans**: 20 failed sign-ins from one address (`ban_after`) blocks it for 6 hours (`ban_hours`). The host
  drops its connections without answering. Bans survive restarts. Clear with the tray menu or `FastDesk.exe --unban`.
- **Pause switch**: tray icon -> *Pause remote access* (or `--pause` / `--resume`) signs everyone out and refuses
  new sign-ins until you resume. Only someone at the PC can undo it.
- **Flood limits**: more than 240 requests a minute (`flood_per_min`) from a signed-out address gets 429; a viewer
  sending more than 4,000 messages a second is cut off; TLS handshakes must finish within 10 seconds.
- **Password rules**: new passwords need 12+ characters and may not contain common words (password, 123456, qwerty,
  admin...).
- Turning 2-step login on is still the single most effective step. Restricting to your own IP addresses
  (`--allow`) or putting the PC behind a VPN such as Tailscale removes the exposure altogether.
