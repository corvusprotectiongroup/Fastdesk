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
