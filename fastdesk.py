"""
FastDesk - password-locked remote desktop (not RDP).

  FastDesk.exe                 -> setup wizard (first run) / status window (after install)
  FastDesk.exe --host          -> run the host (what autostart launches at logon)
  FastDesk.exe --install --password PW [--port N]   -> silent install
  FastDesk.exe --uninstall

The controlled PC runs the host. You connect from ANY browser at https://<pc-ip>:<port>,
enter the password, and get the screen with mouse + keyboard.
Transport: HTTPS/WSS (TLS, self-signed cert you can pin by fingerprint), changed-tile JPEG
streaming with ack-based backpressure so latency stays low.
"""
import sys, os, io, json, time, ssl, asyncio, secrets, hashlib, hmac, socket, ctypes, struct, collections, base64
import threading, subprocess, ipaddress, datetime, shutil, logging
from concurrent.futures import ThreadPoolExecutor

APP = "FastDesk"
VERSION = "1.7.0"
REPO = "corvusprotectiongroup/Fastdesk"
ASSET = "FastDesk-win.exe"   # release asset name (+ ".sig2" signature)
# Ed25519 public key; releases must be signed with the matching private key (see release.ps1)
UPDATE_PUBKEY = "m1O07Kx7WVeRJ1fzrhWl4fYs2Ss2hoZqa1aw3eebKq0="
LOCAL = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
DATA = os.path.join(LOCAL, APP)
INSTALL_DIR = os.path.join(LOCAL, "Programs", APP)
CFG = os.path.join(DATA, "config.json")
CRT = os.path.join(DATA, "cert.pem")
KEY = os.path.join(DATA, "key.pem")
LOG = os.path.join(DATA, "host.log")
AUDIT = os.path.join(DATA, "audit.log")
STATE = os.path.join(DATA, "state.json")
DEFAULT_PORT = 8443
FROZEN = getattr(sys, "frozen", False)
SELF = sys.executable if FROZEN else os.path.abspath(__file__)
NOWIN = 0x08000000  # CREATE_NO_WINDOW

def clean_env():
    """Environment for re-launching our own exe. Without this, PyInstaller's child inherits the parent's
    temp-extraction folder (deleted when the parent exits) and dies with 'Failed to load Python DLL'."""
    e = {k: v for k, v in os.environ.items() if not k.startswith("_PYI") and k != "_MEIPASS2"}
    e["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    return e

# --------------------------------------------------------------------------- config / auth

def load_cfg():
    try:
        with open(CFG, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None

def save_cfg(c):
    os.makedirs(DATA, exist_ok=True)
    with open(CFG, "w", encoding="utf-8") as f:
        json.dump(c, f)

def hash_pw(pw, salt, iters=600_000):
    return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iters)

def set_password(pw, port=None):
    c = load_cfg() or {}
    salt = secrets.token_bytes(16)
    c.update(salt=salt.hex(), iters=600_000, hash=hash_pw(pw, salt).hex(),
             port=int(port or c.get("port") or DEFAULT_PORT))
    save_cfg(c)

def check_pw(pw):
    c = load_cfg()
    if not c:
        return False
    h = hash_pw(pw, bytes.fromhex(c["salt"]), c["iters"])
    return hmac.compare_digest(h, bytes.fromhex(c["hash"]))

WEAK_BITS = ("password", "passw0rd", "123456", "654321", "qwerty", "letmein", "welcome", "admin", "iloveyou", "fastdesk",
             "abc123", "111111", "000000", "changeme", "monkey", "dragon", "football", "baseball")
PW_MSG = "Password must be at least 12 characters and must not contain common words like password, 123456, qwerty or admin."

def pw_ok(pw):
    if not (isinstance(pw, str) and len(pw) >= 12 and len(set(pw)) > 3):
        return False
    low = pw.lower()
    return not any(w in low for w in WEAK_BITS)

# ---- persistent security state (bans, last sign-in) and an append-only audit log
LOOPBACK = ("127.0.0.1", "::1")
_ST = {"t": 0.0, "v": {}}

def st_get(force=False):
    if force or time.time() - _ST["t"] > 5:
        try:
            with open(STATE, "r", encoding="utf-8") as f:
                v = json.load(f)
        except Exception:
            v = {}
        _ST["v"], _ST["t"] = v, time.time()
    return _ST["v"]

def st_save(v):
    os.makedirs(DATA, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(v, f)
    os.replace(tmp, STATE)
    _ST["v"], _ST["t"] = v, time.time()

def audit(ev, ip="", **kw):
    rec = {"t": int(time.time()), "ev": ev, "ip": ip}
    rec.update(kw)
    try:
        if os.path.exists(AUDIT) and os.path.getsize(AUDIT) > 1_000_000:
            os.replace(AUDIT, AUDIT + ".1")
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError:
        pass

def is_banned(ip):
    u = (st_get().get("bans") or {}).get(ip)
    return bool(u and u > time.time())

def ban_ip(ip, hours):
    v = st_get(True)
    b = {k: u for k, u in (v.get("bans") or {}).items() if u > time.time()}
    b[ip] = time.time() + hours * 3600
    v["bans"] = b
    st_save(v)

def clear_bans():
    v = st_get(True); v["bans"] = {}; st_save(v)

def b32_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")

def _totp(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    h = hmac.new(key, struct.pack(">Q", step), "sha1").digest()
    o = h[-1] & 15
    return "%06d" % ((int.from_bytes(h[o:o + 4], "big") & 0x7FFFFFFF) % 1000000)

TOTP_LAST = {"step": 0}

def totp_check(secret, code):
    """RFC 6238 code check (+-30s). Each code works once: replays are rejected."""
    code = "".join(ch for ch in str(code) if ch.isdigit())
    now = int(time.time() // 30)
    good = None
    for st in (now - 1, now, now + 1):
        if hmac.compare_digest(_totp(secret, st), code) and st > TOTP_LAST["step"]:
            good = st
    if good is None:
        return False
    TOTP_LAST["step"] = good
    return True

def totp_uri(secret):
    return "otpauth://totp/FastDesk:%s?secret=%s&issuer=FastDesk" % (socket.gethostname(), secret)

def _lock_dir(path):
    """Restrict a folder to this user (+SYSTEM) so other local accounts can't read the password hash or TLS key."""
    try:
        subprocess.run(["icacls", path, "/inheritance:r", "/grant:r", "%s:(OI)(CI)F" % os.environ.get("USERNAME", ""),
                        "*S-1-5-18:(OI)(CI)F"], creationflags=NOWIN, capture_output=True)
    except Exception:
        pass

def local_ips():
    ips = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ips.append(s.getsockname()[0]); s.close()
    except Exception:
        pass
    try:
        for r in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            if r[4][0] not in ips:
                ips.append(r[4][0])
    except Exception:
        pass
    return [i for i in ips if not i.startswith("127.")]

def ensure_cert():
    if os.path.exists(CRT) and os.path.exists(KEY):
        return
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    os.makedirs(DATA, exist_ok=True)
    k = ec.generate_private_key(ec.SECP256R1())
    host = socket.gethostname()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    sans = [x509.DNSName(host), x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    for ip in local_ips():
        sans.append(x509.IPAddress(ipaddress.ip_address(ip)))
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .sign(k, hashes.SHA256()))
    with open(KEY, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()))
    with open(CRT, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

def fingerprint():
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        with open(CRT, "rb") as f:
            c = x509.load_pem_x509_certificate(f.read())
        h = c.fingerprint(hashes.SHA256()).hex().upper()
        return ":".join(h[i:i + 2] for i in range(0, len(h), 2))
    except Exception:
        return "?"

# --------------------------------------------------------------------------- Windows input

user32 = ctypes.windll.user32 if os.name == "nt" else None
ULONG_PTR = ctypes.c_size_t

class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", ctypes.c_long), ("dy", ctypes.c_long), ("mouseData", ctypes.c_ulong),
                ("dwFlags", ctypes.c_ulong), ("time", ctypes.c_ulong), ("dwExtraInfo", ULONG_PTR)]

class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", ctypes.c_ushort), ("wScan", ctypes.c_ushort), ("dwFlags", ctypes.c_ulong),
                ("time", ctypes.c_ulong), ("dwExtraInfo", ULONG_PTR)]

class _U(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

class INPUT(ctypes.Structure):
    _fields_ = [("type", ctypes.c_ulong), ("u", _U)]

# Did Windows accept our input? Per channel [seq of last success, seq of last failure]; a counter, not clock time.
INPUT_ERR = {"n": 0, "code": 0, "t": 0.0, "seq": 0, "send": [0, 0], "move": [0, 0]}
_u32e = ctypes.WinDLL("user32", use_last_error=True) if os.name == "nt" else None

def _input_result(ok, ch="send"):
    INPUT_ERR["seq"] += 1
    INPUT_ERR[ch][0 if ok else 1] = INPUT_ERR["seq"]
    if not ok:
        INPUT_ERR["n"] += 1; INPUT_ERR["code"] = ctypes.get_last_error(); INPUT_ERR["t"] = time.time()

def input_blocked(now):
    """True if the latest mouse-move or click/keyboard event was rejected by Windows in the last 10 seconds."""
    return now - INPUT_ERR["t"] < 10 and any(INPUT_ERR[c][1] > INPUT_ERR[c][0] for c in ("send", "move"))

def _send(inp):
    _input_result(_u32e.SendInput(1, ctypes.byref(inp), ctypes.sizeof(INPUT)) == 1)

MOUSE_FLAGS = {  # button -> (down, up)
    0: (0x0002, 0x0004), 1: (0x0020, 0x0040), 2: (0x0008, 0x0010),
}

def mouse_move(x, y):
    _input_result(bool(_u32e.SetCursorPos(int(x), int(y))), "move")

def _token_elevated(hproc):
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p)]
    adv.GetTokenInformation.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    tok = ctypes.c_void_p()
    if not adv.OpenProcessToken(hproc, 8, ctypes.byref(tok)):
        return None
    try:
        el, ret = ctypes.c_ulong(0), ctypes.c_ulong(0)
        if adv.GetTokenInformation(tok, 20, ctypes.byref(el), 4, ctypes.byref(ret)):    # TokenElevation
            return bool(el.value)
        return None
    finally:
        k.CloseHandle(tok)

_SELF_ELEV = {"v": None}

def input_problem():
    """Why Windows would ignore our mouse/keyboard right now: 'locked', 'admin', or None if nothing is wrong."""
    try:
        u = _u32e
        u.OpenInputDesktop.restype = ctypes.c_void_p
        u.OpenInputDesktop.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        u.CloseDesktop.argtypes = [ctypes.c_void_p]
        u.GetUserObjectInformationW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        d = u.OpenInputDesktop(0, False, 0x0100)
        if not d:
            return "locked"                       # lock screen / UAC prompt / signed-out session
        try:
            buf = ctypes.create_unicode_buffer(64); n = ctypes.c_ulong(0)
            if u.GetUserObjectInformationW(d, 2, buf, ctypes.sizeof(buf), ctypes.byref(n)) and buf.value.lower() != "default":
                return "locked"
        finally:
            u.CloseDesktop(d)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.GetCurrentProcess.restype = ctypes.c_void_p
        k.OpenProcess.restype = ctypes.c_void_p
        k.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
        k.CloseHandle.argtypes = [ctypes.c_void_p]
        if _SELF_ELEV["v"] is None:
            _SELF_ELEV["v"] = bool(_token_elevated(k.GetCurrentProcess()))
        if _SELF_ELEV["v"]:
            return None                           # we are admin ourselves: UIPI is not in the way
        u.GetForegroundWindow.restype = ctypes.c_void_p
        u.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        hw = u.GetForegroundWindow()
        if not hw:
            return None
        pid = ctypes.c_ulong(0)
        u.GetWindowThreadProcessId(hw, ctypes.byref(pid))
        if not pid.value or pid.value == os.getpid():
            return None
        hp = k.OpenProcess(0x1000, False, pid.value)          # PROCESS_QUERY_LIMITED_INFORMATION
        if not hp:
            return "admin" if ctypes.get_last_error() == 5 else None
        try:
            return "admin" if _token_elevated(hp) else None
        finally:
            k.CloseHandle(hp)
    except Exception:
        return None

def mouse_button(btn, down):
    d, u = MOUSE_FLAGS.get(btn, MOUSE_FLAGS[0])
    i = INPUT(0, _U(mi=MOUSEINPUT(0, 0, 0, d if down else u, 0, 0)))
    _send(i)

def mouse_wheel(dx, dy):
    if dy:
        v = max(-1200, min(1200, int(-dy * 1.2))) or (-120 if dy > 0 else 120)
        _send(INPUT(0, _U(mi=MOUSEINPUT(0, 0, v & 0xFFFFFFFF, 0x0800, 0, 0))))
    if dx:
        v = max(-1200, min(1200, int(dx * 1.2))) or (120 if dx > 0 else -120)
        _send(INPUT(0, _U(mi=MOUSEINPUT(0, 0, v & 0xFFFFFFFF, 0x1000, 0, 0))))

# KeyboardEvent.code -> (set-1 scancode, extended)
SC = {}
for _c, _s in zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                  [0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32,
                   0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C]):
    SC["Key" + _c] = (_s, 0)
for _i in range(1, 10):
    SC["Digit%d" % _i] = (0x01 + _i, 0)
SC["Digit0"] = (0x0B, 0)
for _i in range(1, 11):
    SC["F%d" % _i] = (0x3A + _i, 0)
SC["F11"] = (0x57, 0); SC["F12"] = (0x58, 0)
for _n, _s in {"Minus": 0x0C, "Equal": 0x0D, "Backspace": 0x0E, "Tab": 0x0F, "BracketLeft": 0x1A,
               "BracketRight": 0x1B, "Enter": 0x1C, "ControlLeft": 0x1D, "Semicolon": 0x27,
               "Quote": 0x28, "Backquote": 0x29, "ShiftLeft": 0x2A, "Backslash": 0x2B,
               "Comma": 0x33, "Period": 0x34, "Slash": 0x35, "ShiftRight": 0x36,
               "NumpadMultiply": 0x37, "AltLeft": 0x38, "Space": 0x39, "CapsLock": 0x3A,
               "NumLock": 0x45, "ScrollLock": 0x46, "Numpad7": 0x47, "Numpad8": 0x48,
               "Numpad9": 0x49, "NumpadSubtract": 0x4A, "Numpad4": 0x4B, "Numpad5": 0x4C,
               "Numpad6": 0x4D, "NumpadAdd": 0x4E, "Numpad1": 0x4F, "Numpad2": 0x50,
               "Numpad3": 0x51, "Numpad0": 0x52, "NumpadDecimal": 0x53, "IntlBackslash": 0x56,
               "Escape": 0x01}.items():
    SC[_n] = (_s, 0)
for _n, _s in {"NumpadEnter": 0x1C, "ControlRight": 0x1D, "NumpadDivide": 0x35, "AltRight": 0x38,
               "Home": 0x47, "ArrowUp": 0x48, "PageUp": 0x49, "ArrowLeft": 0x4B, "ArrowRight": 0x4D,
               "End": 0x4F, "ArrowDown": 0x50, "PageDown": 0x51, "Insert": 0x52, "Delete": 0x53,
               "MetaLeft": 0x5B, "MetaRight": 0x5C, "ContextMenu": 0x5D}.items():
    SC[_n] = (_s, 1)

def key_event(code, down):
    if code not in SC:
        return False
    sc, ext = SC[code]
    fl = 0x0008 | (0x0001 if ext else 0) | (0 if down else 0x0002)
    _send(INPUT(1, _U(ki=KEYBDINPUT(0, sc, fl, 0, 0))))
    return True

def type_text(s):
    data = s.replace("\r\n", "\n").encode("utf-16-le")
    for i in range(0, len(data), 2):
        u = struct.unpack("<H", data[i:i + 2])[0]
        if u == 10:
            key_event("Enter", True); key_event("Enter", False); continue
        for fl in (0x0004, 0x0004 | 0x0002):
            _send(INPUT(1, _U(ki=KEYBDINPUT(0, u, fl, 0, 0))))

class CURSORINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_ulong), ("flags", ctypes.c_ulong), ("hCursor", ctypes.c_void_p),
                ("x", ctypes.c_long), ("y", ctypes.c_long)]

_CURSOR_IDS = {32512: "default", 32513: "text", 32514: "wait", 32515: "crosshair", 32516: "default",
               32642: "nwse-resize", 32643: "nesw-resize", 32644: "ew-resize", 32645: "ns-resize",
               32646: "move", 32648: "not-allowed", 32649: "pointer", 32650: "progress"}
_CURSOR_MAP = {}

def cursor_shape(ci):
    if not _CURSOR_MAP:
        user32.LoadCursorW.restype = ctypes.c_void_p
        user32.LoadCursorW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        for i, n in _CURSOR_IDS.items():
            _CURSOR_MAP[user32.LoadCursorW(None, i)] = n
    if not ci.flags & 1:
        return "none"
    return _CURSOR_MAP.get(ci.hCursor, "default")

def _clip_api():
    k = ctypes.windll.kernel32
    user32.GetClipboardData.restype = ctypes.c_void_p
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    k.GlobalLock.restype = ctypes.c_void_p; k.GlobalLock.argtypes = [ctypes.c_void_p]
    k.GlobalUnlock.argtypes = [ctypes.c_void_p]
    k.GlobalAlloc.restype = ctypes.c_void_p; k.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    return k

def _open_clip():
    for _ in range(10):
        if user32.OpenClipboard(None):
            return True
        time.sleep(0.01)
    return False

def clip_get():
    k = _clip_api()
    if not _open_clip():
        return None
    try:
        h = user32.GetClipboardData(13)  # CF_UNICODETEXT
        if not h:
            return None
        p = k.GlobalLock(h)
        try:
            return ctypes.wstring_at(p)
        finally:
            k.GlobalUnlock(h)
    finally:
        user32.CloseClipboard()

def clip_set(text):
    k = _clip_api()
    data = (text + "\0").encode("utf-16-le")
    h = k.GlobalAlloc(0x0002, len(data))
    p = k.GlobalLock(h)
    ctypes.memmove(p, data, len(data))
    k.GlobalUnlock(h)
    if not _open_clip():
        return
    try:
        user32.EmptyClipboard()
        user32.SetClipboardData(13, h)
    finally:
        user32.CloseClipboard()

# ---- files on the clipboard (copy/paste of files between the viewer and this PC)
DL_LIMIT = 2 << 30            # biggest thing the viewer may pull from this PC in one go
DL_MAX_FILES = 20000
OFFERS = {}                   # offer id -> {"paths", "ip", "t"}: files the user copied on this PC

def upload_dir():
    return os.path.join(os.path.expanduser("~"), "Downloads", "FastDesk")

def clip_files_get():
    """Paths of files/folders currently copied in Explorer (CF_HDROP), or []."""
    _clip_api()
    sh = ctypes.windll.shell32
    sh.DragQueryFileW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_uint]
    sh.DragQueryFileW.restype = ctypes.c_uint
    user32.IsClipboardFormatAvailable.argtypes = [ctypes.c_uint]
    if not user32.IsClipboardFormatAvailable(15) or not _open_clip():
        return []
    try:
        h = user32.GetClipboardData(15)
        if not h:
            return []
        out = []
        for i in range(min(sh.DragQueryFileW(h, 0xFFFFFFFF, None, 0), 5000)):
            n = sh.DragQueryFileW(h, i, None, 0)
            buf = ctypes.create_unicode_buffer(n + 1)
            sh.DragQueryFileW(h, i, buf, n + 1)
            out.append(buf.value)
        return out
    finally:
        user32.CloseClipboard()

def clip_files_set(paths):
    """Put files on this PC's clipboard so Ctrl+V in Explorer pastes (copies) them."""
    k = _clip_api()
    user32.RegisterClipboardFormatW.argtypes = [ctypes.c_wchar_p]
    user32.RegisterClipboardFormatW.restype = ctypes.c_uint
    data = struct.pack("<IiiII", 20, 0, 0, 0, 1) + ("\0".join(paths) + "\0\0").encode("utf-16-le")
    h = k.GlobalAlloc(0x0042, len(data))
    p = k.GlobalLock(h); ctypes.memmove(p, data, len(data)); k.GlobalUnlock(h)
    eff = k.GlobalAlloc(0x0042, 4)
    p = k.GlobalLock(eff); ctypes.c_uint32.from_address(p).value = 1; k.GlobalUnlock(eff)   # DROPEFFECT_COPY
    if not _open_clip():
        return False
    try:
        user32.EmptyClipboard()
        user32.SetClipboardData(15, h)
        user32.SetClipboardData(user32.RegisterClipboardFormatW("Preferred DropEffect"), eff)
        return True
    finally:
        user32.CloseClipboard()

def build_offer(paths):
    """Size up what was copied. None if it is too big to hand over."""
    items, total, count = [], 0, 0
    for p in paths:
        p = os.path.abspath(p)
        try:
            if os.path.isfile(p):
                items.append(p); total += os.path.getsize(p); count += 1
            elif os.path.isdir(p):
                items.append(p)
                for root, _dirs, files in os.walk(p):
                    for f in files:
                        fp = os.path.join(root, f)
                        if os.path.islink(fp):
                            continue
                        try:
                            total += os.path.getsize(fp)
                        except OSError:
                            pass
                        count += 1
                        if count > DL_MAX_FILES or total > DL_LIMIT:
                            return None
        except OSError:
            continue
        if count > DL_MAX_FILES or total > DL_LIMIT:
            return None
    return {"paths": items, "n": len(items), "size": total} if items else None

def make_zip(paths):
    import zipfile, tempfile
    for f in os.listdir(DATA):                       # sweep leftovers from interrupted downloads
        if f.startswith("fd-") and f.endswith(".zip"):
            try:
                if time.time() - os.path.getmtime(os.path.join(DATA, f)) > 3600:
                    os.remove(os.path.join(DATA, f))
            except OSError:
                pass
    fd, tmp = tempfile.mkstemp(prefix="fd-", suffix=".zip", dir=DATA)
    os.close(fd)
    used = set()
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=1, allowZip64=True) as z:
        for p in paths:
            base = os.path.basename(p.rstrip("\\/")) or "item"
            nm, i = base, 1
            while nm in used:
                nm = "%s (%d)" % (base, i); i += 1
            used.add(nm)
            if os.path.isdir(p):
                for root, dirs, files in os.walk(p):
                    rel = os.path.relpath(root, p)
                    arc = nm if rel == "." else nm + "/" + rel.replace("\\", "/")
                    if not files and not dirs:
                        z.writestr(arc + "/", "")
                    for f in files:
                        fp = os.path.join(root, f)
                        if os.path.islink(fp):
                            continue
                        try:
                            z.write(fp, arc + "/" + f)
                        except OSError:
                            pass
            else:
                try:
                    z.write(p, nm)
                except OSError:
                    pass
    return tmp

def _cd(name):
    from urllib.parse import quote
    fb = "".join(c if 32 <= ord(c) < 127 and c not in '"\\;' else "_" for c in name) or "file"
    return "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (fb, quote(name, safe=""))

class DEVMODEW(ctypes.Structure):
    _fields_ = [("dmDeviceName", ctypes.c_wchar * 32), ("dmSpecVersion", ctypes.c_ushort),
                ("dmDriverVersion", ctypes.c_ushort), ("dmSize", ctypes.c_ushort),
                ("dmDriverExtra", ctypes.c_ushort), ("dmFields", ctypes.c_ulong),
                ("dmPositionX", ctypes.c_long), ("dmPositionY", ctypes.c_long),
                ("dmDisplayOrientation", ctypes.c_ulong), ("dmDisplayFixedOutput", ctypes.c_ulong),
                ("dmColor", ctypes.c_short), ("dmDuplex", ctypes.c_short), ("dmYResolution", ctypes.c_short),
                ("dmTTOption", ctypes.c_short), ("dmCollate", ctypes.c_short), ("dmFormName", ctypes.c_wchar * 32),
                ("dmLogPixels", ctypes.c_ushort), ("dmBitsPerPel", ctypes.c_ulong), ("dmPelsWidth", ctypes.c_ulong),
                ("dmPelsHeight", ctypes.c_ulong), ("dmDisplayFlags", ctypes.c_ulong),
                ("dmDisplayFrequency", ctypes.c_ulong), ("dmICMMethod", ctypes.c_ulong),
                ("dmICMIntent", ctypes.c_ulong), ("dmMediaType", ctypes.c_ulong), ("dmDitherType", ctypes.c_ulong),
                ("dmReserved1", ctypes.c_ulong), ("dmReserved2", ctypes.c_ulong),
                ("dmPanningWidth", ctypes.c_ulong), ("dmPanningHeight", ctypes.c_ulong)]

RES = {"timer": None}

def _devmode():
    d = DEVMODEW(); d.dmSize = ctypes.sizeof(DEVMODEW)
    return d

def set_host_resolution(w, h, test_only=False, remember=True):
    """Switch the PRIMARY display to w x h (temporary, not saved to the registry).
    Returns (ok, (cur_w, cur_h), available_modes)."""
    cur = _devmode()
    user32.EnumDisplaySettingsW(None, -1, ctypes.byref(cur))
    orig = (cur.dmPelsWidth, cur.dmPelsHeight)
    best, seen, i = None, set(), 0
    m = _devmode()
    while user32.EnumDisplaySettingsW(None, i, ctypes.byref(m)):
        i += 1
        if m.dmBitsPerPel < 24:
            continue
        if m.dmPelsWidth >= 1024:
            seen.add((m.dmPelsWidth, m.dmPelsHeight))
        if (m.dmPelsWidth, m.dmPelsHeight) == (w, h):
            if best is None or abs(m.dmDisplayFrequency - cur.dmDisplayFrequency) < abs(best.dmDisplayFrequency - cur.dmDisplayFrequency):
                best = DEVMODEW.from_buffer_copy(m)
    modes = ["%dx%d" % s for s in sorted(seen, key=lambda s: s[0] * s[1])][-14:]
    if orig == (w, h):
        return True, orig, modes
    if best is None:
        return False, orig, modes
    best.dmFields = 0x80000 | 0x100000 | 0x40000 | 0x400000   # width|height|bpp|frequency
    r = user32.ChangeDisplaySettingsExW(None, ctypes.byref(best), None, 0x2 if test_only else 0, None)
    if r == 0 and not test_only:
        time.sleep(0.8)
        if remember:
            c = load_cfg() or {}
            if "orig_res" not in c:
                c["orig_res"] = list(orig); save_cfg(c)
        return True, (w, h), modes
    return r == 0, orig, modes

def restore_host_resolution():
    c = load_cfg() or {}
    o = c.pop("orig_res", None)
    if o:
        set_host_resolution(o[0], o[1], remember=False)
        save_cfg(c)

# --------------------------------------------------------------------------- capture + streaming

TILE = 64

class Session:
    def __init__(self, ws):
        self.ws = ws
        self.mon = 1
        self.q = 65
        self.fps = 30
        self.inflight = 0
        self.prev = None
        self.force_full = True
        self.cap = None
        self.pool = ThreadPoolExecutor(1)
        self.geom = (0, 0, 1, 1)
        self.sent_size = None
        self.keys = set()
        self.buttons = set()
        self.last_change = time.time()
        self.need_refine = False
        self.tw, self.th = 1920, 1080     # stream is fitted inside this (never upscaled); 0 = native
        self.clip_seq = 0
        self.reset_cap = False
        self.rec = None
        self.diag = None                  # last input problem reported to the viewer
        self.last_diag = 0.0
        self.nmon = None                  # monitor count last seen (virtual displays can come and go)

    # ---- worker thread
    def _jpeg(self, a, q):
        from PIL import Image
        im = Image.fromarray(a[:, :, :3])
        b = io.BytesIO()
        im.save(b, "JPEG", quality=q, subsampling=0 if q >= 85 else 2)
        return b.getvalue()

    def _step(self):
        import numpy as np, mss
        from PIL import Image
        nm = user32.GetSystemMetrics(80)  # SM_CMONITORS
        if self.nmon is None:
            self.nmon = nm
        elif nm != self.nmon:             # a monitor was added or removed: mss caches the list, so refresh it
            self.nmon = nm; self.reset_cap = True; self.force_full = True
        if self.reset_cap:                # monitor layout changed: mss caches it, so recreate
            self.reset_cap = False
            try:
                self.cap.close()
            except Exception:
                pass
            self.cap = None
        if self.cap is None:
            self.cap = mss.mss()
        mons = self.cap.monitors
        if not 0 < self.mon < len(mons):
            self.mon = 1                  # the monitor that was selected is gone
        m = mons[self.mon]
        shot = self.cap.grab(m)
        nw, nh = shot.width, shot.height
        self.geom = (m["left"], m["top"], nw, nh)
        im = Image.frombuffer("RGBA", (nw, nh), shot.bgra, "raw", "BGRA", 0, 1)
        s = min(self.tw / nw, self.th / nh, 1.0) if self.tw and self.th else 1.0
        if s < 1.0:
            im = im.resize((max(1, round(nw * s)), max(1, round(nh * s))), Image.BILINEAR)
        cur = np.asarray(im)              # RGBA, already scaled to the stream size
        h, w = cur.shape[:2]
        prev, self.prev = self.prev, cur
        q = self.q
        rects = None
        full = self.force_full or prev is None or prev.shape != cur.shape
        if not full:
            d = cur.view(np.uint32).reshape(h, w) != prev.view(np.uint32).reshape(h, w)
            ph, pw = -(-h // TILE) * TILE, -(-w // TILE) * TILE
            pad = np.zeros((ph, pw), bool); pad[:h, :w] = d
            tl = pad.reshape(ph // TILE, TILE, pw // TILE, TILE).any(axis=(1, 3))
            if not tl.any():
                if self.need_refine and time.time() - self.last_change > 0.5:
                    self.need_refine = False
                    full, q = True, 90
                else:
                    return None
            else:
                self.last_change = time.time(); self.need_refine = True
                if tl.mean() > 0.45:
                    full = True
                else:
                    rects, open_ = [], {}
                    for ty in range(tl.shape[0]):
                        row, tx, runs = tl[ty], 0, []
                        while tx < len(row):
                            if row[tx]:
                                s = tx
                                while tx < len(row) and row[tx]:
                                    tx += 1
                                runs.append((s, tx))
                            else:
                                tx += 1
                        nxt = {}
                        for r in runs:
                            if r in open_:
                                rc = open_[r]; rc[3] = ty + 1; nxt[r] = rc
                            else:
                                rc = [r[0], ty, r[1], ty + 1]; rects.append(rc); nxt[r] = rc
                        open_ = nxt
                    rects = [(a * TILE, b * TILE, min(w, c * TILE), min(h, dd * TILE)) for a, b, c, dd in rects]
        if full:
            self.force_full = False
            if q != 90:
                self.last_change = time.time(); self.need_refine = True
            rects = [(0, 0, w, h)]
        out = [struct.pack("<H", len(rects))]
        for x0, y0, x1, y1 in rects:
            j = self._jpeg(cur[y0:y1, x0:x1], q)
            out.append(struct.pack("<HHHHI", x0, y0, x1 - x0, y1 - y0, len(j))); out.append(j)
        return b"".join(out), (w, h, self.mon, len(mons) - 1,
                               [{"i": i, "w": mm["width"], "h": mm["height"]} for i, mm in enumerate(mons) if i])

    # ---- asyncio side
    async def pump(self):
        loop = asyncio.get_running_loop()
        while not self.ws.closed:
            if self.inflight >= 2:
                await asyncio.sleep(0.002); continue
            t0 = time.perf_counter()
            try:
                res = await loop.run_in_executor(self.pool, self._step)
            except Exception as e:
                logging.exception("capture failed: %s", e)
                await asyncio.sleep(0.5); continue
            if res:
                pkt, info = res
                if info[:4] != self.sent_size:
                    self.sent_size = info[:4]
                    await self.ws.send_json({"t": "hello", "w": info[0], "h": info[1], "mon": info[2],
                                             "mons": info[4]})
                self.inflight += 1
                await self.ws.send_bytes(pkt)
            await asyncio.sleep(max(0.001, 1.0 / self.fps - (time.perf_counter() - t0)))

    async def cursor_pump(self):
        """Streams the host cursor position/shape and clipboard changes to the viewer."""
        ci = CURSORINFO(); last = None
        self.clip_seq = user32.GetClipboardSequenceNumber()
        while not self.ws.closed:
            try:
                if S().get("paused"):
                    if self.rec:
                        self.rec["exp"] = 0
                    await self.ws.close(code=4002, message=b"paused")
                    break
                if self.rec and time.time() - self.rec["last"] > float(S().get("idle_minutes", 30)) * 60:
                    self.rec["exp"] = 0               # idle too long: end the session
                    await self.ws.close(code=4001, message=b"idle")
                    break
                ci.cbSize = ctypes.sizeof(CURSORINFO)
                if user32.GetCursorInfo(ctypes.byref(ci)):
                    l, t, w, h = self.geom
                    if w <= 1:           # no frame captured yet, geometry unknown
                        await asyncio.sleep(0.05); continue
                    cur = (round((ci.x - l) / max(1, w - 1), 4), round((ci.y - t) / max(1, h - 1), 4), cursor_shape(ci))
                    if cur != last:
                        last = cur
                        await self.ws.send_json({"t": "c", "x": cur[0], "y": cur[1], "s": cur[2]})
                now = time.time()
                if now - self.last_diag > 1.5:
                    self.last_diag = now
                    why = input_problem()
                    if not why and input_blocked(now):
                        why = "blocked"
                    if why != self.diag:
                        self.diag = why
                        logging.warning("input status: %s (failed input calls=%d, last error=%d)", why or "ok", INPUT_ERR["n"], INPUT_ERR["code"])
                        await self.ws.send_json({"t": "inputinfo", "why": why, "err": INPUT_ERR["code"]})
                seq = user32.GetClipboardSequenceNumber()
                if seq != self.clip_seq:
                    self.clip_seq = seq
                    files = clip_files_get()
                    if files:
                        if S().get("allow_download", True):
                            await self.offer_files(files)
                    else:
                        txt = clip_get()
                        if txt:
                            await self.ws.send_json({"t": "clip", "s": txt[:200_000]})
            except Exception:
                logging.exception("cursor pump")
            await asyncio.sleep(0.016)

    async def offer_files(self, paths):
        """The user copied files on this PC: tell the viewer so it can offer a download."""
        off = await asyncio.get_running_loop().run_in_executor(None, build_offer, paths)
        if off is None:
            await self.ws.send_json({"t": "files", "err": "Too big to download (limit 2 GB or 20,000 files)."})
            return
        now = time.time()
        for k in [k for k, v in OFFERS.items() if now - v["t"] > 3600]:
            OFFERS.pop(k, None)
        while len(OFFERS) >= 8:
            OFFERS.pop(next(iter(OFFERS)))
        oid = secrets.token_urlsafe(12)
        OFFERS[oid] = {"paths": off["paths"], "ip": (self.rec or {}).get("ip"), "t": now}
        names = [os.path.basename(p.rstrip("\\/")) or p for p in off["paths"]]
        await self.ws.send_json({"t": "files", "id": oid, "n": off["n"], "name": names[0][:120], "size": off["size"]})

    def abs_xy(self, nx, ny):
        l, t, w, h = self.geom
        return l + min(max(nx, 0), 1) * (w - 1), t + min(max(ny, 0), 1) * (h - 1)

    def handle(self, j):
        t = j.get("t")
        if t == "m":
            mouse_move(*self.abs_xy(j["x"], j["y"]))
        elif t == "b":
            b, dn = int(j["b"]), bool(j["d"])
            if "x" in j:
                mouse_move(*self.abs_xy(j["x"], j["y"]))
            mouse_button(b, dn)
            (self.buttons.add if dn else self.buttons.discard)(b)
        elif t == "w":
            mouse_wheel(float(j.get("dx", 0)), float(j.get("dy", 0)))
        elif t == "k":
            c, dn = j["c"], bool(j["d"])
            if key_event(c, dn):
                (self.keys.add if dn else self.keys.discard)(c)
        elif t == "text":
            type_text(str(j.get("s", ""))[:20000])
        elif t == "q":
            self.q = min(95, max(20, int(j["q"]))); self.fps = min(60, max(5, int(j["fps"])))
            self.force_full = True
        elif t == "mon":
            self.mon = int(j["i"]); self.prev = None; self.force_full = True
        elif t == "full":
            self.force_full = True
        elif t == "combo":                 # e.g. ["MetaLeft","KeyR"]: press in order, release reversed
            codes = [c for c in j.get("c", []) if c in SC][:5]
            for c in codes:
                key_event(c, True); time.sleep(0.02)
            for c in reversed(codes):
                key_event(c, False); time.sleep(0.02)
        elif t == "setclip":
            clip_set(str(j.get("s", ""))[:200_000])
            self.clip_seq = user32.GetClipboardSequenceNumber()
        elif t == "clipfiles":             # files the viewer just uploaded -> this PC's file clipboard
            if not S().get("allow_upload", True):
                return
            folder, paths = upload_dir(), []
            for n in list(j.get("names", []))[:200]:
                n = str(n)
                if not n or n in (".", "..") or ":" in n or n != os.path.basename(n):
                    continue               # bare names inside the upload folder only, never other paths
                fp = os.path.join(folder, n)
                if os.path.isfile(fp):
                    paths.append(fp)
            if paths and clip_files_set(paths):
                self.clip_seq = user32.GetClipboardSequenceNumber()

    def apply_res(self, j):
        """Runs in a worker thread (display changes can take a second or two)."""
        mode = j.get("mode", "cap")
        w, h = min(8192, max(0, int(j.get("w", 0)))), min(8192, max(0, int(j.get("h", 0))))
        out = {"t": "resinfo", "ok": True, "mode": mode, "w": w, "h": h}
        if mode == "host" and w and h:
            ok, cur, modes = set_host_resolution(w, h)
            out.update(ok=ok, w=w, h=h, cur=list(cur), modes=modes)
            self.reset_cap = True
            self.tw, self.th = 1920, 1080
            if ok:
                self.tw, self.th = w, h
        elif mode == "restore":
            restore_host_resolution()
            self.reset_cap = True
            self.tw, self.th = 1920, 1080
        else:
            self.tw, self.th = w, h
        self.prev = None; self.force_full = True
        return out

    def release_all(self):
        for c in list(self.keys):
            key_event(c, False)
        for b in list(self.buttons):
            mouse_button(b, False)
        self.keys.clear(); self.buttons.clear()

# --------------------------------------------------------------------------- web server

TOKENS = {}   # token -> {"exp","last","ip","ua"}
FAILS = {}    # ip -> [count, locked_until]
HITS = {}     # ip -> recent login attempt times (rate limit, success or not)
GFAIL = collections.deque()   # recent failed logins from anywhere (global breaker)
ACTIVE = {"ws": None}
SESSION_MAX = 8 * 3600
COOKIE = "__Host-fd"          # __Host- prefix: browser only accepts it Secure, Path=/, no Domain
INPUT_TYPES = {"m", "b", "w", "k", "text", "combo", "setclip", "clipfiles", "mon", "res"}

_SC = {"t": 0.0, "c": {}}
def S():
    """Settings from config.json, re-read at most every 5 seconds."""
    if time.time() - _SC["t"] > 5:
        _SC["c"] = load_cfg() or {}; _SC["t"] = time.time()
    return _SC["c"]

def ip_allowed(ip):
    allow = S().get("allow") or []
    if not allow:
        return True
    try:
        a = ipaddress.ip_address((ip or "").split("%")[0])
        a = getattr(a, "ipv4_mapped", None) or a
    except ValueError:
        return False
    if a.is_loopback:
        return True
    for n in allow:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except ValueError:
            pass
    return False

def make_app():
    from aiohttp import web
    login_sem = asyncio.Semaphore(2)     # cap concurrent PBKDF2 work so login spam can't pin the CPU

    def ua_hash(req):
        return hashlib.sha256(req.headers.get("User-Agent", "").encode()).hexdigest()[:16]

    PRE = {}                                # unauthenticated request times per address (flood limit)

    def flood_ok(ip):
        now = time.time()
        d = PRE.setdefault(ip, collections.deque())
        while d and d[0] < now - 60:
            d.popleft()
        if len(d) >= int(S().get("flood_per_min", 240)):
            return False
        d.append(now)
        if len(PRE) > 2000:                 # forget quiet addresses
            for k in [k for k, v in PRE.items() if not v or v[-1] < now - 60]:
                PRE.pop(k, None)
        return True

    def authed(req):
        """Valid session bound to the same IP and browser that logged in; returns its record or None."""
        if S().get("paused"):
            return None                     # remote access paused from the PC itself: nobody is signed in
        t = req.cookies.get(COOKIE)
        r = TOKENS.get(t)
        if not r:
            return None
        now = time.time()
        idle = float(S().get("idle_minutes", 30)) * 60
        if r["exp"] < now or now - r["last"] > idle or r["ip"] != req.remote or r["ua"] != ua_hash(req):
            TOKENS.pop(t, None)
            return None
        return r

    def origin_ok(req):
        org = req.headers.get("Origin")
        return bool(org) and org.split("://", 1)[-1] == req.headers.get("Host")

    def sec_headers(h):
        h["Server"] = "web"          # don't advertise Python/aiohttp and their versions
        h["Strict-Transport-Security"] = "max-age=31536000"
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        h["Cache-Control"] = "no-store"

    @web.middleware
    async def guard(req, handler):
        if not ip_allowed(req.remote):
            return web.Response(status=403)
        if is_banned(req.remote):           # repeated failed sign-ins: drop the connection without a word
            if req.transport:
                req.transport.close()
            return web.Response(status=403)
        if authed(req) is None and not flood_ok(req.remote or "?"):
            return web.Response(status=429)
        try:
            resp = await handler(req)
        except web.HTTPException as e:
            resp = e
        sec_headers(resp.headers)
        return resp

    async def index(req):
        nonce = secrets.token_urlsafe(16)
        resp = web.Response(text=PAGE.replace("<script>", '<script nonce="%s">' % nonce, 1), content_type="text/html")
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self' 'nonce-%s'; style-src 'unsafe-inline'; img-src 'self' blob: data:; "
            "connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" % nonce)
        return resp

    async def appjs(req):
        # The remote-control viewer is only handed out to a signed-in session; everyone else sees a plain 404.
        if authed(req) is None:
            raise web.HTTPNotFound()
        return web.Response(text=APP_JS, content_type="application/javascript", charset="utf-8")

    async def session(req):
        ok = authed(req) is not None
        return web.json_response({"ok": ok}, status=200 if ok else 401)

    async def login(req):
        if not origin_ok(req):
            raise web.HTTPForbidden()
        if (req.content_length or 0) > 4096:
            raise web.HTTPRequestEntityTooLarge(max_size=4096, actual_size=req.content_length)
        if S().get("paused"):
            return web.json_response({"error": "Remote access is paused on this PC."}, status=503)
        ip = req.remote or "?"
        now = time.time()
        while GFAIL and GFAIL[0] < now - 600:
            GFAIL.popleft()
        if len(GFAIL) >= 30:      # someone is hammering from many addresses: pause everyone briefly
            return web.json_response({"error": "Temporarily locked. Try again in a few minutes."}, status=429)
        hits = HITS.setdefault(ip, collections.deque())
        while hits and hits[0] < now - 60:
            hits.popleft()
        if len(hits) >= 10:
            return web.json_response({"error": "Too many attempts. Slow down."}, status=429)
        hits.append(now)
        f = FAILS.get(ip, [0, 0])
        if f[1] > now:
            return web.json_response({"error": "Too many attempts. Wait %ds." % int(f[1] - now)}, status=429)
        try:
            body = await req.json()
            pw, code = str(body.get("password", ""))[:256], str(body.get("code", ""))[:16]
        except Exception:
            pw = code = ""
        async with login_sem:
            ok = await asyncio.get_running_loop().run_in_executor(None, check_pw, pw)
        c = load_cfg() or {}
        if ok and c.get("totp"):
            ok = totp_check(c["totp"], code)
        if not ok:
            f[0] += 1
            if f[0] >= 5:
                f[1] = time.time() + min(900, 15 * 2 ** (f[0] - 5))
            FAILS[ip] = f
            GFAIL.append(now)
            logging.warning("failed login from %s (%d) ua=%s", ip, f[0], req.headers.get("User-Agent", "")[:80])
            audit("login_fail", ip, n=f[0], ua=req.headers.get("User-Agent", "")[:80])
            v = st_get(True); v["fails_since"] = int(v.get("fails_since", 0)) + 1; st_save(v)
            if f[0] >= int(S().get("ban_after", 20)) and (ip not in LOOPBACK or S().get("ban_loopback")):
                hrs = float(S().get("ban_hours", 6))
                ban_ip(ip, hrs); audit("ban", ip, hours=hrs); logging.warning("banned %s for %s hours", ip, hrs)
            await asyncio.sleep(0.6)
            return web.json_response({"error": "Wrong password or code."}, status=401)
        FAILS.pop(ip, None)
        tok = secrets.token_urlsafe(32)
        TOKENS[tok] = {"exp": time.time() + SESSION_MAX, "last": time.time(), "ip": req.remote, "ua": ua_hash(req)}
        logging.info("login ok from %s", ip)
        v = st_get(True)
        known = list(v.get("ips") or [])
        notice = {"last": v.get("last_ok"), "fails": int(v.get("fails_since", 0)),
                  "new_ip": bool(known) and ip not in known, "twofa": bool(c.get("totp"))}
        v["last_ok"] = {"t": int(time.time()), "ip": ip}; v["fails_since"] = 0
        v["ips"] = ([ip] + [x for x in known if x != ip])[:20]
        st_save(v); audit("login_ok", ip, new_ip=notice["new_ip"])
        r = web.json_response({"ok": True, "notice": notice})
        r.set_cookie(COOKIE, tok, httponly=True, secure=True, samesite="Strict", max_age=SESSION_MAX, path="/")
        return r

    async def reauth(req, pw):
        """Password re-check for sensitive actions; shares the login lockout counters."""
        ip = req.remote or "?"
        now = time.time()
        f = FAILS.get(ip, [0, 0])
        if f[1] > now:
            return False
        async with login_sem:
            ok = await asyncio.get_running_loop().run_in_executor(None, check_pw, pw)
        if not ok:
            f[0] += 1
            if f[0] >= 5:
                f[1] = time.time() + min(900, 15 * 2 ** (f[0] - 5))
            FAILS[ip] = f
            GFAIL.append(now)
            logging.warning("failed re-auth from %s", ip)
            audit("reauth_fail", ip)
            await asyncio.sleep(0.6)
        return ok

    async def tf_status(req):
        if not authed(req):
            raise web.HTTPUnauthorized()
        return web.json_response({"enabled": bool((load_cfg() or {}).get("totp"))})

    async def tf_start(req):
        rec = authed(req)
        if not rec:
            raise web.HTTPUnauthorized()
        if not origin_ok(req):
            raise web.HTTPForbidden()
        try:
            pw = str((await req.json()).get("password", ""))[:256]
        except Exception:
            pw = ""
        if not await reauth(req, pw):
            return web.json_response({"error": "Wrong password."}, status=401)
        if (load_cfg() or {}).get("totp"):
            return web.json_response({"error": "2-step login is already on."}, status=400)
        secret = b32_secret()
        rec["pending_totp"] = secret; rec["tf_fails"] = 0
        import qrcode
        buf = io.BytesIO()
        qrcode.make(totp_uri(secret)).save(buf, "PNG")
        return web.json_response({"secret": secret, "qr": "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()})

    async def tf_confirm(req):
        rec = authed(req)
        if not rec:
            raise web.HTTPUnauthorized()
        if not origin_ok(req):
            raise web.HTTPForbidden()
        secret = rec.get("pending_totp")
        if not secret:
            return web.json_response({"error": "Start again."}, status=400)
        try:
            code = str((await req.json()).get("code", ""))[:16]
        except Exception:
            code = ""
        if not totp_check(secret, code):
            rec["tf_fails"] = rec.get("tf_fails", 0) + 1
            if rec["tf_fails"] >= 5:
                rec.pop("pending_totp", None)
            await asyncio.sleep(0.6)
            return web.json_response({"error": "That code didn't match. Check your phone's clock."}, status=401)
        c = load_cfg() or {}
        c["totp"] = secret; save_cfg(c); _SC["t"] = 0
        rec.pop("pending_totp", None)
        logging.info("2-step login enabled from %s", req.remote)
        audit("2fa_on", req.remote)
        return web.json_response({"ok": True})

    async def tf_disable(req):
        rec = authed(req)
        if not rec:
            raise web.HTTPUnauthorized()
        if not origin_ok(req):
            raise web.HTTPForbidden()
        try:
            body = await req.json()
            pw, code = str(body.get("password", ""))[:256], str(body.get("code", ""))[:16]
        except Exception:
            pw = code = ""
        c = load_cfg() or {}
        if not c.get("totp"):
            return web.json_response({"ok": True})
        if not await reauth(req, pw) or not totp_check(c["totp"], code):
            return web.json_response({"error": "Wrong password or code."}, status=401)
        c.pop("totp", None); save_cfg(c); _SC["t"] = 0
        logging.info("2-step login disabled from %s", req.remote)
        audit("2fa_off", req.remote)
        return web.json_response({"ok": True})

    async def logout(req):
        if not origin_ok(req):
            raise web.HTTPForbidden()
        TOKENS.pop(req.cookies.get(COOKIE), None)
        return web.json_response({"ok": True})

    async def ws_handler(req):
        rec = authed(req)
        if not rec:
            raise web.HTTPUnauthorized()
        if not origin_ok(req):
            raise web.HTTPForbidden()
        ws = web.WebSocketResponse(max_msg_size=1 << 20, heartbeat=20, compress=False)
        await ws.prepare(req)
        old = ACTIVE["ws"]
        if old is not None and not old.closed:
            await old.close(code=4000, message=b"replaced")
        ACTIVE["ws"] = ws
        if RES["timer"]:
            RES["timer"].cancel(); RES["timer"] = None
        s = Session(ws)
        s.rec = rec
        task = asyncio.create_task(s.pump())
        task2 = asyncio.create_task(s.cursor_pump())
        logging.info("viewer connected from %s", req.remote)
        try:
            flood = [time.time(), 0]
            async for msg in ws:
                if msg.type == web.WSMsgType.TEXT:
                    d = msg.data
                    tnow = time.time()
                    if tnow - flood[0] >= 1:
                        flood[0], flood[1] = tnow, 0
                    flood[1] += 1
                    if flood[1] > 4000:          # far beyond any human: a runaway or hostile client
                        audit("ws_flood", req.remote); await ws.close(code=4003, message=b"too fast"); break
                    if d == "a":
                        s.inflight = max(0, s.inflight - 1); continue
                    try:
                        j = json.loads(d)
                        t = j.get("t")
                        if t == "p":
                            await ws.send_json({"t": "pong", "c": j.get("c")}); continue
                        if t in INPUT_TYPES:
                            rec["last"] = time.time()
                        if t == "res":
                            info = await asyncio.get_running_loop().run_in_executor(None, s.apply_res, j)
                            await ws.send_json(info); continue
                        s.handle(j)
                    except Exception:
                        logging.exception("bad message")
        finally:
            task.cancel(); task2.cancel()
            s.release_all()
            s.pool.shutdown(wait=False)
            if ACTIVE["ws"] is ws:
                ACTIVE["ws"] = None
                lp = asyncio.get_running_loop()   # nobody back within 60s: give the host its own resolution back
                RES["timer"] = lp.call_later(60, lambda: lp.run_in_executor(None, restore_host_resolution))
            logging.info("viewer disconnected")
        return ws

    async def download(req):
        """Hand the viewer files the user copied on this PC (single file as is, anything else as a zip)."""
        rec = authed(req)
        if not rec:
            raise web.HTTPUnauthorized()
        if req.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none") or not S().get("allow_download", True):
            raise web.HTTPForbidden()
        o = OFFERS.get(req.query.get("id", ""))
        if not o or o["ip"] != rec["ip"] or time.time() - o["t"] > 3600:
            raise web.HTTPNotFound()
        paths = [p for p in o["paths"] if os.path.exists(p)]
        if not paths:
            raise web.HTTPNotFound()
        rec["last"] = time.time()
        loop = asyncio.get_running_loop()
        if len(paths) == 1 and os.path.isfile(paths[0]):
            logging.info("download %s to %s", paths[0], req.remote)
            return web.FileResponse(paths[0], headers={"Content-Disposition": _cd(os.path.basename(paths[0]))})
        tmp = await loop.run_in_executor(None, make_zip, paths)
        zname = (os.path.basename(paths[0].rstrip("\\/")) or "FastDesk") + ".zip" if len(paths) == 1 else "FastDesk-files.zip"
        resp = web.StreamResponse(headers={"Content-Type": "application/zip", "Content-Disposition": _cd(zname),
                                           "Content-Length": str(os.path.getsize(tmp))})
        sec_headers(resp.headers)
        logging.info("download zip of %d item(s) to %s", len(paths), req.remote)
        try:
            await resp.prepare(req)
            with open(tmp, "rb") as f:
                while True:
                    chunk = await loop.run_in_executor(None, f.read, 1 << 20)
                    if not chunk:
                        break
                    await resp.write(chunk)
                    rec["last"] = time.time()
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        return resp

    RESERVED = {"CON", "PRN", "AUX", "NUL"} | {"COM%d" % i for i in range(1, 10)} | {"LPT%d" % i for i in range(1, 10)}

    async def upload(req):
        """Receive a file from the viewer into Downloads\\FastDesk on this PC."""
        rec = authed(req)
        if not rec:
            raise web.HTTPUnauthorized()
        if not origin_ok(req) or not S().get("allow_upload", True):
            raise web.HTTPForbidden()
        rec["last"] = time.time()
        name = os.path.basename(req.query.get("name", "file").replace("\\", "/"))
        name = "".join(ch for ch in name if ch not in '<>:"/\\|?*' and ord(ch) >= 32).strip(" .")[:150] or "file"
        if name.split(".")[0].upper() in RESERVED:
            name = "_" + name
        folder = upload_dir()
        os.makedirs(folder, exist_ok=True)
        base, ext = os.path.splitext(name); path = os.path.join(folder, name); n = 1
        while os.path.exists(path):
            path = os.path.join(folder, "%s (%d)%s" % (base, n, ext)); n += 1
        total, limit = 0, 4 << 30
        try:
            with open(path, "wb") as f:
                async for chunk in req.content.iter_chunked(1 << 20):
                    total += len(chunk)
                    if total > limit:
                        raise ValueError("too large")
                    f.write(chunk)
                    rec["last"] = time.time()
        except Exception:
            try: os.remove(path)
            except OSError: pass
            return web.json_response({"error": "upload failed"}, status=400)
        try:   # mark as downloaded-from-internet so Windows SmartScreen checks anything that gets run
            with open(path + ":Zone.Identifier", "w") as z:
                z.write("[ZoneTransfer]\r\nZoneId=3\r\n")
        except OSError:
            pass
        logging.info("upload %s (%d bytes) from %s", path, total, req.remote)
        return web.json_response({"ok": True, "path": path, "name": os.path.basename(path)})

    app = web.Application(middlewares=[guard], client_max_size=1 << 20)
    app.router.add_post("/api/upload", upload)
    app.router.add_get("/api/download", download)
    app.router.add_get("/", index)
    app.router.add_get("/app.js", appjs)
    app.router.add_get("/api/session", session)
    app.router.add_post("/api/login", login)
    app.router.add_post("/api/logout", logout)
    app.router.add_get("/api/2fa/status", tf_status)
    app.router.add_post("/api/2fa/start", tf_start)
    app.router.add_post("/api/2fa/confirm", tf_confirm)
    app.router.add_post("/api/2fa/disable", tf_disable)
    app.router.add_get("/ws", ws_handler)
    return app

def run_host():
    os.makedirs(DATA, exist_ok=True)
    _lock_dir(DATA)
    logging.basicConfig(filename=LOG, level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        if os.path.exists(LOG) and os.path.getsize(LOG) > 1_000_000:
            open(LOG, "w").close()
    except Exception:
        pass
    h = ctypes.windll.kernel32.CreateMutexW(None, False, "Local\\FastDeskHost")
    if ctypes.windll.kernel32.GetLastError() == 183:
        return
    try:
        user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        user32.SetProcessDPIAware()
    cfg = load_cfg()
    if not cfg:
        logging.error("no config; run setup first"); return
    ensure_cert()
    try:
        restore_host_resolution()         # a previous run may have left the display changed
    except Exception:
        logging.exception("restore resolution")
    from aiohttp import web
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(CRT, KEY)
    # keep the PC awake while hosting (display may still sleep)
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000001)
    try:
        os.remove(os.path.join(INSTALL_DIR, APP + ".exe.old"))
    except OSError:
        pass
    if FROZEN:  # auto-apply unless disabled; either way the tray shows when an update exists
        threading.Thread(target=update_loop, args=(cfg.get("autoupdate", True),), daemon=True).start()
    start_tray(cfg)

    async def main():
        runner = web.AppRunner(make_app(), access_log=None, keepalive_timeout=15, max_line_size=4096, max_field_size=8190)
        await runner.setup()
        # same as web.TCPSite, plus a deadline for the TLS handshake so half-open connections can't pile up
        await asyncio.get_running_loop().create_server(runner.server, "0.0.0.0", cfg["port"], ssl=ctx,
                                                       ssl_handshake_timeout=10, backlog=128, reuse_address=True)
        logging.info("FastDesk host listening on :%d", cfg["port"])
        await asyncio.Event().wait()
    asyncio.run(main())

# --------------------------------------------------------------------------- install / uninstall

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

def _kill_others():
    subprocess.run(["taskkill", "/F", "/FI", "IMAGENAME eq %s.exe" % APP, "/FI", "PID ne %d" % os.getpid(),
                    "/FI", "PID ne %d" % os.getppid()], creationflags=NOWIN, capture_output=True)

def _elevated_netsh(args):
    ps = "Start-Process netsh -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '%s'" % args
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], creationflags=NOWIN, capture_output=True)

def install(password, port=DEFAULT_PORT, firewall=True, allow=None):
    import winreg
    if not pw_ok(password):
        raise ValueError(PW_MSG)
    allow = [str(ipaddress.ip_network(a.strip(), strict=False)) for a in (allow or []) if a.strip()]
    _kill_others()
    os.makedirs(DATA, exist_ok=True)
    _lock_dir(DATA)
    set_password(password, port)
    c = load_cfg() or {}
    c["allow"] = allow
    save_cfg(c)
    ensure_cert()
    if FROZEN:
        os.makedirs(INSTALL_DIR, exist_ok=True)
        dst = os.path.join(INSTALL_DIR, APP + ".exe")
        if os.path.abspath(dst).lower() != os.path.abspath(SELF).lower():
            shutil.copy2(SELF, dst)
        cmd = '"%s" --host' % dst
        exe = dst
    else:
        cmd = '"%s" "%s" --host' % (sys.executable, SELF)
        exe = None
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, APP, 0, winreg.REG_SZ, cmd)
    if firewall:
        _elevated_netsh("advfirewall firewall delete rule name=%s" % APP)
        _elevated_netsh("advfirewall firewall add rule name=%s dir=in action=allow protocol=TCP localport=%d profile=any%s" % (APP, port, (" remoteip=" + ",".join(allow)) if allow else ""))
    subprocess.Popen(cmd, creationflags=NOWIN | 0x00000008, close_fds=True, env=clean_env())
    return [("https://%s:%d" % (ip, port)) for ip in local_ips()] or ["https://localhost:%d" % port]

def upgrade_here():
    """Install THIS exe over the installed copy (password/settings untouched) and restart the host."""
    import winreg
    if not FROZEN:
        return
    _kill_others()
    time.sleep(1.5)
    os.makedirs(INSTALL_DIR, exist_ok=True)
    dst = os.path.join(INSTALL_DIR, APP + ".exe")
    if os.path.abspath(dst).lower() != os.path.abspath(SELF).lower():
        for _ in range(10):
            try:
                if os.path.exists(dst + ".old"):
                    os.remove(dst + ".old")
                if os.path.exists(dst):
                    os.replace(dst, dst + ".old")
                shutil.copy2(SELF, dst)
                break
            except OSError:
                time.sleep(1)
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, APP, 0, winreg.REG_SZ, '"%s" --host' % dst)
    subprocess.Popen('"%s" --host' % dst, creationflags=NOWIN | 0x00000008, close_fds=True, env=clean_env())

def uninstall():
    import winreg
    _kill_others()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, APP)
    except OSError:
        pass
    _elevated_netsh("advfirewall firewall delete rule name=%s" % APP)
    shutil.rmtree(DATA, ignore_errors=True)
    if FROZEN and os.path.isdir(INSTALL_DIR):
        subprocess.Popen('cmd /c ping -n 3 127.0.0.1 >nul & rmdir /s /q "%s"' % INSTALL_DIR,
                         creationflags=NOWIN, shell=True)

# --------------------------------------------------------------------------- self-update (GitHub Releases)

def _ver(s):
    try:
        return tuple(int(x) for x in s.strip().lstrip("vV").split("."))
    except Exception:
        return (0,)

def _http(url, limit=200 * 1024 * 1024, total_timeout=900, stall=20, min_speed=50_000):
    """Download with stall detection: abandons a connection that is stuck or trickling (<50 KB/s over 15s),
    then resumes from the bytes already received (HTTP Range) on a fresh connection. Logs progress."""
    import urllib.request, http.client
    ctx = ssl.create_default_context()
    data, length, t0, tries = bytearray(), None, time.time(), 0
    while True:
        hdr = {"User-Agent": "FastDesk-updater", "Accept": "application/octet-stream, application/vnd.github+json"}
        if data:
            hdr["Range"] = "bytes=%d-" % len(data)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=stall, context=ctx) as r:
                cl = r.headers.get("Content-Length")
                if data and r.status != 206:
                    data.clear()                      # server ignored Range: start over
                length = (len(data) + int(cl)) if cl and r.status == 206 else (int(cl) if cl else length)
                win_t, win_b, last_log = time.time(), len(data), time.time()
                while True:
                    chunk = r.read1(1 << 18)          # returns after one recv, so a dead socket times out in `stall` s
                    if not chunk:
                        break
                    data += chunk
                    if len(data) > limit:
                        raise ValueError("download too large")
                    now = time.time()
                    if now - t0 > total_timeout:
                        raise TimeoutError("download took too long")
                    if now - win_t >= 15:
                        if (len(data) - win_b) / (now - win_t) < min_speed and length and length > 2_000_000:
                            raise TimeoutError("connection too slow")
                        win_t, win_b = now, len(data)
                    if now - last_log >= 10:
                        logging.info("downloading: %d / %s KB", len(data) // 1024, (length or 0) // 1024)
                        last_log = now
            if length is None or len(data) >= length:
                return bytes(data)
            raise http.client.IncompleteRead(bytes(data), length - len(data))
        except (TimeoutError, OSError, http.client.HTTPException) as e:
            tries += 1
            if tries > 8 or time.time() - t0 > total_timeout:
                raise
            logging.info("download interrupted (%s) at %d KB; retrying on a new connection", e, len(data) // 1024)
            time.sleep(2)

def release_message(version, exe):
    return b"FastDesk-release\n" + version.encode() + b"\n" + hashlib.sha256(exe).digest()

def check_update(apply=True):
    """Returns (status, newest_version). Downloads, signature-verifies and installs when apply=True."""
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    rel = json.loads(_http("https://api.github.com/repos/%s/releases/latest" % REPO, 1 << 20))
    newest = rel["tag_name"].lstrip("vV")
    if _ver(newest) <= _ver(VERSION):
        return "uptodate", newest
    if not apply:
        return "available", newest
    if not FROZEN:
        return "dev-build", newest
    assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
    if ASSET not in assets or ASSET + ".sig2" not in assets:
        return "release-missing-assets", newest
    for u in (assets[ASSET], assets[ASSET + ".sig2"]):
        if not u.startswith("https://github.com/%s/releases/download/" % REPO):
            raise ValueError("unexpected download location")
    exe = _http(assets[ASSET])
    sig = base64.b64decode(_http(assets[ASSET + ".sig2"], 4096).strip())
    # Only exes signed by the owner's private key are installed, and the signature covers the VERSION too,
    # so an old (vulnerable) signed build can't be re-labelled as a newer release.
    Ed25519PublicKey.from_public_bytes(base64.b64decode(UPDATE_PUBKEY)).verify(sig, release_message(newest, exe))
    if len(exe) < 1_000_000:
        raise ValueError("implausibly small exe")
    if exe[:2] != b"MZ":
        raise ValueError("not an exe")
    dst = os.path.join(INSTALL_DIR, APP + ".exe")
    new, old = dst + ".new", dst + ".old"
    with open(new, "wb") as f:
        f.write(exe)
    if os.path.exists(old):
        try: os.remove(old)
        except OSError: pass
    if os.path.exists(dst):
        os.replace(dst, old)          # a running exe can be renamed, not overwritten
    os.replace(new, dst)
    logging.info("updated %s -> %s, restarting", VERSION, newest)
    subprocess.Popen('cmd /c ping -n 3 127.0.0.1 >nul & start "" "%s" --host' % dst,
                     creationflags=NOWIN, shell=True, close_fds=True, env=clean_env())
    os._exit(0)

UPDATE = {"avail": None}

def update_loop(apply):
    """Checks 15s after start, then every 30 min. Never restarts the host while someone is connected:
    it waits and retries every 2 minutes until the viewer has left."""
    time.sleep(15)
    while True:
        wait = 30 * 60
        try:
            ws = ACTIVE["ws"]
            busy = ws is not None and not ws.closed
            st, v = check_update(apply and not busy)
            UPDATE["avail"] = v if st == "available" else None
            if st == "available" and busy:
                wait = 120
            logging.info("update check: %s (%s)%s", st, v, " [viewer connected, waiting]" if st == "available" and busy else "")
        except Exception as e:
            logging.warning("update check failed: %s", e)
        time.sleep(wait)

def start_tray(cfg):
    """System-tray icon for the running host: status, check for updates, update now."""
    try:
        import pystray, webbrowser
        from PIL import Image, ImageDraw
    except Exception:
        return
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0)); d = ImageDraw.Draw(img)
    blue = (59, 108, 255, 255)
    d.rounded_rectangle((4, 8, 60, 44), 6, fill=blue); d.rectangle((10, 14, 54, 38), fill=(11, 13, 18, 255))
    d.rectangle((26, 44, 38, 54), fill=blue); d.rectangle((18, 54, 46, 58), fill=blue)
    url = "https://localhost:%d" % cfg["port"]

    def check(icon, item=None):
        try:
            st, v = check_update(False)
        except Exception as e:
            return icon.notify("Update check failed: %s" % e, "FastDesk")
        UPDATE["avail"] = v if st == "available" else None
        icon.update_menu()
        if st == "available":
            return update_now(icon)       # you asked to check: just install it
        icon.notify("You're on the latest version (%s)." % VERSION, "FastDesk")

    def update_now(icon, item=None):
        icon.notify("Updating to %s, restarting..." % UPDATE["avail"], "FastDesk")
        try:
            st, _ = check_update(True)       # exits and relaunches the host on success
            icon.notify("Update not applied: %s" % st, "FastDesk")
        except Exception as e:
            icon.notify("Update failed: %s" % e, "FastDesk")

    def setup(icon, item=None):
        subprocess.Popen([SELF] if FROZEN else [sys.executable, SELF], env=clean_env())

    def is_paused():
        return bool((load_cfg() or {}).get("paused"))

    def toggle_pause(icon, item=None):
        c = load_cfg() or {}
        c["paused"] = not c.get("paused"); save_cfg(c); _SC["t"] = 0
        if c["paused"]:
            TOKENS.clear()
        audit("paused" if c["paused"] else "resumed", "this-pc")
        icon.update_menu()
        icon.notify("Remote access is PAUSED. Nobody can sign in until you resume." if c["paused"]
                    else "Remote access resumed.", "FastDesk")

    def open_audit(icon, item=None):
        try:
            if not os.path.exists(AUDIT):
                open(AUDIT, "a").close()
            os.startfile(AUDIT)
        except Exception as e:
            icon.notify("Could not open the security log: %s" % e, "FastDesk")

    def unban_all(icon, item=None):
        clear_bans(); audit("unban_all", "this-pc"); icon.notify("Cleared all blocked addresses.", "FastDesk")

    def quit_(icon, item=None):
        icon.stop(); os._exit(0)

    M, I = pystray.MenuItem, pystray.Menu
    menu = I(M(lambda i: "FastDesk %s - %s" % (VERSION, "PAUSED" if is_paused() else "running"), None, enabled=False),
             M(lambda i: "Resume remote access" if is_paused() else "Pause remote access", toggle_pause),
             M(lambda i: "Update to v%s now" % UPDATE["avail"], update_now, visible=lambda i: bool(UPDATE["avail"])),
             M("Check for updates", check),
             M("Open in browser", lambda i, it: webbrowser.open(url)),
             M("Settings", setup),
             M("Security log", open_audit),
             M("Clear blocked addresses", unban_all),
             M("Exit FastDesk", quit_))
    icon = pystray.Icon("FastDesk", img, "FastDesk", menu)
    threading.Thread(target=icon.run, daemon=True).start()

# --------------------------------------------------------------------------- GUI

def gui():
    import tkinter as tk
    from tkinter import ttk, messagebox
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    root.title("FastDesk")
    root.resizable(False, False)
    f = ttk.Frame(root, padding=20); f.grid()
    ttk.Label(f, text="FastDesk", font=("Segoe UI", 18, "bold")).grid(columnspan=2, sticky="w")
    cfg = load_cfg()

    def urls_text(port):
        return "\n".join("https://%s:%d" % (ip, port) for ip in local_ips()) or "https://localhost:%d" % port

    if cfg:
        ttk.Label(f, text="Installed. This PC can be reached from any browser at:").grid(columnspan=2, sticky="w", pady=(6, 2))
        t = tk.Text(f, height=max(2, len(local_ips())), width=46, font=("Consolas", 11)); t.insert("1.0", urls_text(cfg["port"])); t.config(state="disabled"); t.grid(columnspan=2)
        ttk.Label(f, text="Certificate fingerprint (verify on first connect):", wraplength=380).grid(columnspan=2, sticky="w", pady=(10, 2))
        t2 = tk.Text(f, height=3, width=46, font=("Consolas", 8), wrap="word"); t2.insert("1.0", fingerprint()); t2.config(state="disabled"); t2.grid(columnspan=2)

        def newpw():
            from tkinter import simpledialog
            p = simpledialog.askstring("Change password", "New password (min 12 chars):", show="*", parent=root)
            if p and pw_ok(p):
                set_password(p); TOKENS.clear()
                _kill_others(); subprocess.Popen('"%s" --host' % SELF if FROZEN else [sys.executable, SELF, "--host"], creationflags=NOWIN, env=clean_env())
                messagebox.showinfo("FastDesk", "Password changed.")
            elif p:
                messagebox.showerror("FastDesk", PW_MSG)
        def un():
            if messagebox.askyesno("FastDesk", "Remove FastDesk from this PC?"):
                uninstall(); root.destroy()
        def upd():
            try:
                st, v = check_update(False)
            except Exception as e:
                return messagebox.showerror("FastDesk", "Update check failed:\n%s" % e)
            if st == "uptodate":
                return messagebox.showinfo("FastDesk", "You're on the latest version (%s)." % VERSION)
            try:
                messagebox.showinfo("FastDesk", "Updating %s -> %s. FastDesk will restart by itself." % (VERSION, v))
                _kill_others()                # stop the running host so the new one can take over
                st2, _ = check_update(True)   # restarts the host and exits on success
                messagebox.showinfo("FastDesk", "Update not applied: %s" % st2)
            except Exception as e:
                messagebox.showerror("FastDesk", "Update failed: %s" % e)
        ttk.Label(f, text="Version " + VERSION, foreground="#888").grid(row=6, column=0, sticky="w")
        ttk.Button(f, text="Check for updates", command=upd).grid(row=6, column=1, sticky="e")
        def twofa():
            c = load_cfg() or {}
            if c.get("totp"):
                if messagebox.askyesno("FastDesk", "Turn off 2-step login?"):
                    c.pop("totp", None); save_cfg(c)
                    messagebox.showinfo("FastDesk", "2-step login is off."); root.destroy()
                return
            secret = b32_secret()
            w = tk.Toplevel(root); w.title("Set up 2-step login"); w.resizable(False, False)
            fr = ttk.Frame(w, padding=16); fr.grid()
            ttk.Label(fr, text="Scan with an authenticator app (Google/Microsoft Authenticator, Authy...)", wraplength=300).grid(columnspan=2)
            try:
                import qrcode
                from PIL import ImageTk
                img = qrcode.make(totp_uri(secret)).convert("RGB").resize((230, 230))
                w.qr = ImageTk.PhotoImage(img)
                ttk.Label(fr, image=w.qr).grid(columnspan=2, pady=8)
            except Exception:
                pass
            tx = tk.Text(fr, height=2, width=36, font=("Consolas", 10), wrap="word")
            tx.insert("1.0", "Or type this key: " + secret); tx.config(state="disabled"); tx.grid(columnspan=2)
            code = tk.StringVar()
            ttk.Label(fr, text="Enter the 6-digit code to confirm").grid(row=4, column=0, sticky="w", pady=(10, 0))
            ttk.Entry(fr, textvariable=code, width=10).grid(row=4, column=1, pady=(10, 0))
            def confirm():
                if totp_check(secret, code.get()):
                    c2 = load_cfg() or {}; c2["totp"] = secret; save_cfg(c2)
                    messagebox.showinfo("FastDesk", "2-step login is ON. You'll need the code at every login.")
                    w.destroy(); root.destroy()
                else:
                    messagebox.showerror("FastDesk", "That code didn't match. Check your phone's clock and try again.")
            ttk.Button(fr, text="Turn on", command=confirm).grid(row=5, columnspan=2, pady=10)
        ttk.Button(f, text="Turn off 2-step login" if cfg.get("totp") else "Set up 2-step login (recommended)",
                   command=twofa).grid(row=7, columnspan=2, pady=(0, 6), sticky="ew")
        if FROZEN and os.path.abspath(SELF).lower() != os.path.abspath(os.path.join(INSTALL_DIR, APP + ".exe")).lower():
            def here():
                upgrade_here()
                messagebox.showinfo("FastDesk", "The installed copy now runs this version (%s). Your password and settings are unchanged." % VERSION)
                root.destroy()
            ttk.Button(f, text="Install this version over the existing one (%s)" % VERSION, command=here).grid(row=8, columnspan=2, pady=(0, 6), sticky="ew")
        ttk.Button(f, text="Change password", command=newpw).grid(row=5, column=0, pady=14, sticky="w")
        ttk.Button(f, text="Uninstall", command=un).grid(row=5, column=1, pady=14, sticky="e")
    else:
        ttk.Label(f, text="Set a password to lock this PC's remote access.").grid(columnspan=2, sticky="w", pady=(6, 10))
        pw, pw2, port, allow = tk.StringVar(), tk.StringVar(), tk.StringVar(value=str(DEFAULT_PORT)), tk.StringVar()
        for i, (lab, var, sh) in enumerate([("Password (12+ chars)", pw, "*"), ("Confirm", pw2, "*"), ("Port", port, ""), ("Only allow IPs (optional)", allow, "")]):
            ttk.Label(f, text=lab).grid(row=2 + i, column=0, sticky="w", pady=3)
            ttk.Entry(f, textvariable=var, show=sh, width=28).grid(row=2 + i, column=1, pady=3)

        def go():
            if not pw_ok(pw.get()):
                return messagebox.showerror("FastDesk", PW_MSG)
            if pw.get() != pw2.get():
                return messagebox.showerror("FastDesk", "Passwords don't match.")
            try:
                p = int(port.get()); assert 1024 <= p <= 65535
            except Exception:
                return messagebox.showerror("FastDesk", "Port must be 1024-65535.")
            btn.config(state="disabled", text="Installing...")
            root.update()
            try:
                alist = [x for x in allow.get().replace(";", ",").split(",") if x.strip()]
                urls = install(pw.get(), p, allow=alist)
            except ValueError as e:
                btn.config(state="normal", text="Install")
                return messagebox.showerror("FastDesk", "Check the allowed IPs (e.g. 203.0.113.5 or 10.0.0.0/24):\n%s" % e)
            messagebox.showinfo("FastDesk installed",
                                "Running now and at every logon.\n\nConnect from any browser:\n" + "\n".join(urls) +
                                "\n\nThe browser will warn about the self-signed certificate - that's expected.\n"
                                "Fingerprint:\n" + fingerprint())
            root.destroy()
        btn = ttk.Button(f, text="Install", command=go)
        btn.grid(row=6, columnspan=2, pady=14)
    root.mainloop()

# --------------------------------------------------------------------------- web client

PAGE = r"""<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>FastDesk</title><link rel=icon href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48'%3E%3Crect x='3' y='6' width='42' height='29' rx='6' fill='%233b6cff'/%3E%3Crect x='8' y='11' width='32' height='19' rx='3' fill='%230b0d12'/%3E%3Cpath d='M17 40h14M24 35v5' stroke='%233b6cff' stroke-width='3' stroke-linecap='round'/%3E%3C/svg%3E"><style>
*{box-sizing:border-box}html,body{margin:0;height:100%;background:#0b0d12;color:#e8eaf0;font:15px system-ui,Segoe UI,sans-serif;overflow:hidden}
#login{--bg:#0b0d12;--card:#151925;--line:#262c3d;--text:#e8eaf0;--muted:#8b93a7;--accent:#3b6cff;--field:#0f1320;--err:#ff7b7b;--warn:#e0a82e;
position:fixed;inset:0;display:flex;align-items:center;justify-content:center;padding:20px;overflow:auto;color:var(--text);
background:radial-gradient(900px 520px at 12% 8%,#1d2f6a66,transparent 60%),radial-gradient(800px 520px at 92% 92%,#40206f55,transparent 60%),var(--bg)}
@media(prefers-color-scheme:light){#login{--bg:#eef1f7;--card:#fff;--line:#dde2ee;--text:#151925;--muted:#667089;--field:#f5f7fc;--err:#c92a2a;--warn:#a86b00;
background:radial-gradient(900px 520px at 12% 8%,#c9d8ff99,transparent 60%),radial-gradient(800px 520px at 92% 92%,#e6d6ff88,transparent 60%),var(--bg)}#login .card{box-shadow:0 20px 50px #1a2a5a22}}
#login .card{width:min(400px,100%);background:var(--card);border:1px solid var(--line);border-radius:18px;padding:34px 30px 22px;box-shadow:0 24px 70px #0007;text-align:center;animation:rise .45s ease both}
@keyframes rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
#login h1{margin:12px 0 2px;font-size:27px;letter-spacing:-.4px}
#login .sub{margin:0 0 24px;color:var(--muted);font-size:14px}
#login form{display:flex;flex-direction:column;gap:12px;text-align:left}
#login label{font-size:11.5px;font-weight:600;color:var(--muted);letter-spacing:.5px;text-transform:uppercase;margin-bottom:-6px}
#login .field{position:relative}
#login input{width:100%;background:var(--field);border:1px solid var(--line);color:var(--text);border-radius:10px;padding:13px 46px 13px 14px;font-size:16px;outline:none;transition:border-color .15s,box-shadow .15s}
#login input:focus{border-color:var(--accent);box-shadow:0 0 0 3px #3b6cff33}
#login input.vh{position:absolute;opacity:0;height:0;width:0;padding:0;border:0;pointer-events:none}
#login #cd{padding:13px 14px;letter-spacing:7px;text-align:center;font-size:20px;font-variant-numeric:tabular-nums}
#login .icon{position:absolute;right:5px;top:50%;transform:translateY(-50%);background:none;border:0;padding:9px;color:var(--muted);border-radius:8px;display:flex;cursor:pointer}
#login .icon:hover{color:var(--text)}
#login .hint{display:none;font-size:12px;color:var(--warn);margin-top:-4px}
#login .link{background:none;border:0;padding:0;color:var(--accent);font-size:13px;font-weight:500;cursor:pointer;width:max-content}
#login .f2{display:none;flex-direction:column;gap:8px}#login .f2.on{display:flex}
#err{min-height:18px;font-size:13px;line-height:1.35;color:var(--err)}#err.info{color:var(--muted)}#err.shake{animation:shake .4s}
@keyframes shake{20%,60%{transform:translateX(-6px)}40%,80%{transform:translateX(6px)}}
#login .primary{background:linear-gradient(180deg,#4f7eff,#3b6cff);border:0;color:#fff;border-radius:10px;padding:13px;font-size:16px;font-weight:600;cursor:pointer;display:flex;justify-content:center;align-items:center;gap:9px;transition:filter .15s,transform .05s}
#login .primary:hover{filter:brightness(1.08)}#login .primary:active{transform:translateY(1px)}#login .primary:disabled{opacity:.65;cursor:default;filter:none}
#login .spin{display:none;width:16px;height:16px;border:2px solid #fff6;border-top-color:#fff;border-radius:50%;animation:sp .7s linear infinite}
#login .primary.busy .spin{display:inline-block}@keyframes sp{to{transform:rotate(360deg)}}
#login .foot{margin-top:18px;font-size:12px;color:var(--muted);display:flex;gap:6px;justify-content:center;align-items:center}
h1{margin:0;font-size:22px}input,select,button{font:inherit;border-radius:8px;border:1px solid #2c3347;background:#0f1320;color:inherit;padding:10px 12px}
button{cursor:pointer}
</style></head><body>
<div id=login><main class=card>
<svg width=54 height=54 viewBox="0 0 48 48" aria-hidden=true><defs><linearGradient id=lg x1=0 y1=0 x2=1 y2=1><stop offset=0 stop-color=#5b8bff /><stop offset=1 stop-color=#7a4dff /></linearGradient></defs>
<rect x=3 y=6 width=42 height=29 rx=6 fill=url(#lg) /><rect x=8 y=11 width=32 height=19 rx=3 fill=#0b0d12 /><path d="M17 40h14M24 35v5" stroke=url(#lg) stroke-width=3 stroke-linecap=round /><path d="M16 20l5 4-5 4M25 28h7" stroke=#fff stroke-width=2.2 fill=none stroke-linecap=round stroke-linejoin=round opacity=.9 /></svg>
<h1>FastDesk</h1><p class=sub>Sign in to control this PC</p>
<form id=lf autocomplete=on>
<input class=vh type=text name=username autocomplete=username value=FastDesk tabindex=-1 aria-hidden=true>
<label for=pw>Password</label>
<div class=field><input id=pw type=password placeholder="Enter your password" autocomplete=current-password autofocus required><button type=button id=eye class=icon aria-label="Show password"><svg width=20 height=20 viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx=12 cy=12 r=3 /></svg></button></div>
<div id=caps class=hint>&#8682; Caps Lock is on</div>
<button type=button id=use2 class=link>Use a 2-step code</button>
<div class=f2><label for=cd>2-step code</label><input id=cd inputmode=numeric autocomplete=one-time-code maxlength=8 placeholder="000000"></div>
<div id=err role=alert aria-live=polite></div>
<button id=go class=primary><span>Sign in</span><i class=spin></i></button>
</form>
<div class=foot><svg width=13 height=13 viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2.2 stroke-linecap=round stroke-linejoin=round><rect x=4 y=11 width=16 height=10 rx=2 /><path d="M8 11V8a4 4 0 0 1 8 0v3" /></svg>Encrypted connection</div>
</main></div>
<script>
const $=s=>document.querySelector(s);
let NOTICE=null;
const EYE='<svg width=20 height=20 viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx=12 cy=12 r=3 /></svg>',EYE_OFF='<svg width=20 height=20 viewBox="0 0 24 24" fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d="M17.9 17.9A10 10 0 0 1 12 19c-6.4 0-10-7-10-7a17 17 0 0 1 4.1-4.9M9.9 5.2A9.6 9.6 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-2.2 3.2M1 1l22 22"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';
let lockT=null;
function msg(t,kind){const e=$('#err');e.className=kind||'';e.textContent=t||'';if(kind=='err'){void e.offsetWidth;e.classList.add('shake')}}
function lock(sec){clearInterval(lockT);const end=Date.now()+sec*1000;
 const tick=()=>{const s=Math.ceil((end-Date.now())/1000);if(s<=0){clearInterval(lockT);$('#go').disabled=false;msg('');return}$('#go').disabled=true;msg('Too many attempts. Try again in '+s+'s.','err')};tick();lockT=setInterval(tick,500)}
function show2(on){$('.f2').classList.toggle('on',on);$('#use2').style.display=on?'none':'';if(on)setTimeout(()=>$('#cd').focus(),0)}
if(localStorage.getItem('fd2')=='1')show2(true);
$('#use2').onclick=()=>show2(true);
$('#eye').onclick=()=>{const p=$('#pw'),hide=p.type=='password';p.type=hide?'text':'password';$('#eye').innerHTML=hide?EYE_OFF:EYE;$('#eye').setAttribute('aria-label',hide?'Hide password':'Show password');p.focus()};
['keydown','keyup'].forEach(ev=>$('#pw').addEventListener(ev,e=>{$('#caps').style.display=e.getModifierState&&e.getModifierState('CapsLock')?'block':'none'}));
$('#pw').addEventListener('blur',()=>$('#caps').style.display='none');
$('#cd').addEventListener('input',e=>{e.target.value=e.target.value.replace(/\D/g,'').slice(0,8);if(e.target.value.length==6&&$('#pw').value)$('#lf').requestSubmit()});
function showLogin(){$('#login').style.display='flex';setTimeout(()=>$('#pw').focus(),60)}
async function boot(){try{const r=await fetch('/api/session');r.ok?enter():showLogin()}catch(_){showLogin();msg('Cannot reach this PC. Check the connection.','err')}}
$('#lf').onsubmit=async e=>{e.preventDefault();const b=$('#go');if(b.disabled)return;b.disabled=true;b.classList.add('busy');msg('');
 try{const r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({password:$('#pw').value,code:$('#cd').value})});
  if(r.ok){if($('#cd').value)localStorage.setItem('fd2','1');$('#pw').value='';$('#cd').value='';b.classList.remove('busy');b.disabled=false;try{NOTICE=(await r.json()).notice||null}catch(_){}enter();return}
  const j=await r.json().catch(()=>({})),m=/(\d+)\s*s\b/.exec(j.error||'');
  if(r.status==429&&m){b.classList.remove('busy');return lock(+m[1])}
  msg(j.error||'Sign-in failed.','err');$('#cd').value='';(($('.f2').classList.contains('on')&&$('#pw').value)?$('#cd'):$('#pw')).focus()
 }catch(_){msg('Cannot reach this PC. Check the connection.','err')}
 b.classList.remove('busy');b.disabled=false};
function loadApp(){return typeof begin=='function'?Promise.resolve():new Promise((ok,no)=>{const e=document.createElement('script');e.src='/app.js';e.onload=ok;e.onerror=no;document.head.appendChild(e)})}
async function enter(){try{await loadApp();begin()}catch(_){showLogin();msg('Could not start the session. Try again.','err')}}
boot();
</script></body></html>"""

# Viewer code: only sent to a signed-in browser (GET /app.js), never to a visitor who is not signed in.
APP_JS = r"""document.head.insertAdjacentHTML('beforeend',`<style>button{cursor:pointer;background:#3b6cff;border-color:#3b6cff;font-weight:600}button.g{background:#1a2033;border-color:#2c3347;font-weight:400}
#view{position:fixed;inset:0;display:none;align-items:center;justify-content:center}
canvas{background:#000;outline:none;display:block}
#bar{position:fixed;top:0;left:50%;transform:translate(-50%,-100%);transition:transform .15s;display:flex;gap:8px;align-items:center;padding:8px 12px;background:#151925ee;border:1px solid #262c3d;border-top:0;border-radius:0 0 12px 12px;z-index:5;max-width:98vw;flex-wrap:wrap;justify-content:center}
#hot{position:fixed;top:0;left:10%;right:10%;height:8px;z-index:4}
#hot:hover+#bar,#bar:hover,#bar.show{transform:translate(-50%,0)}
#bar button,#bar select{padding:6px 10px;font-size:13px}#st{font-size:12px;color:#8b93a7;min-width:110px;text-align:right}
#gh{position:fixed;display:none;pointer-events:none;z-index:3;filter:drop-shadow(0 0 3px #3b6cff)}
#msg{position:fixed;bottom:16px;left:50%;transform:translateX(-50%);background:#151925ee;border:1px solid #262c3d;border-radius:10px;padding:8px 14px;font-size:13px;display:none;z-index:6}
#m2{display:none;position:fixed;inset:0;background:#000b;z-index:9;align-items:center;justify-content:center}
#m2 .box{background:#151925;border:1px solid #262c3d;border-radius:14px;padding:24px;width:350px;display:flex;flex-direction:column;gap:12px}
#m2q{display:none;width:230px;height:230px;align-self:center;background:#fff;border-radius:8px;image-rendering:pixelated}
#m2e{color:#ff7b7b;font-size:13px;min-height:1.2em}#m2t{font-size:14px;color:#c5cadb;word-break:break-all}
#dl{position:fixed;left:50%;bottom:64px;transform:translateX(-50%);display:none;align-items:center;gap:10px;background:#151925f2;border:1px solid #262c3d;border-radius:12px;padding:10px 12px;font-size:13px;z-index:7;max-width:92vw}#ib{position:fixed;top:10px;left:50%;transform:translateX(-50%);display:none;max-width:min(560px,92vw);background:#3a1d1d;border:1px solid #7a2e2e;color:#ffd3d3;border-radius:10px;padding:9px 14px;font-size:13px;z-index:8;text-align:center;line-height:1.4}
#nb{position:fixed;left:12px;bottom:12px;display:none;align-items:center;gap:10px;background:#151925f2;border:1px solid #262c3d;border-radius:12px;padding:9px 12px;font-size:12.5px;z-index:7;max-width:min(640px,94vw);line-height:1.4;color:#c5cadb}
#nb.warn{border-color:#a8741a;color:#ffe2a8;background:#2a2112f2}#nb button{padding:4px 10px;font-size:13px}
#dlt{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:50vw}#dl button{padding:6px 12px;font-size:13px}</style>`);
document.body.insertAdjacentHTML('beforeend',`<div id=view><canvas id=cv tabindex=0></canvas></div>
<svg id=gh width=20 height=24 viewBox="0 0 20 24"><path d="M2 2v18l5-5 4 8 3-1-4-8h7z" fill="#fff" stroke="#000" stroke-width="1.5"/></svg>
<div id=hot></div>
<div id=bar style=display:none>
<select id=mon title=Monitor></select>
<select id=rs title="Host screen resolution"><option value=host:1920x1080 selected>Screen 1920×1080</option><option value=host:1600x900>Screen 1600×900</option><option value=host:1280x720>Screen 1280×720</option><option value=restore>Host's own size</option></select>
<select id=qs title=Quality><option value=0>Smooth</option><option value=1 selected>Balanced</option><option value=2>Sharp</option></select>
<select id=ks title="Send keys"><option value="">Keys…</option>
<option value='["MetaLeft"]'>Windows key</option><option value='["MetaLeft","KeyR"]'>Win + R</option><option value='["MetaLeft","KeyE"]'>Win + E</option>
<option value='["MetaLeft","KeyD"]'>Win + D</option><option value='["MetaLeft","KeyTab"]'>Win + Tab</option><option value='["AltLeft","Tab"]'>Alt + Tab</option>
<option value='["AltLeft","F4"]'>Alt + F4</option><option value='["ControlLeft","ShiftLeft","Escape"]'>Task Manager</option><option value='["MetaLeft","KeyV"]'>Win + V</option></select>
<button class=g id=tx>Type text</button><button class=g id=up>Send file</button><input type=file id=fi multiple style=display:none><button class=g id=tf>2-step</button>
<button class=g id=fs>Fullscreen</button><button class=g id=dc>Disconnect</button><span id=st></span></div>
<div id=m2><div class=box><h1 style="font-size:18px">2-step login</h1><div id=m2t></div>
<img id=m2q alt="QR code"><input id=m2p type=password placeholder=Password><input id=m2c inputmode=numeric maxlength=8 placeholder="6-digit code">
<div id=m2e></div><div style="display:flex;gap:8px"><button id=m2b style="flex:1">Continue</button><button class=g id=m2x>Close</button></div></div></div>
<div id=ib></div>
<div id=nb><span id=nbt></span><button class=g id=nbx>&times;</button></div>
<div id=msg></div>
<div id=dl><span id=dlt></span><button id=dlb>Download</button><button class=g id=dlx>&times;</button></div>`);
const cv=$('#cv'),g=cv.getContext('2d');
let ws,W=0,H=0,q=Promise.resolve(),kq=Promise.resolve(),fr=0,lat=0,lastT=performance.now(),pingT,tries=0,quit=false,over=false,L={x:0,y:0,t:0},rc=null;
const PRE=[[45,60],[65,40],[85,30]];
function toast(s,ms=2500){const m=$('#msg');m.textContent=s;m.style.display='block';clearTimeout(toast.t);toast.t=setTimeout(()=>m.style.display='none',ms)}
function send(o){ws&&ws.readyState==1&&ws.send(JSON.stringify(o))}
function start(){$('#login').style.display='none';$('#view').style.display='flex';$('#bar').style.display='flex';
 ws=new WebSocket('wss://'+location.host+'/ws');ws.binaryType='arraybuffer';
 ws.onopen=()=>{tries=0;$('#msg').style.display='none';preset();res();cv.focus();pingT=setInterval(()=>send({t:'p',c:performance.now()}),2000)};
 ws.onclose=async e=>{clearInterval(pingT);$('#gh').style.display='none';
  if(!quit&&e.code!=4000&&e.code!=4001&&e.code!=4002&&e.code!=4003&&tries<30){tries++;toast('Connection lost — reconnecting…',60000);
   await new Promise(r=>setTimeout(r,1500));try{const r=await fetch('/api/session');if(r.ok)return start()}catch(_){return ws.onclose(e)}}
  $('#view').style.display='none';$('#bar').style.display='none';$('#login').style.display='flex';
  msg(e.code==4000?'Session taken over by another viewer.':e.code==4001?'Signed out after being idle.':e.code==4002?'Remote access was paused on this PC.':e.code==4003?'Connection closed: too many messages.':quit?'':'Disconnected.','info');setTimeout(()=>$('#pw').focus(),60)};
 ws.onmessage=m=>{if(typeof m.data=='string'){const j=JSON.parse(m.data);
   if(j.t=='hello'){W=cv.width=j.w;H=cv.height=j.h;fit();const s=$('#mon');s.innerHTML='';j.mons.forEach(x=>s.add(new Option('Monitor '+x.i+' ('+x.w+'×'+x.h+')',x.i)));s.value=j.mon}
   else if(j.t=='pong')lat=Math.round(performance.now()-j.c);
   else if(j.t=='c')cursor(j);
   else if(j.t=='resinfo'&&j.mode=='host'){if(j.ok)toast('Host screen is now '+j.w+'×'+j.h);else toast('This PC can\'t do '+j.w+'×'+j.h+'. Available: '+j.modes.join(', '),9000)}
   else if(j.t=='inputinfo')inputInfo(j)
   else if(j.t=='files')offer(j)
   else if(j.t=='clip'&&navigator.clipboard)navigator.clipboard.writeText(j.s).catch(()=>{})}
  else{const b=m.data;q=q.then(()=>frame(b))}}}
function cursor(j){rc=j;cv.style.cursor=j.s;const r=cv.getBoundingClientRect(),gh=$('#gh');
 const far=Math.hypot((j.x-L.x)*r.width,(j.y-L.y)*r.height)>14;
 if(j.s!='none'&&(!over||far)){gh.style.display='block';gh.style.left=(r.left+j.x*r.width)+'px';gh.style.top=(r.top+j.y*r.height)+'px'}else gh.style.display='none'}
async function frame(buf){const dv=new DataView(buf);const n=dv.getUint16(0,true);let o=2,items=[];
 for(let i=0;i<n;i++){const x=dv.getUint16(o,true),y=dv.getUint16(o+2,true),w=dv.getUint16(o+4,true),h=dv.getUint16(o+6,true),l=dv.getUint32(o+8,true);o+=12;
  items.push([x,y,createImageBitmap(new Blob([new Uint8Array(buf,o,l)],{type:'image/jpeg'}))]);o+=l}
 for(const it of items){const bm=await it[2];g.drawImage(bm,it[0],it[1]);bm.close()}
 ws.send('a');fr++;const t=performance.now();if(t-lastT>1000){$('#st').textContent=W+'×'+H+' · '+Math.round(fr*1000/(t-lastT))+' fps · '+lat+' ms';fr=0;lastT=t}}
function fit(){if(!W)return;const s=Math.min(innerWidth/W,innerHeight/H);cv.style.width=W*s+'px';cv.style.height=H*s+'px'}
addEventListener('resize',fit);
function preset(){const p=PRE[$('#qs').value];send({t:'q',q:p[0],fps:p[1]})}
function res(){const v=$('#rs').value;if(v=='restore')return send({t:'res',mode:'restore'});const [w,h]=v.slice(5).split('x').map(Number);send({t:'res',mode:'host',w,h});toast('Setting host screen to '+w+'×'+h+'…',4000)}
$('#qs').onchange=preset;$('#rs').onchange=res;$('#mon').onchange=e=>send({t:'mon',i:+e.target.value});
$('#ks').onchange=e=>{if(e.target.value)send({t:'combo',c:JSON.parse(e.target.value)});e.target.value='';cv.focus()};
$('#tx').onclick=()=>{const s=prompt('Text to type on the remote PC:');if(s)send({t:'text',s});cv.focus()};
$('#fs').onclick=async()=>{await document.documentElement.requestFullscreen();try{await navigator.keyboard.lock()}catch(e){};cv.focus()};
$('#dc').onclick=async()=>{quit=true;await fetch('/api/logout',{method:'POST'});ws.close();location.reload()};
const down=new Set();let dlid=null,dlT=null;
function fmt(n){if(n==null)return'';const u=['B','KB','MB','GB'];let i=0;while(n>=1024&&i<3){n/=1024;i++}return(i?n.toFixed(n<10?1:0):n)+' '+u[i]}
function upFile(f,i,n){return new Promise(res=>{const x=new XMLHttpRequest();x.open('POST','/api/upload?name='+encodeURIComponent(f.name||'file'));
 x.upload.onprogress=p=>toast('Sending '+(n>1?'('+(i+1)+'/'+n+') ':'')+(f.name||'file')+' '+Math.round(p.loaded*100/Math.max(1,p.total))+'%',60000);
 x.onload=()=>{if(x.status==403)return res('off');try{const j=JSON.parse(x.responseText);res(j.ok?(j.name||String(j.path).split('\\').pop()):null)}catch(_){res(null)}};x.onerror=()=>res(null);x.send(f)})}
async function sendFiles(list,paste){list=[...list].filter(Boolean);if(!list.length)return;const names=[];let bad=0;
 for(let i=0;i<list.length;i++){const r=await upFile(list[i],i,list.length);if(r==='off'){toast('File transfer is turned off on this PC.',6000);return}if(r)names.push(r);else bad++}
 if(!names.length){toast('Could not send that. Folders can\'t be sent: zip them first.',7000);return}
 send({t:'clipfiles',names});
 if(paste){if(down.has('ControlLeft')||down.has('ControlRight')){send({t:'k',c:'KeyV',d:1});send({t:'k',c:'KeyV',d:0})}else send({t:'combo',c:['ControlLeft','KeyV']});
  toast(names.length>1?'Pasted '+names.length+' files':'Pasted '+names[0],4000)}
 else toast(names.length+(names.length>1?' files':' file')+' copied to the remote PC. Press Ctrl+V in a folder there.'+(bad?' ('+bad+' could not be sent)':''),8000)}
const WHY={locked:'This PC is showing the Windows lock screen or a permission (UAC) prompt, which FastDesk cannot control. Unlock it on the PC itself, or turn off auto-lock.',
 admin:'The window in front is running as administrator, so Windows ignores FastDesk input for it. Close that window and try again.',
 blocked:'Windows is rejecting mouse and keyboard input from FastDesk (error %E).'};
function inputInfo(j){const b=$('#ib');if(!j.why){b.style.display='none';return}b.textContent=(WHY[j.why]||'Input is blocked on this PC.').replace('%E',j.err);b.style.display='block'}
function offer(j){if(j.err){toast(j.err,7000);return}dlid=j.id;
 $('#dlt').textContent=(j.n==1&&j.name?j.name:j.n+' items')+' copied on the remote PC'+(j.size?' ('+fmt(j.size)+')':'');
 $('#dl').style.display='flex';clearTimeout(dlT);dlT=setTimeout(()=>$('#dl').style.display='none',60000)}
$('#dlb').onclick=()=>{if(!dlid)return;const a=document.createElement('a');a.href='/api/download?id='+encodeURIComponent(dlid);a.rel='noopener';document.body.appendChild(a);a.click();a.remove();$('#dl').style.display='none'};
$('#dlx').onclick=()=>$('#dl').style.display='none';
$('#up').onclick=()=>$('#fi').click();
$('#fi').onchange=e=>{const l=[...e.target.files];e.target.value='';sendFiles(l,false)};
cv.addEventListener('dragover',e=>{e.preventDefault();e.dataTransfer.dropEffect='copy'});
cv.addEventListener('drop',e=>{e.preventDefault();const files=[],dirs=[];
 [...e.dataTransfer.items].forEach(it=>{const en=it.webkitGetAsEntry&&it.webkitGetAsEntry();if(en&&en.isDirectory)dirs.push(en.name);else{const f=it.getAsFile();if(f)files.push(f)}});
 if(dirs.length)toast('Folders can\'t be sent (zip them first): '+dirs.join(', '),7000);
 if(files.length)sendFiles(files,false)});
addEventListener('paste',e=>{if(document.activeElement!==cv)return;e.preventDefault();const cd=e.clipboardData;if(!cd)return;
 if(cd.files&&cd.files.length){sendFiles(cd.files,true);return}
 const t=cd.getData('text/plain');if(t)send({t:'setclip',s:t});send({t:'k',c:'KeyV',d:1});send({t:'k',c:'KeyV',d:0})},true);
const pos=e=>{const r=cv.getBoundingClientRect();return{x:(e.clientX-r.left)/r.width,y:(e.clientY-r.top)/r.height}};
let mv=null;cv.addEventListener('pointermove',e=>{mv=pos(e);L={...mv,t:performance.now()};if(!mv.raf){mv.raf=1;requestAnimationFrame(()=>{if(mv){send({t:'m',x:mv.x,y:mv.y});mv=null}})}});
cv.addEventListener('pointerenter',()=>{over=true;$('#gh').style.display='none'});cv.addEventListener('pointerleave',()=>{over=false;if(rc)cursor(rc)});
cv.addEventListener('pointerdown',e=>{cv.setPointerCapture(e.pointerId);cv.focus();send({t:'b',b:e.button,d:1,...pos(e)});e.preventDefault()});
cv.addEventListener('pointerup',e=>{send({t:'b',b:e.button,d:0,...pos(e)});e.preventDefault()});
cv.addEventListener('wheel',e=>{send({t:'w',dx:e.deltaX*(e.deltaMode?40:1),dy:e.deltaY*(e.deltaMode?40:1)});e.preventDefault()},{passive:false});
cv.addEventListener('contextmenu',e=>e.preventDefault());
function key(d){return e=>{if(document.activeElement!==cv)return;
 if(d)down.add(e.code);else down.delete(e.code);
 if(e.ctrlKey&&e.code=='KeyV'&&!e.altKey)return;
 e.preventDefault();kq=kq.then(()=>send({t:'k',c:e.code,d:d}))}}
addEventListener('keydown',key(1),true);addEventListener('keyup',key(0),true);
cv.addEventListener('blur',()=>{down.clear();for(const c of ['ControlLeft','ControlRight','ShiftLeft','ShiftRight','AltLeft','AltRight','MetaLeft','MetaRight'])send({t:'k',c,d:0})});
let m2s='start';
async function api(p,b){const r=await fetch(p,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b||{})});return[r.ok,await r.json().catch(()=>({}))]}
function m2open(en){$('#m2').style.display='flex';$('#m2e').textContent='';$('#m2q').style.display='none';$('#m2p').value='';$('#m2c').value='';$('#m2p').style.display='';
 if(en){m2s='off';$('#m2t').textContent='2-step login is ON. To turn it off, enter your password and a current code.';$('#m2c').style.display='';$('#m2b').textContent='Turn off'}
 else{m2s='start';$('#m2t').textContent='Adds a 6-digit code from your phone to every login. Enter your password to begin.';$('#m2c').style.display='none';$('#m2b').textContent='Continue'}
 $('#m2p').focus()}
$('#tf').onclick=async()=>{const j=await(await fetch('/api/2fa/status')).json();m2open(j.enabled)};
$('#m2x').onclick=()=>{$('#m2').style.display='none';cv.focus()};
$('#m2b').onclick=async()=>{$('#m2e').textContent='';
 if(m2s=='start'){const[ok,j]=await api('/api/2fa/start',{password:$('#m2p').value});if(!ok)return $('#m2e').textContent=j.error||'Failed';
  $('#m2q').src=j.qr;$('#m2q').style.display='block';$('#m2t').textContent='Scan with an authenticator app (or type this key: '+j.secret+'), then enter the 6-digit code it shows.';
  $('#m2p').style.display='none';$('#m2c').style.display='';$('#m2c').focus();$('#m2b').textContent='Turn on';m2s='confirm'}
 else if(m2s=='confirm'){const[ok,j]=await api('/api/2fa/confirm',{code:$('#m2c').value});if(!ok)return $('#m2e').textContent=j.error||'Wrong code';
  $('#m2').style.display='none';toast('2-step login is ON',5000);cv.focus()}
 else{const[ok,j]=await api('/api/2fa/disable',{password:$('#m2p').value,code:$('#m2c').value});if(!ok)return $('#m2e').textContent=j.error||'Failed';
  $('#m2').style.display='none';toast('2-step login is OFF',5000);cv.focus()}};
function ago(t){const x=Math.max(0,Date.now()/1000-t);if(x<90)return'moments ago';if(x<5400)return Math.round(x/60)+' min ago';if(x<172800)return Math.round(x/3600)+' hours ago';return Math.round(x/86400)+' days ago'}
function showNotice(n){const parts=[];let warn=false;
 parts.push(n.last?'Last sign-in '+ago(n.last.t)+' from '+n.last.ip:'First sign-in on this PC');
 if(n.fails>0){parts.push(n.fails+' failed sign-in attempt'+(n.fails>1?'s':'')+' since then');warn=true}
 if(n.new_ip){parts.push('this is a new address');warn=true}
 if(!n.twofa)parts.push('Tip: turn on 2-step login (2-step button)');
 const b=$('#nb');$('#nbt').textContent=parts.join(' \u00b7 ');b.className=warn?'warn':'';b.style.display='flex';
 clearTimeout(showNotice.t);if(!warn)showNotice.t=setTimeout(()=>b.style.display='none',15000)}
$('#nbx').onclick=()=>$('#nb').style.display='none';
function begin(){quit=false;tries=0;start();if(NOTICE){showNotice(NOTICE);NOTICE=null}}
"""

# --------------------------------------------------------------------------- entry

def main():
    a = sys.argv[1:]
    def opt(n, d=None):
        return a[a.index(n) + 1] if n in a and a.index(n) + 1 < len(a) else d
    if "--host" in a:
        run_host()
    elif "--install" in a:
        pw = opt("--password")
        if not pw_ok(pw):
            sys.exit(PW_MSG)
        allow = [x for x in (opt("--allow", "") or "").split(",") if x.strip()]
        for u in install(pw, int(opt("--port", DEFAULT_PORT)), allow=allow):
            print(u)
    elif "--enable-2fa" in a:
        c = load_cfg()
        if not c:
            sys.exit("install first")
        c["totp"] = b32_secret(); save_cfg(c)
        print("Add this to an authenticator app:\n" + totp_uri(c["totp"]) + "\nSecret: " + c["totp"])
    elif "--disable-2fa" in a:
        c = load_cfg() or {}; c.pop("totp", None); save_cfg(c)
    elif "--pause" in a or "--resume" in a:
        c = load_cfg()
        if not c:
            sys.exit("install first")
        c["paused"] = "--pause" in a; save_cfg(c)
        audit("paused" if c["paused"] else "resumed", "this-pc")
        print("Remote access is now " + ("PAUSED" if c["paused"] else "resumed") + " (takes effect within 5 seconds).")
    elif "--unban" in a:
        clear_bans(); audit("unban_all", "this-pc"); print("All blocked addresses cleared (takes effect within 5 seconds).")
    elif "--audit" in a:
        try:
            with open(AUDIT, "r", encoding="utf-8") as f:
                for line in f.readlines()[-40:]:
                    r = json.loads(line)
                    print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.pop("t"))), r.pop("ev"), r.pop("ip", ""), r or "")
        except FileNotFoundError:
            print("No security events recorded yet.")
    elif "--configure" in a:   # config only, no autostart/firewall (dev/testing)
        set_password(opt("--configure"), opt("--port", DEFAULT_PORT)); ensure_cert()
    elif "--upgrade" in a:
        upgrade_here()
    elif "--version" in a:
        print(VERSION)
    elif "--update" in a:                 # check GitHub and install the newest release right now
        os.makedirs(DATA, exist_ok=True)
        logging.basicConfig(filename=LOG, level=logging.INFO, format="%(asctime)s %(message)s")
        try:
            st, v = check_update(False)
            if st == "available":
                _kill_others()
                st, v = check_update(True)    # restarts the host and exits on success
            logging.info("--update: %s (%s)", st, v)
        except Exception as e:
            logging.warning("--update failed: %s", e)
    elif "--uninstall" in a:
        uninstall()
    else:
        gui()

if __name__ == "__main__":
    main()
