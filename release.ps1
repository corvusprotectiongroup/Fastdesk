# Build, sign and (optionally) publish a FastDesk release.
#   .\release.ps1 -Version 1.1.0
# Output: release\FastDesk.exe + release\FastDesk.exe.sig
# If the GitHub CLI (gh) is installed and logged in, it also creates the GitHub release; otherwise
# upload both files to https://github.com/corvusprotectiongroup/Fastdesk/releases/new (tag v<Version>).
param([Parameter(Mandatory)][string]$Version, [switch]$Publish)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$key = "$env:USERPROFILE\.fastdesk-signing\private.pem"
if (-not (Test-Path $key)) { throw "Signing key not found at $key" }

$src = [IO.File]::ReadAllText("$PSScriptRoot\fastdesk.py", [Text.Encoding]::UTF8) -replace 'VERSION = "[\d.]+"', "VERSION = `"$Version`""
[IO.File]::WriteAllText("$PSScriptRoot\fastdesk.py", $src, (New-Object Text.UTF8Encoding($false)))
$ErrorActionPreference = 'Continue'   # PyInstaller logs to stderr, which PS 5.1 treats as an error
python -m PyInstaller --noconfirm --onefile --noconsole --name FastDesk --distpath release --hidden-import pystray._win32 --hidden-import PIL.ImageTk --hidden-import qrcode.image.pil --collect-submodules aiohttp fastdesk.py 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }
$ErrorActionPreference = 'Stop'

@'
import sys, base64, hashlib
from cryptography.hazmat.primitives import serialization
k = serialization.load_pem_private_key(open(sys.argv[1], "rb").read(), None)
exe = open(sys.argv[2], "rb").read()
b64 = lambda b: base64.b64encode(b).decode()
# .sig  = legacy signature over the exe only (lets hosts older than 1.3 update to this release)
open(sys.argv[3], "w").write(b64(k.sign(exe)))
# .sig2 = signature over version + exe hash, so an old signed build can't be re-labelled as a newer version
open(sys.argv[3] + "2", "w").write(b64(k.sign(b"FastDesk-release\n" + sys.argv[4].encode() + b"\n" + hashlib.sha256(exe).digest())))
'@ | python - $key release\FastDesk.exe release\FastDesk.exe.sig $Version
Remove-Item -Recurse -Force build, FastDesk.spec -ErrorAction SilentlyContinue
"Built v$Version -> release\FastDesk.exe (+ .sig)"

if ($Publish) {
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw "gh CLI not installed; upload the two files manually." }
    gh release create "v$Version" release\FastDesk.exe release\FastDesk.exe.sig release\FastDesk.exe.sig2 --repo corvusprotectiongroup/Fastdesk --title "FastDesk $Version" --notes "FastDesk $Version"
}
