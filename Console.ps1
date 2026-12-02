$ErrorActionPreference = "Stop"
$vault = Join-Path $env:LOCALAPPDATA "PyHunterStudio"
$stored = Join-Path $vault "vt.xml"
if (-not $env:VT_API_KEY -and (Test-Path $stored)) {
    $env:VT_API_KEY = (New-Object System.Net.NetworkCredential("",(Import-Clixml $stored))).Password
}
if (-not $env:VT_API_KEY) {
    $secret = Read-Host "Cle VirusTotal (Entree pour travailler hors ligne)" -AsSecureString
    if ($secret.Length -gt 0) {
        New-Item -ItemType Directory -Force $vault | Out-Null
        $secret | Export-Clixml $stored
        $env:VT_API_KEY = (New-Object System.Net.NetworkCredential("",$secret)).Password
    }
}
& "$PSScriptRoot\.venv\Scripts\python.exe" "$PSScriptRoot\web.py"
