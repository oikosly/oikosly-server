# Oikosly: set up your family's own hub server (Windows).
# Run in PowerShell:   irm https://oikosly.com/own/setup.ps1 | iex
# It downloads the server files from https://github.com/oikosly/oikosly-server into your user folder
# (oikosly-hub) and runs setup.mjs there, which signs you in to Cloudflare and puts your server live.
$ErrorActionPreference = "Stop"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  Write-Host "Oikosly's setup needs Node.js first."
  Write-Host "Install the LTS version from https://nodejs.org, then run this again."
  return
}

$dir = Join-Path $HOME "oikosly-hub"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("oikosly-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Write-Host "Downloading the Oikosly server files..."
  $zip = Join-Path $tmp "server.zip"
  Invoke-WebRequest -Uri "https://github.com/oikosly/oikosly-server/archive/refs/heads/main.zip" -OutFile $zip -UseBasicParsing
  Expand-Archive -Path $zip -DestinationPath $tmp
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Copy-Item -Recurse -Force -Path (Join-Path $tmp "oikosly-server-main\*") -Destination $dir
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
Set-Location $dir
node setup.mjs
