<#
.SYNOPSIS
  Trien khai tron bo VinaCore Cloud $0/month len Cloudflare Edge (Worker + Cron + Pages).
.EXAMPLE
  .\deploy-cloudflare.ps1
  .\deploy-cloudflare.ps1 -PagesProject vinacore-portal
#>
param(
  [string]$PagesProject = "vinacore-portal",
  [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$WorkerDir = Join-Path $Root "worker"
$PagesDir = Join-Path $Root "pages-dist"

Write-Host "=== VinaCore Cloud — Cloudflare Edge 1-Click Deploy ===" -ForegroundColor Cyan

# 1. Kiem tra preflight Node.js
if (-not $SkipTests) {
  Write-Host "[1/4] Kiem tra cu phap va unit test Worker..." -ForegroundColor Yellow
  Push-Location $Root
  try {
    node --check "worker\src\index.js"
    if ($LASTEXITCODE -ne 0) { throw "node --check index.js that bai" }
    node --check "worker\src\edgeCrypto.js"
    if ($LASTEXITCODE -ne 0) { throw "node --check edgeCrypto.js that bai" }
    node --test "worker\test\worker.test.mjs" "worker\test\edgeCrypto.test.mjs"
    if ($LASTEXITCODE -ne 0) { throw "Unit test Worker that bai" }
  } finally {
    Pop-Location
  }
}

# 2. Kiem tra dang nhap Cloudflare Wrangler
Write-Host "[2/4] Kiem tra phien dang nhap Cloudflare (Wrangler)..." -ForegroundColor Yellow
$ErrorActionPreference = "Continue"
$whoamiOut = npx --yes wrangler whoami 2>&1 | Out-String
$whoamiCode = $LASTEXITCODE
$ErrorActionPreference = "Stop"

if ($whoamiCode -ne 0 -or $whoamiOut -match "not authenticated|You are not logged in") {
  Write-Host "Chua dang nhap Cloudflare — dang mo trinh duyet npx wrangler login..." -ForegroundColor Cyan
  npx --yes wrangler login
  if ($LASTEXITCODE -ne 0) { throw "Dang nhap Cloudflare that bai." }
} else {
  Write-Host "Da xac thuc Cloudflare thanh cong." -ForegroundColor Green
}

# 3. Deploy Worker Edge Gateway + Cron */10 * * * *
Write-Host "[3/4] Deploy Worker Edge Gateway & 4-Slot Keep-Warm Cron..." -ForegroundColor Yellow
Push-Location $WorkerDir
try {
  $workerOut = npx --yes wrangler deploy 2>&1 | Tee-Object -Variable workerLines | Out-String
  if ($LASTEXITCODE -ne 0) { throw "Deploy Worker that bai:`n$workerOut" }
} finally {
  Pop-Location
}

$workerUrl = $null
if ($workerOut -match "https://[a-zA-Z0-9.-]+\.workers\.dev") {
  $workerUrl = $Matches[0]
}

# 4. Tao Pages project (neu chua co) va deploy pages-dist/
Write-Host "[4/4] Deploy Static Frontend (0ms Edge) len Cloudflare Pages ($PagesProject)..." -ForegroundColor Yellow
$ErrorActionPreference = "Continue"
npx --yes wrangler pages project create $PagesProject --production-branch=main 2>&1 | Out-Null
$ErrorActionPreference = "Stop"

$pagesOut = npx --yes wrangler pages deploy $PagesDir --project-name=$PagesProject --branch=main 2>&1 | Tee-Object -Variable pagesLines | Out-String
if ($LASTEXITCODE -ne 0) { throw "Deploy Cloudflare Pages that bai:`n$pagesOut" }

$pagesUrl = "https://$PagesProject.pages.dev"
if ($pagesOut -match "https://[a-zA-Z0-9.-]+\.pages\.dev") {
  $pagesUrl = $Matches[0]
}

Write-Host ""
Write-Host "=== TRIEN KHAI THANH CONG ($0/THANG) ===" -ForegroundColor Green
Write-Host ("Pages Static (0ms Vietnam Edge) : {0}" -f $pagesUrl) -ForegroundColor Cyan
Write-Host ("Customer Center                 : {0}/customer" -f $pagesUrl) -ForegroundColor Cyan
Write-Host ("Portal 35 Apps + 4 Keep-Warm    : {0}/portal" -f $pagesUrl) -ForegroundColor Cyan
if ($workerUrl) {
  Write-Host ("Worker Edge Gateway             : {0}" -f $workerUrl) -ForegroundColor Cyan
  Write-Host ("Live Hot-Apps Status JSON       : {0}/edge/status" -f $workerUrl) -ForegroundColor Cyan
} else {
  Write-Host "Worker Edge Gateway             : Da deploy (xem URL *.workers.dev trong log Wrangler phia tren)" -ForegroundColor Cyan
}
Write-Host "Cron Keep-Warm (*/10 * * * *)   : dms (Acc #1), sso (Acc #2), macro (Acc #3), contract (Acc #4)" -ForegroundColor DarkGray
Write-Host ""
Write-Host "=== CAI DAT EDGE KEY-K SECRET (CHAY 1 LAN TREN WORKER) ===" -ForegroundColor Yellow
Write-Host "  cd worker" -ForegroundColor White
Write-Host "  npx wrangler secret put EDGE_PAYLOAD_KEY_K" -ForegroundColor White
Write-Host "  # Dan chuoi base64 32-byte ngau nhien (khong bao gio luu Key K vao client JS hay git!)" -ForegroundColor DarkGray
