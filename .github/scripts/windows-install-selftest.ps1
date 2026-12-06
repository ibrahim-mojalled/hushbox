# Install the NSIS and MSI packages just built, run hushbox --selftest, and
# uninstall. The vault file and the app-data marker must still be there.
$ErrorActionPreference = "Stop"
Set-Location (Resolve-Path (Join-Path $PSScriptRoot "..\..\")).Path

function Find-Bundle([string]$kind, [string]$pattern) {
  $roots = @("target", "vault-app\src-tauri\target") | Where-Object { Test-Path $_ }
  $found = foreach ($root in $roots) {
    Get-ChildItem -Path $root -Recurse -File -Filter $pattern |
      Where-Object { $_.FullName -match [regex]::Escape("\bundle\$kind\") }
  }
  if (-not $found) { throw "no $kind installer" }
  return @($found)[0].FullName
}

function Assert-NoSecret([string]$path) {
  $text = Get-Content -Raw $path
  foreach ($needle in @(
      "hushbox-selftest-passphrase",
      "hushbox-selftest-entry-secret",
      "hushbox-selftest-attachment",
      "JBSWY3DPEHPK3PXP",
      "hushbox-clipboard-probe"
    )) {
    if ($text.Contains($needle)) { throw "selftest printed a secret" }
  }
  if ($text -notmatch "(?m)^result: ok$") { throw "selftest did not pass:`n$text" }
}

function Get-RunKeys {
  $paths = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
  )
  $lines = @()
  foreach ($path in $paths) {
    if (Test-Path $path) {
      $item = Get-ItemProperty $path
      $lines += ($item | Out-String)
    }
  }
  return ($lines -join "`n")
}

function Find-Installed {
  $names = @(
    (Join-Path $env:LOCALAPPDATA "Hushbox\hushbox.exe"),
    (Join-Path $env:LOCALAPPDATA "Programs\Hushbox\hushbox.exe"),
    (Join-Path $env:ProgramFiles "Hushbox\hushbox.exe")
  )
  if (${env:ProgramFiles(x86)}) {
    $names += Join-Path ${env:ProgramFiles(x86)} "Hushbox\hushbox.exe"
  }
  foreach ($name in $names) {
    if (Test-Path $name) { return $name }
  }
  throw "installed hushbox.exe was not found. Looked in: $($names -join ', ')"
}

function Assert-NoStartup {
  $run = Get-RunKeys
  if ($run -match "hushbox|Hushbox") { throw "a Run key names Hushbox" }
  $tasks = & schtasks.exe /Query /FO LIST 2>$null
  if ($tasks -match "hushbox.exe|Hushbox") { throw "a scheduled task names Hushbox" }
}

function Invoke-SelfTest([string]$exe, [string[]]$arguments, [string]$out) {
  $before = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid=$($_.OwningProcess)" })
  Write-Output "listen before:"
  $before
  $proc = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError "$out.err"
  while (-not $proc.HasExited) {
    $proc.Refresh()
    if ($proc.HasExited) { break }
    $listen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $proc.Id })
    if ($listen.Count -gt 0) {
      Stop-Process -Id $proc.Id -Force
      throw "hushbox is listening"
    }
    Start-Sleep -Milliseconds 500
  }
  $after = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid=$($_.OwningProcess)" })
  Write-Output "listen after:"
  $after
  $proc.Refresh()
  if ($proc.ExitCode -ne 0) {
    Get-Content $out, "$out.err" -ErrorAction SilentlyContinue
    throw "selftest exited $($proc.ExitCode)"
  }
  Assert-NoSecret $out
  Get-Content $out
}

$nsis = Find-Bundle "nsis" "*.exe"
$msi = Find-Bundle "msi" "*.msi"
$marker = Join-Path $env:APPDATA "com.hushbox.vault"
New-Item -ItemType Directory -Force -Path $marker | Out-Null
Set-Content -Path (Join-Path $marker "ci-marker") -Value "keep"
$runBefore = Get-RunKeys

Start-Process -FilePath $nsis -ArgumentList "/S" -Wait
Assert-NoStartup
if ($runBefore -ne (Get-RunKeys)) { throw "Run keys changed" }

$exe = Find-Installed

Invoke-SelfTest $exe @("--selftest") "$env:RUNNER_TEMP\hushbox-selftest.txt"
$upgrade = Join-Path $env:RUNNER_TEMP "hushbox-upgrade"
New-Item -ItemType Directory -Force -Path $upgrade | Out-Null
Invoke-SelfTest $exe @("--selftest", "write", $upgrade) "$env:RUNNER_TEMP\hushbox-write.txt"
Start-Process -FilePath $nsis -ArgumentList "/S" -Wait
$exe = Find-Installed
Invoke-SelfTest $exe @("--selftest", "read", $upgrade) "$env:RUNNER_TEMP\hushbox-read.txt"
if (-not (Test-Path (Join-Path $upgrade "selftest.hushbox"))) { throw "upgrade file is missing" }

$uninstaller = Get-ChildItem -Path (Split-Path $exe) -Filter "uninstall.exe" -ErrorAction SilentlyContinue |
  Select-Object -First 1 -ExpandProperty FullName
if (-not $uninstaller) { $uninstaller = Join-Path (Split-Path $exe) "Uninstall.exe" }
Start-Process -FilePath $uninstaller -ArgumentList "/S" -Wait
if (-not (Test-Path (Join-Path $marker "ci-marker"))) { throw "NSIS uninstall removed the app-data marker" }
if (-not (Test-Path (Join-Path $upgrade "selftest.hushbox"))) { throw "NSIS uninstall removed the vault file" }

Start-Process -FilePath "msiexec.exe" -ArgumentList @("/i", $msi, "/qn", "/norestart") -Wait
Assert-NoStartup
$exe = Find-Installed
Invoke-SelfTest $exe @("--selftest") "$env:RUNNER_TEMP\hushbox-msi.txt"
Start-Process -FilePath "msiexec.exe" -ArgumentList @("/x", $msi, "/qn", "/norestart") -Wait
if (-not (Test-Path (Join-Path $marker "ci-marker"))) { throw "MSI uninstall removed the app-data marker" }
if (-not (Test-Path (Join-Path $upgrade "selftest.hushbox"))) { throw "MSI uninstall removed the vault file" }
Write-Output "windows install selftest passed"
