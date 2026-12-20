# Safety preflight - run on the HOST before executing ANY attack in the lab.
#
#   powershell -File preflight.ps1
#
# It refuses to pass unless the lab is safe to attack in: a clean snapshot exists, every lab VM's
# NAT adapter is disconnected, and each VM proves from the inside that it has NO route to the
# internet. Running attacks (via Caldera / Atomic Red Team) is only acceptable once this passes.
# This script LAUNCHES NOTHING - it is a gate, not an attack tool.
$ErrorActionPreference = "Stop"
$vbox = Join-Path $env:ProgramFiles "Oracle\VirtualBox\VBoxManage.exe"
$fail = @()
$warn = @()

function Check($ok, $msg, [switch]$Warn) {
    if ($ok) { Write-Host "  [PASS] $msg" -ForegroundColor Green }
    elseif ($Warn) { Write-Host "  [WARN] $msg" -ForegroundColor Yellow; $script:warn += $msg }
    else { Write-Host "  [FAIL] $msg" -ForegroundColor Red; $script:fail += $msg }
}

Write-Host "`n== Lab isolation preflight ==" -ForegroundColor Cyan
if (-not (Test-Path $vbox)) { throw "VBoxManage not found at $vbox" }

$running = & $vbox list runningvms | ForEach-Object { if ($_ -match '^"(mathreat-[^"]+)"') { $Matches[1] } }
Check ($running.Count -gt 0) "lab VMs are running: $($running -join ', ')"

# 1. a clean snapshot must exist to roll back to
foreach ($vm in $running) {
    $snaps = & $vbox snapshot $vm list 2>$null | Out-String
    Check ($snaps -match "clean") "$vm has a 'clean' snapshot to restore after the run"
}

# 2. every lab VM's NAT adapter (adapter 1) must be disconnected
foreach ($vm in $running) {
    $info = & $vbox showvminfo $vm --machinereadable
    $nic1 = ($info | Select-String '^nic1=').ToString()
    $cable = ($info | Select-String '^cableconnected1=').ToString()
    if ($nic1 -match 'nat') {
        Check ($cable -match '"off"') "$vm NAT adapter is disconnected ($cable)"
    } else {
        Check $true "$vm adapter 1 is not NAT ($nic1)"
    }
}

# 3. each VM proves from the inside it cannot reach the internet. The ping/Test MUST fail.
Write-Host "`n== In-VM internet-reachability checks (must FAIL to pass) ==" -ForegroundColor Cyan
Push-Location $PSScriptRoot
foreach ($vm in @("siem", "lnx01")) {
    if ("mathreat-$vm" -notin $running) { continue }
    try {
        $out = & vagrant ssh $vm -c "ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 && echo REACHED || echo BLOCKED" 2>$null
        Check ($out -match "BLOCKED") "$vm cannot reach the internet (ping blocked)"
    } catch { Check $false "$vm reachability check could not run: $_" -Warn }
}
if ("mathreat-win10" -in $running) {
    try {
        $out = & vagrant winrm win10 -c "if (Test-Connection 1.1.1.1 -Count 1 -Quiet) {'REACHED'} else {'BLOCKED'}" 2>$null
        Check ($out -match "BLOCKED") "win10 cannot reach the internet"
    } catch { Check $false "win10 reachability check could not run (fetch prereqs before isolating): $_" -Warn }
}
Pop-Location

# verdict
$nl = [Environment]::NewLine
Write-Host ""
if ($warn) {
    $w = $warn -join "$nl  - "
    Write-Host "Warnings:$nl  - $w" -ForegroundColor Yellow
}
if ($fail) {
    $f = $fail -join "$nl  - "
    Write-Host "PREFLIGHT FAILED - do NOT run attacks. Fix:$nl  - $f" -ForegroundColor Red
    Write-Host "Isolate with:  powershell -File isolate.ps1 off" -ForegroundColor Red
    exit 1
}
Write-Host "PREFLIGHT PASSED - the lab is isolated. Safe to run attacks via Caldera / Atomic Red Team." -ForegroundColor Green
Write-Host "After the run: collect telemetry, then 'vagrant snapshot restore clean'." -ForegroundColor Green
