# Plug / unplug the NAT adapter (adapter 1) of every running lab VM.
#   powershell -File isolate.ps1 off     before an attack run: the lab has no route out
#   powershell -File isolate.ps1 on      after the run, to `vagrant ssh` and collect telemetry
#   powershell -File isolate.ps1 status
# While "off", drive the run from the VirtualBox console windows (Caldera UI is reachable from the
# win10 browser at http://10.10.0.10:8888 over the internal network).
param([ValidateSet("on", "off", "status")][string]$state = "status")
$vbox = Join-Path $env:ProgramFiles "Oracle\VirtualBox\VBoxManage.exe"
$vms = & $vbox list runningvms | ForEach-Object { if ($_ -match '^"(mathreat-[^"]+)"') { $Matches[1] } }
if (-not $vms) { Write-Output "no running lab VMs"; exit 0 }
foreach ($vm in $vms) {
    if ($state -ne "status") { & $vbox controlvm $vm setlinkstate1 $state }
    $link = (& $vbox showvminfo $vm --machinereadable | Select-String '^cableconnected1=').ToString()
    Write-Output "$vm  $link"
}
