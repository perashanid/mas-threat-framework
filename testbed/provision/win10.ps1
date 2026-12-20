# win10: Windows workstation victim. UTC clock, Sysmon, Wazuh agent (Sysmon + Security + System
# channels), Atomic Red Team with test prerequisites fetched NOW, while the VM is still online.
$ErrorActionPreference = "Stop"
$WazuhVersion = if ($env:WAZUH_VERSION) { $env:WAZUH_VERSION } else { "4.12" }
Set-TimeZone -Id "UTC"
Add-Content C:\Windows\System32\drivers\etc\hosts "10.10.0.10 siem`n10.10.0.31 lnx01 mail.lab.local"
w32tm /config /manualpeerlist:"10.10.0.10" /syncfromflags:manual /update | Out-Null

# lab account for the simulated user (lab-only password)
if (-not (Get-LocalUser alice -ErrorAction SilentlyContinue)) {
    New-LocalUser alice -Password (ConvertTo-SecureString "Lab-Alice-2026!" -AsPlainText -Force) -PasswordNeverExpires | Out-Null
    Add-LocalGroupMember -Group Users -Member alice
}
# audit logon events (4624/4625) and service installs (4697)
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Security System Extension" /success:enable | Out-Null

# --- Sysmon with a community configuration
$tmp = "C:\lab-setup"; New-Item -ItemType Directory -Force $tmp | Out-Null
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile "$tmp\Sysmon.zip"
Expand-Archive "$tmp\Sysmon.zip" "$tmp\sysmon" -Force
# sysmon-modular's default config logs FileCreate broadly enough for the mass-file-change rule;
# SwiftOnSecurity's config is quieter but filters most FileCreate events.
Invoke-WebRequest https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml -OutFile "$tmp\sysmonconfig.xml"
& "$tmp\sysmon\Sysmon64.exe" -accepteula -i "$tmp\sysmonconfig.xml"

# --- Wazuh agent
$msi = "$tmp\wazuh-agent.msi"
Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.0-1.msi" -OutFile $msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=10.10.0.10 WAZUH_AGENT_NAME=WIN10"
$conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
if (-not (Select-String -Path $conf -Pattern "Sysmon/Operational" -Quiet)) {
    (Get-Content $conf -Raw) -replace "</ossec_config>\s*$", @"
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
"@ | Set-Content $conf -Encoding UTF8
}
Start-Service WazuhSvc

# --- Atomic Red Team (Red Canary's installer). Defender quarantines the atomics folder by default;
#     exclude ONLY that folder, and only in this isolated lab VM.
Add-MpPreference -ExclusionPath "C:\AtomicRedTeam"
Install-PackageProvider -Name NuGet -Force | Out-Null
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force
Write-Output "Before isolating: fetch prerequisites for the planned tests, e.g."
Write-Output "  Invoke-AtomicTest T1059.001 -GetPrereqs ; Invoke-AtomicTest T1003.001 -GetPrereqs"
