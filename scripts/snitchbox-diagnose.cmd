@echo off
rem SnitchBox-Diagnose: liest nur (Windows-Version, Prozessor, Sicherheitsfunktionen, Protokolle zu WinDivert) und aendert nichts.
rem Ergebnis: snitchbox-diagnose.txt auf dem Desktop (wird danach im Editor geoeffnet).
setlocal
if not "%SNB_NOELEVATE%"=="1" (
  fltmc >nul 2>&1
  if errorlevel 1 (
    echo Fordere Administratorrechte an ...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
  )
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "$f = '%~f0'; $t = [IO.File]::ReadAllText($f, [Text.Encoding]::UTF8); $m = '::' + 'PS-START'; Invoke-Expression $t.Substring($t.IndexOf($m) + $m.Length)"
echo.
pause
exit /b
::PS-START
$ErrorActionPreference = 'SilentlyContinue'
$out = Join-Path ([Environment]::GetFolderPath('Desktop')) 'snitchbox-diagnose.txt'
$lines = & {
  "SnitchBox-Diagnose vom $(Get-Date -Format 'dd.MM.yyyy HH:mm:ss')"
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
  "Mit Administratorrechten: $admin"
  ''
  $os = Get-CimInstance Win32_OperatingSystem
  $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
  "Windows: $($os.Caption) $($os.Version) (Build $($os.BuildNumber)), $($os.OSArchitecture)"
  $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
  "Update-Stand: $($os.BuildNumber).$ubr"
  "Prozessor: $($cpu.Name) - Architektur $($cpu.Architecture) (9 = x64, 12 = ARM64)"
  "Prozessor laut Windows: $env:PROCESSOR_ARCHITECTURE $env:PROCESSOR_ARCHITEW6432"
  "Hersteller/Modell: $((Get-CimInstance Win32_ComputerSystem).Manufacturer) / $((Get-CimInstance Win32_ComputerSystem).Model)"
  ''
  $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
  "Virtualisierungsbasierte Sicherheit: $($dg.VirtualizationBasedSecurityStatus) (0 = aus, 1 = eingeschaltet, 2 = laeuft)"
  "Speicherintegritaet (HVCI) laeuft: $(@($dg.SecurityServicesRunning) -contains 2)"
  "Smart App Control: $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy').VerifiedAndReputablePolicyState) (0 = aus, 1 = an, 2 = Testphase)"
  $bl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config').VulnerableDriverBlocklistEnable
  "Sperrliste anfaelliger Treiber: $(if ($null -eq $bl) { 'Standard (an)' } else { $bl }) (0 = aus)"
  "Secure Boot: $(try { Confirm-SecureBootUEFI -ErrorAction Stop } catch { 'unbekannt' })"
  "Testsignatur-Modus: $(if ((bcdedit /enum '{current}' 2>$null) -match 'testsigning\s+Yes') { 'an' } else { 'aus' })"
  ''
  '--- Dienst WinDivert:'
  (sc.exe qc WinDivert 2>&1 | Out-String).Trim()
  (sc.exe query WinDivert 2>&1 | Out-String).Trim()
  ''
  '--- SnitchBox-Dateien:'
  foreach ($p in 'C:\Program Files\SnitchBox\SnitchBox.exe', 'C:\Program Files\SnitchBox\SnitchBoxStart.exe') {
    $i = Get-Item $p
    if ($i) { "$p  $($i.VersionInfo.ProductVersion)  $($i.Length) Bytes" } else { "$p fehlt" }
  }
  Get-ChildItem "$env:TEMP", 'C:\Windows\Temp', 'C:\ProgramData\SnitchBox' -Recurse -Filter 'WinDivert64.sys' -Depth 3 | Select-Object -First 3 | ForEach-Object {
    $s = Get-AuthenticodeSignature $_.FullName
    "$($_.FullName)  SHA256 $((Get-FileHash $_.FullName).Hash.Substring(0, 16))...  Signatur: $($s.Status)"
  }
  ''
  '--- Code-Integritaet (Eintraege zu WinDivert):'
  $ci = Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -MaxEvents 2000
  if (-not $ci) { '(Protokoll nicht lesbar oder leer)' }
  $ci | Where-Object { $_.Message -match 'WinDivert' } | Select-Object -First 8 | ForEach-Object { "$($_.TimeCreated) Ereignis $($_.Id): $($_.Message -replace '\s+', ' ')" }
  ''
  '--- Code-Integritaet (letzte Warnungen/Fehler, beliebige Dateien):'
  $ci | Where-Object { $_.Level -in 2, 3 } | Select-Object -First 8 | ForEach-Object { "$($_.TimeCreated) Ereignis $($_.Id): $(($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(400, ($_.Message -replace '\s+', ' ').Length)))" }
  ''
  '--- System-Protokoll (Eintraege zu WinDivert):'
  Get-WinEvent -LogName System -MaxEvents 3000 | Where-Object { $_.Message -match 'WinDivert' } | Select-Object -First 6 | ForEach-Object { "$($_.TimeCreated) Ereignis $($_.Id): $($_.Message -replace '\s+', ' ')" }
  ''
  '--- SnitchBox-Protokoll (letzte Zeilen):'
  Get-Content 'C:\ProgramData\SnitchBox\log.txt' -Tail 15 -Encoding UTF8
}
$lines | Out-File $out -Encoding UTF8
$lines | ForEach-Object { $_ }
''
"Gespeichert: $out"
Start-Process notepad.exe $out
