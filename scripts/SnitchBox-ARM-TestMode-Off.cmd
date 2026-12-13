@echo off
rem SnitchBox ARM64 test build: %~n0 - elevates itself (UAC) and runs the PowerShell part below.
setlocal
fltmc >nul 2>&1
if errorlevel 1 (
  echo Requesting administrator rights / Fordere Administratorrechte an ...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "$f = '%~f0'; $t = [IO.File]::ReadAllText($f, [Text.Encoding]::UTF8); $m = '::' + 'PS-START'; Invoke-Expression $t.Substring($t.IndexOf($m) + $m.Length)"
echo.
pause
exit /b
::PS-START
$de = (Get-UICulture).TwoLetterISOLanguageName -eq 'de'
function T([string]$d, [string]$e) { if ($de) { $d } else { $e } }
bcdedit /set testsigning off | Out-Host
$bde = (manage-bde -status C: 2>$null | Out-String)
if ($bde -match 'Der Schutz ist deaktiviert|Protection Off') {
    manage-bde -protectors -enable C: | Out-Host
    Write-Host (T 'BitLocker/Geräteverschlüsselung für C: wieder eingeschaltet.' 'BitLocker/device encryption for C: turned back on.')
}
Write-Host ''
Write-Host (T 'Testsignatur-Modus aus. Nach dem Neustart lädt der ARM64-Treiber nicht mehr (SnitchBox filtert dann nicht).' `
              'Test signing mode off. After restarting, the ARM64 driver no longer loads (SnitchBox does not filter then).') -ForegroundColor Green
Write-Host (T 'Secure Boot wieder einschalten: beim Start Esc > Device Manager > Secure Boot Configuration > „Attempt Secure Boot“ an > F10.' `
              'Turn Secure Boot back on: Esc at startup > Device Manager > Secure Boot Configuration > "Attempt Secure Boot" on > F10.')
if ((Read-Host (T 'Jetzt neu starten? (j/n)' 'Restart now? (y/n)')) -match '^[jJyY]') { Restart-Computer -Force }
