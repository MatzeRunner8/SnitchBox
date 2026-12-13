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
$sb = try { Confirm-SecureBootUEFI -ErrorAction Stop } catch { $null }
$ts = [bool]((bcdedit /enum '{current}' | Out-String) -match 'testsigning\s+(Yes|Ja)')
$arm = (Get-CimInstance Win32_Processor | Select-Object -First 1).Architecture -eq 12
Write-Host "$(T 'Windows für ARM64' 'Windows for ARM64'):   $arm"
Write-Host "Secure Boot:         $(if ($null -eq $sb) { T 'unbekannt' 'unknown' } elseif ($sb) { T 'AN' 'ON' } else { T 'aus' 'off' })"
Write-Host "$(T 'Testsignatur-Modus' 'Test signing mode'):  $(if ($ts) { T 'AN' 'ON' } else { T 'aus' 'off' })"
Write-Host ''
# Suspend device encryption/BitLocker first - otherwise Windows asks for the recovery key after Secure Boot changes.
$bde = (manage-bde -status C: 2>$null | Out-String)
if ($bde -match 'Der Schutz ist aktiviert|Protection On') {
    manage-bde -protectors -disable C: -RebootCount 0 | Out-Null
    Write-Host (T 'BitLocker/Geräteverschlüsselung für C: ANGEHALTEN (bis zum Zurückstellen mit SnitchBox-ARM-TestMode-Off.cmd).' `
                  'BitLocker/device encryption for C: SUSPENDED (until you revert with SnitchBox-ARM-TestMode-Off.cmd).') -ForegroundColor Yellow
    Write-Host ''
}
if ($ts) {
    Write-Host (T 'Der Testsignatur-Modus ist an. Jetzt SnitchBox-ARM64-Test-Setup.exe ausführen.' 'Test signing mode is on. Now run SnitchBox-ARM64-Test-Setup.exe.') -ForegroundColor Green
}
elseif ($sb -eq $true) {
    Write-Host (T 'Zuerst Secure Boot ausschalten:' 'Turn off Secure Boot first:') -ForegroundColor Yellow
    Write-Host (T '  1. Windows neu starten und im VM-Fenster sofort mehrmals Esc drücken (Firmware-Menü).' '  1. Restart Windows and press Esc repeatedly in the VM window right away (firmware menu).')
    Write-Host (T '  2. Device Manager > Secure Boot Configuration > Haken bei „Attempt Secure Boot“ entfernen.' '  2. Device Manager > Secure Boot Configuration > clear "Attempt Secure Boot".')
    Write-Host (T '  3. F10 (speichern), Esc zurück bis zum Hauptmenü, dann „Reset“ bzw. „Continue“.' '  3. F10 (save), Esc back to the main menu, then "Reset" or "Continue".')
    Write-Host (T '  4. In Windows dieses Skript noch einmal starten.' '  4. Back in Windows, run this script again.')
}
else {
    bcdedit /set testsigning on | Out-Host
    if ($LASTEXITCODE -eq 0) {
        Write-Host ''
        Write-Host (T 'Testsignatur-Modus eingeschaltet. Nach dem Neustart steht unten rechts „Testmodus“; dann SnitchBox-ARM64-Test-Setup.exe ausführen.' `
                      'Test signing mode turned on. After restarting, "Test Mode" shows at the bottom right; then run SnitchBox-ARM64-Test-Setup.exe.') -ForegroundColor Green
        if ((Read-Host (T 'Jetzt neu starten? (j/n)' 'Restart now? (y/n)')) -match '^[jJyY]') { Restart-Computer -Force }
    } else {
        Write-Host (T 'bcdedit hat den Testmodus nicht eingeschaltet (ist Secure Boot wirklich aus?).' 'bcdedit did not turn on test mode (is Secure Boot really off?).') -ForegroundColor Red
    }
}
