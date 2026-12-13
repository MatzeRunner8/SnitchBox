# Baut den WinDivert-2.2.2-Treiber (WinDivert64.sys) für Windows auf ARM64 aus dem offenen Quelltext (LGPL-3.0 / GPL-2.0).
# Werkzeuge portabel unter C:\Tools\WDK-ARM64: WDK 10.0.26100 (NuGet Microsoft.Windows.WDK.ARM64), MSVC 14.50 Host x64 → ARM64
# (aus dem VS-2026-Kanal). Rc/mc/signtool aus dem installierten Windows SDK 10.0.26100.
# Der Treiber ist NICHT von Microsoft signiert, sondern mit einem eigenen Testzertifikat: Er lädt nur in einem Windows mit
# Testsignatur-Modus (Secure Boot aus, „bcdedit /set testsigning on“). Für öffentliche Releases nicht geeignet.
#
# Aufruf: powershell -File scripts\build-windivert-arm64.ps1 [-Source <WinDivert-Quelle>] [-Out <Ausgabeordner>]
param(
    [string]$Source = (Join-Path $PSScriptRoot '..\..\WinDivert-src'),
    [string]$Out = (Join-Path $PSScriptRoot '..\third_party\windivert-arm64'),
    [string]$Tools = 'C:\Tools\WDK-ARM64'
)
$ErrorActionPreference = 'Stop'
$Source = (Resolve-Path $Source).Path
$sys = Join-Path $Source 'sys'
$wdk = Join-Path $Tools 'wdk\c'
$ver = '10.0.26100.0'
$msvc = Get-ChildItem (Join-Path $Tools 'msvc\VC\Tools\MSVC') -Directory | Sort-Object Name | Select-Object -Last 1 -ExpandProperty FullName
$kits = 'C:\Program Files (x86)\Windows Kits\10'
$sdkBin = Join-Path $kits "bin\$ver\x64"
$cl = Join-Path $msvc 'bin\Hostx64\arm64\cl.exe'
$link = Join-Path $msvc 'bin\Hostx64\arm64\link.exe'
foreach ($f in $cl, $link, (Join-Path $sdkBin 'mc.exe'), (Join-Path $sdkBin 'rc.exe'), (Join-Path $wdk "Include\$ver\km\ntddk.h")) {
    if (-not (Test-Path $f)) { throw "fehlt: $f" }
}
# Der Cross-Compiler lädt seine Hilfs-DLLs aus Hostx64\x64; keine Telemetrie.
$env:PATH = (Join-Path $msvc 'bin\Hostx64\x64') + ';' + (Join-Path $msvc 'bin\Hostx64\arm64') + ';' + $sdkBin + ';' + $env:PATH
$env:VSCMD_SKIP_SENDTELEMETRY = '1'

$obj = Join-Path $Out 'obj'
New-Item -ItemType Directory -Force $obj | Out-Null
$kmdf = '1.15' # Windows 10 (1507) und neuer – ARM64-Windows hat mindestens 1.19
$inc = @(
    $obj, $sys, (Join-Path $Source 'include'), (Join-Path $Source 'dll'),
    (Join-Path $wdk "Include\$ver\km\crt"), (Join-Path $wdk "Include\$ver\km"), (Join-Path $wdk "Include\$ver\shared"),
    (Join-Path $kits "Include\$ver\shared"), # specstrings.h u. a. fehlen im WDK-Paket, sie gehören zum SDK
    (Join-Path $wdk "Include\wdf\kmdf\$kmdf"), (Join-Path $msvc 'include')
)
$incArgs = $inc | ForEach-Object { "/I`"$_`"" }

function Run([string]$exe, [string[]]$a) {
    & $exe @a
    if ($LASTEXITCODE -ne 0) { throw "$([IO.Path]::GetFileName($exe)) Fehler $LASTEXITCODE" }
}

# 0. Einzige Quelltext-Anpassung: WinDivertMul64 nutzt __emulu, das es nur auf x86/x64 gibt. Das Ergebnis (untere 64 Bit von a*b)
#    ist dasselbe wie eine einfache 64-Bit-Multiplikation – auf ARM64 also die nehmen. Die angepasste Kopie liegt im Zwischenordner,
#    der im Suchpfad vor dll\ steht; der WinDivert-Quelltext selbst bleibt unverändert.
$shared = Get-Content (Join-Path $Source 'dll\windivert_shared.c') -Raw
$old = '#if defined(WIN32) && defined(_MSC_VER)' + "`n" + '#pragma intrinsic(__emulu)'
if (-not $shared.Replace("`r`n", "`n").Contains($old)) { throw 'windivert_shared.c: erwartete Stelle für __emulu nicht gefunden' }
$shared = $shared.Replace("`r`n", "`n").Replace($old, '#if defined(WIN32) && defined(_MSC_VER) && (defined(_M_IX86) || defined(_M_X64))' + "`n" + '#pragma intrinsic(__emulu)')
[IO.File]::WriteAllText((Join-Path $obj 'windivert_shared.c'), $shared)

# 1. Meldungstexte (Ereignisprotokoll) → windivert_log.h/.rc/.bin
Run (Join-Path $sdkBin 'mc.exe') @('-h', $obj, '-r', $obj, (Join-Path $sys 'windivert_log.mc'))

# 2. Versionsressource
$rcInc = @($obj, $sys, (Join-Path $kits "Include\$ver\um"), (Join-Path $kits "Include\$ver\shared")) | ForEach-Object { "/I`"$_`"" }
Run (Join-Path $sdkBin 'rc.exe') (@('/nologo', '/D_ARM64_', '/DARM64', '/D_WIN64', '/fo', (Join-Path $obj 'windivert.res')) + $rcInc + @((Join-Path $sys 'windivert.rc')))

# 3. Übersetzen (Schalter wie die WDK-Vorlage für KMDF-Treiber auf ARM64)
$defs = @('_ARM64_', 'ARM64', '_WIN64', '_USE_DECLSPECS_FOR_SAL=1', 'DEPRECATE_DDK_FUNCTIONS=1', 'MSC_NOOPT',
          '_WIN32_WINNT=0x0A00', 'WINVER=0x0A00', 'WINNT=1', 'NTDDI_VERSION=0x0A000000', 'POOL_NX_OPTIN=1',
          'KMDF_VERSION_MAJOR=1', "KMDF_VERSION_MINOR=$($kmdf.Split('.')[1])",
          # NDIS 6.0 gibt es auf ARM64 nicht (ndis.h: „6.40 is a good choice“); WinDivert nutzt nur NET_BUFFER_LIST-Funktionen.
          'NDIS640', 'NDIS_SUPPORT_NDIS640', 'UNICODE', '_UNICODE', 'NT', 'BINARY_COMPATIBLE=0') | ForEach-Object { "/D$_" }
#    Quelldatei relativ übergeben: __FILE__ (in Protokollmeldungen des Treibers) enthält sonst den lokalen Pfad mit Benutzernamen.
Push-Location $Source
try {
    Run $cl (@('/nologo', '/c', '/kernel', '/O2', '/Oy-', '/GF', '/Gy', '/GS', '/guard:cf', '/Zp8', '/Zc:wchar_t-', '/Zc:forScope', '/Zc:inline',
              '/GR-', '/W3', '/Zi', '/X', "/Fo$obj\", "/Fd$obj\windivert.pdb") + $defs + $incArgs + @('sys\windivert.c'))
} finally { Pop-Location }

# 4. Binden
$km = Join-Path $wdk "Lib\$ver\km\ARM64"
$wdfLib = Join-Path $wdk "Lib\wdf\kmdf\ARM64\$kmdf"
$um = Join-Path $kits "Lib\$ver\um\arm64"
$sysOut = Join-Path $Out 'WinDivert64.sys'
Run $link @('/nologo', '/DRIVER', '/SUBSYSTEM:NATIVE,10.00', '/ENTRY:FxDriverEntry', '/NODEFAULTLIB', '/MACHINE:ARM64', '/RELEASE',
            '/OPT:REF', '/OPT:ICF', '/guard:cf', '/DEBUG', '/MERGE:_TEXT=.text;_PAGE=PAGE', '/SECTION:INIT,d', '/IGNORE:4198',
            # Nur der Dateiname der PDB kommt in die .sys, kein lokaler Pfad (sonst stünde der Benutzername in der veröffentlichten Datei).
            "/OUT:$sysOut", "/PDB:$Out\WinDivert64.pdb", '/PDBALTPATH:%_PDB%',
            (Join-Path $obj 'windivert.obj'), (Join-Path $obj 'windivert.res'),
            # libcntpr.lib: Laufzeithelfer des Kerns für ARM64 (__security_push/pop_cookie, _InterlockedIncrement …)
            (Join-Path $km 'BufferOverflowFastFailK.lib'), (Join-Path $km 'libcntpr.lib'), (Join-Path $km 'ntoskrnl.lib'), (Join-Path $km 'hal.lib'),
            (Join-Path $km 'wmilib.lib'), (Join-Path $km 'wdmsec.lib'), (Join-Path $km 'ndis.lib'), (Join-Path $km 'fwpkclnt.lib'),
            (Join-Path $wdfLib 'WdfLdr.lib'), (Join-Path $wdfLib 'WdfDriverEntry.lib'), (Join-Path $um 'uuid.lib'))

# 5. Testsignatur: eigenes Code-Signing-Zertifikat im Zertifikatspeicher des Benutzers (privater Schlüssel nicht exportierbar).
#    Im Testsignatur-Modus lädt Windows Kerneltreiber mit beliebiger Signatur; der öffentliche Teil liegt als .cer daneben.
$subject = 'CN=SnitchBox ARM64 Test Driver (justbox)'
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
    Sort-Object NotAfter | Select-Object -Last 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation Cert:\CurrentUser\My `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(5)
    Write-Host "Neues Testzertifikat: $($cert.Thumbprint)"
}
Export-Certificate -Cert $cert -FilePath (Join-Path $Out 'SnitchBox-ARM64-Test.cer') -Type CERT | Out-Null
Run (Join-Path $sdkBin 'signtool.exe') @('sign', '/q', '/fd', 'SHA256', '/s', 'My', '/sha1', $cert.Thumbprint, $sysOut)
Write-Host "Gebaut und testsigniert: $sysOut"
Write-Host ("SHA256: " + (Get-FileHash $sysOut -Algorithm SHA256).Hash)
