# SnitchBox for Windows

**English** · [Deutsch](README.de.md)

An application firewall for Windows 11 x64 in the spirit of Little Snitch (macOS) – WPF/.NET 10, no installation required.
It shows which program wants to connect where, holds the connection and lets you allow or deny it.

![SnitchBox Network Monitor: connections per program with state, remote, port and data volume](docs/screenshots/en/network-monitor.png)

**Download:** see [Releases](../../releases) – `SnitchBox-Setup.exe` (installer, sets up the .NET Desktop Runtime 10 if needed)
or `SnitchBox.exe` (single file, requires the .NET Desktop Runtime 10). Both need administrator rights and are not signed
(Windows SmartScreen: “More info” → “Run anyway”).

<a href="https://ko-fi.com/C5H12AP4UV"><img src="src/SnitchBox/kofi.png" alt="Buy me a coffee (Ko-fi)" width="200"></a>

## Screenshots

<table>
  <tr>
    <td align="center" width="38%"><img src="docs/screenshots/en/alert.png" alt="Alert window: Microsoft Edge wants to connect – signature checked by Windows, scope and lifetime of the decision"><br><sub>Alert for every new connection, with the program’s signature checked by Windows</sub></td>
    <td align="center"><img src="docs/screenshots/en/world-map.png" alt="Network Monitor with the live world map: remotes per country, transferring connections drawn bold"><br><sub>Live world map of all remotes per country</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/en/rules.png" alt="Rule list grouped by type: browsers and Windows programs, denied rules in red"><br><sub>Rules grouped by type – denied ones in red</sub></td>
    <td align="center"><img src="docs/screenshots/en/trace-route.png" alt="Where does Microsoft Edge send to? All destinations with country, hops and data volume, routes on the world map"><br><sub>“Where does this program send to?” – all destinations traced at once</sub></td>
  </tr>
</table>

<sub>Taken in a test VM (Windows 11, Build 46).</sub>

## Features

- Alert window for every new connection: program (with its digital signature checked by Windows: valid, invalid or unsigned), host name, port; lifetime (Once … Forever) and scope (any connection, port, domain, host)
- Modes: Alert Mode, Silent Mode “allow all” / “deny all”, “Block Internet” (every connection to the internet is denied – even by allow rules –, the local network keeps working; existing internet connections are cut); network filter on/off (with a warning before turning it off or quitting)
- Windows services in svchost.exe shown and ruled individually (e.g. deny telemetry “DiagTrack”, keep Windows Update)
- “Block Windows telemetry” with one switch (blocklists page): denies the DiagTrack service as well as CompatTelRunner, DeviceCensus and
  wsqmcons, optionally also error reports (WerSvc service, WerFault, wermgr) – by program and service instead of host name, so new
  addresses are covered too. The rules appear in the rule list and can be switched off one by one; Windows Update and virus protection stay allowed
- Rule list and Network Monitor grouped by type with headings – AI, browsers, office and creative, development, VPN and security, communication, music and media, games, drivers and hardware, Windows, other programs; nothing is hidden, and grouping can be switched off in the settings
- Windows programs with understandable names and icons: “Windows service host” instead of svchost.exe, “Start menu”, “Windows Search”, “Telemetry: compatibility” (CompatTelRunner.exe), “Tips and suggestions” and many more; programs without an icon of their own get one by type (system, shell, search, settings, security, telemetry, tips/ads, installation, command line)
- Known apps at a glance: Claude, Claude Code, ChatGPT, Google Chrome, Brave, Firefox, Microsoft Edge, Visual Studio Code, Visual Studio, NordVPN, Microsoft Office (with OneDrive, the new Outlook and Teams), Adobe Creative Cloud, Adobe Acrobat, Git, GitHub CLI, GitHub Desktop, NVIDIA (driver, DLSS updater, NVIDIA App), Steam with its games, Discord, Spotify, Apple Music and iTunes are shown with their name and icon (Git and GitHub CLI also as portable copies anywhere, Steam games in every library by game name) – including their updaters (“Google Updater” instead of “updater.exe”) and helper programs, marked with a small badge
- Per-program rules: allow/deny, outgoing/incoming, hosts, domains, address ranges, local network, system DNS servers, ports, TCP/UDP, priority, lifetime, profiles
- Profiles switch automatically per network (e.g. “Home” on your router, “On the go” everywhere else); a profile chosen by hand lasts until the next network change
- Denying takes effect immediately: established connections that a rule change newly denies are cut (IPv4 and IPv6)
- Network Monitor: every connection attempt per program and remote, data volume and current rate per program, data volume per remote (rate in a tooltip), total data rate, create a rule straight from a row
- Network Monitor history across restarts (default 30 days, adjustable or off), data volume per day as a bar chart, a search field
  (program, remote, address, port, country, state) and a live world map of all remotes per country
- “Where does this program send to?”: select a program in the Network Monitor and trace all its destinations at once – a list with
  country, hops, time and data volume, and all routes together on the world map (the selected destination highlighted)
- Trace route to any remote (like tracert, but in about 2 seconds): every hop with address, router name and three response times; optionally on a world map with the countries of the routers – the country table (DB-IP, about 9 MB) is downloaded only when you turn the map on; countries are looked up on your PC, no address is sent to any service for that
- Subscribe to blocklists (.lsrules, hosts files, domain lists) with daily updates; import/export of .lsrules. Per list the date given by
  its publisher (older than a year: warning) and the blocked connection attempts; in the Network Monitor a badge of its own, “List”.
  Detects trackers behind DNS aliases (CNAME) and warns when a list blocks Windows Update or virus protection
- Tray icon; starts at sign-in via Task Scheduler (no UAC prompt)
- While nothing is being filtered (network filter off or driver not running), the tray and the taskbar show a red shield with a white cross
- User interface in 12 languages

How it works: the WinDivert 2.2.2 driver (third_party/windivert, unmodified from the official release, LGPLv3) routes TCP connection setup
and UDP through the program. Decisions are made by the platform-independent core (src/SnitchBox.Core).
The filter only works while SnitchBox is running; when the program exits, traffic flows unfiltered.

## Building and placement

- Windows: `powershell -ExecutionPolicy Bypass -File build-windows.ps1` · Mac: `./build-windows.sh` (also redraws the icon).
  Both increment BUILD_NUMBER and run the core tests first (`dotnet run --project tests/SnitchBox.Tests`), on Windows also those of the user
  interface (`dotnet run --project tests/SnitchBox.UiTests`: real windows on a hidden desktop, without the driver and with their own data folder).
- `dist/SnitchBox.exe` – a single file, requires the “.NET Desktop Runtime” 10 or later (if it is missing, Windows offers the download). Recommended.
  Together with `dist/SnitchBoxStart.exe`, the native starter (built with the C++ compiler of Visual Studio, workload “Desktop development with C++”).
- `dist/SnitchBox-Standalone/` – runs without a .NET installation; the WPF libraries sit next to the .exe.
- `dist/SnitchBox-Setup.exe` – small installer (about 1 MB, built by build-windows.ps1 only) for other PCs, see below.

## Installer for other PCs

`SnitchBox-Setup.exe` runs on any Windows 10/11 x64 without preparation (.NET Framework 4.x is built in) and asks for
administrator rights. It
- installs SnitchBox to `C:\Program Files\SnitchBox` (writable by administrators only),
- downloads the .NET Desktop Runtime 10 from Microsoft if needed (`aka.ms/dotnet/10.0/…`, latest patch) and installs it silently – only if
  the file carries a valid Microsoft signature; without internet access it offers the download page,
- optionally creates shortcuts in the Start menu and on the desktop, sets up autostart and starts SnitchBox,
- for an update, downloads and writes everything new while SnitchBox keeps filtering, then closes it only for the swap and starts it again; if a
  step fails, the previous state applies again, and the message says whether SnitchBox is running,
- registers itself under “Apps”; from there (or with the “Uninstall” button) SnitchBox is removed again, optionally including its rules.

Unattended (e.g. software distribution): `SnitchBox-Setup.exe /quiet` installs with a Start menu shortcut and autostart,
`SnitchBox-Setup.exe /uninstall /quiet` removes SnitchBox (rules are kept); log in `%TEMP%\SnitchBox-Setup.log`, exit code 0 = success.
If the installer runs as SYSTEM, autostart applies to every administrator account.
The installer is not signed: when downloaded from the internet, Windows SmartScreen warns on first start (“More info” → “Run anyway”).
- Neither version extracts anything to %TEMP% on startup. (Up to Build 12 the standalone version did; anything under `%TEMP%\.net\SnitchBox` can be deleted.)
- Location: preferably `C:\Program Files\SnitchBox`. SnitchBox runs with administrator rights; if the .exe sits in a folder that
  ordinary programs can write to as well (e.g. Documents, Downloads, `C:\Tools`), they could replace it. SnitchBox warns about this when
  setting up autostart, once per build at startup (if an existing autostart launches such a file) and in the settings.
  After moving it, turn autostart off and on again so that it starts the new file.

## Languages, start parameters and data

Languages: German, English, French, Spanish, Italian, Portuguese (Brazil), Polish, Turkish, Russian, Japanese,
Chinese (Simplified), Korean – the default is the Windows display language, changeable under Settings → Language (takes effect immediately).
German and English live in the code (`Loc.T`/`Loc.F`), the others in `src/SnitchBox.Core/Lang/<code>.json` (English text → translation).
New or changed texts: `python scripts/extract_strings.py` regenerates the template `Lang/_source.json` and lists missing translations;
the build scripts abort as long as any language is incomplete.

Start parameters: `--appearance light|dark`, `--lang de|en|fr|es|it|pt|pl|tr|ru|ja|zh|ko`, `--tray`, `--demo` (made-up connections without the driver, data kept separately in `%ProgramData%\SnitchBox\demo`).
Data and log: `%ProgramData%\SnitchBox\` (config.json, log.txt, blocklists\, driver\). The folder is writable by administrators only;
SnitchBox makes sure of this at every start: foreign entries (created by other programs) are moved aside as `%ProgramData%\SnitchBox.unsicher-…`,
links are removed. If the folder cannot be secured (e.g. because another program keeps files in it open),
SnitchBox does not start and names the affected entry.
Going back to Build 12: Build 13 converts the factory rules into a form Build 12 cannot read; the previous state is kept in `config.json.vor-werksregeln-2`.
Going back to Build 51 or older: these do not know exceptions that another rule steps back behind (see below). Both rules count the same there, so
usually the denial applies again – also after updating once more, until you save the exception again.

## Behavior worth knowing

- If the program behind a connection cannot be determined, the answer in the alert window applies to that attempt only: a rule without a program would apply to all programs.
- Factory rules: every program may send DNS only to the system’s DNS servers (from the network settings), DHCP only into the local network.
  The rule for the Windows kernel (“System”) applies only to the kernel itself, not to files that happen to be called System.
  All Windows services run as svchost.exe and are allowed together by one factory rule.
  Windows Update and Virus & threat protection (Microsoft Defender) each have a factory rule of their own; SnitchBox recognizes their
  programs (e.g. SIHClient.exe, MpCmdRun.exe) only at their protected Windows location and shows the component’s name in rules,
  Network Monitor and alert window.
- Local DNS resolver (127.0.0.1, ::1 or one of your own addresses is set as DNS server, e.g. dnscrypt-proxy, AdGuard):
  SnitchBox asks once about its outgoing queries (the factory rule then does not open port 53 to every server).
- Blocklists also block programs that are allowed “any connection”. Only allow rules with high priority
  or for exactly this host, domain or address take precedence; the reason in the Network Monitor then names the overridden list
  (“… – overrides blocklist …”).
- Your own rule for exactly the same connections takes precedence over that of a rule package (“Block Windows telemetry”) as long as it applies; if
  it expires or you switch it off, the package applies again. In the same way, “allow for ten minutes” suspends your own permanent denial only for
  that time. If you later make such an exception narrower or wider, it applies wherever it matches, and the older rule everywhere else. When a timed
  rule ends, SnitchBox closes existing TCP connections that are denied from then on.
- Entries from hosts files (and “denied-remote-hosts” in .lsrules) block exactly that host name, domains (domain lists, `||domain^`,
  “denied-remote-domains”) also all subdomains – as in Little Snitch. If a tracker disguises itself as a subdomain of the site (DNS alias,
  CNAME to a listed domain), the list blocks it as well (“… – via alias …”); your own rules ignore aliases.
- One address, several names (CDNs such as Google serve www.google.com and www.gstatic.com from the same addresses): which name
  a connection is meant for cannot be seen when it is set up. A rule that denies by host or domain then stays inactive if an allow
  rule of at least the same rank (priority, program, service) explicitly names another name of that address – otherwise “deny
  gstatic.com” would also block the explicitly allowed google.com. Allow rules for “any connection” or for addresses do not lift a
  deny by name; deny rules with high priority still apply. If a rule applies through a name other than the one shown, the reason
  names it (“… – same address as www.gstatic.com”).
- Host names come only from DNS answers to allowed, observed queries – and, without a local resolver, only from the system’s
  DNS servers – so that no program can give an address a false name. With encrypted DNS (DoH) the IP address is shown.

## VPN

- Rules and blocklists apply the same with and without a VPN: SnitchBox sees the programs’ connections with their real destination.
  NordLynx/WireGuard and OpenVPN DCO build the encrypted tunnel to the VPN server in the Windows kernel (“System”, allowed by the
  factory rule); VPN apps with a tunnel process of their own are asked about in the alert on the first connection.
- The data rate in the header does not count VPN adapters – their traffic runs through the real adapter a second time, encrypted.
- “Block Internet” also blocks the VPN tunnel, because the VPN server is on the Internet. If a VPN is connected, SnitchBox asks first.
  Some VPN apps then block the local network as well (for example NordVPN with Kill Switch or “Invisibility on LAN”). Networks of VPN
  and tunnel adapters never count as the local network.

## Limitations

- Windows for ARM is not supported – e.g. UTM, Parallels or VMware Fusion on a Mac with Apple silicon, or Snapdragon PCs: the
  network driver (WinDivert) exists only for x64, and Windows for ARM does not load x64 drivers. SnitchBox says so at start.
- Not filtered: ICMP, traffic on the local machine (loopback), incoming UDP, and incoming connections to ports no program
  listens on (port scans, forwarding to virtual machines) – the Windows Firewall decides about those.
- SnitchBox determines the program behind a connection via the local port (socket events, Windows port tables). Against
  malware that already runs as the same user and deliberately re-binds ports, this is not complete protection. If two programs share a
  UDP port (such as 5353) and talk to the same remote, they cannot be told apart.
- SnitchBox checks and counts every packet. That slows down very fast networks: in a test VM about 1.5 Gbit/s went through with it.
- SnitchBox runs with administrator rights, but in the user’s environment. Some environment variables make the .NET runtime load
  foreign code (profilers `CORECLR_*`/`COR_*`, `DOTNET_DiagnosticPorts`, `DOTNET_ADDITIONAL_DEPS` …), and any program may set them.
  That is why Start menu, desktop shortcut and autostart start `SnitchBoxStart.exe`, a small native starter without .NET that removes all
  `CORECLR_*`, `COR_*`, `COMPlus_*`, `DOTNET_*` and `COREHOST_*` variables and then starts `SnitchBox.exe`. Started directly with such variables,
  SnitchBox warns. Keep both files together.

Details on the original, the technology and the changes per build: [docs/RE-NOTES.md](docs/RE-NOTES.md).

## License

Own code: MIT License (see [LICENSE](LICENSE)). WinDivert 2.2.2 in `third_party/windivert` keeps its own license
(LGPLv3 or GPLv2, see [third_party/windivert/LICENSE](third_party/windivert/LICENSE)).
World map: made with Natural Earth – free vector and raster map data @ naturalearthdata.com (public domain, see
[third_party/naturalearth](third_party/naturalearth/README.md)). Countries of IP addresses (only after download in the trace window):
[IP Geolocation by DB-IP](https://db-ip.com), “IP to Country Lite”, licensed under CC BY 4.0.
Little Snitch is a trademark of Objective Development Software GmbH. SnitchBox is an independent project; only the user interface
concept and the open `.lsrules` format were adopted, no code and no graphics.
