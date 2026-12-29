# Findings on the original and technical decisions

**English** · [Deutsch](RE-NOTES.de.md)

Model: Little Snitch 6.5 (build 7303), /Applications/Little Snitch.app. Examined with REA (static analysis) and the bundled text files.
No code and no graphics were taken over; adopted are the user interface concept and the open .lsrules format.

## Structure of the original (observed)
- Main app (rules/settings), plus Components/: “Little Snitch Agent.app” (alert window, menu bar),
  “Little Snitch Network Monitor.app”, “Software Update.app”, command line tool `littlesnitch`.
- Filter: system extensions at.obdev.littlesnitch.networkextension and …endpointsecurity; daemon in /Library/Application Support.
- Alert window (Agent, ConnectionAlert.strings): “… wants to connect to %host on %port”, scopes “Any Connection”, “Only port”,
  “Only %host”, “Only %host and %port”, “domain %@”, “Only local network”; incoming and outgoing handled separately.
- Lifetime (RuleLifetimeOption.strings): Once, Until Quit, Until Logout, Until Restart, 1 Minute, 10 Minutes, 2 Hours, 1 Day, 7 Days, 30 Days, Forever.
- Modes: Alert Mode, Silent Mode (allow/deny); profiles; rule groups and blocklists with subscriptions.
- Rule precedence according to the texts: high priority; more specific rules override more general ones (“redundant/overridden”).

## .lsrules (REA search_strings in the main app, evidence ev_abb2d20a…)
Keys present in the app: name, description, rules, action (allow/deny/ask), process, via, direction (incoming/outgoing),
priority, disabled, ports, protocol, remote (any, local-net, multicast, broadcast, bonjour, bpf), remote-hosts, remote-domains,
remote-addresses, notes, lifetime, creationDate/modificationDate, owner, denied-remote-domains/-hosts/-addresses/-notes.
SnitchBox reads and writes: action, process, direction, priority, disabled, ports, protocol, remote* (any, local-net, dns-servers;
multicast/broadcast/bonjour are read as local-net), notes, denied-remote-domains/-hosts.

## Implementation on Windows
- Interception: a WinDivert handle on the network layer with the filter
  `!loopback and ((outbound and ((tcp.Syn and !tcp.Ack) or udp)) or (inbound and ((tcp.Syn and !tcp.Ack) or udp.SrcPort == 53)))`.
  Only these packets pass through the program; established TCP connections stay in the kernel.
- Process per packet: a second handle on the socket layer (sniff only) provides the PID per local port; fallback GetExtendedTcpTable/UdpTable.
- Holding: undecided packets are held back and re-injected after the answer. TCP retransmits the SYN on its own for about 20 s.
- Deny: drop the SYN and deliver an RST+ACK to the program (it fails immediately instead of after a timeout). Incoming: drop silently.
- Data volume: a third handle (sniff only, priority −1, filter `!loopback and (tcp or udp)`) fetches packets in batches via WinDivertRecvEx;
  counted per local port and assigned to the program once per second (TrafficStats in the core). Under overload only numbers go missing.
- Host names: DNS answers (UDP from port 53) are read along, but only from the system’s DNS servers and only when they match an
  observed query; the DNS cache is flushed at startup.
- Fail-safe: errors during evaluation let the packet pass; if the alert window does not open, SnitchBox switches to “allow all”.
- Checked with REA inspect_pe_resources: dist/SnitchBox.exe contains a manifest (RT_MANIFEST, requireAdministrator), an icon group with 9 sizes and version info.
- WinDivert checksums (build-windows.sh verifies them): release zip 63cb4176…3f15, WinDivert.dll c1e060ee…d9a2, WinDivert64.sys 8da08533…ddc2.

## Review and fixes (1.0.1, build 13)
- Unknown process: answers are no longer remembered as a rule (an empty program field would mean “any process”).
- Process per port: the socket event “closed” removes the mapping; otherwise, after a port was reassigned, the old program could decide.
- Waiting connections: each one is recorded per alert (not only those with a held packet); before, connections beyond
  the 64-packet limit hung forever.
- Incoming without a listening program: let through instead of asking, without the 15 ms wait (port scans produced up to 100 alert windows).
- DNS: answers only count if they come from a system DNS server and answer an observed query (server, port, ID).
  Factory rule DNS only to these servers (new remote kind “dns-servers”), DHCP only into the local network; factory rule revision 2
  adapts existing rules at startup.
- Saving: the state is captured under the lock and written outside it, sequentially and never older over newer; blocklist files outside the lock.
- Blocklists also apply against general allow rules (see README).
- Permissions: %ProgramData%\SnitchBox writable by administrators only (foreign entries taken over, links removed); driver files
  compared by SHA-256 with the embedded original; ipconfig/schtasks/notepad called with full path; task XML in the data folder;
  warning for autostart from a world-writable folder; build without extraction to %TEMP%\.net.
- Loopback packets are let through immediately even with the fallback filter (without “!loopback”).
- Second round after an adversarial review (6 perspectives, cross-check per finding, 19 confirmed findings):
  - Data folder: link or foreign owner → move aside and recreate with a finished DACL; delete foreign entries instead of
    taking them over (open handles would otherwise keep their rights); every failure aborts the start; no logging before that (Log.Enabled).
  - Driver files stay open after the hash check until after WinDivertOpen (read sharing only).
  - “System” (Rule.KernelProcess) is never compared as a file name, only literally (PID 4).
  - csproj: StartupHookSupport=false, AppHostDotNetSearch=Global (no hooks, no DOTNET_ROOT from the user environment).
  - DNS: an empty server list keeps the last known state; a local resolver is also recognized under one of the machine’s own addresses,
    the factory rule then allows only it; queries are remembered only after an allowing verdict; under flooding the oldest are evicted;
    an unknown DNS server triggers a throttled re-read; re-read 3 s after an address change; reads run sequentially.
    Blocklists: DnsServers only counts as an exception when the server list is known.
  - Process per port: event time stored (QPC, like the WinDivert timestamp); older than 2 s → cross-check with the port table;
    closed sockets remain as a fallback for 5 s (packets) or 10 s (data volume); for incoming connections only listening TCP ports
    count (listener table, supplemented by LISTEN events; details in round 4 below).
  - Autostart: an existing task is checked (command from schtasks /XML), warning once per build and as a hint in the settings;
    the check works as an allow list (only Administrators, SYSTEM, TrustedInstaller) including DLLs next to the file and parent folders.
  - Demo mode uses %ProgramData%\SnitchBox\demo (hardened) instead of %TEMP%.
  - Before factory rule revision 2, a backup config.json.vor-werksregeln-2 is written; “.defekt” backups get a timestamp.
  - build-windows.ps1 aborts on any error; EditRule discards expired “until quit” rules with an honest notice.
- Third round after the second review (5 perspectives, 11 confirmed findings, all low):
  - Data folder: a file in place of the folder and an unreadable owner count as foreign (moved aside); foreign entries are first
    deleted without taking ownership, otherwise after taking it – if deletion fails, they get a foreign owner again; the error message names the entry.
  - Temporary files (config.json.tmp, blocklists) are deleted and recreated, never overwritten.
  - Process per port: the backlog of socket events is measured; above 100 ms only the port table counts. Outgoing TCP only via the row
    with exactly this remote (address and port), rows without an owner are skipped. Listeners per address family, loopback listeners
    don’t count, re-read after 25 ms for an unknown port.
  - DNS servers additionally from the NRPT (split DNS); re-read for an unknown server at most every 3 s.
  - Autostart: command read from %SystemRoot%\System32\Tasks\SnitchBox (UTF-16) instead of from the schtasks output; warning also when the target file is missing.
  - Deliberately open: runtime variables from the user environment (CORECLR_*, DOTNET_DiagnosticPorts, DOTNET_ADDITIONAL_DEPS) – would need a
    native launcher with a sanitized environment; a flood of allowed DNS queries between query and answer can evict a name.
- Fourth round after a targeted review of the third (3 perspectives, 5 confirmed findings):
  - Listeners: GetExtendedTcpTable with TCP_TABLE_OWNER_PID_LISTENER (3) instead of checking the state field for 2. On Windows build 26300
    (measured on the test machine) the state field of listeners mostly contains 0, 1 or 6, and netstat shows them wrongly too – the check missed
    almost all listeners and would have let incoming connections through without asking.
  - LISTEN events enter only wildcard listeners (0.0.0.0/::) directly, otherwise the table is re-read (WinDivertAddress.LocalAddr*).
  - Foreign entries in the data folder: no longer deleted recursively (swapping in a junction during deletion would have redirected deletions),
    but moved without recursion to %ProgramData%\SnitchBox.unsicher-…; links themselves are deleted; everything via “\\?\” paths,
    names with a trailing dot or space count as foreign; afterwards it is checked that the name is free. Taking ownership is no longer needed.
  - NRPT: DirectAccessDNSServers as well.

## Build 14
- Red shield (ShieldIcon.cs, drawn at runtime: shield shape from make_win_icon.swift, red, white cross) in the tray and as the
  window icon as long as App.Filtering() is false (network filter off or driver not running); the tooltip names the reason.

## Build 15
- Installer installer/Setup.cs → dist/SnitchBox-Setup.exe (~0.95 MB): .NET Framework 4.x, C# 5, compiled with Windows’ own
  csc.exe (runs on any Windows 10/11 without preparation); contains dist/SnitchBox.exe; runtime download via the aka.ms channel link with
  WinVerifyTrust + publisher “Microsoft Corporation”; file and task XML only in the program folder (admin-only); /quiet, /uninstall.
  Components tested without admin rights via reflection; the actual installation needs UAC.

## Build 16
- 12 languages (de, en, fr, es, it, pt-BR, pl, tr, ru, ja, zh-Hans, ko): Loc.T/Loc.F in the code (de/en), other languages in
  src/SnitchBox.Core/Lang/<code>.json (English text → translation, embedded); texts with values use placeholders (Loc.F);
  selection under Settings → Language (Settings.Language, effective immediately) or --lang; the installer uses the same tables
  (only its own texts, DataContractJsonSerializer). scripts/extract_strings.py generates Lang/_source.json and checks completeness,
  placeholders, line breaks and access keys; build scripts and core tests abort on gaps. Translated by AI agents
  (two languages each), not proofread by native speakers.

## Build 17
- Installer window: fluid layout (TableLayoutPanel/AutoSize, Segoe UI 9 pt, wrapping texts, growing buttons) instead of fixed
  coordinates with SystemFonts.MessageBoxFont – at 175 % the subtitle ran out of the window; plus a forced repaint after it
  appears (parts of the window were missing after the UAC prompt). Checked at 100 % and 175 % in de/fr/ru/ja;
  a real installation run was confirmed (installer works, display correct).

## Build 18
- Section buttons (Rules, Network Monitor, Blocklists, Settings) readable in dark mode: the custom NavButton style replaces
  the Fluent style, and without a text color the classic dark system color applied (black on dark gray). Now they use the window’s
  text color (binding to Window.Foreground: white in dark mode, #E4000000 in light mode); the selected section stays white on blue.
  Checked with a render test using the real Styles.xaml in both themes.

## Build 19
- Network Monitor “Allow…”/“Deny…” seemed to have no effect (user report): the rule was created (it was in
  config.json), but the row kept showing the old state until the program connected again – for SystemSettings.exe possibly never.
  Now the engine updates all rows to the current rules after every rule change (Mutate, alert with rule, expired rules, DNS servers)
  (ConnectionLog.Reevaluate). Without a matching rule the state is “No rule” (gray, “the next attempt will ask”)
  instead of “Asking…”; “Asking…” only while an alert window is open (ConnectionRecord.Pending).
- Same scope (Rule.SameScope: process, direction, remote, ports, protocol, profile): when saving in the
  rule editor, the new rule replaces an own rule with the same scope – on a tie “Deny” would win,
  so an “Allow” for a denied connection would have no effect. Factory rules stay.
- After “Allow…”/“Deny…” in the monitor, SnitchBox checks whether the rule takes effect for this connection and otherwise names
  the rule or blocklist that takes precedence.
- Established IPv4 TCP connections that a rule change newly denies are cut (SetTcpEntry with DELETE_TCB,
  FilterService.OnRulesApplied; Engine.RulesApplied provides the rules before and after). The filter only sees connection setup;
  without this, an open browser connection, for example, would keep running. IPv6 TCP cannot be cut this way (no Windows API):
  there the rule takes effect from the next connection setup. UDP is affected immediately (flow cache per rule revision).
  Cutting is not yet tested in a real run (needs admin rights).

## Build 20
- Settings: section “Support SnitchBox” with a Ko-fi button (link ko-fi.com/C5H12AP4UV; the official Ko-fi button image is
  embedded as a WPF resource src/SnitchBox/kofi.png, style ImageButton – the settings load nothing from the network).
  Because SnitchBox always runs as administrator, DesktopShell.cs opens web addresses via the desktop shell
  (ShellWindows → IShellDispatch2.ShellExecute, Raymond Chen’s method), so the browser runs with the user’s normal rights instead of
  elevated; tested: the started process has explorer.exe as its parent.

## Build 21
- Ko-fi button moved next to the language selection (at the bottom of the settings it was only visible after scrolling); the hint
  text is now a tooltip, the separate section is gone.

## Build 22
- Too many rules for the same program (user report, 17 rules for BackgroundDownload.exe): the Visual Studio installer copies itself
  to a new random folder on every start (R:\Temp\obkz3fue.blc\…\BackgroundDownload.exe), so a rule with the full path never matched
  again; each alert (scope “host”) also created a rule of its own.
- Process patterns: `*` in the process field stands for any part of a folder or file name (never for “\”; never matches an unknown
  process). AlertRules.ProcessPattern turns changing folder names into `*`: the first subfolder of a temp folder (%TEMP%,
  %SystemRoot%\Temp, …\AppData\Local\Temp; never a whole drive), version folders (2.1.325, v1.2, app-1.0.3), GUID and hash folders,
  and the version in Store package folders (Claude_*_x64__pzs8sxrjxfjjc). Rules from the alert window and the monitor use it, so
  they keep matching after the next start or update. Folders writable by the user stay just as protected as before (anyone who can
  create such a folder could also have replaced the file at the old location).
- RuleCleanup (Cleanup.cs): rules that differ only in their hosts, domains or addresses are combined into one rule (a new alert
  answer with scope “host” adds the host to the existing rule); a rule is removed when a broader rule with the same action makes it
  superfluous – same or wider process, remote, ports, protocol and profile, at least the same lifetime, and no rule with the opposite
  action ranks between the two (then the decision is identical with or without it); allow rules that exempt a host from blocklists
  are only replaced by rules that do the same. Applied when a rule is created (alert window, rule editor).
- Rules → “Clean Up…”: shows what changes and applies it after confirmation – generalize temp/version paths, remove superfluous
  rules, combine rules of the same kind, remove rules for programs that no longer exist (full paths only, checked outside the engine
  lock). Factory rules stay untouched. Dry run on the test machine’s rules: 90 → 43, BackgroundDownload.exe 17 → 3.

## Build 23
- Windows Update and Virus & threat protection recognizable as rules (user request): their programs outside svchost.exe have
  meaningless names (SIHClient.exe, MoUsoCoreWorker.exe, MpCmdRun.exe …) and were easily denied by accident – the test machine had a
  rule denying SIHClient.exe and one denying MpCmdRun.exe access to definitionupdates.microsoft.com (virus signatures).
- WindowsComponents (Components.cs): recognizes them by file name and location – Windows Update directly in System32/SysWOW64 or below
  UUS, WinSxS, servicing, SoftwareDistribution; Defender below ProgramData\Microsoft\Windows Defender\Platform\ and the Windows Defender
  program folders. Only folders writable by Windows and administrators alone, so no program can pose as Windows Update by its file name
  (subfolders of System32 don’t count, some are writable by everyone).
- Process “@windows-update” / “@defender” in a rule = all programs of the component. Factory rule revision 3 adds “Windows Update” and
  “Virus & threat protection” (allow outgoing, can be switched off); own deny rules for single programs still take precedence
  (same rank, deny wins a tie).
- Display: the rule list shows “Windows Update” / “Virus & threat protection” as the process, or “Windows Update · SIHClient.exe” for
  rules of single programs, with the icon of Settings or Windows Security; the same in the Network Monitor; the alert window names the
  component and says what denying it does.

## Build 24
- Warning before protection ends (user request): turning off the network filter (switch in the main window, tray menu) and
  “Quit (Filter Off)” in the tray menu now ask first – afterwards every connection passes without asking. The default button is “No”,
  so an accidental Enter changes nothing. Quitting only asks while SnitchBox is actually filtering; turning the filter on never asks.
  App.SetFilterEnabled / App.QuitAsked; if cancelled, the switch returns to the actual state.

## Build 25
- Windows services individually: all services in svchost.exe shared one factory rule “allow any”, including telemetry (DiagTrack,
  “Connected User Experiences and Telemetry”). Now the process lookup also determines the service: Native.Services enumerates the
  running Win32 services with their process ID (EnumServicesStatusEx, no admin rights needed), FilterService.ServiceOf maps a svchost
  PID to its service – only if the process hosts exactly one (test machine: 91 of 95 service processes; shared ones such as
  RpcSs + RpcEptMapper can’t be told apart and fall under the svchost rule). User service instances lose their per-logon suffix
  (CDPUserSvc_4396b → CDPUserSvc).
- Connection/ConnectionRecord/ProcessInfo carry the service; Rule.Service restricts a rule to one service (rank between process and
  remote, so “deny DiagTrack” beats the svchost factory rule); the alert window and the monitor buttons fill it in; rule editor field
  “Windows service”; .lsrules export/import keeps it under “snitchbox-service”; Cleanup treats a rule without service as covering
  every service. Newly denied IPv4 TCP connections of a service are cut as well.
- Display: the Network Monitor lists each service as its own row (“Windows service: Connected User Experiences and Telemetry”, data
  volumes stay on the svchost row because traffic is counted per program), the rule list and alert window show the localized
  display name (Native.ServiceDisplayName).
- Note: older builds ignore Rule.Service – going back would turn “deny DiagTrack” into “deny svchost.exe”.

## Build 26
- Real signature check (Signature.cs): the alert window used to only read the publisher from an embedded signature. Now Windows checks
  the signature (WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2) – embedded signatures and, if there is none, catalog signatures
  (CryptCATAdmin…: file hash → catalog → WinVerifyTrust with WTD_CHOICE_CATALOG; SHA256, then SHA1). No network access
  (WTD_REVOCATION_CHECK_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL), results cached per path, size and modification time; runs after the alert
  window has opened. Display: “✓ Google LLC – valid signature” (green, “Windows catalog” for catalog signatures), “⚠ Invalid signature
  – the file was modified or the certificate is not trusted (0x…)” (red), “not signed”.
- Checked on the test machine: svchost.exe/SIHClient.exe (Microsoft Windows Publisher), chrome.exe (Google LLC), devenv.exe (Microsoft
  Corporation), a copy of notepad.exe (catalog, Microsoft Windows), an unsigned exe, and devenv.exe with one changed byte
  (invalid, TRUST_E_BAD_DIGEST); at most 42 ms per file.

## Build 27
- Native starter SnitchBoxStart.exe (launcher\SnitchBoxStart.cpp, C++, static runtime, ~205 KB, manifest requireAdministrator, only
  kernel32/user32): removes all environment variables starting with CORECLR_, COR_, COMPlus_ or DOTNET_ and starts SnitchBox.exe from its
  own folder with the remaining environment and its own arguments, then exits. Closes the gap “runtime variables from the user environment”
  (any program may set them in HKCU\Environment; at the next sign-in the autostart would have loaded foreign code with administrator rights).
- Installer: installs the starter next to SnitchBox.exe; Start menu/desktop shortcuts, autostart task and the start after installing use it;
  uninstall removes it. SnitchBox: autostart points to the starter if it lies next to SnitchBox.exe, an existing autostart that still starts
  SnitchBox.exe directly is switched over at startup; started with risky variables (CORECLR_*, COR_PROFILER*, DOTNET_DiagnosticPorts,
  DOTNET_ADDITIONAL_DEPS, DOTNET_SHARED_STORE, DOTNET_STARTUP_HOOKS) SnitchBox warns.
- Build: build-windows.ps1 finds Visual Studio via vswhere and builds the starter with launcher\build-launcher.cmd (rc + cl /O1 /MT /GS
  /guard:cf, linker /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /CETCOMPAT); also in SnitchBox-Standalone\ and embedded in the installer.
- Tested with a variant without the admin manifest and cmd.exe as “SnitchBox.exe”: CORECLR_ENABLE_PROFILING, CORECLR_PROFILER_PATH,
  COR_PROFILER, DOTNET_DiagnosticPorts and COMPlus_EnableDiagnostics were gone, other variables (PATH, own test variable) and the arguments
  arrived. The real start chain (UAC, autostart) is not yet tested on the user’s machine.

## Build 28
- Cut established IPv6 TCP connections (Windows has no function like SetTcpEntry for IPv6): after a rule change, FilterService.OnRulesApplied
  also enumerates the IPv6 TCP table (Native.TcpConnectionsV6) and marks newly denied connections (same before/after check as for IPv4);
  IPv4 connections where SetTcpEntry fails are marked as well. The meter thread, which sniffs every TCP packet anyway, looks at a packet
  more closely only while connections are marked: for a marked flow it builds RSTs from the observed segment
  (Packet.BuildFlowResets: towards the segment’s receiver with the sequence number before and after its data, back to the sender with its
  acknowledgment number – exactly the number it expects next, which Windows accepts immediately per RFC 5961) and injects them through the
  network handle, outbound or inbound with the observed interface. At most twice per second per flow; a new SYN on the same ports or
  five minutes without a packet remove the mark.
- Core tests: IPv6 and IPv4 resets (directions, ports, sequence numbers with payload/FIN, RST flag only, IP and TCP checksums, no RST in
  reply to an RST). Not testable live on the test machine: IPv6 is disabled there completely (no IPv6 connections, not even link-local).

## Build 29 – review of builds 25–28
Adversarial multi-agent review (5 reviewers, one skeptic per finding), then two verification rounds of the fixes. Fixed:
- High: the starter did not remove COREHOST_TRACE/COREHOST_TRACEFILE (still read by the .NET host; TRACEFILE would let a non-admin make the
  elevated SnitchBox create files anywhere, e.g. a fake hostfxr.dll in the program folder) – COREHOST_ is now blocked; IsRiskyVariable also
  warns about COREHOST_*, DOTNET_HOST_* and DiagnosticPorts/ADDITIONAL_DEPS/SHARED_STORE/STARTUP_HOOKS under DOTNET_ and COMPlus_.
- High (introduced by a first fix attempt, caught by the verification round): re-registering the content of %SystemRoot%\System32\Tasks\SnitchBox
  when switching the autostart to the starter – non-admins may create files there, so their task definition (SYSTEM account, extra actions)
  would have been registered with admin rights. Now the task is always recreated from the fixed template; only “disabled” is carried over.
- Medium: a service rule with an empty program lost to the svchost factory rule (no process bonus) – a service now counts as a process
  restriction in the score.
- Autostart target checks also cover SnitchBox.exe (every *.exe next to the target), since the starter launches it elevated.
- Service lookup: cache entries carry the process start time (reused PIDs), unknown PIDs are re-read immediately (at most every 100 ms in total,
  per PID only after a real re-read), full re-read every 15 s.
- Signature check without cache (size and modification time can be reset by the file owner after tampering).
- IPv6 resets: marks are re-validated against the current rules, the network filter and incoming monitoring before every RST, removed only if
  unchanged, pruned once per second after five minutes without a packet, cleared when the filter is off; an inbound SYN no longer removes a
  mark; Stop joins all threads before closing the WinDivert handles.
- build-windows.ps1 no longer hides compiler diagnostics of the starter.

## Build 30 – profile per network, data volume per remote
- Profile per network (Settings → Profiles, “Profile per network”): the connected networks come from the Windows Network List Manager
  (COM INetworkListManager, NLM_ENUM_NETWORK_CONNECTED – the same names and network IDs as in the Windows settings; Windows recognizes a
  network by its gateway, so the ID stays the same on reconnect). Per network: “Like other networks”, “Don't switch automatically”,
  “No Profile” or a profile; plus a choice for all other networks (“Keep the current profile” by default). NetworkProfileWatcher listens to
  NetworkChange (address/availability) and checks 2 s after the last event (at most 5 s after the first one of a burst), another 6 s
  later (Windows often identifies a fresh network only then), as soon as a new network has been connected long enough, and every 30 s
  when nothing else is scheduled; a generation counter discards a check that a newer event overtook. Only networks connected for at least
  5 s without interruption count (StableNetworks): when connecting, Windows first reports a transitional network (“Identifying…”,
  “Unidentified network”, with a new ID each time), which must not count as a new network; a network without a Windows network profile
  (registry NetworkList\Profiles, i.e. not yet identified – e.g. for a minute after a router restart) counts only after 90 s. Several networks at once (docked LAN plus Wi-Fi, VPN): networks set to “Don't switch automatically” are ignored,
  then the oldest matching assignment wins (an edited assignment keeps its place), then the profile for other networks.
  What counts as a network change (NetworkProfiles.Observe): SnitchBox remembers the “place” (the networks that decided at the last change,
  Settings.NetworkPlace) and networks that merely joined later (Settings.NetworkExtras, e.g. a VPN). It switches when a newly connected
  network decides (it is assigned and has precedence, e.g. a company VPN), when a new network appears while nothing of the place is
  connected any more, or when the place has been missing for 60 s while other networks stay connected. Networks that drop out briefly
  (waking up, Wi-Fi hiccup, VPN reconnect) never switch, so a profile chosen by hand lasts until you really enter another network – also
  across a restart of SnitchBox. Only newly appeared networks or the deciding assigned one ever become the place, never networks that
  were already connected (an always-on virtual adapter of WSL/Hyper-V stays an extra); if the place is gone and no new network appears,
  the place stays empty and the next new network counts. For a place of several unassigned networks, a new network counts as soon as one
  of them is missing. If only “Don't switch automatically” networks are connected for longer than 60 s, the place (and the extras) is
  forgotten (without switching), so returning counts again. A profile picked by hand while away from the remembered place applies to the
  network you are on: the place is forgotten, so returning to it switches again. Time in standby does not count towards the 60 s
  (PowerModeChanged/Resume, and a gap of more than 70 s between checks); a place network that is back but not yet confirmed does not count
  as missing. While “on the go” (empty place), remembered networks that drop out are forgotten only after the 60 s as well. Once a network of the place decides by assignment, the place shrinks to it. Changing an
  assignment switches only if it changes the result for the connected networks and brings the remembered place up to date
  (NetworkProfiles.ChangeBindings – unless a network change is still pending; during a running 60 s grace it decides as if the missing
  place were still there); while no counting network is connected
  (none, or only “Don't switch automatically”), a change that affects the remembered place makes the next connection decide anew.
  In the settings, a choice from the opened list applies at once; with the arrow keys in a closed list it applies on Enter or when the
  field loses focus (no intermediate entries); the mouse wheel over a closed list scrolls the page; the rows are not rebuilt while a list
  is open, and the focus returns to the same field. The tray tooltip shows the active profile.
- Data volume per remote: the meter thread (WinDivert sniff handle) now also counts per flow (remote address, local port, remote port,
  protocol); every connection that SnitchBox itself allowed (directly or after an alert) is mapped to its Network Monitor row
  (ConnectionLog, up to 50,000 flows; when full, the tenth that has been idle longest is dropped, rows with current traffic are kept and
  dropped rows take their flows with them; at most 65,536 new flows per one-second interval). New column “Data” with the totals, the
  current rate as tooltip; service rows in the program list sum their remotes. Denied connections are not mapped (the meter would
  otherwise count SnitchBox's own RST). Connections that were already open before SnitchBox started count only per program.
- Network Monitor columns re-measured (Segoe UI 14, all 12 languages) so that everything fits at the default window size of 1280 px;
  long headers end with “…” and a tooltip; shorter headers in es/pt/it/ru (“Veces”, “Última”, “Volte”, “Кол-во”, “Время”); data sizes
  use at most five characters before the unit (“999.9 MB”, “12.3 GB”, “1000 GB”, “1.23 TB”).
- Adversarial multi-agent review of both features (16 confirmed findings, all fixed – among them “don't switch” being overridden by the
  profile for other networks, a manual choice being reset by unrelated edits, FIFO eviction of long-lived flows, and the column width at
  the default window size), then six verification rounds of the fixes (simulators with day-in-the-life sequences and fuzzing against the real
  code; 35 more findings fixed, among them precedence lost on edit, VPN,
  transitional network or a brief drop-out counted as a network change, an always-on virtual adapter blocking later changes, a
  “don't switch” network in between not counting as leaving, edits made offline or during the grace period, intermediate keyboard choices,
  the mouse wheel changing a choice, network events in quick succession postponing the check indefinitely, the periodic check displacing
  the second check, clipped cells and headers).

## Build 31 – known apps with name and icon
- KnownApps (Core): Claude (Store package Claude_pzs8sxrjxfjjc, older Squirrel install under AppData\Local\AnthropicClaude), Claude Code
  (command line: AppData\Local\Claude-Data\claude_pzs8sxrjxfjjc\claude-code\…\claude.exe, ~\.local\bin\claude.exe), ChatGPT (Store
  packages OpenAI.Codex / OpenAI.ChatGPT-Desktop, publisher 2p2nqsd0c76g0), Google Chrome, Brave, Firefox (also its Store package and
  the maintenance service) and Microsoft Edge with WebView2. Each program gets a role: the app itself, updater (GoogleUpdater, Google
  Update, BraveUpdate/BraveUpdater, EdgeUpdate, Firefox updater.exe and maintenance service, the Installer folder of the Chromium
  browsers, Squirrel Update.exe), helper (everything else in the app's folder, e.g. elevation_service.exe, codex.exe, WebView2) or
  command line. Recognized by location via templates for both program folders, WindowsApps, AppData\Local, the user folder and
  ProgramData; version, hash and package-version folders are variable, so rule patterns with “*” match too. A Store package must have
  the right publisher ID. Labels: “Google Chrome”, “Brave · Updater”, “Google Updater”, “ChatGPT · codex.exe”, “Microsoft Edge WebView2”
  – in the rule list, the Network Monitor's program list and the alert window (with a hint for updaters: denying them stops updates,
  including security updates). The narrow process column of the connection list shows icon and file name, the label in the tooltip.
- Display only: recognition never changes which rule matches. A vendor can choose a file's name and icon freely anyway, so this adds
  no new way to impersonate; what counts is the verified signature in the alert window.
- Icons (AppIcons): known apps show the icon of their main program (Store packages are resolved via GetPackagesByPackageFamily /
  GetPackagePathByFullName, since WindowsApps cannot be listed), updaters, helpers and the command line add a badge at the bottom right
  (blue circle with arrows, grey gear, dark prompt); if the app is not installed, a letter tile in its colour. Generally, rule patterns
  with “*” and paths of old, already deleted versions now get the icon of the currently installed file (newest match, at most 400
  folders searched) instead of the grey question mark. Checked with the user's 48 rules: all 46 listed programs have an icon.

## Build 32 – Visual Studio Code, Visual Studio, NordVPN
- KnownApps extended: Visual Studio Code (user install under AppData\Local\Programs and system install; updater inno_updater.exe in
  the hash folder, e.g. …\e646868227\tools\; the downloaded update %TEMP%\vscode-stable-…\CodeSetup-….exe; extensions under
  ~\.vscode\extensions such as rust-analyzer; VS Code Insiders separately), Visual Studio (folder 18/2022 and edition: devenv.exe as the
  app, everything else in the installation folder and in “Shared” as helpers, e.g. PerfWatson2.exe; the Visual Studio Installer as
  updater, including its copy in a random Temp folder that runs BackgroundDownload.exe) and NordVPN (NordVPN.exe and NordVPNApp.exe in
  the version folder as the app, service and Threat Protection as helpers, NordUpdater as updater).
- New template token {TEMP}: the configured Temp folders (as for rule patterns, never a whole drive) plus AppData\Local\Temp of every
  user. Icon of an app with a variable folder (devenv.exe) is found by pattern.

## Build 33 – update processes of Microsoft Office and Adobe
- Microsoft Office (Click-to-Run): the service OfficeClickToRun.exe (downloads and installs updates, also from a subfolder during an
  update) as “Microsoft Office Click-to-Run” and OfficeC2RClient.exe (started by the task “Office Automatic Updates 2.0”) as “Microsoft
  Office · Updater”, both with the updater badge; everything else under ClickToRun and Microsoft Office as helpers; Word, Excel, PowerPoint,
  Outlook, OneNote, Access, Publisher, Visio, Project and Skype for Business by name (Click-to-Run and MSI layout). The new Outlook
  (Store package Microsoft.OutlookForWindows) and Teams (MSTeams) as apps of their own, OneDrive (per user and per machine) with
  OneDriveStandaloneUpdater.exe and OneDriveSetup.exe as updaters.
- Adobe: Acrobat and Reader with their updater under Common Files\Adobe\ARM (Adobe Acrobat Update Service armsvc.exe, AdobeARM.exe);
  Creative Cloud with the Adobe Update Service (Adobe Desktop Common\ElevationManager\AdobeUpdateService.exe), the installer engine
  (ElevationManager, HDBox, OOBE) as updaters, background services (Adobe Desktop Service, CoreSync, Adobe Genuine Service) as helpers,
  and the suite's programs by name (Photoshop, Illustrator, InDesign, Premiere Pro, After Effects, Media Encoder, Audition, Bridge,
  Animate, Dreamweaver, Lightroom, Character Animator, Substance 3D Painter).
- A program with a name of its own shows its own icon (Word, Photoshop); if it is not installed, a letter tile with its initial instead
  of the suite's.
- Office (Click-to-Run) and Adobe are not installed on the development PC: their templates follow the vendors' standard install
  locations and are covered by core tests, but not by real files. OneDrive and the new Outlook were checked with the installed apps.

## Build 34 – Windows programs with name and icon
- WindowsProcesses (Core): about 60 Windows programs get an understandable name and a type – system (service host, sign-in LSASS,
  background tasks, task host, WMI, device association, print spooler, app link verification …), shell (File Explorer, Start menu,
  lock screen, Phone Link, Remote Desktop), search, settings, security (Windows Security, SmartScreen, Microsoft account sign-in),
  telemetry (CompatTelRunner, DeviceCensus, wsqmcons, error reporting), tips/prompts/ads (SoftLandingTask, RUXIM Windows Update prompts,
  Widgets and their news feed), installation (Windows Installer, WinGet, App Installer, Microsoft Store) and command line (PowerShell,
  Command Prompt, curl, OpenSSH). Other programs in protected Windows folders are called “Windows · name.exe”.
- Recognized by file name, but only in folders that only Windows and administrators can write to: System32 and SysWOW64 themselves
  (plus wbem, WindowsPowerShell\<version>, OpenSSH, ruxim), the Windows folder, ImmersiveControlPanel, SystemApps, and Store packages
  with Microsoft's publisher IDs (8wekyb3d8bbwe, cw5n1h2txyewy). Subfolders such as System32\spool\drivers\color or Tasks are writable
  for everyone and do not count; the DriverStore (drivers of other vendors, e.g. NVIDIA) does not either. Windows Update and Virus &
  threat protection keep their own recognition (WindowsComponents), service rows stay “Windows service: …”. Display only.
- Icons: most Windows programs contain no icon (ExtractIconEx returns 0 – svchost, lsass, Start menu, search, telemetry), so Windows
  showed the blank default icon. Programs with an icon of their own keep it (File Explorer, Settings, cmd, print spooler); the others get
  a tile by type with a Segoe Fluent Icons glyph: monitor (system), grid (shell), magnifier (search), gear (settings), shield (security),
  pulse line (telemetry), megaphone (tips/ads), package (installation), prompt (command line).
- Alert window: name plus a hint – for telemetry and tips/ads that Windows keeps working if you deny it, otherwise “Part of Windows.”
- 43 new texts in all 12 languages.

## Build 35 – Git and GitHub
- KnownApps: GitHub CLI (MSI install under Program Files\GitHub CLI, otherwise the zip package or Scoop with …\bin\gh.exe – also
  portable anywhere, e.g. C:\Tools\GitHubCLI\bin\gh.exe) as command line; Git for Windows and MinGit anywhere – git.exe in cmd\ or
  <arch>\bin\ as command line, the helpers (git-remote-https.exe, git-credential-manager.exe …) in <arch>\bin\ and
  <arch>\libexec\git-core\ (arch = mingw64, ucrt64, clangarm64, mingw32), everything else under Program Files\Git as helper; GitHub Desktop
  (Squirrel, per user) with Update.exe as updater – the Git it bundles counts as part of GitHub Desktop, likewise Visual Studio's.
- New template tokens {DRIVE}{DIRS} (“anywhere”), only for portable tools with an unmistakable folder structure and at the very end of
  the list, so that specific apps take precedence.
- Icons: gh.exe and the Git programs contain no icon. Git shows the icon of Git Bash, GitHub CLI that of GitHub Desktop, if installed;
  otherwise a drawn tile – an orange diamond with a branch for Git, a dark grey tile with “GH” for GitHub. Fix: updaters, helpers and
  the command line now always use the app's main program (or the drawn tile), never the icon of the file just shown (previously the
  first helper with an icon – git-credential-manager.exe – lent its icon to all others, and files without an icon showed the blank
  default icon); a main program or an app's own file counts only if it really contains an icon.

## Build 36 – programs grouped by type
- ProcessGroups (Core): every program belongs to a group – All programs (rules for any process), AI (Claude, Claude Code, ChatGPT),
  Browsers (Chrome, Brave, Firefox, Edge with WebView2 and their updaters), Office and creative (Office, OneDrive, Outlook, Teams, Adobe),
  Development (VS Code, Visual Studio, Git, GitHub), VPN and security (NordVPN), Windows (Windows Update, Defender, Windows programs,
  services, also a service rule without a program, the kernel), Other programs. The group comes from the recognition of known apps
  (KnownApp.Group), Windows components and Windows programs; updaters and helpers stay with their app.
- Rule list and the Network Monitor's program list: sorted by group, then as before (own rules before factory rules, by name); each
  group gets a heading with name, count and a thin line (WPF CollectionView grouping, GroupStyle without expander – nothing collapses or
  hides). The row “All programs” at the top of the program list belongs to a group without a heading. The program list keeps updating in
  place; it is rebuilt only when a program or its group changes, so selection and scroll position stay.
- Settings → General: “Group programs by type (AI, browsers, Windows …)”, Settings.GroupLists, on by default (also for an older
  config.json without the entry); switching it off restores the previous flat lists.
- 8 new texts in all 12 languages.

## Build 37 – NVIDIA and Steam
- NVIDIA (new group “Drivers and hardware”): the graphics driver in the DriverStore – only NVIDIA's packages (nv_disp…, nvhda…,
  nvpcf…), not every “nv…” folder (nvdimm, nvmedisk belong to Microsoft) – with NVDisplay.Container.exe as helper, the NGX/DLSS updater
  nvngx_update.exe (“NVIDIA NGX Updater (DLSS)”) and the driver setup as updaters; nvidia-smi.exe (“NVIDIA SMI”), nvidia-pcc.exe and
  nvdebugdump.exe in System32; NVIDIA App and GeForce Experience by name, Installer2, the Downloader under ProgramData and the driver
  unpacked to C:\NVIDIA\DisplayDriver as updaters. Icon: NVIDIA App if installed, otherwise NVDisplay.Container.exe from the DriverStore
  (the only driver program with an icon; the Windows folder is now also searched for main programs). New template token {WIN}.
- Steam (new group “Games”): steam.exe, steamwebhelper and the Steam Client Service; games in every library on every drive
  (…\steamapps\common\<game>\…) with the new role “Game”, labelled with the game's folder (“Steam · Portal 2”), with their own icon or the
  Steam icon plus a controller badge. Steam is not installed on the development PC: covered by core tests, icon only as letter tile.

## Build 38 – Discord, Spotify, Apple Music
- Discord (new group “Communication”): Squirrel install per user under AppData\Local\Discord – the app in app-<version>\Discord.exe,
  Update.exe as updater, modules as helpers; Discord PTB and Discord Canary as apps of their own.
- Spotify (new group “Music and media”): classic install under AppData\Roaming\Spotify (new template token {ROAMING}; Roaming is now
  also searched for main programs), downloaded updates under AppData\Local\Spotify\Update as updater, Store app
  SpotifyAB.SpotifyMusic (publisher zpdnekdrzrea0).
- Apple (“Music and media”): Apple Music as Store app AppleInc.AppleMusicWin (Apple's publisher ID nzyj5cx40ttqa) with its helpers
  (e.g. AMPLibraryAgent.exe); iTunes as Store app and classic install, Apple Software Update as updater, Bonjour (mDNSResponder.exe) and
  Apple Mobile Device Support.
- None of the three is installed on the development PC: the templates follow the standard install locations and are covered by core
  tests; icons only as letter tiles until the apps are installed.

## Build 39 – review of builds 31–38
Three independent reviewers (core recognition, icons/Win32, UI integration) read the code of builds 31–38; every finding was
re-checked against the code before fixing. Confirmed and fixed:
- Rules created by SnitchBox itself were partly not recognized: AlertRules.ProcessPattern turns “app-1.0.9213” and the first Temp
  subfolder into “*”, but the templates expected the literal “app-” (Discord, PTB, Canary, old Claude, GitHub Desktop) or
  “vscode-stable-”. Templates now use {V}; new token {STAR} (matches only the “*” of a stored pattern) for the VS Code update. New test:
  for 25 sample paths, the stored pattern is recognized exactly like the real path.
- Trust hints in the alert window without a check: “Updater of …”, “Helper program of …” and “Part of Windows” appeared for any file at a
  place every user can write to (AppData, Temp, ProgramData, “anywhere” templates) and for every program in System32. Now: templates know
  whether their location is user-writable (AppMatch.Writable); there, and for all Windows programs, the hint appears only after the
  signature check and only if the signer matches the maker (KnownApps.MakersOf – e.g. NVIDIA drivers are signed by “Microsoft Windows
  Hardware Compatibility Publisher”, Git by “Johannes Schindelin”, Windows programs by Microsoft); otherwise a red caution (“located in
  the folder of …, but not signed by its maker”). Command-line tools (PowerShell, cmd, curl, OpenSSH) get a caution instead of
  reassurance; svchost service connections no generic hint. In user-writable places, fixed names and “· Updater” no longer hide the
  file name (“Discord · Updater (Update.exe)”, “Visual Studio Installer (BackgroundDownload.exe)”).
- Alternate data streams (“C:\Windows\Tasks:evil.exe” – Tasks and Tracing are writable for everyone) counted as Windows programs:
  a “:” after the drive is now rejected by KnownApps, WindowsProcesses, WindowsComponents and the icon lookup.
- Icons: the newest Store package version was chosen by comparing a package name with a path (now by version); caches kept failures and
  stale results for the whole session (after a Store update the letter tile could stay forever) – now time-limited caches (TimedCache:
  existing file 1 min, package folder 5 min, real icons 30 min, fallbacks 2 min) with size limits; Native.IconOf no longer remembers
  failures; every list refresh no longer checks each row's file on disk; for a deleted program only version folders become “*”
  (AlertRules.VersionPattern) – before, “C:\Windows\Temp\{GUID}\setup.exe” could show the icon of any other installer; only local
  drives (no network share – an offline share would stall the UI); the folder search skips reparse points (junctions, symbolic links –
  also to \\server shares) and offline folders; the package query retries when the package count changes between its two calls.
- Speed: KnownApps.Of and WindowsProcesses.Of remember results per path (they ran ~190 regexes per call, several times per row every
  second); the Network Monitor computes each row's group once.
- Smaller fixes: the connection-list tooltip names Windows Update programs like the program list (one shared label helper); the rule
  search also finds the shown names and services (“Google Updater”, “Telemetry: compatibility”); the program list keeps its scroll position
  when it is rebuilt; “system” in lower case is grouped as Windows like in the rules; Steamworks Shared is not a game; the {WIN} token no
  longer falls back to “any drive”.
- Checked and fine: recognition never changes which rule matches; precedence (service, Windows Update/Defender, known apps, Windows
  programs) is the same everywhere; regex construction and Store publisher IDs; P/Invoke signatures and buffers; threading (UI thread only,
  frozen images); grouping, selection and settings persistence. Known limits: programs on network shares or UNC paths get no icon; with
  over-the-shoulder elevation by another admin account, per-user apps of the signed-in user show letter tiles.
- 11 new core tests (322 in total), 4 new texts in all 12 languages.

## Build 40 – trace route with world map
User request: trace the route to a remote and, on request, show it on a map.
- Network Monitor: button “Trace Route…” and the same entry in the context menu of the connection list; without a selection the window
  opens with an empty destination (address or name). Several trace windows can be open at once.
- Probes (IcmpProber): ICMP echo with a limited TTL through the Windows ICMP API (IcmpSendEcho2/Icmp6SendEcho2, like tracert), completed
  via an event and the thread pool – no blocked threads. Unlike System.Net.NetworkInformation.Ping it reports the round-trip time for
  “TTL expired” too (Ping returns 0 ms there). The WinDivert filter does not intercept ICMP, so tracing works even when rules deny.
- Procedure (Tracer, core): three probes per hop. Hop 1 first and alone, then rounds one second apart that send TTL 2…30 15 ms apart
  instead of waiting hop by hop; once the destination answers, later rounds only go up to its hop. A trace takes about 2 s (tracert: up
  to two minutes with silent routers). Measured on the user’s line: a FRITZ!Box does not answer TTL 1 while forwarded probes to the same
  destination are in flight (presumably NAT state) – hence hop 1 first; repeating a trace to the same destination within a few seconds can
  still show “*” there. End states: reached, not reachable (router message), no answer from hop N on (destination ignores pings), cancelled.
- Hop list: address(es) (several with load balancing), router name via reverse DNS (switchable, like tracert), three times, country
  (private networks, CGNAT, link-local are named as such).
- World map (MapView, on request): Natural Earth 1:50m (public domain) as an embedded 114 KB file (scripts/make_worldmap.py, Natural Earth
  projection, no Antarctica, 13 small territories as points, names in all 12 languages). Countries on the route are highlighted, stops
  (consecutive hops in one country) numbered with their first hop, start green, destination orange, great circles with direction arrows,
  split at the date line. Mouse wheel zooms around the pointer, dragging pans, double-click zooms in; tooltip per stop with its hops;
  colors for light and dark mode.
- Countries: DB-IP “IP to Country Lite” (CC BY 4.0, attribution “IP Geolocation by DB-IP” with link in the window). Downloaded only after
  asking (about 4 MB from download.db-ip.com, current month, otherwise the previous one), size limits for download and unpacking,
  validated before it replaces the old table in %ProgramData%\SnitchBox\geo; “update” link with the table’s date. The lookup happens on the
  PC (own reader for the MaxMind DB format: every read bounds-checked, depth and work limits; tested with an own writer, 4000 randomly damaged
  files and 20,000 lookups against a Python reference on the real file). Countries follow address registration – anycast addresses (1.1.1.1
  → Australia) and routers of large networks can be elsewhere; the window says so.
- Settings: “Resolve names” (default on) and “World map” (default off) are remembered.
- Review (four independent reviewers – ICMP/tracer, data and download security, window flow, map rendering – each finding re-checked by
  a skeptic; 16 confirmed, 1 refuted, 1 open, all confirmed ones fixed): “Cancel” took up to 3 s late in a trace (the ICMP API cannot be
  cancelled; RunAsync now stops waiting and drops late answers); a crafted country table could make one lookup allocate gigabytes through
  many pointers to one large string (the work budget now also charges by size); the download URL used the regional calendar (Thai settings
  gave 2569-11 and always 404); a stalled download hung until the window closed (overall deadline 120 s); two windows downloading at once
  collided (one download at a time, unique temp file); a hop-limit end (routing loop, route longer than 30 hops) was reported as “no reply
  from hop 31” (own end state); after a failed new start an older result came back; reverse-DNS results came back after “Resolve names”
  was switched off; countries in the list without the DB-IP credit; a DNS failure at the moment of cancelling escaped as an unhandled
  exception; fixed columns cut off the country column in narrow windows (the name column now takes the slack, minimum width 840); the
  splitter forgot the map size after hiding it; trace windows closed together with the Network Monitor (they are independent now); the
  map kept its old zoom after a resize and stopped following the route after a click with 1 px of jitter (drag threshold).
- Found in a live test: a dead host in the own subnet produced 30 rows of “*” and finally “unreachable” from the PC’s own address at
  hop 30 (ARP takes about 3 s). An “unreachable” sent by this PC itself now counts for hop 1 – one row, as with tracert.
- Re-check of the fixes (two more reviewers: completeness and regressions, including mutation runs): the “unreachable from this PC”
  rule must not apply once a router has answered (a short Wi-Fi drop in the middle of a trace would have cut it to hop 1 – now such a probe
  counts as an error, and a late answer from the first router withdraws an earlier system message); trace windows open via CenterOwner
  again (kept inside the work area of the main window’s monitor, sized to that monitor) and then drop the owner; the DB-IP credit also
  appears when another window downloaded the table; probes not awaited after “Cancel” show “–” instead of “…”; the status after a download
  no longer brings back an outdated line; two tests now really cover the late cancel and the order of the system message.
- 65 new core tests (387 in total), 61 new texts in all 12 languages.

## Build 42 – where does a program send to?
User request: show where a program such as Claude is currently sending to.
- Network Monitor: select a program on the left (no connection selected) and choose “Trace Route…”, or right-click the program
  (“Where does the program send to? Trace destinations…”). “All Programs” traces the destinations of all programs.
- Destinations (TraceTargets): one per remote address from the monitor rows since SnitchBox started, the most recent first, at most 20
  (older ones are counted as left out); name from DNS/SNI, number of connections and data volume added up; loopback, multicast, broadcast,
  unspecified and link-local addresses are left out (link-local lacks the interface).
- Window: list with destination, address, country, hops, time and data volume; tooltip with all hops; double-click opens the hop list of
  that destination; “Trace Again”. The map shows one point per country (orange with the number of destinations, green start, small dot
  for transit countries), the routes as pieces between countries, dashed to the destination’s country when it does not answer pings; a
  selected destination is drawn bold with arrows, the others pale.
- Measured on the user’s line (FRITZ!Box): whole traces in parallel lost up to 10 of 18 hop-1 replies, and even probing hop 1 of every
  destination one after the other lost 26 of 45 – the router answers only about one probe per second after a burst of about six.
  Hence TraceGroup: hop 1 is probed once per gateway (GetBestRoute2: interface + next hop; destinations in the own subnet and VPNs with
  their own gateway are probed separately) and taken over by the other destinations (Tracer.TryAdoptFirstHop – only if hop 1 answered as
  a router and nothing ended there), then the rounds of up to six destinations run at the same time. Result: no hop-1 reply lost,
  6 destinations in 4.9 s, 15 in 7.3 s; shared provider routers throttle some probes when many destinations run at once (they show “*”).
- Reply buffer per probe 8 KB instead of 64 KB (an ICMP error quotes at most 576/1280 bytes; hundreds of probes run at once now).
- Review (three independent reviewers – group/core, window flow, map – each finding re-checked by a skeptic; 11 confirmed, 2 refuted,
  all fixed): a first router that never answers cost 1 s per destination before anything else happened (now only two destinations per
  gateway wait for it, the others send their hop-1 probes with the rounds; destinations without a gateway probe hop 1 at the same time);
  VPN tunnels and PPP (on-link default routes like 0.0.0.0/1 without next hop) got no shared hop 1 (now one key per tunnel interface);
  a destination that is another address of the router itself (its WAN address) showed 2 hops after taking over hop 1 (a TTL-1 probe after
  the rounds now corrects it); broadcast addresses of the own networks (192.168.178.255) were traced (left out); “All Programs” produced
  ungrammatical texts (own title, status texts without the program name); “Trace Again” never picked up new destinations (the window
  collects them on every start); the final status counted “unreachable”, “over 30 hops” and send errors as “no reply” (separate counts,
  “no network” when nothing came from outside); cancelled traces got a dashed “assumed” line; map names covered markers (in the overview
  only where they cover nothing, countries with the most destinations first); a solid and a dashed line for the same country pair covered
  each other (one line per pair, dashed only if every route over it is assumed); the tooltip took the last marker within 13 px instead of
  the one under the mouse.
- Re-check of the fixes (two more reviewers): IPv4 and IPv6 destinations over one dual-stack tunnel shared one key, so the IPv6 trace took
  over the IPv4 hop 1 (key per address family, and TryAdoptFirstHop compares the families); split-tunnel VPN routes such as 10.0.0.0/8 counted
  as own network (a route without next hop now counts as LAN only if the destination lies in the subnet of an own address of that
  interface – tunnel addresses are usually /32); the same pair of countries in both directions still gave two lines on top of each other
  (one line per pair without direction, no arrow when routes run both ways); a /31 point-to-point peer counted as broadcast address.
- The placeholder check of the core tests accepts texts with up to six numbers. 16 new core tests (403 in total), 33 new texts in all
  12 languages.

## Build 43 – history, search and world map in the Network Monitor
User request: points 1–3 of the list of missing features.
- **History across restarts** (HistoryFile, private\history.json in the data folder): the rows of the Network Monitor (program, service,
  remote with all its DNS names, port, state, counts, data volume per day, last transfer; pending prompts too) and the data volume per day
  and program (DailyTraffic, fed by the same per-program meter as before) are saved every five minutes when something changed (in the
  background), when quitting and when Windows signs out, and loaded at start before the filter runs; restored rows show how the current
  rules decide. Settings → “Keep the Network Monitor history”: only until quitting, 7, 30 (default), 90 days or a year; shortening prunes at
  once, “only until quitting” deletes the file, “Clear History” deletes everything after a confirmation. A day starts at midnight (local
  time); “30 days” means today and the 29 days before – the same everywhere (rows, program list, chart). With history on, the program list
  shows the data volume over the kept days (the rate stays the current one), and a row’s data volume is the sum of its kept days; programs
  of which only data volumes are kept (connection from before the start, filter off, row evicted) stay in the list (“Data volume from the
  history only”), so “All Programs” matches the chart. A long open connection (network drive, download) stays as long as it transfers, even
  if it was decided weeks ago; the “Last” column shows the time for today, otherwise the date. The process ID is saved as well: “until
  quit” rules keep applying to the restored rows of a program that is still running after SnitchBox restarts (it is dropped after a
  Windows restart).
- **Protecting the file:** the private\ subfolder is readable only by SYSTEM and administrators (the history shows which program connected
  where; the settings next to it stay readable for users). It is created only after the data folder has been checked and cleaned up, and it
  is checked before every write: if it is missing (deleted by hand, say) it is created with these permissions right away, if it lost them it
  gets them back, and a link or a foreign owner prevents the write. Writes go to a temporary file that is flushed to disk and then replaces the old one (no file full of zeros after a crash). The reader skips
  invalid entries (null, address, enum values, text lengths), keeps at most 4,000 rows (the newest) and 5,000 programs per day, and sets a
  broken file aside as .kaputt – but not a file that is just locked (another program holds it open), and SnitchBox then does not write over
  it in this session. Above 64 MB the oldest days are left out. An error in the history never stops the start; a save that began before
  “Clear History” writes nothing back afterwards (generation counter).
- **Data volume per day:** the “Per day” toggle in the header shows bars for the selected program (Windows services: all services
  together, like the program meter; with a search and “All Programs”, the programs found), up to 60 days, tooltip with date and amounts;
  the header shows the sum of the period.
- **Search** below the lists: filters the program list, the connections and the map by program name, path, service, remote, address,
  port, protocol, country, state and direction; several words must all match, case and accents do not matter (“osterreich” finds
  “Österreich”). With a search, “All Programs” shows the sums of the programs found.
- **World map** instead of the connection list (“World Map” toggle, remembered): one point per country with the number of remotes, red when
  every connection there is denied, lines from your country (Windows region setting, no network query) – lines of connections that are
  transferring right now are bold, the others pale; tooltip with data volume and the busiest remotes; double-click on a country sets the
  search “country:XX” (exactly that country, not any text with these letters; the German “land:XX” works too). Remotes in the local network and without a known country are counted below the map. Without the country table the
  map offers to download it (same prompt as the trace window); the DB-IP credit is shown on the map.
- Harness for the real main window (monitor with made-up history, map, search, day chart, light and dark).
- Review with adversarial verifiers (30 confirmed findings, all fixed), among them: history readable by every user, long connections
  dropped after the period, data of old days in the rows, lost DNS names (host rules did not match after a restart), a locked file set
  aside, a race between saving and deleting, a crash at start from null in the file, inconsistent day boundaries, the country search by
  double-click also hitting host names, the map tooltip wrong after a redraw. A second review of the fixes found 7 more defects (all fixed):
  a private\ folder deleted by hand would have been recreated with “Users: read” (and at start it was created before the data folder was
  checked), programs with only kept data volume were missing from the list, “until quit” rules did not apply to restored rows, rows still
  used a rolling cutoff (now midnight like the days), the day chart stayed on the previous program after a search, the map counted
  addresses instead of rows in the local network, and the trace map tooltip could jump to another hop. Checking those fixes found 6 more
  small issues (fixed): a file named “private” would have stopped the start (the history folder now never blocks the start), a folder just
  created by someone else was not checked, traffic of this session from before the period still counted in the program list, an “until
  quit” rule of a program that has since ended still applied when loading, daylight saving time shifted the boundary for process IDs, and
  the row boundary was not pinned by a test.
- 38 new core tests (441 in total), 32 new texts in all 12 languages.

## Build 44 – Ko-fi button in the header
User request: keep the Ko-fi button visible at all times. It now sits in the header after “Profile” (before, it was in the settings next to
the language). Only when the window is so narrow that the status on the right (e.g. “Driver not running”) would no longer fit does the
button step aside; the calculation leaves the button itself out, so nothing flips back and forth. No new texts.

## Build 45 – Ko-fi button after “Settings”
User feedback with a screenshot (175 %, narrow window): the header had no room, so the button stepped aside. It now sits in the row of
section buttons after “Settings” – there is room even in the smallest window (900 px, longest language Russian), so it is always visible.
The fallback logic of build 44 is gone; the header is back to its build 43 state.

## Build 46 – test in a VM, QUIC attribution, Store signatures, new screenshots
User request: test SnitchBox in a VM and take screenshots for GitHub (English and German). Tested in a Hyper-V VM (Windows 11 26300,
network through the “Default Switch”), driven by PowerShell Direct and UI Automation in the signed-in session: installer including the
.NET runtime download (12 s), welcome question, Alert Mode with real alerts (Chrome, Edge, curl, Google Updater, WinGet, Widgets …),
update while the app runs (confirmation, 2 s, restart), history across update, sign-out and reboot (saved at shutdown, 226–308 rows
loaded), autostart, the private\ folder readable only by SYSTEM and administrators, “Clear History” with confirmation, country table
download, world map, trace route through the VM’s NAT, English UI after switching the Windows language.
- **Bug found and fixed – QUIC slipped past the rules as “System”:** Windows reports socket events of some UDP (and TCP) sockets from
  kernel context with PID 4. SnitchBox therefore took Chrome’s QUIC connections (UDP 443) for “System” – and the factory rule “System may
  connect to any server” let them through, even with Chrome denied; their data volume was also counted for “System” (so was the curl
  download). Now PID 4 from an event no longer overwrites a known owner, and before deciding as well as when counting, Windows’ port table
  has to confirm “System” (real System sockets such as NetBIOS are listed there under PID 4 too). Checked in the VM: Chrome’s QUIC now
  prompts and counts for Chrome.
- **False alarm fixed – Store apps “not signed”:** files from Store packages (C:\Program Files\WindowsApps) are not signed one by one but
  through the package. The alert showed e.g. Microsoft’s Widgets as “not signed” with “Located in a Windows folder, but not signed by
  Microsoft”. New (StorePackage): the publisher from the package’s AppxManifest.xml, only if the publisher ID in the folder name (e.g.
  8wekyb3d8bbwe) matches it – Windows derives it from a SHA-256 of the publisher; rebuilt and tested against Microsoft’s real IDs. Shown as
  “✓ Microsoft Corporation – valid signature (Store package)”.
- Country table: “about 9 MB” instead of “about 4 MB” (DB-IP’s file is now about 8.5 MB).
- New screenshots for both READMEs (Network Monitor, alert, world map, trace route, rules), English ones on an English Windows.
- 8 new core tests (449 in total), 1 new text in all 12 languages.
- Known, not changed: with exactly one remote it says “1 remotes” / “1 Gegenstellen”.

## Build 47 – domain rules for addresses with several names
Observed by the user (Electron player with a Spotify login): first “allow google.com”, four seconds later “deny gstatic.com” for the same
program. Afterwards the log said “Verbindung getrennt (jetzt verboten): … www.google.com:443”, the login page loaded no reCAPTCHA and
“Continue” did nothing.
- Cause: SnitchBox knows host names only from DNS answers (address → up to six names, newest first, shared by all programs). A host or
  domain rule matched as soon as any name of the address matched. Google serves www.google.com and www.gstatic.com from the same
  addresses – both rules matched with the same rank, and on a tie “Deny” wins. The same when the deny rule was created: closing existing
  connections evaluates with the same rules and the names of the address – and closed the connections to www.google.com.
- New (RuleSet.Evaluate/Suspended): if an address has several names, a deny rule that applies only through names stays inactive when a
  matching allow rule of at least the same rank (high priority, specific program, specific service) explicitly names another name of that
  address (host or domain). Still applying: deny rules with high priority, deny rules for a program against allow rules for any process,
  denies by name against “any connection” and against address rules, host rules naming the address itself, blocklists (an explicitly
  allowed name already exempted the address there). Closing connections when a rule is created follows automatically.
- Reason with the name: if a rule or blocklist applies through a name other than the shown (newest) name of the address, the reason ends
  with “ – same address as <name>” (Network Monitor, “taking precedence” notice). The log entry for closed connections now names the rule.
- Cleanup (RuleCleanup.MakesRedundant) no longer removes a name rule whose role for shared addresses a lower-ranked rule does not take over.
- Limitation: which name is really meant would only show in the TLS handshake (SNI) – encrypted with QUIC, hidden with ECH, often split
  over two TCP segments by Chrome. Until then, a name denied for a shared address also gets through when another name of that address is
  explicitly allowed.
- 25 new core tests (474 in total), 1 new text in all 12 languages.

## Build 48 – recognising Windows for ARM
User feedback with a screenshot: in UTM on a Mac, SnitchBox reported “Windows blocks loading the driver (e.g. core isolation or policy)”
(error 1275). Cause: on a Mac with Apple silicon, UTM runs Windows for ARM. The WinDivert driver exists only for x64, and Windows for ARM
does not load x64 kernel drivers – not even when SnitchBox itself runs emulated as an x64 program.
- **App:** Native.IsArm64Windows asks for the real machine with IsWow64Process2 (under emulation PROCESSOR_ARCHITECTURE would say
  “AMD64”). On ARM64, SnitchBox no longer tries to load the driver and says instead why it cannot filter here (UTM, Parallels, VMware
  Fusion on Apple silicon, Snapdragon PCs); rules can still be viewed and edited.
- **Installer:** the same query instead of environment variables; on ARM64 an understandable message instead of “this PC: …”.
- README (limitations): Windows for ARM is not supported. 2 new texts in all 12 languages.
- Checked on x64: both queries report “not ARM”, the installer allows the installation. Not tested on ARM (no device).
- Confirmed by a diagnosis in the UTM VM: Windows 11 Home 26100 for ARM64 (virtual CPU “virt-10.0”). Build 46’s installer ran there under
  x64 emulation (PROCESSOR_ARCHITECTURE “AMD64”); the WinDivert service failed with event 7000, with no Code Integrity entry. For such
  cases scripts\snitchbox-diagnose.cmd is included (elevates itself, only reads, writes snitchbox-diagnose.txt to the desktop; German
  output).

## Build 49 – WinDivert compiled for ARM64 (ARM test build)
User request: compile the WinDivert driver for ARM64 ourselves, so SnitchBox can filter in Windows for ARM under UTM.
- **Tools, portable in C:\Tools\WDK-ARM64:** WDK 10.0.26100.6584 as the NuGet package Microsoft.Windows.WDK.ARM64 (44 MB, kernel
  headers and ARM64 libraries, KMDF 1.15 and up), MSVC 14.50 host x64 → ARM64 with its headers from the VS 2026 package channel
  (checksums from Microsoft’s package list verified). mc/rc/signtool from the installed Windows SDK 10.0.26100.
- **scripts\build-windivert-arm64.ps1:** compiles WinDivert 2.2.2 (source github.com/basil00/WinDivert, tag v2.2.2) directly with
  cl/link. Only three things were needed: NDIS 6.40 instead of 6.0 (ndis.h does not allow 6.0 on ARM64; WinDivert only uses
  NET_BUFFER_LIST functions), WinDivertMul64 without the x86/x64 intrinsic __emulu (same result as a*b; as a patched copy in the
  intermediate folder, the WinDivert source stays unchanged), and libcntpr.lib for the ARM64 runtime helpers. Result: WinDivert64.sys,
  86 KB, ARM64, Control Flow Guard, NX. Test-signed with an own code-signing certificate (private key not exportable, only in this
  user’s certificate store).
- **build-windows.ps1 -Arm64Test:** ARM test build into dist-arm64\ – only it embeds the ARM64 driver (resource
  WinDivert64-arm64.sys); normal builds and releases are unchanged (third_party\windivert-arm64 and dist-arm64 are git-ignored).
- **App:** on ARM64 with the embedded driver, SnitchBox checks test-signing mode (NtQuerySystemInformation, code integrity options).
  If it is on, it writes the ARM64 driver to the usual path driver\2.2.2\WinDivert64.sys (an existing WinDivert service points
  there) and filters; the x64 WinDivert.dll runs emulated and talks to the ARM64 driver through the same IOCTLs. If it is off,
  SnitchBox explains how to turn it on (1 new text in all 12 languages).
- **Installer:** the ARM test build (/define:ARM64TEST) allows ARM64.
- Checked on x64: test-signing query, ARM detection, normal build without the ARM64 driver.
- **Confirmed on ARM (2026-12-13):** in the UTM VM (Windows 11 Home 26100 for ARM64, test mode) SnitchBox 49 runs with “Filter active”,
  prompts and creates rules – the self-compiled driver loads, and the emulated x64 WinDivert.dll talks to it.

## Build 50 – “Block Internet”, windows for small screens
User requests: SnitchBox had problems at low resolutions and always started rather large; new mode “Block Internet”.
- **Mode “Block Internet – Local Only”** (OperationMode.BlockInternet, violet): every connection to a remote outside the local network
  (AddressRange.LocalNet: private ranges, link-local, multicast, ULA) is denied – before all rules, even against high-priority allow rules
  and for SnitchBox itself; incoming connections from the internet are dropped even when “monitor incoming” is off. In the local
  network the rules apply; without a rule it is allowed, without a prompt. Implemented in the rule set (RuleSet.BlockInternet,
  Decision.Internet, reason “Internet blocked”), so the packet path, the Network Monitor, pending alerts and cutting existing
  connections when switching (old rule set allows, new one denies) all decide the same way. The header shows “Internet blocked”;
  selectable in the window and in the tray menu.
- **Main window:** remembers size, position and “maximized” (GetWindowPlacement when closing, SetWindowPlacement when opening) and then
  fits completely into the work area of its screen; on first start at most 92 % of the work area, centred (WindowFit, tested). On small
  screens the minimum size drops to the work area.
- **Alert and rule editor:** never taller than the screen; the content scrolls, “Deny/Allow” and “Cancel/Save” stay visible at the bottom.
- **Network Monitor:** the bottom bar overlapped in a narrow window (“Trace Route” over “World Map”); now the buttons on the right take
  precedence and the search field shrinks (110–270 px).
- Fixed after the adversarial review (workflow with reviewers and verifiers):
  - The networks of the own adapters (on-link prefixes, IPv6 /48 or longer, IPv4 /16 or longer, no tunnels) also count as local –
    otherwise a NAS, printer or Mac reached via the home network's global IPv6 address would have been blocked and cut.
  - Incoming IPv6 connections from the internet were only marked but never cut when “monitor incoming” was off (ResetIfMarked
    skipped them); “Block Internet” now cuts them too.
  - When the filter is turned back on in “Block Internet”, or SnitchBox starts in that mode, existing internet connections are cut
    (compared with an empty rule set, RuleSet.Empty).
  - First start on a small screen: the minimum size now follows the computed size; before, Windows enforced the minimum size and the
    window stuck out past the right edge and under the taskbar.
  - Remembered position on a screen with different scaling: SetWindowPlacement twice, so the size doesn't grow or shrink by the DPI
    ratio on every start.
  - Window position and pure view settings (world map, per day, trace: names/map) are saved without rebuilding the rules
    (Engine.SaveUiSetting); before, every close discarded the flow cache and “once” allowed UDP streams were held again.
- 20 new core tests (494 in total), 3 new texts in all 12 languages. Checked in the UI harness at 900 × 540 (German, Russian) and with a
  limited alert height.

## Build 51 – telemetry, blocklists, VPN
User’s request: better telemetry and tracking detection and avoidance; behaviour with a VPN and with “Block Internet” (analysis with
reviewers, implemented “package 1 + VPN fix”).
- **“Block Windows telemetry”** (blocklists page, WindowsPresets): denies outgoing the DiagTrack service (beats the “svchost.exe” factory
  rule because a service rule is more specific) and CompatTelRunner, DeviceCensus, wsqmcons in System32; sub-item “error reports”:
  WerSvc service, WerFault and wermgr (System32 and SysWOW64). The rules carry Rule.Preset, appear in the rule list, can be switched off
  or deleted one by one; “Clean up rules” leaves them complete. Deliberately left out: AggregatorHost, dmwappushservice, Windows Update,
  certificates, Defender. Note for Windows Insiders (Microsoft requires optional diagnostic data there).
- **Suggestions:** WindowsSpyBlocker (unmaintained since 2022-05-16) replaced by “Hagezi Microsoft Tracker” (native.winoffice, maintained
  daily); “Hagezi Light” without “Telemetry” in its name (it contains hardly any Windows telemetry). Lists already subscribed stay.
- **List date** from its header (“Last modified”, “Updated”, “Date”, “last updated”, “Version: YYYY.MMDD…”; Blocklist.SourceDate);
  older than a year: red with a warning sign and a note below the list.
- **hosts entries exact:** lines “0.0.0.0 name …” and “denied-remote-hosts” block only exactly that name (Blocklist.Hosts), domain lists,
  `||domain^` and “denied-remote-domains” including subdomains – as in Little Snitch. List file: domains first, after the line
  “#exact-hosts” the exact hosts (older builds still read the file, then treating everything as a domain as before).
- **DNS aliases (CNAME):** DnsReader reads the targets of CNAME records, HostCache keeps them apart from the names (Connection.Aliases,
  also in the history). Only blocklists check them – so a tracker behind a subdomain of the site is caught (“… – via alias …”); rules
  name what the user sees.
- **List hits visible:** badge “List” (magenta) in the Network Monitor, search finds “List”, the list’s name and the reason; column
  “Hits” per list (blocked connection attempts, last hit).
- **Warnings:** if an allow rule overrides a blocklist, the reason names it (“… – overrides blocklist …”). If a list blocks Windows Update
  (programs and the services wuauserv, BITS, DoSvc, UsoSvc, WaaSMedicSvc), the certificate service (CryptSvc) or virus protection, the
  reason says “… – hits Windows Update!”, the list shows it in red, and a notification appears (at most once a day per list).
- **VPN:** NetAdapters.IsVpn recognizes VPN and tunnel adapters (type 53 such as NordLynx, WireGuard, OpenVPN DCO; 131 tunnel; 23 PPP;
  known names such as TAP-Windows, Wintun, AnyConnect, PANGP). Their networks no longer count as local for “Block Internet” (before,
  only type 131 was excluded), and the header data rate no longer counts their traffic twice. Switching to “Block Internet” with a
  connected VPN (window and tray) asks first: the tunnel is blocked as well.
- 27 new core tests (521 in total), 33 new texts in all 12 languages.

## Build 52 – fixes after an independent review
User’s request: retrace, fix and test 16 findings and 7 improvements from a review of Build 51. Cause, fix, tests and limits per finding (in
German): docs/PRUEFBERICHT-FEHLERBEHEBUNG.md.
- **Configuration (01):** Store.Load tells apart “no file”, “cannot be read right now” and “damaged”. Locked: retries for about three seconds,
  then ConfigUnavailableException – SnitchBox asks “Try again?” and never starts with factory settings on top of your own rules. Damaged: first a
  backup (config.json.defekt-…), then the usable rest, every setting on its own; a rule with unusable values comes back switched off, never wider.
  Missing or damaged factory rules and profiles that rules still belong to are created again. Store.LoadProblem tells the user. FirewallEngine.SavePending
  repeats a failed save every few seconds.
- **Rule packages and exceptions (02):** cleaning up and the package switches leave your own rules alone. `Rule.YieldsTo` names the rules that another
  one steps back behind: RuleSet.Evaluate skips it wherever one of them applies. So a package rule stays switched on while your own exception
  applies, and takes effect again as soon as the exception expires or is switched off or deleted. In the same way, your own permanent rule gives way
  to a timed one with the opposite action only as long as that lasts (Build 51 deleted it). Several decisions on top of each other each apply until
  they end; if an exception is revoked, the older rule is back in full at once. Made narrower or wider, an exception stays one as long as both rules
  can still match the same connection (RuleCleanup.MayOverlap). Merging and cleaning up keep exceptions. A package rule you change becomes your own.
  RuleCleanup.Place holds everything that happens on saving. Build 51 and older do not know the field: after going back, both rules count the same, so
  usually the denial applies again, even after updating again.
- **Merging (03):** RuleSet.Suspended checks every name on its own, so a merged rule decides exactly like the separate ones. If an address has
  several names and all of them are denied, the denial now applies – two such denials used to suspend each other. RuleCleanup.MakesRedundant also
  keeps a rule that alone holds off a blocklist or is an exception.
- **Timed rules (04):** Decision.Until limits remembered verdicts (Flow.Deadline); FirewallEngine.ExpireRules runs every few seconds even
  without traffic and cuts existing connections that are denied from then on (RuleSet.AsOf evaluates “before” with the time before expiry). If no
  rule applies any more they stay open, as when a rule is deleted; only new attempts follow the operation mode.
- **Blocklists (05–07, V3, V4):** documents without entries (rule groups included) are an error; additional rules are reported. First the file,
  then memory; any error keeps the previous state and is shown at the list. A RuleSet keeps the sets it was built with – so the comparison sees
  what only the new version blocks. Downloads have a deadline (5 minutes) and a limit in bytes (LimitedStream). Blocklist.Format marks lists
  from Build 50 or older (hosts and domains mixed): the daily update reloads subscriptions, imported files get a note.
- **.lsrules (08):** own keys `snitchbox-profile`, `snitchbox-expires` (ISO 8601 with time zone) and `snitchbox-preset` next to
  `snitchbox-service`; an exception carries `snitchbox-id`, and whatever steps back behind it names it in `snitchbox-yields`. Other programs ignore
  these. The export takes exactly the selection (even a single rule), leaves out “until quit/restart” and says both beforehand. The import creates
  missing profiles and counts duplicates and expired rules instead of adding them. A rule package only counts as a whole: single rules from it
  become your own; your own rule and an equal one of the package exist side by side.
- **DNS aliases (09):** HostCache keeps them per name; they go away with the name.
- **Network Monitor and history (10, 11, 14, 15):** a row shows the address seen last. “Only until quit” removes what was loaded from earlier
  sessions (ConnectionLog.DropRestored). Attempts count when they arrive, not again with the answer; a row waits as long as one of its alerts is
  open. Blocklist hits count per attempt and are saved every five minutes, on quit and on sign-out (SaveStatistics).
- **Alerts (12, 13):** the app listens before the filter starts (App.Connect); answering an alert that is already settled changes nothing.
- **View options (16):** SaveUiSetting and ChangeSettings save without a new rule set as long as no verdict changes.
- **Setup (V1, installer/SafeInstall.cs):** runtime and new files first, while SnitchBox keeps filtering, then quit, rename, configure, start. If
  something fails before the swap, SnitchBox simply keeps running; if the swap fails, the old files come back and SnitchBox starts again. Only if the
  download of the runtime fails (SnitchBox itself may hold it up) is it closed and the download repeated once – not as SYSTEM, where it could not be
  started again. The message always names cause and state. It quits via the event `Global\SnitchBox.Quit` (only administrators and SYSTEM may trigger
  it); older builds do not know it and are ended as before. Only what lies in the program folder is started. Uninstalling also works when SnitchBox
  hangs; the message then names the restart it needs. What Windows can only delete during that restart gets another name first (FileSwap.SetAside):
  only the path is noted, otherwise it would hit a file installed in the meantime.
- **Filter state (V2):** FilterService.Watch notices when the receive loop ends early, closes the driver handles at once (otherwise the network
  would hang), raises Failed, and the app offers a restart. ReceiveFailures tells single errors from a driver that delivers nothing any more
  (error after error for five seconds).
- **Small windows (V5):** blocklists, rule list, Network Monitor and settings fit into 753 × 397 (1024 × 768 at 125 %): columns shrink to a
  minimum width, below that the list scrolls sideways; SplitPanel stacks button bars when space runs out.
- **Help text and compiler warnings (V6, V7):** the text about blocklists names the actual precedence; core, app, tests and setup compile without
  warnings.
- **Tests:** 1055 core tests (521 before; new: tests/SnitchBox.Tests/ReportTests*.cs per finding, InstallerTests.cs with a fault at every step of
  the installation) and 650 checks of the user interface (tests/SnitchBox.UiTests: real windows on a hidden desktop, without the driver and with
  their own data folder; 12 languages, light and dark, four window sizes). build-windows.ps1 runs both. 41 new texts in all languages.

## Build 53 – findings from the test VM
Build 52 ran in a Hyper-V VM with the real driver, a second VM as the remote side and Build 51 for comparison. Results and measurements (in German):
docs/PRUEFBERICHT-FEHLERBEHEBUNG.md, “Prüfung in der Test-VM”.
- **A verdict belongs to port and program:** FlowKey only knows the port and the remote. When another program took over the same local port while
  the verdict was remembered (TCP 30 s, UDP 120 s, extended by every packet), it applied to the new one too – a denied program got through. Flow and
  waiting question now carry their owner (PortOwner). IProcessLookup.PortVersion changes as soon as the port may have changed hands; only then does
  FirewallEngine.StillOwned look the owner up again. When a question gives up its port it stays open, but the new attempt is judged on its own
  (Abandon).
- **Who owns a port (Ports.cs):** IPv4 and IPv6 are separate ports, and several programs can share a UDP port. What counts is who connected to the
  remote; the driver reports that for UDP as well. Packets and events arrive through separate handles, sometimes one first, sometimes the other.
  Both carry time stamps of the same clock, and a packet never originates before its socket connected nor after it was closed. So the question is
  always asked for the time of the packet. The first attempt assigned packets to events in order and, with the real driver, slipped by one program
  for good.
- **What the events do not tell:** the driver does not report sockets from before the filter started; they only appear in the port table. A program
  whose connections are all recorded is ruled out as the sender, otherwise the table decides. If table and events contradict each other, an event is
  under way: the search waits at most 15 ms, and at most a tenth of the time overall. If none arrives, the remembered program stays the sender as
  long as it is still on the port; if nobody holds it, the table is read once more. When the events lag behind by more than 100 ms, the table takes
  precedence; they are still processed, in order. The mapping only has to start over when the driver may have dropped events.
- **Shared UDP port:** Windows reports a connection to a remote only once. When a verdict becomes invalid (rules changed, two minutes of silence),
  the engine therefore searches on with the program it was made for; as long as that one holds the port, it remains the sender. 32 connections are
  recorded per port. A program with more of them only displaces its own, and from then on it is the most likely sender to unknown remotes.
- **Measured socket events (Windows 11 26300, WinDivert 2.2.2):** UDP: BIND, then one CONNECT with the same endpoint per new remote, and two CLOSE
  when closing. Every packet WinDivert injects again shows up once more as CONNECT with PID 4 and a foreign endpoint; that is not an owner. A socket
  for both address families reports BIND for IPv4 and IPv6 with the same number. TCP: BIND, CONNECT with an endpoint of its own (the bound socket is
  given as ParentEndpoint), one CLOSE each. A listener for both families reports LISTEN for IPv6 only. When another filter blocks the connection,
  such as Windows Firewall, no CLOSE ever follows for it: outgoing only that of the socket, incoming none at all after the ACCEPT. TCP connections
  therefore count towards their socket; otherwise entries would stay forever. The driver does not report a failed bind.
- **Its test:** FakeWindows.cs imitates sockets, port tables and events. Two random tests check random sequences, every packet against its true
  sender: “Sockets: Zufall” with shared ports, “Zufall mit Rückstand und Regeländerungen” with late or missing events. For longer runs it is enough
  to change the seeds there.
- **Starter:** the source is UTF-8 without a BOM; without `/utf-8` the compiler read it as Windows-1252 and garbled the “ß” of the German message. A
  static_assert prevents a repeat. If SnitchBox.exe is missing (interrupted setup), the message now names the next step.
- **Setup:** if the first installation fails, the program folder created for it disappears as well (FileSwap.Discard only deletes it when it is
  empty).
- **Counter:** if its driver handle ends unexpectedly, the log says so (so far only the data volumes stopped).
- **Screen readers:** list rows have a ToString(); sections, drop-downs and text boxes have an AutomationProperties.Name.
- **Small screens:** rule editor and alert window leave room for the scroll bar (Ui.SpareScrollBar); Windows 11 otherwise puts it on top of the
  content.
- **Drop-downs:** the Windows 11 template has no surface next to the text of an entry, so clicks there went nowhere. Styles.xaml adds one.

## Open
- The counter reads every packet and thereby limits the throughput (test VM: about 1.5 Gbit/s, about 4 without it). To look into: another way to
  count volumes.
- SNI evaluation with DoH; recognize DoH/DoT servers (encrypted DNS bypasses host names and blocklists).
- Names from the TLS handshake (SNI) as a choice among the DNS names of an address, so that shared addresses become unambiguous (Build 47).
- Deliberately not implemented (user’s decision): protection while SnitchBox is not running (persistent WFP filters at boot time).
