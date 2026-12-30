# SnitchBox für Windows

[English](README.md) · **Deutsch**

Firewall nach dem Vorbild von Little Snitch (macOS) für Windows 11 x64 – WPF/.NET 10, ohne Installation.
Sie zeigt, welches Programm sich wohin verbinden will, hält die Verbindung an und lässt dich erlauben oder verbieten.

![SnitchBox-Netzwerkmonitor: Verbindungen je Programm mit Zustand, Gegenstelle, Port und Datenmengen](docs/screenshots/de/network-monitor.png)

**Download:** unter [Releases](../../releases) – `SnitchBox-Setup.exe` (Installer, richtet bei Bedarf die .NET Desktop Runtime 10 ein)
oder `SnitchBox.exe` (eine Datei, braucht die .NET Desktop Runtime 10). Beide brauchen Administratorrechte und sind nicht signiert
(Windows SmartScreen: „Weitere Informationen“ → „Trotzdem ausführen“).

<a href="https://ko-fi.com/C5H12AP4UV"><img src="src/SnitchBox/kofi.png" alt="Buy me a coffee (Ko-fi)" width="200"></a>

## Bildschirmfotos

<table>
  <tr>
    <td align="center" width="38%"><img src="docs/screenshots/de/alert.png" alt="Verbindungswarnung: Microsoft Edge möchte sich verbinden – Signatur von Windows geprüft, Geltungsbereich und Gültigkeit der Entscheidung"><br><sub>Rückfrage bei jeder neuen Verbindung, die Signatur des Programms prüft Windows</sub></td>
    <td align="center"><img src="docs/screenshots/de/world-map.png" alt="Netzwerkmonitor mit Live-Weltkarte: Gegenstellen je Land, gerade übertragende Verbindungen kräftig"><br><sub>Live-Weltkarte aller Gegenstellen je Land</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/de/rules.png" alt="Regelliste nach Art gruppiert: Browser und Windows-Programme, Verbote rot"><br><sub>Regeln nach Art gruppiert – Verbote in Rot</sub></td>
    <td align="center"><img src="docs/screenshots/de/trace-route.png" alt="Wohin sendet Microsoft Edge? Alle Ziele mit Land, Hops und Datenmenge, Wege auf der Weltkarte"><br><sub>„Wohin sendet dieses Programm?“ – alle Ziele auf einmal verfolgt</sub></td>
  </tr>
</table>

<sub>Aufgenommen in einer Test-VM (Windows 11, Build 46).</sub>

## Funktionen

- Warnfenster je neuer Verbindung: Programm (mit von Windows geprüfter Signatur: gültig, ungültig oder nicht signiert), Hostname, Port; Gültigkeit (Einmal … Für immer) und Reichweite (jede Verbindung, Port, Domain, Host)
- Betriebsarten: Warnmodus, Stiller Modus „alles erlauben“ / „alles verbieten“, „Internet sperren“ (jede Verbindung ins Internet verboten – auch gegen Erlauben-Regeln –, das lokale Netz bleibt nutzbar; bestehende Internetverbindungen werden getrennt); Netzwerkfilter ein/aus (mit Warnung vor dem Ausschalten und Beenden)
- Windows-Dienste in svchost.exe einzeln sehen und regeln (z. B. Telemetrie „DiagTrack“ verbieten, Windows Update behalten)
- „Windows-Telemetrie sperren“ mit einem Schalter (Blocklisten-Seite): verbietet den Dienst DiagTrack sowie CompatTelRunner, DeviceCensus
  und wsqmcons, auf Wunsch auch die Fehlerberichte (Dienst WerSvc, WerFault, wermgr) – über Programme und Dienste statt Hostnamen, also
  auch bei neuen Adressen. Die Regeln stehen in der Regelliste und lassen sich einzeln abschalten; Windows Update und Virenschutz bleiben erlaubt
- Regelliste und Netzwerkmonitor nach Art gruppiert, mit Überschriften – KI, Browser, Office und Kreativ, Entwicklung, VPN und Sicherheit, Kommunikation, Musik und Medien, Spiele, Treiber und Hardware, Windows, andere Programme; ausgeblendet wird nichts, und die Gruppierung lässt sich in den Einstellungen abschalten
- Windows-Programme mit verständlichem Namen und Symbol: „Windows-Diensthost“ statt svchost.exe, „Startmenü“, „Windows-Suche“, „Telemetrie: Kompatibilität“ (CompatTelRunner.exe), „Tipps und Vorschläge“ und viele mehr; Programme ohne eigenes Symbol bekommen eines nach ihrer Art (System, Oberfläche, Suche, Einstellungen, Sicherheit, Telemetrie, Tipps/Werbung, Installation, Kommandozeile)
- Bekannte Apps auf einen Blick: Claude, Claude Code, ChatGPT, Google Chrome, Brave, Firefox, Microsoft Edge, Visual Studio Code, Visual Studio, NordVPN, Microsoft Office (mit OneDrive, dem neuen Outlook und Teams), Adobe Creative Cloud, Adobe Acrobat, Git, GitHub CLI, GitHub Desktop, NVIDIA (Treiber, DLSS-Updater, NVIDIA App), Steam samt Spielen, Discord, Spotify, Apple Music und iTunes erscheinen mit Namen und Symbol (Git und GitHub CLI auch als portable Kopie an beliebigem Ort, Steam-Spiele in jeder Bibliothek mit Spielnamen) – samt ihren Updatern („Google Updater“ statt „updater.exe“) und Hilfsprogrammen, gekennzeichnet durch ein kleines Abzeichen
- Regeln je Programm: Erlauben/Verbieten, aus-/eingehend, Hosts, Domains, Adressbereiche, lokales Netz, DNS-Server des Systems, Ports, TCP/UDP, Priorität, Gültigkeit, Profile
- Profile wechseln automatisch je Netzwerk (etwa „Zuhause“ am eigenen Router, „Unterwegs“ überall sonst); ein von Hand gewähltes Profil gilt bis zum nächsten Netzwerkwechsel
- Verbieten wirkt sofort: bestehende Verbindungen, die eine Regeländerung neu verbietet, werden getrennt (IPv4 und IPv6)
- Netzwerkmonitor: jeder Verbindungsaufbau je Programm und Gegenstelle, Datenmengen und aktuelle Rate je Programm, Datenmengen je Gegenstelle (Rate im Tooltip), Gesamtdatenrate, Regel direkt aus einer Zeile
- Verlauf des Netzwerkmonitors über Neustarts (voreingestellt 30 Tage, einstellbar oder aus), Datenmenge je Tag als Balkendiagramm, ein
  Suchfeld (Programm, Gegenstelle, Adresse, Port, Land, Zustand) und eine Live-Weltkarte aller Gegenstellen je Land
- „Wohin sendet dieses Programm?“: ein Programm im Netzwerkmonitor wählen und alle seine Ziele auf einmal verfolgen – eine Liste mit
  Land, Hops, Zeit und Datenmenge und alle Wege zusammen auf der Weltkarte (das gewählte Ziel hervorgehoben)
- Route verfolgen zu jeder Gegenstelle (wie tracert, aber in etwa 2 Sekunden): jeder Hop mit Adresse, Routername und drei Antwortzeiten; auf Wunsch auf einer Weltkarte mit den Ländern der Router – die Ländertabelle (DB-IP, rund 9 MB) wird erst geladen, wenn du die Karte einschaltest; die Länder ermittelt SnitchBox auf dem PC, dafür geht keine Adresse an einen Dienst
- Blocklisten abonnieren (.lsrules, hosts-Dateien, Domainlisten), tägliche Aktualisierung; Import/Export von .lsrules. Je Liste der Stand
  laut Herausgeber (über ein Jahr alt: Warnung) und die gesperrten Verbindungsversuche; im Netzwerkmonitor ein eigenes Abzeichen „Liste“.
  Erkennt Tracker hinter DNS-Aliasen (CNAME) und warnt, wenn eine Liste Windows Update oder den Virenschutz sperrt
- Symbol im Infobereich, Start beim Anmelden über die Aufgabenplanung (ohne UAC-Rückfrage)
- Solange nicht gefiltert wird (Netzwerkfilter aus oder Treiber läuft nicht), zeigen Infobereich und Taskleiste ein rotes Schild mit weißem Kreuz
- Oberfläche in 12 Sprachen

Technik: Der Treiber WinDivert 2.2.2 (third_party/windivert, unverändert aus dem offiziellen Release, LGPLv3) leitet TCP-Verbindungsaufbau
und UDP durch das Programm. Die Entscheidung trifft der plattformunabhängige Kern (src/SnitchBox.Core).
Der Filter wirkt nur, solange SnitchBox läuft; endet das Programm, läuft der Verkehr ungefiltert weiter.

## Bauen und ablegen

- Windows: `powershell -ExecutionPolicy Bypass -File build-windows.ps1` · Mac: `./build-windows.sh` (zeichnet zusätzlich das Symbol neu).
  Beide zählen BUILD_NUMBER hoch und führen vorher die Kern-Tests aus (`dotnet run --project tests/SnitchBox.Tests`), unter Windows auch die
  der Oberfläche (`dotnet run --project tests/SnitchBox.UiTests`: echte Fenster auf einem unsichtbaren Desktop, ohne Treiber und mit eigenem Datenordner).
- `dist/SnitchBox.exe` – eine Datei, braucht die „.NET Desktop Runtime“ 10 oder neuer (fehlt sie, bietet Windows den Download an). Empfohlen.
  Dazu `dist/SnitchBoxStart.exe`, der native Starter (gebaut mit dem C++-Compiler von Visual Studio, Arbeitslast „Desktopentwicklung mit C++“).
- `dist/SnitchBox-Standalone/` – läuft ohne .NET-Installation; die WPF-Bibliotheken liegen neben der .exe.
- `dist/SnitchBox-Setup.exe` – kleiner Installer (rund 1 MB, nur von build-windows.ps1 gebaut) für andere PCs, siehe unten.

## Installer für andere PCs

`SnitchBox-Setup.exe` läuft auf jedem Windows 10/11 x64 ohne Vorbereitung (.NET Framework 4.x ist dort eingebaut) und fragt nach
Administratorrechten. Er
- legt SnitchBox nach `C:\Program Files\SnitchBox` (nur für Administratoren beschreibbar),
- lädt bei Bedarf die .NET Desktop Runtime 10 von Microsoft (`aka.ms/dotnet/10.0/…`, neuester Patch) und installiert sie still – nur wenn
  die Datei gültig von Microsoft signiert ist; ohne Internet bietet er die Download-Seite an,
- legt wahlweise Verknüpfungen im Startmenü und auf dem Desktop an, richtet den Autostart ein und startet SnitchBox,
- lädt und schreibt bei einer Aktualisierung erst alles Neue, während SnitchBox weiter filtert, beendet es dann nur für den Austausch und startet
  es wieder; scheitert ein Schritt, gilt wieder der bisherige Stand, und die Meldung sagt, ob SnitchBox läuft,
- trägt sich in „Apps“ ein; dort (oder mit dem Knopf „Deinstallieren“) wird SnitchBox wieder entfernt, auf Wunsch samt Regeln.

Ohne Fenster (z. B. Softwareverteilung): `SnitchBox-Setup.exe /quiet` installiert mit Startmenü-Verknüpfung und Autostart,
`SnitchBox-Setup.exe /uninstall /quiet` entfernt SnitchBox (Regeln bleiben); Protokoll in `%TEMP%\SnitchBox-Setup.log`, Rückgabe 0 = Erfolg.
Läuft der Installer als SYSTEM, gilt der Autostart für jedes Administratorkonto.
Der Installer ist nicht signiert: aus dem Internet geladen, warnt Windows SmartScreen beim ersten Start („Weitere Informationen“ → „Trotzdem ausführen“).
- Beide entpacken beim Start nichts nach %TEMP%. (Bis Build 12 tat die eigenständige Fassung das; was dort unter `%TEMP%\.net\SnitchBox` liegt, kann weg.)
- Ablage: am besten `C:\Program Files\SnitchBox`. SnitchBox läuft mit Administratorrechten; liegt die .exe in einem Ordner, in den auch
  gewöhnliche Programme schreiben dürfen (z. B. Dokumente, Downloads, `C:\Tools`), könnten diese sie austauschen. SnitchBox warnt davor beim
  Einrichten des Autostarts, einmal je Build beim Start (wenn ein bestehender Autostart so eine Datei startet) und in den Einstellungen.
  Nach dem Umzug den Autostart aus- und wieder einschalten, damit er die neue Datei startet.

## Sprachen, Start-Parameter und Daten

Sprachen: Deutsch, Englisch, Französisch, Spanisch, Italienisch, Portugiesisch (Brasilien), Polnisch, Türkisch, Russisch, Japanisch,
Chinesisch (vereinfacht), Koreanisch – Standard ist die Windows-Sprache, umstellbar unter Einstellungen → Sprache (wirkt sofort).
Deutsch und Englisch stehen im Code (`Loc.T`/`Loc.F`), die übrigen in `src/SnitchBox.Core/Lang/<code>.json` (englischer Text → Übersetzung).
Neue oder geänderte Texte: `python scripts/extract_strings.py` erneuert die Vorlage `Lang/_source.json` und listet fehlende Übersetzungen;
die Build-Skripte brechen ab, solange eine Sprache unvollständig ist.

Start-Parameter: `--appearance light|dark`, `--lang de|en|fr|es|it|pt|pl|tr|ru|ja|zh|ko`, `--tray`, `--demo` (erfundene Verbindungen ohne Treiber, Daten getrennt in `%ProgramData%\SnitchBox\demo`).
Daten und Protokoll: `%ProgramData%\SnitchBox\` (config.json, log.txt, blocklists\, driver\). Der Ordner ist nur für Administratoren beschreibbar;
SnitchBox stellt das bei jedem Start sicher: Fremde Einträge (von anderen Programmen angelegt) werden als `%ProgramData%\SnitchBox.unsicher-…`
beiseitegeschoben, Verknüpfungen entfernt. Lässt sich der Ordner nicht absichern (z. B. weil ein anderes Programm Dateien darin offen hält),
startet SnitchBox nicht und nennt den betroffenen Eintrag.
Zurück zu Build 12: Build 13 stellt die Werksregeln um, was Build 12 nicht lesen kann; der vorherige Stand liegt in `config.json.vor-werksregeln-2`.
Zurück zu Build 51 oder älter: Diese kennen Ausnahmen, hinter die eine andere Regel zurücktritt (siehe unten), nicht. Dort zählen beide Regeln gleich, meist
gilt also wieder das Verbot – auch nach erneuter Aktualisierung, bis du die Ausnahme noch einmal sicherst.

## Verhalten, das man kennen sollte

- Lässt sich das Programm einer Verbindung nicht ermitteln, gilt die Antwort im Warnfenster nur für diesen Versuch: eine Regel ohne Programm gälte für alle Programme.
- Werksregeln: DNS darf jedes Programm nur zu den DNS-Servern des Systems (aus den Netzwerkeinstellungen), DHCP nur ins lokale Netz.
  Die Regel für den Windows-Kern („System“) gilt nur für ihn selbst, nicht für Dateien, die zufällig System heißen.
  Alle Windows-Dienste laufen als svchost.exe und sind über eine Werksregel gemeinsam erlaubt.
  Windows Update und der Viren- & Bedrohungsschutz (Microsoft Defender) haben je eine eigene Werksregel; ihre Programme (z. B.
  SIHClient.exe, MpCmdRun.exe) erkennt SnitchBox nur an ihrem geschützten Windows-Ort und zeigt den Namen des Bestandteils in Regeln,
  Netzwerkmonitor und Warnfenster.
- Lokaler DNS-Resolver (als DNS-Server ist 127.0.0.1, ::1 oder eine eigene Adresse eingetragen, z. B. dnscrypt-proxy, AdGuard):
  Seine Anfragen nach draußen fragt SnitchBox einmal nach (die Werksregel öffnet Port 53 dann nicht für jeden Server).
- Blocklisten sperren auch Programme, denen „jede Verbindung“ erlaubt ist. Vorrang haben nur Erlauben-Regeln mit hoher Priorität
  oder für genau diesen Host, diese Domain oder Adresse; der Grund im Netzwerkmonitor nennt dann die übergangene Liste
  („… – übergeht Blockliste …“).
- Eine eigene Regel für genau dieselben Verbindungen geht der eines Regelpakets („Windows-Telemetrie sperren“) vor, solange sie gilt; läuft sie ab
  oder schaltest du sie aus, gilt wieder das Paket. Genauso setzt „für zehn Minuten erlauben“ ein eigenes dauerhaftes Verbot nur für diese Zeit
  aus. Fasst du eine solche Ausnahme später enger oder weiter, gilt sie, wo sie greift, und sonst die ältere Regel. Endet eine befristete Regel,
  trennt SnitchBox bestehende TCP-Verbindungen, für die danach ein Verbot gilt.
- Einträge aus hosts-Dateien (und „denied-remote-hosts“ in .lsrules) sperren genau diesen Hostnamen, Domains (Domainlisten, `||domain^`,
  „denied-remote-domains“) auch alle Subdomains – wie bei Little Snitch. Tarnt sich ein Tracker als Subdomain der Seite (DNS-Alias,
  CNAME auf eine gelistete Domain), sperrt die Liste auch ihn („… – über Alias …“); für eigene Regeln zählen Aliase nicht.
- Eine Adresse, mehrere Namen (CDNs wie Google liefern www.google.com und www.gstatic.com über dieselben Adressen aus): Für welchen
  Namen eine Verbindung gedacht ist, lässt sich beim Verbindungsaufbau nicht erkennen. Ein Verbot über Host oder Domain setzt dann aus,
  wenn eine Erlauben-Regel mindestens gleichen Rangs (Priorität, Programm, Dienst) einen anderen Namen dieser Adresse ausdrücklich
  nennt – sonst sperrte „gstatic.com verbieten“ auch das ausdrücklich erlaubte google.com. Erlauben-Regeln für „jede Verbindung“ oder
  für Adressen heben ein Namens-Verbot nicht auf; Verbote mit hoher Priorität gelten weiter. Greift eine Regel über einen anderen als
  den angezeigten Namen, nennt der Grund ihn („… – gleiche Adresse wie www.gstatic.com“).
- Hostnamen stammen nur aus DNS-Antworten auf erlaubte, beobachtete Anfragen – und, ohne lokalen Resolver, nur von den DNS-Servern
  des Systems –, damit kein Programm einer Adresse einen falschen Namen geben kann. Bei verschlüsseltem DNS (DoH) erscheint die IP-Adresse.

## VPN

- Regeln und Blocklisten gelten mit und ohne VPN gleich: SnitchBox sieht die Verbindungen der Programme mit ihrem echten Ziel.
  Den verschlüsselten Tunnel zum VPN-Server bauen NordLynx/WireGuard und OpenVPN-DCO im Windows-Kern auf („System“, von der
  Werksregel erlaubt); VPN-Programme mit eigenem Tunnelprozess fragt das Warnfenster beim ersten Verbinden.
- Die Datenrate in der Kopfzeile zählt VPN-Adapter nicht mit – ihr Verkehr läuft verschlüsselt noch einmal über den echten Adapter.
- „Internet sperren“ sperrt auch den VPN-Tunnel, denn der VPN-Server liegt im Internet. Ist ein VPN verbunden, fragt SnitchBox vorher
  nach. Manche VPN-Programme sperren dann zusätzlich das lokale Netz (etwa NordVPN mit Kill Switch oder „Unsichtbarkeit im LAN“).
  Netze von VPN- und Tunneladaptern zählen nie als lokales Netz.

## Grenzen

- Windows für ARM wird nicht unterstützt – etwa UTM, Parallels oder VMware Fusion auf einem Mac mit Apple-Chip oder PCs mit
  Snapdragon: Den Netzwerktreiber (WinDivert) gibt es nur für x64, und Windows für ARM lädt keine x64-Treiber. SnitchBox sagt
  das beim Start.
- Nicht gefiltert: ICMP, Verkehr am eigenen Rechner (Loopback), eingehendes UDP sowie eingehende Verbindungen auf Ports, auf denen kein
  Programm lauscht (Portscans, Weiterleitungen an virtuelle Maschinen) – darüber entscheidet die Windows-Firewall.
- Das Programm zu einer Verbindung ermittelt SnitchBox über den lokalen Port (Socket-Ereignisse, Port-Tabellen von Windows). Gegen
  Schadsoftware, die schon als derselbe Benutzer läuft und Ports gezielt neu belegt, ist das kein vollständiger Schutz. Teilen sich zwei
  Programme einen UDP-Port (etwa 5353) und sprechen sie mit derselben Gegenstelle, lassen sie sich nicht unterscheiden.
- SnitchBox prüft und zählt jedes Paket. Sehr schnelle Netze bremst das: In einer Test-VM liefen damit rund 1,5 GBit/s durch.
- SnitchBox läuft mit Administratorrechten, aber in der Umgebung des Benutzers. Manche Umgebungsvariablen lassen die .NET-Laufzeit
  fremden Code laden (Profiler `CORECLR_*`/`COR_*`, `DOTNET_DiagnosticPorts`, `DOTNET_ADDITIONAL_DEPS` …), und jedes Programm darf sie setzen.
  Deshalb starten Startmenü, Desktop-Verknüpfung und Autostart `SnitchBoxStart.exe`: einen kleinen nativen Starter ohne .NET, der alle
  Variablen `CORECLR_*`, `COR_*`, `COMPlus_*`, `DOTNET_*` und `COREHOST_*` entfernt und dann `SnitchBox.exe` startet. Direkt mit solchen Variablen
  gestartet, warnt SnitchBox. Beide Dateien gehören zusammen.

Details zum Original, zur Technik und zu den Änderungen je Build: [docs/RE-NOTES.de.md](docs/RE-NOTES.de.md).

## Lizenz

Eigener Code: MIT-Lizenz (siehe [LICENSE](LICENSE)). WinDivert 2.2.2 in `third_party/windivert` behält seine eigene Lizenz
(LGPLv3 oder GPLv2, siehe [third_party/windivert/LICENSE](third_party/windivert/LICENSE)).
Weltkarte: made with Natural Earth – free vector and raster map data @ naturalearthdata.com (gemeinfrei, siehe
[third_party/naturalearth](third_party/naturalearth/README.md)). Länder der IP-Adressen (nur nach dem Herunterladen im Fenster „Route verfolgen“):
[IP Geolocation by DB-IP](https://db-ip.com), „IP to Country Lite“, Lizenz CC BY 4.0.
Little Snitch ist eine Marke der Objective Development Software GmbH. SnitchBox ist ein unabhängiges Projekt; übernommen sind nur
das Bedienkonzept und das offene `.lsrules`-Format, kein Code und keine Grafik.
