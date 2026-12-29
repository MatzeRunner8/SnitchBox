# Prüfbericht zur Fehlerbehebung – SnitchBox für Windows

Stand: 29. Dezember 2026 · **1.0.1 Build 53** · Ausgangspunkt 1.0.1 Build 51

Grundlage ist ein unabhängiger Prüfbericht über Build 51 mit 16 Befunden (7 × P1, 9 × P2) und 7 weiteren Verbesserungsvorschlägen. Dieses Dokument
hält fest, was davon zutraf, was geändert wurde, wie es geprüft ist – und was ungeprüft bleibt.

## Kurzfassung

- Alle 16 Befunde trafen zu, sind behoben und getestet – 04 und 07 auch mit geladenem Treiber und echten Verbindungen.
- Alle 7 Verbesserungen sind umgesetzt und getestet, dazu Installation, Aktualisierung und Entfernen auf einem frischen Windows.
- Diese Prüfung in einer Test-VM brachte sieben weitere Fehler ans Licht, alle sind behoben. Der wichtigste steckt in jeder bisherigen Fassung: Ein verbotenes
  Programm kam durch, wenn es denselben lokalen Port benutzte wie kurz zuvor ein erlaubtes.
- 1516 Kern-Tests (bisher 521) und 717 Prüfungen der Oberfläche bestehen in Debug und Release, 0 Fehlschläge. Kein alter Test wurde entfernt
  oder abgeschaltet.
- Core, App, Tests, Starter und Setup übersetzen ohne Compilerwarnung.
- **Nicht geprüft** sind die Ausführung auf ARM, der Bau unter macOS, VPN-Programme mit eigenem Filter und der Betrieb über Tage (Liste unten).

## Ausgangsstand

| | |
|---|---|
| Version | 1.0.1 Build 51 |
| Git-Stand | Branch `main`, Commit `d5260932d4a050f2d395512590138886516ad60c`, ein lokaler Commit vor `origin/main`, Arbeitsverzeichnis sauber |
| Tests vor den Änderungen | 521 von 521 bestanden (Debug und Release) |
| Vergleichsstand | unveränderte Kopie von Build 51 außerhalb des Projekts; die neuen Kern-Tests liefen auch gegen sie |

Bedeutung der Zeichen: ✅ behoben und getestet · 🟡 behoben, teilweise getestet · 🔵 bereits behoben oder begründet widerlegt · 🔴 offen oder Test
fehlgeschlagen. 🔵 und 🔴 kommen nicht vor; kein Befund wurde verworfen.

## Die 16 Befunde

„Vorher“ nennt, wie viele der neuen Kern-Prüfungen mit dem unveränderten Build 51 fehlschlagen. So ist belegt, dass sie den Fehler wirklich erkennen.

| Nr. | Prio | Befund | Status | Vorher |
|---|---|---|---|---|
| 01 | P1 | Temporäre Lesesperre ersetzt die Konfiguration | ✅ | 35 |
| 02 | P1 | Aufräumen löscht eigene Regeln, die ein Paket abdeckt | ✅ | 108 |
| 03 | P1 | Zusammenfassen zweier Hostregeln ändert das Urteil | ✅ | 12 |
| 04 | P1 | Befristete Entscheidung überlebt ihre Frist | ✅ | 16 |
| 05 | P1 | Regeldokument leert ein bestehendes Abo | ✅ | 6 |
| 06 | P1 | Fehlgeschlagenes Speichern gilt als Erfolg | ✅ | 10 |
| 07 | P1 | Alter Regelsatz sieht schon die neuen Einträge | ✅ | 4 |
| 08 | P2 | Export verliert Profil und Ablaufdatum | ✅ | 25 |
| 09 | P2 | Alter DNS-Alias bleibt ohne Namen wirksam | ✅ | 10 |
| 10 | P2 | Monitor und Route verwenden eine frühere IP | ✅ | 3 |
| 11 | P2 | Alte Sitzungen kehren nach dem Ausschalten des Verlaufs zurück | ✅ | 9 |
| 12 | P2 | Erste Nachfrage beim Start bleibt unbemerkt | ✅ | Oberfläche¹ |
| 13 | P2 | Verspätete Antwort legt eine dauerhafte Regel an | ✅ | 12 |
| 14 | P2 | Anzahl und Wartestatus im Monitor falsch | ✅ | 10 |
| 15 | P2 | Trefferzahlen fehlen oder gehen beim Beenden verloren | ✅ | 7 |
| 16 | P2 | Anzeigeoption löst bei „Einmal“ neu aus | ✅ | Oberfläche¹ |

¹ Diese Fehler lagen in der App, nicht im Kern. Zur Gegenprobe wurde in einer Kopie das alte Verhalten für 11, 12, 15, 16, V2 und V4 wieder eingebaut:
20 von 41 Prüfungen des App-Ablaufs schlugen dann fehl, genau bei diesen Nummern.

### 01 · Konfiguration

- **Ursache.** `Store.Load` behandelte „Datei gerade gesperrt“ wie „Datei unbrauchbar“ und lieferte Werkseinstellungen; die Sicherung scheiterte an derselben
  Sperre, und das nächste Speichern überschrieb die eigenen Regeln. `null` in der Datei führte beim Start zu einer Ausnahme.
- **Korrektur.** Drei Fälle werden getrennt: keine Datei (erster Start), nicht lesbar (rund drei Sekunden lang neue Versuche, dann eine Rückfrage „Erneut
  versuchen?“ – SnitchBox startet nie mit Werkseinstellungen über einer vorhandenen Datei) und beschädigt. Dann entsteht zuerst eine Sicherung
  `config.json.defekt-…` mit genau den gelesenen Bytes; gelingt sie nicht, startet SnitchBox nicht. Danach gilt der brauchbare Rest, jede Regel und jede
  Einstellung für sich. Eine Regel mit unbrauchbaren Angaben kommt ausgeschaltet zurück, nie weiter gefasst als vorher; fehlende oder beschädigte Werksregeln und
  Profile, an denen noch Regeln hängen, entstehen wieder. Der Nutzer erfährt, was fehlt und wo die Sicherung liegt. Scheitert das Speichern, holt SnitchBox es nach.
- **Tests.** Gesperrte, kurz gesperrte, fehlende, abgeschnittene und leere Datei, `null` an jeder Stelle, unbekannter Wert in Regel oder Einstellung,
  doppelte Angaben, unmögliche Kennungen und Verweise im Kreis, gescheiterte Sicherung, gescheitertes und nachgeholtes Speichern; in der App der Start mit gesperrter Datei samt Rückfrage.

### 02 · Regelpakete

- **Ursache.** Beim Aufräumen durfte eine Paketregel eine eigene Regel „überflüssig“ machen; mit dem Ausschalten des Pakets verschwanden beide. Umgekehrt
  löschte der Regeleditor eine Paketregel, sobald man für dieselben Verbindungen etwas anderes festlegte. Lief diese Ausnahme ab, fehlte der Schutz,
  und der Schalter des Pakets stand weiter auf „an“.
- **Korrektur.** Paketregeln verdrängen keine eigenen Regeln und werden nicht mit ihnen zusammengefasst. Widerspricht eine eigene Regel einer gleichen des
  Pakets, tritt die Paketregel nur zurück (neues Feld `YieldsTo`): Sie gehört weiter zum Paket und wirkt wieder, sobald die eigene abläuft,
  abgeschaltet oder gelöscht wird. Ein Hinweis beim Sichern und der Tooltip in der Regelliste sagen das. Genauso weicht eine eigene dauerhafte Regel
  einer befristeten mit der Gegen-Aktion nur für deren Dauer – bisher wurde sie gelöscht. Mehrere Entscheidungen übereinander gelten jede bis zu ihrem Ende.
  Wird eine Ausnahme später enger oder weiter gefasst, gilt sie, wo sie greift, und sonst die ältere Regel. Eine geänderte Paketregel wird zur eigenen.
- **Tests.** Beide Reihenfolgen, Telemetrie- und Fehlerberichtspaket, Vergleich von Kennung, Notiz, Dienst und Aktion nach dem Ausschalten; Ausnahmen, die
  ablaufen, aufgehoben, zusammengefasst, abgeschaltet, gelöscht, weitergegeben oder auf 20 Arten anders gefasst werden; dazu zufällige Folgen von
  Entscheidungen, verglichen mit dem Regeleditor von Build 51.

### 03 · Zusammenfassen

- **Ursache.** Ein Verbot über einen Namen setzt aus, wenn ein anderer Name derselben Adresse ausdrücklich erlaubt ist. Bei einer gemeinsamen Regel für zwei Namen
  prüfte `RuleSet.Suspended` beide auf einmal; dadurch fiel die Ausnahme weg.
- **Korrektur.** Jeder Name zählt für sich. Damit ist es gleich, ob Namen in einer Regel stehen oder in mehreren. Das Aufräumen lässt außerdem eine Regel
  stehen, die allein eine Blockliste fernhält (bisher konnte „DNS-Server“ neben „jeder Server“ entfallen).
- **Tests.** Der Fall aus dem Bericht in beiden Reihenfolgen und mit hoher Priorität, Adresse und Name in einer Regel, dazu zufällige Regellisten: Urteile vor
  und nach Aufräumen, Einfügen und Fristende müssen gleich sein. Ein einmaliger Dauerlauf verglich 48 Millionen Urteile, keines wich ab.
- **Folge.** Hat eine Adresse mehrere Namen und sind sie alle verboten, gilt jetzt das Verbot; vorher setzten sich zwei solche Verbote gegenseitig aus.

### 04 · Befristete Regeln

- **Ursache.** Ein gemerktes Urteil verlängerte sich mit jedem Paket und kannte die Frist der Regel nicht. Abgelaufene Regeln wurden nur bei neuem Verkehr
  weggeräumt.
- **Korrektur.** Jedes Urteil trägt die früheste Frist der beteiligten Regeln; bis dahin darf es gemerkt werden, danach nicht mehr. Alle zwei Sekunden räumt die App
  Abgelaufenes weg, auch ohne Netzverkehr, und lässt bestehende Verbindungen trennen, für die danach ein Verbot gilt. Greift danach gar keine Regel, bleiben sie
  offen wie beim Löschen einer Regel; neue Versuche folgen der Betriebsart.
- **Tests.** Erlauben und Verbieten, Augenblick vor und nach dem Ablauf, Antwort im Warnfenster mit Frist, „Einmal“ ohne Frist, Ablauf ohne Verkehr, Ablauf
  zusammen mit einer anderen Änderung, Ende einer Ausnahme von einer eigenen Regel.
- **Test-VM.** Zwei bestehende Verbindungen (IPv4 und IPv6) enden spätestens 0,3 Sekunden nach der Frist, die eines nicht betroffenen Programms bleiben offen.
  Build 51 ließ alle weiterlaufen.

### 05 · Regeldokument als Blockliste

- **Ursache.** Ein Dokument galt als gültig, sobald es Regeln enthielt. Ein Abo übernimmt aber nur Listeneinträge – übrig blieb eine leere Liste.
- **Korrektur.** Ohne Einträge ist der Abruf ein Fehler, mit Hinweis auf „Importieren …“ in der Regelliste. Datei, Datum und Einträge bleiben. Bei gemischten Dokumenten
  gelten die Einträge, und die Liste nennt die Zahl der nicht übernommenen Regeln. Der Regelimport nimmt reine Regeldokumente weiter an.
- **Tests.** Reine Regelgruppe, Serverfehler, gemischtes Dokument, neues Abo.

### 06 · Speicherfehler bei Blocklisten

- **Ursache.** `SaveBlocklist` protokollierte Schreibfehler nur; Aktualisierung und Import meldeten Erfolg, und Speicher und Datei liefen auseinander.
- **Korrektur.** Erst die Datei, dann der Speicher: Neue Einträge gelten erst, wenn die Datei an ihrem Platz ist. Jeder Fehler lässt den alten Stand gelten und steht an
  der Liste. Beim Laden zählt, was wirklich in der Datei steht; passt es nicht zu den Angaben, wird ein Abo bald neu geladen. Je Liste läuft nur eine Aktualisierung.
  Sind beim Start mehrere Dateien gesperrt, wartet SnitchBox nur einmal.
- **Tests.** Gesperrte Datei beim Aktualisieren, Import und Start, Lösen der Sperre mit zweitem Versuch, abweichende Angaben, gleichzeitige Aktualisierungen,
  Abbruch mitten im Schreiben.

### 07 · Alter und neuer Listenstand

- **Ursache.** Alter und neuer Regelsatz verwiesen auf dieselben, inzwischen geänderten Mengen. Der Vergleich fand deshalb nie eine „neu verbotene“ Verbindung.
- **Korrektur.** Eine Aktualisierung ersetzt die Mengen, statt sie zu ändern; jeder Regelsatz behält den Stand, mit dem er entstand. Kopiert wird dabei nichts.
- **Tests.** Neue, entfallene und unveränderte Treffer, zwei Aktualisierungen hintereinander, Liste ein- und ausschalten.
- **Test-VM.** Spätestens 0,2 Sekunden nach „Jetzt aktualisieren“ sind die neu verbotenen Verbindungen getrennt (IPv4, IPv6 und eine über einen DNS-Alias), eine unbeteiligte
  bleibt offen. Build 51 trennte keine.

### 08 · Export und Import

- **Ursache.** Das Format `.lsrules` kennt weder Profil noch Frist; der Export ließ beides still weg. Bei genau einer markierten Regel exportierte die
  Oberfläche alle.
- **Korrektur.** Eigene Zusatzfelder für Profil, Frist, Regelpaket und Ausnahmen (`snitchbox-profile`, `-expires`, `-preset`, `-id`, `-yields`), die andere
  Programme überlesen. Vor dem Speichern nennt ein Hinweis Anzahl, Ausgelassenes (Regeln „bis zum Beenden“ und „bis zum Neustart“) und was andere Programme
  nicht kennen. Der Export nimmt genau die Auswahl. Beim Import entstehen fehlende Profile, und Doppeltes oder Abgelaufenes wird gezählt statt angelegt. Eine
  unlesbare Frist macht die Regel nicht dauerhaft: Sie kommt ausgeschaltet an. Ein Regelpaket kommt nur als Ganzes an; einzelne Regeln daraus werden zu eigenen.
- **Tests.** Hin- und Rückweg, Auswahl mit keiner, einer und zwei Regeln, Dateien ohne Zusatzfelder, fremde oder unvollständige Paketmarke, unlesbare Frist,
  Ausnahmen, widersprüchliche Verweise, große Dateien.

### 09 · DNS-Aliase

- **Ursache.** Namen und Aliasziele alterten in getrennten Listen.
- **Korrektur.** Aliase gehören zu ihrem Namen, eine neue Antwort ersetzt sie, und mit dem Namen verschwinden sie. Nutzt ein anderer Name denselben Alias, bleibt er.
- **Tests.** Ersetzen, Verdrängen, gemeinsamer Alias, Obergrenze, ganzer Weg vom DNS-Paket bis zum Urteil.

### 10 · Adresse im Netzwerkmonitor

- **Ursache.** Die Zeile behielt die erste Adresse, die Bewertung nutzte die letzte.
- **Korrektur.** Eine Zeile führt überall die zuletzt beobachtete Adresse: Anzeige, Weltkarte, Route und gespeicherter Verlauf.
- **Tests.** Wechsel der Adresse, IPv4 und IPv6, Speichern und erneutes Laden.

### 11 · Verlauf ausschalten

- **Ursache.** Beim Umschalten auf „Nur bis zum Beenden“ wurde die Datei gelöscht, die geladenen Zeilen blieben im Speicher.
- **Korrektur.** Verworfen wird, was aus früheren Sitzungen stammt – auch in Zeilen und an Tagen, die Altes und Neues enthalten. Der Rest dieser Sitzung bleibt.
- **Tests.** Reine und gemischte Zeilen, derselbe Tag, Wiedereinschalten, „Verlauf leeren“; in der App die Bedienung bis in die Datei.

### 12 · Erste Nachfrage beim Start

- **Ursache.** Der Filter lief, bevor die Oberfläche zuhörte. Ein weiterer Versuch zur selben Nachfrage meldet sich nicht noch einmal.
- **Korrektur.** Die App meldet sich zuerst an, startet dann den Filter und gleicht zum Schluss einmal ab.
- **Tests.** In der App: Nachfrage während und vor der Anmeldung, genau ein Fenster, danach die nächste.

### 13 · Verspätete Antwort

- **Ursache.** Die Regel wurde angelegt, bevor geprüft war, ob es die Nachfrage noch gibt.
- **Korrektur.** Erst die Prüfung, unter derselben Sperre. Antworten auf erledigte oder unbekannte Nachfragen ändern nichts.
- **Tests.** Moduswechsel, Profilwechsel, Erledigung durch eine Liste, doppelte Antwort, unbekannte Nummer; in der App ein Klick im selben Augenblick.

### 14 · Zähler und Wartestatus

- **Ursache.** Aufnahme und Antwort zählten beide. Die Obergrenze von 100 Nachfragen griff erst, nachdem die Zeile schon als wartend eingetragen war.
- **Korrektur.** Ein Versuch zählt bei der Aufnahme, die Antwort trägt nur das Urteil nach. Eine Zeile wartet, solange eine ihrer Nachfragen offen ist. Bei voller
  Warteschlange steht der Grund in der Zeile, und ein späterer Versuch fragt.
- **Tests.** 1, 100 und 101 Versuche, mehrere Versuche zu einer Nachfrage, mehrere Namen und Adressen, Leeren des Verlaufs bei offener Nachfrage.

### 15 · Treffer der Blocklisten

- **Ursache.** Entschied eine Liste eine offene Nachfrage, zählte niemand. Treffer standen nur im Speicher.
- **Korrektur.** Jeder wartende Versuch zählt einmal; reines Neubewerten zählt nicht. Gesichert wird alle fünf Minuten, beim Beenden und beim Abmelden, nie im
  Paketweg. Die offene Listenansicht frischt sich jede Sekunde auf.
- **Tests.** Erledigte Nachfrage, Warnung wegen Windows Update, gescheitertes Sichern mit Nachholen; in der App Beenden ohne weitere Bedienung und die offene Ansicht.

### 16 · Anzeigeoptionen

- **Ursache.** Reine Anzeigeoptionen liefen über denselben Weg wie Regeländerungen und verwarfen alle gemerkten Urteile.
- **Korrektur.** Gruppierung, Sprache, Dauer des Verlaufs, automatische Aktualisierung, gemerkte Netzwerke und Ähnliches werden gespeichert, ohne die Regeln neu
  aufzubauen. Ein Profilwechsel oder eine echte Regeländerung bewertet weiterhin neu.
- **Tests.** Im Kern die Einstellungen, in der App die tatsächlichen Bedienschritte.

## Die 7 weiteren Verbesserungen

| Nr. | Thema | Status | Umsetzung | Geprüft |
|---|---|---|---|---|
| V1 | Setup und Aktualisierung | ✅ | Laufzeit und neue Dateien zuerst, während SnitchBox filtert; dann geordnetes Beenden über ein Ereignis, das nur Administratoren und SYSTEM auslösen dürfen, Austausch durch Umbenennen, Einrichten, Start. Scheitert ein Schritt, gilt der alte Stand, SnitchBox läuft wieder, und die Meldung nennt Ursache und Zustand. Das Entfernen klappt auch, wenn SnitchBox hängt. | nachgestellter PC mit einem Fehler an jeder Stelle; Fenster des Setups in 12 Sprachen bei 100–200 %; Test-VM (siehe dort) |
| V2 | Anzeige des Filterstatus | ✅ | Endet die Empfangsschleife von selbst, schließt SnitchBox die Treiber-Handles sofort (sonst hinge das Netz), zeigt „kein Filter“ an und bietet den Neustart an. | nachgestelltes Schleifenende in der App; Test-VM: Handles des Treibers von außen geschlossen |
| V3 | Herunterladen der Listen | ✅ | Frist von 5 Minuten für den ganzen Abruf, Obergrenze von 60 MB beim Lesen gezählt, Abbruch möglich. | lokaler Webserver: ohne Längenangabe, mehrbyteiger Text, stockender Server, Abbruch |
| V4 | Listen aus Build 50 und älter | ✅ | Das Speicherformat ist gekennzeichnet. Abos lädt die tägliche Aktualisierung neu, bei importierten Dateien steht ein Hinweis. | Laden alter Dateien, Fälligkeit, Hinweis in der App |
| V5 | Kleine Bildschirme | ✅ | Spalten schrumpfen bis zu einer Mindestbreite, darunter rollt die Liste waagerecht; Leisten brechen um, niedrige Seiten rollen als Ganzes. | echte Fenster in 12 Sprachen und 4 Größen bis 753 × 397, Suche nach abgeschnittenen, überlappenden und unerreichbaren Elementen, bei 100 und 175 % |
| V6 | Hilfetext zum Vorrang | ✅ | Der Text nennt den wirklichen Vorrang: nur Erlauben-Regeln für genau diesen Host, diese Domain oder Adresse oder mit hoher Priorität. | Abgleich mit `RuleSet.Evaluate`, alle Sprachen |
| V7 | Compilerwarnungen | ✅ | Ursache behoben (Typ des optionalen Titels, unbenutztes Testfeld), nichts unterdrückt. `build-windows.ps1` zeigt neue Warnungen jetzt an, statt sie auszublenden. | sauberer Neuaufbau in Debug und Release |

### Nebenbei behoben

Beim Nachvollziehen fielen Fehler auf, die nicht im Prüfbericht stehen, aber dieselben Stellen betreffen und schon in Build 51 vorkamen:

- Eine Änderung ging verloren, wenn `config.json` beim Speichern gerade gesperrt war. Sie wird jetzt nachgeholt, spätestens beim Beenden.
- Eine befristete Regel aus dem Regeleditor löschte die dauerhafte für dieselben Verbindungen; nach Fristende galt keine von beiden (siehe 02).
- Nach dem Anhalten und Neustarten des Filters galten kurz zuvor freigegebene Versuche noch bis zu zwei Minuten als erlaubt.
- Ließ sich beim Start des Filters ein Hintergrundfaden nicht anlegen, blieb der Treiber offen, und das Netz hing.
- Beim Entfernen gesperrte Dateien merkt Windows zum Löschen beim Neustart vor, aber nur mit ihrem Pfad: Wer vor dem Neustart neu installierte, hätte dabei die
  neuen Dateien verloren. Sie bekommen jetzt vorher einen anderen Namen.
- Im Regeleditor wurden lange Beschriftungen in einigen Sprachen abgeschnitten.

## Tests

| Lauf | Ergebnis |
|---|---|
| Kern-Tests, Debug | **1516 bestanden, 0 fehlgeschlagen** (die bisherigen 521 eingeschlossen) |
| Kern-Tests, Release | **1516 bestanden, 0 fehlgeschlagen** |
| Oberfläche, Debug (100 und 175 %) | **717 bestanden, 0 fehlgeschlagen** |
| Oberfläche, Release (100 und 175 %) | **717 bestanden, 0 fehlgeschlagen** |
| Neue Kern-Tests gegen das unveränderte Build 51 | 169 bestanden, 269 fehlgeschlagen – die Befunde sind damit nachgestellt² |
| Fenster des Setups | 12 Sprachen, 100/125/150/175/200 %: nichts abgeschnitten oder überlappend (nur das Fenster, keine Installation) |
| Übersetzungen | 10 Tabellen vollständig (589 Texte, davon 41 neu und 52 im Setup); Platzhalter und Zeilenumbrüche stimmen überein |

² Ohne die 44 Prüfungen zum Ablauf des Setups und die zum Herunterladen (V3): Dafür gibt es in Build 51 keinen vergleichbaren Code. Zwölf Abschnitte brachen in
Build 51 mit einer Ausnahme ab; ihre übrigen Prüfungen sind nicht mitgezählt.

Neu und dauerhaft im Projekt:

- `tests/SnitchBox.Tests/ReportTests*.cs` – je Befund eigene Abschnitte mit eigenem, leerem Datenordner; der Name jeder Prüfung beginnt mit der
  Nummer des Befunds
- `tests/SnitchBox.Tests/InstallerTests.cs` – Ablauf des Setups an einem nachgestellten PC, Fehler an jeder Stelle
- `tests/SnitchBox.UiTests/` – echte Fenster auf einem unsichtbaren Desktop, ohne Treiber und mit eigenem Datenordner: Abläufe der App, Hauptfenster und
  Dialoge in 12 Sprachen, hell und dunkel (dunkel auf Deutsch), vier Fenstergrößen

`build-windows.ps1` führt beide Testprogramme vor jedem Bau aus.

```
dotnet run --project tests/SnitchBox.Tests -c Release
dotnet run --project tests/SnitchBox.UiTests -c Release
```

### Funktionsbereiche

| Bereich | Abgedeckt durch |
|---|---|
| Regelprioritäten und -konflikte, Regelpakete | bisherige Kern-Tests, 02, 03 |
| Befristete Regeln | 02, 04 |
| Blocklisten, Aktualisierung, Datei- und Downloadfehler | 05–07, 15, V3, V4 |
| DNS, CNAME, IPv4 und IPv6 | bisherige Kern-Tests, 09, 10 |
| VPN-Erkennung, „Internet sperren“ | bisherige Kern-Tests (Erkennung der Adapter, Urteile); Test-VM mit einem Tunnel aus Bordmitteln |
| Profile und Netzwerkwechsel | bisherige Kern-Tests, 13, 16; Test-VM |
| Netzwerkmonitor und Verlauf | 10, 11, 14 |
| Import und Export | 08 |
| Speichern, Laden, Wiederherstellen | 01, 06 |
| Gleichzeitige Zugriffe und Zustandswechsel | 01, 06, 12, 13, 15, V2 |
| Programmstart und -ende | 01, 12, 15 (Ablauf der App ohne Treiber); Test-VM: Autostart, Abmelden, Neustart |

## Builds

| Build | Ergebnis |
|---|---|
| Core, App und Tests, Debug und Release (sauberer Neuaufbau) | erfolgreich, 0 Compilerwarnungen |
| `SnitchBox.exe` (eine Datei, .NET Desktop Runtime 10) | erfolgreich |
| `SnitchBox-Standalone` (ohne .NET-Installation) | erfolgreich, in der Test-VM gestartet |
| `SnitchBoxStart.exe` (nativer Starter, C++) | erfolgreich, 0 Warnungen (`/W4 /WX`) |
| `SnitchBox-Setup.exe` (.NET Framework, C# 5) | erfolgreich, 0 Warnungen (`-warn:4`); enthält App, Starter und alle Sprachen |
| ARM64-Testbuild (testsignierter Treiber, nur für Testgeräte) | erfolgreich gebaut, **nicht ausgeführt** |

Schlusslauf am 29. Dezember 2026: `build-windows.ps1` baute Build 53 ohne Fehler; beide Testprogramme liefen darin mit und bestanden. Verglichen per SHA-256 enthält
jedes Setup genau die Programme, die neben ihm liegen. In keiner Programmdatei stehen Pfade des Entwicklungsrechners.

**Verbleibende Warnungen.** Keine vom Compiler. Beim Veröffentlichen kann `NU1900` erscheinen: NuGet erreicht dann seine Datenbank mit Sicherheitshinweisen
nicht (hier hält die Firewall `dotnet.exe` zurück). Das Projekt benutzt keine NuGet-Pakete, daher ist die Meldung ohne Folgen; sie steht weiter in
`build/publish.log`.

## Gegenprüfung

Nach Abschluss der Korrekturen habe ich alle geänderten Dateien noch einmal vollständig gelesen. Zusätzlich haben drei getrennte KI-Prüfer den Stand
untersucht, jeder in einer eigenen Kopie, mit eigenen Nachstellungen und ohne meine Einschätzung zu kennen: einer den Kern, einer App und Setup, einer
zum Schluss alle Änderungen, die aus diesen beiden Prüfungen entstanden. Jeder Fund bekam, wo es sich nachstellen ließ, zuerst eine fehlschlagende Prüfung.

| Gefunden | Folge | Jetzt |
|---|---|---|
| Netzwerkmonitor baute bei langem Verlauf alle Zeilen auf (durch V5 neu) | Fenster stand bis zu 9 s still | nur sichtbare Zeilen, unter 1 s |
| Import verglich jede Regel mit jeder (durch 08 neu) | Netz stand bei 10.000 Regeln 9,5 s | rund 0,1 s |
| Import ließ eine eigene Regel weg, wenn das Paket eine gleiche hatte (durch 08 neu) | nach dem Ausschalten des Pakets fehlte sie | beide stehen nebeneinander |
| Paketschalter nach Import einzelner Paketregeln „an“ (durch 08 neu) | täuschte Schutz vor | Paket nur als Ganzes |
| Befristete Ausnahme vom Paket wirkte dauerhaft (auch Build 51) | Schutz fehlte unbemerkt | Paketregel tritt nur zurück |
| Befristete Regel löschte die eigene dauerhafte (auch Build 51) | nach Fristende galt keine | dauerhafte tritt nur zurück |
| Aufräumen entfernte „DNS-Server“ neben „jeder Server“ (auch Build 51) | eine Blockliste konnte die Namensauflösung sperren | bleibt |
| Änderung ging bei gesperrter `config.json` verloren (auch Build 51), auch bei zwei gleichzeitigen | Regel fehlte nach dem Neustart | wird nachgeholt |
| Rettung einer beschädigten Datei schaltete abgeschaltete Werksregeln ein und ließ Profile weg (durch 01 neu) | anderes Verhalten als eingestellt | Zustand und Profile bleiben |
| Fehlende Laufzeit wurde durch den eigenen Filter geladen (durch V1 neu) | Download konnte an SnitchBox scheitern | zweiter Versuch ohne Filter |
| Deinstallation brach ab, wenn SnitchBox hing (durch V1 neu) | SnitchBox ließ sich nicht entfernen | geht weiter, Hinweis auf Neustart |
| Zwei einzelne Empfangsfehler mit langem Abstand beendeten den Filter (durch V2 neu) | Filter unnötig aus | nur bei Fehlern ohne Unterbrechung |
| Infobereich während der Startmeldung schon bedienbar, überholte Fehlermeldung nach dem Neustart des Filters (durch 12 und V2 neu) | Fehlermeldung ohne Grund | Reihenfolge und Abfrage berichtigt |
| Links in der Weltkarte im Dunkelmodus | je nach Akzentfarbe kaum lesbar | Textfarbe des Fensters |

Der dritte Prüfer fand im so berichtigten Stand noch zwei mittlere und sechs kleine Fehler:

| Gefunden | Folge | Jetzt |
|---|---|---|
| Nachträglich enger oder weiter gefasste Ausnahme (durch 02 neu) | wirkte nicht mehr, auch „erlaubt statt verboten“ | gilt, wo sie greift |
| Zurückgetretene Erlauben-Regel hielt weiter eine Blockliste fern (durch 02 neu) | Tracker kam durch | zählt für nichts mehr |
| Kurze Entscheidung über einer längeren Ausnahme (durch 02 neu) | danach galt auch die längere nicht mehr, obwohl sie in der Liste stand | jede gilt bis zu ihrem Ende |
| Ausgewählte Regeln weitergegeben, darunter eine Ausnahme vom Paket (durch 08 neu) | Ausnahme wirkte nach dem Import nicht | wirkt |
| Entfernen mit hängendem SnitchBox (Verhalten wie in Build 51) | Meldung verschwieg den nötigen Neustart | Meldung nennt ihn |
| Entfernt, neu installiert, erst dann neu gestartet (auch Build 51) | Windows löschte die neuen Dateien | anderer Name vor dem Vormerken |
| Als SYSTEM ohne Laufzeit und ohne Internet (durch V1 neu) | SnitchBox beendet und nicht wieder gestartet | läuft weiter |
| Eine Prüfung zu 08 bemerkte ihren Fehler nicht | – | berichtigt |

Eine beschädigte Werksregel und eine Blockliste mit unmöglicher Kennung in `config.json` entstehen seitdem neu; 24.000 absichtlich beschädigte Dateien lasen sich ohne
Ausnahme. Beim Beheben des ersten Punkts fielen mir zwei weitere Randfälle auf: Eine aufgehobene Ausnahme hielt die ältere Regel noch zurück, und eine
dauerhafte Regel entfiel als Doppel, wenn über ihrer Ausnahme dasselbe noch einmal befristet gesichert wurde. Beide sind behoben.

Dazu kamen kleinere Punkte: Der Hinweis auf ein Regelpaket erscheint nur einmal, mehrere gesperrte Listen verzögern den Start nur einmal, die Ursache eines
gescheiterten Starts steht in der Meldung des Setups, und eine von Hand veränderte `.lsrules`-Datei kann nicht mehr bewirken, dass zwei Regeln voreinander
zurücktreten.

**Bemerken die Tests Fehler?** Ein Prüfer baute zur Probe 14 Fehler ein; 9 davon bemerkten die Tests. Für die übrigen fünf entstanden Prüfungen, oder der Weg wird
jetzt über die echten Bedienelemente geprüft. In die zuletzt geänderte Regel-Logik habe ich selbst 16 Fehler eingebaut. Vier davon blieben zuerst unbemerkt; mit
zusätzlichen Prüfungen werden alle 16 erkannt.

**Vergleich mit Build 51.** Dieselben zufälligen Regeln, Listen und Verbindungen liefen durch beide Fassungen:

| Vergleich | Umfang | Ergebnis |
|---|---|---|
| Urteile, gemischte Regeln | 3,6 Millionen | alle gleich |
| Urteile, gezielt mehrere Namen je Adresse | 7,2 Millionen | 11.266 anders (0,16 %), alle dort, wo Build 51 sich selbst widersprach (03) |
| Paketfolgen durch die Engine | 540.000 Schritte | alle gleich |
| Paketfolgen mit befristeten Regeln | 252.000 Schritte in 2.100 Folgen | 2 Folgen anders, beide durch das pünktliche Fristende (04) |
| Entscheidungen im Regeleditor | 1 Million zufällige Folgen, 43,8 Millionen Urteile | alle gleich, außer wo eine ältere eigene Regel gilt, die Build 51 gelöscht hatte (02) |
| Alle Folgen aus bis zu drei Entscheidungen | 526.932 Zustände | in jedem gilt die jüngste noch gültige |
| Aufräumen, Einfügen, Fristende | 48 Millionen Urteile | keines geändert |
| `config.json` und Listen, neu → Build 51 und zurück | 24 Regeln, 2 Listen, dazu 74 zufällige Regeln | gleich, nur `YieldsTo` fehlt nach Build 51 |

**Ressourcen und Threads.** Eine Million Listeneinträge laden in 277 ms (Build 51: 525 ms). In 40 Sekunden Dauerlast mit 13 Threads gab es keine Verklemmung und keine
Ausnahme, die längste Wartezeit im Paketweg lag bei 34 ms. Geschlossene Fenster werden freigegeben. Neu sind ein Zeitgeber im Hintergrund (alle zwei
Sekunden, meist ohne Arbeit) und ein wartender Faden für das Ende-Ereignis.

## Prüfung in der Test-VM

Zwei virtuelle Maschinen unter Hyper-V: ein frisches Windows 11 Enterprise 26H2 für SnitchBox und daneben ein kleines „Internet“ mit DNS, Servern für IPv4 und
IPv6, einem DNS-Alias, der Adresse einer Blockliste und dem anderen Ende eines VPN-Tunnels. Am Entwicklungsrechner änderte sich dabei nichts. Alles lief zuerst
mit Build 52 und nach den Korrekturen noch einmal mit dem endgültigen Build 53. Wo es darauf ankam, lief zum Vergleich auch Build 51.

| Bereich | Ergebnis |
|---|---|
| Erste Installation, still | Ohne .NET und ohne Internet: Fehler nach 1,6 s mit richtiger Meldung, nichts bleibt zurück. Mit Internet lädt das Setup die .NET-Laufzeit und ist nach 16 s fertig. |
| Installation im Fenster | Mit dem Laden der .NET-Laufzeit 28 s; Verknüpfungen, Autostart ohne Rückfrage der Benutzerkontensteuerung, Eintrag unter „Installierte Apps“, Begrüßung beim ersten Start |
| Standalone-Fassung | Läuft auf dem frischen Windows ohne .NET, Begrüßung nach 4 s; Nachfrage, Urteile (TCP und UDP, IPv4 und IPv6) und Beenden wie bei der installierten Fassung. Das Setup löst sie im laufenden Betrieb ab, Regeln und Einstellungen bleiben unverändert. Im Warnmodus hielt ihr Filter das Laden der .NET-Laufzeit auf; der zweite Anlauf ohne Filter gelang (24 s aus). |
| Aktualisierung bei laufendem Filter | Von Build 50, 51 und 52, im Fenster oder still: Regeln, Einstellungen, Listen und Verlauf unverändert, Filter 2 bis 7 s aus. Zurück auf 51 gehen ebenfalls keine Daten verloren. Als SYSTEM: fertig nach 3 bis 6 s, Filter aus bis zur nächsten Anmeldung (siehe „Bekannte Grenzen“). |
| Störungen beim Setup | Datei gesperrt: Der alte Stand filtert nach 5 s wieder. Setup mitten im Austausch abgeschossen oder Strom weg: Ein zweiter Lauf richtet alles. SnitchBox hängt: nach 15 s hart beendet, Setup wird fertig. |
| Entfernen | Im Fenster und still, mit und ohne Daten, auch bei hängendem SnitchBox. Behaltene Regeln sind nach neuer Installation unverändert da. Nur die geladene Treiberdatei bleibt bis zum Neustart. |
| Bestehende Verbindungen | 04 und 07 wie oben beschrieben |
| Treiber endet unerwartet | Meldung nach höchstens 3 s, das Netz bleibt frei, „Ja“ startet den Filter neu. Fallen nur die Socket-Ereignisse oder der Zähler aus, filtert SnitchBox weiter und vermerkt es im Protokoll. |
| Nachfrage, gesperrte `config.json` | Die erste Nachfrage erscheint höchstens 0,5 s nach dem Versuch, auch während des Programmstarts. Übernimmt inzwischen ein anderes Programm den Port, bekommt es eine eigene. Gesperrte Datei beim Start und beim Speichern: wie unter 01 beschrieben, keine Regel geht verloren. |
| „Internet sperren“, VPN | Umschalten trennt bestehende Verbindungen ins Internet (IPv4 und IPv6), das lokale Netz bleibt. Mit verbundenem VPN erscheint die Rückfrage mit dessen Namen: „Nein“ ändert nichts, „Ja“ trennt auch die Verbindung im Tunnel sofort. |
| Netzwerkwechsel | „Zuhause“ nach rund 5 s, „Unterwegs“ nach der Wartezeit von 60 s, wieder „Zuhause“ nach rund 10 s; es gelten jeweils die Regeln des Profils. |
| Abmelden, Anmelden, Neustart | Trefferzahlen und Verlauf sind gesichert, der Filter läuft 6 s nach dem Abmelden in der neuen Sitzung wieder, nach einem Neustart 4 s nach dem Erscheinen des Desktops. |
| Benachrichtigung, Infobereich | Der Hinweis, dass eine Blockliste Windows Update sperrt, erscheint und bleibt in der Mitteilungszentrale. Das Symbol kommt nach einem Absturz des Explorers wieder. |
| Dauerlauf unter Last | Fünf Minuten mit drei Programmen: Das verbotene bekam bei 2161 Versuchen keine Verbindung und kein UDP-Paket durch, die beiden erlaubten 3842 Verbindungen und 4256 UDP-Pakete. SnitchBox brauchte rund 5 % eines Kerns; kein Fehler im Protokoll. |
| Speicher auf Dauer | 42 Minuten mit 257.000 Verbindungen am selben Prozess: Der eigene Speicher wächst anfangs von 36 auf 50 bis 65 MB, weil SnitchBox sich für die Datenmengen bis zu 50.000 Verbindungen merkt, und pendelt dann darum. Im Kern allein bleiben es von 100.000 bis zu einer Million nachgestellter Verbindungen gleichmäßig 9,5 MB. |
| Durchsatz | Ohne SnitchBox 7 bis 19 GBit/s, mit Build 51 1,0 bis 1,8, mit Build 52 1,1 bis 1,8, mit Build 53 1,2 bis 2,2 (siehe „Bekannte Grenzen“) |
| Echte Bildschirme | 1024 × 768 (100 %), 1366 × 768 (125 %), 1920 × 1080 (150 %), 1920 × 1200 (200 %): alles lesbar und erreichbar |

### Dabei gefunden und behoben

| Gefunden | Folge | Jetzt |
|---|---|---|
| Gemerktes Urteil und wartende Nachfrage gehörten zum lokalen Port, nicht zum Programm (alle Fassungen) | Benutzte ein verbotenes Programm binnen 30 s (TCP) oder 2 min (UDP) denselben Port zum selben Ziel wie vorher ein erlaubtes, kam es durch – umgekehrt war ein erlaubtes gesperrt | Beides gehört zu Port **und** Programm; wechselt der Besitzer, wird neu entschieden. In der VM 16 von 16 Fällen richtig, mit Build 51 und 52 keiner. Mehr dazu unter „Wem gehört ein Port?“ |
| Meldung des Starters mit zerstörtem „ß“ (seit Build 50) | „SnitchBox lieÃŸ sich nicht starten“ | richtige Zeichen und ein Hinweis, was zu tun ist; mit falscher Einstellung bricht der Bau ab |
| Leerer Programmordner nach gescheiterter erster Installation | Rest auf der Platte | wird entfernt |
| Unerwartetes Ende des Zählers stand nirgends | Datenmengen blieben ohne Erklärung stehen | Eintrag im Protokoll |
| Listenzeilen, Betriebsarten, die vier Bereiche, Auswahl- und Textfelder ohne lesbaren Namen | Vorleseprogramme sagten „SnitchBox.RuleRow“ oder nichts | alle haben einen |
| Einträge der Klapplisten reagierten nur auf dem Text | Ein Klick daneben tat nichts, die Liste blieb offen | die ganze Zeile reagiert |
| Bildlaufleiste im Regeleditor über dem Rand von „Wählen …“ und Zielfeld (niedrige Bildschirme) | Rand verdeckt | eigener Platz, auch im Warnfenster |

Jeder dieser Fehler hat eine dauerhafte Prüfung bekommen, die ohne die Korrektur fehlschlägt: mit dem Quellstand von Build 52 sind es 22 Kern-Prüfungen (18 zum
Port, 4 zum Setup), 11 von 15 Vorlesenamen und 20 von 32 Klickflächen. Ausgenommen ist das Ende des Zählers; das ist nur in der VM nachgestellt.

### Wem gehört ein Port?

Davon hängt ab, wessen Regeln für ein Paket gelten. Die Zuordnung ist neu (`src/SnitchBox.Core/Ports.cs`) und wurde deshalb gesondert geprüft. Das brachte Fehler im
eigenen Entwurf ans Licht; alle sind behoben und haben eine dauerhafte Prüfung:

- **Erste unabhängige Prüfung.** IPv4- und IPv6-Ports mit derselben Nummer galten als einer; ein verbotenes Programm konnte so die Erlaubnis eines anderen bekommen.
- **Echter Treiber.** Wechselten sich zwei Programme ohne Pause am selben Port ab, verrutschte die Zuordnung bei UDP dauerhaft um eines: Das verbotene kam mit 229
  von 300 Paketen durch. Seitdem zählt, wer den Port zum Zeitstempel des Pakets hielt. Jetzt kommen vom erlaubten alle 300 durch, vom
  verbotenen keines (UDP und TCP, IPv4 und IPv6).
- **Zweite unabhängige Prüfung.** Teilt sich ein verbotenes Programm einen UDP-Port mit einem erlaubten (etwa 5353 mit Windows), ging es nach einer Regeländerung
  oder zwei Minuten Stille dauerhaft als das erlaubte durch, wenn es mehr als 32 Gegenstellen hatte. Ein Rückstand der Treiber-Ereignisse löste sich ab etwa
  20.000 Ereignissen je Sekunde nicht mehr auf. Kam eine Meldung sehr spät, gab es statt eines Urteils eine Nachfrage zu einem „unbekannten Programm“.
- **Dritte unabhängige Prüfung.** Hielten zwei Programme einen UDP-Port schon vor dem Filterstart und kam ein drittes dazu, dessen Meldung sich verspätete, konnte ein
  verbotenes dauerhaft als das andere durchgehen. Auch das letzte Paket vor dem Schließen zählte mitunter zum anderen Programm.
- **Messung der Treiber-Ereignisse.** Blockiert die Windows-Firewall eine TCP-Verbindung, meldet Windows deren Ende nie; die Einträge dazu blieben für immer liegen.
- **Gesteuerte Abläufe in der VM.** Gleiche Nummer in IPv4 und IPv6, ein Socket für beide, geteilte Ports, Filterstart dazwischen: 33 von 33
  Schritten richtig.
- **Abgleich.** Neben dem Dauerlauf verglich ein Prüfwerkzeug jede Sekunde den Stand der Zuordnung mit den Port-Tabellen von Windows. In
  330 Sekunden mit 62.696 Ereignissen gab es keine Abweichung, die länger als 3 Sekunden bestand; die späteste Meldung kam 43 ms nach dem Vorgang.
- **Nachgestelltes Windows.** Zwei Zufallstests mischen Öffnen, Schließen, Senden, Empfangen, geteilte Ports, Filterstarts, verspätete Meldungen, Regeländerungen und
  neu vergebene Prozessnummern und vergleichen jedes Urteil mit dem wahren Absender. 400 Abläufe gehören zu jedem Testlauf; einmalig waren es 72.000 mit 14,8
  Millionen Paketen, ohne Abweichung. Ausgenommen ist nur der Moment, in dem die Meldung zum Besitzerwechsel noch unterwegs ist (siehe „Bekannte Grenzen“). Dieser Test fand noch
  eine Lücke bei TCP: Das letzte Paket des nächsten Besitzers konnte nach den Regeln des vorigen beurteilt werden, solange die Meldung zu seiner Verbindung ausstand.
- **Absichtliche Fehler.** 96 Fehler, einzeln in Zuordnung und Urteil eingebaut: Jeder fällt mindestens einer Kern-Prüfung auf.
- **Tests unter Last.** Acht Testläufe gleichzeitig: Zuerst fiel mitunter eine Prüfung durch, weil der vorige Abschnitt im Hintergrund noch speicherte – ein Fehler der
  Tests, nicht des Programms. Seitdem wartet jeder Abschnitt darauf; danach bestanden 96 von 96 Läufen.

## Nicht geprüft

1. Ausführung auf Windows für ARM und der Bau unter macOS (`build-windows.sh`).
2. VPN-Programme mit eigenem Filter oder „Kill-Switch“; geprüft ist ein Tunnel aus Windows-Bordmitteln.
3. Mehrere Bildschirme mit unterschiedlicher Skalierung gleichzeitig, WLAN (die VM hat nur Kabelnetz).
4. Betrieb über Tage und neben anderen Firewalls oder Virenscannern als dem von Windows.

## Bekannte Grenzen

- **Rückkehr zu Build 51 oder älter.** Diese Fassungen kennen zurückgetretene Regeln (02) nicht. Dort zählen Ausnahme und ältere Regel gleich: Meist gilt wieder das
  Verbot; nur eine ältere Erlauben-Regel mit hoher Priorität geht einer Ausnahme ohne diese vor. Das bleibt nach erneuter Aktualisierung so, bis die
  Ausnahme neu gesichert wird. Alles Übrige in `config.json`, Listen und Verlauf lesen beide Fassungen gleich.
- **Engere Regel neben einer laufenden Ausnahme.** Wer neben „a und b zwei Stunden erlauben“ eine **neue** Regel „a immer erlauben“ anlegt, während „a und b
  verbieten“ dahinter wartet, bekommt nach den zwei Stunden wieder das Verbot: Bei gleichem Rang geht „Verbieten“ vor. Wird stattdessen die Ausnahme selbst
  geändert, gilt sie weiter.
- **Bestehende Verbindungen nach Fristende.** Getrennt werden sie nur, wenn danach ein Verbot gilt (siehe 04).
- **Uhrzeit.** Fristen gelten in Ortszeit. Wer die Uhr verstellt, verschiebt auch sie; eine Zeitumstellung verlängert oder verkürzt sie um eine Stunde.
- **„Einmal“ erlaubte UDP-Verbindungen** fragen nach einer echten Regel- oder Listenänderung erneut (gewollt); Anzeigeoptionen lösen das nicht mehr aus.
- **Regelpaket aus- und wieder eingeschaltet.** Die jüngste Entscheidung gilt: Das Paket geht dann auch einer älteren eigenen Ausnahme vor.
- **Hinweis auf alte Listen (V4).** Eine mit Build 51 importierte Datei, die nur Domains enthält, ist nicht von einer älteren zu unterscheiden und zeigt den
  Hinweis ebenfalls.
- **Setup.** Build 51 und älter kennen die Bitte zum Beenden nicht und werden wie bisher hart beendet. Wieder gestartet wird nur, was im Programmordner
  liegt; bei einer Fassung aus einem anderen Ordner sagt die Meldung, dass der Filter aus ist. Als SYSTEM installiert (Softwareverteilung), startet
  SnitchBox erst bei der nächsten Anmeldung.
- **Port wechselt den Besitzer.** Ob ein gemerktes Urteil noch gilt, erfährt SnitchBox aus den Meldungen des Treibers. Bis die eintrifft (gemessen unter 1 ms, unter
  Last höchstens 43 ms), kann ein UDP-Paket noch nach den Regeln des vorigen Besitzers beurteilt werden, sofern es an dieselbe Gegenstelle geht. Danach stimmt es
  wieder. Meldet der Treiber gar nichts, dauert es gut eine Sekunde.
- **Geteilter UDP-Port und eine Meldung, die länger als 15 ms braucht.** Dann kann das erste Paket an eine neue Gegenstelle oder das letzte vor dem Schließen zum
  anderen Programm an diesem Port zählen. Schon das nächste stimmt wieder – außer das Programm hat dazwischen mehr als 32 andere Gegenstellen angesprochen; dann
  bleibt es bei dieser einen dabei.
- **Zwei Programme am selben UDP-Port und mit derselben Gegenstelle** lassen sich nicht unterscheiden. Dann zählt, wer sich zuletzt verbunden hat, bei Multicast und
  Empfangenem, wer den Port am längsten hält. Dasselbe gilt für geteilte Ports, deren Verbindungen alle schon vor dem Filterstart bestanden.
- **Durchsatz.** Der Zähler der Datenmengen bekommt jedes Paket noch einmal vorgelegt und begrenzt damit den Durchsatz (Werte unter „Prüfung in der Test-VM“). Das war
  in jeder Fassung so; ohne ihn lief rund das Dreifache durch. Für die meisten Internetanschlüsse genügt es, im schnellen Heimnetz ist es spürbar.
- **Unverändert, nur beobachtet.** Eine stille Aktualisierung (`/quiet`, winget) richtet Startmenü-Verknüpfung und Autostart neu ein und entfernt die
  Desktop-Verknüpfung, auch wenn der Nutzer das anders eingestellt hatte. Die orange Schrift für „fragt nach“ hat auf hellem Grund wenig Kontrast (rund 2,5 : 1).

## Geänderte Dateien

| Bereich | Dateien |
|---|---|
| Regeln, Urteile, Ablauf im Kern (`src/SnitchBox.Core/`) | `Engine.cs`, `Matching.cs`, `Cleanup.cs`, `Model.cs`, `LsRules.cs`, `Blocklists.cs`, `History.cs`, `Packets.cs`, `Basics.cs`, `WindowsProcesses.cs`, `SnitchBox.Core.csproj`, neu: `Ports.cs` |
| Übersetzungen | `src/SnitchBox.Core/Lang/_source.json` und zehn Sprachdateien (`fr es it pt pl tr ru ja zh ko`) |
| App (`src/SnitchBox/`) | `App.cs`, `FilterService.cs`, `Native.cs`, `MainWindow.xaml`, `MainWindow.xaml.cs`, `Networks.cs`, `GeoData.cs`, `AlertWindow.xaml`, `AlertWindow.xaml.cs`, `RuleEditorWindow.xaml`, `RuleEditorWindow.xaml.cs`, `TraceWindow.xaml`, `TraceWindow.xaml.cs`, `Styles.xaml`, `SnitchBox.csproj`, neu: `SplitPanel.cs` |
| Setup, Starter | `installer/Setup.cs`, neu: `installer/SafeInstall.cs`; `launcher/SnitchBoxStart.cpp`, `launcher/build-launcher.cmd` |
| Tests | `Program.cs`, `GeoTraceTests.cs`, `SnitchBox.Tests.csproj`; neu: `ReportTests*.cs` (14 Dateien), `FakeWindows.cs`, `InstallerTests.cs`, `TestPackets.cs` und das Projekt `tests/SnitchBox.UiTests/` |
| Bau und Dokumentation | `BUILD_NUMBER` (51 → 53), `build-windows.ps1`, `scripts/extract_strings.py`, `README.md`, `README.de.md`, `docs/RE-NOTES.md`, `docs/RE-NOTES.de.md`, dieser Bericht |

Neue Abhängigkeiten gibt es keine, das Format von `config.json`, Listen und Verlauf bleibt lesbar für ältere Fassungen.

## Veröffentlichungsreife

**Aus Sicht aller hier möglichen Prüfungen bereit für die Veröffentlichung.**

Alle Befunde sind nachgestellt, behoben und mit dauerhaften Tests abgesichert. Installation, Aktualisierung, Rückkehr und Entfernen, der Filterbetrieb mit dem echten
Treiber, VPN, Netzwerkwechsel sowie An- und Abmelden sind auf einem frischen Windows geprüft; vorhandene Konfigurationen werden unverändert gelesen. Die
Aktualisierung lohnt sich für alle: Der Fehler mit dem wiederverwendeten Port steckt in jeder früheren Fassung.

Empfehlenswert, aber keine Voraussetzung: vorher einen Tag im eigenen Alltag laufen lassen und danach in `%ProgramData%\SnitchBox\log.txt` schauen. Die ARM-Fassung bleibt
ein Testbuild und gehört nicht in eine Veröffentlichung.

Wer zu Build 51 oder älter zurück möchte, sichert vorher `config.json` (siehe „Bekannte Grenzen“).
