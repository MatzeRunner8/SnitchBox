// Wem gehört ein lokaler Port? Funde aus der Test-VM und der unabhängigen Durchsicht dazu: Eine Portnummer kann zwei Programmen gehören (IPv4 und
// IPv6, geteilte UDP-Ports), Ereignisse können fehlen, sich verspäten oder vom Treiber selbst stammen.
using System.Diagnostics;
using SnitchBox.Core;

static partial class ReportTests
{
    private const string Good = @"C:\Apps\erlaubt.exe", Bad = @"C:\Apps\verboten.exe", New = @"C:\Apps\neu.exe", Kernel = "System";
    private const string X = "198.51.100.7", Y = "198.51.100.8", X6 = "2001:db8:99::7", Mdns = "224.0.0.251";
    private const int GoodPid = 100, BadPid = 200, NewPid = 300, SvcPid = 900;

    private static FakeWindows Machine(OperationMode mode = OperationMode.Alert, int wait = 15)
    {
        var w = new FakeWindows(mode, wait, new Rule { Action = RuleAction.Allow, Process = Good }, new Rule { Action = RuleAction.Deny, Process = Bad },
            new Rule { Action = RuleAction.Allow, Process = Svchost }, new Rule { Action = RuleAction.Allow, Process = Kernel });
        foreach (var (pid, path) in new[] { (GoodPid, Good), (BadPid, Bad), (NewPid, New), (SvcPid, Svchost), (PortOwners.SystemPid, Kernel) }) w.Programs[pid] = path;
        return w;
    }

    private static IEnumerable<(string, Action)> SocketSections()
    {
        foreach (var tcp in new[] { false, true })
        {
            var proto = tcp ? "TCP" : "UDP";
            var denied = tcp ? Verdict.Reject : Verdict.Drop;

            yield return ($"Sockets {proto}: dieselbe Portnummer in IPv4 und IPv6", () =>
            {
                var w = Machine();
                w.Restart(() => w.Bind(SvcPid, 5050, tcp)); // ein Dienst hält 0.0.0.0:5050 schon vor dem Filterstart
                var bad = w.Bind(BadPid, 5050, tcp, v4: false, v6: true);
                Check(w.Send(bad, X6) == denied, "das verbotene Programm auf [::]:5050 wird gesperrt");
                w.Close(w.Bind(BadPid, 5050, tcp, v4: false, v6: true));
                Check(w.Packet(bad, X6) == denied, "auch nachdem es einen zweiten Socket geöffnet und geschlossen hat");
                w.Receive(Y, 1000, w.Open[0]);
                Check(w.Packet(bad, X6) == denied, "auch nachdem beim Dienst etwas eingetroffen ist");
                w.Pass(20);
                Check(w.Packet(bad, X6) == denied, "auch später noch");
                Check(w.Rows is [{ ProcessPath: Bad, Allowed: false, Count: 1 }], "der Netzwerkmonitor zeigt nur das verbotene Programm, einmal");
            });

            yield return ($"Sockets {proto}: Nachfrage bei gleicher Portnummer in IPv4 und IPv6", () =>
            {
                var w = Machine();
                w.Restart(() => w.Bind(SvcPid, 5050, tcp));
                var other = w.Bind(NewPid, 5050, tcp, v4: false, v6: true);
                Check(w.Send(other, X6) == Verdict.Hold && w.Engine.Alerts.Single().Connection.ProcessPath == New, "für das unbekannte Programm kommt eine Nachfrage");
                w.Receive(Y, 1000, w.Open[0]);
                Check(w.Packet(other, X6) == Verdict.Hold && w.Engine.Alerts.Count == 1, "ohne Antwort kommt es nicht durch");
                w.Engine.Resolve(w.Engine.Alerts[0].Id, false, null);
                Check(w.Packet(other, X6) == denied, "die Antwort gilt");
            });

            yield return ($"Sockets {proto}: ein Socket für IPv4 und IPv6", () =>
            {
                var w = Machine();
                foreach (var remote in new[] { X, X6 })
                {
                    var good = w.Bind(GoodPid, 50001, tcp, v4: true, v6: true);
                    var bad = w.Bind(BadPid, 50002, tcp, v4: true, v6: true);
                    Check(w.Send(good, remote) == Verdict.Pass && w.Send(bad, remote) == denied, $"{remote}: jedes nach seiner Regel");
                    w.Close(good);
                    w.Close(bad);
                    Check(w.Send(w.Bind(BadPid, 50001, tcp, v4: true, v6: true), remote) == denied, $"{remote}: der nächste Besitzer erbt die Erlaubnis nicht");
                    w.Pass(200);
                    foreach (var s in w.Open.ToList()) w.Close(s);
                }
            });

            yield return ($"Sockets {proto}: ohne Ereignisse des Treibers", () =>
            {
                var w = Machine();
                w.Restart(events: false);
                var good = w.Bind(GoodPid, 50001, tcp);
                Check(w.Send(good, X) == Verdict.Pass, "das erste Programm darf");
                w.Close(good);
                var bad = w.Bind(BadPid, 50001, tcp);
                w.Pass(1.1);
                Check(w.Send(bad, X) == denied, "das zweite erbt die Erlaubnis nicht: Die Port-Tabelle fällt nach einer Sekunde auf");
                w.Close(bad);
                w.Pass(1.1);
                Check(w.Packet(bad, X) == denied && w.Engine.Alerts.Count == 0, "sein letztes Paket nach dem Schließen führt zu keiner Nachfrage");
            });

            yield return ($"Sockets {proto}: Filter neu gestartet", () =>
            {
                var w = Machine();
                var good = w.Bind(GoodPid, 50001, tcp);
                Check(w.Send(good, X) == Verdict.Pass, "das erste Programm darf");
                FakeSocket bad = null!;
                w.Restart(() =>
                {
                    w.Close(good);
                    bad = w.Bind(BadPid, 50001, tcp);
                    bad.Remote = (Ip(X), 5000);
                });
                Check(w.Packet(bad, X) == denied, "wer den Port inzwischen übernommen hat, erbt die Erlaubnis nicht");
            });

            yield return ($"Sockets {proto}: verlorene Ereignisse", () =>
            {
                // „Geschlossen“ und „gebunden“ kamen nie an.
                (FakeWindows, FakeSocket) Lose()
                {
                    var w = Machine();
                    var good = w.Bind(GoodPid, 50001, tcp);
                    w.Send(good, X);
                    w.Queue = [];
                    w.Close(good);
                    var bad = w.Bind(BadPid, 50001, tcp);
                    bad.Remote = (Ip(X), 5000);
                    w.Queue = null;
                    return (w, bad);
                }
                var (noticed, bad) = Lose();
                Backlog(noticed, 0.2, events: 4100); // mehr, als die Warteschlange des Treibers sicher fasst
                Check(noticed.Packet(bad, X) == denied, "nach einem so langen Rückstand gilt nichts Gemerktes ungeprüft weiter");
                (noticed, bad) = Lose();
                Backlog(noticed, 5);
                Check(noticed.Ports.Size.Sockets == 0, $"ebenso, wenn er zu alt ist: Der längst geschlossene Socket ist vergessen ({noticed.Ports.Size})");
                var (silent, late) = Lose();
                silent.Pass(5.1);
                Check(silent.Packet(late, X) == denied, "ohne jedes Anzeichen fällt es spätestens nach fünf Sekunden auf");
            });

            yield return ($"Sockets {proto}: Nachzügler bei verspäteten Ereignissen", () =>
            {
                foreach (var (mode, pid, expected) in new[] { (OperationMode.SilentAllow, BadPid, denied), (OperationMode.Alert, GoodPid, Verdict.Pass) })
                {
                    var w = Machine(mode);
                    var s = w.Bind(pid, 50001, tcp);
                    Check(w.Send(s, X) == expected, $"{mode}: erstes Paket");
                    w.Queue = [];
                    w.Close(s);
                    w.Pass(1.2);
                    w.Deliver(); // zu spät
                    Check(w.Packet(s, X) == expected && w.Engine.Alerts.Count == 0, $"{mode}: das letzte Paket behält das Urteil");
                }
            });

            yield return ($"Sockets {proto}: Programm sendet und schließt sofort", () =>
            {
                var w = Machine();
                Check(w.SendAndClose(w.Bind(BadPid, 50001, tcp), X) == denied, "das Paket gehört trotzdem noch zu ihm");
                Check(w.Engine.Alerts.Count == 0, "keine Nachfrage zu einem unbekannten Programm");
                Check(w.SendAndClose(w.Bind(GoodPid, 50001, tcp), X) == Verdict.Pass && w.SendAndClose(w.Bind(BadPid, 50001, tcp), X) == denied, "auch wenn mehrere es gleich nacheinander tun");
            });

            yield return ($"Sockets {proto}: Ereignis nach dem Paket", () =>
            {
                var w = Machine(wait: 5000);
                w.Queue = [];
                var s = w.Bind(BadPid, 50001, tcp);
                w.Open.Remove(s); // auch die Tabelle kennt ihn noch nicht
                s.Remote = (Ip(X), 5000);
                w.Queue.Add(new SocketEvent(SocketEventKind.Connect, tcp, false, 50001, BadPid, s.Endpoint, 0, Ip(X), 5000, false, w.Queue[0].Time));
                var packet = Task.Run(() => w.Packet(s, X));
                Thread.Sleep(20);
                w.Deliver();
                Check(packet.Wait(4000) && packet.Result == denied, "das Paket wartet kurz auf das Ereignis");
            });

            yield return ($"Sockets {proto}: Treiber speist ein", () =>
            {
                var w = Machine();
                var s = w.Bind(GoodPid, 50001, tcp);
                w.Send(s, X); // danach meldet Windows das eingespeiste Paket als PID 4
                Check(w.Ports.Find(tcp, false, 50001, Ip(X), 5000) == GoodPid && w.Ports.Counted(tcp, false, 50001) == GoodPid, "der Port gehört weiter dem Programm, nicht „System“");
                var late = w.Bind(BadPid, 50002, tcp);
                w.Send(late, X);
                w.Close(late);
                w.Ports.Handle(new SocketEvent(SocketEventKind.Connect, tcp, false, 50002, PortOwners.SystemPid, 74, 0, Ip(X), 5000, false, Stopwatch.Frequency * 1000));
                Check(w.Packet(late, X) == denied, "auch wenn die Meldung erst nach dem Schließen kommt");
                Check(w.Rows.All(r => r.ProcessPath != Kernel), "nichts läuft als „System“");
                // Ein Socket des Kerns selbst wird gebunden wie jeder andere.
                Check(w.Send(w.Bind(PortOwners.SystemPid, 50003, tcp), X) == Verdict.Pass && w.Rows.Count(r => r.ProcessPath == Kernel) == 1, "Sockets des Kerns gehören zu „System“");
            });

            yield return ($"Sockets {proto}: „Bis zum Beenden“ nach einem Neustart des Programms", () =>
            {
                var w = Machine();
                w.Send(w.Bind(NewPid, 50001, tcp), X);
                w.Quit(NewPid);
                w.Programs[301] = New;
                var again = w.Bind(301, 50001, tcp);
                Check(w.Send(again, X) == Verdict.Hold && w.Engine.Alerts.Count == 1, "der neue Prozess wartet auf dieselbe Antwort");
                var alert = w.Engine.Alerts[0];
                w.Engine.Resolve(alert.Id, true, AlertRules.Create(alert.Connection, true, AlertScope.AnyConnection, AlertLifetime.UntilQuit, "boot", null, DateTime.Now));
                w.Pass(6);
                w.Engine.ExpireRules();
                Check(w.Store.Rules.Any(r => r.Lifetime == LifetimeKind.UntilQuit && r.QuitPid == 301), "die Regel gilt für den laufenden Prozess");
                w.Quit(301);
                w.Engine.ExpireRules();
                Check(w.Store.Rules.All(r => r.Lifetime != LifetimeKind.UntilQuit), "und endet mit ihm");
            });
        }

        yield return ("Sockets TCP: SYN vor den Ereignissen", () =>
        {
            var w = Machine();
            var good = w.Bind(GoodPid, 50001, true);
            Check(w.Send(good, X) == Verdict.Pass, "das erste Programm darf");
            w.Queue = [];
            w.Close(good);
            Check(w.Send(w.Bind(BadPid, 50001, true), X) == Verdict.Reject, "das zweite erbt nichts, auch wenn noch kein Ereignis ausgewertet ist");
            w.Deliver();
            Check(w.Rows.Single(r => r.ProcessPath == Bad).Count == 1, "die Ereignisse danach ändern nichts");
        });

        yield return ("Sockets UDP: geteilter Port, verschiedene Gegenstellen", () =>
        {
            var w = Machine();
            var good = w.Bind(GoodPid, 6000);
            Check(w.Send(good, X) == Verdict.Pass, "das erlaubte Programm sendet");
            var bad = w.Bind(BadPid, 6000);
            Check(w.Packet(good, X) == Verdict.Pass, "es sendet weiter, wenn ein verbotenes denselben Port öffnet");
            w.Receive("198.51.100.9", 1000, bad);
            Check(w.Packet(good, X) == Verdict.Pass, "auch wenn dort etwas eintrifft");
            Check(w.Send(bad, Y) == Verdict.Drop && w.Packet(good, X) == Verdict.Pass, "jedes nach seiner Regel");
            Check(w.Packet(bad, "198.51.100.9", 1000) == Verdict.Drop, "auch die Antwort an den, der sich gemeldet hat");
            w.Pass(10);
            Check(w.Packet(good, X) == Verdict.Pass && w.Packet(bad, Y) == Verdict.Drop, "auch später");
            w.Close(good);
            Check(w.Packet(good, X) == Verdict.Pass, "ein Nachzügler des ersten behält sein Urteil") ;
        });

        yield return ("Sockets UDP: geteilter Port, dieselbe Gegenstelle", () =>
        {
            // Am Paket ist hier nicht zu sehen, von wem es stammt: Es gilt, wer sich zuletzt verbunden hat.
            var w = Machine();
            var good = w.Bind(GoodPid, 6000);
            Check(w.Send(good, X) == Verdict.Pass, "das erlaubte Programm sendet");
            var bad = w.Bind(BadPid, 6000);
            Check(w.Send(bad, X) == Verdict.Drop, "das verbotene schlüpft nicht mit durch");
            w.Close(bad);
            Check(w.Packet(good, X) == Verdict.Pass && w.Packet(good, X) == Verdict.Pass, "ist es weg, gilt wieder die Erlaubnis");
            Check(w.SendAndClose(w.Bind(BadPid, 6000), X) == Verdict.Drop, "auch wer sendet und sofort schließt, schlüpft nicht mit durch");
            Check(w.Packet(good, X) == Verdict.Pass && w.Packet(good, X) == Verdict.Pass, "und hält das erlaubte nicht auf");
            var idle = w.Bind(BadPid, 6000);
            w.Announce(idle, X); // verbindet sich, sendet aber nie
            w.Close(idle);
            w.Pass(0.2);
            Check(w.Packet(good, X) == Verdict.Pass, "auf sein ausstehendes Paket wird nicht lange gewartet");
        });

        yield return ("Sockets UDP: Ereignisse mehrerer Programme vor ihren Paketen", () =>
        {
            // Am selben Port zur selben Gegenstelle: Der Zeitpunkt des Pakets sagt, zu welchem „verbunden“ es gehört.
            foreach (var close in new[] { false, true })
            {
                var w = Machine();
                w.Queue = [];
                var all = new[] { GoodPid, BadPid, NewPid, GoodPid }.Select(pid => w.Bind(pid, 6000)).ToList();
                var sent = all.ConvertAll(s =>
                {
                    w.Announce(s, X);
                    var time = w.Tick();
                    if (close) w.Close(s);
                    return time;
                });
                w.Deliver();
                var verdicts = all.Zip(sent, (s, time) => w.Packet(s, X, time: time)).ToList();
                Check(verdicts.SequenceEqual([Verdict.Pass, Verdict.Drop, Verdict.Hold, Verdict.Pass]), $"{(close ? "geschlossen" : "offen")}: {string.Join(", ", verdicts)}");
            }
        });

        yield return ("Sockets UDP: schneller Wechsel am selben Port", () =>
        {
            // In der Test-VM überholte ab und zu ein Paket die Ereignisse dazu – und von da an zählte jedes zum vorigen Programm.
            var w = Machine();
            var wrong = new List<int>();
            FakeSocket? last = null;
            for (var i = 0; i < 60; i++)
            {
                var overtaken = i % 7 == 3;
                if (overtaken) w.Queue = [];
                if (last != null) w.Close(last);
                w.Pass(0.03);
                last = w.Bind(i % 2 == 0 ? GoodPid : BadPid, 6000);
                var verdict = w.Send(last, X);
                if (overtaken) w.Deliver();
                else if (verdict != (i % 2 == 0 ? Verdict.Pass : Verdict.Drop)) wrong.Add(i);
            }
            Check(wrong.Count == 0, "falsch in Runde " + string.Join(", ", wrong));
        });

        yield return ("Sockets UDP: Port-Tabelle ist den Ereignissen voraus", () =>
        {
            var w = Machine();
            w.Restart(() => w.Bind(BadPid, 6000).Peers.Add((Ip(X), 5000)));
            Check(w.Packet(w.Open[0], X) == Verdict.Drop, "das verbotene Programm darf nicht");
            w.Close(w.Open[0]);
            w.Queue = [];
            var good = w.Bind(GoodPid, 6000);
            Check(w.Send(good, X) == Verdict.Pass, "der nächste Besitzer erbt nichts, auch wenn ihn erst die Tabelle nennt");
            w.Deliver();
            Check(w.Packet(good, X) == Verdict.Pass && w.Rows.Single(r => r.ProcessPath == Good).Count == 1, "seine Ereignisse danach ändern nichts");
        });

        yield return ("Sockets UDP: Ereignisse nach dem Paket, geteilter Port", () =>
        {
            var w = Machine(wait: 5000);
            w.Send(w.Bind(GoodPid, 6000), Y);
            w.Queue = [];
            var bad = w.Bind(BadPid, 6000);
            w.Announce(bad, Y, 1); // eine andere Gegenstelle sagt noch nichts
            w.Announce(bad, X);
            var (events, packet) = (w.Queue, Task.Run(() => w.Packet(bad, X)));
            w.Queue = null;
            foreach (var e in events)
            {
                Thread.Sleep(20);
                w.Ports.Handle(e);
            }
            Check(packet.Wait(4000) && packet.Result == Verdict.Drop, "gewartet wird, bis feststeht, wer sich mit dieser Gegenstelle verbunden hat");
        });

        yield return ("Sockets UDP: mDNS, von Windows und Programmen geteilt", () =>
        {
            var w = Machine();
            FakeSocket service = null!;
            w.Restart(() =>
            {
                service = w.Bind(SvcPid, 5353);
                service.Peers.Add((Ip(Mdns), 5353)); // hat vor dem Filterstart schon gesendet
            });
            Check(w.Packet(service, Mdns, 5353) == Verdict.Pass, "der Windows-Dienst darf");
            var app = w.Bind(BadPid, 5353);
            w.Send(app, Mdns, 5353);
            Check(w.Packet(service, Mdns, 5353) == Verdict.Pass, "ein verbotenes Programm am selben Port legt die Namensauflösung im Heimnetz nicht lahm");
            w.Receive("192.168.1.77", 5353, service, app);
            Check(w.Packet(service, "192.168.1.77", 5353) == Verdict.Pass, "die Antwort auf eine Multicast-Frage gibt Windows");
            w.Close(service);
            Check(w.Packet(app, Mdns, 5353) == Verdict.Drop, "allein am Port gilt die eigene Regel");
        });

        yield return ("Sockets UDP: Programm gesellt sich zu einem alten Socket", () =>
        {
            var w = Machine();
            FakeSocket service = null!;
            w.Restart(() =>
            {
                service = w.Bind(SvcPid, 6000);
                service.Peers.Add((Ip(X), 5000));
            });
            Check(w.Packet(service, X) == Verdict.Pass, "der Dienst sendet");
            var bad = w.Bind(BadPid, 6000);
            Check(w.Send(bad, X) == Verdict.Drop, "das verbotene Programm am selben Port zur selben Gegenstelle nicht");
            Check(w.Send(w.Bind(NewPid, 6000), Y) == Verdict.Hold, "für ein unbekanntes kommt eine Nachfrage");
        });

        yield return ("Sockets UDP: nur am eigenen Rechner", () =>
        {
            var w = Machine();
            var local = w.Bind(GoodPid, 6000, loopback: true);
            var bad = w.Bind(BadPid, 6000);
            Check(w.Send(bad, X) == Verdict.Drop, "ein Socket auf 127.0.0.1 sendet nie nach außen");
            w.Close(local);
            Check(w.Packet(bad, X) == Verdict.Drop && w.Ports.Counted(false, false, 6000) == BadPid, "auch sein Schließen ändert nichts");
            w.Bind(BadPid, 6001);
            w.Bind(GoodPid, 6001, loopback: true);
            Check(w.Ports.Counted(false, false, 6001) == BadPid, "auch Datenmengen zählen nicht bei ihm");
        });

        yield return ("Sockets UDP: Datenmengen am geteilten Port", () =>
        {
            var w = Machine();
            w.Send(w.Bind(GoodPid, 6000), X);
            w.Bind(BadPid, 6000);
            var gone = w.Bind(NewPid, 6000);
            w.Send(gone, Y);
            Check(w.Ports.Counted(false, false, 6000) == NewPid, "sie zählen beim zuletzt verbundenen");
            w.Close(gone);
            Check(w.Ports.Counted(false, false, 6000) == GoodPid, "nach dessen Schließen beim vorigen");
        });

        yield return ("Sockets UDP: alter und neuer Socket desselben Programms", () =>
        {
            var w = Machine();
            FakeSocket old = null!;
            w.Restart(() =>
            {
                old = w.Bind(SvcPid, 6000);
                old.Peers.Add((Ip(X), 5000));
            });
            w.Bind(SvcPid, 6000);
            var bad = w.Bind(BadPid, 6000);
            Check(w.Send(bad, X) == Verdict.Drop, "das verbotene Programm am selben Port zur selben Gegenstelle nicht");
            w.Close(bad);
            Check(w.Packet(old, X) == Verdict.Pass, "ist es weg, sendet wieder der Dienst – über den Socket von vor dem Filterstart");
        });

        yield return ("Sockets UDP: letztes Paket eines alten Sockets", () =>
        {
            foreach (var (first, second, verdict) in new[] { (GoodPid, BadPid, Verdict.Pass), (BadPid, GoodPid, Verdict.Drop) })
                foreach (var shared in new[] { false, true })
                {
                    // Das Verbinden sah der Filter nicht. Bis er das letzte Paket prüft, ist der Socket zu und ein anderes Programm am Port.
                    var w = Machine(wait: 0);
                    w.Restart(() => w.Bind(first, 6000).Peers.Add((Ip(X), 5000)));
                    var old = w.Open[0];
                    if (shared) w.Send(w.Bind(second, 6000), Y);
                    w.Close(old);
                    if (!shared) w.Send(w.Bind(second, 6000), X);
                    Check(w.Packet(old, X) == verdict, $"{(shared ? "geteilter" : "weitergegebener")} Port, {verdict} erwartet");
                    Check(w.Waits == 0, $"dafür muss niemand warten: {w.Waits}");

                    // Umgekehrt: Der alte Socket ist noch offen, der neue zu.
                    w = Machine(wait: 0);
                    w.Restart(() => w.Bind(first, 6000).Peers.Add((Ip(X), 5000)));
                    var late = w.Bind(second, 6000);
                    w.Send(late, Y);
                    var time = w.Tick();
                    w.Close(late);
                    Check(w.Packet(w.Open[0], X, time: time) == verdict, $"alter Socket noch offen, {verdict} erwartet");

                    // Das andere Programm kommt erst nach dem Paket dazu.
                    w = Machine(wait: 0);
                    w.Restart(() => w.Bind(first, 6000).Peers.Add((Ip(X), 5000)));
                    time = w.Tick();
                    w.Bind(second, 6000);
                    Check(w.Packet(w.Open[0], X, time: time) == verdict && w.Waits == 0, $"wer später kommt, zählt nicht, {verdict} erwartet ({w.Waits}-mal gewartet)");
                }
        });

        yield return ("Sockets UDP: zwei Programme schon vor dem Filterstart", () =>
        {
            var w = Machine(wait: 0);
            w.Restart(() =>
            {
                w.Bind(GoodPid, 6000).Peers.Add((Ip(X), 5000));
                w.Bind(BadPid, 6000).Peers.Add((Ip(Y), 5000));
            });
            var (good, bad) = (w.Open[0], w.Open[1]);
            Check(Enumerable.Range(0, 5).All(_ => w.Ports.Find(false, false, 6000, Ip(X), 5000) == GoodPid) && w.Packet(good, X) == Verdict.Pass, "unterscheiden lassen sie sich nicht, es gilt immer dasselbe");
            w.Waits = 0;
            w.Pass(6);
            Check(w.Packet(good, X) == Verdict.Pass && w.Waits == 0, $"beim Nachprüfen bleibt es dabei, ohne zu warten: {w.Waits}");
            var time = w.Tick();
            w.Close(bad);
            Check(w.Packet(good, X, time: time) == Verdict.Pass, "auch wenn das andere eben geschlossen hat");
        });

        yield return ("Sockets UDP: Tabelle und Ereignisse widersprechen sich", () =>
        {
            foreach (var decided in new[] { false, true })
            {
                // Verbunden hat es sich schon länger, gesendet wird erst kurz vor dem Schließen – das die Tabelle schon zeigt.
                var w = Machine(wait: 0);
                w.Restart(() => w.Bind(GoodPid, 6000).Peers.Add((Ip(X), 5000)));
                if (decided) w.Packet(w.Open[0], X);
                var bad = w.Bind(BadPid, 6000);
                w.Announce(bad, X);
                w.Pass(3);
                var time = w.Tick();
                w.Queue = [];
                w.Close(bad);
                Check(w.Packet(bad, X, time: time) == Verdict.Drop, $"das verbotene schlüpft nicht mit durch ({(decided ? "schon" : "nicht")} entschieden)");
            }
            {
                // Umgekehrt zeigt sie das erlaubte schon wieder am Port, als das Paket eines alten Sockets geprüft wird.
                var w = Machine(wait: 0);
                w.Restart(() => w.Bind(BadPid, 6000).Peers.Add((Ip(X), 5000)));
                var good = w.Bind(GoodPid, 6000);
                Check(w.Send(good, X) == Verdict.Pass, "das erlaubte darf");
                w.Close(good);
                w.Pass(6);
                var time = w.Tick();
                w.Queue = [];
                w.Bind(GoodPid, 6000);
                Check(w.Packet(w.Open[0], X, time: time) == Verdict.Drop, "seine Rückkehr kam nach dem Paket");
            }
        });

        yield return ("Sockets UDP: Verbinden nicht gemeldet", () =>
        {
            var w = Machine(wait: 0);
            var good = w.Bind(GoodPid, 6000);
            var time = w.Tick();
            w.Close(good);
            w.Close(w.Bind(BadPid, 6000));
            Check(w.Packet(good, X, time: time) == Verdict.Pass, "es war, wer den Port zuletzt abgab und ihn schon hatte");

            good = w.Bind(GoodPid, 6001);
            Check(w.Packet(good, X) == Verdict.Pass, "oder wer ihn als Einziger hält");
            w.Bind(BadPid, 6001);
            Check(w.Packet(good, X) == Verdict.Pass, "dabei bleibt es, wenn ein anderes dazukommt");
        });

        foreach (var tcp in new[] { false, true })
            yield return ($"Sockets {(tcp ? "TCP" : "UDP")}: Paket erst nach dem Schließen gestempelt", () =>
            {
                // Ein anderer Filtertreiber (Virenschutz, VPN) kann es so lange aufgehalten haben.
                var w = Machine(wait: 0);
                var good = w.Bind(GoodPid, 6000, tcp);
                w.Announce(good, X);
                w.Close(good);
                Check(w.Packet(good, X, time: w.Tick()) == Verdict.Pass, "es zählt, wer eben noch mit dieser Gegenstelle verbunden war");
                w.Close(w.Bind(BadPid, 6000, tcp));
                Check(w.Ports.Find(tcp, false, 6000, Ip(X), 5000) == GoodPid, "nicht, wer den Port zuletzt abgab");
                w.Pass(6);
                w.Close(w.Bind(BadPid, 6000, tcp));
                if (tcp) Check(w.Packet(good, X, time: w.Tick()) == Verdict.Pass, "ist darüber schon entschieden, bleibt es dabei, auch wenn der Port inzwischen durch andere Hände ging");
                var bad = w.Bind(BadPid, 6000, tcp);
                Check(w.Packet(bad, X) == (tcp ? Verdict.Reject : Verdict.Drop), "hält den Port aber schon ein anderer, dann der");
            });

        yield return ("Sockets TCP: wiederholtes SYN, der Port ist schon weitergegeben", () =>
        {
            var w = Machine(wait: 0);
            var good = w.Bind(GoodPid, 6000, tcp: true);
            Check(w.Send(good, X) == Verdict.Pass, "das erlaubte darf");
            w.Pass(3);
            var time = w.Tick();
            w.Queue = [];
            w.Close(good);
            w.Announce(w.Bind(BadPid, 6000, tcp: true), X);
            Check(w.Packet(good, X, time: time) == Verdict.Pass, "die Tabelle nennt schon das nächste Programm mit derselben Gegenstelle");
        });

        foreach (var tcp in new[] { false, true })
            yield return ($"Sockets {(tcp ? "TCP" : "UDP")}: letztes Paket des nächsten Besitzers, seine Verbindung ist noch nicht gemeldet", () =>
            {
                foreach (var judged in new[] { true, false })
                {
                    var w = Machine(wait: 1);
                    var good = w.Bind(GoodPid, 6000, tcp);
                    w.Send(good, X);
                    w.Close(good);
                    var bad = w.Bind(BadPid, 6000, tcp);
                    w.Queue = [];
                    if (judged) w.Send(bad, X);
                    else w.Announce(bad, X);
                    w.Close(bad);
                    Check(w.Ports.Find(tcp, false, 6000, Ip(X), 5000, judged ? BadPid : 0, bad.Closed) == BadPid, $"wer mit dieser Gegenstelle zuletzt verbunden war, zählt nicht mehr ({(judged ? "schon entschieden" : "neu")})");
                    Check(w.Packet(bad, X) == (tcp ? Verdict.Reject : Verdict.Drop), "es bleibt verboten");
                }
            });

        yield return ("Sockets UDP: letztes Paket am geteilten Port, die Verbindung ist nicht vermerkt", () =>
        {
            foreach (var many in new[] { false, true })
                foreach (var (mine, other, verdict) in new[] { (BadPid, SvcPid, Verdict.Drop), (GoodPid, BadPid, Verdict.Pass) })
                {
                    var w = Machine(wait: 0);
                    w.Restart(() => w.Bind(other, 5353));
                    var s = w.Bind(mine, 5353);
                    w.Send(s, X);
                    if (many) for (var i = 1; i <= 40; i++) w.Send(s, $"203.0.113.{i}");
                    else w.Restart();
                    Check(w.Packet(s, X) == verdict, $"vorher ({verdict}, {(many ? "viele Gegenstellen" : "Filter neu gestartet")})");
                    w.Waits = 0;
                    Check(w.SendAndClose(s, X) == verdict, $"das letzte zählt nicht zum anderen Programm ({verdict}, {(many ? "viele Gegenstellen" : "Filter neu gestartet")})");
                    Check(w.Waits == 0, $"dafür muss niemand warten: {w.Waits}");
                }
        });

        yield return ("Sockets UDP: ein drittes Programm am geteilten Port, spät gemeldet", () =>
        {
            foreach (var (path, other, verdict) in new[] { (Bad, SvcPid, Verdict.Drop), (Good, BadPid, Verdict.Pass) })
                foreach (var left in new[] { false, true })
                {
                    var w = Machine(wait: 0);
                    w.Programs[1200] = path;
                    w.Restart(() => w.Bind(other, 5353));
                    var mine = w.Bind(1200, 5353);
                    w.Send(mine, X);
                    w.Restart(); // die Verbindung ist jetzt nicht mehr vermerkt
                    w.Pass(6);
                    FakeSocket third = null!;
                    if (left) w.Announce(third = w.Bind(NewPid, 5353), X); // es hat sich mit derselben Gegenstelle verbunden, gesendet hat es nichts
                    w.Pass(6);
                    var late = w.Delayed(() =>
                    {
                        if (left) w.Close(third);
                        else w.Bind(NewPid, 5353);
                    });
                    Check(w.Packet(mine, X) == verdict, $"solange bleibt es beim Urteil ({verdict}, {(left ? "es ist schon wieder weg" : "neu")})");
                    foreach (var e in late) w.Ports.Handle(e);
                    Check(w.Packet(mine, X) == verdict, $"danach auch ({verdict}, {(left ? "es ist schon wieder weg" : "neu")})");
                }
        });

        yield return ("Sockets UDP: weitergegebener Port, spät gemeldet, die Port-Tabelle ist eben erst gelesen", () =>
        {
            var w = Machine(wait: 0);
            var other = w.Bind(SvcPid, 7000);
            w.Send(other, Y);
            var good = w.Bind(GoodPid, 6000);
            w.Send(good, X);
            w.Close(good);
            w.Pass(6);
            w.Packet(other, Y);
            var reads = w.TableReads;
            FakeSocket bad = null!;
            w.Delayed(() => w.Announce(bad = w.Bind(BadPid, 6000), X));
            Check(w.Packet(bad, X) == Verdict.Drop, "das verbotene erbt die Erlaubnis nicht");
            Check(w.TableReads == reads + 1, $"dafür wird die Tabelle noch einmal gelesen: {w.TableReads - reads}");
        });

        yield return ("Sockets UDP: verbotenes Programm sendet am fremden Port und ist schon weg", () =>
        {
            var w = Machine(wait: 0);
            w.Send(w.Bind(GoodPid, 6000), Y);
            w.Queue = [];
            var bad = w.Bind(BadPid, 6000);
            w.Announce(bad, X);
            var time = w.Tick();
            w.Close(bad);
            Check(w.Packet(bad, X, time: time) == Verdict.Drop, "die Tabelle nennt nur noch das erlaubte, aber das hat sich mit dieser Gegenstelle nicht verbunden");
        });

        yield return ("Sockets UDP: viele Gegenstellen an einem Port", () =>
        {
            var w = Machine(wait: 0);
            var s = w.Bind(GoodPid, 6000);
            w.TableReads = 0;
            var version = w.PortVersion(false, false, 6000, 0);
            for (var i = 0; i < 2000; i++) w.Send(s, $"198.51.{100 + i / 250}.{1 + i % 250}");
            Check(w.TableReads == 0 && w.PortVersion(false, false, 6000, 0) == version, "die Ereignisse genügen, Gemerktes bleibt gültig");
            w.Close(s);
            var passed = 0;
            for (var i = 0; i < 2000; i++) if (w.Packet(s, $"198.51.{100 + i / 250}.{1 + i % 250}") == Verdict.Pass) passed++;
            Check(passed == 2000 && w.TableReads <= 2, $"nach dem Schließen behalten {passed} von 2000 Nachzüglern ihr Urteil, {w.TableReads} Abfrage der Port-Tabelle");
            Check(w.Waits == 0, $"ohne dass der Paket-Thread wartet: {w.Waits}");

            const string First = "198.51.200.1";
            var good = w.Bind(GoodPid, 6001);
            for (var i = 0; i < 40; i++) w.Send(good, $"198.51.{200 + i}.1"); // mehr, als je Port vermerkt werden
            var bad = w.Bind(BadPid, 6001);
            Check(w.Send(bad, First) == Verdict.Drop, "ein verbotenes Programm am selben Port zur ersten Gegenstelle nicht");
            w.Close(bad);
            Check(w.Packet(good, First) == Verdict.Pass, "ist es weg, sendet wieder das erlaubte, auch wenn seine Verbindung nicht mehr vermerkt ist");
        });

        yield return ("Sockets UDP: „System“ und ein Programm am selben Port", () =>
        {
            foreach (var pids in new[] { new[] { PortOwners.SystemPid, BadPid }, [BadPid, PortOwners.SystemPid] })
            {
                var w = Machine();
                w.Restart(() =>
                {
                    foreach (var pid in pids) w.Bind(pid, 6000);
                });
                Check(w.Packet(w.Open.Find(s => s.Pid == BadPid)!, X) == Verdict.Drop, "im Zweifel das Programm, denn „System“ darf mehr");
            }
        });

        yield return ("Sockets UDP: der Kern schließt einen unbekannten Socket", () =>
        {
            var w = Machine();
            w.Ports.Handle(new SocketEvent(SocketEventKind.Close, false, false, 6000, PortOwners.SystemPid, 4711, 0, default, 0, false, w.Tick()));
            Check(w.Ports.Find(false, false, 6000, Ip(X), 5000) == 0, "wem er gehörte, ist offen: Ein spätes Paket gilt nicht als „System“");
        });

        yield return ("Sockets UDP: verlassene Ports", () =>
        {
            var w = Machine();
            w.Close(w.Bind(GoodPid, 6000));
            w.Pass(8);
            w.Close(w.Bind(BadPid, 6000));
            w.Pass(3);
            w.Bind(GoodPid, 6001);
            Check(w.Ports.Counted(false, false, 6000) == BadPid, "Datenmengen kommen verspätet und zählen noch beim letzten Besitzer");
            w.Pass(20);
            w.Bind(GoodPid, 6002);
            Check(w.Ports.Size == (2, 2), $"danach ist der Port vergessen: {w.Ports.Size}");
        });

        yield return ("Sockets UDP: unbekannte Absender halten das Netz nicht auf", () =>
        {
            var w = Machine(OperationMode.SilentAllow, wait: 0);
            w.WaitingTakesTime = true;
            var ghost = new FakeSocket { Pid = 1, Tcp = false, V4 = true, V6 = false, Loopback = false, Port = 30000 };
            for (var second = 1; second <= 2; second++)
            {
                (w.Waits, w.TableReads) = (0, 0);
                for (var i = 0; i < 200; i++)
                {
                    ghost.Port++;
                    w.Packet(ghost, X);
                }
                Check(w.Waits is > 0 and < 10, $"von 200 Paketen ohne zugehörigen Socket warten je Sekunde nur die ersten: {w.Waits}");
                Check(w.TableReads < 210, $"nur für sie wird die Port-Tabelle danach noch einmal gelesen: {w.TableReads} Abfragen");
                w.Pass(1);
            }
        });

        yield return ("Sockets: Ereignis während der Suche", () =>
        {
            var b = new Bench(OperationMode.SilentAllow, new Rule { Action = RuleAction.Deny, Process = Bad });
            b.Procs.Finding = () =>
            {
                // Während das Programm gesucht wird, wechselt der Port den Besitzer.
                b.Procs.Finding = null;
                b.Procs.Rebind(false, 50001);
            };
            Check(b.Udp(50001) == Verdict.Pass, "das erste Paket gehört noch dem alten");
            Check(b.Udp(50001, process: Bad) == Verdict.Drop, "beim nächsten wird neu gesucht");
        });

        yield return ("Sockets: Zufall", () =>
        {
            var (packets, mistake) = (0, "");
            for (var seed = 1; seed <= 300 && mistake.Length == 0; seed++) (var n, mistake) = Roll(seed, 300, ref packets);
            Check(mistake.Length == 0, mistake);
            Check(packets > 20_000, $"nur {packets} Pakete geprüft");
        });
    }

    /// <summary>Zufällige Folge aus Öffnen, Senden, Empfangen, Schließen, Warten und Neustarts auf wenigen Ports. Zu jedem Paket ist der wahre
    /// Absender bekannt; das Urteil muss seines sein. Ausgenommen ist, was sich am Paket nicht unterscheiden lässt: dieselbe Gegenstelle am
    /// geteilten Port, wenn sich ein anderer später verbunden hat oder der Filter das Verbinden nicht sehen konnte.</summary>
    private static (int, string) Roll(int seed, int steps, ref int packets)
    {
        var r = new Random(seed);
        var w = Machine(wait: 0);
        int[] pids = [GoodPid, BadPid, NewPid];
        string[] remotes = [X, Y, X6, "2001:db8:99::8", Mdns];
        // Wer an eine Gegenstelle am Port gesendet hat, der letzte zuletzt – soweit der Filter es sehen konnte
        var connected = new Dictionary<(ushort, string), List<FakeSocket>>();
        // Programme, die einen Port schon beim letzten Filterstart hielten: Mit wem sie verbunden sind, konnte der Filter nicht sehen.
        var old = new HashSet<(int, ushort, bool)>();
        var trace = new List<string>();
        for (var step = 0; step < steps; step++)
        {
            w.Pass(r.NextDouble() < 0.1 ? r.Next(1, 200) : 0.1 + r.NextDouble() * 0.5);
            var port = (ushort)(50000 + r.Next(4));
            var s = w.Open.Count > 0 ? w.Open[r.Next(w.Open.Count)] : null;
            var remote = s is { Tcp: true, Connection: not 0 } ? s.Remote.Address.ToString() : remotes[r.Next(remotes.Length)];
            var reachable = s != null && (remote.Contains(':') ? s.V6 : s.V4);
            switch (r.Next(13))
            {
                case 0 or 1 or 2:
                    var family = r.Next(3);
                    var fresh = w.Bind(pids[r.Next(3)], port, r.Next(4) == 0, family != 1, family != 0);
                    if (fresh.Tcp && w.Open.Any(o => o != fresh && o.Tcp && o.Port == port)) w.Close(fresh); // dieselbe TCP-Verbindung gibt es nicht zweimal
                    else trace.Add($"{fresh.Pid} öffnet {Name(fresh)} v4={fresh.V4} v6={fresh.V6}");
                    break;
                case 3 when s != null:
                    w.Close(s);
                    trace.Add($"{s.Pid} schließt {Name(s)}");
                    // Ein Nachzügler – solange kein anderer am Port mit dieser Gegenstelle zu tun hat (bei Multicast: auch keiner hatte)
                    if (reachable && !s.Tcp && Last(s, remote, false) == s && Alone(s, remote) && (remote != Mdns || connected[(s.Port, remote)].All(o => o.Pid == s.Pid))
                        && Judge(s, remote, w.Packet(s, remote), "sendet (Nachzügler)") is { } wrong) return (step, wrong);
                    break;
                case 4 when reachable && !s!.Tcp && remote != Mdns:
                    if (s.Peers.Contains((Ip(remote), 5000))) break;
                    w.Receive(remote, 5000, s);
                    trace.Add($"{s.Pid} bekommt etwas von {remote} an {Name(s)}");
                    break;
                case 5 when r.Next(6) == 0:
                    w.Restart();
                    connected.Clear();
                    old = [.. w.Open.Where(o => !o.Tcp).SelectMany(o => new[] { (o.Pid, o.Port, false, o.V4), (o.Pid, o.Port, true, o.V6) }).Where(o => o.Item4).Select(o => (o.Pid, o.Port, o.Item3))];
                    trace.Add("Filter neu gestartet");
                    break;
                case 6 when reachable && !s!.Peers.Contains((Ip(remote), 5000)):
                    Connect(s, remote);
                    var clear = Clear(s, remote);
                    var last = w.SendAndClose(s, remote);
                    if (clear && Judge(s, remote, last, "sendet und schließt") is { } slip) return (step, slip);
                    packets++;
                    break;
                case 7:
                    // Mehreres dicht hintereinander: Pakete und Ereignisse holt SnitchBox in beliebiger Verzahnung ab.
                    w.Queue = [];
                    var sent = new List<(FakeSocket Socket, string Remote, long Time, bool Clear)>();
                    var back = new List<int>(); // Programme, die den Port schon beim Filterstart hielten: Es sieht aus, als wären sie nie weg gewesen
                    for (var n = r.Next(2, 7); n > 0; n--)
                    {
                        var from = w.Open.Count > 0 && r.Next(2) == 0 ? w.Open[r.Next(w.Open.Count)] : w.Bind(pids[r.Next(3)], port, false, true, r.Next(2) == 0);
                        if (old.Any(o => o.Item1 == from.Pid && o.Item2 == from.Port)) back.Add(from.Pid);
                        var to = from is { Tcp: true, Connection: not 0 } ? from.Remote.Address.ToString() : remotes[r.Next(remotes.Length)];
                        if (!(to.Contains(':') ? from.V6 : from.V4)) continue;
                        if (!from.Peers.Contains((Ip(to), 5000))) Connect(from, to);
                        sent.Add((from, to, 0, Clear(from, to)));
                        w.Announce(from, to);
                        sent[^1] = sent[^1] with { Time = w.Tick() };
                        trace.Add($"{from.Pid} sendet an {to} von {Name(from)}, Paket {sent.Count}");
                        if (r.Next(2) == 0) continue;
                        w.Close(from);
                        trace.Add($"{from.Pid} schließt {Name(from)}");
                    }
                    foreach (var m in sent)
                    {
                        for (var n = r.Next(w.Queue.Count + 1); n > 0; n--) w.DeliverOne();
                        // Hat das Paket die Ereignisse vor ihm überholt, ist ein falsches Urteil möglich – aber nur dieses eine.
                        var informed = w.Queue.TrueForAll(e => e.Time > m.Time) && (m.Socket.Tcp || back.TrueForAll(pid => pid == m.Socket.Pid));
                        var result = w.Packet(m.Socket, m.Remote, time: m.Time);
                        if (!m.Clear || !informed) trace.Add($"({m.Socket.Pid} → {m.Remote} von {Name(m.Socket)}: {result}, {(m.Clear ? "Ereignisse fehlen noch" : "nicht zu unterscheiden")})");
                        else if (Judge(m.Socket, m.Remote, result, $"sendete (Paket {sent.IndexOf(m) + 1} der Folge)") is { } mixed) return (step, mixed);
                        packets++;
                    }
                    w.Deliver();
                    break;
                default:
                    if (!reachable) break;
                    if (!s!.Peers.Contains((Ip(remote), 5000))) Connect(s, remote);
                    var known = Clear(s, remote);
                    var verdict = w.Send(s, remote);
                    if (!known) trace.Add($"({s.Pid} → {remote} von {Name(s)}: {verdict}, nicht zu unterscheiden)");
                    else if (Judge(s, remote, verdict, "sendet") is { } error) return (step, error);
                    packets++;
                    break;
            }
        }
        foreach (var s in w.Open.ToList()) w.Close(s);
        w.Pass(11);
        w.Bind(GoodPid, 50009);
        return (steps, w.Ports.Size == (1, 1) ? "" : $"Lauf {seed}: Es bleibt etwas liegen: {w.Ports.Size}");

        static string Name(FakeSocket s) => $"{(s.Tcp ? "TCP" : "UDP")} {s.Port} (Nr. {s.Endpoint})";
        void Connect(FakeSocket s, string remote)
        {
            if (!connected.TryGetValue((s.Port, remote), out var list)) connected[(s.Port, remote)] = list = [];
            if (!s.Tcp) list.Add(s);
        }
        IEnumerable<FakeSocket> Others(FakeSocket s, string remote) => w.Open.Where(o => o.Pid != s.Pid && !o.Tcp && o.Port == s.Port && (remote.Contains(':') ? o.V6 : o.V4));
        bool OldAmong(FakeSocket s, string remote) => Others(s, remote).Any(o => old.Contains((o.Pid, o.Port, remote.Contains(':'))));
        FakeSocket? Last(FakeSocket s, string remote, bool open) => connected.GetValueOrDefault((s.Port, remote))?.LastOrDefault(o => !open || w.Open.Contains(o));
        // Kein anderer am Port hat mit dieser Gegenstelle zu tun, und der Filter weiß es.
        bool Alone(FakeSocket s, string remote) => !Others(s, remote).Any(o => o.Peers.Contains((Ip(remote), 5000))) && !OldAmong(s, remote);
        // Eindeutig ist, wer allein am Port ist (und es seit dem Filterstart war: Was ein altes Programm noch offen hat, sagen die Ereignisse nicht),
        // wer sich zuletzt verbunden hat und wer als Einziger etwas von dort bekommen hat.
        bool Clear(FakeSocket s, string remote)
        {
            var v6 = remote.Contains(':');
            if (s.Tcp || (!Others(s, remote).Any() && (remote != Mdns || !old.Any(o => o.Item1 != s.Pid && o.Item2 == s.Port && o.Item3 == v6)))) return true;
            return remote != Mdns && (Last(s, remote, true) == s || (s.Peers.Contains((Ip(remote), 5000)) && Alone(s, remote)));
        }

        string? Judge(FakeSocket s, string remote, Verdict verdict, string what)
        {
            trace.Add($"{s.Pid} {what} an {remote} von {Name(s)}: {verdict}");
            var expected = s.Pid == GoodPid ? Verdict.Pass : s.Pid == NewPid ? Verdict.Hold : s.Tcp ? Verdict.Reject : Verdict.Drop;
            return verdict == expected ? null : $"Lauf {seed}: {verdict} statt {expected}\n    " + string.Join("\n    ", trace.Where(t => t.Contains("Filter") || t.Contains($" {s.Port} ")).TakeLast(30));
        }
    }
}
