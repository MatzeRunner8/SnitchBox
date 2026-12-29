// Wem gehört ein lokaler Port, wenn ein gemerktes Urteil hinfällig wird oder die Ereignisse des Treibers nicht nachkommen? Funde der zweiten
// unabhängigen Durchsicht und Messungen dazu in der Test-VM.
using System.Diagnostics;
using SnitchBox.Core;

static partial class ReportTests
{
    private static int _otherRules;

    /// <summary>Irgendeine Regeländerung, die mit den beteiligten Programmen nichts zu tun hat: Danach gilt kein gemerktes Urteil mehr.</summary>
    private static void ChangeRules(FakeWindows w) => w.Engine.Mutate(s => s.Rules.Add(new Rule { Action = RuleAction.Deny, Process = $@"C:\Apps\sonst{++_otherRules}.exe" }));

    /// <summary>Ereignisse bleiben so lange liegen, bis der Filter den Rückstand bemerkt; danach holt er ihn auf.</summary>
    private static void Backlog(FakeWindows w, double seconds, Action? meanwhile = null, int events = 1)
    {
        w.Queue = [];
        var others = Enumerable.Range(0, events).Select(i => w.Bind(NewPid, (ushort)(20000 + i))).ToList();
        w.Pass(seconds);
        w.DeliverOne();
        meanwhile?.Invoke();
        w.Deliver();
        foreach (var s in others) w.Close(s);
    }

    /// <summary>Mehr Gegenstellen, als je Port vermerkt werden.</summary>
    private static void ManyRemotes(FakeWindows w, FakeSocket s)
    {
        for (var i = 1; i <= 40; i++) w.Send(s, $"203.0.113.{i}");
    }

    private static IEnumerable<(string, Action)> BacklogSections()
    {
        var events = new (string Name, Action<FakeWindows, FakeSocket> Happens)[]
        {
            ("Regeln geändert", (w, _) => ChangeRules(w)),
            ("lange Pause", (w, _) => w.Pass(130)),
            ("viele Gegenstellen, Regeln geändert", (w, s) => { ManyRemotes(w, s); ChangeRules(w); }),
            ("viele Gegenstellen, lange Pause", (w, s) => { ManyRemotes(w, s); w.Pass(130); }),
            ("Rückstand der Ereignisse, Regeln geändert", (w, _) => { Backlog(w, 0.2); ChangeRules(w); }),
            ("verlorene Ereignisse, Regeln geändert", (w, _) => { Backlog(w, 5); ChangeRules(w); }),
            ("Filter neu gestartet, Regeln geändert", (w, _) => { w.Restart(); ChangeRules(w); }),
        };
        foreach (var (name, happens) in events)
            yield return ($"Sockets UDP: geteilter Port, {name}", () =>
            {
                foreach (var old in new[] { true, false })
                    foreach (var (first, second, verdict) in new[] { (SvcPid, BadPid, Verdict.Drop), (BadPid, GoodPid, Verdict.Pass) })
                    {
                        // Das erste Programm hält den Port, das zweite gesellt sich dazu und verbindet sich mit X. Windows meldet das nur einmal.
                        var w = Machine(wait: 0);
                        if (old) w.Restart(() => w.Bind(first, 5353));
                        else w.Bind(first, 5353);
                        var s = w.Bind(second, 5353);
                        Check(w.Send(s, X) == verdict, $"{verdict} erwartet, zuerst");
                        happens(w, s);
                        for (var i = 0; i < 3; i++, w.Pass(10)) Check(w.Packet(s, X) == verdict, $"{verdict} erwartet, danach (Paket {i + 1}, {(old ? "vor" : "nach")} dem Filterstart)");
                    }
            });

        yield return ("Sockets UDP: geteilter Port, viele Gegenstellen, nichts gemerkt", () =>
        {
            foreach (var old in new[] { true, false })
            {
                var w = Machine(wait: 0);
                if (old) w.Restart(() => w.Bind(SvcPid, 5353));
                else w.Bind(SvcPid, 5353);
                ManyRemotes(w, w.Bind(BadPid, 5353));
                Check(w.Ports.Find(false, false, 5353, Ip("203.0.113.1"), 5000) == BadPid, "am ehesten war es, wer mehr Verbindungen hat, als vermerkt sind");
                Check(w.Send(w.Open[0], X) == Verdict.Pass && w.Ports.Find(false, false, 5353, Ip(X), 5000) == SvcPid, "die Verbindungen des anderen verdrängt es nicht");
                w.Send(w.Open[1], "203.0.113.41");
                w.Pass(3);
                Check(w.Ports.Find(false, false, 5353, Ip(X), 5000) == SvcPid, "auch später nicht");

                // Umgekehrt: Das erlaubte Programm hat viele Verbindungen, das verbotene eine, und zwar die älteste.
                w = Machine(wait: 0);
                if (old) w.Restart(() => w.Bind(SvcPid, 5353));
                else w.Bind(SvcPid, 5353);
                w.Send(w.Bind(BadPid, 5353), X);
                ManyRemotes(w, w.Open[0]);
                w.Pass(3);
                Check(w.Ports.Find(false, false, 5353, Ip(X), 5000) == BadPid, "auch die eines verbotenen Programms bleibt vermerkt");
            }
        });

        yield return ("Sockets UDP: geteilter Port, viele Gegenstellen, der andere bekommt etwas", () =>
        {
            foreach (var old in new[] { true, false })
            {
                var w = Machine(wait: 0);
                if (old) w.Restart(() => w.Bind(SvcPid, 5353));
                else w.Bind(SvcPid, 5353);
                var (service, bad) = (w.Open[0], w.Bind(BadPid, 5353));
                Check(w.Send(bad, X) == Verdict.Drop && w.Send(bad, Mdns) == Verdict.Drop, "gesperrt");
                ManyRemotes(w, bad);
                w.Receive(X, 5000, service);
                Check(w.Packet(bad, X) == Verdict.Drop, "von derselben Gegenstelle zu hören, macht den Dienst nicht zum Absender");
                Check(w.Send(service, Mdns) == Verdict.Pass, "bei Multicast zählt trotzdem, wer den Port am längsten hält");
            }
        });

        yield return ("Sockets UDP: geteilter Port, erstes Paket während eines Rückstands", () =>
        {
            foreach (var old in new[] { true, false })
                foreach (var (first, second, verdict) in new[] { (SvcPid, BadPid, Verdict.Drop), (BadPid, GoodPid, Verdict.Pass) })
                {
                    var w = Machine(wait: 0);
                    if (old) w.Restart(() => w.Bind(first, 5353));
                    else w.Bind(first, 5353);
                    FakeSocket s = null!;
                    Backlog(w, 0.2, () =>
                    {
                        s = w.Bind(second, 5353);
                        Check(w.Send(s, X) == verdict, $"{verdict} erwartet: am ehesten, wer eben erst dazukam");
                        Check(w.Waits == 0, "auf ein Ereignis zu warten, lohnt sich dann nicht");
                    });
                    for (var i = 0; i < 3; i++, w.Pass(10)) Check(w.Packet(s, X) == verdict, $"{verdict} erwartet, danach (Paket {i + 1})");
                }
        });

        yield return ("Sockets UDP: Programm wechselt während eines Rückstands", () =>
        {
            // Beide Sockets, das Verbinden und das Schließen stehen noch in der Warteschlange; die Port-Tabelle weiß es schon.
            var w = Machine(wait: 0);
            var good = w.Bind(GoodPid, 6000);
            Check(w.Send(good, X) == Verdict.Pass, "das erste darf");
            Backlog(w, 0.2, () =>
            {
                w.Close(good);
                var bad = w.Bind(BadPid, 6000);
                w.Pass(1);
                Check(w.Send(bad, X) == Verdict.Drop, "das nächste erbt nichts");
                Check(w.Ports.Counted(false, false, 6000) == 0, "Datenmengen richten sich solange nach der Port-Tabelle");
            });
            Check(w.Packet(w.Open[^1], X) == Verdict.Drop && w.Ports.Counted(false, false, 6000) == BadPid, "auch danach");
        });

        yield return ("Sockets UDP: „verbunden“ kommt lange nach dem Paket", () =>
        {
            foreach (var (first, second, verdict) in new[] { (GoodPid, BadPid, Verdict.Drop), (BadPid, GoodPid, Verdict.Pass) })
            {
                var w = Machine(wait: 0);
                var s = w.Bind(first, 6000);
                w.Send(s, X);
                w.Close(s);
                s = w.Bind(second, 6000);
                w.Queue = [];
                w.Announce(s, X);
                var later = w.Queue;
                w.Queue = null;
                var right = 0;
                for (var i = 0; i < 50; i++, w.Pass(0.001)) if (w.Packet(s, X) == verdict) right++;
                Check(right == 50, $"solange zählt, wer den Port hält, nicht wer ihn abgab: {right} von 50 Paketen richtig");
                foreach (var e in later) w.Ports.Handle(e);
                Check(w.Packet(s, X) == verdict, "danach auch");
            }
        });

        yield return ("Sockets: Rückstand bei sehr vielen Ereignissen", () =>
        {
            // Nach einem Aussetzer schwindet er nur langsam und pendelt um die Grenze. Jedes Mal neu anzufangen, würde ihn erst recht verlängern.
            var w = Machine(wait: 0);
            w.Restart(() => w.Bind(SvcPid, 5353));
            var bad = w.Bind(BadPid, 5353);
            w.Send(bad, X);
            w.Pass(5); // ab jetzt gilt das Ereignis nicht mehr ohne Blick in die Tabelle
            w.TableReads = 0;
            for (var i = 0; i < 9000; i++)
            {
                var lag = 0.15 - i % 3000 * 0.00003 + i % 2 * 0.0002;
                w.Ports.Handle(new SocketEvent(SocketEventKind.Bind, false, true, (ushort)(10000 + i), NewPid, (ulong)(100_000 + i), 0, default, 0, false, w.Tick() - (long)(lag * Stopwatch.Frequency)));
            }
            Check(w.TableReads == 0, $"dafür liest er keine Port-Tabellen, auch nicht beim dritten Mal: {w.TableReads}");
            w.TableReads = 0;
            var wrong = 0;
            for (var i = 0; i < 1000; i++) if (w.Packet(bad, X) != Verdict.Drop) wrong++;
            Check(wrong == 0 && w.TableReads <= 2, $"das Urteil bleibt, fast ohne Abfragen: {wrong} falsch, {w.TableReads} Abfragen");
        });

        yield return ("Sockets TCP: von einem anderen Filter blockiert", () =>
        {
            // Sperrt die Windows-Firewall eine Verbindung, meldet Windows nur das Ende des Sockets, nicht das der Verbindung (gemessen).
            var w = Machine(wait: 0);
            for (var i = 0; i < 200; i++)
            {
                var s = w.Bind(GoodPid, (ushort)(50000 + i % 4), tcp: true, v4: true, v6: true);
                w.Announce(s, X);
                s.Connection = 0;
                w.Close(s);
            }
            var bad = w.Bind(BadPid, 50003, tcp: true);
            w.Queue = [];
            Check(w.Send(bad, X) == Verdict.Reject, "wer den Port danach bekommt, gilt nicht als das vorige Programm");
            w.Deliver();
            w.Close(bad);
            var server = w.Bind(SvcPid, 445, tcp: true);
            for (var i = 0; i < 500; i++) w.Receive($"203.0.113.{i % 250 + 1}", (ushort)(1000 + i), server);
            server.Accepted.Clear();
            Check(w.Ports.Size.Sockets == 1, $"was beim Lauscher ankommt, zählt zu ihm: {w.Ports.Size}");
            w.Close(server);
            w.Pass(20);
            w.Bind(GoodPid, 6000);
            Check(w.Ports.Size == (1, 1), $"danach ist alles vergessen: {w.Ports.Size}");
        });

        yield return ("Sockets TCP: Lauscher und angenommene Verbindungen", () =>
        {
            foreach (var old in new[] { true, false })
            {
                var w = Machine();
                if (old) w.Restart(() => w.Bind(SvcPid, 445, tcp: true));
                else w.Bind(SvcPid, 445, tcp: true);
                var server = w.Open[0];
                w.Receive(X, 1000, server);
                w.CloseAccepted(server);
                w.Pass(20);
                w.Bind(GoodPid, 6000);
                Check(w.Ports.Counted(true, false, 445) == SvcPid && w.Ports.Size == (2, 2), $"endet eine angenommene Verbindung, lauscht das Programm weiter: {w.Ports.Size}");
                w.Receive(Y, 1000, server);
                w.Close(server);
                Check(w.Ports.Counted(true, false, 445) == SvcPid, "endet der Lauscher zuerst, zählen ihre Datenmengen kurz noch beim Programm; danach nennt es die Port-Tabelle");
                w.CloseAccepted(server);
                w.Pass(20);
                w.Bind(GoodPid, 6001);
                Check(w.Ports.Counted(true, false, 445) == 0 && w.Ports.Size == (2, 2), $"vermerkt bleibt nichts: {w.Ports.Size}");
            }
        });

        yield return ("Sockets UDP: Nummer neu vergeben, „geschlossen“ ging verloren", () =>
        {
            var w = Machine(wait: 0);
            foreach (var (pid, kind, remote) in new[] { (GoodPid, SocketEventKind.Bind, default(IpKey)), (GoodPid, SocketEventKind.Connect, Ip(X)), (BadPid, SocketEventKind.Bind, default) })
                w.Ports.Handle(new SocketEvent(kind, false, false, 6000, pid, 71, 0, remote, (ushort)(kind == SocketEventKind.Connect ? 5000 : 0), false, w.Tick()));
            Check(w.Ports.Find(false, false, 6000, Ip(X), 5000) == BadPid, "die Verbindung des vorigen Sockets zählt nicht mehr");
        });

        yield return ("Sockets TCP: ein Socket versucht es mehrmals", () =>
        {
            var w = Machine(wait: 0);
            var s = w.Bind(BadPid, 50001, tcp: true);
            for (var i = 0; i < 40; i++)
            {
                s.Peers.Clear();
                s.Connection = 0;
                Check(w.Send(s, i < 39 ? X : Y) == Verdict.Reject, $"Versuch {i + 1}");
            }
            w.Close(s);
            Check(w.Send(w.Bind(GoodPid, 50001, tcp: true), X) == Verdict.Pass, "das nächste Programm am selben Port");
        });

        yield return ("Sockets TCP: der Kern verbindet den Socket eines Programms", () =>
        {
            var w = Machine();
            w.Ports.Handle(new SocketEvent(SocketEventKind.Bind, true, false, 6000, BadPid, 71, 0, default, 0, false, w.Tick()));
            w.Ports.Handle(new SocketEvent(SocketEventKind.Connect, true, false, 6000, PortOwners.SystemPid, 72, 71, Ip(X), 5000, false, w.Tick()));
            Check(w.Ports.Find(true, false, 6000, Ip(X), 5000) == BadPid, "das gilt nicht als „System“");
        });

        yield return ("Sockets UDP: Nachzügler vieler Verbindungen, der Port ist schon weitergegeben", () =>
        {
            foreach (var (first, second, verdict) in new[] { (GoodPid, BadPid, Verdict.Pass), (BadPid, GoodPid, Verdict.Drop) })
            {
                var w = Machine(wait: 0);
                var s = w.Bind(first, 6000);
                for (var i = 0; i < 200; i++) w.Send(s, $"203.0.113.{i}");
                var time = w.Tick();
                w.Close(s);
                w.Bind(second, 6000);
                w.TableReads = 0;
                var right = 0;
                for (var i = 0; i < 200; i++) if (w.Packet(s, $"203.0.113.{i}", time: time) == verdict) right++;
                Check(right == 200 && w.Waits == 0 && w.TableReads <= 1, $"{right} von 200 richtig ({verdict}), {w.Waits}-mal gewartet, {w.TableReads} Abfragen der Port-Tabelle");
            }
        });

        foreach (var tcp in new[] { false, true })
            yield return ($"Sockets {(tcp ? "TCP" : "UDP")}: Prozessnummer neu vergeben", () =>
            {
                var w = Machine();
                Check(w.Send(w.Bind(GoodPid, 6000, tcp), X) == Verdict.Pass, "das erste Programm darf");
                w.Quit(GoodPid);
                w.Programs[GoodPid] = Bad;
                Check(w.Send(w.Bind(GoodPid, 6000, tcp), X) == (tcp ? Verdict.Reject : Verdict.Drop), "das nächste mit derselben Nummer erbt nichts");
            });

        yield return ("Sockets UDP: Nachzügler, das Urteil ist hinfällig", () =>
        {
            foreach (var watched in new[] { true, false })
            {
                var w = Machine();
                w.Restart(events: watched);
                var bad = w.Bind(BadPid, 6000);
                Check(w.Send(bad, X) == Verdict.Drop, "gesperrt");
                ChangeRules(w);
                w.Close(bad);
                w.Pass(1.1);
                Check(w.Packet(bad, X) == Verdict.Drop && w.Engine.Alerts.Count == 0, $"nach einer Regeländerung ist der Absender noch bekannt ({(watched ? "mit" : "ohne")} Ereignisse des Treibers)");

                var asked = w.Bind(NewPid, 6001);
                Check(w.Send(asked, X) == Verdict.Hold, "ohne Regel wird gefragt");
                w.Engine.Resolve(w.Engine.Alerts[0].Id, true, null);
                w.Close(asked);
                w.Pass(1.1);
                Check(w.Packet(asked, X, time: w.Tick()) == Verdict.Pass && w.Engine.Alerts.Count == 0, $"eine einmalige Antwort gilt auch für das letzte Paket ({(watched ? "mit" : "ohne")} Ereignisse des Treibers)");
            }
            var late = Machine();
            late.Restart(events: false);
            var gone = late.Bind(GoodPid, 6000);
            Check(late.Send(gone, X) == Verdict.Pass, "erlaubt");
            late.Pass(130);
            late.Close(gone);
            Check(late.Packet(gone, X) == Verdict.Hold && late.Engine.Alerts.Single().Connection.ProcessPath == "", "nach langer Stille nicht mehr: Die Erlaubnis geht nicht auf einen Unbekannten über");
        });

        yield return ("Sockets UDP: ohne Ereignisse, ein freier Port wird neu vergeben", () =>
        {
            var w = Machine();
            w.Restart(events: false);
            var asked = w.Bind(NewPid, 6000);
            Check(w.Send(asked, X) == Verdict.Hold, "ohne Regel wird gefragt");
            w.Close(asked);
            w.Pass(10);
            w.Send(w.Bind(SvcPid, 7000), X);
            var reads = w.TableReads;
            Check(w.Send(w.Bind(GoodPid, 6000), X) == Verdict.Pass, "dass ihn niemand hält, folgt nicht aus einer Tabelle, die älter ist als der Socket");
            Check(w.TableReads == reads + 1, $"dafür wird sie einmal neu gelesen: {w.TableReads - reads}");

            var good = w.Bind(GoodPid, 6001);
            w.Send(good, X);
            w.Pass(0.6);
            w.Send(w.Bind(SvcPid, 7001), X); // liest die Tabelle
            w.Close(good);
            var bad = w.Bind(BadPid, 6001);
            w.Pass(0.5);
            Check(w.Send(bad, X) == Verdict.Drop, "gehört der Port einem anderen, fällt es nach gut einer Sekunde auf");
        });

        yield return ("Sockets: Zufall mit Rückstand und Regeländerungen", () =>
        {
            var (packets, mistake) = (0, "");
            for (var seed = 1; seed <= 100 && mistake.Length == 0; seed++) mistake = RollBacklog(seed, 400, ref packets);
            Check(mistake.Length == 0, mistake);
            Check(packets > 15_000, $"nur {packets} Pakete geprüft");
        });
    }

    /// <summary>Wie <see cref="Roll"/>, aber jeder Port gehört je Adressfamilie immer nur einem Programm: Der Absender steht also stets fest, auch wenn
    /// sich Ereignisse stauen, Regeln ändern, lange nichts gesendet wurde, Prozessnummern neu vergeben werden oder der Treiber gar nichts meldet.</summary>
    private static string RollBacklog(int seed, int steps, ref int packets)
    {
        var r = new Random(seed);
        var w = Machine(wait: 0);
        int[] pids = [GoodPid, BadPid, NewPid, 400, 500];
        (w.Programs[400], w.Programs[500]) = (Good, Bad);
        var trace = new List<string>();
        var (behind, watched, clock) = (0, true, 0.0);
        var opened = new Dictionary<FakeSocket, double>();
        var sent = new Dictionary<(FakeSocket, string), double>();
        var reported = new HashSet<(FakeSocket, string)>(); // Verbindungen, die der Treiber seit dem Filterstart gemeldet hat
        for (var step = 0; step < steps; step++)
        {
            if (behind > 0 && --behind == 0)
            {
                trace.Add("Ereignisse nachgeholt");
                w.Deliver();
            }
            Pass(behind > 0 ? r.NextDouble() * 0.06 : 0.05 + r.NextDouble() * 0.5);
            var s = w.Open.Count > 0 ? w.Open[r.Next(w.Open.Count)] : null;
            switch (r.Next(16))
            {
                case 0 or 1 or 2:
                    var (port, pid, tcp, family) = ((ushort)(50000 + r.Next(3)), pids[r.Next(pids.Length)], r.Next(4) == 0, r.Next(3));
                    if (w.Open.Any(o => o.Tcp == tcp && o.Port == port && ((o.V4 && family != 1) || (o.V6 && family != 0)) && (tcp || o.Pid != pid))) break;
                    opened[s = w.Bind(pid, port, tcp, family != 1, family != 0)] = clock;
                    trace.Add("öffnet " + Name(s));
                    break;
                case 3 when s != null:
                    w.Close(s);
                    trace.Add("schließt " + Name(s));
                    if (s.Peers.Count == 0 || r.Next(2) == 0) break;
                    var last = s.Peers.ElementAt(r.Next(s.Peers.Count)).Address.ToString();
                    // War es lange still und hat der Treiber zu diesem Socket (noch) nichts gemeldet, weiß niemand mehr, wer das war.
                    var known = (sent.TryGetValue((s, last), out var when) && clock - when < (s.Tcp ? 25 : 115)) || (watched && (behind == 0 || reported.Contains((s, last))));
                    if (Judge(s, last, w.Packet(s, last), "Nachzügler", known, ref packets) is { } slip) return slip;
                    break;
                case 4:
                    ChangeRules(w);
                    trace.Add("Regeln geändert");
                    break;
                case 5 when behind == 0 && watched:
                    behind = r.Next(2, 9);
                    w.Queue = [];
                    trace.Add("Ereignisse stauen sich");
                    break;
                case 6 when behind == 0:
                    Pass(130);
                    trace.Add("lange Pause");
                    break;
                case 7 when behind == 0 && r.Next(4) == 0:
                    w.Restart(events: watched = r.Next(4) != 0);
                    reported.Clear();
                    trace.Add($"Filter neu gestartet, {(watched ? "mit" : "ohne")} Ereignisse");
                    break;
                case 8 when pids[r.Next(pids.Length)] is var again && !w.Open.Any(o => o.Pid == again):
                    w.Programs[again] = new[] { Good, Bad, New }[r.Next(3)];
                    trace.Add($"Prozessnummer {again} gehört jetzt {Path.GetFileName(w.Programs[again])}");
                    break;
                default:
                    if (s == null) break;
                    var remote = s is { Tcp: true, Connection: not 0 } ? s.Remote.Address.ToString() : s.V6 && (!s.V4 || r.Next(2) == 0) ? $"2001:db8:99::{r.Next(1, 60)}" : $"198.51.100.{r.Next(1, 60)}";
                    if (watched && !s.Peers.Contains((Ip(remote), 5000))) reported.Add((s, remote));
                    var verdict = w.Send(s, remote);
                    sent[(s, remote)] = clock;
                    if (Judge(s, remote, verdict, "sendet", true, ref packets) is { } wrong) return wrong;
                    break;
            }
        }
        return "";

        string Name(FakeSocket s) => $"{(s.Tcp ? "TCP" : "UDP")} {s.Port} (Nr. {s.Endpoint}) von {s.Pid}, {Path.GetFileName(w.Programs.GetValueOrDefault(s.Pid))}";
        void Pass(double seconds)
        {
            w.Pass(seconds);
            clock += seconds;
        }

        string? Judge(FakeSocket s, string remote, Verdict verdict, string what, bool known, ref int packets)
        {
            trace.Add($"{what} an {remote}: {Name(s)}: {verdict}");
            // UDP: Solange Ereignisse unterwegs sind, kann in zwei Fällen noch das Urteil des vorigen Besitzers gelten: bis dessen „geschlossen“ da ist
            // und für das letzte Paket eines Sockets, von dem noch gar nichts gemeldet ist. Ganz ohne Ereignisse fällt ein Wechsel erst nach gut einer
            // Sekunde auf.
            var (v6, queue) = (!Ip(remote).IsV4, w.Queue ?? []);
            if (!s.Tcp && (watched ? queue.Exists(e => (e.Tcp, e.V6, e.Port) == (false, v6, s.Port) && e.Kind == SocketEventKind.Close && e.Endpoint != s.Endpoint) : clock - opened[s] < 1.3)) return null;
            if (!s.Tcp && s.Closed != 0 && queue.Exists(e => e.Kind == SocketEventKind.Bind && e.Endpoint == s.Endpoint)) return null;
            packets++;
            var path = w.Programs[s.Pid];
            var expected = path == New ? Verdict.Hold : path == Good ? Verdict.Pass : s.Tcp ? Verdict.Reject : Verdict.Drop;
            if (path == New && w.Engine.Alerts.Count == 100) expected = verdict == Verdict.Drop ? Verdict.Drop : Verdict.Hold; // mehr Nachfragen stellt SnitchBox nicht
            return verdict == expected || (!known && verdict == Verdict.Hold) ? null : $"Lauf {seed}: {verdict} statt {expected}\n    " + string.Join("\n    ", trace.Where(t => !t.Contains(" 5000") || t.Contains($" {s.Port} ")).TakeLast(30));
        }
    }
}
