// Befunde 02, 03, 04, 08, 13 und 16: Regeln.
using SnitchBox.Core;

static partial class ReportTests
{
    private const string Windows = @"C:\Windows";

    private static Rule DenyService(string service, string notes = "eigene Notiz") => new() { Action = RuleAction.Deny, Process = Svchost, Service = service, Notes = notes };

    private static bool Same(Rule? a, Rule b) => a != null && a.Id == b.Id && a.Preset == null && a.Enabled && a.Action == b.Action && a.Notes == b.Notes && a.SameScope(b);

    private static IEnumerable<(string, Action)> RuleSections()
    {
        foreach (var (preset, service) in new[] { (WindowsPresets.Telemetry, "DiagTrack"), (WindowsPresets.ErrorReports, "WerSvc") })
            foreach (var ownFirst in new[] { true, false })
                yield return ($"02 {service}, eigene Regel {(ownFirst ? "vor" : "nach")} dem Paket", () =>
                {
                    var store = new Store();
                    var own = DenyService(service);
                    if (ownFirst) store.Rules.Add(own);
                    WindowsPresets.Set(store, preset, true, Windows);
                    if (!ownFirst) store.Rules.Add(own);
                    store.Rules = RuleCleanup.Plan(store.Rules, new HashSet<string>()).Rules;
                    Check(store.Rules.Count(r => r.Preset == preset) == WindowsPresets.Create(preset, Windows).Count, "Aufräumen lässt das Paket vollständig");
                    WindowsPresets.Set(store, preset, false, Windows);
                    Check(store.Rules.Count == 1 && Same(store.Rules[0], own), "nach dem Ausschalten ist die eigene Regel unverändert da (Kennung, Notiz, Dienst, Aktion)");
                });

        yield return ("02 neue Regel bei eingeschaltetem Paket", () =>
        {
            foreach (var viaEditor in new[] { false, true })
            {
                var store = new Store();
                WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
                var own = DenyService("DiagTrack");
                if (viaEditor) SaveFromEditor(store, own, true, DateTime.Now);
                else RuleCleanup.Absorb(store.Rules, own);
                var way = viaEditor ? "Regeleditor: " : "Warnfenster: ";
                Check(store.Rules.Count(r => r is { Preset: WindowsPresets.Telemetry, Enabled: true }) == 4 && store.Rules.Any(r => Same(r, own)), way + "Paket vollständig, eigene Regel daneben");
                WindowsPresets.Set(store, WindowsPresets.Telemetry, false, Windows);
                Check(store.Rules.Count == 1 && Same(store.Rules[0], own), way + "sie bleibt nach dem Ausschalten");
            }
        });

        yield return ("02 eigene Ausnahme vom Paket", () =>
        {
            var store = new Store();
            WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
            var own = DenyService("DiagTrack");
            own.Action = RuleAction.Allow;
            SaveFromEditor(store, own, true, DateTime.Now);
            var conn = new Connection { ProcessPath = Svchost, Service = "DiagTrack", Pid = 9, Protocol = Proto.Tcp, Port = 443, Remote = Ip("192.0.2.1") };
            RuleAction? Verdict() => RuleSet.Build(store, "b").Evaluate(conn, DateTime.Now).Action;
            Check(RuleSet.Build(store, "b").Evaluate(conn, DateTime.Now) is { Action: RuleAction.Allow, Rule: { } by } && by.Id == own.Id, "eine eigene Erlauben-Regel für genau dieselben Verbindungen wirkt");
            Check(store.Rules.Count(r => r is { Preset: WindowsPresets.Telemetry, Enabled: true }) == 4, "das Paket bleibt vollständig");
            store.Rules = RuleCleanup.Plan([.. store.Rules, new Rule { Action = RuleAction.Allow, Process = Svchost }], new HashSet<string>()).Rules;
            Check(Verdict() == RuleAction.Allow, "Aufräumen nimmt die Ausnahme nicht weg, auch wenn eine allgemeinere Regel dasselbe Programm erlaubt");
            store.Rules.RemoveAll(r => r.Preset == null && r.Service.Length == 0);

            store.Rules.First(r => r.Id == own.Id).Enabled = false;
            Check(Verdict() == RuleAction.Deny, "ist die eigene Regel abgeschaltet, gilt wieder das Paket");
            store.Rules.First(r => r.Id == own.Id).Enabled = true;
            Check(Verdict() == RuleAction.Allow, "wieder eingeschaltet gilt wieder sie");
            var kept = store.Rules.ToList();
            store.Rules.RemoveAll(r => r.Id == own.Id);
            Check(Verdict() == RuleAction.Deny, "ist sie gelöscht, gilt wieder das Paket");
            store.Rules = kept;

            WindowsPresets.Set(store, WindowsPresets.Telemetry, false, Windows);
            Check(store.Rules.Count == 1 && Same(store.Rules[0], own), "die eigene bleibt nach dem Ausschalten");
            WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
            Check(Verdict() == RuleAction.Deny, "neu eingeschaltet geht das Paket wieder vor – das ist dann die jüngere Entscheidung");
            SaveFromEditor(store, own.Clone(), false, DateTime.Now);
            Check(Verdict() == RuleAction.Allow, "unverändert noch einmal gesichert, geht wieder die eigene vor (so auch nach einem Umweg über Build 51, der die Verknüpfung nicht kennt)");
        });

        yield return ("02 befristete Ausnahme vom Paket", () =>
        {
            var bench = new Bench(OperationMode.SilentAllow);
            var diagTrack = new ProcessInfo(9, Svchost, "DiagTrack");
            Verdict Try(ushort port)
            {
                bench.Procs.Ports[(false, port)] = diagTrack;
                return bench.Engine.Process(TestPackets.V4(17, "192.168.1.10", "192.0.2.1", TestPackets.UdpSeg(port, 443, [1])), Out, out _);
            }
            bench.Engine.Mutate(s => WindowsPresets.Set(s, WindowsPresets.Telemetry, true, Windows));
            Check(Try(5001) == Verdict.Drop, "vorher sperrt das Paket");
            var pause = new Rule { Action = RuleAction.Allow, Process = Svchost, Service = "DiagTrack", Lifetime = LifetimeKind.Timed, Expires = bench.Now.AddMinutes(10) };
            bench.Engine.Mutate(s => SaveFromEditor(s, pause, true, bench.Now));
            Check(Try(5001) == Verdict.Pass, "zehn Minuten lang gilt die Ausnahme");
            bench.Now = bench.Now.AddMinutes(10);
            Check(Try(5001) == Verdict.Drop, "danach sperrt wieder das Paket, auch eine laufende Verbindung");
            bench.Engine.ExpireRules();
            Check(Try(5002) == Verdict.Drop && bench.Store.Rules.Count(r => r is { Preset: WindowsPresets.Telemetry, Enabled: true }) == 4, "auch wenn die abgelaufene Regel weggeräumt ist");
        });

        yield return ("02 Ausnahme nachträglich geändert", () =>
        {
            var store = new Store();
            WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
            var own = DenyService("DiagTrack");
            own.Action = RuleAction.Allow;
            SaveFromEditor(store, own, true, DateTime.Now);
            var conn = new Connection { ProcessPath = Svchost, Service = "DiagTrack", Pid = 9, Protocol = Proto.Tcp, Port = 443, Remote = Ip("192.0.2.1") };
            RuleAction? Verdict() => RuleSet.Build(store, "b").Evaluate(conn, DateTime.Now).Action;
            var wider = own.Clone();
            wider.Service = "";
            SaveFromEditor(store, wider, false, DateTime.Now);
            Check(Verdict() == RuleAction.Allow, "auf alle Dienste erweitert, erlaubt sie diesen weiterhin");
            wider = wider.Clone();
            wider.Service = "WpnService";
            SaveFromEditor(store, wider, false, DateTime.Now);
            Check(Verdict() == RuleAction.Deny && store.Rules.All(r => r.YieldsTo == null), "für einen anderen Dienst ist sie keine Ausnahme vom Paket mehr");
            SaveFromEditor(store, own.Clone(), false, DateTime.Now);
            Check(Verdict() == RuleAction.Allow, "zurück auf denselben Dienst ist sie wieder eine");
            var noted = store.Rules.First(r => r is { Preset: not null, Service: "DiagTrack" }).Clone();
            noted.Notes = "andere Notiz";
            SaveFromEditor(store, noted, false, DateTime.Now);
            Check(Verdict() == RuleAction.Allow, "eine andere Notiz an der Paketregel ändert nichts");
            var against = own.Clone();
            against.Action = RuleAction.Deny;
            SaveFromEditor(store, against, false, DateTime.Now);
            Check(Verdict() == RuleAction.Deny && store.Rules.Count == 5, "selbst auf „Verbieten“ gestellt: verboten, die eigene Regel bleibt");
        });

        yield return ("02 Hinweis auf das Paket nur einmal", () =>
        {
            var store = new Store();
            WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
            var own = DenyService("DiagTrack");
            own.Action = RuleAction.Allow;
            Check(SaysPackageYields(store, own, true), "neue Ausnahme vom Paket: SnitchBox erklärt, was jetzt gilt");
            var noted = own.Clone();
            noted.Notes = "andere Notiz";
            Check(!SaysPackageYields(store, noted, false), "beim nächsten Sichern nicht noch einmal");
            var against = noted.Clone();
            against.Action = RuleAction.Deny;
            Check(!SaysPackageYields(store, against, false) && SaysPackageYields(store, noted.Clone(), false), "erst wieder, wenn sie von neuem eine Ausnahme wird");
        });

        yield return ("02 befristete Ausnahme von der eigenen Regel", () =>
        {
            // Zehn Minuten etwas anderes erlauben oder verbieten: Danach muss die eigene dauerhafte Regel wieder gelten.
            foreach (var action in new[] { RuleAction.Deny, RuleAction.Allow })
                foreach (var high in new[] { false, true })
                    foreach (var hosts in new string[][] { [], ["a.example"], ["a.example", "b.example"] })
                    {
                        var now = DateTime.Now;
                        var store = new Store();
                        var own = new Rule { Action = action, Process = App, Remote = hosts.Length > 0 ? RemoteKind.Hosts : RemoteKind.Any, Targets = [.. hosts], Notes = "dauerhaft", HighPriority = high };
                        store.Rules.Add(own);
                        var pause = Pause(own, now.AddMinutes(10));
                        SaveFromEditor(store, pause, true, now);
                        var conn = Conn(App, "192.0.2.10", "a.example");
                        var what = $"{action}{(high ? ", hohe Priorität" : "")}, {hosts.Length} Hosts: ";
                        Check(At(store, conn, now) == pause.Action, what + "bis zum Ablauf gilt die Ausnahme");
                        Check(At(store, conn, now.AddMinutes(10)) == action && store.Rules.Any(r => Same(r, own)), what + "danach wieder die eigene Regel, unverändert");
                    }
        });

        yield return ("02 befristete Ausnahme bearbeiten", () =>
        {
            var now = DateTime.Now;
            var store = new Store();
            var own = new Rule { Action = RuleAction.Deny, Process = App, Remote = RemoteKind.Hosts, Targets = ["a.example"], Notes = "dauerhaft" };
            store.Rules.Add(own);
            var pause = Pause(own, now.AddMinutes(10));
            SaveFromEditor(store, pause, true, now);
            Connection a = Conn(App, "192.0.2.10", "a.example"), c = Conn(App, "192.0.2.11", "c.example");
            void Edit(Guid id, Action<Rule> change)
            {
                var r = store.Rules.First(x => x.Id == id).Clone();
                change(r);
                SaveFromEditor(store, r, false, now);
            }
            Edit(own.Id, r => r.Notes = "andere Notiz");
            Check(At(store, a, now) == RuleAction.Allow && store.Rules.Count == 2, "eine andere Notiz an der eigenen Regel beendet die Ausnahme nicht");
            Edit(pause.Id, r => r.Targets.Add("c.example"));
            Check(At(store, a, now) == RuleAction.Allow && At(store, c, now) == RuleAction.Allow, "kommt eine Gegenstelle dazu, bleibt die Ausnahme eine");
            Edit(pause.Id, r => r.Targets.Remove("a.example"));
            Check(At(store, a, now) == RuleAction.Deny && At(store, c, now) == RuleAction.Allow, "ohne die Gegenstelle gilt dort wieder die eigene Regel");
            Edit(pause.Id, r => r.Targets = ["a.example"]);
            Check(At(store, a, now) == RuleAction.Allow, "mit ihr wieder die Ausnahme");
            var other = Pause(store.Rules.First(r => r.Id == pause.Id), now.AddMinutes(5));
            SaveFromEditor(store, other, true, now);
            Check(At(store, a, now) == RuleAction.Deny && At(store, a, now.AddMinutes(5)) == RuleAction.Allow && At(store, a, now.AddMinutes(10)) == RuleAction.Deny, "Ausnahme von der Ausnahme: jede bis zu ihrem Ende");
            Edit(pause.Id, r => (r.Lifetime, r.Expires) = (LifetimeKind.Forever, null));
            Check(store.Rules.Count == 1 && At(store, a, now.AddDays(1)) == RuleAction.Allow, "auf Dauer gestellt ersetzt sie die bisherige Regel, wie jede neue");
            var again = Pause(store.Rules[0], now.AddMinutes(10));
            again.Action = RuleAction.Allow;
            SaveFromEditor(store, again, true, now);
            Check(store.Rules.Count == 1 && store.Rules[0].Id == again.Id, "dieselbe Aktion, nur befristet: ein Doppel, die neue ersetzt es wie bisher");
        });

        yield return ("02 Regel verschwindet während der Bearbeitung", () =>
        {
            // Der Editor hält noch die alte Fassung samt der Regel, hinter die sie zurücktrat; gesichert wird sie als jüngste Entscheidung.
            var now = DateTime.Now;
            var store = new Store();
            var own = new Rule { Action = RuleAction.Deny, Process = App, Lifetime = LifetimeKind.UntilRestart, BootId = "b" };
            store.Rules.Add(own);
            SaveFromEditor(store, Pause(own, now.AddMinutes(10)), true, now);
            var open = store.Rules.First(r => r.Id == own.Id).Clone();
            store.Rules.RemoveAll(r => r.Id == own.Id);
            open.Notes = "geändert";
            SaveFromEditor(store, open, false, now);
            Check(At(store, Conn(App, "192.0.2.10"), now) == RuleAction.Deny && At(store, Conn(App, "192.0.2.10"), now, "neu") == RuleAction.Allow,
                "sie gilt sofort, die befristete Ausnahme erst wieder nach dem Neustart");
        });

        yield return ("02 Ausnahmen werden zusammengefasst", () =>
        {
            var now = DateTime.Now;
            var own = new Rule { Action = RuleAction.Deny, Process = App, Remote = RemoteKind.Hosts, Targets = ["a.example"], Notes = "dauerhaft" };
            Rule Today(string host) => new() { Action = RuleAction.Allow, Process = App, Remote = RemoteKind.Hosts, Targets = [host], Lifetime = LifetimeKind.UntilRestart, BootId = "b" };
            Connection a = Conn(App, "192.0.2.10", "a.example"), b = Conn(App, "192.0.2.11", "b.example");
            foreach (var ownFirst in new[] { true, false })
            {
                var store = new Store();
                store.Rules.Add(own.Clone());
                foreach (var host in ownFirst ? new[] { "a.example", "b.example" } : ["b.example", "a.example"]) SaveFromEditor(store, Today(host), true, now);
                Check(store.Rules.Count == 2 && At(store, a, now) == RuleAction.Allow && At(store, b, now) == RuleAction.Allow, $"beim Sichern: beide erlaubt ({At(store, a, now)}, {At(store, b, now)})");
                Check(At(store, a, now, "neu") == RuleAction.Deny && At(store, b, now, "neu") == null, "nach dem Neustart gilt wieder die eigene Regel");
            }
            var tidy = new Store();
            tidy.Rules.Add(own.Clone());
            SaveFromEditor(tidy, Today("a.example"), true, now);
            tidy.Rules.Insert(0, Today("b.example"));
            tidy.Rules = RuleCleanup.Plan(tidy.Rules, new HashSet<string>()).Rules;
            Check(tidy.Rules.Count == 2 && At(tidy, a, now) == RuleAction.Allow && At(tidy, b, now) == RuleAction.Allow, $"beim Aufräumen: beide erlaubt ({At(tidy, a, now)}, {At(tidy, b, now)})");
        });

        yield return ("02 Ausnahme wird durch eine gleiche ersetzt", () =>
        {
            var now = DateTime.Now;
            var store = new Store();
            var own = new Rule { Action = RuleAction.Deny, Process = App, Remote = RemoteKind.Hosts, Targets = ["a.example"], Notes = "dauerhaft" };
            store.Rules.Add(own);
            Rule Allow(LifetimeKind lifetime, params string[] hosts) => new()
            {
                Action = RuleAction.Allow, Process = App, Remote = RemoteKind.Hosts, Targets = [.. hosts], Lifetime = lifetime, BootId = lifetime == LifetimeKind.UntilRestart ? "b" : null,
            };
            Connection a = Conn(App, "192.0.2.10", "a.example"), c = Conn(App, "192.0.2.11", "c.example");
            SaveFromEditor(store, Allow(LifetimeKind.UntilRestart, "a.example"), true, now);
            SaveFromEditor(store, Allow(LifetimeKind.UntilRestart, "c.example"), true, now); // kommt zur Ausnahme dazu
            var both = Allow(LifetimeKind.Forever, "a.example", "c.example");
            SaveFromEditor(store, both, true, now);
            Check(At(store, a, now) == RuleAction.Allow && At(store, c, now) == RuleAction.Allow, $"eben erlaubt, also erlaubt ({At(store, a, now)}, {At(store, c, now)})");
            var file = LsRules.Export("Test", store.Rules);
            store.Rules.RemoveAll(r => r.Id == both.Id);
            Check(store.Rules.Count == 1 && Same(store.Rules[0], own) && At(store, a, now) == RuleAction.Deny, "die eigene Regel ist noch da und gilt wieder, wenn die neue gelöscht wird");
            var other = new Store();
            Import(other, LsRules.Parse(file).Rules, now);
            Check(At(other, a, now) == RuleAction.Allow && At(other, c, now) == RuleAction.Allow, $"08: ebenso nach Export und Import ({At(other, a, now)}, {At(other, c, now)})");
        });

        yield return ("02 Ausnahme von der Ausnahme zurückgenommen", () =>
        {
            foreach (var package in new[] { false, true })
            {
                var now = DateTime.Now;
                var store = new Store();
                if (package) WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
                else store.Rules.Add(DenyService("DiagTrack"));
                var allow = Pause(store.Rules.First(r => r.Service == "DiagTrack"), now.AddHours(2));
                if (package) (allow.Lifetime, allow.Expires) = (LifetimeKind.Forever, null);
                SaveFromEditor(store, allow, true, now);
                var deny = Pause(allow, now.AddMinutes(10));
                SaveFromEditor(store, deny, true, now);
                var changed = store.Rules.First(r => r.Id == deny.Id).Clone();
                changed.Action = RuleAction.Allow;
                SaveFromEditor(store, changed, false, now);
                var conn = new Connection { ProcessPath = Svchost, Service = "DiagTrack", Pid = 9, Protocol = Proto.Tcp, Port = 443, Remote = Ip("192.0.2.1") };
                var way = package ? "Regelpaket, eigene dauerhafte Ausnahme: " : "eigene Regel, Ausnahme für zwei Stunden: ";
                Check(At(store, conn, now) == RuleAction.Allow && At(store, conn, now.AddMinutes(11)) == RuleAction.Allow, way + $"sie gilt danach weiter ({At(store, conn, now)}, {At(store, conn, now.AddMinutes(11))})");
                Check(At(store, conn, now.AddHours(2)) == (package ? RuleAction.Allow : RuleAction.Deny), way + "bis zu ihrem Ende");
            }
        });

        yield return ("02 Ausnahme auf einen Teil verkleinert", () =>
        {
            var now = DateTime.Now;
            Connection a = Conn(App, "192.0.2.10", "a.example"), c = Conn(App, "192.0.2.11", "c.example");
            foreach (var action in new[] { RuleAction.Deny, RuleAction.Allow })
                foreach (var high in new[] { false, true })
                {
                    var store = new Store();
                    var own = new Rule { Action = action, Process = App, Remote = RemoteKind.Hosts, Targets = ["a.example", "c.example"], HighPriority = high };
                    store.Rules.Add(own);
                    Rule Except(DateTime until)
                    {
                        var r = Pause(own, until);
                        r.HighPriority = false;
                        SaveFromEditor(store, r, true, now);
                        return store.Rules.First(x => x.Id == r.Id).Clone();
                    }
                    string Both(Store s, int minutes) => $"{At(s, a, now.AddMinutes(minutes))} {At(s, c, now.AddMinutes(minutes))}";
                    var what = $"{action}{(high ? ", hohe Priorität" : "")}: ";
                    var part = Except(now.AddMinutes(120));
                    var (kept, excepted) = (action, part.Action);
                    part.Targets = ["a.example"];
                    SaveFromEditor(store, part, false, now);
                    Check(Both(store, 0) == $"{excepted} {kept}", what + $"für die verbliebene Gegenstelle gilt sie weiter, für die andere wieder die ältere Regel ({Both(store, 0)})");
                    Except(now.AddMinutes(10));
                    Check(Both(store, 0) == $"{excepted} {excepted}", what + $"eine zweite Ausnahme für beide wirkt sofort ({Both(store, 0)})");
                    var imported = new Store();
                    Import(imported, LsRules.Parse(LsRules.Export("Test", store.Rules)).Rules, now);
                    var tidy = new Store { Rules = RuleCleanup.Plan(store.Rules, new HashSet<string>()).Rules };
                    foreach (var (s, way) in new[] { (store, ""), (imported, "08: auch nach Export und Import: "), (tidy, "auch nach dem Aufräumen: ") })
                        Check(Both(s, 10) == $"{excepted} {kept}" && Both(s, 120) == $"{kept} {kept}", what + way + $"endet die zweite, gilt noch die erste, danach wieder die ältere Regel ({Both(s, 10)}; {Both(s, 120)})");
                }
        });

        yield return ("02 Ausnahme enger, weiter oder anders gefasst", () =>
        {
            // Wo die geänderte Ausnahme greift, gilt sie – wie in Build 51, der die ältere Regel dafür gelöscht hat. Wo sie nicht (mehr) greift und
            // nach ihrem Ende gilt die ältere.
            const string Elsewhere = @"D:\Mehr\app.exe", Other = @"C:\Apps\andere.exe";
            Connection On(string process, string remote = "192.0.2.10", ushort port = 443, Proto protocol = Proto.Tcp, string service = "", params string[] hosts) =>
                new() { ProcessPath = process, Service = service, Pid = 100, Protocol = protocol, Port = port, Remote = Ip(remote), Hostnames = hosts };
            Connection[] connections =
            [
                On(App), On(App, "192.0.2.11"), On(App, "192.168.1.20"), On(App, port: 80), On(App, port: 8443), On(App, protocol: Proto.Udp), On(Elsewhere), On(Other),
                On(Svchost, service: "DiagTrack"), On(Svchost, service: "WpnService"), .. new[] { "a.example", "b.example", "c.example", "x.a.example" }.Select(h => On(App, hosts: h)),
            ];
            RuleAction? Verdict(IEnumerable<Rule> rules, Connection conn, DateTime when, string profile)
            {
                var s = new Store { Rules = rules.ToList() };
                s.Settings.ActiveProfile = profile;
                return RuleSet.Build(s, "b").Evaluate(conn, when).Action;
            }
            static void To(Rule r, RemoteKind kind, params string[] targets) => (r.Remote, r.Targets) = (kind, [.. targets]);
            var ways = new (string What, bool Overlap, Action<Rule> One, Action<Rule> Two)[]
            {
                ("zwei Hosts, einer davon", true, r => To(r, RemoteKind.Hosts, "a.example", "c.example"), r => To(r, RemoteKind.Hosts, "a.example")),
                ("zwei Hosts, einer davon anders", true, r => To(r, RemoteKind.Hosts, "a.example", "c.example"), r => To(r, RemoteKind.Hosts, "a.example", "b.example")),
                ("Domain, Unterdomain", true, r => To(r, RemoteKind.Domains, "example"), r => To(r, RemoteKind.Domains, "a.example")),
                ("Domain, Host darin", true, r => To(r, RemoteKind.Domains, "example"), r => To(r, RemoteKind.Hosts, "a.example")),
                ("Adressbereich, Adresse", true, r => To(r, RemoteKind.Addresses, "192.0.2.0/24"), r => To(r, RemoteKind.Addresses, "192.0.2.10")),
                ("jeder Server, Host", true, r => To(r, RemoteKind.Any), r => To(r, RemoteKind.Hosts, "a.example")),
                ("jeder Server, lokales Netz", true, r => To(r, RemoteKind.Any), r => To(r, RemoteKind.LocalNet)),
                ("zwei Ports, einer davon", true, r => r.Ports = "80, 443", r => r.Ports = "443"),
                ("zwei Ports, einer davon anders", true, r => r.Ports = "80, 443", r => r.Ports = "443, 8443"),
                ("alle Ports, einer", true, r => r.Ports = "", r => r.Ports = "443"),
                ("jedes Protokoll, TCP", true, r => r.Protocol = Proto.Any, r => r.Protocol = Proto.Tcp),
                ("alle Profile, eins", true, r => r.Profile = null, r => r.Profile = "Zuhause"),
                ("Dateiname, voller Pfad", true, r => r.Process = "app.exe", r => r.Process = App),
                ("jeder Prozess, einer", true, r => r.Process = "", r => r.Process = App),
                ("svchost, einer seiner Dienste", true, r => r.Process = Svchost, r => (r.Process, r.Service) = (Svchost, "DiagTrack")),
                ("anderer Host", false, r => To(r, RemoteKind.Hosts, "a.example"), r => To(r, RemoteKind.Hosts, "c.example")),
                ("anderer Port", false, r => r.Ports = "80", r => r.Ports = "443"),
                ("anderes Protokoll", false, r => r.Protocol = Proto.Udp, r => r.Protocol = Proto.Tcp),
                ("anderes Profil", false, r => r.Profile = "Arbeit", r => r.Profile = "Zuhause"),
                ("anderes Programm", false, r => r.Process = Other, r => r.Process = App),
            };
            foreach (var (what, overlap, one, two) in ways)
                foreach (var (from, to, way) in new[] { (one, two, " → "), (two, one, " ← ") })
                {
                    var now = DateTime.Now;
                    int wrong = 0, both = 0, left = 0;
                    var example = "";
                    foreach (var action in new[] { RuleAction.Deny, RuleAction.Allow })
                        foreach (var high in new[] { false, true })
                        {
                            var own = new Rule { Action = action, Process = App, HighPriority = high };
                            from(own);
                            var store = new Store { Rules = [own] };
                            var pause = Pause(own, now.AddMinutes(120));
                            SaveFromEditor(store, pause, true, now);
                            var changed = store.Rules.First(r => r.Id == pause.Id).Clone();
                            changed.Service = "";
                            to(changed);
                            SaveFromEditor(store, changed, false, now);
                            left += store.Rules.Count(r => r.YieldsTo != null);
                            var elsewhere = new Store();
                            Import(elsewhere, LsRules.Parse(LsRules.Export("Test", store.Rules)).Rules, now);
                            foreach (var (rules, where) in new[] { (store.Rules, ""), (elsewhere.Rules, "08: nach Export und Import "), (RuleCleanup.Plan(store.Rules, new HashSet<string>()).Rules, "nach dem Aufräumen ") })
                                foreach (var profile in new[] { "Zuhause", "Arbeit" })
                                    foreach (var conn in connections)
                                        foreach (var minutes in new[] { 0, 120 })
                                        {
                                            RuleAction? mine = minutes == 0 ? Verdict([changed], conn, now, profile) : null, older = Verdict([own], conn, now, profile);
                                            if (mine != null && older != null) both++;
                                            var got = Verdict(rules, conn, now.AddMinutes(minutes), profile);
                                            if (got == (mine ?? older)) continue;
                                            if (wrong++ == 0) example = $": {where}{action}{(high ? ", hohe Priorität" : "")}, {Rule.NameOf(conn.ProcessPath)}|{conn.Service} zu {string.Join("+", conn.Hostnames)} {conn.Remote}:{conn.Port} {conn.Protocol}, {profile}, nach {minutes} Minuten {got?.ToString() ?? "–"} statt {(mine ?? older)?.ToString() ?? "–"}";
                                        }
                        }
                    Check(wrong == 0 && both > 0 == overlap && left > 0 == overlap, $"{what.Replace(", ", way)} ({wrong} falsch, {both} gemeinsam, {left} Verweise{example})");
                }
        });

        yield return ("02 aufgehobene Ausnahme", () =>
        {
            // Hebt jemand eine Ausnahme auf, gilt wieder die ältere Regel, gleich ob die Ausnahme danach noch einmal gälte oder nicht.
            var now = DateTime.Now;
            Rule Of(RuleAction action, params string[] hosts) => new() { Action = action, Process = App, Remote = RemoteKind.Hosts, Targets = [.. hosts] };
            foreach (var minutes in new[] { 10, 180 })
            {
                var store = new Store();
                Rule own = Of(RuleAction.Deny, "a.example"), everyone = Of(RuleAction.Allow, "a.example", "b.example");
                own.HighPriority = everyone.HighPriority = true;
                everyone.Process = "";
                store.Rules.AddRange([own, everyone]);
                var pause = Pause(own, now.AddMinutes(120));
                pause.HighPriority = true;
                SaveFromEditor(store, pause, true, now);
                var allowed = At(store, Conn(App, "192.0.2.10", "a.example"), now);
                SaveFromEditor(store, Pause(pause, now.AddMinutes(minutes)), true, now);
                Check(allowed == RuleAction.Allow && At(store, Conn(App, "192.0.2.10", "a.example"), now.AddMinutes(5)) == RuleAction.Deny,
                    $"„verbieten, hohe Priorität, immer“, 2 Stunden erlaubt, dann {minutes} Minuten verboten: verboten ({allowed}, {At(store, Conn(App, "192.0.2.10", "a.example"), now.AddMinutes(5))})");
                Check(At(store, Conn(App, "192.0.2.10", "a.example"), now.AddMinutes(200)) == RuleAction.Deny && store.Rules.Any(r => Same(r, own)), $"nach dem Ende von allem ({minutes} Minuten) gilt wieder die dauerhafte Regel");
            }
            // Eine abgeschaltete Ausnahme hebt nichts auf: Dieselbe Entscheidung noch einmal gibt der Regel nur eine neue Dauer.
            var off = new Store();
            var old = Of(RuleAction.Deny, "a.example");
            off.Rules.Add(old);
            var unused = Pause(old, now.AddMinutes(120));
            SaveFromEditor(off, unused, true, now);
            off.Rules.First(r => r.Id == unused.Id).Enabled = false;
            var again = Pause(unused, now.AddMinutes(10));
            SaveFromEditor(off, again, true, now);
            Check(off.Rules.Where(r => r.Enabled).Select(r => r.Id).SequenceEqual([again.Id]), "eine abgeschaltete Ausnahme zählt nicht");
            // Eine Adresse mit zwei Namen; die aufgehobene Ausnahme betraf nur einen davon.
            var two = new Store();
            var both = Of(RuleAction.Deny, "a.example", "b.example");
            two.Rules.AddRange([both, Of(RuleAction.Allow, "b.example", "c.example")]);
            var part = Pause(both, now.AddMinutes(120));
            SaveFromEditor(two, part, true, now);
            part = two.Rules.First(r => r.Id == part.Id).Clone();
            part.Targets = ["a.example", "x.example"];
            SaveFromEditor(two, part, false, now);
            var before = At(two, Conn(App, "192.0.2.10", "a.example", "b.example"), now);
            SaveFromEditor(two, Pause(part, now.AddMinutes(10)), true, now);
            Check(before == RuleAction.Allow && At(two, Conn(App, "192.0.2.10", "a.example", "b.example"), now) == RuleAction.Deny,
                $"auch für eine Adresse, die noch einen anderen verbotenen Namen trägt ({before}, {At(two, Conn(App, "192.0.2.10", "a.example", "b.example"), now)})");
        });

        yield return ("02 Regel für eine Gegenstelle, Ausnahme für eine andere", () =>
        {
            // „a, c verbieten“ tritt nur bei a hinter eine Ausnahme zurück. Ließe sich diese mit einer Regel für c zusammenfassen, träte sie auch dort zurück.
            var now = DateTime.Now;
            Rule Of(RuleAction action, params string[] hosts) => new() { Action = action, Process = App, Remote = RemoteKind.Hosts, Targets = [.. hosts] };
            string Both(List<Rule> rules) => $"{At(new Store { Rules = rules }, Conn(App, "192.0.2.10", "a.example"), now)} {At(new Store { Rules = rules }, Conn(App, "192.0.2.11", "c.example"), now)}";
            List<Rule> Tidy(List<Rule> rules) => RuleCleanup.Plan(rules, new HashSet<string>()).Rules;
            (Store Store, Rule Part) Excepted(params Rule[] more)
            {
                var store = new Store();
                var own = Of(RuleAction.Deny, "a.example", "c.example");
                store.Rules.AddRange([.. more, own]);
                var part = Pause(own, now.AddMinutes(120));
                SaveFromEditor(store, part, true, now);
                part = store.Rules.First(r => r.Id == part.Id).Clone();
                part.Targets = ["a.example"];
                SaveFromEditor(store, part, false, now);
                return (store, part);
            }
            var (first, _) = Excepted(Of(RuleAction.Allow, "c.example"));
            var before = Both(first.Rules);
            SaveFromEditor(first, Of(RuleAction.Allow, "a.example"), true, now);
            Check(before == "Allow Deny" && Both(first.Rules) == before && Both(Tidy(first.Rules)) == before, $"„a erlauben, immer“ ändert nichts an c (davor {before}, danach {Both(first.Rules)}, aufgeräumt {Both(Tidy(first.Rules))})");
            foreach (var minutes in new[] { 120, 119 })
            {
                var (second, part) = Excepted();
                var also = Of(RuleAction.Allow, "c.example");
                (also.Lifetime, also.Expires) = (LifetimeKind.Timed, part.Expires!.Value.AddMinutes(minutes - 120));
                SaveFromEditor(second, also, true, now);
                Check(Both(second.Rules) == "Allow Deny" && Both(Tidy(second.Rules)) == "Allow Deny",
                    $"„c erlauben“ {(minutes == 120 ? "mit derselben Frist" : "mit anderer Frist")} ist keine Ausnahme von „a, c verbieten“ ({Both(second.Rules)}, aufgeräumt {Both(Tidy(second.Rules))})");
            }
        });

        yield return ("02 zurückgetretene Regel und Blockliste", () =>
        {
            var now = DateTime.Now;
            var store = new Store();
            store.Blocklists.Add(new Blocklist { Name = "Werbung", Count = 1, Hosts = ["tracker.example"] });
            var always = new Rule { Action = RuleAction.Allow, Remote = RemoteKind.Hosts, Targets = ["tracker.example"] };
            store.Rules.AddRange([always, new Rule { Action = RuleAction.Allow, Process = App }]);
            var conn = Conn(App, "192.0.2.10", "tracker.example");
            Check(At(store, conn, now) == RuleAction.Allow, "die ausdrückliche Erlaubnis geht der Liste vor");
            SaveFromEditor(store, Pause(always, now.AddMinutes(10)), true, now);
            Check(At(store, conn, now) == RuleAction.Deny, "solange sie zurücktritt, nicht: Die Liste sperrt");
            Check(At(store, conn, now.AddMinutes(10)) == RuleAction.Allow, "danach wieder");
        });

        yield return ("02 abgeschaltete Regel sichern", () =>
        {
            var now = DateTime.Now;
            var conn = Conn(App, "192.0.2.10");
            foreach (var same in new[] { false, true })
            {
                var store = new Store();
                var off = new Rule { Action = same ? RuleAction.Deny : RuleAction.Allow, Process = App, Enabled = false };
                var active = new Rule { Action = RuleAction.Deny, Process = App, Notes = "gilt" };
                store.Rules.AddRange([off, active]);
                var noted = off.Clone();
                noted.Notes = "nur eine andere Notiz";
                SaveFromEditor(store, noted, false, now);
                Check(store.Rules.Count == 2 && At(store, conn, now) == RuleAction.Deny, (same ? "gleiche Aktion" : "Gegen-Aktion") + ": Sie verdrängt keine Regel, die gilt");
                store.Rules = store.Rules.Select(r => r.Clone()).ToList();
                foreach (var r in store.Rules) r.Enabled = r.Id == off.Id;
                Check(At(store, conn, now) == off.Action, (same ? "gleiche Aktion" : "Gegen-Aktion") + ": einzeln eingeschaltet gilt sie");
            }
        });

        yield return ("02 zufällige Folgen von Entscheidungen", () =>
        {
            // Fester Startwert: immer dieselben Fälle.
            var (cases, now, later, loops, moved, tidied, example) = CompareRandomDecisions(20261227, 2500);
            Check(now == 0 && cases > 50_000, $"direkt nach dem Sichern gilt, was in Build 51 galt: {now} von {cases} Urteilen anders{example}");
            Check(later == 0, $"nach jedem Ende gilt wieder die Entscheidung davor: {later} Abweichungen{example}");
            Check(loops == 0, $"nie treten Regeln im Kreis voreinander zurück: {loops}{example}");
            Check(moved == 0, $"08: Export und Import ändern kein Urteil, auch kein späteres: {moved}{example}");
            Check(tidied == 0, $"Aufräumen ebenso wenig: {tidied}{example}");
        });

        yield return ("02 Paketregel bearbeiten", () =>
        {
            var store = new Store();
            var own = DenyService("DiagTrack");
            store.Rules.Add(own);
            WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
            var noted = store.Rules.First(r => r is { Preset: not null, Service: "DiagTrack" }).Clone();
            noted.Notes = "nur eine andere Notiz";
            SaveFromEditor(store, noted, false, DateTime.Now);
            Check(store.Rules.Any(r => Same(r, own)) && store.Rules.Count(r => r.Preset != null) == 4, "verdrängt keine eigene Regel und bleibt Teil des Pakets");
            var changed = store.Rules.First(r => r is { Preset: not null, Service: "" }).Clone();
            changed.Remote = RemoteKind.Hosts;
            changed.Targets = ["nur.example.com"];
            SaveFromEditor(store, changed, false, DateTime.Now);
            WindowsPresets.Set(store, WindowsPresets.Telemetry, false, Windows);
            Check(store.Rules.Count == 2 && store.Rules.Any(r => r.Id == changed.Id && r.Targets.Contains("nur.example.com")), "mit geänderter Wirkung gehört sie dem Nutzer und bleibt nach dem Ausschalten");
        });

        yield return ("02 Regeleditor sonst wie bisher", () =>
        {
            var store = new Store();
            var old = new Rule { Action = RuleAction.Deny, Process = App };
            store.Rules.Add(old);
            var opposite = new Rule { Action = RuleAction.Allow, Process = App };
            SaveFromEditor(store, opposite, true, DateTime.Now);
            Check(store.Rules.Count == 1 && store.Rules[0].Id == opposite.Id, "eine neue Regel ersetzt den eigenen Widerspruch");
            var gone = new Rule { Process = App, Lifetime = LifetimeKind.Timed, Expires = DateTime.Now.AddMinutes(-1) };
            Check(SaveFromEditor(store, gone, false, DateTime.Now) == null && store.Rules.Count == 1, "während der Bearbeitung abgelaufen: nicht wieder angelegt");
        });

        foreach (var high in new[] { false, true })
            yield return ("03 zwei Hostregeln" + (high ? ", hohe Priorität" : ""), () =>
            {
                Rule Shop() => new() { Action = RuleAction.Allow, Process = App, Remote = RemoteKind.Domains, Targets = ["shop.example"], HighPriority = high };
                Rule Host(string name, RuleAction action = RuleAction.Deny) => new() { Action = action, Process = App, Remote = RemoteKind.Hosts, Targets = [name], HighPriority = high };
                foreach (var hosts in new string[][]
                         {
                             ["a.shop.example"], ["b.shop.example"], ["a.shop.example", "b.shop.example"], ["b.shop.example", "a.shop.example"],
                             ["a.shop.example", "c.shop.example"], ["c.shop.example", "b.shop.example", "a.shop.example"], ["a.shop.example", "x.other.example"],
                         })
                {
                    var conn = Conn(App, "192.0.2.10", hosts);
                    var expected = hosts.Contains("c.shop.example") ? RuleAction.Allow : RuleAction.Deny;
                    foreach (var (kind, rules) in new[] { ("getrennt", new[] { Shop(), Host("a.shop.example"), Host("b.shop.example") }), ("umgekehrt", [Host("b.shop.example"), Host("a.shop.example"), Shop()]) })
                    {
                        var apart = Judge(rules, conn).Action;
                        var planned = RuleCleanup.Plan(rules, new HashSet<string>());
                        var absorbed = new List<Rule>();
                        foreach (var r in rules) RuleCleanup.Absorb(absorbed, r);
                        Check(planned.MergedFrom == 2 && absorbed.Count == 2 && apart == expected && Judge(planned.Rules, conn).Action == expected && Judge(absorbed, conn).Action == expected,
                            $"{string.Join(" + ", hosts)} ({kind}): {apart} vor, {Judge(planned.Rules, conn).Action} nach dem Aufräumen, {Judge(absorbed, conn).Action} beim Einfügen");
                    }
                }
            });

        yield return ("03 Adresse und Name in einer Regel", () =>
        {
            Rule Hosts(RuleAction action, params string[] names) => new() { Action = action, Process = App, Remote = RemoteKind.Hosts, Targets = [.. names] };
            var conn = Conn(App, "192.0.2.10", "a.shop.example", "x.other.example");
            foreach (var rules in new[]
                     {
                         new[] { Hosts(RuleAction.Allow, "x.other.example"), Hosts(RuleAction.Allow, "192.0.2.10"), Hosts(RuleAction.Deny, "a.shop.example") },
                         [Hosts(RuleAction.Deny, "a.shop.example"), Hosts(RuleAction.Deny, "192.0.2.10"), Hosts(RuleAction.Allow, "x.other.example")],
                     })
            {
                RuleAction? before = Judge(rules, conn).Action, after = Judge(RuleCleanup.Plan(rules, new HashSet<string>()).Rules, conn).Action;
                Check(before == after && before == rules[0].Action, $"„{rules[0].Action}“ gilt vor wie nach dem Zusammenfassen ({before}, {after})");
            }
        });

        yield return ("03 Aufräumen neben „jeder Server“", () =>
        {
            // Nur eine Regel, die ihre Gegenstelle nennt, übergeht eine Blockliste – auch „DNS-Server des Systems“.
            foreach (var kind in new[] { RemoteKind.DnsServers, RemoteKind.Addresses, RemoteKind.Hosts, RemoteKind.Domains })
            {
                var store = new Store();
                store.Blocklists.Add(new Blocklist { Name = "DoH", Count = 1, Domains = ["dns.example"] });
                store.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App });
                store.Rules.Add(new Rule
                {
                    Action = RuleAction.Allow, Process = App, Remote = kind,
                    Targets = kind switch { RemoteKind.Addresses => ["192.0.2.53"], RemoteKind.Hosts or RemoteKind.Domains => ["dns.example"], _ => [] },
                });
                var dns = new HashSet<IpKey> { Ip("192.0.2.53") };
                RuleAction? Verdict() => RuleSet.Build(store, "b", dns).Evaluate(Conn(App, "192.0.2.53", "dns.example"), DateTime.Now).Action;
                var before = Verdict();
                store.Rules = RuleCleanup.Plan(store.Rules, new HashSet<string>()).Rules;
                Check(before == RuleAction.Allow && Verdict() == before, $"{kind}: vorher {before}, nach dem Aufräumen {Verdict()}");
            }
        });

        yield return ("03 DNS-Regel mit hoher Priorität", () =>
        {
            // Solange die DNS-Server nicht ermittelt sind, nimmt „DNS-Server des Systems“ von Blocklisten nur mit hoher Priorität aus.
            var store = new Store();
            store.Blocklists.Add(new Blocklist { Name = "DoH", Count = 1, Domains = ["dns.example"] });
            store.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App, Remote = RemoteKind.DnsServers });
            store.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App, Remote = RemoteKind.DnsServers, Ports = "443", HighPriority = true });
            var conn = Conn(App, "192.0.2.53", "dns.example");
            RuleAction? before = At(store, conn, DateTime.Now);
            store.Rules = RuleCleanup.Plan(store.Rules, new HashSet<string>()).Rules;
            Check(before == RuleAction.Allow && At(store, conn, DateTime.Now) == before, $"vorher {before}, nach dem Aufräumen {At(store, conn, DateTime.Now)}");
        });

        yield return ("03 zufällige Regellisten", () =>
        {
            // Fester Startwert: immer dieselben Fälle.
            var (cases, plans, inserts, pauses, example) = CompareRandomRules(20261227, 6000);
            Check(plans == 0 && inserts == 0, $"{cases} Urteile verglichen, geändert: {plans} durch Aufräumen, {inserts} durch Einfügen{(example == null ? "" : "\n" + example)}");
            Check(pauses == 0, $"02: eine befristete Regel aus dem Editor hinterlässt nach ihrem Ende nichts: {pauses} von {cases} Urteilen anders{(example == null ? "" : "\n" + example)}");
        });

        foreach (var (action, mode, during, after) in new[]
                 {
                     (RuleAction.Deny, OperationMode.SilentAllow, Verdict.Drop, Verdict.Pass), (RuleAction.Allow, OperationMode.SilentDeny, Verdict.Pass, Verdict.Drop),
                     (RuleAction.Allow, OperationMode.Alert, Verdict.Pass, Verdict.Hold),
                 })
            yield return ($"04 zehn Minuten {action}, sonst {mode}", () =>
            {
                var b = new Bench(mode);
                var start = b.Now;
                b.Engine.Mutate(s => s.Rules.Add(new Rule { Action = action, Process = App, Lifetime = LifetimeKind.Timed, Expires = start.AddMinutes(10) }));
                // Reger Verkehr: ein Paket je Minute hält den Zwischenspeicher dauernd warm.
                var kept = true;
                for (var minute = 0; minute < 10; minute++)
                {
                    b.Now = start.AddMinutes(minute);
                    kept &= b.Udp(6000) == during;
                }
                b.Now = start.AddMinutes(10).AddTicks(-1);
                kept &= b.Udp(6000) == during;
                b.Now = start.AddMinutes(10);
                var atEnd = b.Udp(6000);
                Check(kept, "gilt bis zum letzten Augenblick");
                Check(atEnd == after, "endet genau zur Frist, auch bei laufendem Verkehr");
                b.Now = start.AddMinutes(11);
                Check(b.Udp(6000) == after, "und eine Minute später");
            });

        yield return ("04 Antwort im Warnfenster für zehn Minuten", () =>
        {
            foreach (var allow in new[] { true, false })
            {
                var b = new Bench(OperationMode.Alert);
                var start = b.Now;
                Verdict first = b.Udp(6000), during = allow ? Verdict.Pass : Verdict.Drop;
                b.Engine.Resolve(b.Alert.Id, allow, AlertRules.Create(b.Alert.Connection, allow, AlertScope.AnyConnection, AlertLifetime.Minutes10, "boot", null, start));
                var kept = true;
                for (var minute = 0; minute < 10; minute++)
                {
                    b.Now = start.AddMinutes(minute);
                    kept &= b.Udp(6000) == during;
                }
                b.Now = start.AddMinutes(10);
                Check(first == Verdict.Hold && kept && b.Udp(6000) == Verdict.Hold && b.Engine.Alerts.Count == 1, (allow ? "Erlauben" : "Verbieten") + ": danach fragt SnitchBox wieder");
            }
        });

        yield return ("04 Nachfrage durch befristete Regel erledigt", () =>
        {
            var b = new Bench(OperationMode.Alert);
            var start = b.Now;
            b.Udp(6000);
            b.Engine.Mutate(s => s.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App, Lifetime = LifetimeKind.Timed, Expires = start.AddMinutes(1) }));
            Check(b.Engine.Alerts.Count == 0 && b.Udp(6000) == Verdict.Pass, "die Regel beantwortet die offene Nachfrage");
            b.Now = start.AddMinutes(1);
            Check(b.Udp(6000) == Verdict.Hold, "aber nur bis zu ihrer Frist");
        });

        yield return ("04 „Einmal“ hat keine Frist", () =>
        {
            var b = new Bench(OperationMode.Alert);
            var start = b.Now;
            b.Udp(6000);
            b.Engine.Resolve(b.Alert.Id, true, null);
            var kept = true;
            for (var minute = 0; minute < 60; minute++)
            {
                b.Now = start.AddMinutes(minute);
                kept &= b.Udp(6000) == Verdict.Pass;
            }
            Check(kept, "gilt, solange der Vorgang läuft");
            b.Now = b.Now.AddMinutes(3);
            Check(b.Udp(6000) == Verdict.Hold, "und endet mit ihm");
        });

        yield return ("04 Ablauf ohne Netzverkehr", () =>
        {
            var b = new Bench(OperationMode.SilentAllow);
            var start = b.Now;
            var always = new Rule { Action = RuleAction.Deny, Process = App };
            b.Engine.Mutate(s =>
            {
                s.Rules.Add(always);
                s.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App, Remote = RemoteKind.Addresses, Targets = ["198.51.100.7"], Lifetime = LifetimeKind.Timed, Expires = start.AddMinutes(10) });
                s.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App, Remote = RemoteKind.Addresses, Targets = ["198.51.100.8"], Lifetime = LifetimeKind.Timed, Expires = start.AddMinutes(10).AddSeconds(1) });
            });
            Check(b.Tcp(6001) == Verdict.Pass && b.Rows.Single().Allowed == true, "die befristete Ausnahme erlaubt die Verbindung");
            var changed = 0;
            (RuleSet Before, RuleSet After)? applied = null;
            b.Engine.RulesChanged += () => changed++;
            b.Engine.RulesApplied = (x, y) => applied = (x, y);
            b.Now = start.AddMinutes(9);
            b.Engine.ExpireRules();
            Check(changed == 0 && applied == null && b.Store.Rules.Count == 3, "vor der Frist geschieht nichts");
            b.Now = start.AddMinutes(10).AddSeconds(3);
            b.Engine.ExpireRules();
            Check(b.Store.Rules.Count == 1 && b.Store.Rules[0].Id == always.Id && Store.Load().Rules.Count == 1 && changed == 1, "danach ist die Regel weg, auch in der Datei, und die Oberfläche weiß es");
            Check(b.Rows.Single().Allowed == false, "der Netzwerkmonitor zeigt das neue Urteil");
            bool Cut(string remote) => applied is { } a && NewlyDenied(a.Before, a.After, Conn(App, remote), b.Now);
            Check(Cut("198.51.100.7") && Cut("198.51.100.8"), "offene Verbindungen gelten als neu verboten und werden getrennt");
            Check(!Cut("198.51.100.9"), "schon vorher verbotene nicht");
            applied = null;
            b.Engine.ExpireRules();
            Check(changed == 1 && applied == null, "ein zweiter Durchlauf ändert nichts");
        });

        yield return ("04 Ausnahme von der eigenen Regel endet", () =>
        {
            var own = new Rule { Action = RuleAction.Deny, Process = App };
            var b = new Bench(OperationMode.SilentAllow, own);
            b.Engine.Mutate(s => SaveFromEditor(s, Pause(own, b.Now.AddMinutes(10)), true, b.Now));
            Verdict tcp = b.Tcp(6001), udp = b.Udp(6000);
            (RuleSet Before, RuleSet After)? applied = null;
            b.Engine.RulesApplied = (x, y) => applied = (x, y);
            b.Now = b.Now.AddMinutes(10);
            Verdict later = b.Udp(6000), fresh = b.Tcp(6002);
            Check(tcp == Verdict.Pass && udp == Verdict.Pass && later == Verdict.Drop && fresh == Verdict.Reject, $"zur Frist ist wieder verboten, auch bei laufendem Verkehr (davor {tcp}, {udp}, danach {later}, {fresh})");
            Check(Eventually(() => applied != null) && applied is { } a && NewlyDenied(a.Before, a.After, Conn(App, "198.51.100.7"), b.Now), "die dabei geöffnete Verbindung wird getrennt");
        });

        yield return ("04 gleich danach andere Änderung", () =>
        {
            // Läuft die Regel bei einem Paket ab und ändert gleich darauf jemand die Regeln, muss die Verbindung trotzdem getrennt werden.
            var b = new Bench(OperationMode.SilentAllow, new Rule { Action = RuleAction.Deny, Process = App },
                new Rule { Action = RuleAction.Allow, Process = App, Remote = RemoteKind.Addresses, Targets = ["198.51.100.7"], Lifetime = LifetimeKind.Timed, Expires = new DateTime(2026, 12, 27, 12, 10, 0) });
            var cut = 0;
            b.Engine.RulesApplied = (x, y) => { if (NewlyDenied(x, y, Conn(App, "198.51.100.7"), b.Now)) Interlocked.Increment(ref cut); };
            b.Tcp(6001);
            b.Now = b.Now.AddMinutes(11);
            b.Tcp(6002, "198.51.100.20");
            b.Engine.Mutate(s => s.Rules.Add(new Rule { Action = RuleAction.Allow, Process = @"C:\Apps\andere.exe" }));
            Check(Eventually(() => Volatile.Read(ref cut) == 1), "genau einmal gemeldet");
        });
    }

    /// <summary>Zufällige Folgen neuer und geänderter Regeln aus dem Regeleditor. Direkt nach dem Sichern muss dasselbe gelten wie in Build 51,
    /// der jede eigene Regel für dieselben Verbindungen löschte; danach gilt nach jedem Fristende wieder die ältere Entscheidung.</summary>
    private static (int Cases, int Now, int Later, int Loops, int Moved, int Tidied, string Example) CompareRandomDecisions(int seed, int rounds)
    {
        var random = new Random(seed);
        var start = new DateTime(2026, 12, 27, 12, 0, 0);
        const string Other = @"C:\Apps\andere.exe";
        string[][] targets = [["a.example"], ["b.example"], ["a.example", "b.example"], ["c.example"], ["a.example", "c.example"]];
        var connections = new[] { App, Other }.SelectMany(p => new string[][] { ["a.example"], ["b.example"], ["c.example"], ["a.example", "b.example"], [] }.Select(h => Conn(p, "192.0.2.10", h))).ToList();
        connections.AddRange(new[] { "a.example", "c.example" }.Select(h => new Connection { ProcessPath = App, Pid = 100, Protocol = Proto.Tcp, Remote = Ip("192.0.2.10"), Port = 80, Hostnames = [h] }));
        List<Blocklist> lists = [new Blocklist { Name = "Liste", Count = 1, Hosts = ["a.example"] }];
        int cases = 0, differs = 0, wrong = 0, loops = 0, moved = 0, tidied = 0;
        var example = "";
        void Example(string what, IEnumerable<Rule> rules)
        {
            if (example.Length == 0) example = "\n" + what + "\n" + string.Join("\n", rules.Select(r => $"  {r.Id.ToString()[..4]} {r.Action} {(r.AnyProcess ? "jeder" : r.Process)} {r.Remote} {string.Join("+", r.Targets)}:{r.Ports} {(r.HighPriority ? "hoch " : "")}{r.Lifetime} {r.Expires:HH:mm}{(r.Enabled ? "" : " aus")} → {string.Join(" ", (r.YieldsTo ?? []).Select(id => id.ToString()[..4]))}"));
        }
        (LifetimeKind, DateTime?, string?) Lifetime(bool portable) => random.Next(portable ? 1 : 0, 4) switch
        {
            0 => (LifetimeKind.UntilRestart, null, "b"),
            1 => (LifetimeKind.Forever, null, null),
            _ => (LifetimeKind.Timed, start.AddMinutes(10 * random.Next(1, 7)), null),
        };
        void Scope(Rule r, bool simple)
        {
            r.Process = random.Next(6) switch { 0 or 1 => "", 2 when !simple => "app.exe", _ => App };
            r.Remote = random.Next(5) switch { 0 => RemoteKind.Any, 1 when !simple => RemoteKind.Domains, _ => RemoteKind.Hosts };
            r.Targets = r.Remote switch { RemoteKind.Any => [], RemoteKind.Domains => ["example"], _ => [.. targets[random.Next(targets.Length)]] };
            r.Ports = simple ? "" : random.Next(5) switch { 0 => "443", 1 => "80, 443", _ => "" };
        }
        bool InCircle(List<Rule> rules, Rule from)
        {
            var reached = new HashSet<Guid>();
            var open = new Stack<Guid>(from.YieldsTo ?? []);
            while (open.TryPop(out var id))
                if (reached.Add(id) && rules.Find(r => r.Id == id) is { } next)
                    foreach (var to in next.YieldsTo ?? []) open.Push(to);
            return reached.Contains(from.Id);
        }
        // Gilt die Regel jetzt für diese Verbindung, oder tritt sie hinter eine zurück, die gilt?
        bool Holds(List<Rule> rules, Rule r, Connection c) =>
            Build([r]).Evaluate(c, start).Action != null && !(r.YieldsTo ?? []).Any(id => rules.Find(o => o.Id == id) is { } own && Holds(rules, own, c));
        // Ändert eine Regel, die Build 51 nicht mehr hat, kein Urteil, weil sie überall zurücktritt oder eine gemeinsame dasselbe sagt?
        bool Silent(List<Rule> rules, List<Rule> others, Rule r) => connections.All(c => !Holds(rules, r, c)
            || rules.Exists(o => o.Action == r.Action && o.HighPriority == r.HighPriority && o.SameScope(r) && others.Exists(x => x.Id == o.Id) && Holds(rules, o, c)));
        // Dieselben Urteile, jetzt und nach jedem Fristende?
        int Differences(string what, List<Rule> one, List<Rule> two)
        {
            var found = 0;
            RuleSet x = Build(one, lists), y = Build(two, lists);
            for (var minute = 0; minute <= 60; minute += 10)
                foreach (var conn in connections)
                {
                    var when = start.AddMinutes(minute);
                    if (Text(x.Evaluate(conn, when)) == Text(y.Evaluate(conn, when))) continue;
                    if (found++ == 0) Example($"{what}: {conn.ProcessPath} zu {string.Join("+", conn.Hostnames)} um {when:HH:mm}: {Text(y.Evaluate(conn, when))} statt {Text(x.Evaluate(conn, when))}", [.. one, new Rule { Notes = "danach" }, .. two]);
                }
            return found;
        }
        for (var round = 0; round < rounds; round++)
        {
            // Eine allgemeine Erlaubnis und eine Blockliste, damit auch auffällt, wer eine Liste fernhält.
            var store = new Store();
            var portable = round % 2 == 0; // „bis zum Neustart“ lässt der Export aus
            if (random.Next(2) == 0) store.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App });
            var simple = random.Next(2) == 0; // nur wenige verschiedene Regeln: mehr Ausnahmen übereinander
            var together = true; // mit Build 51 vergleichbar
            var before = store.Rules.Select(r => r.Clone()).ToList();
            for (var step = 0; step < 6; step++)
            {
                var list = together ? before : store.Rules;
                var edit = random.Next(4) == 0 && list.Count > 0;
                Rule next;
                var moves = false;
                if (edit)
                {
                    // Anders entschieden, anders befristet und oft auch enger, weiter oder für etwas anderes.
                    next = list[random.Next(list.Count)].Clone();
                    if (random.Next(3) == 0) next.Action = next.Action == RuleAction.Deny ? RuleAction.Allow : RuleAction.Deny;
                    if (moves = random.Next(2) == 0) Scope(next, simple);
                }
                else
                {
                    next = new Rule { Action = random.Next(2) == 0 ? RuleAction.Allow : RuleAction.Deny, HighPriority = random.Next(6) == 0 };
                    Scope(next, simple);
                    if (list.Count > 0 && random.Next(3) == 0 && list[random.Next(list.Count)].Clone() is var like)
                        (next.Process, next.Remote, next.Targets, next.Ports) = (like.Process, like.Remote, like.Targets, like.Ports);
                }
                (next.Lifetime, next.Expires, next.BootId) = Lifetime(portable);
                var was = next.Clone();
                var earlier = store.Rules.ToList();
                SaveFromEditor(store, next, !edit, start);
                if (store.Rules.Exists(r => InCircle(store.Rules, r)))
                {
                    loops++;
                    Example("im Kreis", store.Rules);
                    break;
                }
                if (!together) continue;
                // Der Regeleditor von Build 51.
                if (before.FindIndex(r => r.Id == was.Id) is >= 0 and var at) before[at] = was;
                else before.Add(was);
                before.RemoveAll(r => r.Id != was.Id && r.SameScope(was));
                if (!edit) RuleCleanup.Absorb(before, was);
                else
                {
                    var all = before.ToList();
                    before.RemoveAll(n => RuleCleanup.MakesRedundant(was, n, all));
                }
                RuleSet mine = Build(store.Rules, lists), old = Build(before, lists), saved = Build([was]);
                foreach (var conn in connections)
                {
                    cases++;
                    Decision got = mine.Evaluate(conn, start), want = old.Evaluate(conn, start);
                    if (Text(got) == Text(want)) continue;
                    // Mit dem Ändern oder Aufheben einer Ausnahme gilt wieder die ältere Regel, die Build 51 gelöscht hatte. Anders darf es deshalb nur sein,
                    // wo die geänderte nicht (mehr) greift – auch für eine Adresse, die neben dem neuen noch den alten Namen trägt – oder wo die ältere
                    // dasselbe sagt, nur mit höherem Rang oder auch gegen eine Blockliste (die greift nur, wo die Regeln erlauben).
                    if (edit && (saved.Evaluate(conn, start).Action == null || (moves && conn.Hostnames.Count > 1))) continue;
                    if ((got.Blocklist != null ? RuleAction.Allow : got.Action) == was.Action
                        && store.Rules.Exists(r => r.Action == was.Action && !before.Exists(x => x.Id == r.Id) && Build([r]).Evaluate(conn, start).Action != null)) continue;
                    // Ebenso, wo eine solche ältere Regel schon vor dem Ändern galt und der geänderten, die jetzt etwas anderes erfasst, im Rang vorgeht.
                    if (moves && Build(store.Rules).Evaluate(conn, start).Rule is { } by && !before.Exists(x => x.Id == by.Id)
                        && earlier.Find(r => r.Id == by.Id) is { } still && Holds(earlier, still, conn)) continue;
                    differs++;
                    Example($"{conn.ProcessPath} zu {string.Join("+", conn.Hostnames)}:{conn.Port} nach „{was.Id.ToString()[..4]} sichern“ ({(edit ? "geändert" : "neu")}): {Text(got)} statt {Text(want)}", store.Rules);
                }
                // Ab jetzt nicht mehr vergleichbar, wenn eine Regel mitredet, die Build 51 gelöscht oder als überflüssig entfernt hat.
                together = !edit && store.Rules.All(r => before.Exists(x => x.Id == r.Id) || Silent(store.Rules, before, r));
            }
            tidied += Differences("Aufräumen", store.Rules, RuleCleanup.Plan(store.Rules, new HashSet<string>()).Rules);
            if (portable)
            {
                var elsewhere = new Store();
                Import(elsewhere, LsRules.Parse(LsRules.Export("Test", store.Rules)).Rules, start);
                moved += Differences("Übernehmen", store.Rules, elsewhere.Rules);
            }

            // Eine Verbindung, viele Entscheidungen nacheinander: Wie bei einem Stapel gilt die oberste, deren Frist noch läuft.
            var single = new Store();
            var stack = new List<(RuleAction Action, DateTime End)>();
            var clock = start;
            for (var step = 0; step < 6; step++)
            {
                clock = clock.AddMinutes(random.Next(8));
                single.Rules.RemoveAll(r => r.Expires <= clock);
                stack.RemoveAll(e => e.End <= clock);
                var action = random.Next(2) == 0 ? RuleAction.Allow : RuleAction.Deny;
                DateTime? end = random.Next(4) == 0 ? null : clock.AddMinutes(random.Next(1, 60));
                while (stack.Count > 0 && stack[^1].Action == action) stack.RemoveAt(stack.Count - 1); // was gerade gilt und dasselbe sagt, ist ein Doppel: die neue Dauer zählt
                stack.RemoveAll(e => e.End <= (end ?? DateTime.MaxValue));
                stack.Add((action, end ?? DateTime.MaxValue));
                SaveFromEditor(single, new Rule { Action = action, Process = App, Lifetime = end == null ? LifetimeKind.Forever : LifetimeKind.Timed, Expires = end }, true, clock);
                for (var minute = 0; minute < 70; minute++)
                {
                    var when = clock.AddMinutes(minute);
                    var want = stack.FindLast(e => e.End > when) is { End: var e2 } top && e2 > when ? top.Action : (RuleAction?)null;
                    if (At(single, Conn(App, "192.0.2.10"), when) == want) continue;
                    wrong++;
                    Example($"{when:HH:mm} (gesichert {clock:HH:mm}): {At(single, Conn(App, "192.0.2.10"), when)?.ToString() ?? "–"} statt {want?.ToString() ?? "–"}", single.Rules);
                    break;
                }
            }
        }
        return (cases, differs, wrong, loops, moved, tidied, example);
    }

    /// <summary>Aufräumen und Einfügen dürfen bei keiner Regelliste und keiner Verbindung das Urteil ändern: Zufällige Listen mit vielen
    /// zusammenfassbaren Regeln, jeweils an Verbindungen mit keinem bis vier Namen verglichen.</summary>
    private static (int Cases, int Plans, int Inserts, int Pauses, string? Example) CompareRandomRules(int seed, int rounds)
    {
        var random = new Random(seed);
        string[] names = ["a.shop.example", "b.shop.example", "shop.example", "x.other.example", "y.other.example"];
        string[] domains = ["shop.example", "a.shop.example", "other.example", "x.other.example"];
        string[] addresses = ["192.0.2.10", "192.0.2.11"];
        var now = new DateTime(2026, 12, 27, 12, 0, 0);
        T Pick<T>(params T[] from) => from[random.Next(from.Length)];
        List<string> Some(string[] from) => from.OrderBy(_ => random.Next()).Take(random.Next(1, 3)).ToList();
        // Je Liste wenige verschiedene Programme und Zusatzbedingungen – sonst ließe sich kaum etwas zusammenfassen.
        Rule Any(bool plain)
        {
            var remote = Pick(RemoteKind.Hosts, RemoteKind.Hosts, RemoteKind.Hosts, RemoteKind.Domains, RemoteKind.Domains, RemoteKind.Addresses, RemoteKind.DnsServers, RemoteKind.Any);
            var service = plain ? "" : Pick("", "DiagTrack");
            var timed = !plain && random.Next(4) == 0;
            return new Rule
            {
                Action = Pick(RuleAction.Allow, RuleAction.Deny), Process = plain ? App : service.Length > 0 ? Pick(Svchost, "") : Pick(App, "app.exe", "", Svchost),
                Service = service, Remote = remote, HighPriority = !plain && random.Next(4) == 0,
                Ports = plain ? "" : Pick("", "443"), Protocol = plain ? Proto.Any : Pick(Proto.Any, Proto.Tcp),
                Lifetime = timed ? LifetimeKind.Timed : LifetimeKind.Forever, Expires = timed ? now.AddMinutes(Pick(5, 10)) : null,
                Targets = remote switch
                {
                    RemoteKind.Hosts => Some([.. names, addresses[0]]), RemoteKind.Domains => Some(domains), RemoteKind.Addresses => Some(addresses), _ => [],
                },
            };
        }
        int plans = 0, inserts = 0, pauses = 0, cases = 0;
        string? example = null;
        for (var round = 0; round < rounds; round++)
        {
            var rules = Enumerable.Range(0, random.Next(3, 8)).Select(_ => Any(random.Next(4) > 0)).ToList();
            if (random.Next(3) == 0)
            {
                // Eine Paketregel, dazu meist eine eigene Ausnahme, hinter der sie zurücktritt.
                var package = new Rule { Action = RuleAction.Deny, Process = Svchost, Service = "DiagTrack", Preset = WindowsPresets.Telemetry };
                rules.Insert(random.Next(rules.Count), package);
                if (random.Next(4) > 0)
                {
                    var timed = random.Next(2) == 0;
                    var own = new Rule
                    {
                        Action = RuleAction.Allow, Process = Svchost, Service = "DiagTrack", Enabled = random.Next(5) > 0,
                        Lifetime = timed ? LifetimeKind.Timed : LifetimeKind.Forever, Expires = timed ? now.AddMinutes(5) : null,
                    };
                    package.YieldsTo = [own.Id];
                    rules.Insert(random.Next(rules.Count), own);
                }
            }
            if (random.Next(3) == 0)
            {
                // Eine eigene Regel, die hinter eine Ausnahme zurücktritt; die Ausnahme lässt sich oft mit anderen zusammenfassen.
                var kept = rules[random.Next(rules.Count)];
                if (kept.Preset == null && kept.YieldsTo == null && rules.All(r => r.YieldsTo?.Contains(kept.Id) != true))
                {
                    var own = Pause(kept, now.AddMinutes(Pick(5, 10)));
                    own.HighPriority = kept.HighPriority && random.Next(2) == 0;
                    kept.YieldsTo = [own.Id];
                    rules.Insert(random.Next(rules.Count), own);
                    if (own.Targets.Count > 0) rules.Insert(random.Next(rules.Count), Like(own));
                }
            }
            var planned = RuleCleanup.Plan(rules, new HashSet<string>()).Rules;
            var absorbed = rules.Take(rules.Count - 1).Select(r => r.Clone()).ToList();
            RuleCleanup.Absorb(absorbed, rules[^1].Clone());
            // Dieselbe Liste mit einer befristeten Regel aus dem Editor, meist gegen eine vorhandene; bis Minute 5.
            var paused = new Store { Rules = rules.Take(rules.Count - 1).Select(r => r.Clone()).ToList() };
            var calm = paused.Rules.Select(r => r.Clone()).ToList();
            var pause = Pause(paused.Rules[random.Next(paused.Rules.Count)], now.AddMinutes(5));
            if (random.Next(3) == 0 && pause.Targets.Count > 0) pause.Targets = Like(pause).Targets;
            // Hat die Liste dieselbe Regel schon, ersetzt die neue sie wie bisher: kein Fall für diesen Vergleich.
            var compare = !calm.Any(r => r.Action == pause.Action && r.SameScope(pause));
            if (compare) SaveFromEditor(paused, pause, true, now);
            var lists = new List<Blocklist>();
            if (random.Next(3) == 0) lists.Add(new Blocklist { Name = "Liste", Domains = ["other.example"], Count = 1 });
            var dns = random.Next(2) == 0 ? new HashSet<IpKey> { Ip(addresses[0]) } : null;
            RuleSet a = Build(rules, lists, dns), b = Build(planned, lists, dns), c = Build(absorbed, lists, dns), before = Build(calm, lists, dns), after = Build(paused.Rules, lists, dns);
            for (var i = 0; i < 12; i++)
            {
                var service = random.Next(5) == 0;
                var conn = new Connection
                {
                    ProcessPath = service ? Svchost : App, Service = service ? "DiagTrack" : "", Pid = 5, Protocol = Pick(Proto.Tcp, Proto.Udp), Port = (ushort)Pick(443, 80),
                    Remote = Ip(Pick(addresses)), Hostnames = names.OrderBy(_ => random.Next()).Take(random.Next(0, 5)).ToArray(),
                };
                var at = now.AddMinutes(Pick(0, 7, 12));
                string want = Text(a.Evaluate(conn, at)), tidy = Text(b.Evaluate(conn, at)), inserted = Text(c.Evaluate(conn, at));
                cases++;
                if (tidy != want) { plans++; example ??= Describe("Aufräumen", rules, planned, conn, want, tidy); }
                if (inserted != want) { inserts++; example ??= Describe("Einfügen", rules, absorbed, conn, want, inserted); }
                if (!compare || at == now) continue;
                string was = Text(before.Evaluate(conn, at)), then = Text(after.Evaluate(conn, at));
                if (then != was) { pauses++; example ??= Describe("Ende der befristeten Regel", calm, paused.Rules, conn, was, then); }
            }
        }
        return (cases, plans, inserts, pauses, example);

        // Gleicher Art, nur mit anderen Gegenstellen.
        Rule Like(Rule r)
        {
            var o = r.Clone();
            o.Id = Guid.NewGuid();
            o.Targets = Some(r.Remote switch { RemoteKind.Hosts => names, RemoteKind.Domains => domains, _ => addresses });
            return o;
        }
    }

    /// <summary>Eine befristete eigene Regel mit der Gegen-Aktion für dieselben Verbindungen.</summary>
    private static Rule Pause(Rule of, DateTime until) => new()
    {
        Action = of.Action == RuleAction.Allow ? RuleAction.Deny : RuleAction.Allow, Process = of.Process, Service = of.Service, Direction = of.Direction, Remote = of.Remote, Targets = [.. of.Targets],
        Ports = of.Ports, Protocol = of.Protocol, Profile = of.Profile, Lifetime = LifetimeKind.Timed, Expires = until,
    };

    private static RuleAction? At(Store store, Connection conn, DateTime when, string boot = "b") => RuleSet.Build(store, boot).Evaluate(conn, when).Action;

    private static Decision Judge(IEnumerable<Rule> rules, Connection conn) => Build(rules).Evaluate(conn, DateTime.Now);

    private static RuleSet Build(IEnumerable<Rule> rules, List<Blocklist>? lists = null, IReadOnlySet<IpKey>? dns = null) =>
        RuleSet.Build(new Store { Rules = rules.ToList(), Blocklists = lists ?? [] }, "b", dns);

    private static string Text(Decision d) => (d.Action?.ToString() ?? "–") + (d.Blocklist != null ? " (Liste)" : "");

    private static string Describe(string what, IEnumerable<Rule> before, IEnumerable<Rule> after, Connection conn, string want, string got)
    {
        static string Line(Rule r) => $"{r.Action} {(r.HighPriority ? "hoch " : "")}{Rule.NameOf(r.Process)}|{r.Service} {r.Remote} [{string.Join(", ", r.Targets)}] {r.Ports} {r.Protocol} {r.Lifetime}{(r.Enabled ? "" : " aus")}{(r.YieldsTo != null ? " tritt zurück" : "")}";
        return $"    {what}: {want} → {got} für {Rule.NameOf(conn.ProcessPath)}|{conn.Service} {conn.Remote} [{string.Join(", ", conn.Hostnames)}] {conn.Protocol} {conn.Port}\n"
               + "    vorher:\n      " + string.Join("\n      ", before.Select(Line)) + "\n    nachher:\n      " + string.Join("\n      ", after.Select(Line));
    }
}
