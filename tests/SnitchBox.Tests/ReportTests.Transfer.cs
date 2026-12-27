// Befund 08: Regeln exportieren und importieren.
using SnitchBox.Core;

static partial class ReportTests
{
    private static List<Rule> RoundTrip(params Rule[] rules) => LsRules.Parse(LsRules.Export("Test", rules)).Rules;

    private static IEnumerable<(string, Action)> TransferSections()
    {
        yield return ("08 Hin- und Rückweg", () =>
        {
            var until = DateTime.Now.AddMinutes(10);
            var limited = new Rule { Action = RuleAction.Allow, Process = App, Profile = "Privat", Lifetime = LifetimeKind.Timed, Expires = until, Notes = "befristet", Ports = "443", Protocol = Proto.Tcp };
            var back = RoundTrip(limited).Single();
            Check(back.Profile == "Privat" && back.Lifetime == LifetimeKind.Timed && back.Expires == until, $"Profil und Frist bleiben ({back.Profile}, {back.Lifetime}, {back.Expires:O})");
            Check(back.SameScope(limited) && back.Notes == "befristet" && back.Enabled, "alles Übrige auch");
            var preset = WindowsPresets.Create(WindowsPresets.Telemetry, Windows)[0];
            Check(RoundTrip(preset).Single() is { Preset: WindowsPresets.Telemetry, Service: "DiagTrack" }, "ebenso Windows-Dienst und Paketzugehörigkeit");
            var plain = RoundTrip(new Rule { Action = RuleAction.Deny, Process = App, Enabled = false }).Single();
            Check(plain is { Profile: null, Lifetime: LifetimeKind.Forever, Expires: null, Preset: null, Enabled: false }, "eine Regel ohne Einschränkung bekommt keine");
        });

        yield return ("08 an Prozess oder Start gebunden", () =>
        {
            var back = RoundTrip(
                new Rule { Action = RuleAction.Allow, Process = App, Lifetime = LifetimeKind.UntilQuit, QuitPid = 4711 },
                new Rule { Action = RuleAction.Allow, Process = App, Lifetime = LifetimeKind.UntilRestart, BootId = "boot" },
                new Rule { Action = RuleAction.Deny, Process = App });
            Check(back.Count == 1 && back[0].Action == RuleAction.Deny, "solche Regeln werden nicht zu dauerhaften, sie fehlen im Export");
        });

        yield return ("08 Auswahl", () =>
        {
            var all = Enumerable.Range(0, 4).Select(i => new Rule { Process = $@"C:\Apps\{i}.exe" }).ToList();
            all.Add(new Rule { Process = "", Factory = true });
            Check(ChooseExport([], all).SequenceEqual(all.Take(4)), "nichts ausgewählt: alle eigenen Regeln");
            Check(ChooseExport([all[2]], all).SequenceEqual([all[2]]), "eine ausgewählt: genau diese");
            Check(ChooseExport([all[1], all[3]], all).SequenceEqual([all[1], all[3]]), "zwei ausgewählt: genau diese beiden");
            Check(ChooseExport([all[4]], all).SequenceEqual([all[4]]), "auch eine Werksregel, wenn sie ausgewählt ist");
        });

        yield return ("08 Übernehmen", () =>
        {
            var now = DateTime.Now;
            var store = new Store();
            store.Settings.Profiles.Add("Arbeit");
            var have = new Rule { Action = RuleAction.Deny, Process = App };
            store.Rules.Add(have);
            WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
            var file = LsRules.Export("Test",
            [
                new Rule { Action = RuleAction.Deny, Process = App, Notes = "gibt es schon" },
                new Rule { Action = RuleAction.Allow, Process = App, Profile = "Privat" },
                new Rule { Action = RuleAction.Allow, Process = App, Profile = "Arbeit" },
                new Rule { Action = RuleAction.Allow, Process = App, Lifetime = LifetimeKind.Timed, Expires = now.AddMinutes(5), Notes = "läuft noch" },
                new Rule { Action = RuleAction.Allow, Process = App, Lifetime = LifetimeKind.Timed, Expires = now.AddMinutes(-5), Notes = "abgelaufen" },
                .. WindowsPresets.Create(WindowsPresets.Telemetry, Windows),
            ]);
            var result = Import(store, LsRules.Parse(file).Rules, now);
            Check(store.Rules.All(r => r.Notes != "abgelaufen") && result.Expired == 1, "abgelaufene Regeln bleiben draußen");
            Check(store.Rules.Count(r => r.SameScope(have) && r.Action == RuleAction.Deny && r.Lifetime == LifetimeKind.Forever) == 1 && result.Known == 5, "schon vorhandene kommen nicht doppelt");
            Check(store.Rules.Count(r => r.Preset == WindowsPresets.Telemetry) == 4, "auch die Regeln eines eingeschalteten Pakets nicht");
            Check(store.Settings.Profiles.SequenceEqual(["Arbeit", "Privat"]) && result.Profiles == "Privat", "ein fehlendes Profil wird angelegt (sonst gälte die Regel nie)");
            Check(result.Added == 3 && store.Rules.Count == 8, "der Rest ist da");
            var twice = Import(store, LsRules.Parse(file).Rules, now);
            Check(twice.Added == 0 && store.Rules.Count == 8, "dieselbe Datei noch einmal ändert nichts");
        });

        yield return ("08 eigene Regel wie im Paket", () =>
        {
            foreach (var packageFirst in new[] { true, false })
            {
                var store = new Store();
                var own = DenyService("DiagTrack");
                if (packageFirst) WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
                Import(store, RoundTrip(own), DateTime.Now);
                if (!packageFirst) Import(store, RoundTrip([.. WindowsPresets.Create(WindowsPresets.Telemetry, Windows)]), DateTime.Now);
                Check(WindowsPresets.IsOn(store, WindowsPresets.Telemetry) && store.Rules.Count(r => r.Preset != null) == 4, "das Paket ist vollständig da");
                WindowsPresets.Set(store, WindowsPresets.Telemetry, false, Windows);
                Check(store.Rules.Count == 1 && store.Rules[0] is { Preset: null, Service: "DiagTrack", Action: RuleAction.Deny },
                    $"importiert {(packageFirst ? "nach" : "vor")} dem Paket: nach dem Ausschalten ist die eigene Regel noch da");
            }
        });

        yield return ("08 Teil eines Pakets", () =>
        {
            var package = WindowsPresets.Create(WindowsPresets.Telemetry, Windows);
            var store = new Store();
            Import(store, RoundTrip(package[0]), DateTime.Now);
            Check(!WindowsPresets.IsOn(store, WindowsPresets.Telemetry) && store.Rules.Count == 1 && store.Rules[0] is { Preset: null, Enabled: true, Service: "DiagTrack" },
                "eine einzelne Paketregel wird zur eigenen; der Schalter behauptet nicht, das ganze Paket sei an");
            store = new Store();
            WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
            store.Rules[1].Enabled = false;
            var result = Import(store, RoundTrip([.. package]), DateTime.Now);
            Check(result.Added == 0 && store.Rules.Count == 4 && !store.Rules[1].Enabled, "ist das Paket schon da, bleibt es, wie es ist");
            store = new Store();
            package[2].Enabled = false;
            Import(store, RoundTrip([.. package]), DateTime.Now);
            Check(store.Rules.Count(r => r.Preset == WindowsPresets.Telemetry) == 4 && WindowsPresets.IsOn(store, WindowsPresets.Telemetry) && !store.Rules[2].Enabled,
                "ein vollständiges Paket kommt als Paket an, mit derselben abgeschalteten Regel");
        });

        yield return ("08 Ausnahme vom Paket", () =>
        {
            var store = new Store();
            WindowsPresets.Set(store, WindowsPresets.Telemetry, true, Windows);
            var conn = new Connection { ProcessPath = Svchost, Service = "DiagTrack", Pid = 9, Protocol = Proto.Tcp, Port = 443, Remote = Ip("192.0.2.1") };
            RuleAction? Verdict(Store s) => RuleSet.Build(s, "b").Evaluate(conn, DateTime.Now).Action;
            var own = DenyService("DiagTrack");
            own.Action = RuleAction.Allow;
            store.Rules.Add(own);
            var other = new Store();
            Import(other, RoundTrip([.. store.Rules]), DateTime.Now);
            Check(Verdict(store) == RuleAction.Deny && Verdict(other) == RuleAction.Deny, "geht das Paket vor, dann auch nach dem Import");
            SaveFromEditor(store, own.Clone(), false, DateTime.Now);
            foreach (var ownFirst in new[] { true, false })
            {
                other = new Store();
                Import(other, RoundTrip([.. store.Rules.OrderBy(r => (r.Preset == null) == ownFirst ? 0 : 1)]), DateTime.Now);
                Check(Verdict(store) == RuleAction.Allow && Verdict(other) == RuleAction.Allow, "eine Ausnahme bleibt eine");
                // Nur diese beiden: Die Paketregel wird dort zur eigenen und muss trotzdem hinter der Ausnahme bleiben.
                other = new Store();
                Import(other, RoundTrip([.. store.Rules.Where(r => r.Service == "DiagTrack").OrderBy(r => (r.Preset == null) == ownFirst ? 0 : 1)]), DateTime.Now);
                Check(other.Rules.Count == 2 && other.Rules.All(r => r.Preset == null) && Verdict(other) == RuleAction.Allow, "auch wenn nur ein Teil des Pakets mitkommt");
            }
        });

        yield return ("08 befristete Ausnahme von der eigenen Regel", () =>
        {
            var now = DateTime.Now;
            var store = new Store();
            var own = new Rule { Action = RuleAction.Deny, Process = App, Remote = RemoteKind.Hosts, Targets = ["a.example"] };
            store.Rules.Add(own);
            SaveFromEditor(store, Pause(own, now.AddMinutes(10)), true, now);
            var conn = Conn(App, "192.0.2.10", "a.example");
            var file = RoundTrip([.. store.Rules]);
            foreach (var known in new[] { false, true })
            {
                var other = new Store();
                if (known) other.Rules.Add(own.Clone());
                Import(other, file.Select(r => r.Clone()).ToList(), now);
                Check(At(other, conn, now) == RuleAction.Allow && At(other, conn, now.AddMinutes(10)) == RuleAction.Deny, $"übernommen gilt sie ebenso bis zu ihrem Ende{(known ? ", auch gegen die schon vorhandene Regel" : "")}");
            }
            var late = new Store();
            late.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App, Remote = RemoteKind.Hosts, Targets = ["a.example"] });
            Import(late, file.Select(r => r.Clone()).ToList(), now.AddMinutes(11));
            Check(late.Rules.Count == 2 && At(late, conn, now.AddMinutes(11)) == RuleAction.Deny, "ist sie beim Einlesen abgelaufen, tritt die Regel nicht hinter eine andere dauerhafte zurück");
        });

        yield return ("08 gegenseitiges Zurücktreten", () =>
        {
            // Treten zwei Regeln voreinander zurück, gälte je nach Reihenfolge die eine oder die andere. Eine fremde Datei könnte so auch eine
            // vorhandene Regel aushebeln.
            const string deny = """
                { "action": "deny", "process": "C:\\Apps\\app.exe", "remote": "any",
                  "snitchbox-id": "11111111-1111-1111-1111-111111111111", "snitchbox-yields": "22222222-2222-2222-2222-222222222222" }
                """;
            const string allow = """
                { "action": "allow", "process": "C:\\Apps\\app.exe", "remote": "any",
                  "snitchbox-id": "22222222-2222-2222-2222-222222222222", "snitchbox-yields": "11111111-1111-1111-1111-111111111111" }
                """;
            foreach (var known in new[] { false, true })
                Check(new[] { $"{deny}, {allow}", $"{allow}, {deny}" }.All(rules =>
                {
                    var store = new Store();
                    if (known) store.Rules.Add(new Rule { Action = RuleAction.Deny, Process = App });
                    Import(store, LsRules.Parse($$"""{ "rules": [ {{rules}} ] }""").Rules, DateTime.Now);
                    return store.Rules.Count == 2 && At(store, Conn(App, "192.0.2.10"), DateTime.Now) == RuleAction.Deny;
                }), known ? "eine vorhandene Regel verliert dadurch nicht ihre Wirkung" : "es entscheidet wie sonst das Verbot");
        });

        yield return ("08 fremde Datei gegen eigene Regel", () =>
        {
            // Die Datei behauptet, ihre (gleiche) Verbotsregel trete hinter eine Erlaubnis zurück.
            foreach (var minutes in new int?[] { null, 10 })
            {
                var now = DateTime.Now;
                var store = new Store();
                store.Rules.Add(new Rule { Action = RuleAction.Deny, Process = App });
                Import(store, LsRules.Parse($$"""
                    { "rules": [ { "action": "deny", "process": "C:\\Apps\\app.exe", "remote": "any", "snitchbox-yields": "22222222-2222-2222-2222-222222222222" },
                                 { "action": "allow", "process": "C:\\Apps\\app.exe", "remote": "any", "snitchbox-id": "22222222-2222-2222-2222-222222222222"{{(minutes is { } m ? $", \"snitchbox-expires\": \"{new DateTimeOffset(now.AddMinutes(m)):o}\"" : "")}} } ] }
                    """).Rules, now);
                Check(store.Rules.Count == 2 && At(store, Conn(App, "192.0.2.10"), now) == (minutes == null ? RuleAction.Deny : RuleAction.Allow) && At(store, Conn(App, "192.0.2.10"), now.AddMinutes(10)) == RuleAction.Deny,
                    minutes == null ? "eine vorhandene Regel verliert ihre Wirkung nicht auf Dauer" : "nur für eine begrenzte Zeit");
            }
        });

        yield return ("08 große Datei", () =>
        {
            // Das Übernehmen läuft unter der Sperre der Engine: Solange wartet jede neue Verbindung.
            Rule Of(int i) => new() { Action = RuleAction.Deny, Process = App, Remote = RemoteKind.Hosts, Targets = [$"h{i}.example"], Ports = "443" };
            var store = new Store();
            store.Rules.AddRange(Enumerable.Range(0, 5000).Select(Of));
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var result = Import(store, Enumerable.Range(2500, 7500).Select(Of).ToList(), DateTime.Now);
            Check(store.Rules.Count == 10000 && (result.Added, result.Known) == (5000, 2500), $"jede Regel genau einmal ({result.Added} neu, {result.Known} schon da)");
            Check(clock.ElapsedMilliseconds < 1000, $"10.000 Regeln halten den Netzverkehr nicht auf ({clock.ElapsedMilliseconds} ms)");
        });

        yield return ("08 Paketmarke in fremden Regeln", () =>
        {
            var store = new Store();
            Import(store, LsRules.Parse("""
                { "rules": [ { "action": "allow", "process": "any", "remote": "any", "snitchbox-preset": "windows-telemetry" },
                             { "action": "deny", "process": "C:\\Apps\\app.exe", "remote": "any", "snitchbox-preset": "gibt-es-nicht" } ] }
                """).Rules, DateTime.Now);
            Check(store.Rules.Count == 2 && store.Rules.All(r => r.Preset == null) && !WindowsPresets.IsOn(store, WindowsPresets.Telemetry), "nur echte Paketregeln gehören zum Paket");
        });

        yield return ("08 unlesbare Frist", () =>
        {
            var r = LsRules.Parse("""{ "rules": [ { "action": "allow", "process": "any", "remote": "any", "snitchbox-expires": "bald" } ] }""").Rules.Single();
            Check(!r.Enabled, "die Regel gilt dann nicht unbefristet, sondern ist ausgeschaltet");
        });

        yield return ("08 Dateien ohne Zusatzangaben", () =>
        {
            var old = LsRules.Parse("""{ "name": "alt", "rules": [ { "action": "deny", "process": "any", "remote-domains": ["ads.example"] }, { "action": "allow", "process": "C:\\Apps\\app.exe", "ports": "443", "protocol": "tcp" } ] }""").Rules;
            Check(old.Count == 2 && old.All(r => r is { Enabled: true, Profile: null, Lifetime: LifetimeKind.Forever, Preset: null }), "aus Little Snitch und älteren Fassungen: wie bisher");
        });
    }
}
