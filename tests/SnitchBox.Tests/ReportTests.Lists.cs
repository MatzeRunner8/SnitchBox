// Befunde 05, 06, 07, 09 und 15: Blocklisten.
using SnitchBox.Core;

static partial class ReportTests
{
    private const string OnlyRules = """{ "name": "Regelgruppe", "rules": [ { "action": "deny", "process": "any", "remote-domains": ["ads.example"] } ] }""";
    private static string ListFile(Blocklist b) => Path.Combine(Paths.DataDir, "blocklists", b.Id + ".txt");

    /// <summary>Bestand mit einer abonnierten Liste (drei Einträge), auch auf der Platte.</summary>
    private static (Store Store, FirewallEngine Engine, Blocklist List) Subscribed(string url)
    {
        var list = new Blocklist
        {
            Name = "Liste", Url = url, Domains = ["ads.example", "track.example"], Hosts = ["exact.example.org"], Count = 3, Format = 1,
            Updated = new DateTime(2026, 12, 1, 8, 0, 0), SourceDate = new DateTime(2026, 11, 30),
        };
        var store = new Store { Blocklists = [list] };
        store.Settings.Mode = OperationMode.SilentAllow;
        store.SaveBlocklist(list);
        store.Save();
        return (store, new FirewallEngine(store, new FakeProcs(), "boot"), list);
    }

    private static string? Update(FirewallEngine engine, Blocklist list) => BlocklistUpdater.UpdateAsync(engine, list).GetAwaiter().GetResult();

    private static bool Blocked(FirewallEngine engine, string host) => engine.Evaluate(Conn(App, "192.0.2.77", host)).Action == RuleAction.Deny;

    private static bool Untouched(FirewallEngine engine, Blocklist list, byte[] file) =>
        list.Domains.SetEquals(["ads.example", "track.example"]) && list.Hosts.SetEquals(["exact.example.org"]) && list.Count == 3
        && list.Updated == new DateTime(2026, 12, 1, 8, 0, 0) && list.SourceDate == new DateTime(2026, 11, 30)
        && File.ReadAllBytes(ListFile(list)).AsSpan().SequenceEqual(file)
        && Blocked(engine, "ads.example") && Blocked(engine, "exact.example.org") && !Blocked(engine, "frei.example");

    private static IEnumerable<(string, Action)> ListSections()
    {
        yield return ("05 reine Regelgruppe", () =>
        {
            using var server = new TestServer { Text = OnlyRules };
            var (_, engine, list) = Subscribed(server.Url);
            var file = File.ReadAllBytes(ListFile(list));
            var error = Update(engine, list);
            Check(error != null && error.Contains("Regeln") && error.Contains("Importieren"), "wird abgelehnt, mit Hinweis auf den Regel-Import (" + error + ")");
            Check(Untouched(engine, list, file), "Einträge, Anzahl, Zeitstempel und Datei bleiben, die Liste sperrt weiter");
            var again = Store.Load().Blocklists.Single();
            Check(again.Count == 3 && again.Domains.Count == 2 && again.Hosts.Count == 1, "auch nach einem Neustart");
        });

        foreach (var (name, content) in new[]
                 {
                     ("leeres Dokument", """{ "name": "leer" }"""), ("leere Datei", ""), ("Webseite", "<!DOCTYPE html>\n<html><body>Bitte anmelden</body></html>\n"),
                     ("kaputtes JSON", """{ "denied-remote-domains": ["a.example" """),
                 })
            yield return ("05 " + name, () =>
            {
                using var server = new TestServer { Text = content };
                var (_, engine, list) = Subscribed(server.Url);
                var file = File.ReadAllBytes(ListFile(list));
                Check(Update(engine, list) != null && Untouched(engine, list, file), "Fehler, der bisherige Stand bleibt");
            });

        yield return ("05 Fehler vom Server", () =>
        {
            using var server = new TestServer { Text = "neu.example\n", Status = "503 Service Unavailable" };
            var (_, engine, list) = Subscribed(server.Url);
            var file = File.ReadAllBytes(ListFile(list));
            Check(Update(engine, list) is { } error && error.Contains("503") && Untouched(engine, list, file), "Fehler mit Nummer, der bisherige Stand bleibt");
        });

        yield return ("05 gemischtes Dokument", () =>
        {
            using var server = new TestServer { Text = """{ "denied-remote-domains": ["neu.example"], "rules": [ { "action": "allow", "process": "any", "remote": "any" }, { "action": "deny", "process": "any", "remote-hosts": ["x.example"] } ] }""" };
            var (store, engine, list) = Subscribed(server.Url);
            Check(Update(engine, list) == null && Blocked(engine, "neu.example") && !Blocked(engine, "ads.example"), "die Einträge gelten");
            Check(store.Rules.Count == 0 && !Blocked(engine, "x.example"), "ein Abonnement legt keine Regeln an");
            Check(RulesSkipped(list) == 2, "aber es sagt, dass Regeln nicht übernommen sind");
        });

        yield return ("05 neues Abonnement", () =>
        {
            using var server = new TestServer { Text = OnlyRules };
            var store = new Store();
            var engine = new FirewallEngine(store, new FakeProcs(), "boot");
            var list = new Blocklist { Url = server.Url };
            engine.Mutate(s => s.Blocklists.Add(list));
            Check(Update(engine, list) != null && list.Updated == null && !File.Exists(ListFile(list)), "eine reine Regelgruppe wird gar nicht erst zur Blockliste");
            server.Text = "# Updated: 2026-12-20\nads.example\n0.0.0.0 genau.example.org\n";
            Check(Update(engine, list) == null && list is { Count: 2, Updated: not null } && list.SourceDate == new DateTime(2026, 12, 20) && list.Name == "127.0.0.1"
                  && Blocked(engine, "sub.ads.example") && Blocked(engine, "genau.example.org") && !Blocked(engine, "sub.genau.example.org"), "eine Textliste schon");
        });

        yield return ("06 Datei beim Aktualisieren gesperrt", () =>
        {
            using var server = new TestServer { Text = "neu.example\n" };
            var (_, engine, list) = Subscribed(server.Url);
            var file = File.ReadAllBytes(ListFile(list));
            string? error;
            using (new FileStream(ListFile(list), FileMode.Open, FileAccess.Read, FileShare.Read)) error = Update(engine, list);
            Check(error != null, "die Aktualisierung meldet den Speicherfehler");
            Check(Untouched(engine, list, file) && !Blocked(engine, "neu.example"), "Speicher und Datei bleiben beide beim alten Stand");
            Check(Directory.GetFiles(Path.GetDirectoryName(ListFile(list))!).Length == 1, "keine Zwischendatei bleibt liegen");
            Check(Update(engine, list) == null && Blocked(engine, "neu.example") && !Blocked(engine, "ads.example"), "nach dem Ende der Sperre gelingt sie");
            var again = Store.Load().Blocklists.Single();
            Check(again.Count == 1 && again.Domains.SetEquals(list.Domains) && again.Hosts.Count == 0, "Datei und Speicher sind danach gleich");
        });

        yield return ("06 Import kann nicht speichern", () =>
        {
            var (store, _, list) = Subscribed("");
            Exception? error = null;
            using (new FileStream(ListFile(list), FileMode.Open, FileAccess.Read, FileShare.Read))
                try { store.SaveBlocklist(list, ["neu.example"], []); }
                catch (Exception e) { error = e; }
            Check(error is IOException, "der Fehler erreicht den Aufrufer");
        });

        yield return ("06 Angaben und Datei verschieden", () =>
        {
            var (store, _, list) = Subscribed("https://lists.example/a.txt");
            var local = new Blocklist { Name = "lokal", Domains = ["a.example", "b.example"], Count = 2, Format = 1, Updated = new DateTime(2026, 12, 1) };
            store.Blocklists.Add(local);
            store.SaveBlocklist(local);
            store.Save();
            File.WriteAllText(ListFile(list), "ads.example\n");
            File.Delete(ListFile(local));
            var again = Store.Load();
            Check(again.Blocklists[0] is { Count: 1, Domains.Count: 1, Updated: null }, "nach dem Laden zählt die Datei; ein Abonnement gilt als nicht aktualisiert");
            Check(again.Blocklists[1] is { Count: 0, Domains.Count: 0 }, "fehlt die Datei einer importierten Liste, stehen dort 0 Einträge");
        });

        yield return ("06 Datei beim Start gesperrt", () =>
        {
            var (_, _, list) = Subscribed("https://lists.example/a.txt");
            using (new FileStream(ListFile(list), FileMode.Open, FileAccess.Read, FileShare.None))
                Check(Store.Load().Blocklists.Single() is { Count: 0, Updated: null }, "angezeigt wird, was wirklich sperrt (nichts), und das Abonnement bald neu geladen");
            Check(Store.Load().Blocklists.Single() is { Count: 3, Domains.Count: 2, Hosts.Count: 1 }, "die Datei selbst bleibt unangetastet");
        });

        yield return ("06 mehrere Dateien beim Start gesperrt", () =>
        {
            var store = new Store();
            store.Blocklists.AddRange(Enumerable.Range(0, 5).Select(i => new Blocklist { Name = "Liste " + i, Domains = [$"d{i}.example"], Count = 1, Format = 1 }));
            foreach (var b in store.Blocklists) store.SaveBlocklist(b);
            store.Save();
            var locks = store.Blocklists.Take(4).Select(b => new FileStream(ListFile(b), FileMode.Open, FileAccess.Read, FileShare.None)).ToList();
            Store.ReadPause = TimeSpan.FromMilliseconds(60);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var again = Store.Load();
            Store.ReadPause = TimeSpan.FromMilliseconds(5);
            foreach (var f in locks) f.Dispose();
            Check(clock.ElapsedMilliseconds < 1200, $"SnitchBox wartet einmal, nicht für jede Liste von neuem – bis dahin wird nicht gefiltert ({clock.ElapsedMilliseconds} ms)");
            Check(again.Blocklists.Count == 5 && again.Blocklists[4].Domains.Count == 1, "die lesbaren Listen gelten");
        });

        yield return ("06 Datenträger voll", () =>
        {
            var (store, _, list) = Subscribed("");
            var file = File.ReadAllBytes(ListFile(list));
            IEnumerable<string> TooMuch()
            {
                for (var i = 0; i < 5000; i++) yield return $"d{i}.example";
                throw new IOException("Es steht nicht genug Speicherplatz zur Verfügung");
            }
            Exception? error = null;
            try { store.SaveBlocklist(list, TooMuch(), []); }
            catch (Exception e) { error = e; }
            Check(error is IOException && File.ReadAllBytes(ListFile(list)).AsSpan().SequenceEqual(file), "die alte Liste bleibt, der Fehler wird gemeldet");
            Check(Directory.GetFiles(Path.GetDirectoryName(ListFile(list))!).Length == 1, "die halbe Zwischendatei belegt nicht auch noch Platz");
        });

        yield return ("06 wieder gelungen", () =>
        {
            using var server = new TestServer { Status = "500 Fehler" };
            var (_, engine, list) = Subscribed(server.Url);
            Check(Update(engine, list) != null && list.UpdateError != null, "vorher gescheitert");
            var shown = "nicht gemeldet";
            engine.RulesChanged += () => shown = list.UpdateError ?? "kein Fehler";
            (server.Status, server.Text) = ("200 OK", "neu.example\n");
            Check(Update(engine, list) == null && shown == "kein Fehler", "die Meldung über den neuen Stand trägt nicht noch den alten Fehler: " + shown);
        });

        yield return ("06 gleichzeitig aktualisieren", () =>
        {
            using var server = new TestServer { Chunk = 40, PauseMs = 2 };
            server.Text = string.Concat(Enumerable.Range(0, 60).Select(i => $"d{i}.example\n"));
            var (_, engine, list) = Subscribed(server.Url);
            var runs = Enumerable.Range(0, 6).Select(i => Task.Run(() =>
            {
                server.Text = string.Concat(Enumerable.Range(0, 60 + i).Select(n => $"d{n}-{i}.example\n"));
                return Update(engine, list);
            })).ToArray();
            Task.WaitAll(runs);
            Check(runs.All(r => r.Result == null), "alle ohne Fehler");
            var again = Store.Load().Blocklists.Single();
            Check(again.Count == list.Count && again.Domains.SetEquals(list.Domains), "Datei, Anzahl und Speicher gehören zum selben Stand");
        });

        yield return ("07 alter und neuer Listenstand", () =>
        {
            using var server = new TestServer();
            var list = new Blocklist { Name = "Liste", Url = server.Url, Domains = ["alt.example", "bleibt.example"], Hosts = ["host-alt.example"], Count = 3, Format = 1 };
            var store = new Store { Blocklists = [list] };
            var engine = new FirewallEngine(store, new FakeProcs(), "boot");
            var first = engine.CurrentRules;
            var steps = new List<(RuleSet Before, RuleSet After)>();
            engine.RulesApplied = (x, y) => steps.Add((x, y));
            server.Text = "bleibt.example\nneu.example\n0.0.0.0 host-neu.example\n";
            Update(engine, list);
            server.Text = "bleibt.example\ndritte.example\n";
            Update(engine, list);
            bool Denies(RuleSet set, string host) => set.Evaluate(Conn(App, "192.0.2.5", host), DateTime.Now).Blocklist == list;
            bool Cut(int step, string host) => NewlyDenied(steps[step].Before, steps[step].After, Conn(App, "192.0.2.5", host), DateTime.Now);
            Check(steps.Count == 2 && Cut(0, "neu.example") && Cut(0, "sub.neu.example") && Cut(0, "host-neu.example"), "neue Einträge verbieten bestehende Verbindungen neu (sie werden getrennt)");
            Check(!Cut(0, "bleibt.example") && Denies(steps[0].Before, "bleibt.example") && Denies(steps[0].After, "bleibt.example"), "unveränderte Einträge sperren davor und danach");
            Check(Denies(steps[0].Before, "alt.example") && !Denies(steps[0].After, "alt.example") && Denies(steps[0].Before, "host-alt.example"), "entfernte Einträge gelten nur im alten Stand");
            Check(Cut(1, "dritte.example") && Denies(steps[1].Before, "neu.example") && !Denies(steps[1].After, "neu.example"), "ebenso bei der zweiten Aktualisierung");
            Check(Denies(first, "alt.example") && Denies(first, "host-alt.example") && Denies(first, "bleibt.example") && !Denies(first, "neu.example") && !Denies(first, "dritte.example"),
                "der erste Stand bleibt auch nach zwei Aktualisierungen, wie er war");
        });

        yield return ("07 Liste ein- und ausschalten", () =>
        {
            var (_, engine, list) = Subscribed("");
            (RuleSet Before, RuleSet After)? step = null;
            engine.RulesApplied = (x, y) => step = (x, y);
            engine.Mutate(_ => list.Enabled = false);
            engine.Mutate(_ => list.Enabled = true);
            Check(step is { } on && NewlyDenied(on.Before, on.After, Conn(App, "192.0.2.5", "ads.example"), DateTime.Now), "Einschalten verbietet neu");
        });
    }
}
