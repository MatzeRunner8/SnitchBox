// Befunde 13, 15 und 16: verspätete Antworten, Trefferzähler, Einstellungen ohne Einfluss auf das Urteil.
using SnitchBox.Core;

static partial class ReportTests
{
    private static IEnumerable<(string, Action)> AlertSections()
    {
        // Eine Nachfrage erledigt sich, dann kommt noch eine Antwort mit Regel.
        (Bench, long) Asked(Action<Bench>? prepare = null)
        {
            var b = new Bench(OperationMode.Alert);
            prepare?.Invoke(b);
            b.Udp(50001);
            return (b, b.Alert.Id);
        }
        void Late(string what, Bench b, long id)
        {
            var before = b.Store.Rules.ToList();
            var set = b.Engine.CurrentRules;
            var events = 0;
            b.Engine.RulesChanged += () => events++;
            b.Engine.Resolve(id, true, new Rule { Action = RuleAction.Allow, Process = App, Notes = "verspätet" });
            Check(b.Store.Rules.SequenceEqual(before) && b.Store.Rules.All(r => r.Notes != "verspätet") && ReferenceEquals(set, b.Engine.CurrentRules) && events == 0, what + ": keine Regel, kein Neuaufbau");
            Check(!File.Exists(ConfigFile) || Store.Load().Rules.All(r => r.Notes != "verspätet"), what + ": auch nicht in der Datei");
        }

        yield return ("13 Moduswechsel", () =>
        {
            var (b, id) = Asked();
            b.Engine.Mutate(s => s.Settings.Mode = OperationMode.SilentAllow);
            Check(b.Engine.Alerts.Count == 0, "die Nachfrage hat sich erledigt");
            Late("verspätete Antwort", b, id);
        });

        yield return ("13 doppelte Antwort", () =>
        {
            var (b, id) = Asked();
            b.Engine.Resolve(id, false, new Rule { Action = RuleAction.Deny, Process = App, Notes = "erste" });
            Check(b.Store.Rules.Single().Notes == "erste" && b.Rows.Single() is { Allowed: false, Count: 1 }, "die erste Antwort gilt");
            Late("die zweite", b, id);
            Check(b.Udp(50001) == Verdict.Drop, "das Urteil bleibt");
        });

        yield return ("13 Profilwechsel", () =>
        {
            var (b, id) = Asked(b => b.Engine.Mutate(s =>
            {
                s.Settings.Profiles.Add("Arbeit");
                s.Rules.Add(new Rule { Action = RuleAction.Deny, Process = App, Profile = "Arbeit" });
            }));
            b.Engine.Mutate(s => s.Settings.ActiveProfile = "Arbeit");
            Check(b.Engine.Alerts.Count == 0, "eine Regel des neuen Profils beantwortet die Nachfrage");
            Late("verspätete Antwort", b, id);
        });

        yield return ("13 Liste erledigt die Nachfrage", () =>
        {
            var (b, id) = Asked(b => b.Engine.Hosts.Add("ads.example", [Ip("198.51.100.7")]));
            b.Engine.Mutate(s => s.Blocklists.Add(new Blocklist { Name = "Liste", Domains = ["ads.example"], Count = 1 }));
            Check(b.Engine.Alerts.Count == 0, "die Liste beantwortet sie");
            Late("verspätete Antwort", b, id);
        });

        yield return ("13 unbekannte Nummer", () =>
        {
            var (b, id) = Asked();
            Late("Nummer ohne Nachfrage", b, id + 1000);
            Check(b.Engine.Alerts.Count == 1 && b.Rows.Single().Pending, "die offene Nachfrage bleibt offen");
        });

        yield return ("V2 Filter angehalten und neu gestartet", () =>
        {
            var (b, _) = Asked();
            var sent = 0;
            b.Engine.Injector = (_, _) => sent++;
            b.Engine.ReleaseAll();
            Check(sent == 1 && b.Engine.Alerts.Count == 0, "das Anhalten gibt Wartendes frei");
            Check(b.Udp(50001) == Verdict.Hold && b.Engine.Alerts.Count == 1, "das gilt nicht als Erlaubnis: Danach wird wieder gefragt");
            b.Engine.Resolve(b.Alert.Id, true, null);
            b.Engine.ReleaseAll();
            Check(b.Udp(50001) == Verdict.Pass, "eine einmal gegebene Antwort bleibt");
        });

        yield return ("15 Treffer einer erledigten Nachfrage", () =>
        {
            var b = new Bench(OperationMode.Alert);
            b.Engine.Hosts.Add("ads.example", [Ip("198.51.100.7")]);
            for (ushort i = 0; i < 3; i++) b.Tcp((ushort)(50001 + i));
            var list = new Blocklist { Name = "Liste", Domains = ["ads.example"], Count = 1 };
            b.Engine.Mutate(s => s.Blocklists.Add(list));
            Check(b.Rows.Single() is { List: "Liste", Allowed: false, Count: 3 }, "die Zeile nennt die Liste");
            Check(list.Hits == 3 && list.LastHit == b.Now, $"jeder wartende Versuch zählt genau einmal ({list.Hits})");
            b.Engine.Mutate(s => s.Rules.Add(new Rule { Action = RuleAction.Deny, Process = @"C:\Apps\andere.exe" }));
            b.Engine.Mutate(_ => list.Enabled = false);
            b.Engine.Mutate(_ => list.Enabled = true);
            Check(b.Rows.Single().List == "Liste" && list.Hits == 3, "das Neubewerten alter Zeilen zählt nicht");
            b.Tcp(50010);
            Check(list.Hits == 4 && b.Rows.Single().Count == 4, "ein neuer Versuch schon");
        });

        yield return ("15 Warnung bei erledigter Nachfrage", () =>
        {
            var wu = Windows + @"\System32\svchost.exe";
            var b = new Bench(OperationMode.Alert);
            b.Engine.Hosts.Add("fe2.update.microsoft.example", [Ip("198.51.100.7")]);
            b.Procs.Ports[(true, 50001)] = new ProcessInfo(100, wu, "wuauserv");
            b.Engine.Process(TestPackets.V4(6, "192.168.1.10", "198.51.100.7", TestPackets.TcpSyn(50001, 443, 1)), Out, out _);
            var warned = new List<string>();
            b.Engine.ListBlocksProtected += (list, what, host) => warned.Add($"{list}|{host}");
            b.Engine.Mutate(s => s.Blocklists.Add(new Blocklist { Name = "Liste", Domains = ["update.microsoft.example"], Count = 1 }));
            Check(warned.SequenceEqual(["Liste|fe2.update.microsoft.example"]), $"sperrt eine neue Liste Windows Update, warnt SnitchBox auch hier ({string.Join(",", warned)})");
        });

        yield return ("15 Treffer sichern", () =>
        {
            var list = new Blocklist { Name = "Liste", Domains = ["ads.example"], Count = 1 };
            var b = new Bench(OperationMode.SilentAllow);
            b.Engine.Hosts.Add("ads.example", [Ip("198.51.100.7")]);
            b.Engine.Mutate(s => s.Blocklists.Add(list));
            var written = File.GetLastWriteTimeUtc(ConfigFile);
            var bytes = File.ReadAllBytes(ConfigFile);
            SaveHits(b.Engine);
            Check(File.GetLastWriteTimeUtc(ConfigFile) == written, "ohne Treffer wird nichts geschrieben");
            b.Tcp(50001);
            Check(list.Hits == 1 && File.ReadAllBytes(ConfigFile).SequenceEqual(bytes), "ein Treffer zählt im Speicher, der Paketweg schreibt nicht");
            SaveHits(b.Engine);
            Check(Store.Load().Blocklists.Single() is { Hits: 1 } saved && saved.LastHit == list.LastHit, "beim Beenden gesichert, ohne weitere Bedienung dazwischen");
            written = File.GetLastWriteTimeUtc(ConfigFile);
            SaveHits(b.Engine);
            Check(File.GetLastWriteTimeUtc(ConfigFile) == written, "danach ist nichts mehr offen");
        });

        yield return ("15 Sichern scheitert", () =>
        {
            var list = new Blocklist { Name = "Liste", Domains = ["ads.example"], Count = 1 };
            var b = new Bench(OperationMode.SilentAllow);
            b.Engine.Hosts.Add("ads.example", [Ip("198.51.100.7")]);
            b.Engine.Mutate(s => s.Blocklists.Add(list));
            b.Tcp(50001);
            using (new FileStream(ConfigFile, FileMode.Open, FileAccess.Read, FileShare.None)) SaveHits(b.Engine);
            SaveHits(b.Engine);
            Check(Store.Load().Blocklists.Single().Hits == 1, "war die Datei gesperrt, holt es das nächste Sichern nach");
        });

        yield return ("16 Einstellungen ohne Einfluss auf das Urteil", () =>
        {
            var b = new Bench(OperationMode.Alert);
            b.Udp(50001);
            b.Engine.Resolve(b.Alert.Id, true, null);
            Check(b.Udp(50001) == Verdict.Pass, "einmal erlaubt");
            foreach (var (name, change) in new (string, Action<Settings>)[]
                     {
                         ("Listen gruppieren", s => s.GroupLists = !s.GroupLists), ("Sprache", s => s.Language = "fr"), ("Verlauf aufheben", s => s.HistoryDays = 7),
                         ("Blocklisten täglich aktualisieren", s => s.BlocklistAutoUpdate = !s.BlocklistAutoUpdate), ("Weltkarte", s => s.MonitorMap = !s.MonitorMap),
                     })
            {
                b.Engine.SaveUiSetting(change);
                Check(b.Udp(50001) == Verdict.Pass && b.Engine.Alerts.Count == 0, name + ": keine neue Nachfrage");
            }
            Check(Store.Load().Settings is { Language: "fr", HistoryDays: 7 }, "und gespeichert");
            b.Engine.Mutate(s => s.Rules.Add(new Rule { Action = RuleAction.Deny, Process = @"C:\Apps\andere.exe" }));
            Check(b.Udp(50001) == Verdict.Hold && b.Engine.Alerts.Count == 1, "eine Regeländerung bewertet weiterhin neu");
        });
    }
}
