// Befunde 01 und 06: Konfiguration und Listendateien laden, sichern und speichern.
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using SnitchBox.Core;

static partial class ReportTests
{
    private static string ConfigFile => Path.Combine(Paths.DataDir, "config.json");
    private static string[] Backups => Directory.GetFiles(Paths.DataDir, "config.json.defekt*");

    /// <summary>Eine gültige Konfiguration mit einer eigenen Regel auf der Platte.</summary>
    private static (Rule Own, byte[] Bytes) OwnConfig()
    {
        var store = new Store();
        store.Settings.FirstRunDone = true;
        FactoryRules.Ensure(store, @"C:\Windows");
        var own = new Rule { Action = RuleAction.Deny, Process = App, Notes = "eigene Regel" };
        store.Rules.Add(own);
        store.Save();
        return (own, File.ReadAllBytes(ConfigFile));
    }

    private static IEnumerable<(string, Action)> StoreSections()
    {
        yield return ("01 gesperrt", () =>
        {
            var (own, original) = OwnConfig();
            Store? started = null;
            Exception? error = null;
            using (new FileStream(ConfigFile, FileMode.Open, FileAccess.Read, FileShare.None))
                try { started = StartLikeApp().Store; }
                catch (Exception e) { error = e; }
            started?.Save(); // nach dem Ende der Sperre das nächste reguläre Speichern
            Check(started == null && error is ConfigUnavailableException, "Laden meldet „gerade nicht lesbar“, statt Werkseinstellungen zu liefern");
            Check(File.ReadAllBytes(ConfigFile).AsSpan().SequenceEqual(original), "die Datei ist nach der Sperre Byte für Byte unverändert");
            var again = Store.Load();
            Check(again.Settings.FirstRunDone && again.Rules.SingleOrDefault(r => !r.Factory)?.Id == own.Id, "die eigene Regel ist nach der Sperre wieder da");
            Check(again.LoadProblem == null && Backups.Length == 0, "eine Sperre gilt nicht als Beschädigung");
        });

        yield return ("01 kurz gesperrt", () =>
        {
            var (own, _) = OwnConfig();
            Store.ReadPause = TimeSpan.FromMilliseconds(50);
            var hold = new FileStream(ConfigFile, FileMode.Open, FileAccess.Read, FileShare.None);
            var release = Task.Run(() => { Thread.Sleep(80); hold.Dispose(); });
            try { Check(Store.Load().Rules.Any(r => r.Id == own.Id), "eine kurze Sperre wird abgewartet"); }
            finally
            {
                release.Wait();
                Store.ReadPause = TimeSpan.FromMilliseconds(5);
            }
        });

        yield return ("01 erster Start", () =>
        {
            var (store, _) = StartLikeApp();
            Check(!store.Settings.FirstRunDone && store.LoadProblem == null && Backups.Length == 0 && store.Rules.Count > 0 && store.Rules.All(r => r.Factory)
                  && File.Exists(ConfigFile), "ohne Datei beginnt SnitchBox mit Werkseinstellungen, ohne Meldung und Sicherung");
        });

        foreach (var (name, content) in new (string, byte[])[]
                 {
                     ("Blocklists null", """{"Blocklists":null}"""u8.ToArray()),
                     ("Rules mit null", """{"Rules":[null]}"""u8.ToArray()),
                     ("Settings null", """{"Settings":null}"""u8.ToArray()),
                     ("Rules null", """{"Rules":null,"Settings":{"FirstRunDone":true,"FactoryRulesCreated":true,"FactoryRulesVersion":3}}"""u8.ToArray()),
                     ("Profile null", """{"Settings":{"Profiles":null,"NetworkProfiles":[null]},"Blocklists":[null,{"Id":null,"Name":null,"Url":null}]}"""u8.ToArray()),
                     ("abgeschnitten", """{"Settings":{"FirstRunDone":tr"""u8.ToArray()),
                     ("leere Datei", []),
                     ("nur Nullen", new byte[64]),
                     ("kein Text", [0xFF, 0xFE, 0x00, 0xD8, 0x41]),
                 })
            yield return ("01 beschädigt (" + name + ")", () =>
            {
                File.WriteAllBytes(ConfigFile, content);
                var (store, _) = StartLikeApp();
                Check(store.Rules.Count(r => r.Factory) == FactoryRules.Create(@"C:\Windows").Count, "startet mit allen Werksregeln");
                Check(Backups.Length == 1 && File.ReadAllBytes(Backups[0]).AsSpan().SequenceEqual(content), "genau eine Sicherung, Byte für Byte wie das Original");
                Check(store.LoadProblem is { } text && Backups.Length == 1 && text.Contains(Backups[0]), "die Meldung nennt die Sicherung");
                Check(Store.Load().LoadProblem == null, "danach ist die Konfiguration wieder in Ordnung");
            });

        yield return ("01 eine Regel unbrauchbar", () =>
        {
            var (own, _) = OwnConfig();
            var store = Store.Load();
            store.Rules.Add(new Rule { Action = RuleAction.Allow, Process = @"C:\Apps\zwei.exe", Notes = "zweite" });
            store.Rules.Add(new Rule { Action = RuleAction.Allow, Process = @"C:\Apps\drei.exe", Notes = "dritte" });
            store.Save();
            var text = File.ReadAllText(ConfigFile);
            // Bei der zweiten eine unbekannte Aktion (etwa aus einer neueren Fassung), bei der dritten fehlt das Programm.
            var second = text.IndexOf("zwei.exe", StringComparison.Ordinal);
            var action = text.LastIndexOf("\"Allow\"", second, StringComparison.Ordinal);
            text = text[..action] + "\"Fragen\"" + text[(action + 7)..];
            text = text.Replace("\"Process\": \"C:\\\\Apps\\\\drei.exe\"", "\"Process\": null");
            File.WriteAllText(ConfigFile, text);
            var loaded = Store.Load();
            Check(loaded.Settings.FirstRunDone && loaded.Rules.Any(r => r.Id == own.Id && r.Enabled), "Einstellungen und die übrigen eigenen Regeln bleiben");
            Check(loaded.Rules.Where(r => r.Notes == "dritte").All(r => !r.Enabled), "eine Regel ohne Programmangabe gilt nicht plötzlich für jedes Programm");
            Check(loaded.LoadProblem != null && Backups.Length == 1, "mit Meldung und Sicherung");
        });

        foreach (var (name, damage) in new (string, Func<string, string>)[]
                 {
                     ("eine Einstellung unbekannt", t => t.Replace("\"Mode\": \"SilentDeny\"", "\"Mode\": \"Nachtruhe\"")),
                     ("Einstellungen fehlen ganz", t => t.Replace("\"Settings\": {", "\"Settings\": null, \"Alt\": {")),
                 })
            yield return ("01 " + name, () =>
            {
                OwnConfig();
                var store = Store.Load();
                store.Settings.Mode = OperationMode.SilentDeny;
                store.Settings.Profiles = ["Arbeit", "Unterwegs"];
                store.Settings.Language = "fr";
                store.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App, Profile = "Unterwegs" });
                var off = store.Rules.First(r => r.Factory);
                off.Enabled = false;
                store.Save();
                var text = File.ReadAllText(ConfigFile);
                File.WriteAllText(ConfigFile, damage(text));
                Check(damage(text) != text, "die Datei ist wirklich beschädigt");
                var (loaded, _) = StartLikeApp();
                Check(loaded.Rules.Count(r => r.Factory) == store.Rules.Count(r => r.Factory) && loaded.Rules.Any(r => r.Id == off.Id && !r.Enabled),
                    "eine abgeschaltete Werksregel bleibt abgeschaltet");
                Check(loaded.Settings.Profiles.Contains("Unterwegs") && loaded.Rules.Any(r => r.Profile == "Unterwegs"), "das Profil einer Regel gibt es noch");
                Check(loaded.Rules.Where(r => r.Factory).Select(r => r.ScopeHash()).Distinct().Count() == loaded.Rules.Count(r => r.Factory), "keine Werksregel doppelt");
                Check(loaded.Settings.Mode == OperationMode.Alert && loaded.LoadProblem != null && Backups.Length == 1, "unbekannte Betriebsart: nachfragen, mit Meldung und Sicherung");
                if (name.StartsWith("eine", StringComparison.Ordinal))
                    Check(loaded.Settings is { FirstRunDone: true, Language: "fr", Profiles: ["Arbeit", "Unterwegs"] }, "die übrigen Einstellungen bleiben");
            });

        foreach (var (name, key) in new[] { ("nur die Profile unlesbar", "Profiles"), ("nur die Angabe zu den Werksregeln unlesbar", "FactoryRulesCreated") })
            yield return ("01 " + name, () =>
            {
                OwnConfig();
                var store = Store.Load();
                store.Settings.Profiles = ["Arbeit"];
                store.Rules.Add(new Rule { Action = RuleAction.Allow, Process = App, Profile = "Arbeit" });
                var off = store.Rules.First(r => r.Factory);
                off.Enabled = false;
                store.Save();
                var root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(ConfigFile))!;
                root["Settings"]![key] = 5;
                File.WriteAllText(ConfigFile, root.ToJsonString());
                var (loaded, _) = StartLikeApp();
                Check(loaded.Settings is { FirstRunDone: true, Profiles: ["Arbeit"] } && loaded.Rules.Any(r => r.Profile == "Arbeit"), "das Profil einer Regel gibt es noch");
                Check(loaded.Rules.Count(r => r.Factory) == store.Rules.Count(r => r.Factory) && loaded.Rules.Any(r => r.Id == off.Id && !r.Enabled),
                    "eine abgeschaltete Werksregel bleibt abgeschaltet");
                Check(loaded.LoadProblem != null && Backups.Length == 1, "mit Meldung und Sicherung");
            });

        yield return ("01 Werksregel unbrauchbar", () =>
        {
            var (own, _) = OwnConfig();
            // Die Namensauflösung mit einer Gegenstelle, die diese Fassung nicht kennt: Ohne diese Regel stünde das Netz still.
            var text = File.ReadAllText(ConfigFile);
            File.WriteAllText(ConfigFile, text.Replace("\"DnsServers\"", "\"DnsUndMehr\""));
            Check(File.ReadAllText(ConfigFile) != text, "die Datei ist wirklich beschädigt");
            var (loaded, _) = StartLikeApp();
            var factory = FactoryRules.Create(@"C:\Windows");
            Check(factory.All(f => loaded.Rules.Count(r => r.Factory && r.Enabled && r.SameScope(f)) == 1), "sie ist wieder da, jede Werksregel genau einmal");
            Check(loaded.Rules.Count == factory.Count + 1 && loaded.Rules.Any(r => r.Id == own.Id), "die eigene Regel auch");
        });

        yield return ("01 Werksregel ohne Programm", () =>
        {
            // „svchost.exe erlauben“ ohne Programm hieße „alles erlauben“; bearbeiten oder löschen lässt sich eine Werksregel nicht.
            var (own, _) = OwnConfig();
            var root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(ConfigFile))!;
            foreach (var r in root["Rules"]!.AsArray().Where(r => ((string?)r!["Process"])?.EndsWith("svchost.exe", StringComparison.Ordinal) == true)) r!["Process"] = null;
            File.WriteAllText(ConfigFile, root.ToJsonString());
            var (loaded, _) = StartLikeApp();
            var factory = FactoryRules.Create(@"C:\Windows");
            Check(factory.All(f => loaded.Rules.Count(r => r.Factory && r.Enabled && r.SameScope(f)) == 1) && loaded.Rules.Count(r => r.Factory) == factory.Count, "sie entsteht neu, jede genau einmal");
            Check(loaded.Rules.Any(r => r.Id == own.Id && r.Enabled) && loaded.LoadProblem != null && Backups.Length == 1, "die eigene Regel bleibt, mit Meldung und Sicherung");
        });

        yield return ("01 von Hand veränderte Angaben", () =>
        {
            OwnConfig();
            var store = Store.Load();
            Rule Of(string host, RuleAction action = RuleAction.Deny) => new() { Action = action, Process = App, Remote = RemoteKind.Hosts, Targets = [host] };
            Rule a = Of("a.example"), b = Of("b.example", RuleAction.Allow), c = Of("b.example");
            store.Rules.AddRange([a, b, c]);
            store.Blocklists.Add(new Blocklist { Name = "Werbung", Url = "https://liste.example/", Domains = ["ads.example"], Count = 1 });
            store.Save();
            store.SaveBlocklist(store.Blocklists[0]);
            var root = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(ConfigFile))!;
            System.Text.Json.Nodes.JsonArray Behind(Rule r) => new(r.Id.ToString());
            foreach (var r in root["Rules"]!.AsArray())
            {
                var id = (string)r!["Id"]!;
                if (id == a.Id.ToString()) r["YieldsTo"] = Behind(a); // hinter sich selbst
                if (id == b.Id.ToString()) r["YieldsTo"] = Behind(c); // hintereinander im Kreis
                if (id == c.Id.ToString()) r["YieldsTo"] = Behind(b);
            }
            root["Blocklists"]![0]!["Id"] = "a\0b";
            File.WriteAllText(ConfigFile, root.ToJsonString());
            var (loaded, _) = StartLikeApp();
            Check(new[] { a, c }.All(r => At(loaded, Conn(App, "192.0.2.10", r.Targets[0]), DateTime.Now) == RuleAction.Deny), "Regeln, die hinter sich selbst oder im Kreis zurücktreten, gelten trotzdem, jede für sich: „verbieten“ geht vor");
            Check(loaded.Blocklists.Single() is { Name: "Werbung", Count: 0, Updated: null }, "eine Blockliste mit unmöglicher Kennung wird neu geladen, statt den Start zu verhindern");
            Check(loaded.LoadProblem != null && Backups.Length == 1, "mit Meldung und Sicherung");
        });

        yield return ("01 Einstellung doppelt und eine Regel unlesbar", () =>
        {
            var (own, _) = OwnConfig();
            var text = File.ReadAllText(ConfigFile);
            File.WriteAllText(ConfigFile, text.Replace("\"DnsServers\"", "\"DnsUndMehr\"").Replace("\"FirstRunDone\": true", "\"FirstRunDone\": true, \"FirstRunDone\": true"));
            Check(File.ReadAllText(ConfigFile).Split("FirstRunDone").Length == 3, "die Datei ist wirklich beschädigt");
            var (loaded, _) = StartLikeApp();
            Check(loaded.Rules.Any(r => r.Id == own.Id && r.Enabled) && loaded.LoadProblem != null && Backups.Length == 1, "die eigene Regel bleibt, mit Meldung und Sicherung");
        });

        if (OperatingSystem.IsWindows())
            yield return ("01 Speichern gerade nicht möglich", () =>
            {
                OwnConfig();
                var store = Store.Load();
                var engine = new FirewallEngine(store, new FakeProcs(), "boot");
                var added = new Rule { Action = RuleAction.Deny, Process = @"C:\Apps\neu.exe" };
                using (new FileStream(ConfigFile, FileMode.Open, FileAccess.Read, FileShare.Read)) engine.Mutate(s => s.Rules.Add(added));
                Check(Store.Load().Rules.All(r => r.Id != added.Id), "solange die Datei offen ist, lässt sie sich nicht ersetzen");
                SaveHits(engine);
                Check(Store.Load().Rules.Any(r => r.Id == added.Id), "danach wird die Änderung nachgeholt, auch ohne eine weitere");
                var written = File.GetLastWriteTimeUtc(ConfigFile);
                Thread.Sleep(20);
                SaveHits(engine);
                Check(File.GetLastWriteTimeUtc(ConfigFile) == written, "nur einmal");
            });

        if (OperatingSystem.IsWindows())
            yield return ("01 Speichern bald nachgeholt", () =>
            {
                var bench = new Bench(OperationMode.Alert);
                bench.Store.Save();
                Rule Add(string name)
                {
                    var r = new Rule { Action = RuleAction.Deny, Process = $@"C:\Apps\{name}.exe" };
                    bench.Engine.Mutate(s => s.Rules.Add(r));
                    return r;
                }
                bool OnDisk(Rule r) => Store.Load().Rules.Any(x => x.Id == r.Id);
                Rule first;
                using (new FileStream(ConfigFile, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    first = Add("eins");
                    Retry(bench.Engine);
                }
                Retry(bench.Engine);
                Check(!OnDisk(first), "bleibt es dabei, nicht dauernd von neuem");
                bench.Now = bench.Now.AddSeconds(30);
                Retry(bench.Engine);
                Check(OnDisk(first), "nach einer halben Minute wieder");
                var other = Add("zwei");
                Check(OnDisk(first) && OnDisk(other), "danach wie immer sofort");
            });

        if (OperatingSystem.IsWindows())
            yield return ("01 zwei Änderungen zugleich, Datei gesperrt", () =>
            {
                // Der neuere Stand scheitert an der gesperrten Datei, der ältere kommt erst danach an die Reihe.
                var bench = new Bench(OperationMode.Alert);
                bench.Store.Save();
                bench.Store.Rules.Add(new Rule { Action = RuleAction.Deny, Process = @"C:\Apps\eins.exe" });
                var older = bench.Store.Snapshot();
                bench.Store.Rules.Add(new Rule { Action = RuleAction.Deny, Process = @"C:\Apps\zwei.exe" });
                var newer = bench.Store.Snapshot();
                using (new FileStream(ConfigFile, FileMode.Open, FileAccess.Read, FileShare.Read)) bench.Store.Write(newer);
                bench.Store.Write(older);
                Check(Store.Load().Rules.Count == 1, "in der Datei steht der ältere");
                bench.Now = bench.Now.AddSeconds(30);
                Retry(bench.Engine);
                Check(Store.Load().Rules.Count == 2, "der neuere wird nachgeholt");
            });

        if (OperatingSystem.IsWindows())
            yield return ("01 Sicherung scheitert", () =>
            {
                if (!OperatingSystem.IsWindows()) return;
                var content = """{"Settings":{"FirstRunDone":tr"""u8.ToArray();
                File.WriteAllBytes(ConfigFile, content);
                // Lesen geht, neue Dateien anlegen nicht.
                var dir = new DirectoryInfo(Paths.DataDir);
                var me = WindowsIdentity.GetCurrent().User!;
                void Allow(bool newFiles)
                {
                    var acl = new DirectorySecurity();
                    acl.SetAccessRuleProtection(true, false);
                    acl.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None, AccessControlType.Allow));
                    if (!newFiles) acl.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.CreateFiles, AccessControlType.Deny));
                    dir.SetAccessControl(acl);
                }
                Allow(false);
                Exception? error = null;
                try { Store.Load(); }
                catch (Exception e) { error = e; }
                finally { Allow(true); }
                Check(error is ConfigUnavailableException, "ohne Sicherung kein Start mit Werkseinstellungen");
                Check(Backups.Length == 0 && File.ReadAllBytes(ConfigFile).AsSpan().SequenceEqual(content), "das Original bleibt, wie es ist");
            });
    }
}
