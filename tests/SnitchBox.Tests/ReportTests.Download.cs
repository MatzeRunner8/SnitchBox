// Weitere Verbesserungen V3 (Herunterladen begrenzen) und V4 (Listen aus älteren Versionen).
using System.Diagnostics;
using System.Text;
using SnitchBox.Core;

static partial class ReportTests
{
    /// <summary>Während der Prüfung gelten kleine Grenzen, danach wieder die echten.</summary>
    private static void WithLimits(int maxBytes, TimeSpan deadline, Action body)
    {
        var (bytes, time) = (BlocklistUpdater.MaxBytes, BlocklistUpdater.Deadline);
        (BlocklistUpdater.MaxBytes, BlocklistUpdater.Deadline) = (maxBytes, deadline);
        try { body(); }
        finally { (BlocklistUpdater.MaxBytes, BlocklistUpdater.Deadline) = (bytes, time); }
    }

    private static readonly TimeSpan Long = TimeSpan.FromSeconds(20);

    private static IEnumerable<(string, Action)> DownloadSections()
    {
        yield return ("V3 zu groß ohne Längenangabe", () => WithLimits(50_000, Long, () =>
        {
            // Rund 3 MB, langsam gesendet: Abgebrochen wird an der Grenze, nicht erst nach dem letzten Byte.
            using var server = new TestServer { SendLength = false, Chunk = 10_000, PauseMs = 20 };
            server.Text = string.Concat(Enumerable.Range(0, 200_000).Select(i => $"d{i}.example\n"));
            var (_, engine, list) = Subscribed(server.Url);
            var file = File.ReadAllBytes(ListFile(list));
            var clock = Stopwatch.StartNew();
            Check(Update(engine, list) is { } error && error.Contains("zu groß") && Untouched(engine, list, file), "wird abgelehnt, der bisherige Stand bleibt");
            Check(clock.ElapsedMilliseconds < 3000, $"ohne alles zu laden ({clock.ElapsedMilliseconds} ms)");
        }));

        yield return ("V3 zu groß laut Länge", () => WithLimits(50, Long, () =>
        {
            using var server = new TestServer { Text = string.Concat(Enumerable.Range(0, 20).Select(i => $"d{i}.example\n")) };
            var (_, engine, list) = Subscribed(server.Url);
            var file = File.ReadAllBytes(ListFile(list));
            Check(Update(engine, list) is { } error && error.Contains("zu groß") && Untouched(engine, list, file), "wird gleich abgelehnt");
        }));

        yield return ("V3 mehrbyteiger Text", () =>
        {
            var text = "# " + new string('ü', 400) + new string('漢', 400) + "\nads.example\n"; // 816 Zeichen, 2.016 Bytes
            using var server = new TestServer { Text = text, SendLength = false };
            var bytes = Encoding.UTF8.GetByteCount(text);
            foreach (var (limit, fits) in new[] { (bytes, true), (bytes - 1, false), (text.Length, false) })
                WithLimits(limit, Long, () =>
                {
                    var (_, engine, list) = Subscribed(server.Url);
                    Check(Update(engine, list) == null == fits && (list.Count == 1) == fits, $"die Grenze zählt Bytes, nicht Zeichen ({limit} von {bytes})");
                });
            // Zeichensatz: BOM, Angabe des Servers, sonst UTF-8; über die Grenzen der gelesenen Stücke hinweg.
            server.Body = [.. Encoding.UTF8.GetPreamble(), .. Encoding.UTF8.GetBytes("ads.example\nzwei.example\n")];
            server.Chunk = 3;
            var (_, second, other) = Subscribed(server.Url);
            Check(Update(second, other) == null && other.Domains.SetEquals(["ads.example", "zwei.example"]), "eine BOM gehört nicht zum ersten Eintrag");
            foreach (var (charset, encoding) in new[] { ("utf-16", Encoding.Unicode), ("\"UTF-8\"", Encoding.UTF8), ("gibt-es-nicht", Encoding.UTF8), ("utf-7", Encoding.UTF8) })
            {
                server.ContentType = "text/plain; charset=" + charset;
                server.Body = encoding.GetBytes("# für alle\nads.example\n");
                var (_, third, named) = Subscribed(server.Url);
                Check(Update(third, named) == null && named.Domains.SetEquals(["ads.example"]), $"Zeichensatz {charset}: {named.UpdateError ?? string.Join(", ", named.Domains)}");
            }
        });

        yield return ("V3 Server hört mittendrin auf", () => WithLimits(1_000_000, TimeSpan.FromMilliseconds(400), () =>
        {
            using var server = new TestServer { SendLength = false, Chunk = 12, PauseMs = 150 };
            server.Text = string.Concat(Enumerable.Range(0, 500).Select(i => $"d{i:000}.example\n")); // brauchte über eine Minute
            var (_, engine, list) = Subscribed(server.Url);
            var file = File.ReadAllBytes(ListFile(list));
            var clock = Stopwatch.StartNew();
            Check(Update(engine, list) is { } error && error.Contains("Zeitüberschreitung") && Untouched(engine, list, file), "die Frist gilt für das ganze Herunterladen, der bisherige Stand bleibt");
            Check(clock.ElapsedMilliseconds < 5000 && !list.IsUpdating, $"danach ist die Liste wieder frei ({clock.ElapsedMilliseconds} ms)");
        }));

        yield return ("V3 Abbruch", () =>
        {
            using var server = new TestServer { SendLength = false, Chunk = 12, PauseMs = 150 };
            server.Text = string.Concat(Enumerable.Range(0, 500).Select(i => $"d{i:000}.example\n"));
            using var stop = new CancellationTokenSource(200);
            Exception? error = null;
            try { BlocklistUpdater.DownloadAsync(server.Url, stop.Token).GetAwaiter().GetResult(); }
            catch (Exception e) { error = e; }
            Check(error is OperationCanceledException, "ein Abbruch meldet sich als Abbruch, nicht als Zeitüberschreitung (" + error?.GetType().Name + ")");
        });

        yield return ("V4 Listen aus Build 50", () =>
        {
            using var server = new TestServer { Text = "0.0.0.0 host.example\n" };
            // So stand es damals in config.json und den Listendateien: kein „Format“, Hosts und Domains gemeinsam.
            Directory.CreateDirectory(Path.Combine(Paths.DataDir, "blocklists"));
            File.WriteAllText(ConfigFile, $$"""
                { "Settings": { "Mode": "SilentAllow" }, "Rules": [], "Blocklists": [
                  { "Id": "abo", "Name": "Abo", "Url": "{{server.Url}}", "Enabled": true, "Updated": "{{DateTime.Now.AddHours(-1):s}}", "Count": 1 },
                  { "Id": "datei", "Name": "Datei", "Url": "", "Enabled": true, "Updated": "2026-05-01T10:00:00", "Count": 1 },
                  { "Id": "aus", "Name": "Aus", "Url": "{{server.Url}}", "Enabled": false, "Count": 1 } ] }
                """);
            foreach (var id in new[] { "abo", "datei", "aus" }) File.WriteAllText(Path.Combine(Paths.DataDir, "blocklists", id + ".txt"), "host.example\n");
            var store = Store.Load();
            var engine = new FirewallEngine(store, new FakeProcs(), "boot");
            var (sub, local, off) = (store.Blocklists[0], store.Blocklists[1], store.Blocklists[2]);
            Check(Blocked(engine, "host.example") && Blocked(engine, "sub.host.example"), "gelten weiter wie bisher, samt Subdomains");
            Check(sub.OldFormat && local.OldFormat && sub.Due(DateTime.Now) && !local.Due(DateTime.Now) && !off.Due(DateTime.Now), "sind als alt erkannt; nur das eingeschaltete Abonnement ist fällig, obwohl erst eine Stunde alt");
            engine.Mutate(_ => local.Enabled = false);
            Check(Update(engine, sub) == null && !sub.OldFormat && !sub.Due(DateTime.Now) && Blocked(engine, "host.example") && !Blocked(engine, "sub.host.example"), "nach der Aktualisierung sperrt der Eintrag aus der hosts-Datei nur den Host");
            var again = Store.Load();
            Check(again.Blocklists[0] is { OldFormat: false, Hosts.Count: 1, Domains.Count: 0 } && again.Blocklists[1].OldFormat, "das bleibt nach einem Neustart so, die importierte Liste gilt weiter als alt");
        });

        yield return ("V4 Fälligkeit", () =>
        {
            var now = new DateTime(2026, 12, 27, 12, 0, 0);
            Blocklist List(DateTime? updated, int format = 1, int count = 5) => new() { Url = "https://lists.example/a.txt", Updated = updated, Format = format, Count = count };
            Check(List(null).Due(now) && List(now.AddHours(-25)).Due(now) && !List(now.AddHours(-23)).Due(now), "nie geladen oder über einen Tag alt");
            Check(List(now.AddDays(300)).Due(now) && !List(now.AddMinutes(5)).Due(now), "auch wenn die Uhr beim letzten Mal weit vorging");
            Check(!List(now, format: 0, count: 0).Due(now) && List(now, format: 0).Due(now), "eine leere Liste ist nicht „alt“");
        });
    }
}
