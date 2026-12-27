// Befunde 10, 11 und 14: Netzwerkmonitor und Verlauf.
using System.Globalization;
using SnitchBox.Core;
using static TestPackets;

static partial class ReportTests
{
    private const string Old = @"C:\Apps\alt.exe", Mixed = @"C:\Apps\gemischt.exe";

    private static HistoryEntry Entry(string process, string host, string remote, DateTime seen, int count, params (DateOnly Day, long Down, long Up)[] days) => new()
    {
        ProcessPath = process, Host = host, Remote = remote, Port = 443, Protocol = Proto.Tcp, LastSeen = seen, LastActive = seen, Count = count, Allowed = true,
        Down = days.Sum(d => d.Down), Up = days.Sum(d => d.Up),
        Days = days.Select(d => new DayVolume { Day = d.Day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), Down = d.Down, Up = d.Up }).ToList(),
    };

    private static DailyEntry Day(DateOnly day, string path, long down, long up) =>
        new() { Day = day.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), Path = path, Down = down, Up = up };

    private static IEnumerable<(string, Action)> MonitorSections()
    {
        yield return ("10 zuletzt beobachtete Adresse", () =>
        {
            var b = new Bench(OperationMode.SilentAllow);
            b.Engine.Hosts.Add("cdn.example", [Ip("192.0.2.10"), Ip("192.0.2.11"), Ip("2001:db8::11")]);
            b.Tcp(50001, "192.0.2.10");
            b.Tcp(50002, "192.0.2.11");
            var row = b.Rows.Single();
            Check(row.Count == 2 && row.Remote == Ip("192.0.2.11") && row.Template.Remote == row.Remote, $"die gemeinsame Zeile zeigt die neue ({row.Remote})");
            ConnectionRecord Reloaded()
            {
                var log = new ConnectionLog();
                log.Restore(b.Engine.History.Export(), DateTime.MinValue, DateOnly.MinValue);
                return log.Snapshot().Single();
            }
            Check(Reloaded() is var r && r.Remote == Ip("192.0.2.11") && r.Template.Remote == r.Remote, "auch nach Sichern und Laden");
            b.Procs.Ports[(true, 50003)] = new ProcessInfo(100, App);
            b.Engine.Process(V6(6, "2001:db8::1", "2001:db8::11", TcpSyn(50003, 443, 1)), Out, out _);
            Check(b.Rows.Single() is { Count: 3 } v6 && v6.Remote == Ip("2001:db8::11") && Reloaded().Remote == v6.Remote, "ebenso beim Wechsel zu IPv6");
            b.Tcp(50004, "192.0.2.10");
            Check(b.Rows.Single().Remote == Ip("192.0.2.10") && Reloaded().Remote == Ip("192.0.2.10"), "und zurück zu IPv4");
        });

        yield return ("11 Verlauf ausschalten", () =>
        {
            var now = DateTime.Now;
            var today = DateOnly.FromDateTime(now);
            var b = new Bench(OperationMode.SilentAllow) { Now = now };
            var (log, daily) = (b.Engine.History, b.Engine.Daily);
            log.Restore([Entry(Old, "alt.example", "192.0.2.1", now.AddDays(-4), 5, (today.AddDays(-4), 4000, 400)),
                         Entry(Mixed, "192.0.2.2", "192.0.2.2", now.AddMinutes(-5), 7, (today.AddDays(-1), 100, 10), (today, 3000, 300)),
                         Entry(Mixed, "192.0.2.3", "192.0.2.3", now.AddMinutes(-5), 2, (today, 50, 5))], now.AddDays(-30), today.AddDays(-29));
            daily.Restore([Day(today.AddDays(-4), Old, 4000, 400), Day(today.AddDays(-1), Mixed, 100, 10), Day(today, Mixed, 3050, 305)], today.AddDays(-29));
            // Diese Sitzung: zwei Versuche zur zweiten Gegenstelle mit Verkehr, einer zur dritten ohne.
            b.Tcp(50001, "192.0.2.2", process: Mixed);
            b.Tcp(50002, "192.0.2.2", process: Mixed);
            b.Tcp(50003, "192.0.2.3", process: Mixed);
            log.AddVolumes([(new FlowId(Ip("192.0.2.2"), 50001, 443, Packet.Tcp), 70, 7)], 1);
            daily.Add(today, [(Mixed, 70, 7)]);
            Check(log.Snapshot().Count == 3 && log.Snapshot().Single(r => r.Host == "192.0.2.2") is { Count: 9, Down: 3170, Up: 317 }, "mit Verlauf: frühere Sitzungen und diese zusammen");

            Forget(b.Engine);
            var rows = log.Snapshot().ToDictionary(r => r.Host);
            Check(!rows.ContainsKey("alt.example"), "ausgeschaltet: Zeilen, die nur aus früheren Sitzungen stammen, sind weg");
            Check(rows.TryGetValue("192.0.2.2", out var mixed) && mixed is { Count: 2, Down: 70, Up: 7 }, $"gemischte Zeilen behalten nur diese Sitzung, auch vom selben Tag ({mixed?.Count}, {mixed?.Down})");
            Check(rows.TryGetValue("192.0.2.3", out var quiet) && quiet is { Count: 1, Down: 0, Up: 0 }, "auch ohne eigenen Verkehr");
            Check(daily.Totals(DateOnly.MinValue) is { Count: 1 } totals && totals.GetValueOrDefault(Mixed) == (70, 7), "Tagessummen ebenso");
            Check(daily.Series(null, today.AddDays(-4), today).Where(d => d.Day < today).All(d => d is { Down: 0, Up: 0 }), "frühere Tage sind leer");
            log.AddVolumes([(new FlowId(Ip("192.0.2.2"), 50001, 443, Packet.Tcp), 5, 1)], 1);
            Check(log.Snapshot().Single(r => r.Host == "192.0.2.2") is { Down: 75, Up: 8 }, "laufende Verbindungen zählen weiter");

            // Wieder einschalten und sichern: nur diese Sitzung kommt in die Datei.
            var saved = log.Export();
            Check(saved.Count == 2 && saved.All(e => e.LastSeen >= now.AddSeconds(-1)) && saved.Sum(e => e.Down) == 75 && saved.SelectMany(e => e.Days!).All(d => d.Day == Day(today, "", 0, 0).Day)
                  && daily.Export().Single() is { Down: 70 }, "wieder eingeschaltet: Verworfenes kehrt nicht zurück");
            Forget(b.Engine);
            Check(log.Snapshot().Count == 2 && log.Snapshot().Sum(r => r.Count) == 3, "noch einmal ausschalten nimmt nichts weiter weg");
        });

        yield return ("11 Verlauf leeren", () =>
        {
            var now = DateTime.Now;
            var today = DateOnly.FromDateTime(now);
            var b = new Bench(OperationMode.SilentAllow) { Now = now };
            var (log, daily) = (b.Engine.History, b.Engine.Daily);
            log.Restore([Entry(Mixed, "192.0.2.2", "192.0.2.2", now.AddMinutes(-5), 7, (today, 3000, 300))], now.AddDays(-30), today.AddDays(-29));
            daily.Restore([Day(today, Mixed, 3000, 300)], today.AddDays(-29));
            log.Clear();
            daily.Clear();
            Check(log.Snapshot().Count == 0 && daily.Export().Count == 0, "alles weg");
            b.Tcp(50001, "192.0.2.2", process: Mixed);
            log.AddVolumes([(new FlowId(Ip("192.0.2.2"), 50001, 443, Packet.Tcp), 70, 7)], 1);
            daily.Add(today, [(Mixed, 70, 7)]);
            Forget(b.Engine);
            Check(log.Snapshot().Single() is { Count: 1, Down: 70, Up: 7 } && daily.Totals(today).GetValueOrDefault(Mixed) == (70, 7), "danach Gezähltes bleibt beim Ausschalten vollständig");
        });

        yield return ("11 gekürzte Tage", () =>
        {
            var now = DateTime.Now;
            var today = DateOnly.FromDateTime(now);
            var b = new Bench(OperationMode.SilentAllow) { Now = now };
            var (log, daily) = (b.Engine.History, b.Engine.Daily);
            log.Restore([Entry(Mixed, "192.0.2.2", "192.0.2.2", now.AddMinutes(-5), 7, (today.AddDays(-9), 500, 50), (today, 3000, 300))], now.AddDays(-30), today.AddDays(-29));
            daily.Restore([Day(today.AddDays(-9), Mixed, 500, 50), Day(today, Mixed, 3000, 300)], today.AddDays(-29));
            b.Tcp(50001, "192.0.2.2", process: Mixed);
            log.Prune(HistoryFile.RowCutoff(7, now), HistoryFile.KeepFrom(7, now));
            daily.Prune(HistoryFile.KeepFrom(7, now));
            Check(log.Snapshot().Single() is { Down: 3000 }, "erst auf 7 Tage gekürzt");
            Forget(b.Engine);
            Check(log.Snapshot().Single() is { Count: 1, Down: 0, Up: 0 } && daily.Export().Count == 0, "dann ausgeschaltet: nichts bleibt übrig, nichts wird negativ");
        });

        yield return ("14 ein Versuch zählt einmal", () =>
        {
            var b = new Bench(OperationMode.Alert);
            b.Tcp(50001);
            Check(b.Rows.Single() is { Count: 1, Pending: true, Allowed: null }, "vor der Antwort 1, wartet");
            b.Tcp(50001); // dasselbe SYN noch einmal
            Check(b.Rows.Single().Count == 1, "ein wiederholtes SYN ist kein neuer Versuch");
            b.Engine.Resolve(b.Alert.Id, true, null);
            Check(b.Rows.Single() is { Count: 1, Pending: false, Allowed: true }, $"nach der Antwort weiterhin 1 ({b.Rows.Single().Count})");
        });

        yield return ("14 mehrere Versuche zu einer Nachfrage", () =>
        {
            var b = new Bench(OperationMode.Alert);
            for (ushort i = 0; i < 5; i++) b.Tcp((ushort)(50001 + i));
            Check(b.Engine.Alerts.Count == 1 && b.Rows.Single() is { Count: 5, Pending: true }, "fünf Versuche, eine Nachfrage");
            b.Engine.Resolve(b.Alert.Id, true, null);
            Check(b.Rows.Single() is { Count: 5, Pending: false, Allowed: true } && b.Engine.History.FlowCount == 5, $"nach der Antwort fünf ({b.Rows.Single().Count})");
            b.Engine.History.AddVolumes(Enumerable.Range(0, 5).Select(i => (new FlowId(Ip("198.51.100.7"), (ushort)(50001 + i), 443, Packet.Tcp), 10L, 1L)), 1);
            Check(b.Rows.Single() is { Down: 50, Up: 5 }, "die Bytes aller fünf gehören zur Zeile");
        });

        yield return ("14 volle Warteschlange", () =>
        {
            var b = new Bench(OperationMode.Alert);
            for (var i = 0; i < 100; i++) b.Tcp((ushort)(50000 + i), $"198.51.100.{i + 1}");
            Check(b.Engine.Alerts.Count == 100 && b.Rows.Count(r => r.Pending) == 100, "100 Nachfragen, 100 wartende Zeilen");
            Check(b.Tcp(51000, "203.0.113.1") == Verdict.Drop, "der 101. Versuch wird verworfen");
            var full = b.Rows.Single(r => r.Host == "203.0.113.1");
            Check(b.Engine.Alerts.Count == 100 && b.Rows.Count(r => r.Pending) == 100 && full is { Pending: false, Allowed: false, Count: 1 } && full.Reason.Length > 0,
                $"und wartet nicht: Die Zeile nennt den Grund („{full.Reason}“)");
            b.Now = b.Now.AddSeconds(1);
            b.Tcp(51000, "203.0.113.1");
            for (var i = 0; i < 50; i++) b.Udp(51001, "203.0.113.2");
            Check(b.Rows.Single(r => r.Host == "203.0.113.1").Count == 1 && b.Rows.Single(r => r.Host == "203.0.113.2").Count == 1,
                $"weitere Pakete derselben Verbindung sind keine neuen Versuche ({b.Rows.Single(r => r.Host == "203.0.113.1").Count}, {b.Rows.Single(r => r.Host == "203.0.113.2").Count})");
            b.Engine.Resolve(b.Engine.Alerts[0].Id, false, null);
            b.Now = b.Now.AddSeconds(10);
            Check(b.Tcp(51000, "203.0.113.1") == Verdict.Hold && b.Rows.Single(r => r.Host == "203.0.113.1").Pending, "ist wieder Platz, fragt ein späterer Versuch nach");
            b.Engine.Mutate(s => s.Settings.Mode = OperationMode.SilentDeny);
            Check(b.Engine.Alerts.Count == 0 && b.Rows.All(r => r is { Pending: false, Allowed: false }), $"stiller Modus: keine Nachfrage, keine wartende Zeile ({b.Rows.Count(r => r.Pending)})");
        });

        yield return ("14 zwei Namen einer Adresse", () =>
        {
            var b = new Bench(OperationMode.Alert);
            b.Tcp(50001);
            b.Engine.Hosts.Add("name.example", [Ip("198.51.100.7")]);
            b.Tcp(50002);
            Check(b.Engine.Alerts.Count == 1 && b.Rows.Count == 2 && b.Rows.All(r => r.Pending), "eine Nachfrage, zwei wartende Zeilen");
            b.Engine.Resolve(b.Alert.Id, true, null);
            Check(b.Rows.All(r => r is { Pending: false, Allowed: true, Count: 1 }), "die Antwort erreicht beide");
            b.Engine.History.AddVolumes([(new FlowId(Ip("198.51.100.7"), 50002, 443, Packet.Tcp), 9, 0)], 1);
            Check(b.Rows.Single(r => r.Host == "name.example").Down == 9, "Bytes landen bei der Zeile ihres Versuchs");
        });

        yield return ("14 zwei Adressen eines Namens", () =>
        {
            var b = new Bench(OperationMode.Alert);
            b.Engine.Hosts.Add("cdn.example", [Ip("192.0.2.10"), Ip("192.0.2.11")]);
            b.Tcp(50001, "192.0.2.10");
            b.Tcp(50002, "192.0.2.11");
            Check(b.Engine.Alerts.Count == 2 && b.Rows.Single() is { Count: 2, Pending: true }, "zwei Nachfragen, eine Zeile");
            b.Engine.Resolve(b.Engine.Alerts[0].Id, true, null);
            Check(b.Rows.Single() is { Count: 2, Pending: true, Allowed: null }, "solange die zweite offen ist, wartet die Zeile");
            b.Engine.Resolve(b.Alert.Id, false, null);
            Check(b.Rows.Single() is { Count: 2, Pending: false, Allowed: false } row && row.Remote == Ip("192.0.2.11"), "danach zeigt sie die letzte Antwort");
        });

        yield return ("14 Verlauf bei offener Nachfrage geleert", () =>
        {
            var b = new Bench(OperationMode.Alert);
            b.Tcp(50001);
            b.Tcp(50002);
            b.Engine.History.Clear();
            Check(b.Rows.Count == 0, "die Liste ist leer");
            b.Engine.Resolve(b.Alert.Id, true, null);
            Check(b.Rows.Single() is { Pending: false, Allowed: true, Count: 2 } && b.Engine.History.FlowCount == 2, "die Antwort legt die Zeile fertig wieder an");
        });
    }
}
