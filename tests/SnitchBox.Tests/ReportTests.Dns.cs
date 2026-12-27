// Befund 09: DNS-Aliase (CNAME) gelten nur, solange ein gemerkter Name sie hat.
using System.Net;
using SnitchBox.Core;
using static TestPackets;

static partial class ReportTests
{
    private static IEnumerable<(string, Action)> DnsSections()
    {
        yield return ("09 Alias je Name", () =>
        {
            var cache = new HostCache();
            var ip = Ip("192.0.2.10");
            var other = Ip("192.0.2.11");
            cache.Add("start.example", [ip, other], ["old.alias.example", "edge.alias.example"]);
            Check(cache.LookupAliases(ip).SequenceEqual(["old.alias.example", "edge.alias.example"]), "gemerkt, in der Reihenfolge der Antwort");
            cache.Add("start.example", [ip]);
            Check(cache.LookupAliases(ip).Count == 0 && cache.Lookup(ip).SequenceEqual(["start.example"]), "eine spätere Antwort ohne Alias entfernt ihn");
            Check(cache.LookupAliases(other).Count == 2, "eine Adresse, die sie nicht nennt, behält ihren Stand");
            cache.Add("start.example", [ip], ["new.alias.example"]);
            Check(cache.LookupAliases(ip).SequenceEqual(["new.alias.example"]), "ein neuer Alias ersetzt den alten");
        });

        yield return ("09 verdrängter Name", () =>
        {
            var cache = new HostCache();
            var ip = Ip("192.0.2.10");
            cache.Add("start.example", [ip], ["old.alias.example"]);
            for (var i = 1; i <= 5; i++) cache.Add($"name{i}.example", [ip]);
            Check(cache.Lookup(ip).Contains("start.example") && cache.LookupAliases(ip).SequenceEqual(["old.alias.example"]), "solange der Name noch steht, gilt sein Alias");
            cache.Add("name6.example", [ip]);
            Check(!cache.Lookup(ip).Contains("start.example") && cache.LookupAliases(ip).Count == 0, "verdrängen ihn sechs andere, geht der Alias mit");
            var set = RuleSet.Build(new Store { Blocklists = [new Blocklist { Name = "demo", Domains = ["alias.example"], Count = 1 }] }, "b");
            var c = new Connection { ProcessPath = App, Remote = ip, Port = 443, Protocol = Proto.Tcp, Hostnames = cache.Lookup(ip), Aliases = cache.LookupAliases(ip) };
            Check(set.Evaluate(c, DateTime.Now).Blocklist == null, "die Blockliste sperrt dann nicht mehr darüber");
        });

        yield return ("09 gemeinsamer Alias", () =>
        {
            var cache = new HostCache();
            var ip = Ip("2001:db8::10");
            cache.Add("a.example", [ip], ["shared.alias.example"]);
            cache.Add("b.example", [ip], ["shared.alias.example", "b.alias.example"]);
            Check(cache.LookupAliases(ip).SequenceEqual(["shared.alias.example", "b.alias.example"]), "steht nur einmal da");
            cache.Add("a.example", [ip]);
            Check(cache.LookupAliases(ip).SequenceEqual(["shared.alias.example", "b.alias.example"]), "bleibt, solange ihn ein anderer Name verwendet");
            cache.Add("b.example", [ip], ["b.alias.example"]);
            Check(cache.LookupAliases(ip).SequenceEqual(["b.alias.example"]), "und geht mit dem letzten");
        });

        yield return ("09 viele Aliase", () =>
        {
            var cache = new HostCache();
            var ip = Ip("192.0.2.10");
            for (var n = 0; n < 6; n++) cache.Add($"n{n}.example", [ip], Enumerable.Range(0, 4).Select(i => $"a{i}.n{n}.alias.example").ToList());
            Check(cache.LookupAliases(ip).Count == 24, $"die Aliase aller gemerkten Namen zählen ({cache.LookupAliases(ip).Count})");
        });

        yield return ("09 im Paketweg", () =>
        {
            var list = new Blocklist { Name = "Tracker", Domains = ["tracker.example"], Count = 1 };
            var b = new Bench(OperationMode.SilentAllow);
            b.Engine.Mutate(s => s.Blocklists.Add(list));
            b.Engine.SetDnsServers([Ip("192.168.1.1")]);
            void Answer(ushort port, params (ushort, byte[])[] records)
            {
                b.Engine.Process(V4(17, "192.168.1.10", "192.168.1.1", UdpSeg(port, 53, DnsQuery("metrics.shop.example"))), Out, out _);
                b.Engine.Process(V4(17, "192.168.1.1", "192.168.1.10", UdpSeg(53, port, DnsAnswer("metrics.shop.example", records))), In, out _);
            }
            Answer(60300, (5, Name("shop.tracker.example")), (1, [203, 0, 113, 50]));
            Check(b.Tcp(50600, "203.0.113.50") == Verdict.Reject, "mit Alias zum Tracker: gesperrt");
            Answer(60301, (1, [203, 0, 113, 50]));
            Check(b.Tcp(50601, "203.0.113.50") == Verdict.Pass, "nennt die nächste Antwort keinen Alias mehr: erlaubt");
        });
    }
}
