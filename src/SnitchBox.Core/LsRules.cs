using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace SnitchBox.Core;

/// <summary>Liest und schreibt das .lsrules-Format von Little Snitch (JSON) und gängige Blocklisten-Textformate.
/// Schlüssel laut REA-Befund am Original: name, description, rules[action, process, via, direction, priority, disabled,
/// ports, protocol, remote, remote-hosts, remote-domains, remote-addresses, notes], denied-remote-domains/-hosts/-addresses.</summary>
public static class LsRules
{
    public sealed class Document
    {
        public string Name = "";
        public string Description = "";
        public List<Rule> Rules = [];
        /// <summary>Gesperrte Domains einer Blockliste (jeweils samt Subdomains), kleingeschrieben.</summary>
        public HashSet<string> Denied = [];
        /// <summary>Gesperrte Hostnamen, nur genau so (hosts-Dateien, „denied-remote-hosts“), kleingeschrieben.</summary>
        public HashSet<string> DeniedHosts = [];
        /// <summary>Stand der Liste laut ihrem Kopf („Last modified“, „Updated“, „Date“, „Version“) – nicht der Zeitpunkt des Herunterladens.</summary>
        public DateTime? SourceDate;
        /// <summary>Alle Einträge (Domains und genaue Hosts).</summary>
        public int Count => Denied.Count + DeniedHosts.Count;
    }

    private static IEnumerable<string> Strings(JsonNode? n)
    {
        if (n is JsonArray a)
        {
            foreach (var x in a) if (x is JsonValue v && v.TryGetValue<string>(out var s)) yield return s;
        }
        else if (n is JsonValue v && v.TryGetValue<string>(out var s)) yield return s;
    }

    private static string Text(JsonNode? n) => n is JsonValue v ? (v.TryGetValue<string>(out var s) ? s : v.ToString()) : "";

    /// <summary>Erkennt .lsrules (JSON) oder eine Textliste (hosts-Format, eine Domain je Zeile, Adblock „||domain^“).</summary>
    public static Document Parse(string content)
    {
        var doc = new Document();
        var trimmed = content.AsSpan().TrimStart();
        if (trimmed.Length > 0 && trimmed[0] == '{')
        {
            var root = JsonNode.Parse(content, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip })
                       ?? throw new FormatException("JSON");
            doc.Name = Text(root["name"]);
            doc.Description = Text(root["description"]);
            // Wie im Original: Domains gelten samt Subdomains, Hosts nur genau so.
            foreach (var d in Strings(root["denied-remote-domains"])) AddDomain(doc.Denied, d);
            foreach (var d in Strings(root["denied-remote-hosts"])) AddDomain(doc.DeniedHosts, d);
            if (root["rules"] is JsonArray rules)
                foreach (var n in rules)
                    if (n is JsonObject o && ParseRule(o) is { } r) doc.Rules.Add(r);
            return doc;
        }
        foreach (var raw in content.Split('\n'))
        {
            var line = raw.Trim();
            // Kopfzeilen („# Last modified: …“, „! Updated: …“): daraus der Stand der Liste.
            if (doc.SourceDate == null && line.Length > 1 && line[0] is ('#' or '!') && HeaderDate(line.TrimStart('#', '!', ' ', '\t')) is { } date)
                doc.SourceDate = date;
            var hash = line.IndexOf('#');
            if (hash >= 0) line = line[..hash].Trim();
            if (line.Length == 0 || line[0] == '!' || line[0] == '[') continue;
            if (line.StartsWith("||", StringComparison.Ordinal))
            {
                var end = line.IndexOfAny(['^', '/', '$']);
                AddDomain(doc.Denied, end > 2 ? line[2..end] : line[2..]);
                continue;
            }
            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            // hosts-Format „0.0.0.0 name …“: genau diese Hostnamen (wie in einer hosts-Datei); steht eine Domain allein,
            // gilt sie samt Subdomains (Hagezi „wildcard“, Adblock-Listen ohne ||).
            if (parts.Length >= 2 && IpKey.TryParse(parts[0], out _))
                foreach (var name in parts.Skip(1)) AddDomain(doc.DeniedHosts, name);
            else AddDomain(doc.Denied, parts[0]);
        }
        return doc;
    }

    private static readonly string[] DateKeys = ["last modified", "last-modified", "last updated", "updated", "date", "version", "timeupdated"];

    /// <summary>Datum aus einer Kopfzeile wie „Last modified: 11 Dec 2026 22:17 UTC“, „Updated: 2022-05-16T13:25:00Z“,
    /// „Date: 13 December 2026 20:45:15 (UTC)“, „last updated: Sun, 13 Dec 2026 21:29:06 GMT“ oder „Version: 2026.1211.2217.48“.</summary>
    public static DateTime? HeaderDate(string header)
    {
        var colon = header.IndexOf(':');
        if (colon <= 0) return null;
        var key = header[..colon].Trim().ToLowerInvariant();
        if (Array.IndexOf(DateKeys, key) < 0) return null;
        var value = header[(colon + 1)..].Trim();
        DateTime? result = null;
        var iso = System.Text.RegularExpressions.Regex.Match(value, @"^(\d{4})-(\d{2})-(\d{2})");
        var version = System.Text.RegularExpressions.Regex.Match(value, @"^(\d{4})\.(\d{2})(\d{2})(\.|$)");
        var ci = CultureInfo.InvariantCulture;
        if (iso.Success || version.Success)
        {
            var m = iso.Success ? iso : version;
            if (DateTime.TryParseExact($"{m.Groups[1].Value}-{m.Groups[2].Value}-{m.Groups[3].Value}", "yyyy-MM-dd", ci,
                    DateTimeStyles.None, out var d)) result = d;
        }
        else if (key != "version")
        {
            var text = value.Replace("(UTC)", "").Replace("UTC", "").Replace("GMT", "").Trim().TrimEnd(',');
            if (DateTime.TryParse(text, ci, DateTimeStyles.AllowWhiteSpaces, out var d)) result = d.Date;
        }
        // Unsinnige Angaben (Versionsnummern wie „1.0“, Daten in der Zukunft) verwerfen.
        return result is { } r && r.Year >= 2000 && r <= DateTime.Today.AddDays(2) ? r : null;
    }

    private static void AddDomain(HashSet<string> set, string d)
    {
        d = d.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.Length < 4 || d.Length > 253 || d.IndexOf('.') < 0 || d is "0.0.0.0" or "localhost.localdomain") return;
        foreach (var ch in d)
            if (!(char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_')) return;
        if (IpKey.TryParse(d, out _)) return;
        set.Add(d);
    }

    /// <summary>Eigene Schlüssel für das, was das Format nicht kennt: Windows-Dienst (sonst würde aus „DiagTrack verbieten“ beim Wiedereinlesen
    /// „svchost.exe verbieten“), Profil, Frist und Regelpaket. Little Snitch und ältere Fassungen von SnitchBox überlesen sie – dort gilt so
    /// eine Regel ohne die Einschränkung; der Export weist darauf hin (<see cref="HasOwnLimits"/>).</summary>
    private const string ServiceKey = "snitchbox-service", ProfileKey = "snitchbox-profile", ExpiresKey = "snitchbox-expires", PresetKey = "snitchbox-preset";
    /// <summary>Tritt eine Regel hinter andere der Datei zurück (<see cref="Rule.YieldsTo"/>), nennt sie deren Kennungen.</summary>
    private const string IdKey = "snitchbox-id", YieldsKey = "snitchbox-yields";

    /// <summary>Lässt sich die Regel weitergeben? „Bis zum Beenden“ und „bis zum Neustart“ hängen an einem Prozess bzw. Windows-Start dieses
    /// Rechners; in einer Datei würden sie zu dauerhaften Regeln. Der Export lässt sie aus.</summary>
    public static bool Portable(Rule r) => r.Lifetime is LifetimeKind.Forever or LifetimeKind.Timed;

    /// <summary>Hat die Regel eine Einschränkung, die nur SnitchBox versteht (Dienst, Profil, Frist)?</summary>
    public static bool HasOwnLimits(Rule r) => r.Service.Length > 0 || r.Profile != null || r.Lifetime == LifetimeKind.Timed;

    /// <summary>Was „Exportieren“ nimmt: genau die Auswahl, auch eine einzelne Regel; ohne Auswahl alle eigenen.</summary>
    public static List<Rule> Choose(IReadOnlyCollection<Rule> selected, IEnumerable<Rule> all) => selected.Count > 0 ? [.. selected] : all.Where(r => !r.Factory).ToList();

    /// <summary>Ergebnis von <see cref="Adopt"/>: neu, schon vorhanden (nicht doppelt angelegt), abgelaufen (ausgelassen), neu angelegte Profile.</summary>
    public sealed record Adopted(int Added, int Known, int Expired, IReadOnlyList<string> Profiles);

    /// <summary>Regeln einer Datei in den Bestand übernehmen (unter der Sperre der Engine). Fehlende Profile entstehen dabei – sonst gälte eine
    /// solche Regel nie und ließe sich auch nicht einschalten. Eine eigene Regel und eine gleiche aus einem Regelpaket sind zweierlei: Mit dem
    /// Paket verschwindet nur dessen Regel.</summary>
    public static Adopted Adopt(Store store, IEnumerable<Rule> rules, string systemRoot, DateTime now)
    {
        var incoming = rules.ToList();
        var expired = incoming.RemoveAll(r => r.Lifetime == LifetimeKind.Timed && r.Expires <= now);
        // Nachschlagen statt jede mit jeder vergleichen: Solange das läuft, wartet jede neue Verbindung, und eine Datei kann Tausende Regeln haben.
        var index = new Dictionary<(int, RuleAction), List<Rule>>();
        void Note(Rule r)
        {
            var key = (r.ScopeHash(), r.Action);
            if (index.TryGetValue(key, out var same)) same.Add(r);
            else index[key] = [r];
        }
        Rule? Find(Rule like, RuleAction action, Predicate<Rule> fits) =>
            index.GetValueOrDefault((like.ScopeHash(), action))?.Find(have => fits(have) && have.SameScope(like));
        foreach (var r in store.Rules) Note(r);

        // Ein Paket gilt als Ganzes. Die Marke behält nur, was wirklich dazugehört, und nur, wenn das Paket danach vollständig ist – sonst stünde
        // sein Schalter auf „an“, obwohl das meiste fehlt. Alles andere wird zur eigenen Regel.
        foreach (var part in incoming.Where(r => r.Preset != null).GroupBy(r => r.Preset!).ToList())
        {
            var whole = WindowsPresets.Create(part.Key, systemRoot);
            var genuine = part.Where(r => whole.Any(p => p.Action == r.Action && p.SameScope(r))).ToHashSet();
            var complete = whole.All(p => genuine.Any(p.SameScope) || Find(p, p.Action, have => have.Preset == part.Key) != null);
            foreach (var r in part)
                if (!complete || !genuine.Contains(r)) r.Preset = null;
        }

        var known = 0;
        var added = new HashSet<Rule>();
        var counterparts = new Dictionary<Guid, Rule>(); // Kennung in der Datei → Regel im Bestand
        var yielding = new List<(Rule Rule, IReadOnlyList<Guid> To)>();
        var profiles = new List<string>();
        foreach (var r in incoming)
        {
            var have = r.Preset != null
                ? Find(r, r.Action, x => x.Preset == r.Preset) // ist das Paket schon da, bleibt es, wie es ist
                : Find(r, r.Action, x => x.Preset == null && RuleCleanup.SameEffect(x, r));
            counterparts.TryAdd(r.Id, have ?? r);
            if (r.YieldsTo is { } to) yielding.Add((have ?? r, to));
            if (have != null) { known++; continue; }
            (r.Id, r.YieldsTo) = (Guid.NewGuid(), null); // die Kennungen gelten nur in der Datei; im Bestand kann es sie schon geben
            if (r.Profile != null && !store.Settings.Profiles.Contains(r.Profile))
            {
                store.Settings.Profiles.Add(r.Profile);
                profiles.Add(r.Profile);
            }
            store.Rules.Add(r);
            Note(r);
            added.Add(r);
        }
        // Ausnahmen bleiben welche. Eine schon vorhandene Regel tritt nur hinter eine zurück, die erst jetzt dazukam, und eine eigene nur, wenn
        // jene vor ihr endet: Eine fremde Datei soll keine vorhandene Entscheidung auf Dauer aufheben.
        var places = new Dictionary<Guid, int>();
        for (var i = 0; i < store.Rules.Count && yielding.Count > 0; i++) places[store.Rules[i].Id] = i;
        foreach (var (r, to) in yielding)
        {
            if (r.Factory) continue;
            var fresh = added.Contains(r);
            var own = to.Select(id => counterparts.GetValueOrDefault(id)).OfType<Rule>()
                .Where(o => o is { Preset: null, Factory: false } && o.Action != r.Action && RuleCleanup.MayOverlap(o, r)
                            && (fresh || (added.Contains(o) && (r.Preset != null || !RuleCleanup.Outlives(o, r)))))
                .Select(o => o.Id);
            var at = places[r.Id];
            var all = own.Union(store.Rules[at].YieldsTo ?? []).ToList();
            if (all.Count == 0) continue;
            store.Rules[at] = store.Rules[at].Clone(); // Kopie statt Änderung: die alte Regel steckt noch im bisherigen Regelstand
            store.Rules[at].YieldsTo = all;
        }
        RuleCleanup.Untangle(store.Rules);
        return new Adopted(added.Count, known, expired, profiles);
    }

    private static Rule? ParseRule(JsonObject o)
    {
        var action = Text(o["action"]).ToLowerInvariant();
        if (action is not ("allow" or "deny")) return null; // „ask“ entspricht hier „keine Regel“
        var r = new Rule
        {
            Action = action == "allow" ? RuleAction.Allow : RuleAction.Deny,
            Direction = Text(o["direction"]).Equals("incoming", StringComparison.OrdinalIgnoreCase) ? Direction.Incoming : Direction.Outgoing,
            HighPriority = Text(o["priority"]).Equals("high", StringComparison.OrdinalIgnoreCase),
            Enabled = !(o["disabled"] is JsonValue dv && dv.TryGetValue<bool>(out var disabled) && disabled),
            Notes = Text(o["notes"]),
        };
        var process = Text(o["process"]);
        r.Process = process.Equals("any", StringComparison.OrdinalIgnoreCase) ? "" : process;
        r.Service = Text(o[ServiceKey]);
        r.Profile = Text(o[ProfileKey]) is { Length: > 0 } profile ? profile : null;
        r.Preset = Text(o[PresetKey]) is { Length: > 0 } preset ? preset : null;
        if (Guid.TryParse(Text(o[IdKey]), out var id)) r.Id = id;
        var yields = Strings(o[YieldsKey]).Select(x => Guid.TryParse(x, out var to) ? to : Guid.Empty).Where(x => x != Guid.Empty).ToList();
        if (yields.Count > 0) r.YieldsTo = yields;
        if (o[ExpiresKey] is { } until)
        {
            // Eine unlesbare Frist macht die Regel nicht dauerhaft: Sie kommt ausgeschaltet an.
            if (DateTimeOffset.TryParse(Text(until), CultureInfo.InvariantCulture, DateTimeStyles.None, out var end)) (r.Lifetime, r.Expires) = (LifetimeKind.Timed, end.LocalDateTime);
            else r.Enabled = false;
        }
        var ports = Text(o["ports"]);
        r.Ports = ports.Equals("any", StringComparison.OrdinalIgnoreCase) ? "" : ports;
        if (!PortSet.TryParse(r.Ports, out _)) return null;
        r.Protocol = Text(o["protocol"]).ToLowerInvariant() switch { "tcp" or "6" => Proto.Tcp, "udp" or "17" => Proto.Udp, _ => Proto.Any };

        var hosts = Strings(o["remote-hosts"]).ToList();
        var domains = Strings(o["remote-domains"]).ToList();
        var addresses = Strings(o["remote-addresses"]).ToList();
        var remote = Text(o["remote"]).ToLowerInvariant();
        if (hosts.Count > 0) { r.Remote = RemoteKind.Hosts; r.Targets = hosts; }
        else if (domains.Count > 0) { r.Remote = RemoteKind.Domains; r.Targets = domains; }
        else if (addresses.Count > 0)
        {
            r.Remote = RemoteKind.Addresses;
            r.Targets = addresses.SelectMany(a => a.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).ToList();
        }
        else if (remote is "local-net" or "multicast" or "broadcast" or "bonjour") r.Remote = RemoteKind.LocalNet;
        else if (remote == "dns-servers") r.Remote = RemoteKind.DnsServers;
        else if (remote is "" or "any") r.Remote = RemoteKind.Any;
        else return null; // z. B. „bpf“ gibt es unter Windows nicht
        return r;
    }

    /// <summary>Schreibt Regeln als .lsrules; nur, was sich weitergeben lässt (<see cref="Portable"/>).</summary>
    public static string Export(string name, IEnumerable<Rule> rules)
    {
        var arr = new JsonArray();
        var portable = rules.Where(Portable).ToList();
        var ids = portable.Select(r => r.Id).ToHashSet();
        var exceptions = portable.SelectMany(r => r.YieldsTo ?? []).ToHashSet();
        foreach (var r in portable)
        {
            var o = new JsonObject
            {
                ["action"] = r.Action == RuleAction.Allow ? "allow" : "deny",
                ["process"] = r.AnyProcess ? "any" : r.Process,
                ["direction"] = r.Direction == Direction.Incoming ? "incoming" : "outgoing",
                ["priority"] = r.HighPriority ? "high" : "regular",
            };
            if (r.Service.Length > 0) o[ServiceKey] = r.Service;
            if (r.Profile != null) o[ProfileKey] = r.Profile;
            if (r is { Lifetime: LifetimeKind.Timed, Expires: { } end }) o[ExpiresKey] = new DateTimeOffset(end).ToString("o", CultureInfo.InvariantCulture);
            if (r.Preset != null) o[PresetKey] = r.Preset;
            if (exceptions.Contains(r.Id)) o[IdKey] = r.Id.ToString();
            if (r.YieldsTo?.Where(ids.Contains).ToList() is { Count: > 0 } own) o[YieldsKey] = new JsonArray(own.Select(id => (JsonNode)id.ToString()).ToArray());
            if (!r.Enabled) o["disabled"] = true;
            if (PortSet.TryParse(r.Ports, out var ps) && !ps.Any) o["ports"] = r.Ports;
            if (r.Protocol != Proto.Any) o["protocol"] = r.Protocol == Proto.Tcp ? "tcp" : "udp";
            JsonArray List() => new(r.Targets.Select(t => (JsonNode)JsonValue.Create(t)!).ToArray());
            switch (r.Remote)
            {
                case RemoteKind.Any: o["remote"] = "any"; break;
                case RemoteKind.LocalNet: o["remote"] = "local-net"; break;
                case RemoteKind.DnsServers: o["remote"] = "dns-servers"; break;
                case RemoteKind.Hosts: o["remote-hosts"] = List(); break;
                case RemoteKind.Domains: o["remote-domains"] = List(); break;
                default: o["remote-addresses"] = string.Join(", ", r.Targets); break;
            }
            if (r.Notes.Length > 0) o["notes"] = r.Notes;
            arr.Add(o);
        }
        var root = new JsonObject { ["name"] = name, ["description"] = "SnitchBox", ["rules"] = arr };
        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    }

    /// <summary>Vorschläge für Blocklisten (frei verfügbare, gepflegte Listen).</summary>
    public static readonly (string Name, string Url)[] Presets =
    [
        ("Peter Lowe (Ads, Tracking)", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"),
        ("StevenBlack (Ads, Malware)", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
        ("Hagezi Light (Ads, Tracking)", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"),
        // Ersetzt WindowsSpyBlocker (seit 2022 nicht mehr gepflegt): Telemetrie von Windows und Office, täglich aktualisiert.
        ("Hagezi Microsoft Tracker (Windows, Office)", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt"),
    ];
}
