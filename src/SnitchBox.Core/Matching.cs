using System.Text.RegularExpressions;

namespace SnitchBox.Core;

/// <summary>Ergebnis der Regelsuche; ohne Treffer entscheidet die Betriebsart. <paramref name="Name"/>: der Hostname, über den die Regel
/// bzw. Blockliste gegriffen hat – gesetzt, wenn das nicht der angezeigte Name der Verbindung (ihr erster) ist, sondern ein anderer Name
/// derselben Adresse (dann steht er in <see cref="Reason"/>, sonst sähe etwa „www.google.com – Verbieten zu Domain gstatic.com“ rätselhaft aus).
/// <paramref name="Alias"/>: die Blockliste griff über das Ziel eines DNS-Alias (CNAME), etwa ein Tracker hinter einer Subdomain der Seite.
/// <paramref name="Overridden"/>: eine Erlauben-Regel übergeht diese Blockliste. <paramref name="Protected"/>: die Blockliste sperrt Windows Update
/// bzw. den Virenschutz (deren Name). <paramref name="Until"/>: die früheste Frist unter allen passenden Regeln – bis dahin (ausschließlich)
/// lässt sich das Urteil merken, danach kann es anders ausfallen; null = keine Frist.</summary>
public readonly record struct Decision(RuleAction? Action, Rule? Rule, Blocklist? Blocklist, string? Name = null, bool Internet = false,
    string? Alias = null, Blocklist? Overridden = null, string? Protected = null, DateTime? Until = null)
{
    public string Reason => Internet ? Loc.T("Internet gesperrt", "Internet blocked") : (Rule != null ? Rule.Describe()
        : Blocklist != null ? Loc.T("Blockliste ", "Blocklist ") + Blocklist.Name
        : "") + (Alias != null && Blocklist != null ? Loc.F(" – über Alias {0}", " – via alias {0}", Alias)
        : Name != null && (Rule != null || Blocklist != null) ? Loc.F(" – gleiche Adresse wie {0}", " – same address as {0}", Name) : "")
        + (Overridden != null && Rule != null ? Loc.F(" – übergeht Blockliste {0}", " – overrides blocklist {0}", Overridden.Name) : "")
        + (Protected != null && Blocklist != null ? Loc.F(" – trifft {0}!", " – hits {0}!", Protected) : "");
}

/// <summary>Unveränderliche, vorbereitete Fassung aller Regeln; wird bei jeder Änderung neu gebaut.</summary>
public sealed class RuleSet
{
    private sealed class Compiled
    {
        public required Rule Rule;
        public required PortSet Ports;
        public AddressRange[] Ranges = [];
        public string[] Names = [];
        public bool NameOnly; // Prozess nur als Dateiname angegeben
        public Regex? Glob;   // Prozessangabe mit * (z. B. R:\Temp\*\setup.exe)
    }

    /// <summary>Prozessangabe mit „*“ als Muster: * steht für einen beliebigen Teil eines Ordner- oder Dateinamens
    /// (nie für „\“). Ohne * null.</summary>
    internal static Regex? ProcessGlob(string process) =>
        process.Contains('*')
            ? new Regex("^" + Regex.Escape(process).Replace(@"\*", @"[^\\/]*") + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)
            : null;

    /// <summary>Eine Blockliste mit ihrem Stand beim Bauen. Eine Aktualisierung ersetzt die Mengen der Liste, diese hier bleiben: Nur so lässt
    /// sich später sagen, was erst sie verbietet. <see cref="List"/> dient dem Namen und den Trefferzählern.</summary>
    private readonly record struct ListState(Blocklist List, HashSet<string> Domains, HashSet<string> Hosts)
    {
        public bool Contains(string host) => Blocklist.Contains(host, Domains, Hosts);
    }

    private readonly Compiled[] _rules;
    private readonly ListState[] _blocklists;
    private readonly IReadOnlySet<IpKey>? _dnsServers;

    /// <summary>Betriebsart „Internet sperren“: jede Gegenstelle außerhalb des lokalen Netzes ist verboten, vor allen Regeln.</summary>
    public bool BlockInternet { get; }

    private readonly AddressRange[] _localPrefixes;
    private readonly DateTime? _asOf;

    private RuleSet(Compiled[] rules, ListState[] lists, IReadOnlySet<IpKey>? dnsServers, bool blockInternet, AddressRange[] localPrefixes, DateTime? asOf = null)
    {
        _asOf = asOf;
        _rules = rules;
        _blocklists = lists;
        _dnsServers = dnsServers;
        BlockInternet = blockInternet;
        _localPrefixes = localPrefixes;
    }

    /// <summary>Ohne Regeln und ohne Sperre – als „vorher“, wenn der Filter gerade erst angeht (dann gilt alles jetzt Verbotene als neu).</summary>
    public static RuleSet Empty { get; } = new([], [], null, false, []);

    /// <summary>Dieselben Regeln, aber immer so ausgewertet, als wäre es <paramref name="time"/>: der Stand vor dem Ablauf einer befristeten
    /// Regel. Mit der wirklichen Uhrzeit hätte sie auch „vorher“ schon nicht mehr gegolten.</summary>
    public RuleSet AsOf(DateTime time) => new(_rules, _blocklists, _dnsServers, BlockInternet, _localPrefixes, time);

    /// <summary>Verbietet erst <paramref name="after"/> diese Verbindung, <paramref name="before"/> noch nicht? Solche bestehenden Verbindungen
    /// trennt der Filter nach einer Regeländerung; schon vorher verbotene (vor dem Start aufgebaut) bleiben unberührt.</summary>
    public static bool NewlyDenied(RuleSet before, RuleSet after, Connection conn, DateTime now, out Decision decision)
    {
        decision = after.Evaluate(conn, now);
        return decision.Action == RuleAction.Deny && before.Evaluate(conn, now).Action != RuleAction.Deny;
    }

    /// <summary>Ist die Gegenstelle durch „Internet sperren“ verboten? Lokal sind die privaten Bereiche (<see cref="AddressRange.LocalNet"/>)
    /// und die Netze der eigenen Adapter – etwa das globale IPv6-Präfix des Heimnetzes, über das NAS und Drucker erreichbar sind.</summary>
    public bool BlocksInternet(IpKey remote)
    {
        if (!BlockInternet || AddressRange.IsLocal(remote)) return false;
        foreach (var p in _localPrefixes) if (p.Contains(remote)) return false;
        return true;
    }

    /// <param name="dnsServers">Die DNS-Server des Systems für Regeln mit <see cref="RemoteKind.DnsServers"/>.
    /// null heißt „nie ermittelt“ (Tests, Demo) – dann passt jede Adresse; eine leere Menge heißt „keine“.</param>
    /// <param name="localPrefixes">Netze der eigenen Adapter (On-Link-Präfixe), die „Internet sperren“ als lokal behandelt.</param>
    public static RuleSet Build(Store store, string bootId, IReadOnlySet<IpKey>? dnsServers = null, IReadOnlyList<AddressRange>? localPrefixes = null)
    {
        var list = new List<Compiled>();
        // Jüngere Entscheidungen vor denen, die hinter sie zurücktreten: Evaluate geht die Regeln in dieser Reihenfolge durch.
        foreach (var r in RuleCleanup.ByPrecedence(store.Rules, out _))
        {
            if (!r.Enabled) continue;
            if (r.Profile != null && r.Profile != store.Settings.ActiveProfile) continue;
            if (r.Lifetime == LifetimeKind.UntilRestart && r.BootId != bootId) continue;
            if (!PortSet.TryParse(r.Ports, out var ports)) continue;
            // „chrome.exe“ passt auf jeden Ort, „System“ (Windows-Kern) dagegen nur genau so – nie auf C:\…\System.
            var nameOnly = r.Process.Length > 0 && r.Process.IndexOfAny(['\\', '/']) < 0
                           && !r.Process.Equals(Rule.KernelProcess, StringComparison.OrdinalIgnoreCase)
                           && !WindowsComponents.IsComponent(r.Process);
            var c = new Compiled { Rule = r, Ports = ports, NameOnly = nameOnly, Glob = ProcessGlob(r.Process) };
            if (r.Remote == RemoteKind.Addresses)
                c.Ranges = r.Targets.Select(t => AddressRange.TryParse(t, out var a) ? a : (AddressRange?)null).Where(a => a != null).Select(a => a!.Value).ToArray();
            else if (r.Remote is RemoteKind.Hosts or RemoteKind.Domains)
                c.Names = r.Targets.Select(t => t.Trim().TrimEnd('.').ToLowerInvariant()).Where(t => t.Length > 0).ToArray();
            list.Add(c);
        }
        var lists = store.Blocklists.Where(b => b.Enabled && (b.Domains.Count > 0 || b.Hosts.Count > 0)).Select(b => new ListState(b, b.Domains, b.Hosts));
        return new RuleSet(list.ToArray(), lists.ToArray(), dnsServers,
                           store.Settings.Mode == OperationMode.BlockInternet, localPrefixes?.ToArray() ?? []);
    }

    public static bool DomainMatches(string host, string domain) =>
        host.Length == domain.Length ? host == domain
        : host.Length > domain.Length && host[host.Length - domain.Length - 1] == '.' && host.EndsWith(domain, StringComparison.Ordinal);

    private bool Matches(Compiled c, Connection conn, string[] hosts, string remoteText, DateTime now)
    {
        var r = c.Rule;
        if (r.Direction != conn.Direction) return false;
        if (r.Lifetime == LifetimeKind.Timed && r.Expires is { } e && e <= now) return false;
        if (r.Lifetime == LifetimeKind.UntilQuit && r.QuitPid != conn.Pid) return false;
        if (r.Protocol != Proto.Any && r.Protocol != conn.Protocol) return false;
        if (!c.Ports.Contains(conn.Port)) return false;
        if (r.Service.Length > 0 && !r.Service.Equals(conn.Service, StringComparison.OrdinalIgnoreCase)) return false;
        if (r.Process.Length > 0)
        {
            var p = c.NameOnly ? Rule.NameOf(conn.ProcessPath) : conn.ProcessPath;
            if (WindowsComponents.IsComponent(r.Process))
            {
                // Windows Update bzw. Viren- & Bedrohungsschutz: jedes ihrer Programme an seinem geschützten Ort.
                if (WindowsComponents.Of(conn.ProcessPath) != r.Process) return false;
            }
            else if (c.Glob != null)
            {
                // Ein Muster passt nie auf einen unbekannten Prozess (sonst gälte „*“ auch für ihn).
                if (conn.ProcessPath.Length == 0 || !c.Glob.IsMatch(p)) return false;
            }
            else if (!p.Equals(r.Process, StringComparison.OrdinalIgnoreCase)) return false;
        }
        switch (r.Remote)
        {
            case RemoteKind.Any: return true;
            case RemoteKind.LocalNet: return AddressRange.IsLocal(conn.Remote);
            case RemoteKind.DnsServers: return _dnsServers == null || _dnsServers.Contains(conn.Remote);
            case RemoteKind.Addresses:
                foreach (var a in c.Ranges) if (a.Contains(conn.Remote)) return true;
                return false;
            case RemoteKind.Hosts:
                foreach (var n in c.Names)
                {
                    if (n == remoteText) return true;
                    foreach (var h in hosts) if (h == n) return true;
                }
                return false;
            case RemoteKind.Domains:
                foreach (var n in c.Names)
                    foreach (var h in hosts) if (DomainMatches(h, n)) return true;
                return false;
            default:
                return false;
        }
    }

    /// <summary>Wie genau eine Gegenstelle bestimmt ist (höher = genauer).</summary>
    public static int Specificity(RemoteKind k) => k switch
    {
        RemoteKind.Any => 0,
        RemoteKind.LocalNet => 1,
        RemoteKind.Addresses or RemoteKind.DnsServers => 2,
        RemoteKind.Domains => 3,
        RemoteKind.Hosts => 4,
        _ => 0,
    };

    /// <summary>Rangfolge wie im Original: hohe Priorität, dann der genauere Prozess, ein bestimmter Windows-Dienst (genauer als
    /// „svchost.exe“ allein), die genauere Gegenstelle, Port und Protokoll; bei Gleichstand gewinnt „Verbieten“. Ein Dienst zählt
    /// auch ohne Programmangabe als bestimmter Prozess (Dienste gibt es nur in svchost.exe) – sonst verlöre „DiagTrack verbieten“
    /// mit leerem Programm gegen die Werksregel „svchost.exe erlauben“. Ausnahme bei Adressen mit mehreren Namen: siehe <see cref="Suspended"/>.</summary>
    internal static int Score(Rule r, PortSet ports) =>
        (r.HighPriority ? 1 << 20 : 0) + (r.AnyProcess && r.Service.Length == 0 ? 0 : 1 << 16) + (r.Service.Length > 0 ? 1 << 12 : 0) + (Specificity(r.Remote) << 8)
        + (ports.Any ? 0 : 1 << 4) + (r.Protocol == Proto.Any ? 0 : 1 << 2) + (r.Action == RuleAction.Deny ? 1 : 0);

    /// <summary>Die oberen Stufen von <see cref="Score"/>: hohe Priorität, bestimmter Prozess, bestimmter Dienst – ohne Gegenstelle, Port,
    /// Protokoll und Gleichstandsregel.</summary>
    internal static int OwnerRank(Rule r) => (r.HighPriority ? 4 : 0) + (r.AnyProcess && r.Service.Length == 0 ? 0 : 2) + (r.Service.Length > 0 ? 1 : 0);

    /// <summary>Nennt die Regel ihre Gegenstelle über Namen (Hosts oder Domains)? Nur solche Regeln hängen davon ab, welcher Name einer
    /// Adresse gemeint ist.</summary>
    internal static bool NamesRemote(Rule r) => r.Remote is RemoteKind.Hosts or RemoteKind.Domains;

    /// <summary>Eine passende Regel und worüber sie greift. <paramref name="Names"/>: Bit i für hosts[i] (die ersten 31), 0 bei Regeln ohne
    /// Namen. <paramref name="ByAddress"/>: eine Host-Regel nennt (auch) die Adresse selbst – dann hängt sie an keinem Namen.</summary>
    private readonly record struct Match(Compiled C, int Names, bool ByAddress)
    {
        public Rule Rule => C.Rule;
        public int Score => RuleSet.Score(C.Rule, C.Ports);
    }

    private static Match MatchOf(Compiled c, string[] hosts, string remoteText)
    {
        if (!NamesRemote(c.Rule)) return new Match(c, 0, false);
        var mask = 0;
        var byAddress = false;
        foreach (var n in c.Names)
        {
            if (c.Rule.Remote == RemoteKind.Hosts && n == remoteText) byAddress = true;
            for (var i = 0; i < hosts.Length && i < 31; i++)
                if (c.Rule.Remote == RemoteKind.Hosts ? hosts[i] == n : DomainMatches(hosts[i], n)) mask |= 1 << i;
        }
        return new Match(c, mask, byAddress);
    }

    /// <summary>Eine Adresse mit mehreren Namen (CDNs: Google liefert www.google.com und www.gstatic.com über dieselben Adressen aus) –
    /// welcher Name gemeint ist, verrät der Verbindungsaufbau nicht. Ein Verbot, das nur über Namen greift, setzt dann aus, wenn ein anderer
    /// Name dieser Adresse ausdrücklich erlaubt ist: Eine passende Erlauben-Regel mindestens gleichen Rangs (<see cref="OwnerRank"/>) nennt
    /// ihn, und kein Verbot mit Vorrang nennt ihn ebenfalls. Sonst sperrte „gstatic.com verbieten“ auch das ausdrücklich erlaubte google.com.
    /// Allgemeine Erlauben-Regeln („jede Verbindung“) heben ein Namens-Verbot nicht auf (wie bei Blocklisten); hohe Priorität und genauere
    /// Prozess- bzw. Dienstangaben gehen weiter vor. Weil jeder Name für sich zählt, ist es gleich, ob mehrere Namen in einer Regel oder in
    /// mehreren stehen – darauf baut das Zusammenfassen gleichartiger Regeln (<see cref="RuleCleanup.Mergeable"/>).</summary>
    private static bool Suspended(Match deny, List<Match> matched)
    {
        if (deny.Names == 0 || deny.ByAddress) return false; // greift nicht über Namen (Adresse, jeder Server …): gilt für jeden Namen
        var rank = OwnerRank(deny.Rule);
        foreach (var allow in matched)
        {
            if (allow.Rule.Action != RuleAction.Allow || OwnerRank(allow.Rule) < rank) continue;
            var others = allow.Names & ~deny.Names;
            if (others == 0) continue;
            var score = allow.Score;
            foreach (var d in matched)
                if (d.Rule.Action == RuleAction.Deny && d.Names != 0 && d.Score > score) others &= ~d.Names;
            if (others != 0) return true;
        }
        return false;
    }

    public Decision Evaluate(Connection conn, DateTime now)
    {
        // „Internet sperren“ geht allem vor – auch Regeln mit hoher Priorität und „jede Verbindung erlauben“.
        if (BlocksInternet(conn.Remote)) return new Decision(RuleAction.Deny, null, null, Internet: true);
        var hosts = conn.Hostnames.Count == 0 ? [] : conn.Hostnames.Select(h => h.ToLowerInvariant()).ToArray();
        var remoteText = conn.Remote.ToString();
        DateTime? until = null;
        now = _asOf ?? now;
        var matched = new List<Match>();
        foreach (var c in _rules)
        {
            if (!Matches(c, conn, hosts, remoteText, now)) continue;
            if (c.Rule is { Lifetime: LifetimeKind.Timed, Expires: { } end } && (until == null || end < until)) until = end;
            matched.Add(MatchOf(c, hosts, remoteText));
        }
        // Eine Regel tritt zurück, wo eine eigene greift, mit der sich der Nutzer später anders entschieden hat. Sie zählt dann für nichts mehr,
        // auch nicht als Ausnahme von einer Blockliste. Tritt jene selbst zurück, hebt sie nichts auf.
        if (matched.Exists(m => m.Rule.YieldsTo != null))
        {
            var valid = new HashSet<Guid>();
            var all = matched;
            matched = [];
            foreach (var m in all)
            {
                if (m.Rule.YieldsTo?.Any(valid.Contains) == true) continue;
                valid.Add(m.Rule.Id);
                matched.Add(m);
            }
        }
        // Eine Blockliste sperrt, solange keine passende Erlauben-Regel ausdrücklich diese Gegenstelle nennt (Host, Domain,
        // Adresse) oder hohe Priorität hat. Allgemeine Erlauben-Regeln („jeder Server“, „lokales Netz“) überstimmen sie
        // nicht – sonst wäre jeder Browser, dem man „jede Verbindung“ erlaubt hat, von allen Blocklisten ausgenommen.
        var exempt = false;
        Match? found = null;
        var bestScore = -1;
        foreach (var m in matched)
        {
            // „DNS-Server“ zählt nur als bestimmte Gegenstelle, wenn die Server bekannt sind (sonst passt sie auf jede Adresse).
            if (m.Rule.Action == RuleAction.Allow && (m.Rule.HighPriority
                || (m.Rule.Remote is not (RemoteKind.Any or RemoteKind.LocalNet) && !(m.Rule.Remote == RemoteKind.DnsServers && _dnsServers == null))))
                exempt = true;
            if (hosts.Length > 1 && m.Rule.Action == RuleAction.Deny && Suspended(m, matched)) continue;
            var s = m.Score;
            if (s > bestScore) { found = m; bestScore = s; }
        }

        var lists = conn.Direction == Direction.Outgoing && found?.Rule.Action != RuleAction.Deny && hosts.Length > 0 && _blocklists.Length > 0;
        if (lists && !exempt && ListHit(hosts, conn.Aliases) is { } hit)
            return new Decision(RuleAction.Deny, null, hit.List, hit.Index > 0 ? hosts[hit.Index] : null, Alias: hit.Alias,
                Protected: ProtectedComponent(conn), Until: until);
        if (found is not { } best) return default;
        // Über einen anderen als den angezeigten (ersten) Namen gegriffen: diesen Namen nennen.
        var via = best.Names != 0 && !best.ByAddress && (best.Names & 1) == 0 ? hosts[System.Numerics.BitOperations.TrailingZeroCount(best.Names)] : null;
        // Eine Erlauben-Regel geht einer Blockliste vor: das im Grund nennen – sonst bleibt rätselhaft, warum ein gelisteter Tracker durchkommt.
        var overridden = lists && exempt && best.Rule.Action == RuleAction.Allow ? ListHit(hosts, conn.Aliases)?.List : null;
        return new Decision(best.Rule.Action, best.Rule, null, via, Overridden: overridden, Until: until);
    }

    /// <summary>Die erste Blockliste, auf der einer der Namen steht (Index in <paramref name="hosts"/>) oder – bei Tarnung über einen DNS-Alias –
    /// das Ziel eines Alias. Aliase zählen nur für Blocklisten, nicht für Regeln: Regeln nennen, was der Nutzer sieht.</summary>
    private (Blocklist List, int Index, string? Alias)? ListHit(string[] hosts, IReadOnlyList<string> aliases)
    {
        foreach (var b in _blocklists)
            for (var i = 0; i < hosts.Length; i++)
                if (b.Contains(hosts[i])) return (b.List, i, null);
        foreach (var b in _blocklists)
            foreach (var a in aliases)
                if (b.Contains(a)) return (b.List, 0, a);
        return null;
    }

    private static readonly HashSet<string> UpdateServices = new(StringComparer.OrdinalIgnoreCase) { "wuauserv", "BITS", "DoSvc", "UsoSvc", "WaaSMedicSvc" };

    /// <summary>Windows Update (Programme und Dienste), Zertifikatsdienst oder Virenschutz: sperrt eine Blockliste sie, bleibt Windows
    /// ohne Sicherheitsupdates bzw. neue Virensignaturen. Name für die Warnung, sonst null.</summary>
    public static string? ProtectedComponent(Connection c)
    {
        if (WindowsComponents.Of(c.ProcessPath) is { } component) return WindowsComponents.Title(component);
        if (c.Service.Length == 0) return null;
        if (UpdateServices.Contains(c.Service)) return WindowsComponents.Title(WindowsComponents.Update);
        if (c.Service.Equals("CryptSvc", StringComparison.OrdinalIgnoreCase)) return Loc.T("Zertifikatsprüfung von Windows", "Windows certificate checks");
        return null;
    }
}

/// <summary>Wofür eine Regel aus dem Warnfenster gelten soll.</summary>
public enum AlertScope { AnyConnection, Port, Host, HostAndPort, Domain, DomainAndPort }

/// <summary>Gültigkeitsdauer im Warnfenster, Reihenfolge und Werte wie im Original.</summary>
public enum AlertLifetime { Once, UntilQuit, UntilRestart, Minutes10, Hours2, Day1, Days7, Days30, Forever }

public static class AlertRules
{
    public static string Title(AlertLifetime l) => l switch
    {
        AlertLifetime.Once => Loc.T("Einmal", "Once"),
        AlertLifetime.UntilQuit => Loc.T("Bis zum Beenden", "Until Quit"),
        AlertLifetime.UntilRestart => Loc.T("Bis zum Neustart", "Until Restart"),
        AlertLifetime.Minutes10 => Loc.T("Für 10 Minuten", "For 10 Minutes"),
        AlertLifetime.Hours2 => Loc.T("Für 2 Stunden", "For 2 Hours"),
        AlertLifetime.Day1 => Loc.T("Für 1 Tag", "For 1 Day"),
        AlertLifetime.Days7 => Loc.T("Für 7 Tage", "For 7 Days"),
        AlertLifetime.Days30 => Loc.T("Für 30 Tage", "For 30 Days"),
        _ => Loc.T("Für immer", "Forever"),
    };

    private static readonly HashSet<string> SecondLevel = ["co", "com", "org", "net", "gov", "ac", "edu", "or", "ne"];

    /// <summary>Übergeordnete Domain eines Hostnamens (grobe Näherung an die Public-Suffix-Liste), z. B. cdn.example.co.uk → example.co.uk.</summary>
    public static string DomainOf(string host)
    {
        var parts = host.TrimEnd('.').ToLowerInvariant().Split('.');
        if (parts.Length <= 2) return string.Join('.', parts);
        var take = parts[^1].Length == 2 && SecondLevel.Contains(parts[^2]) ? 3 : 2;
        return string.Join('.', parts[^Math.Min(take, parts.Length)..]);
    }

    /// <summary>Lässt sich die Antwort als Regel merken? Nicht bei unbekanntem Prozess: eine Regel ohne Programm
    /// gälte für jedes Programm.</summary>
    public static bool CanRemember(Connection c) => c.ProcessPath.Length > 0;

    /// <summary>Temp-Ordner (vom Aufrufer gesetzt, unter Windows %TEMP%, %SystemRoot%\Temp …). Dazu zählt jedes …\AppData\Local\Temp\.</summary>
    public static IReadOnlyList<string> TempRoots { get; set; } = [];

    private const string UserTemp = @"\AppData\Local\Temp\";

    /// <summary>Der Temp-Ordner, in dem die Datei liegt (mit „\“ am Ende), sonst null.</summary>
    public static string? TempRootOf(string path)
    {
        foreach (var r in TempRoots)
        {
            if (r.Length == 0) continue;
            var root = r.EndsWith('\\') ? r : r + "\\";
            if (root.Count(ch => ch == '\\') < 2) continue; // nie ein ganzes Laufwerk (falsch gesetztes TEMP=C:\)
            if (path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return path[..root.Length];
        }
        var i = path.IndexOf(UserTemp, StringComparison.OrdinalIgnoreCase);
        return i > 0 ? path[..(i + UserTemp.Length)] : null;
    }

    // Ordnernamen, die sich mit jeder Version ändern: 2.1.325, v1.2, app-1.0.3 (Squirrel), GUIDs, Hash-Ordner (806e0a45e6f5).
    private static readonly Regex VersionDir = new(
        @"^(v?\d+(\.\d+){1,3}([-+][0-9A-Za-z.]+)?|app-\d+(\.\d+)+|\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?|(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{10,})$",
        RegexOptions.CultureInvariant);
    // Store-Pakete: Claude_5.11492.5.0_x64__pzs8sxrjxfjjc → Claude_*_x64__pzs8sxrjxfjjc (Name und Herausgeber bleiben).
    private static readonly Regex PackageDir = new(@"^([^_\\]+)_\d+(\.\d+){1,3}_(.+)$", RegexOptions.CultureInvariant);
    // Nur Versionsordner (ohne GUID- und Hash-Ordner), für VersionPattern.
    private static readonly Regex VersionOnlyDir = new(@"^(v?\d+(\.\d+){1,3}([-+][0-9A-Za-z.]+)?|app-\d+(\.\d+)+)$", RegexOptions.CultureInvariant);

    /// <summary>Für das Symbol eines Programms, dessen Datei es nicht mehr gibt (alte Version in Verlauf oder Regel): nur Versions- und
    /// Paketversions-Ordner werden zu „*“, damit sich die aktuelle Version findet. Anders als <see cref="ProcessPattern"/> bleiben der
    /// Temp-Unterordner und GUID- oder Hash-Ordner stehen – sonst stünde „C:\Windows\Temp\*\setup.exe“ für jedes beliebige
    /// Installationsprogramm, und ein gelöschtes Programm bekäme das Symbol eines fremden.</summary>
    public static string VersionPattern(string path)
    {
        if (path.Contains('*') || path.IndexOf('\\') < 0) return path;
        var parts = path.Split('\\');
        for (var i = 1; i < parts.Length - 1; i++)
        {
            if (parts[i].Length == 0) continue;
            if (VersionOnlyDir.IsMatch(parts[i])) parts[i] = "*";
            else if (PackageDir.Match(parts[i]) is { Success: true } m) parts[i] = m.Groups[1].Value + "_*_" + m.Groups[3].Value;
        }
        return string.Join('\\', parts);
    }

    /// <summary>Prozessangabe für eine Regel, die auch für die nächste Kopie oder Version des Programms gilt. Wechselnde Ordnernamen
    /// werden zu „*“: der erste Unterordner eines Temp-Ordners (Installer wie der von Visual Studio kopieren sich bei jedem Start in
    /// einen neuen Zufallsordner, R:\Temp\obkz3fue.blc\…\BackgroundDownload.exe), Versions-, GUID- und Hash-Ordner sowie die
    /// Versionsnummer in Store-Paketen. Mit dem vollen Pfad passte die Regel nach dem nächsten Start oder Update nicht mehr, und jedes
    /// Mal kämen neue Nachfragen und Regeln. Der Rest des Pfads und der Dateiname bleiben genau; wer einen passenden Ordner anlegen
    /// kann, hätte auch die Datei am alten Ort ersetzen können.</summary>
    public static string ProcessPattern(string path)
    {
        if (path.Contains('*') || path.IndexOf('\\') < 0) return path;
        var result = path;
        if (TempRootOf(path) is { } root)
        {
            var rest = path[root.Length..];
            var slash = rest.IndexOf('\\');
            if (slash > 0) result = root + "*" + rest[slash..];
        }
        var parts = result.Split('\\');
        for (var i = 1; i < parts.Length - 1; i++) // ohne Laufwerk und Dateinamen
        {
            if (parts[i].Length == 0 || parts[i] == "*") continue;
            if (VersionDir.IsMatch(parts[i])) parts[i] = "*";
            else if (PackageDir.Match(parts[i]) is { Success: true } m) parts[i] = m.Groups[1].Value + "_*_" + m.Groups[3].Value;
        }
        return string.Join('\\', parts);
    }

    /// <summary>Baut die Regel zur Antwort im Warnfenster; null bei „Einmal“ und bei unbekanntem Prozess
    /// (dann gilt die Antwort nur für diesen Versuch, siehe <see cref="CanRemember"/>).</summary>
    public static Rule? Create(Connection c, bool allow, AlertScope scope, AlertLifetime lifetime, string bootId, string? profile, DateTime now)
    {
        if (lifetime == AlertLifetime.Once || !CanRemember(c)) return null;
        var named = c.Hostnames.Count > 0;
        var r = new Rule
        {
            Action = allow ? RuleAction.Allow : RuleAction.Deny,
            Process = ProcessPattern(c.ProcessPath), Service = c.Service, Direction = c.Direction, Profile = profile, Created = now,
        };
        if (scope is AlertScope.Port or AlertScope.HostAndPort or AlertScope.DomainAndPort)
        {
            r.Ports = c.Port.ToString();
            r.Protocol = c.Protocol;
        }
        switch (scope)
        {
            case AlertScope.Host or AlertScope.HostAndPort:
                r.Remote = named ? RemoteKind.Hosts : RemoteKind.Addresses;
                r.Targets = [named ? c.Hostnames[0].ToLowerInvariant() : c.Remote.ToString()];
                break;
            case AlertScope.Domain or AlertScope.DomainAndPort when named:
                r.Remote = RemoteKind.Domains;
                r.Targets = [DomainOf(c.Hostnames[0])];
                break;
            case AlertScope.Domain or AlertScope.DomainAndPort:
                r.Remote = RemoteKind.Addresses;
                r.Targets = [c.Remote.ToString()];
                break;
        }
        switch (lifetime)
        {
            case AlertLifetime.UntilQuit: r.Lifetime = LifetimeKind.UntilQuit; r.QuitPid = c.Pid; break;
            case AlertLifetime.UntilRestart: r.Lifetime = LifetimeKind.UntilRestart; r.BootId = bootId; break;
            case AlertLifetime.Forever: break;
            default:
                r.Lifetime = LifetimeKind.Timed;
                r.Expires = now + lifetime switch
                {
                    AlertLifetime.Minutes10 => TimeSpan.FromMinutes(10),
                    AlertLifetime.Hours2 => TimeSpan.FromHours(2),
                    AlertLifetime.Day1 => TimeSpan.FromDays(1),
                    AlertLifetime.Days7 => TimeSpan.FromDays(7),
                    _ => TimeSpan.FromDays(30),
                };
                break;
        }
        return r;
    }
}
