using System.Text.Json;
using System.Text.Json.Serialization;

namespace SnitchBox.Core;

public enum RuleAction { Allow, Deny }
public enum Direction { Outgoing, Incoming }
public enum Proto { Any, Tcp, Udp }
/// <summary>Gegenstelle einer Regel. Die Rangfolge (wie genau eine Regel ist) legt <see cref="RuleSet.Specificity"/> fest;
/// neue Werte kommen hinten dazu, weil die Regelbearbeitung die Reihenfolge als Listenposition nutzt.</summary>
public enum RemoteKind { Any, LocalNet, Addresses, Domains, Hosts, DnsServers }
public enum LifetimeKind { Forever, UntilQuit, UntilRestart, Timed }
/// <summary>Betriebsart wie im Original: Warnfenster zeigen oder still erlauben/verbieten.</summary>
/// <summary>Betriebsart. <see cref="BlockInternet"/>: jede Verbindung ins Internet verboten – auch wenn eine Regel sie erlaubt –, das lokale
/// Netz bleibt nutzbar (dort gelten die Regeln, ohne Regel wird erlaubt, ohne Nachfrage).</summary>
public enum OperationMode { Alert, SilentAllow, SilentDeny, BlockInternet }

public sealed class Rule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public bool Enabled { get; set; } = true;
    public RuleAction Action { get; set; }
    /// <summary>Voller Pfad der .exe, nur ein Dateiname („chrome.exe“) oder leer für jeden Prozess.</summary>
    public string Process { get; set; } = "";
    /// <summary>Nur für diesen Windows-Dienst (Kurzname wie „DiagTrack“, bei svchost.exe); leer = für jeden.</summary>
    public string Service { get; set; } = "";
    public Direction Direction { get; set; }
    public RemoteKind Remote { get; set; }
    /// <summary>Hostnamen, Domains oder Adressbereiche, je nach <see cref="Remote"/>.</summary>
    public List<string> Targets { get; set; } = [];
    /// <summary>Bei eingehenden Verbindungen der lokale Port.</summary>
    public string Ports { get; set; } = "";
    public Proto Protocol { get; set; }
    public bool HighPriority { get; set; }
    public LifetimeKind Lifetime { get; set; }
    public DateTime? Expires { get; set; }
    public int QuitPid { get; set; }
    public string? BootId { get; set; }
    /// <summary>Nur in diesem Profil wirksam; null = in allen.</summary>
    public string? Profile { get; set; }
    public string Notes { get; set; } = "";
    public DateTime Created { get; set; } = DateTime.Now;
    /// <summary>Werksregel: lässt sich abschalten, aber nicht löschen.</summary>
    public bool Factory { get; set; }
    /// <summary>Gehört zu einem Regelpaket (<see cref="WindowsPresets"/>, etwa „Windows-Telemetrie sperren“); null = eigene Regel.</summary>
    public string? Preset { get; set; }
    /// <summary>Kennungen eigener Regeln, mit denen sich der Nutzer später für dieselben Verbindungen anders entschieden hat
    /// (<see cref="RuleCleanup.Place"/>); null = keine. Wo eine davon gilt, tritt diese zurück – und gilt wieder, sobald jene abläuft,
    /// abgeschaltet oder gelöscht ist oder selbst hinter eine jüngere zurücktritt. Das betrifft Regeln eines Pakets und eigene, denen eine nur befristete entgegensteht.</summary>
    public IReadOnlyList<Guid>? YieldsTo { get; set; }

    /// <summary>Prozessangabe für den Windows-Kern (PID 4). Wird nur genau so verglichen, nie als Dateiname –
    /// sonst gälte eine Regel für „System“ auch für jede Datei C:\…\System.</summary>
    public const string KernelProcess = "System";

    /// <summary>Unabhängige Kopie mit derselben Kennung (zum Bearbeiten).</summary>
    public Rule Clone()
    {
        var r = (Rule)MemberwiseClone();
        r.Targets = [.. Targets];
        return r;
    }

    /// <summary>Gilt für genau dieselben Verbindungen (Prozess, Richtung, Gegenstelle, Ports, Protokoll, Profil)?
    /// Aktion, Priorität, Dauer und Notizen zählen nicht: eine solche Regel ist ein Doppel oder ein Widerspruch.</summary>
    public bool SameScope(Rule o) =>
        Process.Equals(o.Process, StringComparison.OrdinalIgnoreCase) && Service.Equals(o.Service, StringComparison.OrdinalIgnoreCase)
        && Direction == o.Direction && Remote == o.Remote
        && Protocol == o.Protocol && Profile == o.Profile
        && (PortSet.TryParse(Ports, out var a) && PortSet.TryParse(o.Ports, out var b) ? a.SameAs(b) : Ports.Trim() == o.Ports.Trim())
        && Targets.Select(t => t.Trim().TrimEnd('.').ToLowerInvariant()).ToHashSet().SetEquals(o.Targets.Select(t => t.Trim().TrimEnd('.').ToLowerInvariant()));

    /// <summary>Gleich bei Regeln, die nach <see cref="SameScope"/> für dieselben Verbindungen gelten – zum Nachschlagen in langen Listen.</summary>
    public int ScopeHash()
    {
        var targets = 0;
        foreach (var t in Targets.Select(t => t.Trim().TrimEnd('.').ToLowerInvariant()).Distinct()) targets = unchecked(targets + t.GetHashCode());
        var ports = PortSet.TryParse(Ports, out var p) ? p.GetHashCode() : Ports.Trim().GetHashCode();
        return HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(Process), StringComparer.OrdinalIgnoreCase.GetHashCode(Service),
            Direction, Remote, Protocol, Profile, ports, targets);
    }

    [JsonIgnore] public bool AnyProcess => Process.Length == 0;
    /// <summary>Anzeigename: bei Windows Update und dem Viren- &amp; Bedrohungsschutz deren Name vorn, damit solche Regeln sofort
    /// erkennbar sind („Windows Update · SIHClient.exe“); bekannte Apps mit ihrem Namen und ihrer Rolle („Google Updater“,
    /// „ChatGPT · codex.exe“, siehe <see cref="KnownApps"/>).</summary>
    [JsonIgnore]
    public string ProcessName => Service.Length > 0 ? Loc.F("Windows-Dienst: {0}", "Windows service: {0}", ServiceTitle(Service) ?? Service)
        : AnyProcess ? Loc.T("Jeder Prozess", "Any Process")
        : WindowsComponents.IsComponent(Process) ? WindowsComponents.Title(Process)
        : WindowsComponents.Of(Process) is { } c ? WindowsComponents.Title(c) + " · " + NameOf(Process)
        : KnownApps.Of(Process) is { } app ? app.Label(Process)
        : WindowsProcesses.Of(Process) is { } win ? win.Label
        : NameOf(Process);

    /// <summary>Anzeigename eines Windows-Dienstes (unter Windows vom Dienst-Manager, z. B. „Benutzererfahrung und Telemetrie im
    /// verbundenen Modus“ für DiagTrack); null = unbekannt.</summary>
    public static Func<string, string?> ServiceTitle { get; set; } = _ => null;

    public static string NameOf(string path)
    {
        var i = path.LastIndexOfAny(['\\', '/']);
        return i >= 0 ? path[(i + 1)..] : path;
    }

    public string Describe()
    {
        var verb = Action == RuleAction.Allow
            ? (Direction == Direction.Outgoing ? Loc.T("Erlaube ausgehende Verbindungen", "Allow outgoing connections") : Loc.T("Erlaube eingehende Verbindungen", "Allow incoming connections"))
            : (Direction == Direction.Outgoing ? Loc.T("Verbiete ausgehende Verbindungen", "Deny outgoing connections") : Loc.T("Verbiete eingehende Verbindungen", "Deny incoming connections"));
        var outgoing = Direction == Direction.Outgoing;
        var list = string.Join(", ", Targets);
        var target = Remote switch
        {
            RemoteKind.Any => outgoing ? Loc.T("zu jedem Server", "to any server") : Loc.T("von jedem Rechner", "from any computer"),
            RemoteKind.LocalNet => outgoing ? Loc.T("ins lokale Netzwerk", "to the local network") : Loc.T("aus dem lokalen Netzwerk", "from the local network"),
            RemoteKind.DnsServers => outgoing ? Loc.T("zu den DNS-Servern des Systems", "to the system’s DNS servers") : Loc.T("von den DNS-Servern des Systems", "from the system’s DNS servers"),
            RemoteKind.Domains => outgoing ? Loc.F("zu Domain {0}", "to domain {0}", list) : Loc.F("von Domain {0}", "from domain {0}", list),
            _ => outgoing ? Loc.F("zu {0}", "to {0}", list) : Loc.F("von {0}", "from {0}", list),
        };
        var port = PortSet.TryParse(Ports, out var ps) && !ps.Any ? Loc.F(", Port {0}", ", port {0}", Ports) : "";
        var proto = Protocol == Proto.Any ? "" : $" ({Protocol.ToString().ToUpperInvariant()})";
        return $"{verb} {target}{port}{proto}";
    }

    public string DescribeLifetime() => Lifetime switch
    {
        LifetimeKind.UntilQuit => Loc.T("Bis zum Beenden", "Until Quit"),
        LifetimeKind.UntilRestart => Loc.T("Bis zum Neustart", "Until Restart"),
        LifetimeKind.Timed when Expires is { } e => Loc.F("Bis {0}", "Until {0}", e.ToString("g")),
        _ => Loc.T("Für immer", "Forever"),
    };
}

/// <summary>Ein Verbindungsversuch, wie ihn die Regeln sehen.</summary>
public sealed class Connection
{
    public string ProcessPath { get; init; } = "";
    /// <summary>Windows-Dienst bei svchost.exe (eindeutig bestimmt), sonst leer.</summary>
    public string Service { get; init; } = "";
    public int Pid { get; init; }
    public Direction Direction { get; init; }
    public Proto Protocol { get; init; }
    public IpKey Remote { get; init; }
    /// <summary>Entfernter Port (ausgehend) oder lokaler Port (eingehend).</summary>
    public ushort Port { get; init; }
    /// <summary>Namen aus beobachteten DNS-Antworten, der neueste zuerst; leer, wenn unbekannt.</summary>
    public IReadOnlyList<string> Hostnames { get; init; } = [];
    /// <summary>Ziele von DNS-Aliasen (CNAME) zu diesen Namen – nur für Blocklisten (Tracker hinter einer Subdomain der Seite).</summary>
    public IReadOnlyList<string> Aliases { get; init; } = [];

    public string ProcessName => ProcessPath.Length == 0 ? Loc.T("Unbekannter Prozess", "Unknown Process") : Rule.NameOf(ProcessPath);
    public string Host => Hostnames.Count > 0 ? Hostnames[0] : Remote.ToString();
}

public sealed class Settings
{
    public OperationMode Mode { get; set; } = OperationMode.Alert;
    public bool FilterEnabled { get; set; } = true;
    public bool MonitorIncoming { get; set; } = true;
    public string? ActiveProfile { get; set; }
    public List<string> Profiles { get; set; } = [];
    /// <summary>Profil je Netzwerk: beim Verbinden mit einem dieser Netzwerke schaltet SnitchBox das Profil um
    /// (Reihenfolge = Vorrang, falls mehrere zugleich verbunden sind; eine geänderte Zuordnung behält ihre Stelle).</summary>
    public List<NetworkProfile> NetworkProfiles { get; set; } = [];
    /// <summary>In Netzwerken ohne Zuordnung auf <see cref="UnknownNetworkProfile"/> umschalten (sonst das Profil lassen).</summary>
    public bool SwitchOnUnknownNetwork { get; set; }
    /// <summary>Profil für Netzwerke ohne Zuordnung; null = „Kein Profil“.</summary>
    public string? UnknownNetworkProfile { get; set; }
    /// <summary>Kennungen der Netze, die beim letzten Netzwerkwechsel den Ausschlag gaben (<see cref="NetworkProfiles.Observe"/>):
    /// Nach einem Neustart von SnitchBox im selben Netz bleibt ein von Hand gewähltes Profil so erhalten.</summary>
    public List<string> NetworkPlace { get => _networkPlace; set => _networkPlace = value ?? []; }
    private List<string> _networkPlace = [];
    /// <summary>Netze, die danach nur dazukamen (VPN, zweiter Adapter) – sie lösen keinen Wechsel aus.</summary>
    public List<string> NetworkExtras { get => _networkExtras; set => _networkExtras = value ?? []; }
    private List<string> _networkExtras = [];
    public bool BlocklistAutoUpdate { get; set; } = true;
    /// <summary>Regelliste und Programmliste des Netzwerkmonitors nach Art gruppieren (KI, Browser, Windows …); fehlt der Eintrag in
    /// einer älteren config.json, gilt eingeschaltet.</summary>
    public bool GroupLists { get; set; } = true;
    /// <summary>Verlauf des Netzwerkmonitors (Verbindungen und Datenmengen je Tag) so viele Tage aufheben – auch über Neustarts; 0 = nur
    /// seit dem Start, nichts speichern.</summary>
    public int HistoryDays { get => _historyDays; set => _historyDays = Math.Clamp(value, 0, 3650); }
    private int _historyDays = 30;
    /// <summary>Netzwerkmonitor: Weltkarte statt der Verbindungsliste zeigen.</summary>
    public bool MonitorMap { get; set; }
    /// <summary>Netzwerkmonitor: oben die Datenmenge je Tag statt der Rate der letzten Minuten.</summary>
    public bool MonitorDays { get; set; }
    /// <summary>Routenverfolgung: Namen der Router über DNS abfragen (wie tracert).</summary>
    public bool TraceResolveNames { get; set; } = true;
    /// <summary>Routenverfolgung: Weltkarte zeigen (nur auf Wunsch; braucht die Ländertabelle von DB-IP).</summary>
    public bool TraceShowMap { get; set; }
    /// <summary>Oberflächensprache (zweibuchstabiger Code); null = wie Windows.</summary>
    public string? Language { get; set; }
    /// <summary>Lage und Größe des Hauptfensters beim letzten Schließen (Bildschirmpunkte wie GetWindowPlacement); null = noch nie
    /// geschlossen – dann startet es passend zum Bildschirm.</summary>
    public WindowBounds? MainWindow { get; set; }
    /// <summary>Build, in dem zuletzt vor einem unsicheren Autostart-Ziel gewarnt wurde (einmal je Build).</summary>
    public int AutostartWarnedBuild { get; set; }
    public bool FactoryRulesCreated { get; set; }
    /// <summary>Stand der Werksregeln; ältere Stände werden beim Start angepasst (siehe <see cref="FactoryRules.Ensure"/>).</summary>
    public int FactoryRulesVersion { get; set; }
    public bool FirstRunDone { get; set; }
}

/// <summary>Normale Lage eines Fensters (auch wenn es maximiert war) und ob es maximiert war.</summary>
public sealed record WindowBounds
{
    public int Left { get; set; }
    public int Top { get; set; }
    public int Right { get; set; }
    public int Bottom { get; set; }
    public bool Maximized { get; set; }
}

public sealed class Blocklist
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public DateTime? Updated { get; set; }
    /// <summary>Stand der Liste laut ihrem eigenen Kopf (null = unbekannt). Ist er alt, wird die Liste nicht mehr gepflegt.</summary>
    public DateTime? SourceDate { get; set; }
    public int Count { get; set; }
    /// <summary>So viele Regeln stehen zusätzlich im abonnierten Dokument; ein Abonnement übernimmt nur die Einträge.</summary>
    public int SkippedRules { get; set; }
    /// <summary>Gesperrte Verbindungsversuche (neue Verbindungen, nicht Pakete) und der letzte davon.</summary>
    public long Hits { get; set; }
    public DateTime? LastHit { get; set; }
    /// <summary>Zuletzt hat die Liste Windows Update oder den Virenschutz gesperrt: was (null = nie), wohin und wann.</summary>
    public string? SystemHit { get; set; }
    public string? SystemHitHost { get; set; }
    public DateTime? SystemHitTime { get; set; }
    /// <summary>Stand der Listendatei: 0 = aus Build 50 oder älter (Hosts und Domains gemeinsam, jeder Eintrag sperrt auch Subdomains –
    /// welcher Art er war, lässt sich nicht mehr feststellen), <see cref="CurrentFormat"/> = getrennt.</summary>
    public int Format { get; set; }
    public const int CurrentFormat = 1;
    /// <summary>Genaue Hosts stehen noch unter den Domains und sperren zu viel. Das behebt nur neuer Inhalt: aktualisieren oder neu importieren.</summary>
    [JsonIgnore] public bool OldFormat => Format < CurrentFormat && Count > 0;
    /// <summary>Kleingeschriebene Domains; ein Eintrag sperrt auch alle Subdomains. Die Menge wird bei einer Aktualisierung ersetzt, nie
    /// geändert: Ein schon gebauter <see cref="RuleSet"/> behält so den Stand, mit dem er entstand.</summary>
    [JsonIgnore] public HashSet<string> Domains { get; set; } = [];
    /// <summary>Kleingeschriebene Hostnamen, die nur genau so gesperrt sind (aus hosts-Dateien); ebenfalls nur als Ganzes ersetzt.</summary>
    [JsonIgnore] public HashSet<string> Hosts { get; set; } = [];

    /// <summary>Fehler der letzten Aktualisierung in dieser Sitzung (null = keiner); die Einträge davor gelten weiter.</summary>
    [JsonIgnore] public string? UpdateError { get; set; }
    /// <summary>Belegt, solange die Liste aktualisiert wird.</summary>
    internal readonly SemaphoreSlim Updating = new(1, 1);
    [JsonIgnore] public bool IsUpdating => Updating.CurrentCount == 0;

    /// <summary>Die Einträge eines Dokuments als neuen Stand übernehmen (unter der Sperre der Engine, wenn die Liste schon gilt).</summary>
    public void Take(LsRules.Document doc)
    {
        Domains = doc.Denied;
        Hosts = doc.DeniedHosts;
        Count = doc.Count;
        SourceDate = doc.SourceDate;
        Updated = DateTime.Now;
        Format = CurrentFormat;
    }

    /// <summary>Fällig für die tägliche Aktualisierung: noch nie, vor über einem Tag oder im alten Format geladen (auch wenn die Uhr einmal
    /// falsch ging und das Datum in der Zukunft liegt).</summary>
    public bool Due(DateTime now) => Enabled && Url.Length > 0 && (Updated is not { } last || (now - last).Duration() > TimeSpan.FromDays(1) || OldFormat);

    /// <summary>Älter als ein Jahr: die Liste wird vermutlich nicht mehr gepflegt.</summary>
    public bool Outdated(DateTime now) => SourceDate is { } d && d < now.AddYears(-1);

    /// <summary>Steht der Hostname (kleingeschrieben) auf der Liste – genau oder über eine seiner Domains (ohne die TLD allein)?</summary>
    public bool Contains(string host) => Contains(host, Domains, Hosts);

    internal static bool Contains(string host, HashSet<string> domains, HashSet<string> hosts)
    {
        if (hosts.Contains(host)) return true;
        var s = host;
        while (true)
        {
            if (domains.Contains(s)) return true;
            var dot = s.IndexOf('.');
            if (dot < 0) return false;
            s = s[(dot + 1)..];
            if (s.IndexOf('.') < 0) return false;
        }
    }

    /// <summary>In der Listendatei trennt diese Zeile die Domains von den genauen Hosts. Ältere Fassungen lesen sie als (nie passende)
    /// Domain und die Hosts danach als Domains – so wie sie es immer getan haben.</summary>
    public const string HostsMarker = "#exact-hosts";
}

/// <summary>Die Konfiguration ist da, lässt sich aber gerade nicht lesen (ein anderes Programm hält sie offen) oder nicht sichern. SnitchBox
/// startet dann nicht mit Werkseinstellungen: Das nächste Speichern überschriebe sonst die eigenen Regeln.</summary>
public sealed class ConfigUnavailableException(string message, Exception inner) : Exception(message, inner);

/// <summary>Alles, was gespeichert wird: Einstellungen, Regeln, Blocklisten (Einträge je Liste in eigener Datei).</summary>
public sealed class Store
{
    public Settings Settings { get; set; } = new();
    public List<Rule> Rules { get; set; } = [];
    public List<Blocklist> Blocklists { get; set; } = [];

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static string ConfigPath => Path.Combine(Paths.DataDir, "config.json");
    private static string ListPath(string id) => Path.Combine(Paths.DataDir, "blocklists", id + ".txt");

    // Schreiben geschieht nacheinander; ein älterer Stand überschreibt nie einen neueren.
    private readonly object _fileGate = new();
    private long _nextVersion, _writtenVersion;

    // Nach einer Beschädigung: Sicherung der alten Datei und ob nur ein Teil fehlt (sonst gelten Werkseinstellungen).
    private string? _damagedCopy;
    private bool _partlyDamaged;
    // Einzelne Einstellungen waren unlesbar (Salvage) und haben jetzt ihren Werkswert.
    private bool _settingsLost;
    /// <summary>Regeln oder die Angaben zu den Werksregeln gingen verloren: <see cref="FactoryRules.Ensure"/> ergänzt fehlende Werksregeln.</summary>
    [JsonIgnore] public bool RulesLost { get; private set; }

    /// <summary>Hinweis für den Nutzer, wenn die Konfiguration beschädigt war, samt Ort der Sicherung; null = alles in Ordnung.</summary>
    [JsonIgnore]
    public string? LoadProblem => _damagedCopy == null ? null
        : (_partlyDamaged
              ? Loc.T("Die Konfiguration von SnitchBox war teilweise beschädigt. Der brauchbare Teil ist übernommen, fehlende Angaben haben ihre Werkseinstellung. Bitte prüfe deine Regeln.",
                      "The SnitchBox configuration was partly damaged. The usable part was kept; missing values have their factory setting. Please check your rules.")
              : Loc.T("Die Konfiguration von SnitchBox war beschädigt. SnitchBox startet mit Werkseinstellungen; eigene Regeln und Blocklisten fehlen.",
                      "The SnitchBox configuration was damaged. SnitchBox starts with factory settings; your own rules and blocklists are missing."))
          + "\n\n" + Loc.F("Sicherung der alten Datei:\n{0}", "Backup of the old file:\n{0}", _damagedCopy);

    /// <summary>So oft wird eine gesperrte Datei gelesen, mit so viel Pause dazwischen (zusammen rund drei Sekunden).</summary>
    internal const int ReadAttempts = 10;
    internal static TimeSpan ReadPause { get; set; } = TimeSpan.FromMilliseconds(300);

    /// <summary>Liest eine Datei; ist sie gesperrt, noch einige Male. null = es gibt sie nicht. Bleibt sie gesperrt: die Ausnahme.</summary>
    private static T? ReadRetrying<T>(string path, Func<string, T> read, int attempts = ReadAttempts) where T : class
    {
        for (var attempt = 1; ; attempt++)
        {
            try { return read(path); }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return null; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException && attempt < attempts) { Thread.Sleep(ReadPause); }
        }
    }

    /// <summary>Lädt die Konfiguration. Unterschieden wird: Es gibt keine (erster Start) – sie ist gerade nicht lesbar
    /// (<see cref="ConfigUnavailableException"/>, nichts wird ersetzt) – ihr Inhalt ist unbrauchbar oder lückenhaft: Dann entsteht zuerst eine
    /// Sicherung, danach gelten Werkseinstellungen bzw. der brauchbare Rest, und <see cref="LoadProblem"/> sagt es.</summary>
    public static Store Load()
    {
        byte[]? raw;
        try { raw = ReadRetrying(ConfigPath, File.ReadAllBytes); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Write("Konfiguration gerade nicht lesbar: " + e.Message);
            throw new ConfigUnavailableException(Loc.F("Die Konfiguration von SnitchBox lässt sich gerade nicht lesen:\n{0}\n\n{1}",
                "The SnitchBox configuration cannot be read right now:\n{0}\n\n{1}", ConfigPath, e.Message), e);
        }
        var s = new Store();
        if (raw != null)
        {
            using var reader = new StreamReader(new MemoryStream(raw), System.Text.Encoding.UTF8); // erkennt eine BOM, wie File.ReadAllText
            var text = reader.ReadToEnd();
            List<string> repaired = [];
            var usable = true;
            try { s = JsonSerializer.Deserialize<Store>(text, Json) ?? throw new JsonException("leer"); }
            catch (Exception e) when (IsBadContent(e))
            {
                Log.Write("Konfiguration unbrauchbar: " + e.Message);
                if (Salvage(text) is { } rest) (s, repaired) = (rest, ["einzelne Teile unlesbar"]);
                else (s, usable) = (new Store(), false);
            }
            repaired.AddRange(s.Repair());
            if (!usable || repaired.Count > 0)
            {
                Log.Write(usable ? "Konfiguration lückenhaft, ergänzt: " + string.Join(", ", repaired) : "Start mit Werkseinstellungen");
                s._partlyDamaged = usable;
                s._damagedCopy = BackupDamaged(raw);
            }
        }
        // Bis alle Listen gelesen sind, wird nicht gefiltert: Auf gesperrte Dateien nur einmal warten, nicht für jede von neuem.
        var attempts = ReadAttempts;
        foreach (var b in s.Blocklists)
            if (!ReadEntries(b, attempts)) attempts = 1;
        return s;
    }

    private static bool IsBadContent(Exception e) =>
        e is JsonException or NotSupportedException or InvalidOperationException or ArgumentException or FormatException;

    /// <summary>Der brauchbare Rest, wenn sich die Datei als Ganzes nicht einlesen lässt (etwa eine Regel mit einem Wert, den erst eine neuere
    /// Fassung kennt): jeder Teil für sich, Unlesbares fällt weg. null, wenn der Text gar kein JSON ist.</summary>
    private static Store? Salvage(string text)
    {
        static T? Part<T>(System.Text.Json.Nodes.JsonNode? node) where T : class
        {
            try { return node?.Deserialize<T>(Json); }
            catch (Exception e) when (IsBadContent(e)) { return null; }
        }
        // Unlesbare Einträge bleiben null; Repair wirft sie hinaus und zählt sie.
        static List<T> Items<T>(System.Text.Json.Nodes.JsonNode? node) where T : class
        {
            if (node is not System.Text.Json.Nodes.JsonArray all) return null!;
            var result = new List<T>();
            foreach (var item in all) result.Add(Part<T>(item)!);
            return result;
        }
        // Jede Einstellung für sich: Wegen einer unbekannten Betriebsart gehen sonst auch Profile und Sprache verloren.
        static Settings? SettingsOf(System.Text.Json.Nodes.JsonNode? node, out bool lost)
        {
            lost = false;
            if (node is not System.Text.Json.Nodes.JsonObject all) return null;
            try
            {
                foreach (var name in all.Select(p => p.Key).ToList())
                    if (Part<Settings>(new System.Text.Json.Nodes.JsonObject { [name] = all[name]?.DeepClone() }) == null) lost |= all.Remove(name);
                return Part<Settings>(all);
            }
            catch (Exception e) when (IsBadContent(e)) { return null; } // etwa eine Angabe doppelt: Regeln und Listen bleiben trotzdem
        }
        try
        {
            if (System.Text.Json.Nodes.JsonNode.Parse(text) is not System.Text.Json.Nodes.JsonObject root) return null;
            return new Store
            {
                Settings = SettingsOf(root[nameof(Settings)], out var lost)!, _settingsLost = lost,
                Rules = Items<Rule>(root[nameof(Rules)]), Blocklists = Items<Blocklist>(root[nameof(Blocklists)]),
            };
        }
        catch (Exception e) when (IsBadContent(e)) { return null; }
    }

    /// <summary>Beschädigte Konfiguration beiseitelegen (genau die gelesenen Bytes), mit Zeitstempel und nie über eine frühere Sicherung.
    /// Gelingt das nicht, startet SnitchBox nicht – sonst ginge beim nächsten Speichern die einzige Fassung verloren.</summary>
    private static string BackupDamaged(byte[] raw)
    {
        var name = $"{ConfigPath}.defekt-{DateTime.Now:yyyyMMdd-HHmmss}";
        var copy = name;
        for (var i = 1; File.Exists(copy); i++) copy = $"{name}-{i}";
        try
        {
            using (var f = new FileStream(copy, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                f.Write(raw);
                f.Flush(flushToDisk: true);
            }
            Log.Write("Sicherung der beschädigten Konfiguration: " + copy);
            return copy;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Write("Sicherung der beschädigten Konfiguration fehlgeschlagen: " + e.Message);
            try { File.Delete(copy); } catch { } // keine halbe Sicherung liegen lassen
            throw new ConfigUnavailableException(Loc.F("Die Konfiguration von SnitchBox ist beschädigt und lässt sich nicht sichern:\n{0}\n\n{1}",
                "The SnitchBox configuration is damaged and cannot be backed up:\n{0}\n\n{1}", ConfigPath, e.Message), e);
        }
    }

    /// <summary>Fehlende Teile (null in der Datei) ergänzen, damit später nichts daran scheitert. Eine Regel ohne brauchbare Angaben wird
    /// abgeschaltet, nie weiter gefasst: Fehlt das Programm, gälte sie sonst für jedes. Liefert, was ergänzt wurde.</summary>
    private List<string> Repair()
    {
        var done = new List<string>();
        if (_settingsLost) done.Add("einzelne Einstellungen");
        if (Settings == null) { Settings = new Settings(); done.Add("Settings"); }
        if (Rules == null) { Rules = []; done.Add("Rules"); }
        if (Blocklists == null) { Blocklists = []; done.Add("Blocklists"); }
        if (Rules.RemoveAll(r => r == null) is > 0 and var rules) done.Add($"{rules} Regeln verworfen");
        if (Blocklists.RemoveAll(b => b == null) is > 0 and var lists) done.Add($"{lists} Blocklisten verworfen");
        static bool Damaged(Rule r) =>
            r.Process == null || r.Service == null || r.Targets == null || r.Targets.Any(t => t == null) || r.Ports == null
            || !Enum.IsDefined(r.Action) || !Enum.IsDefined(r.Direction) || !Enum.IsDefined(r.Remote) || !Enum.IsDefined(r.Protocol) || !Enum.IsDefined(r.Lifetime)
            || (r.Lifetime == LifetimeKind.Timed && r.Expires == null);
        // Eine Werksregel lässt sich weder bearbeiten noch löschen; eine beschädigte entsteht neu.
        if (Rules.RemoveAll(r => r.Factory && Damaged(r)) is > 0 and var factory) done.Add($"{factory} Werksregeln verworfen");
        // Ohne Werksregeln stünde Windows still (Namensauflösung, Updates). Sie lassen sich nicht löschen, fehlen also nur nach einem Schaden;
        // die noch vorhandenen behalten ihren Zustand, auch wenn der Nutzer sie abgeschaltet hat.
        RulesLost = done.Count > 0;
        if (RulesLost) Settings.FactoryRulesCreated = Rules.Any(r => r.Factory);
        foreach (var r in Rules)
        {
            r.Notes ??= "";
            if (!Damaged(r)) continue;
            r.Process ??= "";
            r.Service ??= "";
            r.Targets = r.Targets?.Where(t => t != null).ToList() ?? [];
            r.Ports ??= "";
            if (!Enum.IsDefined(r.Action)) r.Action = RuleAction.Deny;
            if (!Enum.IsDefined(r.Direction)) r.Direction = Direction.Outgoing;
            if (!Enum.IsDefined(r.Remote)) r.Remote = RemoteKind.Any;
            if (!Enum.IsDefined(r.Protocol)) r.Protocol = Proto.Any;
            if (!Enum.IsDefined(r.Lifetime) || (r.Lifetime == LifetimeKind.Timed && r.Expires == null)) r.Lifetime = LifetimeKind.Forever;
            r.Enabled = false;
            done.Add("Regel " + r.Id + " abgeschaltet");
        }
        RuleCleanup.Untangle(Rules);
        foreach (var b in Blocklists)
        {
            // Die Kennung ist zugleich der Name der Listendatei.
            var named = !string.IsNullOrEmpty(b.Id) && b.Id.IndexOfAny(Path.GetInvalidFileNameChars()) < 0;
            if (named && b.Name != null && b.Url != null) continue;
            if (!named) b.Id = new Blocklist().Id;
            b.Name ??= "";
            b.Url ??= "";
            done.Add("Blockliste " + b.Id);
        }
        var st = Settings;
        if (st.Profiles == null || st.Profiles.Any(p => p == null)) { st.Profiles = st.Profiles?.Where(p => p != null).ToList() ?? []; done.Add("Profiles"); }
        if (st.NetworkProfiles == null || st.NetworkProfiles.Any(p => p is not { NetworkId: not null, Name: not null }))
        {
            st.NetworkProfiles = st.NetworkProfiles?.Where(p => p is { NetworkId: not null, Name: not null }).ToList() ?? [];
            done.Add("NetworkProfiles");
        }
        if (!Enum.IsDefined(st.Mode)) { st.Mode = OperationMode.Alert; done.Add("Mode"); }
        // Gingen die Profile verloren, entstehen die wieder, an denen noch Regeln hängen – sonst ließen sich diese nie mehr einschalten.
        if (done.Count > 0) st.Profiles.AddRange(Rules.Select(r => r.Profile).OfType<string>().Distinct().Except(st.Profiles).ToList());
        return done;
    }

    /// <summary>Einträge einer Blockliste aus ihrer Datei lesen und die Anzahl an den tatsächlichen Stand angleichen: Angezeigt wird, was
    /// wirklich sperrt. Passen Datei und Angaben nicht zusammen (Absturz mitten in einer Aktualisierung, Datei weg oder gesperrt), gilt ein
    /// Abonnement als nicht aktualisiert und wird bald neu geladen. false: Die Datei blieb unlesbar.</summary>
    private static bool ReadEntries(Blocklist b, int attempts)
    {
        var readable = true;
        HashSet<string> domains = new(StringComparer.Ordinal), hosts = new(StringComparer.Ordinal);
        try
        {
            var target = domains;
            foreach (var line in ReadRetrying(ListPath(b.Id), File.ReadAllLines, attempts) ?? [])
            {
                if (line == Blocklist.HostsMarker) target = hosts;
                else if (line.Length > 0) target.Add(line);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Write($"Blockliste {b.Name} unlesbar: {e.Message}");
            readable = false;
        }
        b.Domains = domains;
        b.Hosts = hosts;
        if (hosts.Count > 0) b.Format = Blocklist.CurrentFormat;
        var count = domains.Count + hosts.Count;
        if (count == b.Count) return readable;
        Log.Write($"Blockliste {b.Name}: {count} Einträge in der Datei, {b.Count} vermerkt");
        b.Count = count;
        if (b.Url.Length > 0) b.Updated = null;
        return readable;
    }

    /// <summary>Nimmt den aktuellen Stand als Text auf. Der Aufrufer sorgt dafür, dass währenddessen niemand ändert
    /// (in der Engine: unter ihrer Sperre); geschrieben wird danach mit <see cref="Write"/> außerhalb der Sperre.</summary>
    public (string Json, long Version) Snapshot() => (JsonSerializer.Serialize(this, Json), Interlocked.Increment(ref _nextVersion));

    // Der neueste Stand, der sich nicht schreiben ließ; 0 = seitdem ist er oder ein neuerer in der Datei.
    private long _failedVersion;
    /// <summary>Speichern ist gescheitert, und die Datei ist noch immer älter als dieser Stand. Die Engine holt es nach
    /// (<see cref="FirewallEngine.SavePending"/>).</summary>
    [JsonIgnore] public bool Behind => Volatile.Read(ref _failedVersion) != 0;

    /// <summary>Schreibt einen mit <see cref="Snapshot"/> aufgenommenen Stand; ein inzwischen überholter Stand wird verworfen.
    /// false: ließ sich nicht schreiben (steht einmal im Protokoll, siehe <see cref="Behind"/>).</summary>
    public bool Write((string Json, long Version) snapshot)
    {
        lock (_fileGate)
        {
            if (snapshot.Version <= _writtenVersion) return true;
            try
            {
                var tmp = ConfigPath + ".tmp";
                WriteFresh(tmp, w => w.Write(snapshot.Json));
                Replace(tmp, ConfigPath);
                _writtenVersion = snapshot.Version;
                // Ein älterer Stand, der erst nach dem gescheiterten an die Reihe kam, holt nichts nach.
                if (_failedVersion == 0 || snapshot.Version < _failedVersion) return true;
                Log.Write("Speichern nachgeholt");
                Volatile.Write(ref _failedVersion, 0);
                return true;
            }
            catch (Exception e)
            {
                if (!Behind) Log.Write("Speichern fehlgeschlagen: " + e.Message);
                Volatile.Write(ref _failedVersion, Math.Max(_failedVersion, snapshot.Version));
                return false;
            }
        }
    }

    /// <summary>Zwischendatei an ihren Platz bringen. Kurz gesperrte Dateien (Virenscanner, Sicherungsprogramm) noch zweimal versuchen;
    /// bleibt es dabei, verschwindet die Zwischendatei, und die alte Fassung gilt weiter.</summary>
    private static void Replace(string tmp, string path)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                File.Move(tmp, path, true);
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                if (attempt < 3) { Thread.Sleep(100); continue; }
                try { File.Delete(tmp); } catch { }
                throw;
            }
        }
    }

    /// <summary>Schreibt eine Zwischendatei immer neu: eine vorhandene (womöglich untergeschobene, etwa ein Hardlink auf eine
    /// fremde Datei) wird gelöscht, nicht überschrieben. Der Inhalt liegt danach auf der Platte – sonst kann nach einem Absturz eine Datei
    /// voller Nullen das Original ersetzt haben. Scheitert es (Datenträger voll), bleibt keine halbe Datei liegen.</summary>
    private static void WriteFresh(string path, Action<StreamWriter> write)
    {
        File.Delete(path);
        try
        {
            using var f = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var w = new StreamWriter(f, new System.Text.UTF8Encoding(false));
            write(w);
            w.Flush();
            f.Flush(flushToDisk: true);
        }
        catch
        {
            try { File.Delete(path); } catch { }
            throw;
        }
    }

    /// <summary>Aufnehmen und sofort schreiben; nur wenn niemand gleichzeitig ändert (beim Start, in Tests).</summary>
    public void Save() => Write(Snapshot());

    /// <summary>Einmalige Sicherung der Konfiguration unter „config.json.&lt;Name&gt;“ (wird nie überschrieben), z. B. vor
    /// einer Umstellung, die ältere Versionen nicht mehr lesen können.</summary>
    public static void Backup(string name)
    {
        try
        {
            var target = ConfigPath + "." + name;
            if (File.Exists(ConfigPath) && !File.Exists(target)) File.Copy(ConfigPath, target, false);
        }
        catch (Exception e) { Log.Write("Sicherung der Konfiguration fehlgeschlagen: " + e.Message); }
    }

    /// <summary>Schreibt die Einträge einer Liste (Standard: ihre aktuellen): erst die Domains, nach <see cref="Blocklist.HostsMarker"/>
    /// die genauen Hosts. Ohne Sperre der Engine aufrufbar. Scheitert das Schreiben, bleibt die alte Datei stehen und die Ausnahme geht an den
    /// Aufrufer – der neue Stand darf dann nicht als gespeichert gelten.</summary>
    public void SaveBlocklist(Blocklist b, IEnumerable<string>? domains = null, IEnumerable<string>? hosts = null)
    {
        lock (_fileGate)
        {
            try
            {
                var path = ListPath(b.Id);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                WriteFresh(path + ".tmp", w =>
                {
                    foreach (var d in domains ?? b.Domains) w.WriteLine(d);
                    var exact = (hosts ?? b.Hosts).ToList();
                    if (exact.Count == 0) return;
                    w.WriteLine(Blocklist.HostsMarker);
                    foreach (var h in exact) w.WriteLine(h);
                });
                Replace(path + ".tmp", path);
            }
            catch (Exception e)
            {
                Log.Write("Blockliste speichern fehlgeschlagen: " + e.Message);
                throw new IOException(Loc.F("Die Liste ließ sich nicht speichern: {0}", "The list could not be saved: {0}", e.Message), e);
            }
        }
    }

    public void DeleteBlocklistFile(Blocklist b)
    {
        lock (_fileGate)
        {
            try { File.Delete(ListPath(b.Id)); } catch { }
        }
    }
}

/// <summary>Werksregeln: ohne sie stünde Windows selbst (Namensauflösung, DHCP, Updates) sofort still.</summary>
public static class FactoryRules
{
    /// <summary>2: DNS nur noch zu den DNS-Servern des Systems, DHCP nur noch ins lokale Netz (vorher je „jeder Server“).
    /// 3: Windows Update und Viren- &amp; Bedrohungsschutz (<see cref="WindowsComponents"/>) dazu.</summary>
    public const int Version = 3;

    /// <summary>Werksregeln für Windows-Bestandteile außerhalb von svchost.exe (ab Stand 3).</summary>
    private static List<Rule> ComponentRules() =>
    [
        new()
        {
            Action = RuleAction.Allow, Process = WindowsComponents.Update, Direction = Direction.Outgoing, Factory = true,
            Notes = Loc.T("Updates von Windows (SIHClient, MoUsoCoreWorker, WaaSMedicAgent …); die Dienste in svchost.exe erlaubt eine eigene Werksregel",
                          "Windows updates (SIHClient, MoUsoCoreWorker, WaaSMedicAgent …); the services in svchost.exe are allowed by a factory rule of their own"),
        },
        new()
        {
            Action = RuleAction.Allow, Process = WindowsComponents.Defender, Direction = Direction.Outgoing, Factory = true,
            Notes = Loc.T("Microsoft Defender: neue Virensignaturen und Cloud-Schutz (MsMpEng, MpCmdRun, NisSrv …)",
                          "Microsoft Defender: new virus signatures and cloud protection (MsMpEng, MpCmdRun, NisSrv …)"),
        },
    ];
    private const string DnsPorts = "53", DhcpPorts = "67, 68, 546, 547";

    public static List<Rule> Create(string systemRoot)
    {
        var sys = systemRoot.TrimEnd('\\') + @"\System32\";
        Rule R(string process, Direction dir, RemoteKind remote, string ports, Proto proto, string notes) => new()
        {
            Action = RuleAction.Allow, Process = process, Direction = dir, Remote = remote, Ports = ports, Protocol = proto,
            Factory = true, Notes = notes,
        };
        return
        [
            // Nur zu den eingetragenen DNS-Servern: sonst wäre Port 53 ein offener Tunnel zu jedem Server der Welt.
            R("", Direction.Outgoing, RemoteKind.DnsServers, DnsPorts, Proto.Any, Loc.T("Namensauflösung (DNS)", "Name resolution (DNS)")),
            R("", Direction.Outgoing, RemoteKind.LocalNet, DhcpPorts, Proto.Udp, Loc.T("Adressvergabe (DHCP)", "Address assignment (DHCP)")),
            R("", Direction.Outgoing, RemoteKind.LocalNet, "137, 138, 1900, 5353, 5355", Proto.Udp, Loc.T("Geräte im lokalen Netz finden (mDNS, LLMNR, SSDP, NetBIOS)", "Discover devices on the local network (mDNS, LLMNR, SSDP, NetBIOS)")),
            R(sys + "svchost.exe", Direction.Outgoing, RemoteKind.Any, "", Proto.Any, Loc.T("Windows-Dienste (Updates, Uhrzeit, Zertifikate, Store)", "Windows services (updates, time, certificates, Store)")),
            R(Rule.KernelProcess, Direction.Outgoing, RemoteKind.Any, "", Proto.Any, Loc.T("Windows-Kern (Dateifreigaben, VPN)", "Windows kernel (file sharing, VPN)")),
            R(sys + "lsass.exe", Direction.Outgoing, RemoteKind.Any, "", Proto.Any, Loc.T("Windows-Anmeldung", "Windows sign-in")),
            R(sys + "svchost.exe", Direction.Incoming, RemoteKind.LocalNet, "", Proto.Any, Loc.T("Windows-Dienste aus dem lokalen Netz", "Windows services from the local network")),
            R(Rule.KernelProcess, Direction.Incoming, RemoteKind.LocalNet, "", Proto.Any, Loc.T("Dateifreigaben aus dem lokalen Netz", "File sharing from the local network")),
            .. ComponentRules(),
        ];
    }

    /// <summary>Legt die Werksregeln beim ersten Start an (oder nach „Werkseinstellungen“) und bringt ältere Stände auf
    /// <see cref="Version"/>; dabei bleibt erhalten, ob der Nutzer eine Werksregel abgeschaltet hat.</summary>
    public static void Ensure(Store store, string systemRoot)
    {
        var s = store.Settings;
        if (!s.FactoryRulesCreated)
        {
            store.Rules.RemoveAll(r => r.Factory);
            store.Rules.InsertRange(0, Create(systemRoot));
            s.FactoryRulesCreated = true;
        }
        else if (s.FactoryRulesVersion < 2)
        {
            // Stand 2 schreibt „DnsServers“, das Build 12 und älter nicht lesen können: vorher den alten Stand sichern.
            Store.Backup("vor-werksregeln-2");
            foreach (var r in store.Rules.Where(r => r.Factory && r.AnyProcess && r.Direction == Direction.Outgoing && r.Remote == RemoteKind.Any))
            {
                if (r.Ports == DnsPorts) r.Remote = RemoteKind.DnsServers;
                else if (r.Ports == DhcpPorts) r.Remote = RemoteKind.LocalNet;
            }
        }
        if (s.FactoryRulesCreated && s.FactoryRulesVersion < 3)
        {
            // Stand 3: Windows Update und Viren- & Bedrohungsschutz. Eigene Verbieten-Regeln für einzelne ihrer Programme gehen weiter
            // vor (gleiche Rangstufe, bei Gleichstand gewinnt „Verbieten“).
            var at = store.Rules.FindLastIndex(r => r.Factory) + 1;
            store.Rules.InsertRange(at, ComponentRules().Where(n => !store.Rules.Any(r => r.Factory && r.Process == n.Process)));
        }
        if (store.RulesLost)
            store.Rules.InsertRange(0, Create(systemRoot).Where(n => !store.Rules.Any(r => r.Factory && r.SameScope(n))).ToList());
        s.FactoryRulesVersion = Version;
    }
}
