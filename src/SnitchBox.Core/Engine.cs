using System.Buffers.Binary;

namespace SnitchBox.Core;

/// <summary>Was mit einem abgefangenen Paket geschieht.</summary>
public enum Verdict
{
    /// <summary>Unverändert weiterleiten.</summary>
    Pass,
    /// <summary>Verwerfen.</summary>
    Drop,
    /// <summary>Verwerfen und dem Absender ein TCP-RST zustellen (in „reply“).</summary>
    Reject,
    /// <summary>Zurückhalten, bis der Nutzer im Warnfenster entschieden hat.</summary>
    Hold,
}

/// <summary>Begleitdaten eines Pakets, die zum Wiedereinspeisen nötig sind. <paramref name="Raw"/> sind die
/// unveränderten Adress-Flags des Treibers (u. a. ob die Prüfsummen schon stimmen); 0 bei selbst gebauten Paketen. <paramref name="Time"/>: wann der
/// Treiber das Paket sah, in Stopwatch-Takten; 0 = jetzt.</summary>
public readonly record struct PacketMeta(bool Outbound, bool V6, uint IfIdx, uint SubIfIdx, uint Raw = 0, long Time = 0);

/// <summary>Prozess zu einer Verbindung. <paramref name="Service"/>: der Windows-Dienst bei svchost.exe, wenn der Prozess genau einen
/// Dienst beherbergt (sonst leer – mehrere Dienste in einem Prozess lassen sich nicht auseinanderhalten).</summary>
public readonly record struct ProcessInfo(int Pid, string Path, string Service = "");

/// <summary>Findet den Prozess zu einem lokalen Port (unter Windows über Socket-Ereignisse und die Tabellen der IP-Hilfe).</summary>
public interface IProcessLookup
{
    /// <summary>PID 0: ausgehend nicht festzustellen, eingehend lauscht niemand. <paramref name="remembered"/>: Prozess, für den über diese
    /// Verbindung schon entschieden ist – er kommt zurück, solange er den Port noch hält und sich kein anderer mit derselben Gegenstelle verbindet.
    /// <paramref name="time"/>: Zeitpunkt des Pakets (<see cref="PacketMeta.Time"/>).</summary>
    ProcessInfo Find(bool tcp, ushort localPort, IpKey remote, ushort remotePort, bool incoming, int remembered = 0, long time = 0);
    bool IsAlive(int pid);
    /// <summary>Ändert sich, sobald der lokale Port (je Adressfamilie) den Besitzer gewechselt haben kann. Solange der Wert gleich bleibt, gilt
    /// Gemerktes zu einer Verbindung weiter, ohne dass der Prozess neu gesucht wird.</summary>
    long PortVersion(bool tcp, bool v6, ushort localPort, long time) => 0;
}

/// <summary>Offene Nachfrage: ein Prozess wartet auf die Entscheidung des Nutzers.</summary>
public sealed class PendingAlert
{
    public long Id { get; init; }
    public required Connection Connection { get; init; }
    public DateTime Created { get; init; }
    /// <summary>Aufgehobene Pakete (begrenzt), die nach der Antwort eingespeist werden.</summary>
    internal readonly List<(FlowKey Key, byte[] Packet, PacketMeta Meta)> Held = [];
    /// <summary>Alle Verbindungen, die auf diese Nachfrage warten, jede mit ihrem Versuch – auch die, von denen kein Paket mehr aufgehoben wurde.</summary>
    internal readonly Dictionary<FlowKey, Connection> Waiting = [];
    /// <summary>Prozess des jüngsten Versuchs (das Programm kann sich neu gestartet haben, während die Nachfrage offen ist).</summary>
    internal int LastPid;
}

public readonly record struct FlowKey(IpKey Remote, ushort LocalPort, ushort RemotePort, byte Protocol, bool Incoming);

/// <summary>Zeile des Netzwerkmonitors: ein Prozess und eine Gegenstelle.</summary>
public sealed class ConnectionRecord
{
    public required string ProcessPath { get; init; }
    /// <summary>Windows-Dienst (svchost.exe), sonst leer.</summary>
    public string Service { get; init; } = "";
    public required string Host { get; init; }
    /// <summary>Zuletzt beobachtete Adresse der Gegenstelle (ein Name kann viele haben): dieselbe, nach der <see cref="Template"/> beurteilt wird.</summary>
    public IpKey Remote => Template.Remote;
    public required ushort Port { get; init; }
    public required Proto Protocol { get; init; }
    public required Direction Direction { get; init; }
    public DateTime LastSeen { get; set; }
    /// <summary>Versuche; die Antwort auf eine Nachfrage zählt nicht noch einmal.</summary>
    public int Count { get; set; }
    /// <summary>true = erlaubt, false = verboten, null = wartet auf Antwort (<see cref="Pending"/>) oder – nach einer
    /// Regeländerung – keine passende Regel mehr, der nächste Versuch fragt nach.</summary>
    public bool? Allowed { get; set; }
    /// <summary>Eine Nachfrage zu dieser Verbindung ist offen.</summary>
    public bool Pending { get; set; }
    /// <summary>Die offenen Nachfragen, auf die Versuche dieser Zeile warten – mehrere, wenn der Name mehrere Adressen hat.</summary>
    internal HashSet<long>? Waiting { get; set; }
    public string Reason { get; set; } = "";
    /// <summary>Die Blockliste, die diese Verbindung sperrt (null = keine).</summary>
    public string? List { get; set; }
    /// <summary>Der letzte Versuch.</summary>
    public required Connection Template { get; set; }
    /// <summary>Empfangene/gesendete Bytes aller Verbindungen dieser Zeile seit dem Start (nur Verbindungen, die SnitchBox selbst
    /// entschieden hat; ältere zählen nur beim Programm) und die Rate der letzten Sekunde.</summary>
    public long Down { get; internal set; }
    public long Up { get; internal set; }
    /// <summary>Zuletzt Verkehr gezählt (für den Verlauf: eine lange offene Verbindung entscheidet nur einmal, überträgt aber weiter).</summary>
    public DateTime LastActive { get; internal set; }
    /// <summary>Datenmenge je Tag (Ortszeit); <see cref="Down"/>/<see cref="Up"/> sind ihre Summe über die aufgehobenen Tage.</summary>
    internal Dictionary<DateOnly, (long Down, long Up)> DayVolumes { get; } = [];
    /// <summary>Was davon beim Start aus dem gespeicherten Verlauf kam (siehe <see cref="ConnectionLog.DropRestored"/>); null = nichts.</summary>
    internal RestoredPart? Restored { get; set; }
    /// <summary>Zuletzt entschieden oder Verkehr gezählt (für das Kürzen des Verlaufs).</summary>
    internal DateTime Recent => LastActive > LastSeen ? LastActive : LastSeen;
    public double RateDown { get; internal set; }
    public double RateUp { get; internal set; }
    /// <summary>Zuletzt entschieden oder Verkehr gezählt (Zählerstand von <see cref="ConnectionLog"/>): Zeilen mit laufenden
    /// Verbindungen werden so nicht als „alt“ verdrängt.</summary>
    internal long Activity { get; set; }

    internal sealed record RestoredPart(int Count, DateTime LastActive, Dictionary<DateOnly, (long Down, long Up)> Days);
}

/// <summary>Eine Verbindung aus Sicht der Datenzählung: Gegenadresse, lokaler Port, Gegenport, Protokoll (6/17).</summary>
public readonly record struct FlowId(IpKey Remote, ushort LocalPort, ushort RemotePort, byte Protocol)
{
    public static FlowId Of(FlowKey k) => new(k.Remote, k.LocalPort, k.RemotePort, k.Protocol);
}

/// <summary>Verlauf für den Netzwerkmonitor; je Prozess und Gegenstelle eine Zeile.</summary>
public sealed class ConnectionLog
{
    public const int Max = 4000, MaxFlows = 50_000;
    private readonly Dictionary<(string, string, string, ushort, Proto, Direction), ConnectionRecord> _records = [];
    private readonly object _gate = new();
    // Verbindung → Zeile, für die Datenmengen je Gegenstelle. Ab MaxFlows fallen die am längsten untätigen Verbindungen heraus.
    private sealed class FlowEntry
    {
        public required ConnectionRecord Record;
        public long Activity;
    }
    private readonly Dictionary<FlowId, FlowEntry> _flows = [];
    // Zeilen mit einer Rate ungleich 0 (werden beim nächsten Abschnitt auf 0 gesetzt, wenn nichts mehr kommt).
    private readonly HashSet<ConnectionRecord> _active = [];
    // Steigt mit jeder Entscheidung und jedem Messabschnitt; ersetzt eine Uhrzeit beim Verdrängen untätiger Einträge.
    private long _clock;
    public long Version { get; private set; }
    /// <summary>Erhöht sich, wenn sich Datenmengen der Zeilen ändern (eigener Zähler: sonst würde die Verbindungsliste jede
    /// Sekunde neu aufgebaut und verlöre Rollposition und Auswahl).</summary>
    public long VolumeVersion { get; private set; }

    /// <summary>Ein entschiedener Versuch: zählt bei seiner Zeile und zeigt das Urteil. <paramref name="flow"/>: die erlaubte Verbindung wird der
    /// Zeile zugeordnet (Datenmengen je Gegenstelle); null bei verbotenen.</summary>
    internal void Add(Connection c, bool allowed, string reason, DateTime now, FlowKey? flow, string? list = null)
    {
        lock (_gate)
        {
            var r = Count(c, now);
            SetState(r, allowed, reason, list);
            if (flow is { } f) Assign(f, r);
            Version++;
        }
    }

    /// <summary>Ein Versuch, der auf die Antwort zur Nachfrage <paramref name="alertId"/> wartet.</summary>
    internal void AddWaiting(Connection c, long alertId, DateTime now)
    {
        lock (_gate)
        {
            var r = Count(c, now);
            (r.Waiting ??= []).Add(alertId);
            SetState(r, null, "", null);
            Version++;
        }
    }

    /// <summary>Eine Nachfrage ist beantwortet oder hat sich erledigt: Alle Zeilen, deren Versuche auf sie gewartet haben, zeigen jetzt das
    /// Urteil. Gezählt wurden die Versuche schon bei der Aufnahme; nur wenn der Verlauf seitdem geleert wurde, entsteht die Zeile neu.</summary>
    internal void Complete(long alertId, IReadOnlyDictionary<FlowKey, Connection> waiting, bool allowed, string reason, string? list, DateTime now)
    {
        lock (_gate)
        {
            var added = new HashSet<ConnectionRecord>();
            foreach (var (flow, c) in waiting)
            {
                var r = RowOf(c, out var isNew);
                if (isNew)
                {
                    added.Add(r);
                    r.Waiting = [alertId];
                }
                if (added.Contains(r)) r.Count++;
                if (allowed) Assign(flow, r);
            }
            foreach (var r in _records.Values)
            {
                if (r.Waiting?.Remove(alertId) != true) continue;
                r.Activity = ++_clock;
                r.LastSeen = now;
                SetState(r, allowed, reason, list);
            }
            Version++;
        }
    }

    /// <summary>Urteil der Zeile. Solange noch eine Nachfrage zu ihr offen ist (auch zu einer anderen Adresse desselben Namens), wartet sie.</summary>
    private static void SetState(ConnectionRecord r, bool? allowed, string reason, string? list)
    {
        r.Pending = r.Waiting is { Count: > 0 };
        r.Allowed = r.Pending ? null : allowed;
        r.Reason = r.Pending ? "" : reason;
        r.List = r.Pending ? null : list;
    }

    private ConnectionRecord Count(Connection c, DateTime now)
    {
        var r = RowOf(c, out _);
        r.Activity = ++_clock;
        r.LastSeen = now;
        r.Count++;
        r.Template = c;
        return r;
    }

    /// <summary>Die Zeile zu einer Verbindung, neu angelegt, wenn es sie noch nicht gibt.</summary>
    private ConnectionRecord RowOf(Connection c, out bool isNew)
    {
        var key = (c.ProcessPath.ToLowerInvariant(), c.Service.ToLowerInvariant(), c.Host, c.Port, c.Protocol, c.Direction);
        isNew = !_records.TryGetValue(key, out var r);
        if (r != null) return r;
        // Gleich ein Zehntel der am längsten untätigen Zeilen entfernen, damit das nicht bei jeder neuen Zeile anfällt.
        if (_records.Count >= Max) Remove(_records.Values.OrderBy(x => x.Activity).Take(Max / 10).ToHashSet());
        return _records[key] = new ConnectionRecord
        {
            ProcessPath = c.ProcessPath, Service = c.Service, Host = c.Host, Port = c.Port, Protocol = c.Protocol, Direction = c.Direction, Template = c,
        };
    }

    /// <summary>Zeilen entfernen. Ihre Verbindungen fallen mit heraus – sonst zählten sie weiter auf eine Zeile, die niemand mehr sieht.</summary>
    private void Remove(HashSet<ConnectionRecord> gone)
    {
        foreach (var key in _records.Where(p => gone.Contains(p.Value)).Select(p => p.Key).ToList()) _records.Remove(key);
        foreach (var flow in _flows.Where(p => gone.Contains(p.Value.Record)).Select(p => p.Key).ToList()) _flows.Remove(flow);
        _active.ExceptWith(gone);
    }

    private void Assign(FlowKey flow, ConnectionRecord r)
    {
        var id = FlowId.Of(flow);
        if (_flows.TryGetValue(id, out var entry))
        {
            entry.Record = r; // dieselben Ports später neu: gilt für die neue Verbindung
            entry.Activity = _clock;
            return;
        }
        if (_flows.Count >= MaxFlows)
        {
            // Gleich ein Zehntel der am längsten untätigen Verbindungen entfernen, damit das nicht bei jeder neuen anfällt.
            foreach (var old in _flows.OrderBy(p => p.Value.Activity).Take(MaxFlows / 10).Select(p => p.Key).ToList()) _flows.Remove(old);
        }
        _flows[id] = new FlowEntry { Record = r, Activity = _clock };
    }

    /// <summary>Bytes eines Messabschnitts (je Verbindung) den Zeilen zuschreiben; Zeilen ohne Verkehr in diesem Abschnitt fallen auf Rate 0.</summary>
    public void AddVolumes(IEnumerable<(FlowId Flow, long Down, long Up)> volumes, double seconds)
    {
        if (seconds <= 0) seconds = 1;
        lock (_gate)
        {
            var changed = false;
            foreach (var r in _active)
            {
                changed |= r.RateDown != 0 || r.RateUp != 0;
                r.RateDown = r.RateUp = 0;
            }
            _active.Clear();
            var clock = ++_clock;
            var now = DateTime.Now;
            var today = DateOnly.FromDateTime(now);
            foreach (var (flow, down, up) in volumes)
            {
                if ((down == 0 && up == 0) || !_flows.TryGetValue(flow, out var entry)) continue;
                entry.Activity = clock;
                var r = entry.Record;
                r.Activity = clock;
                r.LastActive = now;
                r.Down += down;
                r.Up += up;
                var day = r.DayVolumes.GetValueOrDefault(today);
                r.DayVolumes[today] = (day.Down + down, day.Up + up);
                r.RateDown += down / seconds;
                r.RateUp += up / seconds;
                _active.Add(r);
                changed = true;
            }
            if (changed) VolumeVersion++;
        }
    }

    /// <summary>Wie viele Verbindungen gerade einer Zeile zugeordnet sind (für Tests).</summary>
    public int FlowCount
    {
        get { lock (_gate) return _flows.Count; }
    }

    /// <summary>Nach einer Regeländerung: jede Zeile zeigt, wie die jetzt geltenden Regeln entscheiden – sonst stünde
    /// dort bis zum nächsten Versuch des Programms weiter der alte Zustand. <paramref name="decide"/> liefert null, wenn
    /// keine Regel passt (dann fragt der nächste Versuch nach). Zeilen mit offener Nachfrage bleiben, wie sie sind.</summary>
    internal void Reevaluate(Func<Connection, (bool Allowed, string Reason, string? List)?> decide, string noRule)
    {
        lock (_gate)
        {
            var changed = false;
            foreach (var r in _records.Values)
            {
                if (r.Pending) continue;
                var d = decide(r.Template);
                bool? allowed = d?.Allowed;
                var reason = d?.Reason ?? noRule;
                var list = d?.List;
                if (allowed == r.Allowed && reason == r.Reason && list == r.List) continue;
                r.Allowed = allowed;
                r.Reason = reason;
                r.List = list;
                changed = true;
            }
            if (changed) Version++;
        }
    }

    public List<ConnectionRecord> Snapshot()
    {
        lock (_gate) return _records.Values.ToList();
    }

    /// <summary>Für den gespeicherten Verlauf (<see cref="HistoryFile"/>): alle Zeilen; eine mit offener Nachfrage ohne Entscheidung.</summary>
    public List<HistoryEntry> Export()
    {
        lock (_gate)
            return _records.Values.Select(r => new HistoryEntry
            {
                ProcessPath = r.ProcessPath, Service = r.Service, Host = r.Host, Remote = r.Remote.ToString(), Port = r.Port, Protocol = r.Protocol,
                Direction = r.Direction, LastSeen = r.LastSeen, Count = r.Count, Allowed = r.Pending ? null : r.Allowed, Reason = r.Pending ? "" : r.Reason,
                Down = r.Down, Up = r.Up, LastActive = r.LastActive, Pid = r.Template.Pid,
                Hostnames = r.Template.Hostnames is { Count: > 0 } names ? names.Take(HostCache.MaxNames).Where(n => n.Length <= 255).ToList() : null,
                Aliases = r.Template.Aliases is { Count: > 0 } aliases ? aliases.Take(HostCache.MaxNames * HostCache.MaxAliases).Where(n => n.Length <= 255).ToList() : null,
                Days = r.DayVolumes.Select(d => new DayVolume
                {
                    Day = d.Key.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), Down = d.Value.Down, Up = d.Value.Up,
                }).ToList(),
            }).ToList();
    }

    /// <summary>Gespeicherte Zeilen übernehmen (beim Start, bevor neue dazukommen): nur gültige und solche, die ab <paramref name="since"/>
    /// noch entschieden oder übertragen haben, die neuesten zuerst bis <see cref="Max"/>; Datenmengen nur der Tage ab
    /// <paramref name="keepFrom"/>. Ihr Zustand wird danach nach den geltenden Regeln neu bewertet.</summary>
    public void Restore(IEnumerable<HistoryEntry> entries, DateTime since, DateOnly keepFrom)
    {
        static DateTime RecentOf(HistoryEntry e) => e.LastActive > e.LastSeen ? e.LastActive : e.LastSeen;
        // Prozessnummern gelten nur bis zum Neustart von Windows (danach vergibt es sie neu). In UTC: Sommerzeit verschiebt sonst die Grenze.
        var boot = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        lock (_gate)
        {
            var valid = entries
                .Where(e => e is { ProcessPath: not null, Service: not null, Host: not null, Remote: not null } && RecentOf(e) >= since
                            && e.ProcessPath.Length <= HistoryFile.MaxText && e.Service.Length <= 256
                            && e.Host.Length is > 0 and <= 255 && Enum.IsDefined(e.Protocol) && Enum.IsDefined(e.Direction))
                .Select(e => (Entry: e, Ok: IpKey.TryParse(e.Remote, out var remote), Remote: remote))
                .Where(x => x.Ok)
                .OrderByDescending(x => RecentOf(x.Entry)).Take(Math.Max(0, Max - _records.Count)).Reverse(); // älteste zuerst: die Aktivität steigt mit
            foreach (var (e, _, remote) in valid)
            {
                var key = (e.ProcessPath.ToLowerInvariant(), e.Service.ToLowerInvariant(), e.Host, e.Port, e.Protocol, e.Direction);
                if (_records.ContainsKey(key)) continue;
                var names = e.Hostnames?.Where(n => n is { Length: > 0 and <= 255 }).Take(HostCache.MaxNames).ToList();
                if (names is not { Count: > 0 }) names = IpKey.TryParse(e.Host, out _) ? [] : [e.Host];
                var reason = e.Reason ?? "";
                var r = new ConnectionRecord
                {
                    ProcessPath = e.ProcessPath, Service = e.Service, Host = e.Host, Port = e.Port, Protocol = e.Protocol, Direction = e.Direction,
                    LastSeen = e.LastSeen, LastActive = e.LastActive, Count = Math.Max(0, e.Count), Allowed = e.Allowed,
                    Reason = reason.Length > 500 ? reason[..500] : reason, Activity = ++_clock,
                    Template = new Connection
                    {
                        ProcessPath = e.ProcessPath, Service = e.Service, Direction = e.Direction, Protocol = e.Protocol, Remote = remote, Port = e.Port,
                        Hostnames = names, Pid = e.LastSeen.ToUniversalTime() >= boot ? Math.Max(0, e.Pid) : 0,
                        Aliases = e.Aliases?.Where(n => n is { Length: > 0 and <= 255 }).Take(HostCache.MaxNames * HostCache.MaxAliases).ToList() ?? [],
                    },
                };
                // Datenmengen je Tag (nur aufgehobene Tage); eine Datei ohne Tage zählt ihre Summe am Tag der letzten Entscheidung.
                var days = e.Days?.Where(d => d != null).Select(d => (Ok: DateOnly.TryParseExact(d.Day, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out var day), Day: day, Down: Math.Max(0, d.Down), Up: Math.Max(0, d.Up)))
                    .Where(d => d.Ok).ToList() ?? [(true, DateOnly.FromDateTime(e.LastSeen), Math.Max(0, e.Down), Math.Max(0, e.Up))];
                foreach (var (_, day, down, up) in days.Where(d => d.Day >= keepFrom).Take(4000))
                {
                    var sum = r.DayVolumes.GetValueOrDefault(day);
                    r.DayVolumes[day] = (Add(sum.Down, down), Add(sum.Up, up));
                }
                SumDays(r);
                r.Restored = new ConnectionRecord.RestoredPart(r.Count, r.LastActive, new(r.DayVolumes));
                _records[key] = r;
            }
            Version++;
            VolumeVersion++;
        }
    }

    private static long Add(long a, long b) => b > long.MaxValue - a ? long.MaxValue : a + b;

    private static void SumDays(ConnectionRecord r)
    {
        r.Down = r.DayVolumes.Values.Aggregate(0L, (s, v) => Add(s, v.Down));
        r.Up = r.DayVolumes.Values.Aggregate(0L, (s, v) => Add(s, v.Up));
    }

    /// <summary>Alles vergessen, was <see cref="Restore"/> aus früheren Sitzungen geladen hat (der Verlauf wurde ausgeschaltet). Was seit dem Start
    /// dazukam, bleibt – auch in Zeilen und an Tagen, die beides enthalten.</summary>
    public void DropRestored()
    {
        lock (_gate)
        {
            var gone = new HashSet<ConnectionRecord>();
            foreach (var r in _records.Values)
            {
                if (r.Restored is not { } old) continue;
                r.Restored = null;
                r.Count = Math.Max(0, r.Count - old.Count);
                foreach (var (day, v) in old.Days)
                {
                    if (!r.DayVolumes.TryGetValue(day, out var sum)) continue; // inzwischen gekürzt
                    (long Down, long Up) rest = (Math.Max(0, sum.Down - v.Down), Math.Max(0, sum.Up - v.Up));
                    if (rest == (0, 0)) r.DayVolumes.Remove(day);
                    else r.DayVolumes[day] = rest;
                }
                SumDays(r);
                if (r.LastActive == old.LastActive) r.LastActive = default; // in dieser Sitzung noch kein Verkehr
                if (r.Count == 0 && r.DayVolumes.Count == 0) gone.Add(r);
            }
            Remove(gone);
            Version++;
            VolumeVersion++;
        }
    }

    /// <summary>Verlauf auf die eingestellten Tage begrenzen: Datenmengen von Tagen vor <paramref name="keepFrom"/> fallen weg, Zeilen, die seit
    /// <paramref name="before"/> weder entschieden noch übertragen haben, ganz.</summary>
    public void Prune(DateTime before, DateOnly keepFrom)
    {
        lock (_gate)
        {
            var changed = false;
            foreach (var r in _records.Values)
            {
                var oldDays = r.DayVolumes.Keys.Where(d => d < keepFrom).ToList();
                if (oldDays.Count == 0) continue;
                foreach (var d in oldDays) r.DayVolumes.Remove(d);
                SumDays(r);
                changed = true;
            }
            if (changed) VolumeVersion++;
            var old = _records.Values.Where(r => r.Recent < before && !r.Pending).ToHashSet();
            if (old.Count == 0) return;
            Remove(old);
            Version++;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _records.Clear();
            _flows.Clear();
            _active.Clear();
            Version++;
            VolumeVersion++;
        }
    }
}

/// <summary>Datenmenge eines Programms seit dem Start von SnitchBox.</summary>
public readonly record struct TrafficRecord(string ProcessPath, long Down, long Up, double RateDown, double RateUp);

/// <summary>Zählt je Programm empfangene und gesendete Bytes und die aktuelle Rate.</summary>
public sealed class TrafficStats
{
    private sealed class Entry { public long Down, Up; public double RateDown, RateUp; }

    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();
    public long Version { get; private set; }

    /// <summary>Trägt die Bytes eines Messabschnitts ein; Programme ohne Verkehr in diesem Abschnitt fallen auf Rate 0.</summary>
    public void Commit(IEnumerable<(string Path, long Down, long Up)> interval, double seconds)
    {
        if (seconds <= 0) seconds = 1;
        lock (_gate)
        {
            var changed = false;
            foreach (var e in _entries.Values)
            {
                changed |= e.RateDown != 0 || e.RateUp != 0;
                e.RateDown = e.RateUp = 0;
            }
            foreach (var (path, down, up) in interval)
            {
                if (down == 0 && up == 0) continue;
                if (!_entries.TryGetValue(path, out var e)) _entries[path] = e = new Entry();
                e.Down += down;
                e.Up += up;
                e.RateDown += down / seconds;
                e.RateUp += up / seconds;
                changed = true;
            }
            if (changed) Version++;
        }
    }

    public List<TrafficRecord> Snapshot()
    {
        lock (_gate) return _entries.Select(p => new TrafficRecord(p.Key, p.Value.Down, p.Value.Up, p.Value.RateDown, p.Value.RateUp)).ToList();
    }

    public void Clear()
    {
        lock (_gate) { _entries.Clear(); Version++; }
    }
}

/// <summary>Herz der Firewall: bekommt jedes abgefangene Paket und entscheidet nach Regeln, Blocklisten und Betriebsart.
/// Plattformunabhängig; unter Windows speist der WinDivert-Dienst die Pakete ein.</summary>
public sealed class FirewallEngine
{
    /// <summary>Für welches Programm etwas zu einer Verbindung gemerkt ist. Windows vergibt lokale Ports neu: Der nächste Besitzer desselben Ports
    /// kann dieselbe Gegenstelle ansprechen und darf weder die Erlaubnis noch das Verbot des vorigen erben.</summary>
    private sealed class PortOwner(ProcessInfo process, long version)
    {
        public readonly ProcessInfo Process = process;
        /// <summary>Stand des Ports (<see cref="IProcessLookup.PortVersion"/>), zu dem der Besitzer zuletzt feststand.</summary>
        public long Version = version;
    }

    /// <summary>Gemerktes Urteil. <see cref="Expires"/> verschiebt sich mit jedem Paket (Untätigkeit), <see cref="Deadline"/> nie: Dann läuft
    /// eine befristete Regel ab, von der es abhängt – sonst hielte reger Verkehr sie beliebig lange am Leben.</summary>
    private sealed class Flow
    {
        public required PortOwner Owner;
        public bool Allow;
        /// <summary>Verworfen, ohne nachzufragen, weil schon zu viele Nachfragen offen sind. Gilt nur <see cref="AskAgain"/>, dann wird der Versuch
        /// neu bewertet; ein SYN bekommt kein RST, damit seine Wiederholung dann noch zur Nachfrage führen kann.</summary>
        public bool Unasked;
        public long Generation;
        public DateTime Expires, Deadline = DateTime.MaxValue;
        public bool Valid(long generation, DateTime now) => Generation == generation && Expires > now && Deadline > now;
    }

    private const int MaxAlerts = 100, MaxKeysPerAlert = 1024, MaxDnsQueries = 4096;
    private static readonly TimeSpan TcpTtl = TimeSpan.FromSeconds(30), UdpTtl = TimeSpan.FromSeconds(120), DnsQueryTtl = TimeSpan.FromSeconds(15),
        AskAgain = TimeSpan.FromSeconds(5);

    private readonly object _gate = new();
    private readonly Store _store;
    private readonly IProcessLookup _procs;
    private readonly Func<DateTime> _now;
    private readonly Dictionary<FlowKey, Flow> _flows = [];
    private readonly Dictionary<FlowKey, (PendingAlert Alert, PortOwner Owner)> _heldFlows = [];
    private readonly List<PendingAlert> _alerts = [];
    private RuleSet _rules;
    private long _generation, _nextAlertId;
    private DateTime _lastPrune;
    // Treffer von Blocklisten, die noch nicht in der Konfiguration stehen (SaveStatistics).
    private bool _unsavedHits;
    private DateTime _lastSave;
    // Offene DNS-Anfragen (Server, lokaler Port, Kennung): nur Antworten auf eigene Anfragen liefern Hostnamen.
    private readonly Dictionary<(IpKey Server, ushort Port, ushort Id), DateTime> _dnsQueries = [];
    private readonly object _dnsGate = new();
    // Unveränderliche Mengen, werden nur ausgetauscht. null = unbekannt.
    private volatile IReadOnlySet<IpKey>? _dnsServers, _dnsAnswerSources;

    public HostCache Hosts { get; } = new();
    public ConnectionLog History { get; } = new();
    public TrafficStats Traffic { get; } = new();
    /// <summary>Datenmengen je Tag und Programm (für den Verlauf über Neustarts und das Diagramm je Tag).</summary>
    public DailyTraffic Daily { get; } = new();
    public string BootId { get; }
    /// <summary>Eigener Programmpfad; SnitchBox filtert sich nicht selbst (Blocklisten laden).</summary>
    public string SelfPath { get; init; } = "";
    /// <summary>Speist ein zurückgehaltenes oder selbst gebautes Paket ein.</summary>
    public Action<byte[], PacketMeta>? Injector { get; set; }
    /// <summary>Nach einer Regeländerung bei laufendem Filter, mit den Regeln davor und danach. Der Filter sieht nur den
    /// Verbindungsaufbau: bestehende TCP-Verbindungen, die jetzt verboten sind, muss der Aufrufer selbst trennen.
    /// Wird außerhalb der Sperre gerufen, auch vom Thread-Pool.</summary>
    public Action<RuleSet, RuleSet>? RulesApplied { get; set; }

    public event Action? AlertsChanged;
    public event Action? RulesChanged;
    /// <summary>Eine Blockliste sperrt Windows Update, den Zertifikatsdienst oder den Virenschutz: Liste, Bestandteil, Hostname.
    /// Höchstens einmal am Tag je Liste (außerhalb der Sperre der Engine ausgelöst).</summary>
    public event Action<string, string, string>? ListBlocksProtected;
    private readonly Dictionary<string, DateTime> _protectedWarned = [];

    public FirewallEngine(Store store, IProcessLookup procs, string bootId, Func<DateTime>? now = null)
    {
        _store = store;
        _procs = procs;
        _now = now ?? (() => DateTime.Now);
        BootId = bootId;
        _rules = RuleSet.Build(store, bootId);
    }

    public Store Store => _store;

    public List<PendingAlert> Alerts
    {
        get { lock (_gate) return _alerts.ToList(); }
    }

    /// <summary>Zeilen des Netzwerkmonitors nach den geltenden Regeln neu bewerten (nach dem Laden des gespeicherten Verlaufs).</summary>
    public void ReevaluateHistory()
    {
        lock (_gate)
        {
            // Erst abgelaufene Regeln weg – etwa „bis zum Beenden“ eines Programms, das endete, während SnitchBox aus war; sonst zeigten
            // geladene Zeilen sie noch.
            _lastPrune = DateTime.MinValue;
            Prune(_now());
            RefreshHistory();
        }
    }

    /// <summary>Der Verlauf über Neustarts hinweg wurde ausgeschaltet: verwerfen, was aus früheren Sitzungen geladen ist. Was seit dem Start
    /// gezählt wurde, bleibt.</summary>
    public void ForgetEarlierSessions()
    {
        History.DropRestored();
        Daily.DropRestored();
    }

    /// <summary>Was nach dem Verlassen der Sperre noch zu tun ist: aufgehobene Pakete einspeisen und warnen, wenn eine Blockliste einen
    /// Windows-Bestandteil sperrt.</summary>
    private sealed class Aftermath
    {
        public readonly List<(byte[] Packet, PacketMeta Meta)> Packets = [];
        public readonly List<(string List, string Component, string Host)> Warnings = [];
    }

    private void Send(Aftermath todo)
    {
        if (Injector is { } send)
            foreach (var (p, m) in todo.Packets) send(p, m);
        foreach (var (list, what, host) in todo.Warnings) ListBlocksProtected?.Invoke(list, what, host);
    }

    /// <summary>Ändert Regeln oder Einstellungen unter der Sperre und wendet sie sofort an.</summary>
    public void Mutate(Action<Store> change)
    {
        Change(s => { change(s); return true; });
        RulesChanged?.Invoke();
        AlertsChanged?.Invoke();
    }

    /// <summary>Ändert Einstellungen, die meist keinen Einfluss auf Entscheidungen haben (Profil je Netzwerk, gemerkte Netzwerke).
    /// <paramref name="change"/> meldet, ob jetzt andere Regeln gelten, etwa nach einem Profilwechsel. Sonst wird nur gespeichert, und gemerkte
    /// Entscheidungen bleiben (siehe <see cref="SaveUiSetting"/>).</summary>
    public void ChangeSettings(Func<Settings, bool> change)
    {
        var applied = Change(s => change(s.Settings));
        RulesChanged?.Invoke();
        if (applied) AlertsChanged?.Invoke();
    }

    /// <summary>Nur für Einstellungen ohne Einfluss auf Entscheidungen (Fensterlage, Sprache, Ansichten, Dauer des Verlaufs …): ändern und
    /// speichern, ohne die Regeln neu aufzubauen. Mutate verwürfe dabei alle zwischengespeicherten Entscheidungen – „einmal“ erlaubte
    /// UDP-Ströme fragten dann erneut nach. Meldet nichts: Wer davon abhängt, frischt seine Ansicht selbst auf.</summary>
    public void SaveUiSetting(Action<Settings> change) => Change(s => { change(s.Settings); return false; });

    /// <summary>Ändern und speichern; meldet <paramref name="change"/> einen Einfluss auf Entscheidungen, gelten die Regeln sofort neu.</summary>
    private bool Change(Func<Store, bool> change)
    {
        var todo = new Aftermath();
        (string, long) snapshot;
        RuleSet before, after;
        bool applies, filtering, wasFiltering;
        lock (_gate)
        {
            before = _rules;
            wasFiltering = _store.Settings.FilterEnabled;
            applies = change(_store);
            if (applies)
            {
                Rebuild();
                Reevaluate(todo);
                RefreshHistory();
            }
            snapshot = _store.Snapshot();
            after = _rules;
            filtering = _store.Settings.FilterEnabled;
        }
        _store.Write(snapshot);
        if (!applies) return false;
        Send(todo);
        // Geht der Filter gerade wieder an, während „Internet sperren“ gilt: alles Verbotene ist neu verboten (bestehende Verbindungen trennen).
        if (filtering) RulesApplied?.Invoke(!wasFiltering && after.BlockInternet ? RuleSet.Empty : before, after);
        return true;
    }

    /// <summary>Wie die geltenden Regeln und Blocklisten eine Verbindung jetzt entscheiden (null = keine passt, dann
    /// entscheidet die Betriebsart).</summary>
    public Decision Evaluate(Connection c)
    {
        lock (_gate) return _rules.Evaluate(c, _now());
    }

    private bool IsSelf(string path) => SelfPath.Length > 0 && path.Equals(SelfPath, StringComparison.OrdinalIgnoreCase);

    /// <summary>Zeilen des Netzwerkmonitors an die geltenden Regeln anpassen (bei abgeschaltetem Filter bleibt der letzte Stand).</summary>
    private void RefreshHistory()
    {
        var s = _store.Settings;
        if (!s.FilterEnabled) return;
        var now = _now();
        (bool, string, string?)? Decide(Connection c)
        {
            if (IsSelf(c.ProcessPath) && !_rules.BlocksInternet(c.Remote)) return (true, "", null);
            var d = _rules.Evaluate(c, now);
            if (d.Action is { } a) return (a == RuleAction.Allow, d.Reason, d.Blocklist?.Name);
            return s.Mode switch
            {
                OperationMode.SilentAllow => (true, Loc.T("Stiller Modus: alles erlauben", "Silent mode: allow all"), null),
                OperationMode.SilentDeny => (false, Loc.T("Stiller Modus: alles verbieten", "Silent mode: deny all"), null),
                OperationMode.BlockInternet => (true, Loc.T("Internet gesperrt – lokales Netz erlaubt", "Internet blocked – local network allowed"), null),
                _ => null,
            };
        }
        History.Reevaluate(Decide, Loc.T("Keine passende Regel – der nächste Versuch fragt nach", "No matching rule – the next attempt will ask"));
    }

    /// <summary>Die DNS-Server des Systems (aus den Netzwerkeinstellungen). Sie bestimmen, wohin die Werksregel
    /// „Namensauflösung“ erlaubt und von wem DNS-Antworten Hostnamen liefern dürfen.
    /// Ist ein Server auf dem eigenen Rechner eingetragen (127.x, ::1 oder eine eigene Adresse aus <paramref name="ownAddresses"/>),
    /// fragt dieser lokale Resolver selbst weiter: Seine Anfragen nach draußen brauchen dann eine eigene Regel, und
    /// Antworten zählen von jedem Absender, sofern sie zu einer erlaubten, beobachteten Anfrage passen.
    /// Eine leere Liste (Netzwechsel, kein Netz) ändert nichts: es bleibt der letzte bekannte Stand.</summary>
    public void SetDnsServers(IEnumerable<IpKey> servers, IEnumerable<IpKey>? ownAddresses = null)
    {
        var all = servers.ToHashSet();
        if (all.Count == 0 && _dnsServers != null) return;
        var own = ownAddresses?.ToHashSet() ?? [];
        var localResolver = all.Any(a => a.IsLoopback || own.Contains(a));
        var todo = new Aftermath();
        lock (_gate)
        {
            _dnsAnswerSources = localResolver ? null : all;
            if (_dnsServers is { } old && old.SetEquals(all)) return;
            _dnsServers = all;
            Rebuild();
            Reevaluate(todo);
            RefreshHistory();
        }
        Send(todo);
        AlertsChanged?.Invoke();
    }

    /// <summary>Wird gerufen, wenn ein Programm DNS bei einem Server anfragt, der nicht als DNS-Server des Systems bekannt
    /// ist – Anlass, die Liste neu zu lesen (eine Änderung nur der DNS-Server meldet Windows nicht als Adressänderung).</summary>
    public Action? UnknownDnsServer { get; set; }

    /// <summary>Lesender Zugriff auf die gespeicherten Daten, während der Filter weiterläuft.</summary>
    public T Read<T>(Func<Store, T> read)
    {
        lock (_gate) return read(_store);
    }

    private void Rebuild()
    {
        _rules = RuleSet.Build(_store, BootId, _dnsServers, _localPrefixes);
        _generation++;
    }

    private AddressRange[] _localPrefixes = [];

    /// <summary>Aktueller Regelsatz (etwa für einen Trennlauf direkt nach dem Start des Filters).</summary>
    public RuleSet CurrentRules { get { lock (_gate) return _rules; } }

    /// <summary>Netze der eigenen Adapter (On-Link-Präfixe) – sie zählen bei „Internet sperren“ als lokal. Leer ändert nichts (Netzwechsel).</summary>
    public void SetLocalPrefixes(IEnumerable<AddressRange> prefixes)
    {
        var list = prefixes.Distinct().ToArray();
        if (list.Length == 0) return;
        var todo = new Aftermath();
        lock (_gate)
        {
            if (list.Length == _localPrefixes.Length && !list.Except(_localPrefixes).Any()) return;
            _localPrefixes = list;
            Rebuild();
            Reevaluate(todo);
            RefreshHistory();
        }
        Send(todo);
        AlertsChanged?.Invoke();
    }

    /// <summary>Sichert, was noch nicht auf der Platte steht: neue Treffer der Blocklisten (der Paketweg zählt nur im Speicher) und Änderungen,
    /// deren Speichern gescheitert ist. Die App ruft das alle paar Minuten und beim Beenden. false: ging wieder nicht.</summary>
    public bool SaveStatistics()
    {
        (string, long) snapshot;
        lock (_gate)
        {
            if (!_unsavedHits && !_store.Behind) return true;
            _unsavedHits = false;
            _lastSave = _now();
            snapshot = _store.Snapshot();
        }
        return _store.Write(snapshot);
    }

    /// <summary>Holt ein gescheitertes Speichern bald nach (höchstens alle 30 Sekunden ein Versuch): Hielt ein anderes Programm die
    /// Konfiguration gerade offen, stünde eine neue Regel sonst bis zur nächsten Änderung nur im Speicher.</summary>
    public void SavePending()
    {
        if (!_store.Behind) return;
        lock (_gate)
            if ((_now() - _lastSave).Duration() < TimeSpan.FromSeconds(30)) return;
        SaveStatistics();
    }

    public Verdict Process(ReadOnlySpan<byte> packet, PacketMeta meta, out byte[]? reply)
    {
        var verdict = Decide(packet, meta, out reply, out var p, out var parsed);
        if (parsed && meta.Outbound && p.DstPort == 53 && (p.Protocol == Packet.Udp || (p.Protocol == Packet.Tcp && p.Syn && !p.Ack)))
        {
            // Nur erlaubte Anfragen merken: sonst könnte jedes Programm über eine eigene (verbotene) Anfrage die Antwort
            // seines eigenen DNS-Servers „passend“ machen.
            if (p.Protocol == Packet.Udp && verdict == Verdict.Pass) NoteDnsQuery(p.Dst, p.SrcPort, packet[p.PayloadOffset..]);
            if (_dnsServers is { } known && !known.Contains(p.Dst)) UnknownDnsServer?.Invoke();
        }
        return verdict;
    }

    private Verdict Decide(ReadOnlySpan<byte> packet, PacketMeta meta, out byte[]? reply, out PacketInfo p, out bool parsed)
    {
        reply = null;
        parsed = Packet.TryParse(packet, out p);
        if (!parsed) return Verdict.Pass;
        var incoming = !meta.Outbound;
        if (incoming && p.Protocol == Packet.Udp)
        {
            if (p.SrcPort == 53 && IsAnswerToOwnQuery(p.Src, p.DstPort, packet[p.PayloadOffset..]))
            {
                var addresses = new List<IpKey>();
                var aliases = new List<string>();
                if (DnsReader.TryParseResponse(packet[p.PayloadOffset..], out var name, addresses, aliases)) Hosts.Add(name, addresses, aliases);
            }
            return Verdict.Pass;
        }
        if (p.Protocol != Packet.Tcp && p.Protocol != Packet.Udp) return Verdict.Pass;
        var tcp = p.Protocol == Packet.Tcp;
        // Bei TCP interessiert nur der Verbindungsaufbau.
        if (tcp && (!p.Syn || p.Ack)) return Verdict.Pass;

        var key = incoming
            ? new FlowKey(p.Src, p.DstPort, p.SrcPort, p.Protocol, true)
            : new FlowKey(p.Dst, p.SrcPort, p.DstPort, p.Protocol, false);
        var raise = false;
        (string, string, string)? protectedHit = null;
        Verdict verdict;
        lock (_gate)
        {
            var s = _store.Settings;
            if (!s.FilterEnabled) return Verdict.Pass;
            // Eingehend ohne Überwachung läuft durch – außer „Internet sperren“ ist an und die Gegenstelle liegt im Internet.
            if (incoming && !s.MonitorIncoming) return _rules.BlocksInternet(key.Remote) ? Verdict.Drop : Verdict.Pass;
            var now = _now();
            var version = _procs.PortVersion(tcp, !key.Remote.IsV4, key.LocalPort, meta.Time);
            ProcessInfo? found = null;
            if (_flows.TryGetValue(key, out var flow) && flow.Valid(_generation, now) && StillOwned(flow.Owner, key, version, meta.Time, ref found))
            {
                if (!flow.Unasked) flow.Expires = now + (tcp ? TcpTtl : UdpTtl);
                verdict = flow.Allow ? Verdict.Pass : tcp && !incoming && !flow.Unasked ? Verdict.Reject : Verdict.Drop;
            }
            else if (_heldFlows.TryGetValue(key, out var waiting) && StillOwned(waiting.Owner, key, version, meta.Time, ref found))
            {
                Keep(waiting.Alert, key, packet, meta, tcp);
                verdict = Verdict.Hold;
            }
            else
            {
                _flows.Remove(key); // abgelaufen oder vom vorigen Besitzer des Ports
                if (waiting.Alert is { } left) Abandon(key, left);
                Prune(now);
                // Wessen Verbindung es war, hilft auch dann noch, wenn das Urteil hinfällig ist (Regeln geändert, lange Pause).
                var known = flow?.Owner.Process ?? default;
                var proc = found ?? _procs.Find(tcp, key.LocalPort, key.Remote, key.RemotePort, incoming, known.Pid, meta.Time);
                if (proc.Pid == 0 && known.Pid != 0 && !incoming) // Nachzügler
                    proc = flow!.Expires > now ? known : _procs.Find(tcp, key.LocalPort, key.Remote, key.RemotePort, incoming, 0, meta.Time);
                var owner = new PortOwner(proc, version);
                // Eingehend, aber kein Programm lauscht auf dem Port (Portscan, Weiterleitung an eine virtuelle Maschine):
                // hier gibt es nichts zu erlauben. Windows antwortet selbst bzw. die Windows-Firewall entscheidet.
                if (incoming && proc.Pid == 0) return Verdict.Pass;
                var conn = new Connection
                {
                    ProcessPath = proc.Path, Pid = proc.Pid, Service = proc.Service,
                    Direction = incoming ? Direction.Incoming : Direction.Outgoing,
                    Protocol = tcp ? Proto.Tcp : Proto.Udp,
                    Remote = key.Remote, Port = incoming ? key.LocalPort : key.RemotePort,
                    Hostnames = Hosts.Lookup(key.Remote), Aliases = Hosts.LookupAliases(key.Remote),
                };
                bool? allow;
                var reason = "";
                string? list = null;
                DateTime? until = null;
                // SnitchBox selbst darf immer – außer ins Internet, solange „Internet sperren“ an ist.
                if (IsSelf(proc.Path) && !_rules.BlocksInternet(conn.Remote)) allow = true;
                else
                {
                    var d = _rules.Evaluate(conn, now);
                    reason = d.Reason;
                    until = d.Until;
                    if (d.Blocklist is { } hit)
                    {
                        list = hit.Name;
                        protectedHit = NoteListHit(hit, d, conn, now);
                    }
                    allow = d.Action switch
                    {
                        RuleAction.Allow => true,
                        RuleAction.Deny => false,
                        _ => s.Mode switch
                        {
                            OperationMode.SilentAllow or OperationMode.BlockInternet => true, // bei „Internet sperren“: lokales Netz ohne Regel
                            OperationMode.SilentDeny => false,
                            _ => null,
                        },
                    };
                    if (d.Action == null && allow != null)
                        reason = s.Mode == OperationMode.BlockInternet ? Loc.T("Internet gesperrt – lokales Netz erlaubt", "Internet blocked – local network allowed")
                            : allow == true ? Loc.T("Stiller Modus: alles erlauben", "Silent mode: allow all") : Loc.T("Stiller Modus: alles verbieten", "Silent mode: deny all");
                }
                if (allow is { } a)
                {
                    // Nur erlaubte Verbindungen zählen bei der Gegenstelle (bei verbotenen sähe der Zähler sonst das eigene RST).
                    History.Add(conn, a, reason, now, a ? key : null, list);
                    _flows[key] = new Flow { Owner = owner, Allow = a, Generation = _generation, Expires = now + (tcp ? TcpTtl : UdpTtl), Deadline = until ?? DateTime.MaxValue };
                    verdict = a ? Verdict.Pass : tcp && !incoming ? Verdict.Reject : Verdict.Drop;
                }
                else
                {
                    // Weitere Versuche desselben Prozesses zur selben Gegenstelle hängen sich an die offene Nachfrage.
                    var alert = _alerts.Find(x => SameQuestion(x.Connection, conn));
                    if (alert == null && _alerts.Count < MaxAlerts)
                    {
                        alert = new PendingAlert { Id = ++_nextAlertId, Connection = conn, Created = now };
                        _alerts.Add(alert);
                        raise = true;
                    }
                    if (alert == null)
                        // Ein Programm mit hunderten Gegenstellen (z. B. Tauschbörse) soll nicht hunderte Fenster erzeugen. Zu diesem Versuch gibt
                        // es keine Nachfrage, also wartet auch seine Zeile nicht.
                        History.Add(conn, false, Loc.F("Verworfen – schon {0} Nachfragen offen, ein späterer Versuch fragt nach", "Dropped – {0} alerts already open, a later attempt will ask", MaxAlerts), now, null);
                    else
                    {
                        History.AddWaiting(conn, alert.Id, now);
                        alert.LastPid = conn.Pid;
                    }
                    if (alert is { Waiting.Count: < MaxKeysPerAlert })
                    {
                        // Jede wartende Verbindung wird vermerkt, damit die Antwort sie alle erreicht – auch wenn von ihr kein Paket mehr aufgehoben wird.
                        alert.Waiting[key] = conn;
                        _heldFlows[key] = (alert, owner);
                        Keep(alert, key, packet, meta, tcp);
                        verdict = Verdict.Hold;
                    }
                    else
                    {
                        _flows[key] = new Flow { Owner = owner, Unasked = true, Generation = _generation, Expires = now + AskAgain };
                        verdict = Verdict.Drop;
                    }
                }
            }
        }
        if (verdict == Verdict.Reject) reply = Packet.BuildReset(packet);
        if (raise) AlertsChanged?.Invoke();
        if (protectedHit is var (listName, what, host)) ListBlocksProtected?.Invoke(listName, what, host);
        return verdict;
    }

    /// <summary>Zählt Treffer der Blockliste, einen je Versuch (unter der Sperre). Sperrt sie Windows Update oder den Virenschutz, wird das an der
    /// Liste vermerkt; die Rückgabe (für eine Warnung) kommt höchstens einmal am Tag je Liste.</summary>
    private (string, string, string)? NoteListHit(Blocklist list, Decision d, Connection conn, DateTime now, int attempts = 1)
    {
        list.Hits += attempts;
        list.LastHit = now;
        _unsavedHits = true;
        if (d.Protected is not { } what) return null;
        var host = d.Alias ?? d.Name ?? conn.Host;
        list.SystemHit = what;
        list.SystemHitHost = host;
        list.SystemHitTime = now;
        if (_protectedWarned.TryGetValue(list.Id, out var last) && now - last < TimeSpan.FromDays(1)) return null;
        _protectedWarned[list.Id] = now;
        return (list.Name, what, host);
    }

    private static bool SameQuestion(Connection a, Connection b) =>
        a.Direction == b.Direction && a.Protocol == b.Protocol && a.Port == b.Port && a.Remote == b.Remote
        && a.ProcessPath.Equals(b.ProcessPath, StringComparison.OrdinalIgnoreCase) && a.Service.Equals(b.Service, StringComparison.OrdinalIgnoreCase);

    /// <summary>Gehört die Verbindung noch dem Programm, für das etwas gemerkt ist? Gesucht wird der Besitzer des Ports nur, wenn sich dort etwas
    /// getan haben kann; <paramref name="found"/> ist er dann schon.</summary>
    private bool StillOwned(PortOwner owner, in FlowKey key, long version, long time, ref ProcessInfo? found)
    {
        if (owner.Version == version) return true;
        found ??= _procs.Find(key.Protocol == Packet.Tcp, key.LocalPort, key.Remote, key.RemotePort, key.Incoming, owner.Process.Pid, time);
        var current = found.Value;
        // Hält niemand mehr den Port oder ist der Pfad des Prozesses nicht mehr lesbar, hat sich das Programm gerade beendet: Das Paket ist ein
        // Nachzügler, für ihn gilt das Gemerkte. (Eingehend heißt PID 0, dass niemand mehr lauscht.)
        var same = current.Pid == 0 ? !key.Incoming : current.Pid == owner.Process.Pid && (current.Path.Length == 0 || current == owner.Process);
        if (same) owner.Version = version;
        return same;
    }

    /// <summary>Der lokale Port eines wartenden Versuchs gehört inzwischen einem anderen Programm: Der Versuch ist vorbei, und die Antwort auf seine
    /// Nachfrage darf nicht für die neue Verbindung gelten. Die Nachfrage selbst bleibt offen.</summary>
    private void Abandon(FlowKey key, PendingAlert alert)
    {
        _heldFlows.Remove(key);
        alert.Waiting.Remove(key);
        alert.Held.RemoveAll(h => h.Key == key);
    }

    /// <summary>Paket einer wartenden Verbindung aufheben (begrenzt), um es nach der Antwort einzuspeisen.</summary>
    private static void Keep(PendingAlert alert, FlowKey key, ReadOnlySpan<byte> packet, PacketMeta meta, bool tcp)
    {
        // TCP wiederholt das SYN selbst; es genügt das jüngste. Bei UDP ein paar Pakete je Verbindung aufheben.
        if (tcp) alert.Held.RemoveAll(h => h.Key == key);
        else if (alert.Held.Count(h => h.Key == key) >= 8) return;
        if (alert.Held.Count >= 64) return;
        alert.Held.Add((key, packet.ToArray(), meta));
    }

    /// <summary>Antwort aus dem Warnfenster. Mit <paramref name="rule"/> wird die Entscheidung als Regel gemerkt. Hat sich die Nachfrage schon
    /// erledigt (Regel, Liste, Betriebsart, Profil oder eine frühere Antwort), ändert eine verspätete Antwort nichts, auch keine Regel.</summary>
    public void Resolve(long alertId, bool allow, Rule? rule)
    {
        var todo = new Aftermath();
        (string, long)? snapshot = null;
        RuleSet before, after;
        bool filtering;
        lock (_gate)
        {
            if (_alerts.Find(a => a.Id == alertId) is not { } alert) return;
            before = _rules;
            if (rule != null)
            {
                // „Bis zum Beenden“ meint den Prozess, der jetzt wartet, nicht einen, der sich inzwischen beendet hat – sonst liefe die Regel sofort ab.
                if (rule.Lifetime == LifetimeKind.UntilQuit && !_procs.IsAlive(rule.QuitPid)) rule.QuitPid = alert.LastPid;
                // Gleichartige Regel vorhanden (nur andere Gegenstelle)? Dann kommt die neue Gegenstelle dorthin, statt dass je
                // Nachfrage eine weitere Regel entsteht; überflüssig gewordene Regeln entfallen.
                rule = RuleCleanup.Absorb(_store.Rules, rule);
                Rebuild();
            }
            // „Einmal“ hat keine Frist; eine befristete Regel begrenzt auch das gemerkte Urteil.
            Finish(alert, allow, rule?.Describe() ?? Loc.T("Einmalige Entscheidung", "One-time decision"), rule?.Lifetime == LifetimeKind.Timed ? rule.Expires : null, null, todo);
            if (rule != null)
            {
                Reevaluate(todo);
                RefreshHistory();
                snapshot = _store.Snapshot();
            }
            after = _rules;
            filtering = _store.Settings.FilterEnabled;
        }
        if (snapshot is { } snap) _store.Write(snap);
        Send(todo);
        if (rule != null && filtering) RulesApplied?.Invoke(before, after);
        if (rule != null) RulesChanged?.Invoke();
        AlertsChanged?.Invoke();
    }

    /// <summary>Nachfrage abschließen: Urteil für alle wartenden Verbindungen merken, aufgehobene Pakete freigeben oder abweisen, Zeilen des
    /// Netzwerkmonitors nachziehen. <paramref name="list"/>: die Blockliste, die entschieden hat.</summary>
    private void Finish(PendingAlert alert, bool allow, string reason, DateTime? until, string? list, Aftermath todo)
    {
        var now = _now();
        foreach (var key in alert.Waiting.Keys)
            if (_heldFlows.Remove(key, out var held))
                _flows[key] = new Flow
                {
                    Owner = held.Owner, Allow = allow, Generation = _generation, Expires = now + (key.Protocol == Packet.Tcp ? TcpTtl : UdpTtl),
                    Deadline = until ?? DateTime.MaxValue,
                };
        foreach (var (key, packet, meta) in alert.Held)
        {
            var tcp = key.Protocol == Packet.Tcp;
            // Eine angehaltene, jetzt erlaubte DNS-Anfrage zählt wie eine gleich durchgelassene.
            if (allow && !tcp && !key.Incoming && key.RemotePort == 53 && Packet.TryParse(packet, out var q))
                NoteDnsQuery(q.Dst, q.SrcPort, packet.AsSpan(q.PayloadOffset));
            if (allow) todo.Packets.Add((packet, meta));
            else if (tcp && !key.Incoming && Packet.BuildReset(packet) is { } rst)
                todo.Packets.Add((rst, meta with { Outbound = false, Raw = 0 }));
        }
        _alerts.Remove(alert);
        History.Complete(alert.Id, alert.Waiting, allow, reason, list, now);
    }

    /// <summary>Nach einer Regeländerung: offene Nachfragen, die jetzt eine Regel oder Blockliste beantwortet, erledigen sich von selbst.</summary>
    private void Reevaluate(Aftermath todo)
    {
        var now = _now();
        var mode = _store.Settings.Mode;
        foreach (var alert in _alerts.ToList())
        {
            var d = _rules.Evaluate(alert.Connection, now);
            if (d.Action is { } a)
            {
                // Die wartenden Versuche sind echte Treffer der Liste, jeder zählt einmal.
                if (d.Blocklist is { } hit && NoteListHit(hit, d, alert.Connection, now, alert.Waiting.Count) is { } warning) todo.Warnings.Add(warning);
                Finish(alert, a == RuleAction.Allow, d.Reason, d.Until, d.Blocklist?.Name, todo);
            }
            else if (mode != OperationMode.Alert || !_store.Settings.FilterEnabled)
                Finish(alert, mode != OperationMode.SilentDeny || !_store.Settings.FilterEnabled,
                       mode == OperationMode.BlockInternet ? Loc.T("Internet gesperrt – lokales Netz erlaubt", "Internet blocked – local network allowed") : Loc.T("Stiller Modus", "Silent mode"), null, null, todo);
        }
    }

    /// <summary>Räumt abgelaufene Regeln und Verbindungen weg (höchstens alle fünf Sekunden; im Paketweg, unter der Sperre).</summary>
    private void Prune(DateTime now)
    {
        if ((now - _lastPrune).Duration() < TimeSpan.FromSeconds(5)) return;
        _lastPrune = now;
        if (_flows.Count > 2000)
            foreach (var k in _flows.Where(f => !f.Value.Valid(_generation, now)).Select(f => f.Key).ToList())
                _flows.Remove(k);
        // Schreiben, Monitor anpassen und Benachrichtigen außerhalb des Paketwegs.
        if (RemoveExpired(now) is { } expired) ThreadPool.QueueUserWorkItem(_ => Announce(expired.Before, expired.Snapshot));
    }

    /// <summary>Abgelaufene Regeln wegräumen und das sofort anwenden, auch ohne Netzverkehr: Die App ruft das alle paar Sekunden. Sonst bliebe
    /// eine Verbindung, die nur eine befristete Regel erlaubt hat, nach deren Ende offen, bis irgendein neues Paket kommt.</summary>
    public void ExpireRules()
    {
        (RuleSet Before, (string, long) Snapshot)? expired;
        lock (_gate) expired = RemoveExpired(_now());
        if (expired is { } e) Announce(e.Before, e.Snapshot);
    }

    /// <summary>Entfernt abgelaufene Regeln und baut den Regelsatz neu (unter der Sperre); null = keine abgelaufen. „Before“ wertet so aus wie
    /// unmittelbar vor dem ersten Ablauf.</summary>
    private (RuleSet Before, (string, long) Snapshot)? RemoveExpired(DateTime now)
    {
        DateTime? first = null;
        var removed = _store.Rules.RemoveAll(r =>
        {
            if (r.Lifetime == LifetimeKind.Timed && r.Expires is { } end && end <= now)
            {
                if (first == null || end < first) first = end;
                return true;
            }
            return (r.Lifetime == LifetimeKind.UntilRestart && r.BootId != BootId) || (r.Lifetime == LifetimeKind.UntilQuit && !_procs.IsAlive(r.QuitPid));
        });
        if (removed == 0) return null;
        var before = first is { } at ? _rules.AsOf(at.AddTicks(-1)) : _rules;
        Rebuild();
        return (before, _store.Snapshot());
    }

    /// <summary>Nach <see cref="RemoveExpired"/>, außerhalb der Sperre: speichern, Monitor anpassen, neu verbotene Verbindungen trennen lassen –
    /// nach den Regeln, die inzwischen gelten.</summary>
    private void Announce(RuleSet before, (string, long) snapshot)
    {
        _store.Write(snapshot);
        RuleSet after;
        bool filtering;
        lock (_gate)
        {
            RefreshHistory();
            after = _rules;
            filtering = _store.Settings.FilterEnabled;
        }
        if (filtering) RulesApplied?.Invoke(before, after);
        RulesChanged?.Invoke();
    }

    /// <summary>Merkt sich eine ausgehende DNS-Anfrage, damit nur die passende Antwort Hostnamen liefert.</summary>
    private void NoteDnsQuery(IpKey server, ushort localPort, ReadOnlySpan<byte> dns)
    {
        if (dns.Length < 12 || (dns[2] & 0x80) != 0) return; // zu kurz oder selbst eine Antwort
        var id = BinaryPrimitives.ReadUInt16BigEndian(dns);
        var now = _now();
        lock (_dnsGate)
        {
            if (_dnsQueries.Count >= MaxDnsQueries)
            {
                foreach (var k in _dnsQueries.Where(q => q.Value <= now).Select(q => q.Key).ToList()) _dnsQueries.Remove(k);
                // Immer noch voll (Flut): die ältesten verdrängen, nicht alle – sonst könnte ein Programm die Anfragen
                // des Systems wegspülen und damit Hostnamen (und Blocklisten) aushebeln.
                if (_dnsQueries.Count >= MaxDnsQueries)
                    foreach (var k in _dnsQueries.OrderBy(q => q.Value).Take(MaxDnsQueries / 4).Select(q => q.Key).ToList()) _dnsQueries.Remove(k);
            }
            _dnsQueries[(server, localPort, id)] = now + DnsQueryTtl;
        }
    }

    /// <summary>Stammt die DNS-Antwort von einem DNS-Server des Systems und beantwortet sie eine beobachtete Anfrage?
    /// Sonst könnte jedes Programm (über einen eigenen DNS-Server) oder jeder im Netz einer Adresse einen falschen
    /// Namen geben – etwa „update.microsoft.com“ für einen fremden Server.</summary>
    private bool IsAnswerToOwnQuery(IpKey server, ushort localPort, ReadOnlySpan<byte> dns)
    {
        if (dns.Length < 12) return false;
        if (_dnsAnswerSources is { } sources && !sources.Contains(server)) return false;
        var id = BinaryPrimitives.ReadUInt16BigEndian(dns);
        lock (_dnsGate)
            return _dnsQueries.Remove((server, localPort, id), out var expires) && expires > _now();
    }

    /// <summary>Filter anhalten: alles Zurückgehaltene freigeben, damit nichts hängen bleibt. Gemerkt wird das nicht – wird der Filter wieder
    /// gestartet, fragt der nächste Versuch nach.</summary>
    public void ReleaseAll()
    {
        var todo = new Aftermath();
        lock (_gate)
            foreach (var alert in _alerts.ToList())
            {
                Finish(alert, true, Loc.T("Filter beendet", "Filter stopped"), null, null, todo);
                foreach (var key in alert.Waiting.Keys) _flows.Remove(key);
            }
        Send(todo);
        AlertsChanged?.Invoke();
    }
}
