// Welchem Programm gehört ein lokaler Port? Ausgewertet werden die Socket-Ereignisse des Treibers und die Port-Tabellen von Windows; beides wird
// hereingereicht, damit sich die Zuordnung ohne Treiber prüfen lässt.
using System.Diagnostics;

namespace SnitchBox.Core;

public enum SocketEventKind { Bind, Connect, Listen, Accept, Close }

/// <summary>Meldung des Treibers zu einem Socket. <paramref name="Endpoint"/>: die Nummer, die Windows dem Socket gibt, vom Binden bis zum Schließen
/// dieselbe (0 = nicht genannt); eine TCP-Verbindung hat eine eigene und nennt den Socket, zu dem sie gehört, als <paramref name="Parent"/>.
/// <paramref name="Loopback"/>: der Socket hängt an 127.x oder ::1. <paramref name="Time"/>: Zeitpunkt in Stopwatch-Takten.</summary>
public readonly record struct SocketEvent(SocketEventKind Kind, bool Tcp, bool V6, ushort Port, int Pid, ulong Endpoint, ulong Parent,
    IpKey Remote, ushort RemotePort, bool Loopback, long Time);

/// <summary>Die Port-Tabellen von Windows.</summary>
public interface IPortTable
{
    /// <summary>Besitzer je lokalem UDP-Port einer Adressfamilie – mehrere, wenn sich Programme den Port teilen –, ohne Sockets, die nur am eigenen
    /// Rechner erreichbar sind.</summary>
    Dictionary<ushort, List<int>> Udp(bool v6);

    /// <summary>Besitzer der TCP-Verbindung von diesem lokalen Port zu genau dieser Gegenstelle, 0 = keine.</summary>
    int Tcp(bool v6, ushort port, IpKey remote, ushort remotePort);
}

/// <summary>Merkt sich aus den Socket-Ereignissen, welche Programme einen lokalen Port halten und an wen sie senden. Die Portnummer allein genügt
/// nicht: IPv4 und IPv6 zählen getrennt (zwei Programme können dieselbe Nummer halten), und einen UDP-Port können sich Programme auch innerhalb
/// einer Adressfamilie teilen. Dann entscheidet, wer sich mit dieser Gegenstelle verbunden hat. Pakete und Ereignisse kommen auf getrennten Wegen an,
/// mal das eine, mal das andere zuerst; der Treiber stempelt beide mit derselben Uhr, und gefragt wird immer nach dem Zeitpunkt des Pakets. Wo die
/// Ereignisse nichts sagen (Sockets von vor dem Filterstart) oder nicht verlässlich sind (sie hinken hinterher oder fehlen), entscheidet die
/// Port-Tabelle.</summary>
/// <param name="table">Die Port-Tabellen von Windows.</param>
/// <param name="clock">Uhr, mit der auch der Treiber stempelt (nur für Tests eine andere).</param>
/// <param name="wait">Wartet höchstens so viele Millisekunden auf das nächste Ereignis (nur für Tests etwas anderes).</param>
public sealed class PortOwners(IPortTable table, Func<long>? clock = null, Func<int, bool>? wait = null)
{
    /// <summary>Windows-Kern („System“).</summary>
    public const int SystemPid = 4;
    private static readonly long Second = Stopwatch.Frequency;
    // Rückstand der Ereignisse, ab dem die Port-Tabellen Vorrang haben: Ein „geschlossen“ könnte noch warten.
    private static readonly long LagLimit = Second / 10;
    // Ein so alter oder so langer Rückstand, dass der Treiber womöglich schon Ereignisse verworfen hat (er hält 4096 bis 16384, höchstens 8 s lang).
    private static readonly long LossLag = 4 * Second;
    private const int LossCount = 4000;
    // So lange gilt ein Ereignis zu genau dieser Verbindung ohne Blick in die Port-Tabelle.
    private static readonly long Fresh = 2 * Second;
    // So lange nach dem Schließen gehört ein Paket, das sonst niemandem zuzuordnen ist, noch zu diesem Socket, Datenmengen etwas länger.
    private static readonly long ClosedFor = 5 * Second, CountedFor = 10 * Second;
    // Auch ohne Ereignis wird Gemerktes so oft gegen die Port-Tabelle geprüft, falls eines verloren ging.
    private static readonly long Recheck = 5 * Second;
    private const int MaxLinks = 32, MaxGone = 8;

    /// <summary>So lange wartet eine Suche höchstens auf ein Ereignis, das dem Paket hinterherhinkt.</summary>
    public int WaitMs { get; init; } = 15;

    private readonly Func<long> _now = clock ?? Stopwatch.GetTimestamp;
    private readonly object _gate = new();
    private readonly Dictionary<int, Port> _ports = [];
    // Offene Sockets, die sich gemeldet haben: (Nummer, Port) → Prozess.
    private readonly Dictionary<(ulong Endpoint, int Port), int> _sockets = [];
    private readonly Queue<(int Port, long Time)> _closed = new();
    // Letzter Wechsel je UDP-Port (erst IPv4, dann IPv6), siehe Version. Eigenes Feld, weil jedes UDP-Paket danach fragt.
    private readonly long[] _changed = new long[2 * 65536];
    private readonly Snapshot?[] _udp = new Snapshot?[2];
    private volatile bool _late = true;
    private int _overdue;
    private bool _lost;
    private long _asked;
    private int _awaited = -1;
    private long _waitedSince, _waited;

    private sealed class Port
    {
        public readonly List<Holder> Holders = new(1);
        public readonly List<Link> Links = new(1);
        public int Events;
        public long Changed;
        /// <summary>Wer am Port zuletzt Sockets geschlossen hat und wann; der letzte steht hinten.</summary>
        public readonly List<(Holder Was, long Until)> Gone = new(1);
        /// <summary>Steht in der Warteschlange der Ports, die bald vergessen werden können.</summary>
        public bool Queued;

        /// <summary>Kein Socket mehr offen, von dem die Ereignisse wüssten.</summary>
        public bool Idle => Holders.TrueForAll(h => h.Sockets == 0);
        public int IndexOf(int pid) => Holders.FindIndex(h => h.Pid == pid);
        public Holder Of(int pid) => IndexOf(pid) is >= 0 and var i ? Holders[i] : new Holder(pid, 0, Unknown);

        public void Leave(int pid, long until)
        {
            var was = IndexOf(pid) >= 0 ? Of(pid) : Gone.FindLast(g => g.Was.Pid == pid).Was with { Pid = pid };
            var i = Gone.FindIndex(g => g.Was.Pid == pid && g.Was.Since == was.Since);
            if (i >= 0 || Gone.Count >= MaxGone) Gone.RemoveAt(Math.Max(i, 0));
            Gone.Add((was, until));
        }

        /// <summary>Der Socket ist nicht mehr verbunden; true, wenn er es war.</summary>
        public bool Unlink(ulong socket, long time)
        {
            var linked = false;
            for (var i = 0; i < Links.Count; i++)
            {
                if (Links[i].Socket != socket || Links[i].ClosedAt != 0) continue;
                Links[i] = Links[i] with { ClosedAt = time };
                linked = true;
            }
            return linked;
        }

        /// <summary>Platz für eine weitere Verbindung: Es weicht eine geschlossene, sonst eine des Programms, das hier die meisten hat – so kann keines
        /// die der anderen verdrängen.</summary>
        public void MakeRoom()
        {
            var i = Links.FindIndex(l => l.ClosedAt != 0);
            if (i < 0)
            {
                var most = Holders.Count == 1 ? Links[0].Pid : Links.GroupBy(l => l.Pid).MaxBy(g => g.Count())!.Key;
                i = Links.FindIndex(l => l.Pid == most);
                if (IndexOf(most) is >= 0 and var h) Holders[h] = Holders[h] with { Partial = true };
            }
            Links.RemoveAt(i);
        }

        /// <summary>Abgleich mit der Port-Tabelle: Wen nur sie kannte und sie nicht mehr nennt, der hat inzwischen geschlossen; über die anderen
        /// entscheiden die Ereignisse.</summary>
        public void Adopt(List<int> pids, long time)
        {
            foreach (var h in Holders.FindAll(h => h.Sockets == 0 && !pids.Contains(h.Pid)))
            {
                if (!Gone.Exists(g => g.Was.Pid == h.Pid && g.Was.Since == h.Since)) Leave(h.Pid, time); // sonst nannte ein Ereignis den Zeitpunkt
                Holders.Remove(h);
            }
            foreach (var pid in pids)
                if (IndexOf(pid) < 0) Holders.Add(new Holder(pid, 0, Unknown)); // sein Ereignis steht noch aus
        }
    }

    private const long Unknown = long.MaxValue;

    /// <summary>Programm mit offenen Sockets am Port; gezählt sind nur die, die sich gemeldet haben. <paramref name="Since"/> 0: Es hielt ihn schon
    /// vor dem Filterstart. Dann (und bei <see cref="Unknown"/>) weiß nur die Port-Tabelle, wie viele es noch hat. <paramref name="Partial"/>: Es hat
    /// mehr offene Verbindungen, als hier vermerkt sind.</summary>
    private readonly record struct Holder(int Pid, int Sockets, long Since, bool Partial = false);

    /// <summary>Ein Socket hat sich mit einer Gegenstelle verbunden (bei UDP: das erste Paket an sie gesendet oder von ihr bekommen).
    /// <paramref name="Sure"/>: Er allein ist der Absender. Unsicher sind Empfangenes und Multicast – das betrifft jeden, der sich den Port teilt.</summary>
    private readonly record struct Link(ulong Socket, int Pid, IpKey Remote, ushort RemotePort, bool Sure, long Time, long ClosedAt = 0);

    private sealed record Snapshot(long Time, Dictionary<ushort, List<int>> Owners);

    /// <summary>So viele Ports und offene Sockets sind vermerkt.</summary>
    internal (int Ports, int Sockets) Size
    {
        get
        {
            lock (_gate) return (_ports.Count, _sockets.Count);
        }
    }

    private static int Index(bool tcp, bool v6, ushort port) => (tcp ? 131072 : 0) + (v6 ? 65536 : 0) + port;

    /// <summary>Filterstart: Was vorher war, gilt nicht mehr. <paramref name="events"/>: Der Treiber meldet Socket-Ereignisse.</summary>
    public void Reset(bool events)
    {
        lock (_gate) Restart(events);
    }

    private void Restart(bool events)
    {
        _ports.Clear();
        _sockets.Clear();
        _closed.Clear();
        _udp[0] = _udp[1] = null;
        var now = _now();
        for (var i = 0; i < _changed.Length; i++) Bump(i, now);
        _late = !events;
        _lost = false;
        _overdue = 0;
        if (!events) return;
        // Was jetzt schon offen ist, meldet der Treiber nicht mehr.
        foreach (var v6 in new[] { false, true })
        {
            var shot = _udp[v6 ? 1 : 0] = new Snapshot(_now(), table.Udp(v6));
            foreach (var (port, pids) in shot.Owners) (_ports[Index(false, v6, port)] = new Port()).Holders.AddRange(pids.Select(pid => new Holder(pid, 0, 0)));
        }
    }

    public void Handle(in SocketEvent e)
    {
        lock (_gate)
        {
            // Verspätete Ereignisse stimmen ja und zählen deshalb auch; nur ist bis zum Aufholen ungewiss, was seither geschah.
            var lag = _now() - e.Time;
            if (lag >= LagLimit)
            {
                _late = true;
                _lost |= lag >= LossLag || ++_overdue >= LossCount;
            }
            else if (_late)
            {
                if (_lost) Restart(true); // neu anfangen, statt Veraltetem zu glauben
                _late = false;
                _overdue = 0;
            }
            Sweep(e.Time);
            if (e.Port == 0 || e.Loopback) return; // wer nur an 127.x oder ::1 hängt, sendet nie nach außen
            // Eine TCP-Verbindung zählt zu ihrem Socket, eine angenommene zum Lauscher. Auf ihr eigenes Ende ist kein Verlass: Blockiert sie ein
            // anderer Filter, etwa die Windows-Firewall, meldet Windows es nie, nur das des Sockets (gemessen).
            if (e.Kind == SocketEventKind.Close && e.Parent != 0) return;
            var index = Index(e.Tcp, e.V6, e.Port);
            var number = e.Parent != 0 ? e.Parent : e.Endpoint;
            var socket = (Endpoint: number != 0 ? number : 1UL << 63 | (uint)e.Pid, index);
            if (e.Kind == SocketEventKind.Close) Close(e, socket);
            else if (!Open(e, socket)) return;
            _ports[index].Events++;
            if (_awaited != index) return;
            _awaited = -1;
            Monitor.PulseAll(_gate);
        }
    }

    private bool Open(in SocketEvent e, (ulong Endpoint, int Port) socket)
    {
        var known = _sockets.TryGetValue(socket, out var pid);
        // Jedes Paket, das WinDivert nach der Entscheidung wieder einspeist, meldet Windows noch einmal: als „verbunden“ durch PID 4, von einem
        // Socket, der an diesem Port nie gebunden wurde (gemessen mit Windows 11 26300). Das ist kein Besitzer – sonst liefe das Programm als
        // „System“, und die Werksregel „System darf zu jedem Server“ ließe es an den Regeln vorbei.
        if (!known && (e.Pid == 0 || (e.Pid == SystemPid && e.Kind is SocketEventKind.Connect or SocketEventKind.Accept))) return false;
        if (!_ports.TryGetValue(socket.Port, out var p)) _ports[socket.Port] = p = new Port();
        // Ein bekannter Socket bleibt bei seinem Programm, auch wenn Windows das Ereignis im Kern auslöst.
        if (!known || (e.Pid is not (0 or SystemPid) && e.Pid != pid))
        {
            if (known) // Nummer neu vergeben, das „geschlossen“ dazwischen fehlt
            {
                p.Unlink(socket.Endpoint, e.Time);
                Release(p, socket.Port, pid, true, e.Time);
            }
            _sockets[socket] = pid = e.Pid;
            var i = p.IndexOf(pid);
            var since = e.Kind is SocketEventKind.Bind or SocketEventKind.Listen ? e.Time : 0;
            if (i >= 0) p.Holders[i] = p.Holders[i] with { Sockets = p.Holders[i].Sockets + 1, Since = Math.Min(p.Holders[i].Since, since) };
            else
            {
                p.Holders.Add(new Holder(pid, 1, since));
                Change(p, socket.Port, e.Time);
            }
        }
        if (e.Kind is not (SocketEventKind.Connect or SocketEventKind.Accept)) return true;
        // Eine neue Gegenstelle ändert nichts an Gemerktem, solange nur ein Programm den Port hält.
        var renewed = p.Holders.Count > 1;
        for (var i = p.Links.Count - 1; i >= 0; i--)
        {
            if (p.Links[i].RemotePort != e.RemotePort || p.Links[i].Remote != e.Remote) continue;
            renewed = true;
            if (p.Links[i].Socket == socket.Endpoint) p.Links.RemoveAt(i);
        }
        var gone = e.Time - ClosedFor;
        p.Links.RemoveAll(l => l.ClosedAt != 0 && l.ClosedAt < gone);
        if (p.Links.Count >= MaxLinks) p.MakeRoom();
        p.Links.Add(new Link(socket.Endpoint, pid, e.Remote, e.RemotePort, Sure: e.Kind == SocketEventKind.Connect && !e.Remote.IsGroup, e.Time));
        if (renewed) Bump(socket.Port, e.Time);
        return true;
    }

    private void Close(in SocketEvent e, (ulong Endpoint, int Port) socket)
    {
        if (!_ports.TryGetValue(socket.Port, out var p)) _ports[socket.Port] = p = new Port();
        // Unbekannt: ein Socket von vor dem Filterstart (das Ereignis nennt sein Programm) oder die zweite Meldung – Windows meldet das Schließen
        // eines UDP-Sockets doppelt.
        var known = _sockets.Remove(socket, out var pid);
        if (!known) pid = e.Pid == SystemPid ? 0 : e.Pid;
        if (p.Unlink(socket.Endpoint, e.Time) && p.Holders.Count > 1) Bump(socket.Port, e.Time); // an seine Gegenstellen sendet jetzt vielleicht nur noch ein anderer
        if (pid != 0) p.Leave(pid, e.Time);
        Release(p, socket.Port, pid, known, e.Time);
        if (p.Idle) Enqueue(p, socket.Port, e.Time);
    }

    /// <summary>Ein Socket des Programms ist zu; <paramref name="known"/>: Er war gezählt. Ob es noch andere aus der Zeit vor dem Filterstart hat,
    /// sagt beim nächsten Nachsehen die Port-Tabelle – die gibt es so nur für UDP.</summary>
    private void Release(Port p, int index, int pid, bool known, long time)
    {
        var i = p.IndexOf(pid);
        var sockets = i >= 0 ? p.Holders[i].Sockets - (known ? 1 : 0) : 0;
        if (i >= 0 && (sockets > 0 || (p.Holders[i].Since is 0 or Unknown && index < _changed.Length))) p.Holders[i] = p.Holders[i] with { Sockets = sockets };
        else if (i >= 0) p.Holders.RemoveAt(i);
        if (sockets <= 0 || !known) Change(p, index, time);
    }

    private void Change(Port p, int index, long time)
    {
        p.Changed = time;
        Bump(index, time);
    }

    private void Bump(int index, long time)
    {
        if (index < _changed.Length) Volatile.Write(ref _changed[index], Math.Max(time, _changed[index] + 1)); // jeder Wechsel ein anderer Wert
    }

    private void Enqueue(Port p, int index, long time)
    {
        if (!p.Queued) _closed.Enqueue((index, time));
        p.Queued = true;
    }

    /// <summary>Vergisst Ports, an denen seit einer Weile kein Socket mehr offen ist.</summary>
    private void Sweep(long now)
    {
        while (_closed.TryPeek(out var c) && now - c.Time > CountedFor)
        {
            _closed.Dequeue();
            var p = _ports[c.Port];
            p.Queued = false;
            if (!p.Idle) continue;
            if (p.Holders.Count > 0)
            {
                // Vielleicht ist noch ein Socket von vor dem Filterstart offen.
                var v6 = c.Port >= 65536 ? 1 : 0;
                if (_udp[v6] is not { } shot || shot.Time <= p.Changed) _udp[v6] = shot = new Snapshot(now, table.Udp(v6 == 1));
                p.Adopt(shot.Owners.GetValueOrDefault((ushort)c.Port) ?? [], shot.Time);
            }
            if (p.Holders.Count > 0) continue;
            if (p.Gone.Exists(g => now - g.Until <= CountedFor)) Enqueue(p, c.Port, now);
            else _ports.Remove(c.Port);
        }
    }

    /// <summary>Ändert sich, sobald der Port den Besitzer gewechselt haben kann, und zur Sicherheit alle paar Sekunden. Einen eigenen Wert bekommt, was
    /// jedes Mal neu zu suchen ist: Pakete von vor dem letzten Wechsel und alles über TCP – dort wird nur der Verbindungsaufbau geprüft, und den nennt
    /// die Port-Tabelle genau. <paramref name="time"/>: Zeitpunkt des Pakets, 0 = jetzt.</summary>
    public long Version(bool tcp, bool v6, ushort port, long time = 0)
    {
        if (tcp) return Interlocked.Increment(ref _asked);
        var now = _now();
        if (_late) return ~(now / Second);
        var changed = Volatile.Read(ref _changed[Index(false, v6, port)]);
        if (time != 0 && time < changed) return long.MinValue + Interlocked.Increment(ref _asked);
        return changed << 12 | (now / Recheck & 0xFFF);
    }

    /// <summary>Programm, von dem ein ausgehendes Paket stammt; 0 = nicht festzustellen. <paramref name="remembered"/>: Programm, für das über diese
    /// Verbindung schon entschieden ist. Hält es den Port noch, bleibt es dabei, solange kein anderes sich mit derselben Gegenstelle verbindet; ist
    /// der Port schon frei (Nachzügler), kommt 0. <paramref name="time"/>: Zeitpunkt des Pakets, 0 = jetzt.</summary>
    public int Find(bool tcp, bool v6, ushort port, IpKey remote, ushort remotePort, int remembered = 0, long time = 0)
    {
        if (time == 0) time = _now();
        return tcp ? FindTcp(v6, port, remote, remotePort, remembered, time) : FindUdp(v6, port, remote, remotePort, remembered, time);
    }

    private int FindTcp(bool v6, ushort port, IpKey remote, ushort remotePort, int remembered, long time)
    {
        var index = Index(true, v6, port);
        var until = 0L;
        while (true)
        {
            var seen = Look(index, remote, remotePort, 0, time);
            // War über diese Verbindung schon entschieden, hat sie vielleicht einen neuen Besitzer, dessen Ereignis noch aussteht.
            if (seen.Fresh && (seen.Past || remembered == 0)) return seen.Pid;
            var open = seen.Pid != 0 && !seen.Closed;
            var listed = table.Tcp(v6, port, remote, remotePort);
            if (listed != 0)
            {
                // Nennen die Ereignisse jemand anderen, ist noch eines unterwegs.
                if (open && seen.Pid != listed && Await(index, seen.Events, ref until) == true) continue;
                return listed;
            }
            if (open) return seen.Pid;
            // Die Verbindung ist noch nicht gemeldet und schon wieder weg, oder zu einer anderen Gegenstelle als gemeldet (umgeschrieben, etwa durch
            // einen Virenschutz): Dann genügt, dass nur einer den Port hält.
            if (Holders(index, [], time) is [var only]) return only;
            if (remembered != 0) return 0; // Nachzügler
            if (Await(index, seen.Events, ref until) != true) return seen.Closed ? seen.Pid : JustClosed(index, ClosedFor, time);
        }
    }

    private int FindUdp(bool v6, ushort port, IpKey remote, ushort remotePort, int remembered, long time)
    {
        var index = Index(false, v6, port);
        var until = 0L;
        var again = false;
        while (true)
        {
            if (remembered == 0 && Look(index, remote, remotePort, 0, time) is { Fresh: true } sight) return sight.Pid; // der Regelfall
            var listed = Listed(v6, port, index, current: remembered == 0 || again);
            var seen = Look(index, remote, remotePort, remembered, time); // erst jetzt: Wer nicht mehr in der Tabelle steht, zählt nicht mehr
            if (seen.Fresh) return seen.Pid;
            var holders = Holders(index, listed, time);
            var open = seen.Pid != 0 && !seen.Closed;
            if (open && (holders.Count == 0 || holders.Contains(seen.Pid))) return seen.Pid;
            // Kein Verbinden vermerkt: Dann war es einer, dessen Verbindungen nicht alle vermerkt sind.
            var (hidden, complete) = Hidden(index, holders);
            if (complete && !open && hidden.Contains(remembered)) return remembered;
            if (complete && !open && remembered == 0 && holders.Count == 1 && hidden.Count == 1) return holders[0];
            // Sonst ist das Ereignis noch unterwegs: Es kann einen Wimpernschlag nach dem Paket eintreffen.
            var came = Await(index, seen.Events, ref until);
            if (came == true) continue;
            // Kam keines, bestand die Verbindung schon vor dem Filterstart – dann bleibt es beim Gemerkten, sonst war es am ehesten, wer den Port am
            // längsten hält.
            if (came == false && hidden.Count > 0) return hidden.Contains(remembered) ? remembered : Pick(index, hidden, oldest: true);
            // Niemand hält ihn: Vielleicht hat ihn eben erst jemand bekommen, und die Tabelle weiß es inzwischen.
            if (came == false && holders.Count == 0 && !again)
            {
                again = true;
                continue;
            }
            // Oder es lässt noch länger auf sich warten: Gesendet hat jedenfalls, wer den Port hielt.
            if (holders.Contains(remembered)) return remembered;
            if (holders.Count > 0) return Pick(index, holders, oldest: false);
            var last = seen.Closed ? seen.Pid : JustClosed(index, ClosedFor, time);
            return last == remembered ? 0 : last;
        }
    }

    /// <summary>Was die Ereignisse zum Absender sagen. <paramref name="Closed"/>: Sein Socket war schon zu, als das Paket entstand – dann war es wohl
    /// ein anderer. <paramref name="Past"/>: Inzwischen ist er zu. <paramref name="Fresh"/>: Es gilt ohne Blick in die Port-Tabelle.</summary>
    private readonly record struct Sight(int Pid, bool Closed, bool Past, bool Fresh, int Events);

    /// <summary>Wer war, als das Paket entstand, mit dieser Gegenstelle verbunden?</summary>
    private Sight Look(int index, IpKey remote, ushort remotePort, int remembered, long time)
    {
        lock (_gate)
        {
            if (!_ports.TryGetValue(index, out var p)) return default;
            Link open = default, heard = default, closed = default;
            var since = Unknown;
            foreach (var l in p.Links)
            {
                if (l.RemotePort != remotePort || l.Remote != remote || l.Time > time) continue;
                if (l.ClosedAt != 0 && l.ClosedAt < time)
                {
                    // Am ehesten der, über den zuletzt entschieden wurde, sonst der, der zuletzt geschlossen hat.
                    if (time - l.ClosedAt <= ClosedFor && (closed.Pid == 0 || l.Pid == remembered || (closed.Pid != remembered && l.ClosedAt >= closed.ClosedAt))) closed = l;
                }
                else if (l.Sure) open = l.Time >= open.Time ? l : open; // mehrere: am ehesten sendet, wer sich zuletzt verbunden hat
                else if (p.Of(l.Pid).Since is var held && (heard.Pid == 0 || held < since || (held == since && l.Pid < heard.Pid))) (heard, since) = (l, held);
            }
            // Unsicher: am ehesten sendet, wer den Port am längsten hält (Windows selbst beantwortet mDNS, nicht der eben gestartete Browser).
            // Das gemerkte Programm bleibt es, wenn es verbunden sein kann, ohne dass es hier vermerkt ist – bei Multicast nur als das ältere.
            var mine = p.Of(remembered);
            if (heard.Pid != 0 && (mine.Since == 0 || (mine.Partial && (mine.Since <= since || !remote.IsGroup)))) heard = heard with { Pid = remembered };
            var best = open.Pid != 0 ? open : heard;
            if (best.Pid != 0) return new Sight(best.Pid, false, best.ClosedAt != 0, !_late && (best.ClosedAt != 0 || _now() - best.Time < Fresh), p.Events);
            // Kein Verbinden vermerkt: Dann war es einer, den die Ereignisse nicht vollständig kennen. Hat das gemerkte Programm den Port inzwischen
            // abgegeben, war es sein letztes Paket; ein anderes kommt nur infrage, wenn ihn sonst keiner hält.
            var left = p.Gone.FindAll(g => g.Until >= time && Hidden(g.Was)).ConvertAll(g => g.Was.Pid);
            if (left.Contains(remembered)) return new Sight(remembered, false, true, !_late, p.Events);
            if (left.Count > 0 && !p.Holders.Exists(Hidden)) return new Sight(left[^1], false, true, !_late, p.Events);
            return new Sight(closed.Pid, closed.Pid != 0, closed.Pid != 0, false, p.Events);

            bool Hidden(Holder h) => h.Since <= time && (h.Since == 0 || h.Partial);
        }
    }

    /// <summary>Wer den Port hielt, als das Paket entstand – laut Port-Tabelle oder, nennt sie niemanden, laut den Ereignissen.</summary>
    private List<int> Holders(int index, List<int> listed, long time)
    {
        lock (_gate)
        {
            if (!_ports.TryGetValue(index, out var p)) return listed;
            var pids = listed.Count > 0 ? listed : p.Holders.ConvertAll(h => h.Pid);
            return pids.FindAll(pid => p.Of(pid).Since is var since && (since <= time || since == Unknown));
        }
    }

    /// <summary>Wer davon mit Gegenstellen verbunden sein kann, die hier nicht vermerkt sind: Er hielt den Port schon vor dem Filterstart, oder es
    /// waren zu viele. <c>Complete</c>: Keinen nennt allein die Port-Tabelle – sonst stehen noch Ereignisse aus.</summary>
    private (List<int> Pids, bool Complete) Hidden(int index, List<int> pids)
    {
        lock (_gate)
        {
            if (!_ports.TryGetValue(index, out var p)) return (pids, true);
            return (pids.FindAll(pid => p.Of(pid) is { Partial: true } or { Since: 0 or Unknown }), !pids.Exists(pid => p.Of(pid).Since == Unknown));
        }
    }

    /// <summary>Eines von mehreren Programmen, die sich den Port teilen: das zuletzt dazugekommene oder das am ehesten mit einer nicht vermerkten
    /// Gegenstelle verbundene – eines mit sehr vielen Verbindungen, sonst das älteste. „System“ nur, wenn sonst keines da ist: Es hat mehr
    /// Rechte.</summary>
    private int Pick(int index, List<int> pids, bool oldest)
    {
        lock (_gate)
        {
            _ports.TryGetValue(index, out var p);
            Holder best = default;
            foreach (var pid in pids.Order()) // auch bei Gleichstand immer dasselbe, Windows sichert keine Reihenfolge zu
            {
                var h = p?.Of(pid) ?? new Holder(pid, 0, Unknown);
                var better = !oldest ? h.Since > best.Since : h.Partial != best.Partial ? h.Partial : h.Since < best.Since;
                if (best.Pid is 0 or SystemPid || (pid != SystemPid && better)) best = h;
            }
            return best.Pid;
        }
    }

    /// <summary>Wer den Port zuletzt abgegeben hat – sofern er ihn schon hatte, als das Paket entstand.</summary>
    private int JustClosed(int index, long within, long time)
    {
        lock (_gate)
        {
            if (!_ports.TryGetValue(index, out var p)) return 0;
            var now = _now();
            return p.Gone.FindLast(g => now - g.Until <= within && (g.Was.Since <= time || g.Was.Since == Unknown)).Was.Pid;
        }
    }

    /// <summary>Besitzer eines UDP-Ports laut Windows: jetzt gelesen oder, wenn es nur um Gemerktes geht, eine Abfrage für alle Ports – sofern sie den
    /// letzten Wechsel an diesem Port schon zeigt. Wer den Port schon vor dem Filterstart hielt, wird dabei vermerkt: Nur so fällt auf, wenn sich
    /// ein zweites Programm dazugesellt.</summary>
    private List<int> Listed(bool v6, ushort port, int index, bool current)
    {
        var now = _now();
        Snapshot? shot;
        lock (_gate)
        {
            shot = _udp[v6 ? 1 : 0];
            var changed = _ports.TryGetValue(index, out var p) ? p.Changed : 0;
            if (current || shot == null || shot.Time <= changed || now - shot.Time > Second / 4) shot = null;
            else if (_late && !shot.Owners.ContainsKey(port)) shot = null; // vielleicht eben erst vergeben, und kein Ereignis sagt es
        }
        if (shot == null)
        {
            shot = new Snapshot(now, table.Udp(v6)); // ohne Sperre: Der Socket-Thread soll nicht warten
            lock (_gate) _udp[v6 ? 1 : 0] = shot;
        }
        var pids = shot.Owners.GetValueOrDefault(port) ?? [];
        lock (_gate)
        {
            if (_late) return pids;
            if (!_ports.TryGetValue(index, out var p))
            {
                if (pids.Count == 0) return pids;
                _ports[index] = p = new Port();
            }
            p.Adopt(pids, shot.Time);
        }
        return pids;
    }

    /// <summary>Wartet kurz auf ein Ereignis zu diesem Port, je Suche höchstens <see cref="WaitMs"/>. Solange steht der Paket-Thread, deshalb
    /// insgesamt höchstens ein Zehntel der Zeit. True = eines ist da, false = keines kam, null = Warten geht nicht.</summary>
    private bool? Await(int index, int events, ref long until)
    {
        lock (_gate)
        {
            var start = _now();
            if (until == 0) until = start + WaitMs * Second / 1000;
            if (start - _waitedSince > Second) (_waitedSince, _waited) = (start, 0);
            if (_late || _waited >= Second / 10) return null;
            if (_ports.TryGetValue(index, out var p) && p.Events != events) return true; // gerade eben eingetroffen
            _awaited = index;
            while (_awaited == index && (until - _now()) * 1000 / Second is > 0 and var left)
                if (!(wait?.Invoke((int)left) ?? Monitor.Wait(_gate, (int)left))) break;
            var came = _awaited != index;
            _awaited = -1;
            _waited += _now() - start;
            return came;
        }
    }

    /// <summary>Programm, dem gezählte Bytes an einem Port zugeschrieben werden, laut den Ereignissen; 0 = unbekannt.</summary>
    public int Counted(bool tcp, bool v6, ushort port)
    {
        var index = Index(tcp, v6, port);
        lock (_gate)
        {
            if (_late || !_ports.TryGetValue(index, out var p)) return 0;
            if (p.Holders.Count == 1) return p.Holders[0].Pid;
            for (var i = p.Links.Count - 1; i >= 0; i--)
                if (p.Links[i].ClosedAt == 0) return p.Links[i].Pid;
            if (p.Holders.Count > 0) return p.Holders[^1].Pid;
        }
        return JustClosed(index, CountedFor, _now());
    }
}
