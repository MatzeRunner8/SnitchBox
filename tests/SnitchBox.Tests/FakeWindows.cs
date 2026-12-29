// Windows, nachgestellt für die Frage, wem ein lokaler Port gehört: Sockets, Port-Tabellen und die Ereignisse, die WinDivert dazu meldet. Reihenfolge
// und Inhalt der Ereignisse sind mit dem echten Treiber gemessen (Windows 11 26300, WinDivert 2.2.2).
using System.Diagnostics;
using System.Net;
using SnitchBox.Core;
using static TestPackets;

sealed class FakeSocket
{
    public required int Pid;
    public required bool Tcp, V4, V6, Loopback;
    public required ushort Port;
    public ulong Endpoint, Connection;
    /// <summary>Das letzte Paket ist spätestens dann entstanden; 0 = noch offen.</summary>
    public long Closed;
    /// <summary>TCP: die Gegenstelle der Verbindung.</summary>
    public (IpKey Address, ushort Port) Remote;
    /// <summary>Gegenstellen, mit denen Windows den Socket schon verbunden hat: Dafür gibt es kein weiteres Ereignis.</summary>
    public readonly HashSet<(IpKey Address, ushort Port)> Peers = [];
    /// <summary>TCP: angenommene Verbindungen, jede mit eigener Nummer.</summary>
    public readonly List<(ulong Endpoint, (IpKey Address, ushort Port) Remote)> Accepted = [];
}

sealed class FakeWindows : IPortTable, IProcessLookup
{
    private const ulong Injector4 = 74, Injector6 = 85;
    private long _ticks = 1000 * Stopwatch.Frequency;
    private DateTime _time = new(2026, 12, 27, 12, 0, 0);
    private ulong _endpoint = 1000;
    private readonly HashSet<(bool, ushort, IpKey, ushort)> _injected = [];
    private bool _watched = true;

    public readonly PortOwners Ports;
    public readonly Store Store = new();
    public readonly FirewallEngine Engine;
    /// <summary>Laufende Programme: Prozessnummer → Pfad.</summary>
    public readonly Dictionary<int, string> Programs = [];
    public readonly List<FakeSocket> Open = [];
    public readonly List<byte[]> Injected = [];
    public int TableReads, Waits;
    /// <summary>Ereignisse, die noch niemand abgeholt hat; null = sie kommen sofort an.</summary>
    public List<SocketEvent>? Queue;
    /// <summary>Ob vergebliches Warten die Uhr weiterlaufen lässt.</summary>
    public bool WaitingTakesTime;

    public FakeWindows(OperationMode mode, int wait, params Rule[] rules)
    {
        // Ohne Wartezeit: Während der Paket-Thread wartet, holt der Socket-Thread das nächste Ereignis ab.
        Ports = new PortOwners(this, () => ++_ticks, wait > 0 ? null : NextEvent) { WaitMs = wait > 0 ? wait : 15 };
        Store.Settings.Mode = mode;
        Store.Rules.AddRange(rules);
        Engine = new FirewallEngine(Store, this, "boot", () => _time) { Injector = (p, _) => Injected.Add(p) };
        Ports.Reset(events: true);
    }

    private bool NextEvent(int ms)
    {
        Waits++;
        if (Queue is { Count: > 0 }) return DeliverOne();
        if (WaitingTakesTime) Pass(ms / 1000.0);
        return false;
    }

    public void Pass(double seconds)
    {
        _ticks += (long)(seconds * Stopwatch.Frequency);
        _time = _time.AddSeconds(seconds);
    }

    /// <summary>Filter anhalten und neu starten; <paramref name="between"/> geschieht, während niemand zuhört.</summary>
    public void Restart(Action? between = null, bool events = true)
    {
        _watched = false;
        between?.Invoke();
        _injected.Clear();
        _watched = events;
        Ports.Reset(events);
    }

    /// <summary>Der Socket-Thread holt nach, was in der Warteschlange steht.</summary>
    public void Deliver()
    {
        var waiting = Queue ?? [];
        Queue = null;
        foreach (var e in waiting) Ports.Handle(e);
    }

    /// <summary>Was in <paramref name="happens"/> gemeldet wird, braucht so lange, dass auch Warten nicht hilft. Rückgabe: diese Ereignisse.</summary>
    public List<SocketEvent> Delayed(Action happens)
    {
        var late = Queue = [];
        happens();
        Queue = null;
        return late;
    }

    /// <summary>Er holt nur das älteste Ereignis ab.</summary>
    public bool DeliverOne()
    {
        var e = Queue![0];
        Queue.RemoveAt(0);
        Ports.Handle(e);
        return true;
    }

    /// <summary>Uhr, mit der der Treiber Pakete und Ereignisse stempelt.</summary>
    public long Tick() => ++_ticks;

    /// <summary><paramref name="connection"/>: Nummer der TCP-Verbindung, um die es geht; sie gehört zum Socket.</summary>
    private void Raise(SocketEventKind kind, FakeSocket s, bool v6, (IpKey Address, ushort Port) remote = default, ulong connection = 0, int? pid = null, ulong? endpoint = null)
    {
        if (!_watched) return;
        var e = new SocketEvent(kind, s.Tcp, v6, s.Port, pid ?? s.Pid, endpoint ?? (connection != 0 ? connection : s.Endpoint), connection != 0 ? s.Endpoint : 0, remote.Address, remote.Port, s.Loopback, ++_ticks);
        if (Queue != null) Queue.Add(e);
        else Ports.Handle(e);
    }

    public FakeSocket Bind(int pid, ushort port, bool tcp = false, bool v4 = true, bool v6 = false, bool loopback = false)
    {
        var s = new FakeSocket { Pid = pid, Tcp = tcp, V4 = v4, V6 = v6, Loopback = loopback, Port = port, Endpoint = ++_endpoint };
        if (v4) Raise(SocketEventKind.Bind, s, false);
        if (v6) Raise(SocketEventKind.Bind, s, true);
        Open.Add(s);
        return s;
    }

    /// <summary>Zur ersten Sendung an eine Gegenstelle meldet Windows „verbunden“ – vor dem Paket.</summary>
    public void Announce(FakeSocket s, string remote, ushort remotePort = 5000)
    {
        var peer = (Address: IpKey.From(IPAddress.Parse(remote)), remotePort);
        if (s.Tcp && s.Connection == 0) (s.Remote, s.Connection) = (peer, ++_endpoint);
        if (s.Peers.Add(peer)) Raise(SocketEventKind.Connect, s, !peer.Address.IsV4, peer, s.Connection);
    }

    public Verdict Send(FakeSocket s, string remote, ushort remotePort = 5000)
    {
        Announce(s, remote, remotePort);
        return Packet(s, remote, remotePort);
    }

    /// <summary>Senden und sofort schließen: Bis das Paket an der Reihe ist, sind alle Ereignisse schon da.</summary>
    public Verdict SendAndClose(FakeSocket s, string remote, ushort remotePort = 5000)
    {
        Announce(s, remote, remotePort);
        Close(s);
        return Packet(s, remote, remotePort);
    }

    /// <summary>Nur das Paket, ohne Ereignis: eine Wiederholung oder ein Nachzügler, der erst nach dem Schließen ausgewertet wird.
    /// <paramref name="time"/>: wann es entstanden ist, 0 = jetzt.</summary>
    public Verdict Packet(FakeSocket s, string remote, ushort remotePort = 5000, long time = 0)
    {
        if (time == 0) time = s.Closed != 0 ? s.Closed : Tick();
        var address = IpKey.From(IPAddress.Parse(remote));
        var v6 = !address.IsV4;
        var segment = s.Tcp ? TcpSyn(s.Port, remotePort, 1) : UdpSeg(s.Port, remotePort, [1, 2, 3]);
        var protocol = (byte)(s.Tcp ? 6 : 17);
        var packet = v6 ? TestPackets.V6(protocol, "2001:db8::10", remote, segment) : TestPackets.V4(protocol, "192.168.1.10", remote, segment);
        var verdict = Engine.Process(packet, new PacketMeta(true, v6, 1, 0, Time: time), out _);
        // Das wieder eingespeiste Paket meldet Windows als neue Verbindung des Kerns, von einem Socket des Treibers.
        if (verdict == Verdict.Pass && _injected.Add((s.Tcp, s.Port, address, remotePort)))
            Raise(SocketEventKind.Connect, s, v6, (address, remotePort), pid: PortOwners.SystemPid, endpoint: v6 ? Injector6 : Injector4);
        return verdict;
    }

    /// <summary>Paket von einer neuen Gegenstelle trifft bei diesen Sockets ein (Multicast: bei allen am Port).</summary>
    public void Receive(string remote, ushort remotePort, params FakeSocket[] sockets)
    {
        var peer = (Address: IpKey.From(IPAddress.Parse(remote)), remotePort);
        foreach (var s in sockets.Where(s => s.Peers.Add(peer)))
        {
            if (s.Tcp) s.Accepted.Add((++_endpoint, peer));
            Raise(SocketEventKind.Accept, s, !peer.Address.IsV4, peer, s.Tcp ? _endpoint : 0);
        }
    }

    /// <summary>TCP: Die angenommenen Verbindungen enden, der Lauscher bleibt.</summary>
    public void CloseAccepted(FakeSocket s)
    {
        foreach (var (endpoint, remote) in s.Accepted) Raise(SocketEventKind.Close, s, !remote.Address.IsV4, remote, endpoint);
        s.Accepted.Clear();
    }

    public void Close(FakeSocket s)
    {
        Open.Remove(s);
        s.Closed = Tick();
        if (s.Connection != 0) Raise(SocketEventKind.Close, s, !s.Remote.Address.IsV4, s.Remote, s.Connection);
        // Windows meldet das Schließen je Adressfamilie, bei UDP doppelt.
        if (s.V6) Raise(SocketEventKind.Close, s, true);
        if (s.V4) Raise(SocketEventKind.Close, s, false);
        if (!s.Tcp) Raise(SocketEventKind.Close, s, s.V6);
    }

    /// <summary>Programm beenden: Seine Sockets schließen sich.</summary>
    public void Quit(int pid)
    {
        foreach (var s in Open.Where(s => s.Pid == pid).ToList()) Close(s);
        Programs.Remove(pid);
    }

    public Dictionary<ushort, List<int>> Udp(bool v6)
    {
        var turned = ++TableReads % 2 == 0; // in welcher Reihenfolge Windows die Besitzer nennt, ist nicht zugesichert
        return Open.Where(s => !s.Tcp && !s.Loopback && (v6 ? s.V6 : s.V4)).GroupBy(s => s.Port)
            .ToDictionary(g => g.Key, g => g.Select(s => s.Pid).Distinct().OrderBy(pid => turned ? -pid : pid).ToList());
    }

    public int Tcp(bool v6, ushort port, IpKey remote, ushort remotePort)
    {
        TableReads++;
        return Open.Find(s => s.Tcp && s.Port == port && s.Remote == (remote, remotePort))?.Pid ?? 0;
    }

    public ProcessInfo Find(bool tcp, ushort localPort, IpKey remote, ushort remotePort, bool incoming, int remembered = 0, long time = 0)
    {
        var pid = incoming ? 0 : Ports.Find(tcp, !remote.IsV4, localPort, remote, remotePort, remembered, time);
        return new ProcessInfo(pid, Programs.GetValueOrDefault(pid, ""));
    }

    public bool IsAlive(int pid) => Programs.ContainsKey(pid);
    public long PortVersion(bool tcp, bool v6, ushort localPort, long time) => Ports.Version(tcp, v6, localPort, time);
    public List<ConnectionRecord> Rows => Engine.History.Snapshot();
}
