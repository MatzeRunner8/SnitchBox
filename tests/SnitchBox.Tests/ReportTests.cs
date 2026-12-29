// Prüfungen zum unabhängigen Prüfbericht über Build 51 (siehe docs/PRUEFBERICHT-FEHLERBEHEBUNG.md): je Befund eigene Abschnitte, jeder mit
// eigenem leeren Datenordner. Die Nummern 01–16 sind die der Befunde, V1–V7 die der weiteren Verbesserungen.
using System.Net;
using System.Net.Sockets;
using System.Text;
using SnitchBox.Core;

static partial class ReportTests
{
    private const string App = @"C:\Apps\app.exe", Svchost = @"C:\Windows\System32\svchost.exe";
    private static readonly PacketMeta Out = new(true, false, 1, 0), In = new(false, false, 1, 0);

    // Unter macOS und Linux hindert eine geöffnete Datei niemanden daran, sie zu ersetzen; diese Fälle gibt es nur unter Windows.
    private static readonly string[] OnlyOnWindows = ["06 Datei beim Aktualisieren gesperrt", "06 Import kann nicht speichern", "15 Sichern scheitert"];

    private static Action<bool, string> _check = null!;
    private static string _section = "";

    public static void Run(Action<bool, string> check)
    {
        _check = check;
        var before = Paths.Override;
        var root = Path.Combine(before ?? Path.GetTempPath(), "bericht");
        Store.ReadPause = TimeSpan.FromMilliseconds(5);
        try
        {
            foreach (var (name, body) in StoreSections().Concat(RuleSections()).Concat(TransferSections()).Concat(ListSections()).Concat(DownloadSections()).Concat(DnsSections()).Concat(MonitorSections()).Concat(AlertSections()).Concat(PortSections()).Concat(SocketSections()).Concat(BacklogSections()))
            {
                if (!OperatingSystem.IsWindows() && OnlyOnWindows.Contains(name)) continue;
                Paths.Override = Path.Combine(root, Guid.NewGuid().ToString("N")[..8]);
                Directory.CreateDirectory(Paths.Override);
                _section = name;
                // Eine Ausnahme zählt als fehlgeschlagene Prüfung; die übrigen Abschnitte laufen weiter.
                try { body(); }
                catch (Exception e) { Check(false, $"{e.GetType().Name}: {e.Message}"); }
                Settle();
            }
        }
        finally { Paths.Override = before; }
    }

    /// <summary>Wartet, bis im Hintergrund nichts mehr läuft: Dort speichert die Engine, wenn ein Paket eine befristete Regel ablaufen ließ. Auf einem
    /// ausgelasteten Rechner landete das sonst erst im Datenordner des nächsten Abschnitts.</summary>
    private static void Settle()
    {
        ThreadPool.GetMaxThreads(out var threads, out _);
        Eventually(() =>
        {
            ThreadPool.GetAvailableThreads(out var free, out _);
            return ThreadPool.PendingWorkItemCount == 0 && free == threads;
        });
    }

    private static void Check(bool ok, string what) => _check(ok, _section + ": " + what);

    private static IpKey Ip(string text) => IpKey.From(IPAddress.Parse(text));

    private static Connection Conn(string process, string remote, params string[] hosts) => new()
    {
        ProcessPath = process, Pid = 100, Direction = Direction.Outgoing, Protocol = Proto.Tcp, Remote = Ip(remote), Port = 443, Hostnames = hosts,
    };

    /// <summary>Die Schritte aus App.Start, die Konfiguration und Regeln anfassen.</summary>
    private static (Store Store, FirewallEngine Engine) StartLikeApp()
    {
        var store = Store.Load();
        FactoryRules.Ensure(store, @"C:\Windows");
        store.Save();
        var engine = new FirewallEngine(store, new FakeProcs(), "boot");
        engine.Evaluate(Conn(App, "192.0.2.1", "www.example.com"));
        return (store, engine);
    }

    private static bool Eventually(Func<bool> done)
    {
        for (var i = 0; i < 200; i++)
        {
            if (done()) return true;
            Thread.Sleep(20);
        }
        return done();
    }
}

/// <summary>Kleiner Webserver auf 127.0.0.1 für die Download-Prüfungen: feste Antwort, auf Wunsch ohne Längenangabe und in Stücken mit Pausen.</summary>
sealed class TestServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private volatile bool _stop;
    private int _requests;

    public byte[] Body = [];
    public string Status = "200 OK", ContentType = "text/plain";
    public bool SendLength = true;
    public int Chunk = int.MaxValue;
    public int PauseMs;
    public int Requests => Volatile.Read(ref _requests);
    public string Url { get; }

    public string Text { set => Body = Encoding.UTF8.GetBytes(value); }

    public TestServer()
    {
        _listener.Start();
        Url = $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/liste.txt";
        new Thread(Serve) { IsBackground = true, Name = "TestServer" }.Start();
    }

    private void Serve()
    {
        while (!_stop)
        {
            TcpClient client;
            try { client = _listener.AcceptTcpClient(); }
            catch (Exception) { return; }
            ThreadPool.QueueUserWorkItem(_ => Answer(client));
        }
    }

    private void Answer(TcpClient client)
    {
        try
        {
            using (client)
            {
                var stream = client.GetStream();
                var request = new StringBuilder();
                var one = new byte[1];
                while (!request.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal) && stream.Read(one, 0, 1) == 1) request.Append((char)one[0]);
                Interlocked.Increment(ref _requests);
                stream.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 {Status}\r\nContent-Type: {ContentType}\r\nConnection: close\r\n"
                                                     + (SendLength ? $"Content-Length: {Body.Length}\r\n" : "") + "\r\n"));
                for (var at = 0; at < Body.Length && !_stop; at += Chunk)
                {
                    stream.Write(Body, at, Math.Min(Chunk, Body.Length - at));
                    if (PauseMs > 0) Thread.Sleep(PauseMs);
                    if (Chunk == int.MaxValue) break;
                }
                stream.Flush();
                client.Client.Shutdown(SocketShutdown.Send);
                while (stream.Read(one, 0, 1) == 1) { }
            }
        }
        catch (Exception) { /* Gegenstelle hat abgebrochen – genau das prüfen manche Tests */ }
    }

    public void Dispose()
    {
        _stop = true;
        _listener.Stop();
    }
}
