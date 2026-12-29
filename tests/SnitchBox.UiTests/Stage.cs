using System.IO;
using System.Net;
using System.Reflection;
using System.Windows;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Threading;
using SnitchBox;
using SnitchBox.Core;
using static TestPackets;

/// <summary>Die App ohne Treiber: echte Fenster und Einstellungen, eine eigene Konfiguration im Prüfordner und Pakete von Hand.</summary>
internal sealed class Stage : IProcessLookup
{
    public const string Program = @"C:\Apps\app.exe";
    private static readonly PacketMeta Out = new(true, false, 1, 0);

    private readonly Dictionary<(bool Tcp, ushort Port), ProcessInfo> _ports = [];
    public readonly Store Store;
    public readonly FirewallEngine Engine;
    public readonly FilterService Service = new();
    public static App TheApp => (App)Application.Current;

    /// <summary>Was „Filter starten“ tut. Der echte Treiber darf hier nie anlaufen; ein Abschnitt, der einen Start erwartet, setzt etwas ein.</summary>
    public static Func<bool> StartFilter { get; set; } = NoFilter;
    private static bool NoFilter()
    {
        global::Program.Check(false, "der Filter sollte hier nicht starten");
        return false;
    }

    public Stage(OperationMode mode, Action<Store>? prepare = null)
    {
        StartFilter = NoFilter;
        foreach (var w in Application.Current.Windows.Cast<Window>().ToList()) w.Close();
        Pump(TimeSpan.FromMilliseconds(30));
        Paths.Override = Path.Combine(Root, Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(Paths.Override);
        Store = new Store();
        Store.Settings.Mode = mode;
        Store.Settings.FirstRunDone = true;
        prepare?.Invoke(Store);
        Store.Save();
        Engine = new FirewallEngine(Store, this, "boot");
        Set("Engine", Engine);
        Set("Service", Service);
    }

    /// <summary>Ordner dieses Prüflaufs; jeder Abschnitt bekommt darin einen eigenen Datenordner.</summary>
    public static readonly string Root = Path.Combine(Path.GetTempPath(), "snitchbox-uitest-" + Guid.NewGuid().ToString("N")[..8]);

    private static void Set(string property, object value) =>
        typeof(App).GetProperty(property, BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)!.SetValue(null, value);

    public ProcessInfo Find(bool tcp, ushort localPort, IpKey remote, ushort remotePort, bool incoming, int remembered = 0, long time = 0) =>
        _ports.TryGetValue((tcp, localPort), out var p) ? p : new ProcessInfo(0, "");
    public bool IsAlive(int pid) => false;

    /// <summary>Ein Paket eines Programms (Name über die DNS-Antwort dieses Rechners bekannt).</summary>
    public Verdict Send(ushort port, string? host = null, string remote = "198.51.100.7", bool tcp = false, string process = Program, string service = "")
    {
        if (host != null) Engine.Hosts.Add(host, [IpKey.From(IPAddress.Parse(remote))]);
        _ports[(tcp, port)] = new ProcessInfo(100, process, service);
        var packet = tcp ? V4(6, "192.168.1.10", remote, TcpSyn(port, 443, 1)) : V4(17, "192.168.1.10", remote, UdpSeg(port, 5000, [1, 2, 3]));
        return Engine.Process(packet, Out, out _);
    }

    /// <summary>Ländertabelle für die Karten; null = noch keine geladen.</summary>
    public static void UseCountries(CountryDb? table)
    {
        void Field(string name, object? value) => typeof(GeoData).GetField(name, BindingFlags.Static | BindingFlags.NonPublic)!.SetValue(null, value);
        Field("_db", table);
        Field("_tried", true);
    }

    /// <summary>Den Filter anhalten wie mit Treiber: Seine Schleife endet erst, weil angehalten wird.</summary>
    public void StopFilter(ManualResetEventSlim loop)
    {
        var stopping = Task.Run(Service.Stop);
        Thread.Sleep(100);
        loop.Set();
        stopping.Wait();
    }

    public MainWindow OpenMain(double width = 1280, double height = 780)
    {
        TheApp.ShowMain();
        var w = Application.Current.Windows.OfType<MainWindow>().Single();
        (w.MinWidth, w.MinHeight, w.Width, w.Height) = (100, 100, width, height);
        Settle(w);
        return w;
    }

    public static List<AlertWindow> Alerts => Application.Current.Windows.OfType<AlertWindow>().Where(w => w.IsVisible).ToList();

    /// <summary>Nachrichten der Oberfläche verarbeiten: so lange, bis <paramref name="done"/> zutrifft, höchstens <paramref name="limit"/>.</summary>
    public static bool Pump(TimeSpan limit, Func<bool>? done = null)
    {
        var frame = new DispatcherFrame();
        var end = Environment.TickCount64 + (long)limit.TotalMilliseconds;
        var ok = done?.Invoke() == true;
        if (ok) return true;
        var timer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(10) };
        timer.Tick += (_, _) =>
        {
            ok = done?.Invoke() == true;
            if (ok || Environment.TickCount64 >= end) frame.Continue = false;
        };
        timer.Start();
        Dispatcher.PushFrame(frame);
        timer.Stop();
        return ok;
    }

    /// <summary>Alles Anstehende zeichnen und anordnen lassen.</summary>
    public static void Settle(UIElement element)
    {
        element.UpdateLayout();
        element.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
        element.UpdateLayout();
    }

    /// <summary>Wie ein Mausklick (schaltet Häkchen um und löst Click aus).</summary>
    public static void Click(ButtonBase button)
    {
        typeof(ButtonBase).GetMethod("OnClick", BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(button, null);
        button.Dispatcher.Invoke(() => { }, DispatcherPriority.ContextIdle);
    }

    /// <summary>Eine Seite des Hauptfensters wie der Nutzer öffnen, über die Knöpfe oben: 0 Regeln, 1 Netzwerkmonitor, 2 Blocklisten, 3 Einstellungen.</summary>
    public static void Open(MainWindow window, int page)
    {
        Click(All<System.Windows.Controls.RadioButton>(window).Single(b => b.GroupName == "nav" && (string)b.Tag == page.ToString()));
        Settle(window);
    }

    public static IEnumerable<T> All<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is T match) yield return match;
            foreach (var deeper in All<T>(child)) yield return deeper;
        }
    }

    /// <summary>Sichtbare Texte unterhalb eines Elements.</summary>
    public static List<string> Texts(DependencyObject root) =>
        All<System.Windows.Controls.TextBlock>(root).Where(t => t.IsVisible).Select(t => t.Text).Where(t => t.Length > 0).ToList();
}
