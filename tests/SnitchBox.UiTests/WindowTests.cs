// Alle Fenster in allen Sprachen, hell und dunkel, in Standardgröße und auf kleinen Bildschirmen.
using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SnitchBox;
using SnitchBox.Core;
using static Program;

internal static class WindowTests
{
    /// <summary>Ordner für Bilder (--bilder); null = keine.</summary>
    public static string? Pictures;
    /// <summary>Skalierung des Bildschirms, auf dem die Fenster stehen (1 = 100 %); 0 = noch kein Fenster geprüft.</summary>
    public static double Scale;

    // Standardgröße; Mindestgröße des Fensters; erster Start auf 1366 × 768 bei 150 % (92 % des Arbeitsbereichs von 911 × 464) und auf
    // 1024 × 768 bei 125 %, aber so niedrig wie auf 1280 × 720 bei 150 %.
    private static readonly Size[] Sizes = [new(1280, 780), new(900, 540), new(838, 427), new(753, 397)];
    private static readonly string[] Views = ["regeln", "monitor", "listen", "einstellungen"];
    /// <summary>Länder zu den Adressen aus <see cref="Fill"/>; einige bleiben ohne Land.</summary>
    private static readonly CountryDb Countries = new(GeoTraceTests.Countries(("93.184.0.0/21", "US"), ("93.184.8.0/21", "DE"), ("93.184.16.0/22", "JP")));

    public static IEnumerable<(string, Action)> Sections()
    {
        foreach (var (code, _) in Loc.Languages)
        {
            yield return ("Hauptfenster " + code, () => MainWindowIn(code, dark: false, Sizes));
            yield return ("Dialoge " + code, () => DialogsIn(code, dark: false));
        }
        yield return ("Vorlesenamen", SpokenNames);
        yield return ("Klickflächen", ClickableRows);
        yield return ("Hauptfenster dunkel", () => MainWindowIn("de", dark: true, Sizes[..1]));
        yield return ("Dialoge dunkel", () => DialogsIn("de", dark: true));
    }

    private static void Themed(string code, bool dark, Action<string> body)
    {
        var app = Application.Current;
        Loc.Language = code;
        app.ThemeMode = dark ? ThemeMode.Dark : ThemeMode.Light;
        try { body(code + (dark ? "-dunkel" : "")); }
        finally
        {
            foreach (var w in app.Windows.Cast<Window>().ToList()) w.Close();
            Stage.UseCountries(null);
            Loc.Language = "de";
            app.ThemeMode = ThemeMode.Light;
        }
    }

    private static void MainWindowIn(string code, bool dark, Size[] sizes) => Themed(code, dark, name =>
    {
        var s = new Stage(OperationMode.Alert, Sample);
        Fill(s);
        var w = s.OpenMain();
        foreach (var size in sizes)
        {
            (w.Width, w.Height) = (size.Width, size.Height);
            for (var view = 0; view < Views.Length; view++)
            {
                Stage.Open(w, view);
                Inspect(w, $"{name}-{size.Width}x{size.Height}-{Views[view]}", dark);
            }
            Stage.Open(w, 1);
            foreach (var table in new[] { null, Countries })
            {
                Stage.UseCountries(table);
                Stage.Click(w.MapToggle);
                Inspect(w, $"{name}-{size.Width}x{size.Height}-karte{(table == null ? "-leer" : "")}", dark);
                Check(w.MonitorMapFooter.IsVisible == (table != null), name + ": Karte mit und ohne Ländertabelle");
                Stage.Click(w.MapToggle);
            }
        }
    });

    private static void DialogsIn(string code, bool dark) => Themed(code, dark, name =>
    {
        _ = new Stage(OperationMode.Alert, Sample);
        var system = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var alerts = new (string Name, Connection Conn)[]
        {
            ("nachfrage", Conn(@"C:\Program Files\Google\Chrome\Application\chrome.exe", "140.82.121.3", 443, Direction.Outgoing, "", "github.com", "www.github.com", "gist.github.com")),
            ("nachfrage-dienst", Conn(system + @"\svchost.exe", "2606:2800:220:1:248:1893:25c8:1946", 443, Direction.Outgoing, "wuauserv", "fe3.delivery.mp.microsoft.com")),
            ("nachfrage-eingehend", Conn(@"C:\Users\Beispiel\AppData\Local\Programs\Ein ziemlich langer Ordnername\programm.exe", "192.168.178.133", 50123, Direction.Incoming, "")),
            ("nachfrage-unbekannt", Conn("", "203.0.113.55", 22, Direction.Outgoing, "")),
        };
        foreach (var height in new double[] { 1000, 427 })
        {
            foreach (var (what, conn) in alerts)
                Show(new AlertWindow(new PendingAlert { Id = 1, Connection = conn, Created = DateTime.Now }, 3) { MaxHeight = height }, $"{name}-{height}-{what}");
            var rule = new Rule { Action = RuleAction.Deny, Process = system + @"\svchost.exe", Service = "DiagTrack", Remote = RemoteKind.Domains, Targets = ["example.com", "example.net"], Lifetime = LifetimeKind.Timed, Expires = DateTime.Now.AddHours(3), Notes = "Notiz" };
            Show(new RuleEditorWindow(rule, false), $"{name}-{height}-regel", w => w.MaxHeight = height);
            foreach (var map in new[] { false, true })
            {
                Stage.UseCountries(map ? Countries : null);
                App.Engine.SaveUiSetting(st => st.TraceShowMap = map);
                Show(new TraceWindow(), $"{name}-{height}-route{(map ? "-karte" : "")}", w => { if (height < 1000) (w.Width, w.Height) = (w.MinWidth, w.MinHeight); });
            }
        }

        void Show(Window w, string what, Action<Window>? then = null)
        {
            w.Show();
            then?.Invoke(w);
            Inspect(w, what, dark);
            w.Close();
        }
    });

    /// <summary>Was Vorleseprogramme nennen: Ein Listeneintrag heißt für sie wie sein ToString() – ohne eigenes also „SnitchBox.RuleRow“ oder
    /// „ModeItem { Title = … }“ (in der Test-VM gefunden). Und jede Schaltfläche, jedes Auswahl- und Textfeld braucht einen Namen.</summary>
    private static void SpokenNames() => Themed("de", dark: false, _ =>
    {
        var s = new Stage(OperationMode.Alert, Sample);
        Fill(s);
        var w = s.OpenMain();
        for (var view = 0; view < Views.Length; view++)
        {
            Stage.Open(w, view);
            Spoken(w, Views[view], view < 3 ? 4 : 2);
        }
        Check(w.ModeBox.Items.Cast<object>().Select(i => i.ToString()).SequenceEqual(Enum.GetValues<OperationMode>().Select(m => Tray.ModeTitle(m))), "die Betriebsarten heißen wie angezeigt");
        Check(w.RulesList.Items.Cast<object>().Any(r => r.ToString()!.StartsWith("chrome.exe") || r.ToString()!.StartsWith("Google Chrome")), "eine Regel nennt zuerst ihr Programm (Windows sucht beim Tippen danach): "
            + string.Join(" / ", w.RulesList.Items.Cast<object>().Take(3)));
        foreach (var remote in new[] { RemoteKind.Any, RemoteKind.Domains })
        {
            var editor = new RuleEditorWindow(new Rule { Action = RuleAction.Deny, Process = Stage.Program, Remote = remote, Targets = remote == RemoteKind.Any ? [] : ["example.com"] }, false);
            editor.Show();
            Spoken(editor, "regel-" + remote, 4);
            editor.Close();
        }
        var alert = new AlertWindow(new PendingAlert { Id = 1, Connection = Conn(Stage.Program, "203.0.113.7", 443, Direction.Outgoing, "", "example.com"), Created = DateTime.Now }, 1);
        alert.Show();
        Spoken(alert, "nachfrage", 4);
        alert.Close();
        var trace = new TraceWindow();
        trace.Show();
        Spoken(trace, "route", 0);
        trace.Close();
        var hop = new HopRow(3);
        hop.Set("192.0.2.1", "router.example.com", "12 ms", "Deutschland", "");
        Check(hop.ToString() == "3: router.example.com, 192.0.2.1, 12 ms, Deutschland", "Zeile der Route: " + hop);
    });

    private static void Spoken(Window w, string what, int least)
    {
        Stage.Settle(w);
        var items = Stage.All<System.Windows.Controls.ItemsControl>(w).SelectMany(c => c.Items.Cast<object>()).Where(i => i is not UIElement).Select(i => i.ToString() ?? "").ToList();
        var bad = items.Where(n => n.Length == 0 || n.StartsWith("SnitchBox.") || n.StartsWith("System.") || n.Contains(" { ")).Distinct().ToList();
        Check(items.Count >= least && bad.Count == 0, $"{what}: {items.Count} Einträge, davon ohne brauchbaren Namen: {string.Join(" / ", bad)}");
        // Schaltflächen (auch Kästchen und Optionen), Auswahl- und Textfelder. Die Knöpfe in den Bildlaufleisten bekommen den Fokus nie.
        var mute = Stage.All<System.Windows.Controls.Control>(w).Where(c => c is System.Windows.Controls.Primitives.ButtonBase or System.Windows.Controls.ComboBox or System.Windows.Controls.TextBox
            && c.IsVisible && c.Focusable && (c.IsEnabled || c is System.Windows.Controls.Primitives.ButtonBase) && System.Windows.Automation.Peers.UIElementAutomationPeer.CreatePeerForElement(c) is { } peer
            && string.IsNullOrWhiteSpace(peer.GetName())).Select(c => $"{c.GetType().Name} {c.Name}").Distinct().ToList();
        Check(mute.Count == 0, $"{what}: Bedienelemente ohne Namen: {string.Join(" / ", mute)}");
    }

    /// <summary>Eine Zeile nimmt Klicks auf ganzer Breite an, auch neben dem Text. In der Test-VM gefunden: In den Auswahllisten von Windows 11 traf
    /// ein Klick neben den Text ins Leere, solange die Zeile nicht hervorgehoben war.</summary>
    private static void ClickableRows() => Themed("de", dark: false, _ =>
    {
        var s = new Stage(OperationMode.Alert, Sample);
        Fill(s);
        var w = s.OpenMain();
        for (var view = 0; view < Views.Length; view++)
        {
            Stage.Open(w, view);
            Rows(w, Views[view], boxes: view == 1 ? 2 : 3);
        }
        var editor = new RuleEditorWindow(new Rule { Action = RuleAction.Deny, Process = Stage.Program, Remote = RemoteKind.Domains, Targets = ["example.com"] }, false);
        editor.Show();
        Rows(editor, "regel", boxes: 5);
        editor.Close();
        var alert = new AlertWindow(new PendingAlert { Id = 1, Connection = Conn(Stage.Program, "203.0.113.7", 443, Direction.Outgoing, "", "example.com"), Created = DateTime.Now }, 1);
        alert.Show();
        Rows(alert, "nachfrage", boxes: 1);
        alert.Close();
    });

    private static void Rows(Window w, string what, int boxes)
    {
        Stage.Settle(w);
        var open = 0;
        foreach (var box in Stage.All<System.Windows.Controls.ComboBox>(w).Where(b => b.IsVisible && b.IsEnabled && b.Items.Count > 0).ToList())
        {
            box.IsDropDownOpen = true;
            Stage.Settle(box);
            var rows = Enumerable.Range(0, box.Items.Count).Select(i => box.ItemContainerGenerator.ContainerFromIndex(i)).OfType<System.Windows.Controls.ComboBoxItem>().Where(r => r.ActualWidth > 0).ToList();
            var dead = rows.Select(Dead).Where(d => d.Length > 0).ToList();
            Check(rows.Count > 0 && dead.Count == 0, $"{what}: Auswahlliste {box.Name}, {rows.Count} Zeilen, taub: {string.Join(" / ", dead)}");
            box.IsDropDownOpen = false;
            Stage.Settle(box);
            open++;
        }
        Check(open >= boxes, $"{what}: {open} Auswahllisten geprüft, erwartet mindestens {boxes}");
        var lines = Stage.All<System.Windows.Controls.ListBoxItem>(w).Where(r => r.IsVisible && r is not System.Windows.Controls.ComboBoxItem).ToList();
        var deaf = lines.Select(Dead).Where(d => d.Length > 0).ToList();
        Check(deaf.Count == 0, $"{what}: {lines.Count} Listenzeilen, taub: {string.Join(" / ", deaf)}");
    }

    /// <summary>Stellen einer Zeile, an denen ein Klick ins Leere geht (leer = keine).</summary>
    private static string Dead(System.Windows.Controls.ListBoxItem row)
    {
        var gaps = new[] { 0.01, 0.05, 0.1, 0.25, 0.5, 0.75, 0.9, 0.99 }.Where(x => VisualTreeHelper.HitTest(row, new Point(row.ActualWidth * x, row.ActualHeight / 2)) == null).ToList();
        return gaps.Count == 0 ? "" : $"{row.Content} bei {string.Join(", ", gaps.Select(x => $"{x:0 %}"))}";
    }

    private static void Inspect(Window w, string what, bool dark)
    {
        Stage.Settle(w);
        Scale = VisualTreeHelper.GetDpi(w).DpiScaleX;
        var content = (FrameworkElement)w.Content;
        var problems = Layout.Problems(content);
        problems.AddRange(Layout.Unreadable(content, dark));
        Check(problems.Count == 0, what + string.Concat(problems.Select(p => "\n    " + p)));
        if (Pictures != null) Save(content, Path.Combine(Pictures, what + ".png"), dark);
    }

    private static Connection Conn(string process, string remote, ushort port, Direction direction, string service, params string[] names) => new()
    {
        ProcessPath = process, Pid = process.Length > 0 ? 4242 : 0, Service = service, Direction = direction, Protocol = Proto.Tcp, Remote = IpKey.From(IPAddress.Parse(remote)), Port = port,
        Hostnames = names,
    };

    /// <summary>Eine Konfiguration mit allem, was die Ansichten zeigen: Regeln, Listen mit Warnungen, Profile und Netzwerke.</summary>
    private static void Sample(Store store)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var now = DateTime.Now;
        FactoryRules.Ensure(store, windows);
        WindowsPresets.Set(store, WindowsPresets.Telemetry, true, windows);
        store.Settings.Profiles.AddRange(["Zuhause", "Unterwegs"]);
        store.Settings.ActiveProfile = "Unterwegs";
        store.Settings.NetworkProfiles.Add(new NetworkProfile { NetworkId = "{1}", Name = "Heimnetz", Profile = "Zuhause" });
        store.Settings.HistoryDays = 30;
        store.Rules.AddRange(
        [
            new Rule { Action = RuleAction.Allow, Process = @"C:\Program Files\Google\Chrome\Application\chrome.exe" },
            new Rule { Action = RuleAction.Deny, Process = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", Remote = RemoteKind.Domains, Targets = ["telemetry.example.com", "ads.example.net"], Ports = "443", HighPriority = true, Profile = "Unterwegs", Notes = "eigene Notiz" },
            new Rule { Action = RuleAction.Allow, Process = @"C:\Program Files\Ein Programm mit langem Namen\EinProgrammMitLangemNamen.exe", Lifetime = LifetimeKind.Timed, Expires = now.AddDays(3), Remote = RemoteKind.LocalNet },
            new Rule { Action = RuleAction.Deny, Process = windows + @"\System32\curl.exe", Lifetime = LifetimeKind.UntilRestart, BootId = "boot" },
        ]);
        store.Blocklists.AddRange(
        [
            new Blocklist { Name = "Hagezi Microsoft Tracker (Windows, Office)", Url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt",
                Domains = ["tracker.example.com"], Count = 400, Updated = now.AddHours(-3), SourceDate = now.Date.AddDays(-1), Hits = 1234, LastHit = now.AddDays(-2), Format = Blocklist.CurrentFormat,
                SystemHit = "Windows Update", SystemHitHost = "fe3.delivery.mp.microsoft.com", SystemHitTime = now.AddMinutes(-5) },
            new Blocklist { Name = "WindowsSpyBlocker (Windows Telemetry)", Url = "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
                Hosts = ["spy.example.com"], Count = 347, Updated = now.AddDays(-1), SourceDate = new DateTime(2022, 5, 16), Format = Blocklist.CurrentFormat, UpdateError = "Zeitüberschreitung" },
            new Blocklist { Name = "Eigene Datei", Domains = [], Count = 0, Updated = null },
            new Blocklist { Name = "Alte Datei", Domains = ["alt.example.com"], Count = 1, Updated = now.AddDays(-200) },
        ]);
    }

    private static void Fill(Stage s)
    {
        var now = DateTime.Now;
        string[] exes = [@"C:\Program Files\Google\Chrome\Application\chrome.exe", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", Environment.GetFolderPath(Environment.SpecialFolder.System) + @"\curl.exe", @"C:\Apps\unbekannt.exe"];
        s.Engine.History.Restore(Enumerable.Range(0, 24).Select(i => new HistoryEntry
        {
            ProcessPath = exes[i % 4], Host = i == 5 ? "ein-sehr-langer-hostname-mit-vielen-teilen.eu-central-1.compute.example.com" : i % 6 == 4 ? "tracker.example.com" : $"host{i}.example.com",
            Remote = $"93.184.{i}.{10 + i}", Port = (ushort)(i % 7 == 0 ? 50123 : 443), Protocol = i % 3 == 0 ? Proto.Udp : Proto.Tcp, Direction = i % 8 == 7 ? Direction.Incoming : Direction.Outgoing,
            LastSeen = now.AddHours(-i * 5), Count = 1 + i * 37, Allowed = null, Reason = "", Down = 1_234_567_890L * (i + 1), Up = 50_000L * (i + 1),
        }), now.AddDays(-30), DateOnly.FromDateTime(now.AddDays(-29)));
        s.Engine.ReevaluateHistory();
        s.Send(50001, "fragt.example.com");
    }

    private static void Save(FrameworkElement content, string path, bool dark)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var area = new Rect(0, 0, Math.Ceiling(content.ActualWidth), Math.Ceiling(content.ActualHeight));
        var picture = new DrawingVisual();
        using (var dc = picture.RenderOpen())
        {
            dc.DrawRectangle(new SolidColorBrush(dark ? Color.FromRgb(0x20, 0x20, 0x20) : Color.FromRgb(0xFA, 0xFA, 0xFA)), null, area);
            dc.DrawRectangle(new VisualBrush(content) { Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top }, null, area);
        }
        var bitmap = new RenderTargetBitmap((int)area.Width, (int)area.Height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(picture);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var file = File.Create(path);
        encoder.Save(file);
    }
}
