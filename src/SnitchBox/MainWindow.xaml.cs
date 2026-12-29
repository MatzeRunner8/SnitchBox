using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using SnitchBox.Core;

namespace SnitchBox;

internal static class Ui
{
    /// <summary>Eine Spalte einer GridView füllt den Platz, den die übrigen (festen) Spalten lassen. Bleibt weniger als
    /// <paramref name="minimum"/> (kleines Fenster), rollt die Liste waagerecht – sonst wären die letzten Spalten unerreichbar.</summary>
    public static void FitColumn(ListView list, int flexible, double minimum)
    {
        void Apply()
        {
            if (list.View is not GridView view || list.ActualWidth < 50) return;
            double others = 0;
            for (var i = 0; i < view.Columns.Count; i++)
                if (i != flexible) others += view.Columns[i].ActualWidth > 0 ? view.Columns[i].ActualWidth : view.Columns[i].Width;
            // 36: Platz für die senkrechte Rollleiste und den Innenrand der Liste.
            var rest = list.ActualWidth - others - 36;
            view.Columns[flexible].Width = Math.Max(minimum, rest);
            var scrolls = rest < minimum;
            ScrollViewer.SetHorizontalScrollBarVisibility(list, scrolls ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled);
            list.Padding = new Thickness(0, 0, 0, scrolls ? ScrollBarSize : 0); // Windows 11 legt die Rollleiste über den Inhalt
        }
        list.SizeChanged += (_, _) => Apply();
        list.Loaded += (_, _) => Apply();
    }

    private const double ScrollBarSize = 14;

    /// <summary>Windows 11 legt die Rollleiste über den Inhalt. Solange es etwas zu rollen gibt, lässt er ihr deshalb Platz.</summary>
    public static void SpareScrollBar(ScrollViewer page) =>
        page.ScrollChanged += (_, _) => page.Padding = new Thickness(0, 0, page.ScrollableHeight > 0 ? ScrollBarSize : 0, 0);

    /// <summary>Der Inhalt füllt die Seite. Ist sie niedriger als <paramref name="minimum"/> (kleiner Bildschirm), rollt sie als Ganzes, statt
    /// Teile abzuschneiden. Mit <paramref name="fixedHeight"/> bekommt der Inhalt eine feste Höhe – nötig für lange Listen, die sonst jede Zeile
    /// auf einmal aufbauten.</summary>
    public static void FillPage(ScrollViewer page, FrameworkElement content, double minimum, bool fixedHeight)
    {
        if (fixedHeight) content.Height = minimum; // schon vor der ersten Anordnung, sonst baute die Liste dabei einmal alle Zeilen auf
        page.SizeChanged += (_, _) =>
        {
            var height = Math.Max(minimum, page.ActualHeight - content.Margin.Top - content.Margin.Bottom);
            if (fixedHeight) content.Height = height;
            else content.MinHeight = height;
        };
        SpareScrollBar(page); // sonst läge sie auf der Rollleiste der Liste darin
        page.PreviewMouseWheel += (_, e) =>
        {
            // Eine Liste verschluckt das Mausrad auch dann, wenn sie selbst nichts zu rollen hat; dann rollt die Seite.
            var at = e.OriginalSource as DependencyObject;
            for (; at != null && at != page; at = at is Visual ? VisualTreeHelper.GetParent(at) : LogicalTreeHelper.GetParent(at))
                if (at is MapView || (at is ScrollViewer inner && (e.Delta > 0 ? inner.VerticalOffset > 0 : inner.VerticalOffset < inner.ScrollableHeight))) return;
            if (at == null || page.ScrollableHeight <= 0) return; // aufgeklappte Auswahl oder nichts zu rollen
            page.ScrollToVerticalOffset(page.VerticalOffset - e.Delta);
            e.Handled = true;
        };
    }

    private static SolidColorBrush B(byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(Color.FromRgb(r, g, b));
        br.Freeze();
        return br;
    }

    // Kräftige Farben, die auf hellem wie dunklem Grund lesbar sind.
    public static readonly Brush Allow = B(0x2E, 0xA0, 0x43), Deny = B(0xE0, 0x38, 0x3E), Ask = B(0xE0, 0x8A, 0x2E), NoRule = B(0x80, 0x80, 0x80), None = Brushes.Transparent;
    /// <summary>Betriebsart „Internet sperren“ (violett – unterscheidet sich von Rot = „alles verbieten“).</summary>
    public static readonly Brush Block = B(0x8B, 0x5C, 0xF6);
    /// <summary>Von einer Blockliste gesperrt (eigenes Abzeichen „Liste“ im Netzwerkmonitor).</summary>
    public static readonly Brush Listed = B(0xC0, 0x26, 0x6D);

    private static readonly Brush Blue = B(0x2E, 0x8B, 0xE6), Gray = B(0x8A, 0x93, 0x9E);

    private static ImageSource Draw(params (Brush Fill, Geometry Shape)[] parts)
    {
        var group = new DrawingGroup();
        // Unsichtbarer Rahmen legt die Fläche auf 32×32 fest, damit alle Symbole gleich groß erscheinen.
        group.Children.Add(new GeometryDrawing(Brushes.Transparent, null, new RectangleGeometry(new Rect(0, 0, 32, 32))));
        foreach (var (fill, shape) in parts) group.Children.Add(new GeometryDrawing(fill, null, shape));
        var image = new DrawingImage(group);
        image.Freeze();
        return image;
    }

    private static Geometry Box(double x, double y, double w, double h, double r) => new RectangleGeometry(new Rect(x, y, w, h), r, r);

    /// <summary>„Alle Programme“: vier Kacheln in den Farben der App (Blau, Grün, Orange, Rot).</summary>
    public static readonly ImageSource AllProgramsIcon = Draw(
        (Blue, Box(2, 2, 13, 13, 3.5)), (Allow, Box(17, 2, 13, 13, 3.5)),
        (Ask, Box(2, 17, 13, 13, 3.5)), (Deny, Box(17, 17, 13, 13, 3.5)));

    /// <summary>Unbekannter Prozess: graue Kachel mit Fragezeichen.</summary>
    public static readonly ImageSource UnknownIcon = Draw((Gray, Box(2, 2, 28, 28, 7)), (Brushes.White, QuestionMark()));

    private static Geometry QuestionMark()
    {
        try
        {
            return new FormattedText("?", System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Bold, FontStretches.Normal), 22, Brushes.White, 1.0)
                .BuildGeometry(new Point(10.3, 1.5));
        }
        catch
        {
            // Ohne Schrift bleibt ein Punkt; ein Fehler hier darf nicht die ganze Oberfläche mitreißen.
            return new EllipseGeometry(new Point(16, 16), 4, 4);
        }
    }

    /// <summary>Windows-Kern („System“): blauer Bildschirm auf Fuß.</summary>
    public static readonly ImageSource SystemIcon = Draw(
        (Blue, Box(2, 4, 28, 19, 3.5)), (Brushes.White, Box(5, 7, 22, 13, 1.5)), (Blue, Box(8, 10, 16, 2.4, 1.2)), (Blue, Box(8, 14.4, 10, 2.4, 1.2)),
        (Gray, Box(14, 23, 4, 4, 0)), (Gray, Box(9, 26.5, 14, 2.5, 1.2)));

    /// <summary>Programmsymbol mit Ersatz, wo es keine Datei gibt: leerer Pfad = jeder bzw. unbekannter Prozess. Windows Update und
    /// Viren- &amp; Bedrohungsschutz (auch ihre einzelnen Programme) zeigen das Symbol aus den Einstellungen bzw. der Windows-Sicherheit,
    /// bekannte Apps das ihres Hauptprogramms (mit Abzeichen für Updater und Hilfsprogramme), Regel-Muster das der installierten Datei.</summary>
    public static ImageSource IconFor(string path, bool emptyMeansAll)
    {
        if (path.Length == 0) return emptyMeansAll ? AllProgramsIcon : UnknownIcon;
        if (path == "System") return SystemIcon;
        var component = WindowsComponents.IsComponent(path) ? path : WindowsComponents.Of(path);
        if (component != null)
        {
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var sample = component == WindowsComponents.Update
                ? Path.Combine(windows, "ImmersiveControlPanel", "SystemSettings.exe")
                : Path.Combine(windows, "System32", "SecurityHealthSystray.exe");
            if (Native.IconOf(sample) is { } componentIcon) return componentIcon;
        }
        if (WindowsComponents.IsComponent(path)) return UnknownIcon;
        if (KnownApps.Of(path) is { } app) return AppIcons.For(app, path);
        if (WindowsProcesses.Of(path) is { } win) return AppIcons.ForWindows(win, path);
        return AppIcons.ExistingFile(path) is { } file ? Native.IconOf(file) ?? UnknownIcon : UnknownIcon;
    }

    /// <summary>Name eines erkannten Programms in derselben Reihenfolge wie Regelliste und Warnfenster: Windows Update und
    /// Virenschutz, bekannte App, Windows-Programm; null, wenn es nicht erkannt wird.</summary>
    public static string? KnownLabel(string path) =>
        WindowsComponents.Of(path) is { } component ? WindowsComponents.Title(component) + " · " + Rule.NameOf(path)
        : KnownApps.Of(path) is { } app ? app.Label(path)
        : WindowsProcesses.Of(path)?.Label;

    /// <summary>Farbe der Betriebsart: Orange fragt nach, Grün erlaubt alles, Rot verbietet alles, Violett sperrt das Internet.</summary>
    public static Brush ModeBrush(OperationMode m) => m switch
    {
        OperationMode.SilentAllow => Allow,
        OperationMode.SilentDeny => Deny,
        OperationMode.BlockInternet => Block,
        _ => Ask,
    };

    private static ImageSource? _appIcon;

    public static ImageSource? AppIcon()
    {
        if (_appIcon != null) return _appIcon;
        try
        {
            using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico");
            return _appIcon = s == null ? null : BitmapFrame.Create(s, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
        }
        catch { return null; }
    }

    // Höchstens fünf Zeichen vor der Einheit (die Grenzen liegen dort, wo die Rundung in die nächste Stufe springt), damit die
    // Spalte „Daten“ des Netzwerkmonitors reicht.
    public static string Size(long bytes) => bytes switch
    {
        >= 999_500_000_000 => $"{bytes / 1_000_000_000_000.0:0.00} TB",
        >= 99_950_000_000 => $"{bytes / 1_000_000_000.0:0} GB",
        >= 9_995_000_000 => $"{bytes / 1_000_000_000.0:0.0} GB",
        >= 999_950_000 => $"{bytes / 1_000_000_000.0:0.00} GB",
        >= 999_950 => $"{bytes / 1_000_000.0:0.0} MB",
        >= 1_000 => $"{bytes / 1_000.0:0} kB",
        _ => $"{bytes} B",
    };

    /// <summary>Datenmenge mit aktueller Rate in Klammern, z. B. „↓ 12,3 MB (1,2 MB/s)“.</summary>
    /// <summary>Zeitpunkt kurz: heute nur die Uhrzeit, sonst das Datum (der Verlauf reicht über Tage).</summary>
    public static string When(DateTime t) => t.Date == DateTime.Today ? t.ToString("HH:mm:ss") : t.ToString("d", DailyChart.CultureFor());

    public static string Volume(string arrow, long bytes, double rate) =>
        $"{arrow} {Size(bytes)}" + (rate >= 1 ? $" ({Rate(rate)})" : "");

    public static string Rate(double bytesPerSecond) => bytesPerSecond switch
    {
        >= 1_000_000 => $"{bytesPerSecond / 1_000_000:0.0} MB/s",
        >= 1_000 => $"{bytesPerSecond / 1_000:0} kB/s",
        _ => $"{bytesPerSecond:0} B/s",
    };
}

/// <summary>Eintrag der Modus-Auswahl in der Kopfzeile. <see cref="ToString"/> liefert hier und bei den Zeilen der Listen den Namen, den
/// Vorleseprogramme nennen und nach dem Windows beim Tippen eines Buchstabens sucht – sonst wäre es der Name der Klasse.</summary>
internal sealed record ModeItem(string Title, Brush Brush)
{
    public override string ToString() => Title;
}

/// <summary>Zeile der Regelliste.</summary>
internal sealed class RuleRow(Rule rule)
{
    public override string ToString() => ProcessName + ": " + Description;
    public Rule Rule { get; } = rule;
    /// <summary>Überschrift der Gruppe (KI, Browser, Windows …); leer, wenn nicht gruppiert wird.</summary>
    public string Group { get; init; } = "";
    public bool Enabled
    {
        get => Rule.Enabled;
        set { if (value != Rule.Enabled) App.Engine.Mutate(_ => Rule.Enabled = value); }
    }
    public string ActionText => Rule.Action == RuleAction.Allow ? Loc.T("Erlauben", "Allow") : Loc.T("Verbieten", "Deny");
    public Brush ActionBrush => Rule.Action == RuleAction.Allow ? Ui.Allow : Ui.Deny;
    public string ProcessName => Rule.ProcessName;
    public string ProcessPath => Rule.AnyProcess ? Loc.T("Gilt für alle Programme", "Applies to all programs")
        : WindowsComponents.IsComponent(Rule.Process) ? Loc.T("Alle Programme dieses Windows-Bestandteils an ihrem geschützten Windows-Ort", "All programs of this Windows component at their protected Windows location")
        : Rule.Process;
    public ImageSource Icon => Ui.IconFor(Rule.Process, true);
    public string Description => (Rule.HighPriority ? "❗ " : "") + Rule.Describe();
    /// <summary>Tooltips nennen zuerst den vollen Text: In einem kleinen Fenster sind die Spalten schmal.</summary>
    public string ProcessTip => ProcessName + "\n" + ProcessPath;
    public string DescriptionTip => Description + (Rule.Notes.Length > 0 ? "\n" + Rule.Notes : "")
        + (Yields ? "\n" + Loc.T("Eine andere Regel geht dieser vor, wo und solange beide gelten.", "Another rule takes precedence over this one wherever and as long as both apply.") : "");
    /// <summary>Tritt gerade hinter eine andere Regel zurück (<see cref="Rule.YieldsTo"/>).</summary>
    public bool Yields { get; init; }
    public string Lifetime => Rule.Factory ? Loc.T("Werksregel", "Factory Rule") : Rule.DescribeLifetime();
    public string Profile => Rule.Profile ?? "";
}

/// <summary>Zeile der Programmliste im Netzwerkmonitor; Path == null steht für „Alle Programme“.</summary>
internal sealed class ProcessRow : INotifyPropertyChanged
{
    public override string ToString() => Name;
    private string _summary = "", _down = "", _up = "";
    private Brush _state = Ui.None;

    public string? Path { get; init; }
    public string Name { get; init; } = "";
    /// <summary>Überschrift der Gruppe; leer für „Alle Programme“ und wenn nicht gruppiert wird.</summary>
    public string Group { get; init; } = "";
    public ImageSource Icon => Path == null ? Ui.AllProgramsIcon : Ui.IconFor(Path.Split('|')[0], false);
    public string Summary { get => _summary; set => Set(ref _summary, value); }
    public string DownText { get => _down; set => Set(ref _down, value); }
    public string UpText { get => _up; set => Set(ref _up, value); }
    public Brush StateBrush { get => _state; set => Set(ref _state, value); }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}

internal sealed class ConnectionRow(ConnectionRecord record) : INotifyPropertyChanged
{
    public override string ToString() => $"{Process}: {Host}, {PortText}, {StateText}";
    /// <summary>Datenmenge dieser Gegenstelle (die aktuelle Rate steht im Tooltip, sonst würde die Spalte zu breit); leer, solange
    /// nichts gezählt wurde.</summary>
    public string VolumeText => Record.Down == 0 && Record.Up == 0 ? "" : $"↓{Ui.Size(Record.Down)} ↑{Ui.Size(Record.Up)}";
    public string? VolumeTip => Record.Down == 0 && Record.Up == 0 ? null
        : Ui.Volume("↓", Record.Down, Record.RateDown) + "\n" + Ui.Volume("↑", Record.Up, Record.RateUp);
    public event PropertyChangedEventHandler? PropertyChanged;
    /// <summary>Neue Datenmengen anzeigen, ohne die Liste neu aufzubauen (das verlöre Auswahl und Rollposition).</summary>
    public void RefreshVolume()
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(VolumeText)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(VolumeTip)));
    }

    private ConnectionRecord r => Record;
    public ConnectionRecord Record { get; } = record;
    public string StateText => r.Allowed switch
    {
        true => Loc.T("Erlaubt", "Allowed"), false => r.List != null ? Loc.T("Liste", "List") : Loc.T("Verboten", "Denied"),
        _ => r.Pending ? Loc.T("Fragt …", "Asking…") : Loc.T("Ohne Regel", "No rule"),
    };
    public Brush StateBrush => r.Allowed switch { true => Ui.Allow, false => r.List != null ? Ui.Listed : Ui.Deny, _ => r.Pending ? Ui.Ask : Ui.NoRule };
    public string Process => r.ProcessPath.Length == 0 ? Loc.T("Unbekannt", "Unknown")
        : r.Service.Length > 0 ? Rule.NameOf(r.ProcessPath) + " · " + r.Service
        : Rule.NameOf(r.ProcessPath);
    /// <summary>Die Spalte ist schmal: dort Symbol und Dateiname, im Tooltip der Name einer bekannten App und der volle Pfad.</summary>
    public string ProcessTip => r.ProcessPath.Length == 0 ? Loc.T("Unbekannt", "Unknown")
        : (r.Service.Length == 0 && Ui.KnownLabel(r.ProcessPath) is { } label ? label + "\n" : "") + r.ProcessPath + (r.Service.Length > 0 ? " · " + r.Service : "");
    public ImageSource Icon => Ui.IconFor(r.ProcessPath, false);
    public string Host => r.Host;
    public string Address => r.Remote.ToString();
    /// <summary>Für den Tooltip der Gegenstelle: voller Name, Adresse und die Regel, die entschieden hat.</summary>
    public string Details => r.Host + (r.Host == Address ? "" : "\n" + Address) + (r.Reason.Length > 0 ? "\n" + r.Reason : "");
    public string PortText => $"{r.Port} {(r.Protocol == Proto.Tcp ? "TCP" : "UDP")}";
    public string DirectionText => r.Direction == Direction.Outgoing ? Loc.T("→ ausgehend", "→ outgoing") : Loc.T("← eingehend", "← incoming");
    public int Count => r.Count;
    public string Last => Ui.When(r.LastSeen);
    public string LastTip => r.LastSeen.ToString("F", DailyChart.CultureFor());
    public string Reason => r.Reason;
}

internal sealed class BlocklistRow(Blocklist list) : INotifyPropertyChanged
{
    public override string ToString() => Name;
    public event PropertyChangedEventHandler? PropertyChanged;
    private string? _shown;

    /// <summary>Treffer und Aktualisierungen im Hintergrund zeigen (jede Sekunde, solange die Ansicht offen ist); true, wenn sich etwas geändert hat.</summary>
    public bool Refresh()
    {
        var now = string.Join("|", Hits, HitsTip, Updated, UpdatedTip, Count);
        if (now == _shown) return false;
        _shown = now;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null)); // alle Spalten
        return true;
    }

    public Blocklist List { get; } = list;
    public bool Enabled
    {
        get => List.Enabled;
        set { if (value != List.Enabled) App.Engine.Mutate(_ => List.Enabled = value); }
    }
    public string Name => List.Name.Length > 0 ? List.Name : List.Url;
    public string Count => (CountWarn ? "⚠ " : "") + List.Count.ToString("N0");
    public bool CountWarn => List is { Enabled: true, Count: 0, IsUpdating: false };
    // Regeln in einem abonnierten Dokument gelten nicht – das soll nicht verborgen bleiben.
    public string CountTip => CountWarn ? Loc.T("Die Liste ist leer und sperrt nichts.", "The list is empty and blocks nothing.")
        : List.SkippedRules > 0
            ? Loc.F("Unter der Adresse stehen außerdem {0} Regeln. Ein Abonnement übernimmt nur die Einträge; Regeln kommen über „Importieren …“ in die Regelliste.",
                    "The address also contains {0} rules. A subscription only takes the entries; use “Import…” to add rules to the rule list.", List.SkippedRules)
        : Count;
    public string Updated => (UpdateFailed ? "⚠ " : "")
        + (List.Updated?.ToString("g", DailyChart.CultureFor()) ?? (List.Url.Length == 0 ? Loc.T("Importiert", "Imported") : Loc.T("Noch nie", "Never")));
    public bool UpdateFailed => List.UpdateError != null;
    public string UpdatedTip => List.UpdateError is { } error
        ? Loc.F("Die letzte Aktualisierung ist fehlgeschlagen, der bisherige Stand gilt weiter:\n{0}", "The last update failed; the previous version still applies:\n{0}", error) : Updated;
    public string Url => List.Url;
    // Stand laut Kopf der Liste; über ein Jahr alt = vermutlich nicht mehr gepflegt.
    public string Source => List.SourceDate is { } d ? (List.Outdated(DateTime.Now) ? "⚠ " : "") + d.ToString("d", DailyChart.CultureFor()) : "–";
    public bool SourceOld => List.Outdated(DateTime.Now);
    public string? SourceTip => List.Outdated(DateTime.Now)
        ? Loc.T("Seit über einem Jahr nicht mehr aktualisiert – die Liste wird vermutlich nicht mehr gepflegt.", "Not updated for over a year – the list is probably no longer maintained.")
        : List.SourceDate != null ? Loc.T("Stand der Liste laut ihrem Herausgeber", "Date of the list according to its publisher")
        : Loc.T("Die Liste nennt keinen Stand.", "The list states no date.");
    // Gesperrte Verbindungsversuche; hat die Liste Windows Update oder den Virenschutz getroffen, rot mit Warnzeichen.
    public string Hits => (List.SystemHit != null ? "⚠ " : "") + (List.Hits == 0 ? "–" : List.Hits.ToString("N0") + (List.LastHit is { } t ? " · " + Ui.When(t) : ""));
    public bool HitsWarn => List.SystemHit != null;
    public string HitsTip => (List.SystemHit is { } s && List.SystemHitTime is { } at
            ? Loc.F("Hat {0} gesperrt ({1}, {2}).\n", "Blocked {0} ({1}, {2}).\n", s, List.SystemHitHost ?? "", at.ToString("g", DailyChart.CultureFor())) : "")
        + Loc.T("Gesperrte Verbindungsversuche; die einzelnen zeigt der Netzwerkmonitor (Suche: Liste).", "Blocked connection attempts; the Network Monitor shows each one (search: List).");
}

public partial class MainWindow : Window
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly List<double> _down = [], _up = [];
    private bool _loading, _reloadQueued;
    private readonly ObservableCollection<ProcessRow> _processRows = [];
    private long _historyVersion = -1, _trafficVersion = -1, _volumeVersion = -1, _lastRx = -1, _lastTx, _dailyVersion = -1;
    // Suche im Netzwerkmonitor (Wörter, alle müssen passen) und Land je Gegenadresse (Name oder leer; gilt für eine Ländertabelle).
    private string[] _searchTerms = [], _searchWords = [], _searchCountries = [];
    private readonly Dictionary<IpKey, string> _countryNames = [];
    private CountryDb? _countryNamesFrom;
    private string? _selectedProcess;
    // Die Abfrage der Aufgabenplanung startet ein Hilfsprogramm; deshalb nur einmal je Fenster.
    private bool? _autostart;
    private string? _autostartHint;

    public MainWindow()
    {
        InitializeComponent();
        Title = App.Title + (App.DemoMode ? " – Demo" : "");
        // Lage: zuletzt benutzte Größe, sonst passend zum Bildschirm – nie größer als der Arbeitsbereich (geringe Auflösung, hohe Skalierung).
        SourceInitialized += (_, _) =>
        {
            if (ScreenFit.Restore(this, App.Engine.Read(s => s.Settings.MainWindow))) WindowState = WindowState.Maximized;
        };
        Closing += (_, _) =>
        {
            if (ScreenFit.Capture(this) is { } bounds && bounds != App.Engine.Read(s => s.Settings.MainWindow))
                App.Engine.SaveUiSetting(s => s.MainWindow = bounds);
        };
        if (Ui.AppIcon() is { } icon) Icon = icon;

        _loading = true;
        foreach (var m in Enum.GetValues<OperationMode>()) ModeBox.Items.Add(new ModeItem(Tray.ModeTitle(m), Ui.ModeBrush(m)));
        foreach (var f in new[]
                 {
                     Loc.T("Alle Regeln", "All Rules"), Loc.T("Nur Erlauben", "Allow Only"), Loc.T("Nur Verbieten", "Deny Only"),
                     Loc.T("Zeitlich begrenzt", "Temporary"), Loc.T("Eigene Regeln", "My Rules"), Loc.T("Werksregeln", "Factory Rules"),
                 }) RuleFilterBox.Items.Add(f);
        RuleFilterBox.SelectedIndex = 0;
        foreach (var (name, url) in LsRules.Presets) BlocklistUrlBox.Items.Add(new ComboBoxItem { Content = name, Tag = url });
        _loading = false;

        ProcessList.ItemsSource = _processRows;
        // Je Liste füllt eine Spalte den übrigen Platz; eine waagerechte Rollleiste erscheint nur im kleinen Fenster.
        Ui.FitColumn(RulesList, 3, 220);
        Ui.FitColumn(ConnectionList, 2, 160);
        Ui.FitColumn(BlocklistList, 6, 200);
        Ui.FillPage(MonitorPage, MonitorContent, 330, fixedHeight: true);
        Ui.FillPage(BlocklistPage, BlocklistContent, 0, fixedHeight: false);
        // Netzwerkmonitor: Karte oder Liste, Rate oder Tage (gemerkt); Doppelklick auf ein Land sucht danach in der Liste.
        var (showMap, showDays) = App.Engine.Read(s => (s.Settings.MonitorMap, s.Settings.MonitorDays));
        MapToggle.IsChecked = showMap;
        DaysToggle.IsChecked = showDays;
        MonitorMap.StopDoubleClicked += stop =>
        {
            if (stop.Kind == StopKind.Start || stop.Country.Code.Length != 2) return; // eigenes Land ohne Gegenstellen
            MonitorSearchBox.Text = Loc.T("land:", "country:") + stop.Country.Code;
            MapToggle.IsChecked = false;
            MapToggle_Click(MapToggle, new RoutedEventArgs());
        };
        ApplyMonitorView();
        App.Engine.RulesChanged += OnRulesChanged;
        if (App.NetworkWatcher != null) App.NetworkWatcher.Checked += OnNetworksChecked;
        Closed += (_, _) =>
        {
            App.Engine.RulesChanged -= OnRulesChanged;
            if (App.NetworkWatcher != null) App.NetworkWatcher.Checked -= OnNetworksChecked;
            CommitNetworkChoice(); // eine gerade erst getroffene Auswahl gilt auch, wenn das Fenster gleich zugeht
            _timer.Stop();
        };
        _timer.Tick += (_, _) => { SampleTraffic(); Tick(); };
        _timer.Start();
        ReloadAll();
    }

    /// <summary>Nach jeder Netzwerkprüfung; neu aufgebaut wird nur, wenn sich etwas Sichtbares geändert hat (siehe
    /// <see cref="ReloadNetworkProfiles"/>).</summary>
    private void OnNetworksChecked(IReadOnlyList<ConnectedNetwork> connected) => Dispatcher.BeginInvoke(ReloadNetworkProfiles);

    private void OnRulesChanged()
    {
        // Mehrere Änderungen kurz hintereinander ergeben nur ein Neuzeichnen.
        if (_reloadQueued) return;
        _reloadQueued = true;
        Dispatcher.BeginInvoke(() => { _reloadQueued = false; ReloadAll(); });
    }

    private void ReloadAll()
    {
        ReloadHeader();
        ReloadRules();
        ReloadBlocklists();
        ReloadSettings();
    }

    // ---------------------------------------------------------------- Kopfzeile

    private void ReloadHeader()
    {
        _loading = true;
        var s = App.Engine.Read(st => (st.Settings.FilterEnabled, st.Settings.Mode, st.Settings.ActiveProfile, Profiles: st.Settings.Profiles.ToList()));
        FilterSwitch.IsChecked = s.FilterEnabled;
        ModeBox.SelectedIndex = (int)s.Mode;
        ProfileBox.Items.Clear();
        ProfileBox.Items.Add(Loc.T("Kein Profil", "No Profile"));
        foreach (var p in s.Profiles) ProfileBox.Items.Add(p);
        ProfileBox.SelectedIndex = s.ActiveProfile == null ? 0 : Math.Max(0, s.Profiles.IndexOf(s.ActiveProfile) + 1);
        _loading = false;

        if (App.DemoMode)
            StatusText.Text = Loc.T("Demo: erfundene Verbindungen, kein Treiber", "Demo: made-up connections, no driver");
        else if (App.Service.Running)
            StatusText.Text = !s.FilterEnabled ? Loc.T("Filter aus – alles wird durchgelassen", "Filter off – everything passes")
                : s.Mode == OperationMode.BlockInternet ? Loc.T("Internet gesperrt", "Internet blocked")
                : Loc.T("Filter aktiv", "Filter active");
        else
            StatusText.Text = App.Service.Error ?? Loc.T("Treiber läuft nicht", "Driver not running");
        StatusText.ToolTip = StatusText.Text; // ein langer Fehlertext passt nicht in das Schild
        // Grün: geschützt. Rot: es wird nicht gefiltert (Filter aus oder Treiber fehlt). Orange nur im Demo-Modus.
        StatusPill.Background = App.DemoMode ? Ui.Ask : App.Service.Running && s.FilterEnabled ? (s.Mode == OperationMode.BlockInternet ? Ui.Block : Ui.Allow) : Ui.Deny;
        // Auf der Taskleiste wie im Infobereich: rotes Schild, solange nicht gefiltert wird.
        if ((App.Filtering(s.FilterEnabled) ? Ui.AppIcon() : ShieldIcon.WindowIcon) is { } icon && !ReferenceEquals(Icon, icon)) Icon = icon;
    }

    private void FilterSwitch_Click(object sender, RoutedEventArgs e)
    {
        var on = FilterSwitch.IsChecked == true;
        // Abgebrochen (Rückfrage vor dem Ausschalten): Schalter wieder auf den tatsächlichen Stand.
        if (!App.SetFilterEnabled(on)) FilterSwitch.IsChecked = App.Engine.Read(s => s.Settings.FilterEnabled);
    }

    private void ModeBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || ModeBox.SelectedIndex < 0) return;
        var mode = (OperationMode)ModeBox.SelectedIndex;
        if (App.SetMode(mode)) return;
        // Abgebrochen (VPN verbunden): Auswahl wieder auf die geltende Betriebsart.
        _loading = true;
        ModeBox.SelectedIndex = (int)App.Engine.Read(s => s.Settings.Mode);
        _loading = false;
    }

    private void ProfileBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || ProfileBox.SelectedIndex < 0) return;
        var profile = ProfileBox.SelectedIndex == 0 ? null : ProfileBox.SelectedItem as string;
        App.ChooseProfileByHand(profile);
    }

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        // Beim Laden wird die erste Schaltfläche gewählt, bevor es das TabControl gibt.
        if (Tabs != null && sender is RadioButton { Tag: string index }) Tabs.SelectedIndex = int.Parse(index);
    }

    private void Tabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.OriginalSource == Tabs && Tabs.SelectedIndex == 1) { _historyVersion = _trafficVersion = _volumeVersion = -1; Tick(); }
        if (e.OriginalSource == Tabs && Tabs.SelectedItem == BlocklistTab) ReloadBlocklists(); // Treffer seit dem letzten Blick
    }

    // ---------------------------------------------------------------- Regeln

    private void ReloadRules()
    {
        var selected = RulesList.SelectedItems.Cast<RuleRow>().Select(r => r.Rule.Id).ToHashSet();
        var all = App.Engine.Read(s => s.Rules.ToList());
        var search = RuleSearchBox.Text.Trim();
        IEnumerable<Rule> rules = all;
        rules = RuleFilterBox.SelectedIndex switch
        {
            1 => rules.Where(r => r.Action == RuleAction.Allow),
            2 => rules.Where(r => r.Action == RuleAction.Deny),
            3 => rules.Where(r => r.Lifetime != LifetimeKind.Forever),
            4 => rules.Where(r => !r.Factory),
            5 => rules.Where(r => r.Factory),
            _ => rules,
        };
        if (search.Length > 0)
            // Auch der angezeigte Name („Google Updater“, „Telemetrie: Kompatibilität“) und der Dienst.
            rules = rules.Where(r => r.Process.Contains(search, StringComparison.OrdinalIgnoreCase)
                                     || r.ProcessName.Contains(search, StringComparison.CurrentCultureIgnoreCase)
                                     || r.Service.Contains(search, StringComparison.OrdinalIgnoreCase)
                                     || r.Describe().Contains(search, StringComparison.OrdinalIgnoreCase)
                                     || r.Notes.Contains(search, StringComparison.OrdinalIgnoreCase));
        // Gruppiert: erst nach Gruppe (KI, Browser … Windows, Andere), darin wie bisher eigene vor Werksregeln, dann nach Name.
        var grouped = App.Engine.Read(s => s.Settings.GroupLists);
        var active = all.Where(r => r.Enabled).Select(r => r.Id).ToHashSet();
        var rows = rules.Select(r => (Rule: r, Group: grouped ? ProcessGroups.Of(r.Process, r.Service, emptyMeansAll: true) : ProcessGroup.AllPrograms))
            .OrderBy(x => x.Group).ThenBy(x => x.Rule.Factory).ThenBy(x => x.Rule.ProcessName, StringComparer.CurrentCultureIgnoreCase).ThenBy(x => x.Rule.Created)
            .Select(x => new RuleRow(x.Rule) { Group = grouped ? ProcessGroups.Title(x.Group) : "", Yields = x.Rule.YieldsTo?.Any(active.Contains) == true }).ToList();
        RulesList.ItemsSource = rows;
        ApplyGrouping(RulesList, grouped);
        foreach (var row in rows.Where(r => selected.Contains(r.Rule.Id))) RulesList.SelectedItems.Add(row);
        RulesInfo.Text = rows.Count == all.Count
            ? Loc.F("{0} Regeln", "{0} rules", all.Count)
            : Loc.F("{0} von {1} Regeln", "{0} of {1} rules", rows.Count, all.Count);
    }

    /// <summary>Gruppen-Überschriften einer Liste ein- oder ausschalten (gruppiert wird nach der Eigenschaft „Group“ der Zeilen; die
    /// Zeilen kommen schon in der richtigen Reihenfolge, die Gruppen erscheinen in der Reihenfolge ihres ersten Eintrags).</summary>
    private static void ApplyGrouping(ItemsControl list, bool on)
    {
        if (list.ItemsSource == null || CollectionViewSource.GetDefaultView(list.ItemsSource) is not { } view) return;
        if (on == view.GroupDescriptions.Count > 0) return;
        view.GroupDescriptions.Clear();
        if (on) view.GroupDescriptions.Add(new PropertyGroupDescription(nameof(RuleRow.Group)));
    }

    private void RuleFilter_Changed(object sender, RoutedEventArgs e)
    {
        if (!_loading && IsInitialized && RulesList != null) ReloadRules();
    }

    private void NewRule_Click(object sender, RoutedEventArgs e)
    {
        EditRule(new Rule { Action = RuleAction.Deny }, true);
    }

    private void EditRule_Click(object sender, RoutedEventArgs e)
    {
        if (RulesList.SelectedItem is RuleRow row) EditRule(row.Rule, false);
    }

    private void RulesList_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if ((e.OriginalSource as DependencyObject) is { } d && ItemsControl.ContainerFromElement(RulesList, d) is ListViewItem { Content: RuleRow row })
            EditRule(row.Rule, false);
    }

    private void RulesList_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Delete) DeleteRule_Click(sender, e);
    }

    /// <summary>Regel bearbeiten bzw. anlegen; liefert die gespeicherte Regel oder null (abgebrochen, abgelaufen).</summary>
    internal Rule? EditRule(Rule rule, bool isNew)
    {
        if (rule.Factory)
        {
            MessageBox.Show(this, Loc.T("Werksregeln lassen sich nur ein- und ausschalten.", "Factory rules can only be switched on and off."), App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
            return null;
        }
        var dialog = new RuleEditorWindow(rule, isNew) { Owner = this };
        if (dialog.ShowDialog() != true) return null;
        PlacedRule? placed = null;
        App.Engine.Mutate(s => placed = RuleCleanup.Place(s.Rules, dialog.Result, isNew, DateTime.Now));
        if (placed == null)
        {
            MessageBox.Show(this, Loc.T("Die Regel ist während der Bearbeitung abgelaufen und wurde entfernt; deine Änderungen wurden nicht übernommen. Lege sie bei Bedarf über „Neue Regel“ wieder an.",
                                        "The rule expired while you were editing it and was removed; your changes were not applied. Create it again via “New Rule” if needed."),
                App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
            return null;
        }
        if (placed.PresetYields)
            MessageBox.Show(this, Loc.T("Ein Regelpaket („Windows-Telemetrie sperren“ oder „Fehlerberichte sperren“) enthält eine Regel für genau dieselben Verbindungen. Deine Regel geht ihr vor. Läuft deine ab oder schaltest du sie ab, gilt wieder das Regelpaket.",
                                        "A rule package (“Block Windows telemetry” or “Block error reports”) contains a rule for exactly the same connections. Your rule takes precedence. If it expires or you switch it off, the rule package applies again."),
                App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
        return placed.Rule;
    }

    /// <summary>Regeln aufräumen: zeigt, was sich ändert, und wendet es nach Bestätigung an. Ob ein Programm noch existiert,
    /// wird außerhalb der Sperre der Engine geprüft (ein nicht erreichbares Netzlaufwerk hielte sonst den Filter an).</summary>
    private void CleanupRules_Click(object sender, RoutedEventArgs e)
    {
        var processes = App.Engine.Read(s => s.Rules.Where(r => !r.Factory).Select(r => r.Process).Distinct(StringComparer.OrdinalIgnoreCase).ToList());
        var vanished = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in processes)
        {
            // Nur volle Pfade, die nicht verallgemeinert werden (Temp- und Versionsordner werden zu *); nie Muster, Dateinamen oder „System“.
            if (p.Contains('*') || p.IndexOf('\\') < 0 || AlertRules.ProcessPattern(p) != p) continue;
            try { if (!File.Exists(p)) vanished.Add(p); } catch { }
        }
        var plan = App.Engine.Read(s => RuleCleanup.Plan(s.Rules, vanished));
        if (plan.Empty)
        {
            MessageBox.Show(this, Loc.T("Die Regeln sind schon aufgeräumt.", "The rules are already tidy."), App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var lines = new List<string>();
        if (plan.Generalized > 0)
            lines.Add(Loc.F("{0} Regeln gelten künftig für jede Kopie und Version ihres Programms (wechselnde Ordnernamen wie Temp-Zufallsordner oder Versionsnummern werden zu *).",
                            "{0} rules will apply to every copy and version of their program (changing folder names such as random temp folders or version numbers become *).", plan.Generalized));
        if (plan.Redundant > 0)
            lines.Add(Loc.F("{0} doppelte oder überflüssige Regeln entfallen (eine umfassendere Regel entscheidet schon genauso).",
                            "{0} duplicate or superfluous rules are removed (a broader rule already decides the same way).", plan.Redundant));
        if (plan.MergedFrom > 0)
            lines.Add(Loc.F("{0} gleichartige Regeln werden zu {1} zusammengefasst (mehrere Gegenstellen in einer Regel).",
                            "{0} rules of the same kind are combined into {1} (several remotes in one rule).", plan.MergedFrom, plan.MergedInto));
        if (plan.Vanished > 0)
        {
            var names = vanished.Select(Rule.NameOf).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.CurrentCultureIgnoreCase).ToList();
            lines.Add(Loc.F("{0} Regeln für Programme, die es nicht mehr gibt, entfallen:", "{0} rules for programs that no longer exist are removed:", plan.Vanished)
                      + " " + string.Join(", ", names.Take(8)) + (names.Count > 8 ? " …" : ""));
        }
        var text = string.Join("\n\n", lines.Select(l => "• " + l)) + "\n\n"
                   + Loc.F("Werksregeln bleiben unberührt. Vorher {0} Regeln, danach {1}. Jetzt aufräumen?",
                           "Factory rules stay untouched. Before: {0} rules, after: {1}. Clean up now?", plan.Before, plan.Rules.Count);
        if (MessageBox.Show(this, text, App.Title, MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        // Unter der Sperre neu planen: inzwischen geänderte Regeln (z. B. aus einem Warnfenster) gehen so nicht verloren.
        App.Engine.Mutate(s =>
        {
            var fresh = RuleCleanup.Plan(s.Rules, vanished);
            s.Rules.Clear();
            s.Rules.AddRange(fresh.Rules);
        });
    }

    private void DeleteRule_Click(object sender, RoutedEventArgs e)
    {
        var rows = RulesList.SelectedItems.Cast<RuleRow>().ToList();
        if (rows.Count == 0) return;
        var ids = rows.Where(r => !r.Rule.Factory).Select(r => r.Rule.Id).ToHashSet();
        if (ids.Count == 0)
        {
            MessageBox.Show(this, Loc.T("Werksregeln lassen sich nicht löschen, nur ausschalten.", "Factory rules cannot be deleted, only switched off."), App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (ids.Count > 1 && MessageBox.Show(this, Loc.F("{0} Regeln löschen?", "Delete {0} rules?", ids.Count), App.Title, MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        App.Engine.Mutate(s => s.Rules.RemoveAll(r => ids.Contains(r.Id)));
    }

    private void ImportRules_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = Loc.T("Regeln oder Blockliste importieren", "Import Rules or Blocklist"),
            Filter = Loc.T("Regeln und Listen", "Rules and lists") + "|*.lsrules;*.json;*.txt;*.hosts|" + Loc.T("Alle Dateien", "All files") + "|*.*",
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            var doc = LsRules.Parse(File.ReadAllText(dialog.FileName));
            if (doc.Rules.Count == 0 && doc.Count == 0) throw new InvalidDataException(Loc.T("Die Datei enthält keine Regeln.", "The file contains no rules."));
            var name = doc.Name.Length > 0 ? doc.Name : Path.GetFileNameWithoutExtension(dialog.FileName);
            var list = doc.Count == 0 ? null : new Blocklist { Name = name };
            list?.Take(doc);
            // Die Listendatei entsteht vor dem Eintragen und außerhalb der Sperre der Engine; scheitert das, bleibt alles beim Alten.
            if (list != null) App.Engine.Store.SaveBlocklist(list);
            LsRules.Adopted adopted = null!;
            App.Engine.Mutate(s =>
            {
                adopted = LsRules.Adopt(s, doc.Rules, Environment.GetFolderPath(Environment.SpecialFolder.Windows), DateTime.Now);
                if (list != null) s.Blocklists.Add(list);
            });
            var text = Loc.F("Importiert: {0} Regeln, {1} Blocklisten-Einträge.", "Imported: {0} rules, {1} blocklist entries.", adopted.Added, doc.Count);
            if (adopted.Known > 0) text += "\n" + Loc.F("Schon vorhanden, nicht doppelt angelegt: {0}", "Already present, not added again: {0}", adopted.Known);
            if (adopted.Expired > 0) text += "\n" + Loc.F("Abgelaufen, nicht übernommen: {0}", "Expired, not taken over: {0}", adopted.Expired);
            if (adopted.Profiles.Count > 0) text += "\n" + Loc.F("Neu angelegte Profile: {0}", "New profiles created: {0}", string.Join(", ", adopted.Profiles));
            MessageBox.Show(this, text, App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, Loc.T("Import fehlgeschlagen:\n", "Import failed:\n") + ex.Message, App.Title, MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ExportRules_Click(object sender, RoutedEventArgs e)
    {
        var selected = RulesList.SelectedItems.Cast<RuleRow>().Select(r => r.Rule).ToList();
        var all = App.Engine.Read(s => s.Rules.ToList());
        var own = LsRules.Choose([], all);
        if (selected.Count > 0 && own.Any(r => selected.All(x => x.Id != r.Id)))
        {
            var answer = MessageBox.Show(this, Loc.F("Nur die ausgewählten Regeln exportieren?\n\nJa – nur die Auswahl ({0})\nNein – alle eigenen Regeln ({1})",
                    "Export only the selected rules?\n\nYes – only the selection ({0})\nNo – all of your own rules ({1})", selected.Count, own.Count),
                App.Title, MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
            if (answer == MessageBoxResult.Cancel) return;
            if (answer == MessageBoxResult.No) selected = [];
        }
        var chosen = LsRules.Choose(selected, all);
        var rules = chosen.Where(LsRules.Portable).ToList();
        // Vor dem Speichern sagen, was fehlt und was andere Programme nicht übernehmen.
        var notes = new List<string>();
        if (rules.Count < chosen.Count)
            notes.Add(Loc.F("Nicht dabei, weil nur bis zum Beenden eines Programms oder bis zum Neustart von Windows gültig: {0}",
                "Left out because they only apply until a program quits or until Windows restarts: {0}", chosen.Count - rules.Count));
        if (rules.Count(LsRules.HasOwnLimits) is > 0 and var limited)
            notes.Add(Loc.F("Nur für einen Windows-Dienst, in einem Profil oder befristet gültig: {0}. SnitchBox übernimmt diese Angaben beim Import. Little Snitch und andere Programme kennen sie nicht, dort gälten die Regeln ohne diese Einschränkung.",
                "Limited to a Windows service, a profile or a period of time: {0}. SnitchBox restores these limits on import. Little Snitch and other programs do not know them; there the rules would apply without these limits.", limited));
        if (notes.Count > 0 || rules.Count == 0)
        {
            var text = Loc.F("Regeln im Export: {0}", "Rules in the export: {0}", rules.Count) + string.Concat(notes.Select(n => "\n\n" + n));
            if (MessageBox.Show(this, text, App.Title, rules.Count == 0 ? MessageBoxButton.OK : MessageBoxButton.OKCancel, MessageBoxImage.Information) != MessageBoxResult.OK
                || rules.Count == 0) return;
        }
        var dialog = new SaveFileDialog
        {
            Title = Loc.F("Regeln exportieren ({0})", "Export Rules ({0})", rules.Count), Filter = "Little Snitch Rules|*.lsrules", FileName = "SnitchBox.lsrules",
        };
        if (dialog.ShowDialog(this) != true) return;
        try { File.WriteAllText(dialog.FileName, LsRules.Export("SnitchBox", rules)); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, App.Title, MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    // ---------------------------------------------------------------- Netzwerkmonitor

    /// <summary>Netzwerkmonitor auffrischen (jede Sekunde nach der Messung, sonst nach Suche, Löschen, Download); misst selbst nicht –
    /// sonst zählte jede Taste der Suche als eigene Sekunde in der Rate.</summary>
    private void Tick()
    {
        if (Tabs.SelectedItem == BlocklistTab && BlocklistList.ItemsSource is List<BlocklistRow> lists)
        {
            if (lists.Count(r => r.Refresh()) > 0) ShowBlocklistWarnings(lists.Select(r => r.List));
            return;
        }
        if (Tabs.SelectedIndex != 1) return;
        if (DaysToggle.IsChecked == true) { if (App.Engine.Daily.Version != _dailyVersion) UpdateDayChart(); }
        else DrawChart();
        long history = App.Engine.History.Version, traffic = App.Engine.Traffic.Version, volume = App.Engine.History.VolumeVersion;
        if (history == _historyVersion && traffic == _trafficVersion && volume == _volumeVersion) return;
        var connectionsChanged = history != _historyVersion;
        var volumesChanged = volume != _volumeVersion;
        _historyVersion = history;
        _trafficVersion = traffic;
        _volumeVersion = volume;
        ReloadMonitor(connectionsChanged);
        // Neu aufgebaute Zeilen zeigen die Datenmengen ohnehin; bestehende nur auffrischen.
        if (volumesChanged && !connectionsChanged && ConnectionList.ItemsSource is IEnumerable<ConnectionRow> shown)
        {
            foreach (var row in shown) row.RefreshVolume();
            if (MapToggle.IsChecked == true) UpdateMonitorMap(shown.Select(r => r.Record)); // aktive Verbindungen live
        }
    }

    private void SampleTraffic()
    {
        long rx = 0, tx = 0;
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                // Ohne VPN-Adapter: Deren Verkehr läuft verschlüsselt ein zweites Mal über den echten Adapter und zählte sonst doppelt.
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback
                    || NetAdapters.IsVpn((int)ni.NetworkInterfaceType, ni.Description, ni.Name)) continue;
                var st = ni.GetIPStatistics();
                rx += st.BytesReceived;
                tx += st.BytesSent;
            }
        }
        catch { return; }
        if (_lastRx >= 0)
        {
            _down.Add(Math.Max(0, rx - _lastRx));
            _up.Add(Math.Max(0, tx - _lastTx));
            if (_down.Count > 120) { _down.RemoveAt(0); _up.RemoveAt(0); }
        }
        _lastRx = rx;
        _lastTx = tx;
    }

    private void DrawChart()
    {
        if (_down.Count == 0) return;
        double w = ChartArea.ActualWidth, h = ChartArea.ActualHeight;
        if (w < 10 || h < 10) return;
        var max = Math.Max(1024, Math.Max(_down.Max(), _up.Max()));
        PointCollection Points(List<double> values)
        {
            var pts = new PointCollection(values.Count);
            for (var i = 0; i < values.Count; i++)
                pts.Add(new Point(w - (values.Count - 1 - i) * (w / 119), h - 1 - values[i] / max * (h - 3)));
            return pts;
        }
        DownLine.Points = Points(_down);
        UpLine.Points = Points(_up);
        DownText.Text = "↓ " + Ui.Rate(_down[^1]);
        UpText.Text = "↑ " + Ui.Rate(_up[^1]);
    }

    /// <summary>Zeile der Programmliste: Pfad, bei einem Windows-Dienst „Pfad|Dienst“ („|“ kommt in Pfaden nicht vor).</summary>
    private static string KeyOf(ConnectionRecord r) => r.Service.Length > 0 ? r.ProcessPath + "|" + r.Service : r.ProcessPath;

    private static string DisplayName(string path)
    {
        if (path.IndexOf('|') is var bar and >= 0)
        {
            var service = path[(bar + 1)..];
            return Loc.F("Windows-Dienst: {0}", "Windows service: {0}", Rule.ServiceTitle(service) ?? service);
        }
        if (path.Length == 0) return Loc.T("Unbekannter Prozess", "Unknown Process");
        if (Ui.KnownLabel(path) is { } label) return label;
        var title = Native.InfoOf(path).Title;
        return title.Length > 0 ? title : Rule.NameOf(path);
    }

    /// <summary>Gruppe einer Zeile der Programmliste („Pfad|Dienst“ ist ein Windows-Dienst; leerer Pfad = unbekannter Prozess).</summary>
    private static ProcessGroup GroupOf(string key) =>
        key.IndexOf('|') is var bar and >= 0 ? ProcessGroups.Of(key[..bar], key[(bar + 1)..]) : ProcessGroups.Of(key);

    /// <summary>Erstes Element eines Typs in der Darstellung (etwa die Rollleiste einer Liste).</summary>
    private static T? FindChild<T>(DependencyObject parent) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            if (child is T found) return found;
            if (FindChild<T>(child) is { } deeper) return deeper;
        }
        return null;
    }

    /// <summary>Aktualisiert die Programmliste an Ort und Stelle (sie ändert sich jede Sekunde durch die Datenmengen);
    /// neu aufgebaut wird nur, wenn ein Programm dazukommt. So bleiben Auswahl und Rollposition erhalten.</summary>
    private void ReloadMonitor(bool connectionsChanged)
    {
        var allRecords = App.Engine.History.Snapshot();
        // Anzeigename je Programmzeile, einmal je Takt (liest Dateiinformationen).
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string NameOf(string key) => names.TryGetValue(key, out var n) ? n : names[key] = DisplayName(key);
        var records = _searchTerms.Length == 0 ? allRecords : allRecords.Where(r => MatchesSearch(r, NameOf(KeyOf(r)))).ToList();
        var traffic = App.Engine.Traffic.Snapshot().ToDictionary(t => t.ProcessPath, StringComparer.OrdinalIgnoreCase);
        // Mit Verlauf: Datenmengen je Programm über die aufgehobenen Tage (die Rate bleibt die aktuelle).
        var historyDays = App.Engine.Read(s => s.Settings.HistoryDays);
        var totals = historyDays > 0 ? App.Engine.Daily.Totals(App.HistoryKeepFrom(historyDays)) : null;
        MonitorHint.Text = historyDays > 0
            ? Loc.F("Verlauf der letzten {0} Tage, auch über Neustarts. ↓ empfangen, ↑ gesendet; in Klammern die aktuelle Rate.",
                    "History of the last {0} days, also across restarts. ↓ received, ↑ sent; current rate in parentheses.", historyDays)
            : Loc.T("Verbindungen und Datenmengen seit dem Start von SnitchBox. ↓ empfangen, ↑ gesendet; in Klammern die aktuelle Rate.",
                    "Connections and data volumes since SnitchBox started. ↓ received, ↑ sent; current rate in parentheses.");
        // Je Programm eine Zeile, bei svchost.exe je Windows-Dienst (Schlüssel „Pfad|Dienst“).
        var groups = records.GroupBy(KeyOf, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        // Auch Programme zeigen, die nur Daten übertragen (Verbindungen von vor dem Start).
        // Gruppiert (Einstellung): erst nach Gruppe (KI, Browser … Windows, Andere), darin wie bisher nach Name, Unbekanntes zuletzt.
        var grouped = App.Engine.Read(s => s.Settings.GroupLists);
        // Mit Verlauf auch Programme, von denen nur Datenmengen aufgehoben sind (keine Zeile mehr, in dieser Sitzung noch kein Verkehr) –
        // sonst fehlten sie in der Liste und in „Alle Programme“, das Diagramm zählte sie aber.
        // Verkehr dieser Sitzung nur vor dem Zeitraum (SnitchBox lief tagelang) zählt nicht mehr – außer er läuft gerade.
        IEnumerable<string> volumeKeys = totals == null ? traffic.Keys
            : totals.Keys.Union(traffic.Values.Where(t => t.RateDown > 0 || t.RateUp > 0).Select(t => t.ProcessPath), StringComparer.OrdinalIgnoreCase);
        // Bei einer Suche: Programme mit passenden Verbindungen, dazu solche ohne Verbindung, deren Name oder Pfad passt.
        IEnumerable<string> trafficOnly = _searchTerms.Length == 0 ? volumeKeys
            : _searchCountries.Length > 0 ? Array.Empty<string>() : volumeKeys.Where(k => MatchesText(NameOf(k) + " " + k));
        var paths = groups.Keys.Union(trafficOnly, StringComparer.OrdinalIgnoreCase)
            .Select(p =>
            {
                var group = grouped ? GroupOf(p) : ProcessGroup.AllPrograms; // einmal je Zeile
                return (Path: p, Name: NameOf(p), Order: (int)group, Group: grouped ? ProcessGroups.Title(group) : "");
            })
            .OrderBy(p => p.Order).ThenBy(p => p.Path.Length == 0)
            .ThenBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(p => p.Path, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var same = _processRows.Count == paths.Count + 1;
        for (var i = 0; same && i < paths.Count; i++)
            same = string.Equals(_processRows[i + 1].Path, paths[i].Path, StringComparison.OrdinalIgnoreCase) && _processRows[i + 1].Group == paths[i].Group;
        if (!same)
        {
            _loading = true;
            // Beim Neuaufbau (ein Programm kam dazu) die Rollposition behalten; gruppiert werden dabei auch die Gruppen neu angelegt.
            var scroller = FindChild<ScrollViewer>(ProcessList);
            var offset = scroller?.VerticalOffset ?? 0;
            _processRows.Clear();
            _processRows.Add(new ProcessRow { Path = null, Name = Loc.T("Alle Programme", "All Programs") });
            foreach (var p in paths) _processRows.Add(new ProcessRow { Path = p.Path, Name = p.Name, Group = p.Group });
            ApplyGrouping(ProcessList, grouped);
            var before = _selectedProcess;
            ProcessList.SelectedItem = _processRows.FirstOrDefault(r => string.Equals(r.Path, _selectedProcess, StringComparison.OrdinalIgnoreCase)) ?? _processRows[0];
            _selectedProcess = (ProcessList.SelectedItem as ProcessRow)?.Path;
            _loading = false;
            // Die Auswahl fiel weg (etwa durch die Suche) oder „Alle Programme“ umfasst andere Programme: Tagesdiagramm nachziehen.
            if (DaysToggle.IsChecked == true && (_selectedProcess == null || !string.Equals(before, _selectedProcess, StringComparison.OrdinalIgnoreCase))) UpdateDayChart();
            connectionsChanged = true;
            if (scroller != null && offset > 0)
                Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () => scroller.ScrollToVerticalOffset(offset));
        }

        static Brush State(IEnumerable<ConnectionRecord> rs) => rs.Any(r => r.Pending) ? Ui.Ask : rs.Any(r => r.Allowed == false) ? Ui.Deny : Ui.None;
        var all = _processRows[0];
        all.Summary = Loc.F("{0} Programme · {1} Gegenstellen", "{0} programs · {1} remotes", paths.Count, records.Count);
        // Summen über die gezeigten Programme (Programmzählung; Windows-Dienste stecken in svchost.exe) – mit Suche nur die gefundenen.
        var shown = paths.Select(p => p.Path.Split('|')[0]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        bool Counted(string path) => shown.Contains(path);
        all.DownText = Ui.Volume("↓", totals?.Where(p => Counted(p.Key)).Sum(p => p.Value.Down) ?? traffic.Values.Where(t => Counted(t.ProcessPath)).Sum(t => t.Down),
            traffic.Values.Where(t => Counted(t.ProcessPath)).Sum(t => t.RateDown));
        all.UpText = Ui.Volume("↑", totals?.Where(p => Counted(p.Key)).Sum(p => p.Value.Up) ?? traffic.Values.Where(t => Counted(t.ProcessPath)).Sum(t => t.Up),
            traffic.Values.Where(t => Counted(t.ProcessPath)).Sum(t => t.RateUp));
        all.StateBrush = State(records);
        var serviceHosts = groups.Keys.Where(k => k.Contains('|')).Select(k => k[..k.IndexOf('|')]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var row in _processRows.Skip(1))
        {
            // Datenmengen: je Programm aus der Programmzählung; ein einzelner Windows-Dienst aus den Summen seiner Gegenstellen
            // (nur Verbindungen, die SnitchBox entschieden hat).
            var isService = row.Path!.Contains('|');
            traffic.TryGetValue(row.Path!, out var t);
            groups.TryGetValue(row.Path!, out var g);
            if (isService && g != null)
            {
                row.DownText = Ui.Volume("↓", g.Sum(r => r.Down), g.Sum(r => r.RateDown));
                row.UpText = Ui.Volume("↑", g.Sum(r => r.Up), g.Sum(r => r.RateUp));
            }
            else
            {
                // Mit Verlauf nur die aufgehobenen Tage (wie „Alle Programme“ und das Diagramm), sonst seit dem Start.
                var sum = totals == null ? (t.Down, t.Up) : totals.GetValueOrDefault(row.Path!);
                row.DownText = Ui.Volume("↓", sum.Down, t.RateDown);
                row.UpText = Ui.Volume("↑", sum.Up, t.RateUp);
            }
            if (g != null)
            {
                row.Summary = Loc.F("{0} Gegenstellen · zuletzt {1}", "{0} remotes · last {1}", g.Count, Ui.When(g.Max(r => r.LastSeen)));
                row.StateBrush = State(g);
            }
            else
            {
                row.Summary = serviceHosts.Contains(row.Path!)
                    ? Loc.T("Datenmenge aller Windows-Dienste zusammen", "Data volume of all Windows services combined")
                    : totals != null && !traffic.ContainsKey(row.Path!)
                        ? Loc.T("Nur Datenmenge aus dem Verlauf", "Data volume from the history only")
                        : Loc.T("Verbindung bestand schon vor dem Start", "Connection existed before start");
                row.StateBrush = Ui.None;
            }
        }
        if (connectionsChanged) ShowConnections(records);
    }

    /// <param name="records">Schon nach der Suche gefilterte Zeilen; null = jetzt holen und filtern.</param>
    private void ShowConnections(List<ConnectionRecord>? records = null)
    {
        records ??= _searchTerms.Length == 0 ? App.Engine.History.Snapshot()
            : App.Engine.History.Snapshot().Where(r => MatchesSearch(r, DisplayName(KeyOf(r)))).ToList();
        var selected = (ConnectionList.SelectedItem as ConnectionRow)?.Record;
        var rows = records
            .Where(r => _selectedProcess == null || KeyOf(r).Equals(_selectedProcess, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(r => r.LastSeen).Select(r => new ConnectionRow(r)).ToList();
        ConnectionList.ItemsSource = rows;
        if (selected != null) ConnectionList.SelectedItem = rows.FirstOrDefault(r => r.Record == selected);
        if (MapToggle.IsChecked == true) UpdateMonitorMap(rows.Select(r => r.Record));
    }

    // ---------------------------------------------------------------- Suche, Karte und Tage im Netzwerkmonitor

    private void MonitorSearch_Changed(object sender, TextChangedEventArgs e)
    {
        MonitorSearchHint.Visibility = MonitorSearchBox.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        var terms = MonitorSearchBox.Text.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (terms.SequenceEqual(_searchTerms)) return;
        _searchTerms = terms;
        // „land:DE“ / „country:DE“ (setzt ein Doppelklick auf der Karte): genau dieses Land, nicht jeder Text, der den Namen enthält.
        static string? CountryCode(string t)
        {
            foreach (var prefix in new[] { "land:", "country:" })
                if (t.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && t.Length == prefix.Length + 2) return t[prefix.Length..].ToUpperInvariant();
            return null;
        }
        _searchCountries = terms.Select(CountryCode).OfType<string>().ToArray();
        _searchWords = terms.Where(t => CountryCode(t) == null).ToArray();
        _historyVersion = -1; // Programmliste und Verbindungen beim nächsten Takt neu – hier gleich
        Tick();
    }

    private static bool Contains(string text, string term) =>
        System.Globalization.CultureInfo.CurrentCulture.CompareInfo.IndexOf(text, term,
            System.Globalization.CompareOptions.IgnoreCase | System.Globalization.CompareOptions.IgnoreNonSpace) >= 0;

    private bool MatchesText(string text) => _searchWords.All(t => Contains(text, t));

    /// <summary>Passt eine Zeile zur Suche? Durchsucht werden Programmname, Pfad, Dienst, Gegenstelle, Adresse, Port, Protokoll, Land,
    /// Zustand und Richtung; Groß-/Kleinschreibung und Akzente zählen nicht („osterreich“ findet „Österreich“).</summary>
    private bool MatchesSearch(ConnectionRecord r, string name)
    {
        var state = r.Allowed switch
        {
            true => Loc.T("Erlaubt", "Allowed"),
            false => r.List != null ? Loc.T("Verboten", "Denied") + " " + Loc.T("Liste", "List") + " " + Loc.T("Blockliste ", "Blocklist ") + r.List : Loc.T("Verboten", "Denied"),
            _ => r.Pending ? Loc.T("Fragt …", "Asking…") : Loc.T("Ohne Regel", "No rule"),
        };
        // Mit dem Grund: so findet die Suche auch „Alias“, „übergeht“ oder den Namen einer Regel.
        var text = string.Join(" ", name, r.ProcessPath, r.Service, r.Host, r.Remote.ToString(), r.Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            r.Protocol == Proto.Tcp ? "TCP" : "UDP", CountryName(r.Remote), state, r.Reason,
            r.Direction == Direction.Outgoing ? Loc.T("→ ausgehend", "→ outgoing") : Loc.T("← eingehend", "← incoming"));
        if (_searchCountries.Length > 0)
        {
            var code = GeoData.Current?.CountryOf(r.Remote.ToAddress());
            if (code == null || !_searchCountries.Contains(code)) return false;
        }
        return MatchesText(text);
    }

    /// <summary>Land einer Gegenadresse in der Sprache von SnitchBox (leer ohne Ländertabelle, bei privaten Adressen oder unbekannt).</summary>
    private string CountryName(IpKey remote)
    {
        var geo = GeoData.Current;
        if (geo == null) return "";
        if (geo != _countryNamesFrom || _countryNames.Count > 20_000)
        {
            _countryNames.Clear();
            _countryNamesFrom = geo;
        }
        if (_countryNames.TryGetValue(remote, out var known)) return known;
        var code = geo.CountryOf(remote.ToAddress());
        return _countryNames[remote] = code == null ? "" : WorldMap.Default.Find(code)?.Name ?? code;
    }

    /// <summary>Karte statt Liste, Tage statt Rate – wie die Umschalter stehen.</summary>
    private void ApplyMonitorView()
    {
        var map = MapToggle.IsChecked == true;
        MonitorMapFrame.Visibility = map ? Visibility.Visible : Visibility.Collapsed;
        ConnectionList.Visibility = map ? Visibility.Collapsed : Visibility.Visible;
        var days = DaysToggle.IsChecked == true;
        DayChart.Visibility = days ? Visibility.Visible : Visibility.Collapsed;
        ChartArea.Visibility = days ? Visibility.Collapsed : Visibility.Visible;
        if (!days) ChartTitle.Text = Loc.T("Datenverkehr gesamt", "Total traffic");
    }

    private void MapToggle_Click(object sender, RoutedEventArgs e)
    {
        var on = MapToggle.IsChecked == true;
        App.Engine.SaveUiSetting(s => s.MonitorMap = on);
        ApplyMonitorView();
        if (on && ConnectionList.ItemsSource is IEnumerable<ConnectionRow> rows) UpdateMonitorMap(rows.Select(r => r.Record));
    }

    private void DaysToggle_Click(object sender, RoutedEventArgs e)
    {
        var on = DaysToggle.IsChecked == true;
        App.Engine.SaveUiSetting(s => s.MonitorDays = on);
        ApplyMonitorView();
        if (on) UpdateDayChart();
        else DrawChart();
    }

    /// <summary>Balken je Tag für das gewählte Programm (ein Windows-Dienst: alle Dienste zusammen, wie die Programmzählung), höchstens
    /// 60 Tage; ohne Verlauf eine Woche (nur heute hat Daten).</summary>
    private void UpdateDayChart()
    {
        _dailyVersion = App.Engine.Daily.Version;
        var days = App.Engine.Read(s => s.Settings.HistoryDays);
        var count = days <= 0 ? 7 : Math.Min(days, 60); // = HistoryKeepFrom: heute und die Tage davor
        var today = DateOnly.FromDateTime(DateTime.Now);
        var key = _selectedProcess;
        var path = key?.Split('|')[0];
        // „Alle Programme“ bei einer Suche: nur die gefundenen (wie die Summe in der Liste).
        var found = path == null && _searchTerms.Length > 0;
        IReadOnlyCollection<string>? paths = path != null ? [path]
            : found ? _processRows.Skip(1).Select(r => r.Path!.Split('|')[0]).ToHashSet(StringComparer.OrdinalIgnoreCase) : null;
        var series = App.Engine.Daily.Series(paths, today.AddDays(-(count - 1)), today);
        DayChart.Series = series;
        ChartTitle.Text = path != null ? Loc.F("Datenmenge je Tag, {0}, {1} Tage", "Data volume per day, {0}, {1} days", DisplayName(path), count)
            : found ? Loc.F("Datenmenge je Tag, gefundene Programme, {0} Tage", "Data volume per day, programs found, {0} days", count)
            : Loc.F("Datenmenge je Tag, alle Programme, {0} Tage", "Data volume per day, all programs, {0} days", count);
        DownText.Text = "↓ " + Ui.Size(series.Sum(d => d.Down));
        UpText.Text = "↑ " + Ui.Size(series.Sum(d => d.Up));
    }

    /// <summary>Land laut Windows-Region (Einstellungen → Zeit und Sprache) – ohne Netzabfrage; Ausgangspunkt der Linien auf der Karte.</summary>
    private static MapCountry? HomeCountry()
    {
        try { return WorldMap.Default.Find(System.Globalization.RegionInfo.CurrentRegion.TwoLetterISORegionName); }
        catch (Exception) { return null; }
    }

    private sealed class CountryAgg
    {
        public long Down, Up;
        public int Allowed, Denied, Open;
        public bool Active;
        public readonly List<ConnectionRecord> Records = [];
    }

    /// <summary>Weltkarte des Netzwerkmonitors: je Land ein Punkt mit der Zahl der Gegenstellen (rot, wenn alle Verbindungen dorthin
    /// verboten sind), Linien von deinem Land aus; gerade übertragende kräftig, die übrigen blass.</summary>
    private void UpdateMonitorMap(IEnumerable<ConnectionRecord> rows)
    {
        var geo = GeoData.Current;
        // Ohne Ländertabelle nur der Hinweis: Knöpfe und Fußzeile lägen in einem kleinen Fenster darüber und haben noch nichts zu tun.
        MonitorMapEmpty.Visibility = geo == null ? Visibility.Visible : Visibility.Collapsed;
        MonitorMapTools.Visibility = MonitorMapFooter.Visibility = geo == null ? Visibility.Collapsed : Visibility.Visible;
        if (geo == null)
        {
            MonitorMap.SetRoutes([], []);
            return;
        }
        var map = WorldMap.Default;
        var home = HomeCountry();
        var byCountry = new Dictionary<MapCountry, CountryAgg>();
        // Gezählt werden überall Zeilen („Gegenstellen“ wie in der Programmliste), auch im eigenen Netz und ohne Land.
        int local = 0, unknown = 0;
        foreach (var r in rows)
        {
            var address = r.Remote.ToAddress();
            if (GeoIp.ScopeOf(address) != AddressScope.Public) { local++; continue; }
            if (map.Find(geo.CountryOf(address)) is not { } country) { unknown++; continue; }
            if (!byCountry.TryGetValue(country, out var agg)) byCountry[country] = agg = new CountryAgg();
            agg.Down += r.Down;
            agg.Up += r.Up;
            agg.Active |= r.RateDown > 0 || r.RateUp > 0;
            if (r.Allowed == true) agg.Allowed++;
            else if (r.Allowed == false) agg.Denied++;
            else agg.Open++;
            agg.Records.Add(r);
        }
        var stops = new List<MapStop>();
        var segments = new List<MapSegment>();
        foreach (var (country, agg) in byCountry)
        {
            var tip = new List<string> { country.Name, Loc.F("{0} Gegenstellen · ↓ {1} ↑ {2}", "{0} remotes · ↓ {1} ↑ {2}", agg.Records.Count, Ui.Size(agg.Down), Ui.Size(agg.Up)) };
            if (country == home) tip.Add(Loc.T("Dein Land laut Windows-Region", "Your country according to the Windows region"));
            if (agg.Active) tip.Add(Loc.T("Gerade aktiv", "Active right now"));
            if (agg.Denied > 0) tip.Add(Loc.F("{0} Verbindungen verboten", "{0} connections denied", agg.Denied));
            foreach (var r in agg.Records.OrderByDescending(r => r.Down + r.Up).ThenByDescending(r => r.LastSeen).Take(8))
                tip.Add($"{r.Host} · {DisplayName(KeyOf(r))}" + (r.Down + r.Up > 0 ? $" · {Ui.Size(r.Down + r.Up)}" : ""));
            if (agg.Records.Count > 8) tip.Add(Loc.F("… und {0} weitere", "… and {0} more", agg.Records.Count - 8));
            tip.Add(Loc.T("Doppelklick: in der Liste zeigen", "Double-click: show in the list"));
            var kind = agg.Denied > 0 && agg.Allowed == 0 && agg.Open == 0 ? StopKind.Blocked : StopKind.End;
            stops.Add(new MapStop(country, agg.Records.Count.ToString(), string.Join("\n", tip), kind));
            if (home != null && country != home) segments.Add(new MapSegment(home, country, agg.Active, kind == StopKind.Blocked));
        }
        if (home != null && !byCountry.ContainsKey(home) && byCountry.Count > 0)
            stops.Add(new MapStop(home, "▶", home.Name + "\n" + Loc.T("Dein Land laut Windows-Region", "Your country according to the Windows region"), StopKind.Start));
        stops = stops.OrderBy(s => s.Kind switch { StopKind.Start => 2, _ => 1 }).ToList();
        MonitorMap.SetRoutes(stops, segments, fadeOthers: true);
        var info = Loc.F("{0} Gegenstellen in {1} Ländern", "{0} remotes in {1} countries", byCountry.Values.Sum(a => a.Records.Count), byCountry.Count);
        if (byCountry.Values.Count(a => a.Active) is var active and > 0) info += " · " + Loc.F("{0} Länder gerade aktiv", "{0} countries active right now", active);
        if (local > 0) info += " · " + Loc.F("{0} im eigenen Netz", "{0} in the local network", local);
        if (unknown > 0) info += " · " + Loc.F("{0} ohne Land", "{0} without country", unknown);
        MonitorMapInfo.Text = info;
    }

    private void MonitorMapZoomIn_Click(object sender, RoutedEventArgs e) => MonitorMap.ZoomBy(1.5);
    private void MonitorMapZoomOut_Click(object sender, RoutedEventArgs e) => MonitorMap.ZoomBy(1 / 1.5);
    private void MonitorMapFit_Click(object sender, RoutedEventArgs e) => MonitorMap.FitRoute();
    private void MonitorMapWorld_Click(object sender, RoutedEventArgs e) => MonitorMap.FitWorld();
    private void MonitorDbIp_Click(object sender, RoutedEventArgs e) => DesktopShell.OpenUrl(this, GeoData.AttributionUrl);

    private bool _geoDownloading;

    private async void MonitorMapDownload_Click(object sender, RoutedEventArgs e)
    {
        if (_geoDownloading) return;
        if (MessageBox.Show(this,
                Loc.T("Für die Karte braucht SnitchBox eine Ländertabelle: „IP to Country Lite“ von DB-IP (rund 9 MB, Lizenz CC BY 4.0).\n\n" +
                      "Sie wird einmal von download.db-ip.com geladen und auf diesem PC gespeichert. Dabei werden keine Adressen übertragen – " +
                      "welches Land zu einem Router gehört, ermittelt SnitchBox hier.\n\nJetzt herunterladen?",
                      "For the map, SnitchBox needs a country table: “IP to Country Lite” by DB-IP (about 9 MB, license CC BY 4.0).\n\n" +
                      "It is downloaded once from download.db-ip.com and stored on this PC. No addresses are sent – SnitchBox determines " +
                      "the country of each router right here.\n\nDownload now?"),
                App.Title, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        _geoDownloading = true;
        try
        {
            var error = await GeoData.DownloadAsync(CancellationToken.None);
            if (error != null) MessageBox.Show(this, error, App.Title, MessageBoxButton.OK, MessageBoxImage.Warning);
            _historyVersion = -1; // Länder in Suche und Karte
            Tick();
            if (MapToggle.IsChecked == true && ConnectionList.ItemsSource is IEnumerable<ConnectionRow> rows) UpdateMonitorMap(rows.Select(r => r.Record));
        }
        finally { _geoDownloading = false; }
    }

    private void ProcessList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading) return;
        _selectedProcess = (ProcessList.SelectedItem as ProcessRow)?.Path;
        ShowConnections();
        if (DaysToggle.IsChecked == true) UpdateDayChart();
    }

    private void MonitorRule(bool allow)
    {
        if (ConnectionList.SelectedItem is not ConnectionRow row)
        {
            MessageBox.Show(this, Loc.T("Wähle zuerst eine Verbindung in der Liste.", "Select a connection in the list first."), App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (!AlertRules.CanRemember(row.Record.Template))
        {
            MessageBox.Show(this, Loc.T("Zu dieser Verbindung ist das Programm unbekannt. Eine Regel ohne Programm gälte für alle Programme – lege sie bei Bedarf über „Neue Regel“ bewusst an.",
                                        "The program of this connection is unknown. A rule without a program would apply to every program – create one deliberately via “New Rule” if needed."),
                App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var rule = AlertRules.Create(row.Record.Template, allow, AlertScope.Host, AlertLifetime.Forever, App.Engine.BootId, null, DateTime.Now)!;
        if (EditRule(rule, true) is not { } saved) return;
        // Greift die Regel bei dieser Verbindung? Eine genauere oder vorrangige Regel bzw. eine Blockliste kann sie überstimmen.
        var d = App.Engine.Evaluate(row.Record.Template);
        if (d.Action == saved.Action) return;
        MessageBox.Show(this, d.Action == null
                ? Loc.T("Die Regel ist gespeichert, passt aber nicht auf diese Verbindung (anderes Profil, andere Gegenstelle oder anderer Port).",
                        "The rule was saved but does not match this connection (different profile, remote or port).")
                : Loc.F("Die Regel ist gespeichert, greift bei dieser Verbindung aber nicht. Vorrang hat:\n{0}",
                        "The rule was saved but does not take effect for this connection. Taking precedence:\n{0}", d.Reason),
            App.Title, MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    /// <summary>Routenverfolgung zur gewählten Gegenstelle; ohne gewählte Verbindung alle Ziele des gewählten Programms („wohin sendet …“).
    /// Mehrere Fenster gleichzeitig gehen.</summary>
    private void MonitorTrace_Click(object sender, RoutedEventArgs e)
    {
        if ((ConnectionList.SelectedItem as ConnectionRow)?.Record is { } record)
            new TraceWindow(record.Host, record.Remote.ToAddress()).ShowNear(this);
        else TraceProgram();
    }

    private void MonitorTraceProgram_Click(object sender, RoutedEventArgs e) => TraceProgram();

    /// <summary>Alle Ziele des gewählten Programms (bei „Alle Programme“ aller Programme), die zuletzt benutzten zuerst, höchstens 20.</summary>
    private void TraceProgram()
    {
        var program = ProcessList.SelectedItem as ProcessRow;
        var key = program?.Path;
        var all = key == null;
        var name = all ? Loc.T("Alle Programme", "All Programs") : program!.Name;
        // Die Ziele holt das Fenster bei jedem Start frisch („Erneut verfolgen“ nimmt so auch neue Ziele).
        (List<TraceTarget>, int) Collect()
        {
            var records = App.Engine.History.Snapshot().Where(r => key == null || KeyOf(r).Equals(key, StringComparison.OrdinalIgnoreCase));
            var broadcasts = IcmpProber.SubnetBroadcasts();
            var targets = TraceTargets.From(records, 20, out var omitted, broadcasts.Contains);
            return (targets, omitted);
        }
        new TraceWindow(name, all, Collect).ShowNear(this);
    }

    private void MonitorAllow_Click(object sender, RoutedEventArgs e) => MonitorRule(true);
    private void MonitorDeny_Click(object sender, RoutedEventArgs e) => MonitorRule(false);

    private void MonitorClear_Click(object sender, RoutedEventArgs e)
    {
        var days = App.Engine.Read(s => s.Settings.HistoryDays);
        if (days > 0 && MessageBox.Show(this,
                Loc.F("Den Verlauf des Netzwerkmonitors löschen – alle Verbindungen und Datenmengen der letzten {0} Tage? Das lässt sich nicht rückgängig machen.",
                      "Delete the Network Monitor history – all connections and data volumes of the last {0} days? This cannot be undone.", days),
                App.Title, MessageBoxButton.OKCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel) != MessageBoxResult.OK) return;
        App.Engine.History.Clear();
        App.Engine.Traffic.Clear();
        App.Engine.Daily.Clear();
        App.DeleteHistory(); // auch der gespeicherte Verlauf
        _dailyVersion = -1;
        Tick();
    }

    // ---------------------------------------------------------------- Blocklisten

    private void ReloadBlocklists()
    {
        var selected = (BlocklistList.SelectedItem as BlocklistRow)?.List;
        var (lists, telemetry, errorReports) = App.Engine.Read(s => (s.Blocklists.ToList(), WindowsPresets.IsOn(s, WindowsPresets.Telemetry),
            WindowsPresets.IsOn(s, WindowsPresets.ErrorReports)));
        var rows = lists.Select(b => new BlocklistRow(b)).ToList();
        BlocklistList.ItemsSource = rows;
        if (selected != null) BlocklistList.SelectedItem = rows.FirstOrDefault(r => r.List == selected);
        TelemetryBox.IsChecked = telemetry;
        ErrorReportsBox.IsChecked = errorReports;
        ErrorReportsBox.IsEnabled = telemetry || errorReports;
        ShowBlocklistWarnings(lists);
    }

    /// <summary>Unter der Liste: Warnungen (sperrt Windows Update bzw. Virenschutz, ist leer, wird nicht mehr gepflegt) und der Hinweis auf
    /// Listen im alten Format.</summary>
    private void ShowBlocklistWarnings(IEnumerable<Blocklist> all)
    {
        var lists = all.ToList();
        var now = DateTime.Now;
        var warnings = new List<string>();
        foreach (var b in lists.Where(b => b.Enabled && b.SystemHit != null && b.SystemHitTime > now.AddDays(-7)))
            warnings.Add(Loc.F("⚠ „{0}“ hat {1} gesperrt ({2}, {3}). Erlaube den Host mit einer Regel (Netzwerkmonitor: Zeile wählen, „Erlauben“) oder schalte die Liste ab.",
                "⚠ “{0}” blocked {1} ({2}, {3}). Allow the host with a rule (Network Monitor: pick the row, “Allow”) or turn the list off.",
                b.Name, b.SystemHit, b.SystemHitHost ?? "", b.SystemHitTime!.Value.ToString("g", DailyChart.CultureFor())));
        foreach (var b in lists.Where(b => b is { Enabled: true, Count: 0, IsUpdating: false }))
            warnings.Add(b.Url.Length > 0
                ? Loc.F("⚠ „{0}“ ist leer und sperrt nichts – „Jetzt aktualisieren“ lädt die Liste neu.", "⚠ “{0}” is empty and blocks nothing – “Update Now” loads the list again.", b.Name)
                : Loc.F("⚠ „{0}“ ist leer und sperrt nichts – importiere die Datei neu.", "⚠ “{0}” is empty and blocks nothing – import the file again.", b.Name));
        foreach (var b in lists.Where(b => b.Enabled && b.Outdated(now)))
            warnings.Add(Loc.F("⚠ „{0}“ wurde seit {1} nicht mehr aktualisiert – besser eine gepflegte Liste abonnieren (Vorschläge oben).",
                "⚠ “{0}” has not been updated since {1} – better subscribe to a maintained list (suggestions above).",
                b.Name, b.SourceDate!.Value.ToString("d", DailyChart.CultureFor())));
        BlocklistWarning.Text = string.Join("\n", warnings);
        BlocklistWarning.Visibility = warnings.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        var hints = lists.Where(b => b is { Enabled: true, OldFormat: true, IsUpdating: false }).Select(b => b.Url.Length > 0
            ? Loc.F("„{0}“ stammt aus einer älteren SnitchBox-Version: Jeder Eintrag sperrt auch alle Subdomains, selbst wo die Liste nur genaue Hosts nennt. „Jetzt aktualisieren“ behebt das.",
                "“{0}” comes from an older SnitchBox version: every entry also blocks all subdomains, even where the list names exact hosts only. “Update Now” fixes this.", b.Name)
            : Loc.F("„{0}“ wurde mit einer älteren SnitchBox-Version importiert: Jeder Eintrag sperrt auch alle Subdomains, selbst wo die Datei nur genaue Hosts nennt. Importiere die Datei neu und entferne dann diese Liste.",
                "“{0}” was imported with an older SnitchBox version: every entry also blocks all subdomains, even where the file names exact hosts only. Import the file again and then remove this list.", b.Name)).ToList();
        BlocklistHint.Text = string.Join("\n", hints);
        BlocklistHint.Visibility = hints.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Zeile unter der Liste: Fortschritt und Ergebnis (null = nichts zu melden).</summary>
    private void ShowBlocklistStatus(string? text)
    {
        BlocklistStatus.Text = text ?? "";
        BlocklistStatus.Visibility = string.IsNullOrEmpty(text) ? Visibility.Collapsed : Visibility.Visible;
    }

    private void Telemetry_Click(object sender, RoutedEventArgs e)
    {
        var on = TelemetryBox.IsChecked == true;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        App.Engine.Mutate(s => WindowsPresets.Set(s, WindowsPresets.Telemetry, on, windows)); // baut auch Regelliste und Schalter neu auf
    }

    private void ErrorReports_Click(object sender, RoutedEventArgs e)
    {
        var on = ErrorReportsBox.IsChecked == true;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        App.Engine.Mutate(s => WindowsPresets.Set(s, WindowsPresets.ErrorReports, on, windows));
    }

    private async void BlocklistAdd_Click(object sender, RoutedEventArgs e)
    {
        var text = BlocklistUrlBox.Text.Trim();
        var name = "";
        var url = text;
        foreach (ComboBoxItem preset in BlocklistUrlBox.Items)
            if ((string)preset.Content == text) { name = text; url = (string)preset.Tag; }
        if (url.Length == 0) return;
        if (App.Engine.Read(s => s.Blocklists.Any(b => b.Url.Equals(url, StringComparison.OrdinalIgnoreCase))))
        {
            MessageBox.Show(this, Loc.T("Diese Liste ist schon abonniert.", "This list is already subscribed."), App.Title, MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var list = new Blocklist { Name = name, Url = url };
        ShowBlocklistStatus(Loc.T("Liste wird geladen …", "Loading list…"));
        App.Engine.Mutate(s => s.Blocklists.Add(list));
        var error = await BlocklistUpdater.UpdateAsync(App.Engine, list);
        ShowBlocklistStatus(null);
        if (error == null)
        {
            BlocklistUrlBox.Text = "";
            if (list.SkippedRules > 0) ShowBlocklistStatus(new BlocklistRow(list).CountTip);
            return;
        }
        App.Engine.Mutate(s => s.Blocklists.Remove(list));
        MessageBox.Show(this, Loc.T("Die Liste konnte nicht geladen werden:\n", "The list could not be loaded:\n") + error, App.Title, MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private async void BlocklistUpdate_Click(object sender, RoutedEventArgs e)
    {
        var lists = App.Engine.Read(s => s.Blocklists.Where(b => b.Url.Length > 0).ToList());
        if (lists.Count == 0) return;
        ShowBlocklistStatus(Loc.T("Listen werden aktualisiert …", "Updating lists…"));
        var errors = new List<string>();
        foreach (var l in lists)
            if (await BlocklistUpdater.UpdateAsync(App.Engine, l) is { } err) errors.Add($"{l.Name}: {err}");
        ShowBlocklistStatus(errors.Count == 0 ? Loc.T("Alle Listen sind aktuell.", "All lists are up to date.") : string.Join("\n", errors));
        ReloadBlocklists(); // ein Fehler ändert keine Regel und zeichnet die Liste deshalb nicht von selbst neu
    }

    private void BlocklistRemove_Click(object sender, RoutedEventArgs e)
    {
        if (BlocklistList.SelectedItem is not BlocklistRow row) return;
        App.Engine.Mutate(s => s.Blocklists.Remove(row.List));
        App.Engine.Store.DeleteBlocklistFile(row.List);
    }

    // ---------------------------------------------------------------- Einstellungen

    private void ReloadSettings()
    {
        ReloadNetworkProfiles();
        var s = App.Engine.Read(st => (st.Settings.MonitorIncoming, st.Settings.BlocklistAutoUpdate, st.Settings.GroupLists));
        IncomingBox.IsChecked = s.MonitorIncoming;
        AutoUpdateBox.IsChecked = s.BlocklistAutoUpdate;
        GroupListsBox.IsChecked = s.GroupLists;
        // Verlauf aufheben: aus, 7, 30, 90 Tage, ein Jahr (ein anderer Wert aus der Datei erscheint als eigener Eintrag).
        _loading = true;
        var historyDays = App.Engine.Read(st => st.Settings.HistoryDays);
        HistoryDaysBox.Items.Clear();
        foreach (var d in new[] { 0, 7, 30, 90, 365 }.Union([Math.Max(0, historyDays)]).Order())
            HistoryDaysBox.Items.Add(new ComboBoxItem
            {
                Tag = d,
                Content = d == 0 ? Loc.T("Nur bis zum Beenden", "Only until SnitchBox quits") : d == 365 ? Loc.T("1 Jahr", "1 year") : Loc.F("{0} Tage", "{0} days", d),
            });
        HistoryDaysBox.SelectedItem = HistoryDaysBox.Items.Cast<ComboBoxItem>().First(i => (int)i.Tag == Math.Max(0, historyDays));
        _loading = false;
        _autostart ??= !App.DemoMode && Autostart.Enabled;
        AutostartBox.IsChecked = _autostart;
        AutostartBox.IsEnabled = !App.DemoMode;
        ShowAutostartHint();

        // Sprache: „Wie Windows“ und die unterstützten Sprachen, jeweils in sich selbst benannt.
        _loading = true;
        if (LanguageBox.Items.Count == 0)
        {
            LanguageBox.Items.Add(Loc.F("Wie Windows ({0})", "Same as Windows ({0})", Loc.NameOf(Loc.WindowsLanguage)));
            foreach (var (_, name) in Loc.Languages) LanguageBox.Items.Add(name);
        }
        var chosen = App.Engine.Read(st => st.Settings.Language);
        LanguageBox.SelectedIndex = chosen == null ? 0 : Array.FindIndex(Loc.Languages, l => l.Code == chosen) + 1;
        _loading = false;
        DriverText.Text = App.DemoMode
            ? Loc.T("Demo-Modus: Der Treiber ist nicht geladen, es wird nichts gefiltert.", "Demo mode: the driver is not loaded, nothing is filtered.")
            : App.Service.Running
                ? Loc.T("Der Treiber WinDivert 2.2.2 ist geladen und fängt Verbindungen ab.", "The WinDivert 2.2.2 driver is loaded and intercepts connections.")
                : Loc.T("Der Treiber läuft nicht: ", "The driver is not running: ") + App.Service.Error;
    }

    /// <summary>Hinweis unter „Beim Anmelden starten“, wenn die Aufgabe eine andere oder eine für alle änderbare Datei startet
    /// (je Fenster einmal ermittelt, weil dafür schtasks läuft).</summary>
    private void ShowAutostartHint()
    {
        if (_autostartHint == null)
        {
            _autostartHint = "";
            if (_autostart == true && Autostart.Command is { } command)
            {
                var parts = new List<string>();
                if (!File.Exists(command))
                    parts.Add(Loc.F("Der Autostart startet eine Datei, die es nicht mehr gibt: {0}. Aus- und wieder einschalten, um diese hier zu verwenden.",
                                    "Autostart runs a file that no longer exists: {0}. Switch it off and on again to use this one.", command));
                else if (!string.Equals(command, Autostart.Target, StringComparison.OrdinalIgnoreCase)
                         && !string.Equals(command, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
                    parts.Add(Loc.F("Der Autostart startet eine andere Datei: {0}. Aus- und wieder einschalten, um diese hier zu verwenden.",
                                    "Autostart runs a different file: {0}. Switch it off and on again to use this one.", command));
                if (File.Exists(command) && FolderSecurity.WritersOtherThanAdmins(command) is { Count: > 0 } writers)
                    parts.Add(Loc.F("Diese Datei können auch Nicht-Administratoren austauschen ({0}); sie startet trotzdem mit Administratorrechten. Besser nach „C:\\Program Files\\SnitchBox“ verschieben.",
                                    "Non-administrators can replace this file ({0}), yet it runs with administrator rights. Better move it to “C:\\Program Files\\SnitchBox”.", string.Join(", ", writers)));
                _autostartHint = string.Join("\n", parts);
            }
        }
        AutostartHint.Text = _autostartHint;
        AutostartHint.Visibility = _autostartHint.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Autostart_Click(object sender, RoutedEventArgs e)
    {
        if (AutostartBox.IsChecked == true && Autostart.Target is { Length: > 0 } exe && FolderSecurity.WritersOtherThanAdmins(exe) is { Count: > 0 } writers
            && MessageBox.Show(this, Autostart.WarningText(exe, writers, true), App.Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
        {
            AutostartBox.IsChecked = _autostart;
            return;
        }
        Autostart.Enabled = AutostartBox.IsChecked == true;
        _autostart = Autostart.Enabled;
        AutostartBox.IsChecked = _autostart;
        _autostartHint = null;
        ShowAutostartHint();
    }

    private void LanguageBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || LanguageBox.SelectedIndex < 0) return;
        var code = LanguageBox.SelectedIndex == 0 ? null : Loc.Languages[LanguageBox.SelectedIndex - 1].Code;
        App.Engine.SaveUiSetting(s => s.Language = code);
        var target = code ?? Loc.WindowsLanguage;
        if (target == Loc.Language) return;
        Loc.Language = target;
        // Sofort wirksam: das Hauptfenster in der neuen Sprache neu öffnen (seine Texte werden beim Laden gesetzt).
        Dispatcher.BeginInvoke(() =>
        {
            var app = Application.Current as App;
            Close();
            app?.ShowMain();
            app?.RefreshTray();
        });
    }

    private void Incoming_Click(object sender, RoutedEventArgs e)
    {
        var on = IncomingBox.IsChecked == true;
        App.Engine.Mutate(s => s.Settings.MonitorIncoming = on);
    }

    private void AutoUpdate_Click(object sender, RoutedEventArgs e)
    {
        var on = AutoUpdateBox.IsChecked == true;
        App.Engine.SaveUiSetting(s => s.BlocklistAutoUpdate = on);
    }

    private void HistoryDays_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || HistoryDaysBox.SelectedItem is not ComboBoxItem { Tag: int days }) return;
        if (App.Engine.Read(s => s.Settings.HistoryDays) == days) return;
        App.Engine.SaveUiSetting(s => s.HistoryDays = days);
        if (days == 0)
        {
            // Nichts mehr aufheben: Auch was aus früheren Sitzungen schon geladen ist, muss weg – sonst stünde es unter „seit dem Start“ und
            // käme beim Wiedereinschalten zurück in die Datei.
            App.Engine.ForgetEarlierSessions();
            App.DeleteHistory();
        }
        else App.SaveHistory(background: true, force: true); // auf die neue Dauer kürzen und sichern
        _historyVersion = -1;
        _dailyVersion = -1;
    }

    private void GroupLists_Click(object sender, RoutedEventArgs e)
    {
        var on = GroupListsBox.IsChecked == true;
        App.Engine.SaveUiSetting(s => s.GroupLists = on);
        ReloadRules();
        _historyVersion = -1; // die Programmliste beim nächsten Takt neu ordnen
    }

    private void ProfileAdd_Click(object sender, RoutedEventArgs e)
    {
        var name = ProfileNameBox.Text.Trim();
        if (name.Length == 0) return;
        App.ChooseProfileByHand(name, s =>
        {
            if (!s.Settings.Profiles.Contains(name)) s.Settings.Profiles.Add(name);
        });
        ProfileNameBox.Text = "";
    }

    private void ProfileDelete_Click(object sender, RoutedEventArgs e)
    {
        CommitNetworkChoice(); // eine noch wartende Zuordnung nicht erst nach dem Löschen (womöglich auf das gelöschte Profil) anwenden
        var active = App.Engine.Read(s => s.Settings.ActiveProfile);
        if (active == null) return;
        var count = App.Engine.Read(s => s.Rules.Count(r => r.Profile == active));
        if (MessageBox.Show(this, Loc.F("Profil „{0}“ samt seinen {1} Regeln löschen?", "Delete profile “{0}” and its {1} rules?", active, count),
                App.Title, MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        var connected = App.NetworkWatcher?.Current ?? [];
        App.Engine.Mutate(s =>
        {
            s.Rules.RemoveAll(r => r.Profile == active);
            // Das Profil und seine Zuordnungen entfallen; ändert das die Wahl für das verbundene Netz, gilt die neue.
            NetworkProfiles.ChangeBindings(connected, s.Settings, st =>
            {
                st.Profiles.Remove(active);
                st.NetworkProfiles.RemoveAll(b => !b.NoSwitch && b.Profile == active);
                if (st.UnknownNetworkProfile != active) return;
                st.UnknownNetworkProfile = null;
                st.SwitchOnUnknownNetwork = false;
            });
            // Hat inzwischen schon das Netzwerk ein anderes Profil gewählt, bleibt es; sonst gilt wieder, was zum Netz gehört
            // (ohne verbundenes Netz beim nächsten Verbinden).
            if (s.Settings.ActiveProfile != active) return;
            s.Settings.ActiveProfile = null;
            if (!NetworkProfiles.HasRelevant(connected, s.Settings)) NetworkProfiles.Forget(s.Settings);
            else if (NetworkProfiles.ChooseHere(connected, s.Settings) is (true, var profile, _)) s.Settings.ActiveProfile = profile;
        });
    }

    /// <summary>Was zuletzt in „Profil je Netzwerk“ gezeichnet wurde – neu aufgebaut wird nur bei einer sichtbaren Änderung, sonst
    /// schlösse jede Regeländerung ein gerade offenes Auswahlfeld.</summary>
    private string _networkPanelShown = "";

    /// <summary>Zeilen „Profil je Netzwerk“: erst die verbundenen Netzwerke, dann die übrigen schon zugeordneten, zuletzt „Andere
    /// Netzwerke“. Je Netzwerk eine Auswahl: wie andere Netzwerke / nicht automatisch wechseln / kein Profil / ein Profil.</summary>
    private void ReloadNetworkProfiles()
    {
        if (_pendingNetworkChoice != null) return; // die Auswahl des Nutzers nicht überzeichnen; CommitNetworkChoice holt es nach
        var connected = App.NetworkWatcher?.Current ?? [];
        var s = App.Engine.Read(st => (
            Bindings: st.Settings.NetworkProfiles.Select(b => (b.NetworkId, b.Name, b.Profile, b.NoSwitch)).ToList(),
            Profiles: st.Settings.Profiles.ToList(), st.Settings.SwitchOnUnknownNetwork, st.Settings.UnknownNetworkProfile));
        var shown = string.Join("\n", Loc.Language, string.Join("|", connected.Select(c => c.Id + "=" + c.Name)), string.Join("|", s.Bindings),
            string.Join("|", s.Profiles), s.SwitchOnUnknownNetwork, s.UnknownNetworkProfile);
        if (shown == _networkPanelShown) return;
        // Eine gerade aufgeklappte Liste nicht unter dem Nutzer wegziehen; DropDownClosed holt den Neuaufbau nach.
        if (NetworkProfilesPanel.Children.OfType<StackPanel>().SelectMany(l => l.Children.OfType<ComboBox>()).Any(c => c.IsDropDownOpen)) return;
        _networkPanelShown = shown;

        var rows = connected.Select(c => (c.Id, c.Name, Connected: true)).ToList();
        foreach (var b in s.Bindings)
            if (!rows.Any(r => r.Id.Equals(b.NetworkId, StringComparison.OrdinalIgnoreCase))) rows.Add((b.NetworkId, b.Name, false));

        ComboBox Choice(IEnumerable<string> fixedItems, int selected, object tag)
        {
            // 265: Platz für den längsten festen Eintrag („Ne pas changer automatiquement“, gemessen mit Segoe UI 14).
            var combo = new ComboBox { Width = 265, VerticalAlignment = VerticalAlignment.Center, Tag = tag };
            foreach (var item in fixedItems) combo.Items.Add(item);
            combo.Items.Add(Loc.T("Kein Profil", "No Profile"));
            foreach (var p in s.Profiles) combo.Items.Add(p);
            combo.SelectedIndex = selected;
            WireNetworkChoice(combo);
            return combo;
        }
        // Index in der Auswahl: nach den festen Einträgen „Kein Profil“, dann die Profile. Ein unbekanntes Profil gibt den ersten Eintrag.
        int IndexOf(string? profile, int fixedCount) =>
            profile == null ? fixedCount : s.Profiles.IndexOf(profile) is >= 0 and var i ? fixedCount + 1 + i : 0;
        StackPanel Line(string label, string? tooltip, ComboBox combo)
        {
            var line = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 2, 0, 2) };
            line.Children.Add(new TextBlock { Text = label, ToolTip = tooltip, Width = 330, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis });
            System.Windows.Automation.AutomationProperties.SetName(combo, label);
            line.Children.Add(combo);
            return line;
        }

        // Hatte eine der Auswahlen den Fokus, bekommt ihn die neue an derselben Stelle wieder – auch den logischen Fokus eines gerade
        // inaktiven Fensters (nach dem Zurückwechseln steht er sonst auf dem Fenster selbst).
        var logical = FocusManager.GetFocusedElement(this) as DependencyObject;
        var focused = NetworkProfilesPanel.Children.OfType<StackPanel>().SelectMany(l => l.Children.OfType<ComboBox>())
            .FirstOrDefault(c => c.IsKeyboardFocusWithin || (logical != null && (logical == c || c.IsAncestorOf(logical))))?.Tag;
        NetworkProfilesPanel.Children.Clear();
        if (connected.Count == 0)
            NetworkProfilesPanel.Children.Add(new TextBlock { Text = Loc.T("Gerade ist kein Netzwerk verbunden.", "No network is connected right now."), Style = (Style)FindResource("Dim"), Margin = new Thickness(0, 2, 0, 2) });
        string[] networkItems = [Loc.T("Wie andere Netzwerke", "Like other networks"), Loc.T("Nicht automatisch wechseln", "Don't switch automatically")];
        ComboBox? refocus = null;
        foreach (var row in rows)
        {
            var binding = s.Bindings.FirstOrDefault(b => b.NetworkId.Equals(row.Id, StringComparison.OrdinalIgnoreCase));
            var selected = binding.NetworkId == null ? 0 : binding.NoSwitch ? 1 : IndexOf(binding.Profile, networkItems.Length);
            var combo = Choice(networkItems, selected, (row.Id, row.Name));
            combo.SelectionChanged += NetworkProfile_Changed; // erst nach dem Vorbelegen, sonst feuert es beim Aufbau
            NetworkProfilesPanel.Children.Add(Line(row.Name + (row.Connected ? Loc.T("  (verbunden)", "  (connected)") : ""), row.Name, combo));
            if (Equals(focused, combo.Tag)) refocus = combo;
        }
        var other = Choice([Loc.T("Profil unverändert lassen", "Keep the current profile")],
            s.SwitchOnUnknownNetwork ? IndexOf(s.UnknownNetworkProfile, 1) : 0, "other");
        other.SelectionChanged += UnknownNetworkProfile_Changed;
        NetworkProfilesPanel.Children.Add(Line(Loc.T("Andere Netzwerke", "Other networks"), null, other));
        if (Equals(focused, other.Tag)) refocus = other;
        if (refocus == null) return;
        if (IsActive) refocus.Focus();
        else FocusManager.SetFocusedElement(this, refocus);
    }

    private (ComboBox Combo, Action<Settings> Change)? _pendingNetworkChoice;

    /// <summary>Auswahl übernehmen: aus der aufgeklappten Liste (Klick, Eingabetaste, Alt+Pfeil) sofort; mit den Pfeiltasten oder
    /// Buchstaben im zugeklappten Feld erst mit der Eingabetaste oder wenn das Feld den Fokus verliert – sonst schaltete jeder
    /// Zwischenwert (etwa „Kein Profil“ auf dem Weg nach oben) das Profil um, auch mit Pausen (Sprachausgabe).</summary>
    private void QueueNetworkChoice(ComboBox combo, Action<Settings> change)
    {
        if (_pendingNetworkChoice is { } pending && pending.Combo != combo) CommitNetworkChoice();
        _pendingNetworkChoice = (combo, change);
        if (combo.IsDropDownOpen || !combo.IsKeyboardFocusWithin || Keyboard.IsKeyDown(Key.Enter) || Keyboard.IsKeyDown(Key.F4)
            || (Keyboard.Modifiers & ModifierKeys.Alt) != 0)
            CommitNetworkChoice();
    }

    /// <summary>Netzwerk-Auswahlfeld: übernimmt eine wartende Auswahl mit der Eingabetaste oder beim Verlassen; das Mausrad über dem
    /// zugeklappten Feld rollt die Seite, statt die Auswahl zu ändern.</summary>
    private void WireNetworkChoice(ComboBox combo)
    {
        combo.IsKeyboardFocusWithinChanged += (_, e) =>
        {
            if (e.NewValue is false && _pendingNetworkChoice?.Combo == combo) CommitNetworkChoice();
        };
        combo.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter && !combo.IsDropDownOpen && _pendingNetworkChoice?.Combo == combo) CommitNetworkChoice();
        };
        // Während die Liste offen war, ausgelassenen Neuaufbau nachholen.
        combo.DropDownClosed += (_, _) => Dispatcher.BeginInvoke(ReloadNetworkProfiles);
        combo.PreviewMouseWheel += (_, e) =>
        {
            if (combo.IsDropDownOpen || combo.Parent is not UIElement parent) return;
            e.Handled = true;
            parent.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = MouseWheelEvent, Source = combo });
        };
        combo.SetBinding(ToolTipProperty, new System.Windows.Data.Binding(nameof(ComboBox.SelectedItem)) { RelativeSource = System.Windows.Data.RelativeSource.Self });
    }

    private void CommitNetworkChoice()
    {
        if (_pendingNetworkChoice is not { } pending) return;
        _pendingNetworkChoice = null;
        _networkPanelShown = ""; // während der Wartezeit ausgelassenen Neuaufbau nachholen
        ChangeNetworkProfiles(pending.Change);
    }

    /// <summary>Zuordnungen ändern; umgeschaltet wird nur, wenn das die verbundenen Netzwerke betrifft (ein von Hand gewähltes Profil
    /// bleibt sonst bis zum nächsten Netzwerkwechsel).</summary>
    private static void ChangeNetworkProfiles(Action<Settings> change)
    {
        var connected = App.NetworkWatcher?.Current ?? [];
        string? switchedTo = null;
        var switched = false;
        App.Engine.ChangeSettings(s =>
        {
            switched = NetworkProfiles.ChangeBindings(connected, s, change);
            switchedTo = s.ActiveProfile;
            return switched;
        });
        if (switched) Log.Write($"Profil je Netzwerk: „{switchedTo ?? "Kein Profil"}“ nach geänderter Zuordnung");
    }

    private void NetworkProfile_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (sender is not ComboBox { Tag: ValueTuple<string, string> tag } combo || combo.SelectedIndex < 0) return;
        var (id, name) = tag;
        // 0 = wie andere Netzwerke (keine Zuordnung), 1 = nicht automatisch wechseln, 2 = kein Profil, ab 3 die Profile.
        var index = combo.SelectedIndex;
        var profile = index >= 3 ? combo.SelectedItem as string : null;
        QueueNetworkChoice(combo, s => NetworkProfiles.SetBinding(s, id,
            index == 0 ? null : new NetworkProfile { NetworkId = id, Name = name, Profile = profile, NoSwitch = index == 1 }));
    }

    private void UnknownNetworkProfile_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (sender is not ComboBox combo || combo.SelectedIndex < 0) return;
        // 0 = Profil unverändert lassen, 1 = kein Profil, ab 2 die Profile.
        var index = combo.SelectedIndex;
        var profile = index >= 2 ? combo.SelectedItem as string : null;
        QueueNetworkChoice(combo, s =>
        {
            s.SwitchOnUnknownNetwork = index >= 1;
            s.UnknownNetworkProfile = profile;
        });
    }

    private void RestartFilter_Click(object sender, RoutedEventArgs e)
    {
        if (App.DemoMode || Application.Current is not App app) return;
        App.Service.Stop();
        app.StartFilter();
        app.ShowFilterState(); // läuft der Treiber danach nicht, wird das Symbol rot
    }

    /// <summary>Kopfzeile und Einstellungen: läuft der Filter?</summary>
    internal void ReloadFilterState()
    {
        ReloadHeader();
        ReloadSettings();
    }

    private void OpenLog_Click(object sender, RoutedEventArgs e)
    {
        try { Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "notepad.exe"), $"\"{Log.FilePath}\"") { UseShellExecute = false }); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, App.Title); }
    }

    private void RestoreFactory_Click(object sender, RoutedEventArgs e)
    {
        App.Engine.Mutate(s =>
        {
            s.Settings.FactoryRulesCreated = false;
            FactoryRules.Ensure(s, Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        });
    }

    private void About_Click(object sender, RoutedEventArgs e) => App.About();

    private void Kofi_Click(object sender, RoutedEventArgs e) => DesktopShell.OpenUrl(this, "https://ko-fi.com/C5H12AP4UV");
}
