using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Threading;
using SnitchBox.Core;

namespace SnitchBox;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // Nur eine Instanz für den ganzen Rechner: ein zweiter Start holt das Fenster der laufenden nach vorn.
        using var mutex = new Mutex(true, @"Global\SnitchBox.Single", out var first);
        var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, @"Global\SnitchBox.Show");
        if (!first)
        {
            if (!args.Contains("--tray")) showEvent.Set();
            return 0;
        }
        var app = new App(args, showEvent);
        return app.Run();
    }
}

/// <summary>Zweisprachige Texte im XAML: {l:L de='…', en='…'} (keine Apostrophe im Text, stattdessen ’).</summary>
public sealed class L : MarkupExtension
{
    public string de { get; set; } = "";
    public string en { get; set; } = "";
    public override object ProvideValue(IServiceProvider serviceProvider) => Loc.T(de, en);
}

public sealed class App : Application
{
    private readonly string[] _args;
    private readonly EventWaitHandle _showEvent;
    private Tray? _tray;
    private MainWindow? _main;
    private AlertWindow? _alert;
    private DispatcherTimer? _housekeeping, _historyTimer;
    private Timer? _expiryTimer;
    private Demo? _demo;
    private bool _quitting;

    internal static FirewallEngine Engine { get; private set; } = null!;
    internal static FilterService Service { get; private set; } = null!;
    /// <summary>Schaltet das Profil je Netzwerk um (Einstellungen → Profile).</summary>
    internal static NetworkProfileWatcher? NetworkWatcher { get; private set; }
    /// <summary>Startet den Netzwerkfilter samt Treiber (Prüfungen ohne Treiber setzen hier etwas anderes ein).</summary>
    internal Func<bool> StartFilter { get; init; } = () => Service.Start();

    /// <summary>Profil von Hand wählen (Kopfzeile, Infobereich, neues Profil); siehe <see cref="NetworkProfiles.ChooseByHand"/>.</summary>
    internal static void ChooseProfileByHand(string? profile, Action<Store>? alsoChange = null)
    {
        var connected = NetworkWatcher?.Current ?? [];
        Engine.Mutate(s =>
        {
            alsoChange?.Invoke(s);
            NetworkProfiles.ChooseByHand(connected, s.Settings, profile);
        });
    }
    internal static bool DemoMode { get; private set; }

    /// <summary>Wird gerade gefiltert? Nein, wenn der Netzwerkfilter aus ist oder der Treiber nicht läuft (im Demo-Modus
    /// zählt nur der Schalter). Dann zeigen Infobereich und Taskleiste das rote Schild.</summary>
    internal static bool Filtering(bool filterEnabled) => filterEnabled && (DemoMode || Service.Running);

    /// <summary>Symbol und Tooltip im Infobereich neu setzen (etwa nach einem Neustart des Filters).</summary>
    internal void RefreshTray() => _tray?.Refresh();

    /// <summary>Für Prüfungen: nur Fenster und Abläufe, kein Programmstart. WPF ruft <see cref="OnStartup"/> schon mit der ersten verarbeiteten
    /// Nachricht auf, auch ohne Run – eine Prüfung arbeitete sonst mit dem echten Datenordner und dem Treiber.</summary>
    internal bool WindowsOnly { get; init; }

    internal App(string[] args, EventWaitHandle showEvent)
    {
        _args = args;
        _showEvent = showEvent;
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
    }

    public static string Version
    {
        get
        {
            var v = Assembly.GetExecutingAssembly().GetName().Version ?? new Version(1, 0, 0, 0);
            return $"{v.Major}.{v.Minor}.{v.Build}";
        }
    }

    public static int Build => Assembly.GetExecutingAssembly().GetName().Version?.Revision ?? 0;
    public static string Title => $"SnitchBox {Version} (Build {Build})";

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (WindowsOnly) return;
        try { Start(); }
        catch (Exception ex)
        {
            // Nie mit laufendem Filter, aber ohne Oberfläche weiterlaufen: dann hinge das Netz ohne Ausweg.
            // (Bei unsicherem Datenordner schreibt Log.Write bewusst nichts.)
            Log.Write("Start fehlgeschlagen: " + ex);
            try { Service?.Dispose(); } catch { }
            MessageBox.Show(ex is UnsafeDataDirException ? ex.Message : ErrorText(ex), Title, MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private void Start()
    {
        DispatcherUnhandledException += (_, a) =>
        {
            Log.Write("Absturz: " + a.Exception);
            MessageBox.Show(ErrorText(a.Exception), Title, MessageBoxButton.OK, MessageBoxImage.Error);
            a.Handled = true;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, a) => Log.Write("Absturz: " + a.ExceptionObject);
        TaskScheduler.UnobservedTaskException += (_, a) => { Log.Write("Aufgabe: " + a.Exception.Message); a.SetObserved(); };

        string? Arg(string name)
        {
            var i = Array.IndexOf(_args, name);
            return i >= 0 && i + 1 < _args.Length ? _args[i + 1] : null;
        }
        var langArg = Arg("--lang");
        if (langArg != null) Loc.Language = langArg;
#pragma warning disable WPF0001
        ThemeMode = Arg("--appearance")?.ToLowerInvariant() switch { "dark" => ThemeMode.Dark, "light" => ThemeMode.Light, _ => ThemeMode.System };
#pragma warning restore WPF0001
        DemoMode = _args.Contains("--demo");
        // Vor dem ersten Lesen oder Schreiben: der Datenordner darf nur für Administratoren beschreibbar sein. Das gilt
        // auch im Demo-Modus (die .exe läuft immer mit Administratorrechten); dessen Daten liegen getrennt im Unterordner „demo“.
        FolderSecurity.HardenDataDir(Paths.DefaultDataDir);
        HistoryFile.PrepareDirectory = FolderSecurity.EnsurePrivateDir; // Verlauf: Ordner nie mit „Benutzer lesen“ anlegen
        if (DemoMode) Paths.Override = Path.Combine(Paths.DefaultDataDir, "demo");

        Log.Write("— " + Title + " — " + Environment.ProcessPath + (DemoMode ? " (Demo)" : ""));
        // Temp-Ordner für Regeln an Programmen, die sich bei jedem Start in einen neuen Zufallsordner kopieren (AlertRules.ProcessPattern).
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        // Anzeigenamen der Windows-Dienste (Regeln für einzelne Dienste in svchost.exe).
        Rule.ServiceTitle = Native.ServiceDisplayName;
        // Geschützte Orte von Windows Update und Viren- & Bedrohungsschutz (Werksregeln, Beschriftung in den Listen).
        WindowsComponents.Configure(windows, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        AlertRules.TempRoots = new[]
            {
                Path.GetTempPath(), Environment.GetEnvironmentVariable("TEMP"), Environment.GetEnvironmentVariable("TMP"),
                Path.Combine(windows, "Temp"), Path.Combine(windows, "SystemTemp"),
            }
            .Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => Path.GetFullPath(p!)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // Bekannte Apps (Claude, ChatGPT, Browser, Entwicklerwerkzeuge, NordVPN und ihre Updater): nur Name und Symbol in den Listen.
        // Die Temp-Ordner braucht sie für Updater, die sich dorthin kopieren (Visual Studio Installer, VS-Code-Update).
        KnownApps.Configure(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            AlertRules.TempRoots, windows);
        // Windows-Programme mit verständlichem Namen und Kategorie-Symbol (nur an geschützten Windows-Orten).
        WindowsProcesses.Configure(windows, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        if (LoadStore() is not { } store)
        {
            Shutdown(1);
            return;
        }
        // Gewählte Sprache aus den Einstellungen (--lang hat Vorrang).
        if (langArg == null && store.Settings.Language != null) Loc.Language = store.Settings.Language;
        if (store.LoadProblem is { } damaged)
        {
            void Report() => MessageBox.Show(damaged, Title, MessageBoxButton.OK, MessageBoxImage.Warning);
            // Vor der Begrüßung (sie käme sonst ohne Erklärung); sonst erst filtern, dann melden.
            if (!store.Settings.FirstRunDone) Report();
            else Dispatcher.BeginInvoke(Report);
        }
        FactoryRules.Ensure(store, Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        if (!store.Settings.FirstRunDone)
        {
            // Wie beim Original: vor dem ersten Filtern die Betriebsart wählen lassen.
            var answer = MessageBox.Show(
                Loc.T("Willkommen bei SnitchBox!\n\nSoll SnitchBox bei jeder neuen Verbindung nachfragen?\n\n" +
                      "Ja – Warnmodus: jedes Programm fragt beim ersten Verbindungsversuch (anfangs viele Fragen).\n\n" +
                      "Nein – Stiller Modus: zunächst alles erlauben und nur mitschreiben. Regeln legst du dann in Ruhe im Netzwerkmonitor an.",
                      "Welcome to SnitchBox!\n\nShould SnitchBox ask about every new connection?\n\n" +
                      "Yes – Alert mode: every program asks on its first connection attempt (many questions at first).\n\n" +
                      "No – Silent mode: allow everything for now and just keep a record. You can then create rules at your leisure in the Network Monitor."),
                Title, MessageBoxButton.YesNo, MessageBoxImage.Question);
            store.Settings.Mode = answer == MessageBoxResult.Yes ? OperationMode.Alert : OperationMode.SilentAllow;
            store.Settings.FirstRunDone = true;
        }
        store.Save();

        Service = new FilterService();
        _demo = DemoMode ? new Demo() : null;
        Engine = new FirewallEngine(store, DemoMode ? _demo! : Service, BootId.Current()) { SelfPath = Environment.ProcessPath ?? "" };
        // Verlauf des Netzwerkmonitors von früher – vor dem ersten neuen Eintrag.
        LoadHistory();
        Connect(() =>
        {
            if (DemoMode)
            {
                _demo!.Start(Engine);
                return;
            }
            Service.Attach(Engine);
            if (!StartFilter())
                MessageBox.Show(Loc.T("Der Netzwerkfilter konnte nicht gestartet werden:\n\n", "The network filter could not be started:\n\n") + Service.Error
                                + "\n\n" + Loc.T("Details stehen in ", "Details are in ") + Log.FilePath, Title, MessageBoxButton.OK, MessageBoxImage.Warning);
        });
        NetworkWatcher = new NetworkProfileWatcher(Engine);
        // Erst jetzt: Solange beim Start eine Meldung offen ist (der Treiber läuft nicht), soll niemand über das Symbol schon Fenster öffnen oder beenden.
        _tray = new Tray(ShowMain, ShowAlert, QuitAsked);

        // Stündlich: Blocklisten, die älter als ein Tag sind, neu laden.
        _housekeeping = new DispatcherTimer { Interval = TimeSpan.FromHours(1) };
        _housekeeping.Tick += (_, _) => UpdateBlocklists();
        _housekeeping.Start();
        // Befristete Regeln enden pünktlich, auch wenn gerade nichts im Netz geschieht (im Hintergrund: Ablaufen schreibt die Konfiguration).
        _expiryTimer = new Timer(_ =>
        {
            try
            {
                Engine.ExpireRules();
                Engine.SavePending();
            }
            catch (Exception e) { Log.Write("Regeln ablaufen lassen: " + e); }
        }, null, 2000, 2000);
        // Alle fünf Minuten den Verlauf und die Trefferzähler der Blocklisten sichern (nur wenn sich etwas geändert hat); dazu beim Beenden
        // und beim Abmelden.
        _historyTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(5) };
        _historyTimer.Tick += (_, _) =>
        {
            SaveHistory(background: true);
            ThreadPool.QueueUserWorkItem(_ => SaveStatistics());
        };
        _historyTimer.Start();
        SessionEnding += (_, _) =>
        {
            SaveStatistics(last: true);
            SaveHistory(background: false);
        };
        Dispatcher.BeginInvoke(UpdateBlocklists, DispatcherPriority.ApplicationIdle);

        var waiter = new Thread(() =>
        {
            while (_showEvent.WaitOne()) Dispatcher.BeginInvoke(ShowMain);
        }) { IsBackground = true, Name = "ShowWaiter" };
        waiter.Start();
        ListenForQuit(@"Global\SnitchBox.Quit");

        if (!_args.Contains("--tray")) ShowMain();
        if (!DemoMode) ThreadPool.QueueUserWorkItem(_ => CheckAutostartTarget());
        WarnAboutRiskyEnvironment();
    }

    /// <summary>Oberfläche mit Engine und Filter verbinden, dann erst filtern: Eine Nachfrage kann schon mit dem ersten Paket entstehen, und ein
    /// zweiter Versuch derselben Verbindung meldet sich nicht noch einmal – sie bliebe unbemerkt angehalten.</summary>
    internal void Connect(Action startFilter)
    {
        Engine.AlertsChanged += () => Dispatcher.BeginInvoke(UpdateAlert);
        Engine.RulesChanged += () => Dispatcher.BeginInvoke(() => _tray?.Refresh());
        Engine.ListBlocksProtected += (list, what, host) =>
        {
            Log.Write($"Blockliste {list} sperrt {what}: {host}");
            Dispatcher.BeginInvoke(() => _tray?.Notify(Loc.F("Blockliste sperrt {0}", "Blocklist blocks {0}", what),
                Loc.F("„{0}“ sperrt {1} ({2}). Erlaube den Host mit einer Regel oder schalte die Liste ab.",
                      "“{0}” blocks {1} ({2}). Allow the host with a rule or turn the list off.", list, what, host)));
        };
        Service.Failed += () => Dispatcher.BeginInvoke(FilterFailed);
        startFilter();
        UpdateAlert(); // eine schon offene Nachfrage zeigen
    }

    /// <summary>Das Setup beendet SnitchBox über dieses Ereignis, damit Verlauf und Trefferzähler gesichert sind und der Filter geordnet endet
    /// (installer/Setup.cs, StopApp). Auslösen dürfen es nur Administratoren und das System, sonst könnte jedes Programm die Firewall abschalten.
    /// null, wenn es sich nicht so anlegen ließ; das Setup beendet SnitchBox dann hart.</summary>
    internal EventWaitHandle? ListenForQuit(string name)
    {
        EventWaitHandle quit;
        try
        {
            var security = new EventWaitHandleSecurity();
            // OW = Besitzer: nur warten. Ohne den Eintrag dürfte der Benutzer, dem das Ereignis gehört, dessen Rechte auch ohne Administratorrechte ändern.
            security.SetSecurityDescriptorSddlForm("D:P(A;;0x1F0003;;;BA)(A;;0x1F0003;;;SY)(A;;0x100000;;;OW)");
            quit = EventWaitHandleAcl.Create(false, EventResetMode.AutoReset, name, out var created, security);
            if (!created)
            {
                quit.Dispose();
                throw new InvalidOperationException("Den Namen benutzt schon ein anderes Programm");
            }
        }
        catch (Exception e)
        {
            Log.Write("Geordnetes Beenden durch das Setup nicht möglich: " + e.Message);
            return null;
        }
        new Thread(() =>
        {
            quit.WaitOne();
            Log.Write("Das Setup beendet SnitchBox");
            Dispatcher.BeginInvoke(Quit);
        }) { IsBackground = true, Name = "QuitWaiter" }.Start();
        return quit;
    }

    /// <summary>Der Filter hat von selbst aufgehört: überall anzeigen und anbieten, ihn neu zu starten.</summary>
    private void FilterFailed()
    {
        ShowFilterState();
        if (Service.Running) return; // schon wieder: im Fenster neu gestartet, bevor diese Meldung an der Reihe war
        if (MessageBox.Show(Service.Error + "\n\n" + Loc.T("Den Netzwerkfilter jetzt neu starten?", "Restart the network filter now?"),
                Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.Yes) != MessageBoxResult.Yes) return;
        // Während die Frage offen war, kann SnitchBox beendet (Infobereich, Setup) oder der Filter anders gestartet worden sein.
        if (_quitting || Service.Running) return;
        if (!StartFilter())
            MessageBox.Show(Loc.T("Der Netzwerkfilter konnte nicht gestartet werden:\n\n", "The network filter could not be started:\n\n") + Service.Error,
                Title, MessageBoxButton.OK, MessageBoxImage.Warning);
        ShowFilterState();
    }

    /// <summary>Infobereich, Kopfzeile und Einstellungen zeigen, ob der Filter läuft.</summary>
    internal void ShowFilterState()
    {
        RefreshTray();
        _main?.ReloadFilterState();
    }

    /// <summary>Trefferzähler der Blocklisten und nicht gespeicherte Änderungen sichern (<see cref="FirewallEngine.SaveStatistics"/>).
    /// <paramref name="last"/>: SnitchBox endet gleich. Hält ein anderes Programm die Konfiguration gerade offen, wartet es bis zu zwei Sekunden.</summary>
    private static void SaveStatistics(bool last = false)
    {
        try
        {
            var saved = Engine.SaveStatistics();
            for (var i = 0; !saved && last && i < 5; i++)
            {
                Thread.Sleep(200);
                saved = Engine.SaveStatistics();
            }
            if (!saved && last) Log.Write("Die letzten Änderungen ließen sich nicht speichern");
        }
        catch (Exception e) { Log.Write("Trefferzähler sichern: " + e.Message); }
    }

    /// <summary>Konfiguration laden. Ist sie da, aber gerade nicht lesbar (ein anderes Programm hält sie offen), fragt SnitchBox nach, statt mit
    /// Werkseinstellungen zu starten: Das nächste Speichern ersetzte sonst die eigenen Regeln. null = beenden.</summary>
    internal static Store? LoadStore()
    {
        while (true)
        {
            try { return Store.Load(); }
            catch (ConfigUnavailableException e)
            {
                var again = MessageBox.Show(e.Message + "\n\n" + Loc.T(
                        "Damit deine Regeln nicht verloren gehen, startet SnitchBox so nicht. Bis dahin wird nicht gefiltert.\n\nNoch einmal versuchen? Sonst beendet sich SnitchBox.",
                        "To keep your rules from being lost, SnitchBox does not start like this. Until then nothing is filtered.\n\nTry again? Otherwise SnitchBox quits."),
                    Title, MessageBoxButton.RetryCancel, MessageBoxImage.Warning, MessageBoxResult.Retry);
                if (again != MessageBoxResult.Retry) return null;
            }
        }
    }

    /// <summary>Umgebungsvariablen, über die die .NET-Laufzeit fremden Code lädt (Profiler, Diagnose-Ports, zusätzliche
    /// Abhängigkeiten). Der Starter SnitchBoxStart.exe entfernt sie; startet jemand SnitchBox.exe direkt mit ihnen, ist es womöglich
    /// schon geschehen – dann wenigstens Bescheid geben.</summary>
    internal static bool IsRiskyVariable(string name)
    {
        const StringComparison ic = StringComparison.OrdinalIgnoreCase;
        // Profiler, Host-Ablaufverfolgung mit Ausgabedatei (COREHOST_TRACEFILE, DOTNET_HOST_TRACEFILE).
        if (name.StartsWith("CORECLR_", ic) || name.StartsWith("COREHOST_", ic) || name.StartsWith("DOTNET_HOST_", ic)
            || name.StartsWith("COR_ENABLE_PROFILING", ic) || name.StartsWith("COR_PROFILER", ic)) return true;
        // Diagnose-Ports, zusätzliche Abhängigkeiten, Startup-Hooks – die Laufzeit liest Einstellungen unter beiden Vorsilben.
        foreach (var prefix in new[] { "DOTNET_", "COMPlus_" })
            if (name.StartsWith(prefix, ic) && name[prefix.Length..] is var rest
                && (rest.Equals("DiagnosticPorts", ic) || rest.Equals("ADDITIONAL_DEPS", ic) || rest.Equals("SHARED_STORE", ic) || rest.Equals("STARTUP_HOOKS", ic)))
                return true;
        return false;
    }

    private void WarnAboutRiskyEnvironment()
    {
        var risky = Environment.GetEnvironmentVariables().Keys.Cast<string>().Where(IsRiskyVariable).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (risky.Count == 0) return;
        Log.Write("Bedenkliche Umgebungsvariablen beim Start: " + string.Join(", ", risky));
        var text = Loc.F("SnitchBox wurde mit Umgebungsvariablen gestartet, über die fremder Code in SnitchBox geladen werden kann:\n{0}\n\n" +
                         "Hast du sie nicht bewusst gesetzt (etwa für ein Entwicklerwerkzeug), kann das ein Angriff sein – SnitchBox läuft mit Administratorrechten.\n\n" +
                         "Starte SnitchBox über SnitchBoxStart.exe (Startmenü, Autostart): Der Starter entfernt diese Variablen.",
                         "SnitchBox was started with environment variables that can load foreign code into SnitchBox:\n{0}\n\n" +
                         "If you did not set them on purpose (e.g. for a developer tool), this may be an attack – SnitchBox runs with administrator rights.\n\n" +
                         "Start SnitchBox via SnitchBoxStart.exe (Start menu, autostart): the starter removes these variables.",
                         string.Join(", ", risky));
        Dispatcher.BeginInvoke(() => MessageBox.Show(text, Title, MessageBoxButton.OK, MessageBoxImage.Warning));
    }

    /// <summary>Startet der Autostart eine Datei, die nicht nur Administratoren ändern können, einmal je Build warnen
    /// (auch bei einem schon früher eingerichteten Autostart).</summary>
    private void CheckAutostartTarget()
    {
        // Läuft auf einem Threadpool-Thread: eine Ausnahme hier beendete sonst das ganze Programm (und damit den Filter).
        try
        {
            var command = Autostart.Command;
            if (command == null) return;
            // Älterer Autostart startet SnitchBox.exe direkt, der Starter liegt jetzt daneben: auf den Starter umstellen.
            if (Autostart.Starter is { } starter && command.Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
            {
                // Aus der festen Vorlage neu anlegen; nur „abgeschaltet“ bleibt erhalten (siehe Autostart.Retarget).
                Log.Write(Autostart.Retarget() ? $"Autostart startet jetzt {starter}" : "Autostart ließ sich nicht auf den Starter umstellen");
                command = Autostart.Command ?? command;
            }
            string text;
            if (!File.Exists(command))
            {
                Log.Write($"Autostart-Ziel {command} gibt es nicht mehr");
                text = Autostart.MissingText(command);
            }
            else
            {
                var writers = FolderSecurity.WritersOtherThanAdmins(command);
                if (writers.Count == 0) return;
                Log.Write($"Autostart-Ziel {command} ist änderbar durch: {string.Join(", ", writers)}");
                text = Autostart.WarningText(command, writers, false);
            }
            if (Engine.Read(s => s.Settings.AutostartWarnedBuild) == Build) return;
            Engine.SaveUiSetting(s => s.AutostartWarnedBuild = Build);
            Dispatcher.BeginInvoke(() => MessageBox.Show(text, Title, MessageBoxButton.OK, MessageBoxImage.Warning));
        }
        catch (Exception e) { Log.Write("Autostart prüfen: " + e.Message); }
    }

    private static void UpdateBlocklists()
    {
        if (DemoMode) return;
        var due = Engine.Read(s => s.Settings.BlocklistAutoUpdate
            ? s.Blocklists.Where(b => b.Due(DateTime.Now)).ToList()
            : []);
        foreach (var b in due) _ = BlocklistUpdater.UpdateAsync(Engine, b);
    }

    internal void ShowMain()
    {
        if (_main == null)
        {
            _main = new MainWindow();
            _main.Closed += (_, _) => _main = null;
        }
        _main.Show();
        if (_main.WindowState == WindowState.Minimized) _main.WindowState = WindowState.Normal;
        _main.Activate();
    }

    private void ShowAlert()
    {
        if (_alert != null) _alert.Activate();
        else UpdateAlert();
    }

    /// <summary>Zeigt die älteste offene Nachfrage; weitere folgen, sobald sie beantwortet ist.</summary>
    private void UpdateAlert()
    {
        var alerts = Engine.Alerts;
        _tray?.Refresh();
        if (alerts.Count == 0)
        {
            _alert?.CloseSilently();
            _alert = null;
            return;
        }
        if (_alert != null && alerts.Any(a => a.Id == _alert.Alert.Id))
        {
            _alert.SetWaiting(alerts.Count - 1);
            return;
        }
        _alert?.CloseSilently();
        _alert = null;
        try
        {
            _alert = new AlertWindow(alerts[0], alerts.Count - 1);
            _alert.Show();
        }
        catch (Exception e)
        {
            // Ohne Warnfenster blieben alle neuen Verbindungen für immer angehalten: lieber still erlauben und Bescheid geben.
            Log.Write("Warnfenster: " + e);
            _alert = null;
            Engine.Mutate(s => s.Settings.Mode = OperationMode.SilentAllow);
            MessageBox.Show(Loc.T("Das Warnfenster ließ sich nicht öffnen. SnitchBox hat deshalb in den stillen Modus „alles erlauben“ gewechselt.\n\n",
                                  "The alert window could not be opened. SnitchBox therefore switched to silent mode “allow all”.\n\n") + ErrorText(e),
                Title, MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    /// <summary>Rückfrage, bevor der Schutz endet. Vorauswahl ist „Nein“, damit ein versehentliches Enter nichts ausschaltet.</summary>
    private static bool ConfirmUnprotected(string text)
    {
        var owner = Current.Windows.OfType<SnitchBox.MainWindow>().FirstOrDefault(w => w.IsVisible);
        var result = owner != null
            ? MessageBox.Show(owner, text, Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No)
            : MessageBox.Show(text, Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        return result == MessageBoxResult.Yes;
    }

    /// <summary>Netzwerkfilter ein- oder ausschalten (Hauptfenster und Infobereich). Vor dem Ausschalten warnt SnitchBox: danach geht
    /// jede Verbindung ungefragt durch. Liefert false, wenn der Nutzer abbricht.</summary>
    internal static bool SetFilterEnabled(bool on)
    {
        var current = Engine.Read(s => s.Settings.FilterEnabled);
        if (on == current) return true;
        if (!on && !ConfirmUnprotected(Loc.T(
                "Netzwerkfilter ausschalten?\n\nDanach lässt SnitchBox jede Verbindung ungefragt durch – auch solche, die deine Regeln und Blocklisten verbieten. Einschalten geht jederzeit wieder über „Netzwerkfilter“.",
                "Turn off the network filter?\n\nSnitchBox will then let every connection through without asking – including those your rules and blocklists deny. You can turn it back on at any time via “Network Filter”.")))
            return false;
        Engine.Mutate(s => s.Settings.FilterEnabled = on);
        return true;
    }

    /// <summary>Betriebsart wechseln (Hauptfenster und Infobereich). Vor „Internet sperren“ bei verbundenem VPN nachfragen: Der VPN-Server
    /// liegt im Internet, der Tunnel wird mitgesperrt. Liefert false, wenn der Nutzer abbricht.</summary>
    internal static bool SetMode(OperationMode mode)
    {
        var current = Engine.Read(s => s.Settings.Mode);
        if (mode == current) return true;
        if (mode == OperationMode.BlockInternet && !DemoMode && ActiveVpn() is { } vpn && !ConfirmUnprotected(Loc.F(
                "Das VPN „{0}“ ist verbunden.\n\n„Internet sperren“ sperrt auch den VPN-Tunnel – der VPN-Server liegt im Internet. Das VPN verliert die Verbindung, und manche VPN-Programme sperren dann zusätzlich das lokale Netz (etwa NordVPN mit Kill Switch oder mit „Unsichtbarkeit im LAN“). Trenne das VPN am besten vorher.\n\nTrotzdem sperren?",
                "The VPN “{0}” is connected.\n\n“Block Internet” also blocks the VPN tunnel – the VPN server is on the Internet. The VPN loses its connection, and some VPN apps then block the local network as well (for example NordVPN with Kill Switch or with “Invisibility on LAN”). Best disconnect the VPN first.\n\nBlock anyway?", vpn)))
            return false;
        Engine.Mutate(s => s.Settings.Mode = mode);
        return true;
    }

    /// <summary>Name eines verbundenen VPN-Adapters (mit eigener Adresse, ohne Teredo, 6to4 und IP-HTTPS), sonst null.</summary>
    internal static string? ActiveVpn()
    {
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback
                    || !NetAdapters.IsVpn((int)ni.NetworkInterfaceType, ni.Description, ni.Name)) continue;
                var text = ni.Name + " " + ni.Description;
                if (text.Contains("Teredo", StringComparison.OrdinalIgnoreCase) || text.Contains("6to4", StringComparison.OrdinalIgnoreCase)
                    || text.Contains("IP-HTTPS", StringComparison.OrdinalIgnoreCase) || text.Contains("isatap", StringComparison.OrdinalIgnoreCase)) continue;
                if (ni.GetIPProperties().UnicastAddresses.Any(u => !u.Address.IsIPv6LinkLocal && !System.Net.IPAddress.IsLoopback(u.Address)))
                    return ni.Name;
            }
        }
        catch { }
        return null;
    }

    /// <summary>„Beenden“ im Infobereich: Ohne laufendes SnitchBox wird nicht gefiltert – solange gerade gefiltert wird, erst nachfragen.</summary>
    private void QuitAsked()
    {
        if (Filtering(Engine.Read(s => s.Settings.FilterEnabled)) && !ConfirmUnprotected(Loc.T(
                "SnitchBox beenden?\n\nOhne SnitchBox wird nicht gefiltert: Jede Verbindung geht ungefragt durch, bis SnitchBox wieder gestartet wird.",
                "Quit SnitchBox?\n\nWithout SnitchBox nothing is filtered: every connection goes through without asking until SnitchBox is started again.")))
            return;
        Quit();
    }

    internal void Quit()
    {
        if (_quitting) return;
        _quitting = true;
        _housekeeping?.Stop();
        _historyTimer?.Stop();
        _expiryTimer?.Dispose();
        SaveHistory(background: false);
        _demo?.Stop();
        Service.Dispose();
        SaveStatistics(last: true); // nach dem letzten Paket
        NetworkWatcher?.Dispose();
        _tray?.Dispose();
        Log.Write("Beendet");
        Shutdown();
    }

    private static (long, long, long) _savedHistory = (-1, -1, -1);
    private static readonly object HistoryGate = new();
    private static int _historySaving;
    // Steigt mit jedem Löschen: ein Sichern, das vorher begann, schreibt dann nichts mehr zurück.
    private static long _historyGeneration;
    // Die Datei war beim Start gesperrt (ein anderes Programm hielt sie offen): in dieser Sitzung nicht überschreiben.
    private static bool _historyLocked;

    /// <summary>Erster Tag, dessen Datenmengen zum Verlauf gehören (heute und die Tage davor, zusammen <paramref name="days"/>).</summary>
    internal static DateOnly HistoryKeepFrom(int days) => HistoryFile.KeepFrom(days, DateTime.Now);

    /// <summary>Gespeicherten Verlauf laden (<see cref="Settings.HistoryDays"/> > 0), auf die eingestellten Tage gekürzt; die Zeilen
    /// zeigen danach, wie die geltenden Regeln entscheiden. Ein Fehler im Verlauf hält den Start nie auf.</summary>
    private static void LoadHistory()
    {
        var days = Engine.Read(s => s.Settings.HistoryDays);
        if (days <= 0) return;
        var path = HistoryFile.DefaultPath;
        try
        {
            var data = HistoryFile.Load(path, out var locked);
            if (locked) { _historyLocked = true; return; }
            if (data == null) return;
            // Zeilen und Datenmengen mit derselben Grenze (ab Mitternacht des ersten aufgehobenen Tages).
            var now = DateTime.Now;
            var keepFrom = HistoryFile.KeepFrom(days, now);
            Engine.History.Restore(data.Connections, HistoryFile.RowCutoff(days, now), keepFrom);
            Engine.Daily.Restore(data.Days, keepFrom);
            Engine.ReevaluateHistory();
            lock (HistoryGate) _savedHistory = (Engine.History.Version, Engine.History.VolumeVersion, Engine.Daily.Version);
            Log.Write($"Verlauf geladen: {Engine.History.Snapshot().Count} Zeilen");
        }
        catch (Exception e)
        {
            Engine.History.Clear();
            Engine.Daily.Clear();
            HistoryFile.SetAside(path, e.Message);
        }
    }

    /// <summary>Verlauf sichern, wenn er sich seit dem letzten Mal geändert hat (vorher auf die eingestellten Tage kürzen; ist die Datei zu
    /// groß, fallen die ältesten Tage weg). <paramref name="background"/>: im Thread-Pool schreiben (Zeitgeber), sonst sofort.</summary>
    internal static void SaveHistory(bool background, bool force = false)
    {
        var days = Engine.Read(s => s.Settings.HistoryDays);
        if (days <= 0 || _historyLocked) return;
        var now = DateTime.Now;
        var keepFrom = HistoryFile.KeepFrom(days, now);
        Engine.History.Prune(HistoryFile.RowCutoff(days, now), keepFrom);
        Engine.Daily.Prune(keepFrom);
        var version = (Engine.History.Version, Engine.History.VolumeVersion, Engine.Daily.Version);
        long generation;
        lock (HistoryGate)
        {
            if (!force && version == _savedHistory) return;
            generation = _historyGeneration;
        }
        var data = new HistoryData { Connections = Engine.History.Export(), Days = Engine.Daily.Export() };
        void Write()
        {
            lock (HistoryGate)
            {
                // Inzwischen gelöscht oder ausgeschaltet: nichts zurückschreiben.
                if (generation != _historyGeneration || Engine.Read(s => s.Settings.HistoryDays) <= 0) return;
                try
                {
                    var keep = days;
                    while (!HistoryFile.Save(HistoryFile.DefaultPath, data))
                    {
                        if (keep <= 1) { Log.Write("Verlauf zu groß, nicht gesichert"); return; }
                        keep /= 2; // die ältere Hälfte der Tage weglassen
                        var from = HistoryKeepFrom(keep).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
                        data.Days = data.Days.Where(d => string.CompareOrdinal(d.Day, from) >= 0).ToList();
                        foreach (var c in data.Connections) c.Days = c.Days?.Where(d => string.CompareOrdinal(d.Day, from) >= 0).ToList();
                        Log.Write($"Verlauf zu groß, Tage vor {from} nicht gesichert");
                    }
                    _savedHistory = version;
                }
                catch (Exception e) { Log.Write("Verlauf speichern: " + e.Message); }
            }
        }
        if (!background) { Write(); return; }
        // Höchstens ein Schreibvorgang zugleich; der nächste Takt holt Versäumtes nach.
        if (Interlocked.Exchange(ref _historySaving, 1) == 1) return;
        ThreadPool.QueueUserWorkItem(_ =>
        {
            try { Write(); }
            finally { Volatile.Write(ref _historySaving, 0); }
        });
    }

    /// <summary>„Verlauf leeren“ oder Verlauf ausgeschaltet: die gespeicherten Dateien entfernen (auch eine beiseitegelegte Kopie).</summary>
    internal static void DeleteHistory()
    {
        lock (HistoryGate)
        {
            _historyGeneration++;
            HistoryFile.Delete(HistoryFile.DefaultPath);
            _savedHistory = (-1, -1, -1);
            _historyLocked = false;
        }
    }

    internal static string ErrorText(Exception e)
    {
        var msg = string.IsNullOrWhiteSpace(e.Message) ? e.GetType().Name : e.Message;
        if (e is FileNotFoundException f && !string.IsNullOrEmpty(f.FileName)) msg += "\n" + f.FileName;
        return msg + "\n\n" + Loc.T("Details stehen in ", "Details are in ") + Log.FilePath;
    }

    internal static void About()
    {
        MessageBox.Show(
            $"SnitchBox\n{Loc.T("Version", "Version")} {Version} (Build {Build})\n\n" +
            Loc.T("Zeigt, welches Programm sich wohin verbinden will, und lässt dich jede Verbindung erlauben oder verbieten.\n\n" +
                  "Verwendet den Treiber WinDivert 2.2.2 von basil00 (LGPLv3).",
                  "Shows which program wants to connect where and lets you allow or deny every connection.\n\n" +
                  "Uses the WinDivert 2.2.2 driver by basil00 (LGPLv3)."),
            Title, MessageBoxButton.OK, MessageBoxImage.Information);
    }
}

/// <summary>Kennung des laufenden Windows-Starts, damit Regeln „bis zum Neustart“ danach verfallen.</summary>
internal static class BootId
{
    public static string Current()
    {
        var boot = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        var file = Path.Combine(Paths.DataDir, "boot.txt");
        try
        {
            if (File.Exists(file))
            {
                var parts = File.ReadAllText(file).Split('|');
                if (parts.Length == 2 && long.TryParse(parts[0], out var ticks) && Math.Abs((new DateTime(ticks, DateTimeKind.Utc) - boot).TotalMinutes) < 3)
                    return parts[1];
            }
            var id = Guid.NewGuid().ToString("N")[..12];
            File.WriteAllText(file, $"{boot.Ticks}|{id}");
            return id;
        }
        catch { return boot.ToString("yyyyMMddHH"); }
    }
}

/// <summary>Start beim Anmelden über die Aufgabenplanung: nur so läuft ein Programm mit Administratorrechten
/// ohne die Rückfrage der Benutzerkontensteuerung an.</summary>
internal static class Autostart
{
    private const string Task = "SnitchBox";

    /// <summary>Der native Starter neben SnitchBox.exe (SnitchBoxStart.exe), falls vorhanden: Er startet SnitchBox ohne die
    /// Umgebungsvariablen der .NET-Laufzeit, über die sonst jedes Programm Code in das mit Administratorrechten laufende SnitchBox
    /// laden könnte – beim Autostart sogar ohne UAC-Rückfrage.</summary>
    public static string? Starter
    {
        get
        {
            var dir = Path.GetDirectoryName(Environment.ProcessPath ?? "");
            if (string.IsNullOrEmpty(dir)) return null;
            var starter = Path.Combine(dir, "SnitchBoxStart.exe");
            return File.Exists(starter) ? starter : null;
        }
    }

    /// <summary>Was der Autostart startet: der Starter, ohne ihn SnitchBox.exe selbst.</summary>
    public static string Target => Starter ?? Environment.ProcessPath ?? "";

    private static int Run(string arguments) => Run(arguments, out _);

    private static int Run(string arguments, out string output)
    {
        output = "";
        try
        {
            // Voller Pfad: ohne ihn sucht Windows zuerst im Ordner von SnitchBox.exe.
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), arguments)
            {
                CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
            })!;
            var errTask = p.StandardError.ReadToEndAsync();
            output = p.StandardOutput.ReadToEnd();
            var err = errTask.Result;
            p.WaitForExit(15000);
            if (p.ExitCode != 0 && !arguments.StartsWith("/Query")) Log.Write($"schtasks {arguments}: {err.Trim()}");
            return p.ExitCode;
        }
        catch (Exception e)
        {
            Log.Write("schtasks: " + e.Message);
            return -1;
        }
    }

    /// <summary>Die Datei, die der Autostart startet; null ohne Autostart. Gelesen aus der Aufgabendatei selbst (UTF-16),
    /// nicht aus der Ausgabe von schtasks – deren Kodierung hängt von der Konsolen-Codepage ab und verdirbt Umlaute.</summary>
    public static string? Command
    {
        get
        {
            try
            {
                var file = Path.Combine(Environment.SystemDirectory, "Tasks", Task);
                if (!File.Exists(file)) return null;
                var m = System.Text.RegularExpressions.Regex.Match(File.ReadAllText(file), "<Command>(.*?)</Command>", System.Text.RegularExpressions.RegexOptions.Singleline);
                return m.Success ? Environment.ExpandEnvironmentVariables(System.Net.WebUtility.HtmlDecode(m.Groups[1].Value).Trim().Trim('"')) : null;
            }
            catch (Exception e)
            {
                Log.Write("Autostart lesen: " + e.Message);
                return null;
            }
        }
    }

    /// <summary>Stellt den Autostart auf <see cref="Target"/> um und behält dabei nur eines bei: ob die Aufgabe abgeschaltet ist.
    /// Die Aufgabe wird aus der festen Vorlage neu angelegt, nie aus dem Inhalt der vorhandenen Aufgabendatei – in
    /// %SystemRoot%\System32\Tasks dürfen auch gewöhnliche Benutzer Dateien anlegen; deren Inhalt (Konto SYSTEM, weitere Befehle)
    /// mit Administratorrechten neu zu registrieren, öffnete jedem Programm den Weg zu SYSTEM-Rechten.</summary>
    public static bool Retarget()
    {
        var enabled = true;
        try
        {
            var xml = File.ReadAllText(Path.Combine(Environment.SystemDirectory, "Tasks", Task));
            var settings = System.Text.RegularExpressions.Regex.Match(xml, "<Settings>(.*?)</Settings>", System.Text.RegularExpressions.RegexOptions.Singleline);
            enabled = !(settings.Success && settings.Groups[1].Value.Contains("<Enabled>false</Enabled>", StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception e) { Log.Write("Autostart lesen: " + e.Message); }
        return Create(enabled);
    }

    /// <summary>Autostart-Aufgabe aus der festen Vorlage anlegen (ersetzt eine vorhandene).</summary>
    private static bool Create(bool enabled)
    {
        var user = System.Security.SecurityElement.Escape(WindowsIdentity.GetCurrent().Name);
        var exe = System.Security.SecurityElement.Escape(Target);
        var on = enabled ? "true" : "false";
        // Als XML, weil nur so „auch im Akkubetrieb starten“ und „nie nach Zeit beenden“ einstellbar sind.
        var xml = $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
              <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <Enabled>{on}</Enabled>
              </Settings>
              <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>--tray</Arguments></Exec></Actions>
            </Task>
            """;
        // Im Datenordner (nur Administratoren dürfen schreiben), nicht in %TEMP%: dort könnte ein anderes Programm die
        // Datei zwischen Schreiben und Einlesen austauschen und so eine eigene Aufgabe mit Administratorrechten anlegen.
        var file = Path.Combine(Paths.DataDir, "autostart-task.xml");
        try
        {
            File.WriteAllText(file, xml, Encoding.Unicode);
            return Run($"/Create /F /TN \"{Task}\" /XML \"{file}\"") == 0;
        }
        finally { try { File.Delete(file); } catch { } }
    }

    /// <summary>Warntext, wenn der Autostart eine Datei startet, die es nicht mehr gibt.</summary>
    public static string MissingText(string exe) =>
        Loc.F("Der Autostart startet eine Datei, die es nicht mehr gibt:\n{0}\n\n" +
              "Darf in diesem Ordner auch ein gewöhnliches Programm Dateien anlegen, könnte es dort eine eigene Datei ablegen, die dann bei jeder Anmeldung ohne Rückfrage mit Administratorrechten startet.\n\n" +
              "Bitte in den Einstellungen den Autostart aus- und wieder einschalten (er startet dann diese SnitchBox).",
              "Autostart runs a file that no longer exists:\n{0}\n\n" +
              "If ordinary programs may create files in that folder, one could place its own file there, which would then run with administrator rights at every sign-in without asking.\n\n" +
              "Please switch autostart off and on again in the settings (it will then run this SnitchBox).", exe);

    /// <summary>Warntext für ein Autostart-Ziel, das nicht nur Administratoren ändern können.</summary>
    public static string WarningText(string exe, IReadOnlyCollection<string> writers, bool askToContinue) =>
        Loc.F("Der Autostart startet eine Datei, die nicht nur Administratoren ändern können ({0}):\n{1}\n\n" +
              "Sie startet bei jeder Anmeldung ohne Rückfrage mit Administratorrechten. Jedes Programm könnte sie vorher austauschen.\n\n" +
              "Empfehlung: SnitchBox beenden, nach „C:\\Program Files\\SnitchBox“ verschieben, von dort starten und den Autostart in den Einstellungen aus- und wieder einschalten.",
              "Autostart runs a file that not only administrators can change ({0}):\n{1}\n\n" +
              "It runs with administrator rights at every sign-in without asking. Any program could replace it beforehand.\n\n" +
              "Recommendation: quit SnitchBox, move it to “C:\\Program Files\\SnitchBox”, start it from there and switch autostart off and on again in the settings.",
              string.Join(", ", writers), exe)
        + (askToContinue ? "\n\n" + Loc.T("Trotzdem einrichten?", "Set it up anyway?") : "");

    public static bool Enabled
    {
        get => Run($"/Query /TN \"{Task}\"") == 0;
        set
        {
            if (!value) { Run($"/Delete /F /TN \"{Task}\""); return; }
            Create(true);
        }
    }
}

/// <summary>Symbol im Infobereich mit Menü für Betriebsart, Profil und Fenster (direkt über Shell_NotifyIcon, ohne WinForms).</summary>
internal sealed class Tray : IDisposable
{
    private const int WM_TRAY = 0x8001; // WM_APP + 1
    private readonly HwndSource _source;
    // App-Symbol (es wird gefiltert) und rotes Schild (Netzwerkfilter aus oder Treiber läuft nicht); _icon ist das gezeigte.
    private readonly IntPtr _iconOn, _iconOff;
    private IntPtr _icon;
    private readonly Action _open, _alerts, _quit;
    private readonly uint _taskbarCreated = TrayNative.RegisterWindowMessage("TaskbarCreated");
    private string _tip = App.Title;

    public Tray(Action open, Action alerts, Action quit)
    {
        _open = open;
        _alerts = alerts;
        _quit = quit;
        // Unsichtbares Popup-Fenster (nicht nur für Nachrichten), damit das Menü Vordergrund bekommt und beim Wegklicken schließt.
        _source = new HwndSource(new HwndSourceParameters("SnitchBoxTray") { Width = 0, Height = 0, WindowStyle = unchecked((int)0x80000000) });
        _source.AddHook(WndProc);
        var size = TrayNative.GetSystemMetrics(49); // SM_CXSMICON
        using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico"))
        {
            var ico = new byte[s!.Length];
            s.ReadExactly(ico);
            _iconOn = FromIco(ico, size);
        }
        _iconOff = ShieldIcon.CreateHIcon(size);
        Refresh(false);
        Send(0 /*NIM_ADD*/, 0x1 | 0x2 | 0x4);
    }

    private void Send(uint message, uint flags)
    {
        var d = new TrayNative.NOTIFYICONDATAW
        {
            cbSize = (uint)Marshal.SizeOf<TrayNative.NOTIFYICONDATAW>(), hWnd = _source.Handle, uID = 1,
            uFlags = flags, uCallbackMessage = WM_TRAY, hIcon = _icon, szTip = _tip,
        };
        TrayNative.Shell_NotifyIconW(message, ref d);
    }

    public void Refresh() => Refresh(true);

    /// <summary>Warnung als Sprechblase bzw. Benachrichtigung von Windows.</summary>
    public void Notify(string title, string text)
    {
        var d = new TrayNative.NOTIFYICONDATAW
        {
            cbSize = (uint)Marshal.SizeOf<TrayNative.NOTIFYICONDATAW>(), hWnd = _source.Handle, uID = 1,
            uFlags = 0x10 /*NIF_INFO*/, uCallbackMessage = WM_TRAY, hIcon = _icon, szTip = _tip,
            szInfo = text.Length > 255 ? text[..255] : text, szInfoTitle = title.Length > 63 ? title[..63] : title,
            dwInfoFlags = 0x2, // NIIF_WARNING
        };
        TrayNative.Shell_NotifyIconW(1 /*NIM_MODIFY*/, ref d);
    }

    private void Refresh(bool send)
    {
        var (mode, on, profile) = App.Engine.Read(s => (s.Settings.Mode, s.Settings.FilterEnabled, s.Settings.ActiveProfile));
        var waiting = App.Engine.Alerts.Count;
        var filtering = App.Filtering(on);
        _icon = filtering ? _iconOn : _iconOff;
        var state = !on ? Loc.T("Netzwerkfilter aus", "Network filter off")
            : !filtering ? Loc.T("Treiber läuft nicht – es wird nicht gefiltert", "Driver not running – nothing is filtered")
            : ModeTitle(mode);
        _tip = App.Title + "\n" + state + (profile != null ? "\n" + Loc.F("Profil: {0}", "Profile: {0}", profile) : "")
               + (waiting > 0 ? "\n" + Loc.F("{0} offene Nachfragen", "{0} pending alerts", waiting) : "");
        if (_tip.Length > 127) _tip = _tip[..127];
        if (send) Send(1 /*NIM_MODIFY*/, 0x2 | 0x4);
    }

    internal static string ModeTitle(OperationMode m) => m switch
    {
        OperationMode.SilentAllow => Loc.T("Stiller Modus – alles erlauben", "Silent Mode – Allow All"),
        OperationMode.SilentDeny => Loc.T("Stiller Modus – alles verbieten", "Silent Mode – Deny All"),
        OperationMode.BlockInternet => Loc.T("Internet sperren – nur lokal", "Block Internet – Local Only"),
        _ => Loc.T("Warnmodus – nachfragen", "Alert Mode – Ask"),
    };

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == _taskbarCreated) Send(0, 0x1 | 0x2 | 0x4); // Explorer neu gestartet
        if (msg != WM_TRAY) return IntPtr.Zero;
        switch ((int)lParam)
        {
            case 0x0202: _open(); break;     // WM_LBUTTONUP
            case 0x0205: ShowMenu(); break;  // WM_RBUTTONUP
        }
        handled = true;
        return IntPtr.Zero;
    }

    private void ShowMenu()
    {
        var menu = new ContextMenu { Placement = System.Windows.Controls.Primitives.PlacementMode.MousePoint };
        MenuItem Item(ItemsControl parent, string text, Action act, bool? check = null)
        {
            var i = new MenuItem { Header = text };
            if (check is { } c) { i.IsCheckable = true; i.IsChecked = c; }
            i.Click += (_, _) => act();
            parent.Items.Add(i);
            return i;
        }
        var settings = App.Engine.Read(s => (s.Settings.Mode, s.Settings.FilterEnabled, s.Settings.ActiveProfile, Profiles: s.Settings.Profiles.ToList()));
        Item(menu, Loc.T("SnitchBox öffnen", "Open SnitchBox"), _open);
        var waiting = App.Engine.Alerts.Count;
        if (waiting > 0) Item(menu, Loc.F("Offene Nachfragen zeigen ({0})", "Show Pending Alerts ({0})", waiting), _alerts);
        menu.Items.Add(new Separator());
        Item(menu, Loc.T("Netzwerkfilter", "Network Filter"), () => App.SetFilterEnabled(!settings.FilterEnabled), settings.FilterEnabled);
        foreach (var m in Enum.GetValues<OperationMode>())
        {
            var item = Item(menu, ModeTitle(m), () => App.SetMode(m), settings.Mode == m);
            item.Foreground = Ui.ModeBrush(m);
            item.FontWeight = FontWeights.SemiBold;
        }
        if (settings.Profiles.Count > 0)
        {
            var profiles = new MenuItem { Header = Loc.T("Profil", "Profile") };
            Item(profiles, Loc.T("Kein Profil", "No Profile"), () => App.ChooseProfileByHand(null), settings.ActiveProfile == null);
            foreach (var p in settings.Profiles)
                Item(profiles, p, () => App.ChooseProfileByHand(p), settings.ActiveProfile == p);
            menu.Items.Add(profiles);
        }
        menu.Items.Add(new Separator());
        Item(menu, Loc.T("Über SnitchBox", "About SnitchBox"), App.About);
        Item(menu, Loc.T("Beenden (Filter aus)", "Quit (Filter Off)"), _quit);
        Native.SetForegroundWindow(_source.Handle);
        menu.IsOpen = true;
    }

    /// <summary>Passenden PNG-Eintrag aus der .ico wählen (kleinster ≥ Zielgröße).</summary>
    private static IntPtr FromIco(byte[] ico, int size)
    {
        int count = BitConverter.ToUInt16(ico, 4), best = -1, bestSize = int.MaxValue;
        for (var i = 0; i < count; i++)
        {
            var w = ico[6 + 16 * i] == 0 ? 256 : ico[6 + 16 * i];
            if (w >= size && w < bestSize) { best = i; bestSize = w; }
        }
        if (best < 0) best = count - 1;
        var len = BitConverter.ToInt32(ico, 6 + 16 * best + 8);
        var off = BitConverter.ToInt32(ico, 6 + 16 * best + 12);
        var png = ico.AsSpan(off, len).ToArray();
        return TrayNative.CreateIconFromResourceEx(png, (uint)png.Length, true, 0x00030000, size, size, 0);
    }

    public void Dispose()
    {
        Send(2 /*NIM_DELETE*/, 0);
        TrayNative.DestroyIcon(_iconOn);
        TrayNative.DestroyIcon(_iconOff);
        _source.Dispose();
    }
}

internal static class TrayNative
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public int uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern bool Shell_NotifyIconW(uint message, ref NOTIFYICONDATAW data);
    [DllImport("user32.dll")] public static extern IntPtr CreateIconFromResourceEx(byte[] bits, uint size, bool icon, uint version, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool DestroyIcon(IntPtr icon);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern uint RegisterWindowMessage(string name);
    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int index);
}

/// <summary>Probelauf ohne Treiber (--demo): erfundene Verbindungen echter Windows-Programme, um die Oberfläche auszuprobieren.
/// Die Daten liegen getrennt in %TEMP%\SnitchBox-Demo.</summary>
internal sealed class Demo : IProcessLookup
{
    private static readonly (string Exe, string Host, string Ip, ushort Port, bool Tcp)[] Samples =
    [
        (@"System32\notepad.exe", "telemetry.example.com", "203.0.113.10", 443, true),
        (@"System32\mspaint.exe", "cdn.example.net", "198.51.100.20", 443, true),
        (@"explorer.exe", "updates.example.org", "203.0.113.77", 80, true),
        (@"System32\notepad.exe", "ads.tracker.example", "198.51.100.99", 443, true),
        (@"System32\calc.exe", "time.example.com", "203.0.113.123", 123, false),
        (@"System32\cmd.exe", "", "192.0.2.55", 22, true),
    ];

    private readonly Dictionary<ushort, int> _ports = [];
    private DispatcherTimer? _timer;
    private int _next;
    private ushort _port = 50000;

    public void Start(FirewallEngine engine)
    {
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(4) };
        _timer.Tick += (_, _) => Feed(engine);
        _timer.Start();
        _trafficTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _trafficTimer.Tick += (_, _) => FeedTraffic(engine);
        _trafficTimer.Start();
        Feed(engine);
    }

    public void Stop()
    {
        _timer?.Stop();
        _trafficTimer?.Stop();
    }

    private void Feed(FirewallEngine engine)
    {
        var index = _next++ % Samples.Length;
        var s = Samples[index];
        var ip = System.Net.IPAddress.Parse(s.Ip);
        if (s.Host.Length > 0) engine.Hosts.Add(s.Host, [IpKey.From(ip)]);
        _port++;
        _ports[_port] = index;
        _latest[index] = _port;
        var l4 = s.Tcp ? 20 : 8;
        var p = new byte[20 + l4];
        p[0] = 0x45; p[3] = (byte)p.Length; p[8] = 64; p[9] = (byte)(s.Tcp ? 6 : 17);
        new byte[] { 192, 168, 1, 10 }.CopyTo(p, 12);
        ip.GetAddressBytes().CopyTo(p, 16);
        p[20] = (byte)(_port >> 8); p[21] = (byte)_port; p[22] = (byte)(s.Port >> 8); p[23] = (byte)s.Port;
        if (s.Tcp) { p[32] = 0x50; p[33] = 0x02; } else p[25] = 8;
        engine.Process(p, new PacketMeta(true, false, 1, 0), out _);
    }

    /// <summary>Erfundene Datenmengen für die Programme, deren Verbindungen erlaubt wurden.</summary>
    private void FeedTraffic(FirewallEngine engine)
    {
        var allowed = engine.History.Snapshot().Where(r => r.Allowed == true).Select(r => r.ProcessPath).Distinct().ToList();
        var interval = allowed.Select(path => (path, (long)_random.Next(2_000, 900_000), (long)_random.Next(500, 60_000))).ToList();
        engine.Traffic.Commit(interval, 1);
        engine.Daily.Add(DateOnly.FromDateTime(DateTime.Now), interval);
        // Auch je Gegenstelle (die Engine ordnet nur Verbindungen zu, die sie selbst entschieden hat; verbotene bekommen nichts).
        // Je Beispiel nur die jüngste Verbindung – sonst stiege die Menge mit jeder neuen Verbindung immer weiter.
        engine.History.AddVolumes(Enumerable.Range(0, Samples.Length).Where(i => _latest[i] != 0).Select(i => (
            new FlowId(SampleIps[i], _latest[i], Samples[i].Port, Samples[i].Tcp ? Packet.Tcp : Packet.Udp),
            (long)_random.Next(0, 200_000), (long)_random.Next(0, 20_000))), 1);
    }

    private static readonly IpKey[] SampleIps = Samples.Select(s => IpKey.From(System.Net.IPAddress.Parse(s.Ip))).ToArray();
    // Lokaler Port der jüngsten Verbindung je Beispiel (0 = noch keine).
    private readonly ushort[] _latest = new ushort[Samples.Length];
    private readonly Random _random = new();
    private DispatcherTimer? _trafficTimer;

    public ProcessInfo Find(bool tcp, ushort localPort, IpKey remote, ushort remotePort, bool incoming, int remembered = 0, long time = 0) =>
        _ports.TryGetValue(localPort, out var i)
            ? new ProcessInfo(1000 + i, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), Samples[i].Exe))
            : new ProcessInfo(0, "");

    public bool IsAlive(int pid) => true;
}
