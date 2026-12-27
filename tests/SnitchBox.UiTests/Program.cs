// Prüfungen der Oberfläche mit echten Fenstern, aber ohne Treiber: dotnet run --project tests/SnitchBox.UiTests
// Sie laufen auf einem eigenen, unsichtbaren Desktop und mit eigenen Daten im Temp-Ordner. --bilder <Ordner> speichert dazu Bilder der Fenster,
// --nur <Text> führt nur die Abschnitte aus, deren Name den Text enthält (mehrere durch | getrennt), --zeiten nennt die Dauer jedes Abschnitts.
// Es gilt die Skalierung des Bildschirms; mit der Umgebungsvariablen __COMPAT_LAYER=DPIUNAWARE sind es 100 %.
using System.IO;
using System.Windows;
using SnitchBox;
using SnitchBox.Core;

internal static class Program
{
    private static int _count, _failed;
    private static string _section = "";
    private static long _started = Environment.TickCount64;

    public static void Check(bool ok, string what)
    {
        _count++;
        if (ok) return;
        _failed++;
        Console.WriteLine($"FEHLER: {_section}: {what}");
    }

    private static string? Option(string[] args, string name) => Array.IndexOf(args, name) is >= 0 and var i && i + 1 < args.Length ? args[i + 1] : null;

    [STAThread]
    private static int Main(string[] args)
    {
        try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch (IOException) { }
        if (HiddenDesktop.Run(ref args) is { } result) return result;

        // Hängt ein Abschnitt (etwa an einem offenen Dialog), endet der Lauf mit einem Fehler statt nie.
        new Thread(() =>
        {
            while (true)
            {
                Thread.Sleep(500);
                if (Environment.TickCount64 - Volatile.Read(ref _started) < 30_000) continue;
                Console.WriteLine($"FEHLER: {_section}: nach 30 Sekunden nicht fertig");
                Environment.Exit(4);
            }
        }) { IsBackground = true }.Start();

        Directory.CreateDirectory(Stage.Root);
        Paths.Override = Stage.Root;
        Store.ReadPause = TimeSpan.FromMilliseconds(5);
        Loc.Language = "de";
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programs86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        WindowsComponents.Configure(windows, programs, programs86, data);
        KnownApps.Configure(programs, programs86, data, [Path.GetTempPath()], windows);
        WindowsProcesses.Configure(windows, programs);
        _ = new App([], new EventWaitHandle(false, EventResetMode.AutoReset)) { WindowsOnly = true, ThemeMode = ThemeMode.Light, StartFilter = () => Stage.StartFilter() };
        Dialogs.Watch();

        var only = Option(args, "--nur");
        WindowTests.Pictures = Option(args, "--bilder");
        foreach (var (name, body) in AppTests.Sections().Concat(WindowTests.Sections()).Concat(AppTests.LastSections()))
        {
            if (only != null && !only.Split('|').Any(o => name.Contains(o, StringComparison.OrdinalIgnoreCase))) continue;
            _section = name;
            Volatile.Write(ref _started, Environment.TickCount64);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            try { body(); }
            catch (Exception e) { Check(false, e.ToString()); }
            foreach (var text in Dialogs.Unexpected) Check(false, "unerwartete Meldung: " + text);
            Dialogs.Unexpected.Clear();
            if (args.Contains("--zeiten")) Console.WriteLine($"{name}: {clock.ElapsedMilliseconds} ms");
        }
        try { Directory.Delete(Stage.Root, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        var scale = WindowTests.Scale > 0 ? $" (Skalierung {WindowTests.Scale:P0})" : "";
        Console.WriteLine(_failed == 0 ? $"Alle {_count} Prüfungen der Oberfläche bestanden{scale}." : $"{_failed} von {_count} Prüfungen der Oberfläche fehlgeschlagen{scale}.");
        return _failed == 0 ? 0 : 1;
    }
}
