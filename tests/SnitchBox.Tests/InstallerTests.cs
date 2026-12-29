// Ablauf des Installers (installer/SafeInstall.cs, Verbesserung V1) an einem nachgebildeten PC: ein eigener Ordner statt „Programme“, das
// Beenden und Starten von SnitchBox nur gespielt. Am echten PC geprüft ist damit nichts – das gehört in eine Test-VM.
using System.Text;
using SnitchBoxSetup;

namespace SnitchBoxSetup
{
    internal static class L
    {
        public static string T(string de, string en) => de;
    }
}

static class InstallerTests
{
    private const string Old = "alt", New = "neu";
    private static readonly string[] Names = ["SnitchBox.exe", "SnitchBoxStart.exe", "SnitchBox-Setup.exe"];

    /// <summary>Der nachgebildete PC; jeder Schritt lässt sich zum Scheitern bringen.</summary>
    private sealed class FakePc : IInstallSteps
    {
        public readonly string Dir = Directory.CreateTempSubdirectory("snitchbox-setup-").FullName;
        public readonly List<string> Steps = [];
        public readonly List<string> Later = [];
        public string FailAt = "";
        /// <summary>Die Laufzeit fehlt; laden lässt sie sich nur mit Verbindung und nur, solange SnitchBox nicht läuft (es sperrt den Download).</summary>
        public bool RuntimeMissing, Offline;
        /// <summary>Statt der Laufzeit kommt etwas anderes an (ein Anmeldeportal, ein Angriff).</summary>
        public bool WrongFile;
        /// <summary>SnitchBox startet, endet aber gleich wieder.</summary>
        public bool Crashes;
        public bool Running { get; set; }
        public bool CanStart { get; set; } = true;
        /// <summary>Welche Fassung zuletzt gestartet wurde.</summary>
        public string Started = "";
        public string Version = New;

        public FakePc(bool installed = true, bool running = true)
        {
            Running = running;
            if (installed) foreach (var n in Names) File.WriteAllText(Path.Combine(Dir, n), Old + " " + n);
        }

        private void Step(string name)
        {
            Steps.Add(name);
            if (FailAt == name) throw new InvalidOperationException("Fehler bei " + name);
        }

        public void Provide()
        {
            if (!RuntimeMissing) return;
            Steps.Add("Laufzeit");
            if (WrongFile) throw new System.Security.SecurityException("Nicht von Microsoft signiert");
            if (Offline || Running) throw new InvalidOperationException("Download gescheitert", new System.Net.WebException());
        }

        public void Prepare(FileSwap files)
        {
            Steps.Add("Vorbereiten");
            foreach (var n in Names)
                files.Prepare(n, s =>
                {
                    s.Write(Encoding.UTF8.GetBytes(Version + " " + n));
                    if (FailAt == "Vorbereiten" && n == Names[1]) throw new IOException("Datenträger voll");
                });
        }

        public void Stop()
        {
            Step("Beenden");
            Running = false;
        }

        public void Configure() => Step("Einrichten");

        public void Start(bool hidden)
        {
            Steps.Add(hidden ? "Start im Infobereich" : "Start");
            if (FailAt == "Start") throw new InvalidOperationException("Von Windows gesperrt");
            Started = File.Exists(Path.Combine(Dir, Names[0])) ? File.ReadAllText(Path.Combine(Dir, Names[0])).Split(' ')[0] : "";
            Running = Started.Length > 0 && !Crashes;
        }

        public FileSwap Files() => new(Dir, Later.Add) { Tries = 2, PauseMs = 1 };

        /// <summary>„alt“, „neu“, „fehlt“ oder „gemischt“.</summary>
        public string State()
        {
            var versions = Names.Select(n => File.Exists(Path.Combine(Dir, n)) ? File.ReadAllText(Path.Combine(Dir, n)) is var t && t.EndsWith(" " + n) ? t.Split(' ')[0] : "kaputt" : "fehlt").Distinct().ToList();
            return versions.Count == 1 ? versions[0] : "gemischt";
        }

        public int Leftovers => Directory.Exists(Dir) ? Directory.GetFiles(Dir).Length - Names.Count(n => File.Exists(Path.Combine(Dir, n))) : 0;

        public string Run(bool launch = false, FileSwap? files = null)
        {
            try { return SafeInstall.Run(this, files ?? Files(), launch); }
            catch (InstallException e) { return "! " + e.Message.Replace("\n\n", " | "); }
        }
    }

    public static void Run(Action<bool, string> check)
    {
        void Check(bool ok, string what) => check(ok, "V1 " + what);
        var made = new List<FakePc>();
        FakePc Pc(bool installed = true, bool running = true)
        {
            var pc = new FakePc(installed, running);
            made.Add(pc);
            return pc;
        }

        try
        {
            var pc = Pc();
            var said = pc.Run();
            Check(said == "Fertig. SnitchBox ist installiert." && pc.State() == New && pc.Leftovers == 0 && pc.Running && pc.Started == New,
                "Aktualisieren bei laufendem SnitchBox: neue Dateien, nichts übrig, die neue Fassung läuft");
            Check(string.Join(" → ", pc.Steps) == "Vorbereiten → Beenden → Einrichten → Start", "beendet wird erst, wenn alles vorbereitet ist: " + string.Join(" → ", pc.Steps));

            pc = Pc(installed: false, running: false);
            Check(pc.Run(launch: true) == "Fertig. SnitchBox ist installiert." && pc.State() == New && pc.Leftovers == 0 && string.Join(" → ", pc.Steps) == "Vorbereiten → Einrichten → Start", "erste Installation");
            pc = Pc(running: false);
            Check(pc.Run() == "Fertig. SnitchBox ist installiert." && !pc.Running && !pc.Steps.Contains("Start"), "lief SnitchBox nicht, startet es ohne Wunsch auch nicht");

            pc = Pc();
            pc.FailAt = "Vorbereiten";
            said = pc.Run(launch: true);
            Check(said == "! Datenträger voll | Es wurde nichts geändert. SnitchBox läuft." && pc.State() == Old && pc.Leftovers == 0 && pc.Running && string.Join(" → ", pc.Steps) == "Vorbereiten",
                "scheitert das Vorbereiten, wird SnitchBox gar nicht erst beendet: " + said);
            pc = Pc(installed: false, running: false);
            pc.FailAt = "Vorbereiten";
            Check(pc.Run(launch: true) == "! Datenträger voll | Es wurde nichts geändert." && pc.State() == "fehlt" && !Directory.Exists(pc.Dir), "auch bei der ersten Installation bleibt nichts liegen, nicht einmal der Ordner");
            // In der Test-VM gefunden: Zum Laden der Laufzeit entsteht der Programmordner schon; ohne Internet blieb er leer zurück.
            foreach (var wrong in new[] { false, true })
            {
                pc = Pc(installed: false, running: false);
                (pc.RuntimeMissing, pc.Offline, pc.WrongFile) = (true, true, wrong);
                said = pc.Run(launch: true);
                Check(said.EndsWith(" | Es wurde nichts geändert.") && !Directory.Exists(pc.Dir), "erste Installation, die Laufzeit lässt sich nicht laden: kein leerer Ordner: " + said);
            }
            // SnitchBox läuft aus einem anderen Ordner (Standalone-Fassung): beendet, zweiter Versuch, wieder nichts.
            pc = Pc(installed: false);
            (pc.RuntimeMissing, pc.Offline) = (true, true);
            Check(pc.Run().Contains("Es wurde nichts geändert.") && !Directory.Exists(pc.Dir), "auch nach dem zweiten Versuch ohne Filter bleibt kein leerer Ordner");

            pc = Pc();
            pc.FailAt = "Beenden";
            said = pc.Run();
            Check(said == "! Fehler bei Beenden | Es wurde nichts geändert." && pc.State() == Old && pc.Leftovers == 0 && !pc.Steps.Any(s => s.StartsWith("Start")), "lässt sich SnitchBox nicht beenden, bleibt alles beim Alten: " + said);

            pc = Pc();
            pc.FailAt = "Einrichten";
            said = pc.Run();
            Check(said == "! Fehler bei Einrichten | SnitchBox ist installiert, aber nicht vollständig eingerichtet. SnitchBox läuft." && pc.State() == New && pc.Leftovers == 0 && pc.Started == New,
                "ein Fehler beim Einrichten hält die neue Fassung nicht auf: " + said);
            pc = Pc();
            pc.FailAt = "Start";
            said = pc.Run();
            const string NotRunning = " | SnitchBox läuft nicht. Der Netzwerkfilter ist aus, bis du es wieder startest.";
            Check(said == "! SnitchBox ist installiert, ließ sich aber nicht starten.\nVon Windows gesperrt" + NotRunning && pc.State() == New, "startet sie nicht, sagt das Setup, warum: " + said);
            pc = Pc();
            pc.Crashes = true;
            said = pc.Run();
            Check(said == "! SnitchBox ist installiert, ließ sich aber nicht starten." + NotRunning && pc.State() == New, "auch wenn sie gleich wieder endet: " + said);

            // Das laufende SnitchBox kann den Download der Laufzeit selbst sperren.
            string Way(FakePc p) => string.Join(" → ", p.Steps);
            pc = Pc();
            pc.RuntimeMissing = true;
            said = pc.Run();
            Check(said == "Fertig. SnitchBox ist installiert." && pc.State() == New && pc.Running && pc.Started == New && Way(pc) == "Laufzeit → Beenden → Laufzeit → Vorbereiten → Einrichten → Start",
                $"Laufzeit fehlt, SnitchBox sperrt den Download: beim zweiten Versuch ist es beendet, danach läuft die neue Fassung ({Way(pc)}): {said}");
            pc = Pc();
            (pc.RuntimeMissing, pc.Offline) = (true, true);
            said = pc.Run();
            Check(said == "! Download gescheitert | Es wurde nichts geändert. SnitchBox läuft." && pc.State() == Old && pc.Leftovers == 0 && pc.Started == Old && Way(pc) == "Laufzeit → Beenden → Laufzeit → Start im Infobereich",
                $"ganz ohne Internet: SnitchBox läuft danach wieder ({Way(pc)}): {said}");
            pc = Pc();
            (pc.RuntimeMissing, pc.WrongFile) = (true, true);
            said = pc.Run();
            Check(said == "! Nicht von Microsoft signiert | Es wurde nichts geändert. SnitchBox läuft." && Way(pc) == "Laufzeit" && pc.State() == Old, $"andere Fehler als ein gescheiterter Download schalten den Filter nicht ab ({Way(pc)}): {said}");
            pc = Pc(running: false);
            (pc.RuntimeMissing, pc.Offline) = (true, true);
            Check(pc.Run(launch: true) == "! Download gescheitert | Es wurde nichts geändert." && Way(pc) == "Laufzeit" && pc.State() == Old, "läuft es nicht, bleibt es beim ersten Versuch");
            pc = Pc();
            (pc.RuntimeMissing, pc.FailAt) = (true, "Beenden");
            Check(pc.Run() == "! Fehler bei Beenden | Es wurde nichts geändert." && pc.Running && pc.State() == Old, "lässt es sich dafür nicht beenden, bleibt alles beim Alten");
            pc = Pc();
            (pc.RuntimeMissing, pc.FailAt) = (true, "Vorbereiten");
            said = pc.Run();
            Check(said == "! Datenträger voll | Es wurde nichts geändert. SnitchBox läuft." && pc.State() == Old && pc.Leftovers == 0 && pc.Started == Old, "scheitert danach das Vorbereiten, startet die alte Fassung wieder: " + said);

            pc = Pc();
            (pc.RuntimeMissing, pc.Offline, pc.CanStart) = (true, true, false);
            said = pc.Run();
            Check(said == "! Download gescheitert | Es wurde nichts geändert. SnitchBox läuft." && pc.State() == Old && Way(pc) == "Laufzeit",
                $"als SYSTEM ließe es sich nicht wieder starten und bleibt deshalb an ({Way(pc)}): {said}");

            pc = Pc();
            pc.CanStart = false;
            said = pc.Run();
            Check(said.StartsWith("SnitchBox ist installiert. Es startet bei der nächsten Anmeldung") && !pc.Running && pc.State() == New, "als SYSTEM (Softwareverteilung): " + said);
            pc = Pc(installed: false, running: false);
            pc.CanStart = false;
            Check(pc.Run(launch: true) == "Fertig. SnitchBox ist installiert.", "als SYSTEM zum ersten Mal");

            // Ein anderes Programm hält eine der Dateien fest (das gibt es nur unter Windows).
            foreach (var name in OperatingSystem.IsWindows() ? Names : [])
            {
                pc = Pc();
                using (new FileStream(Path.Combine(pc.Dir, name), FileMode.Open, FileAccess.Read, FileShare.Read))
                    said = pc.Run();
                Check(said.EndsWith("| Der bisherige Stand ist wiederhergestellt. SnitchBox läuft.") && pc.State() == Old && pc.Leftovers == 0 && pc.Started == Old, name + " gesperrt: der alte Stand gilt und läuft wieder: " + said);
            }
            pc = Pc();
            using (new FileStream(Path.Combine(pc.Dir, Names[0]), FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
            {
                Check(pc.Run().StartsWith("Fertig") && pc.State() == New, "eine noch benutzte Datei, die sich umbenennen lässt (laufendes Programm), hält nicht auf");
            }
            // Entfernen: Was noch benutzt wird, löscht erst der nächste Windows-Start.
            pc = Pc();
            foreach (var n in Names) FileSwap.Remove(Path.Combine(pc.Dir, n), pc.Later.Add);
            FileSwap.Remove(Path.Combine(pc.Dir, "gibt es nicht"), pc.Later.Add);
            Check(Directory.GetFiles(pc.Dir).Length == 0 && pc.Later.Count == 0, "Entfernen: Unbenutztes ist gleich weg");
            if (OperatingSystem.IsWindows())
            {
                pc = Pc();
                var program = Path.Combine(pc.Dir, Names[0]);
                // Eine geladene Programmdatei: löschen lehnt Windows ab, umbenennen nicht – wie bei einem laufenden SnitchBox.
                File.Copy(typeof(SnitchBox.Core.Rule).Assembly.Location, program, true);
                var loaded = System.Runtime.InteropServices.NativeLibrary.Load(program);
                foreach (var n in Names) FileSwap.Remove(Path.Combine(pc.Dir, n), pc.Later.Add);
                Check(pc.Later.Count == 1 && File.Exists(pc.Later[0]), "Entfernen: eine geladene Programmdatei bleibt bis zum Neustart");
                pc.Running = false;
                said = pc.Run(launch: true);
                System.Runtime.InteropServices.NativeLibrary.Free(loaded);
                foreach (var file in pc.Later) File.Delete(file); // was Windows beim nächsten Start tut
                Check(said.StartsWith("Fertig") && pc.State() == New && pc.Leftovers == 0, $"vor dem Neustart neu installiert: Der Neustart löscht nichts davon ({pc.State()})");
            }

            var attempts = 0;
            pc = Pc();
            var patient = pc.Files();
            patient.Rename = (from, to) =>
            {
                if (++attempts == 1) throw new IOException("Virenscanner");
                File.Move(from, to);
            };
            Check(pc.Run(files: patient).StartsWith("Fertig") && pc.State() == New && attempts == 7, "hält ein Virenscanner die Datei nur kurz fest, wird es noch einmal versucht");

            // Fehler an jeder Stelle des Austauschs: einmalig (dann gelingt das Zurücksetzen) und ab da dauerhaft.
            foreach (var installed in new[] { true, false })
                for (var at = 1; at <= (installed ? 6 : 3); at++)
                {
                    pc = Pc(installed, running: installed);
                    var files = pc.Files();
                    files.Tries = 1;
                    var n = 0;
                    files.Rename = (from, to) =>
                    {
                        if (++n == at) throw new IOException("Probe");
                        File.Move(from, to);
                    };
                    said = pc.Run(files: files);
                    var expected = installed ? Old : "fehlt";
                    Check(pc.State() == expected && pc.Leftovers == 0 && pc.Running == installed && said == "! Probe | Der bisherige Stand ist wiederhergestellt." + (installed ? " SnitchBox läuft." : ""),
                        $"Fehler beim {at}. Umbenennen ({(installed ? "Aktualisierung" : "erste Installation")}): {pc.State()}, {said}");
                }
            var repaired = 0;
            for (var at = 1; at <= 6; at++)
            {
                pc = Pc();
                var files = pc.Files();
                files.Tries = 1;
                var n = 0;
                files.Rename = (from, to) =>
                {
                    if (++n >= at) throw new IOException("Probe");
                    File.Move(from, to);
                };
                said = pc.Run(files: files);
                var honest = at == 1 ? said.Contains("ist wiederhergestellt. SnitchBox läuft.") : said.Contains("ließ sich nicht vollständig wiederherstellen. Führe das Setup bitte noch einmal aus.");
                // Keine Datei ist verloren: Jede alte Fassung steht an ihrem Platz oder als .alt daneben, wenn nicht schon die neue am Platz ist.
                var kept = Names.All(name => File.Exists(Path.Combine(pc.Dir, name)) || Directory.GetFiles(pc.Dir, name + ".*.alt").Length == 1);
                Check(honest && kept && said.Contains(pc.Running ? "SnitchBox läuft." : "Der Netzwerkfilter ist aus"), $"ab dem {at}. Umbenennen geht nichts mehr: {said}");
                pc.Version = "neuer";
                if (pc.Run(launch: true).StartsWith("Fertig") && pc.State() == "neuer" && pc.Leftovers == 0 && pc.Started == "neuer") repaired++;
            }
            Check(repaired == 6, "ein zweiter Lauf des Setups bringt jeden dieser Zustände in Ordnung");

            // Unterbrochen (Strom weg, Setup abgeschossen): der Ordner, wie er nach jedem Schritt aussähe, und ein neuer Lauf darauf.
            var after = new List<string>();
            pc = Pc();
            var watched = pc.Files();
            void Picture()
            {
                var copy = Directory.CreateTempSubdirectory("snitchbox-setup-").FullName;
                foreach (var f in Directory.GetFiles(pc.Dir)) File.Copy(f, Path.Combine(copy, Path.GetFileName(f)));
                after.Add(copy);
            }
            watched.Rename = (from, to) =>
            {
                Picture();
                File.Move(from, to);
            };
            pc.Run(files: watched);
            var usable = 0;
            foreach (var dir in after)
            {
                var broken = Pc(installed: false, running: false);
                Directory.Delete(broken.Dir);
                Directory.Move(dir, broken.Dir);
                if (File.Exists(Path.Combine(broken.Dir, Names[0])) || Directory.GetFiles(broken.Dir, Names[0] + ".*.alt").Length == 1) usable++;
                broken.Version = "neuer";
                if (!broken.Run(launch: true).StartsWith("Fertig") || broken.State() != "neuer" || broken.Leftovers != 0) usable = -100;
            }
            Check(after.Count == 6 && usable == 6, $"nach einer Unterbrechung an jeder der {after.Count} Stellen ist keine Datei verloren, ein neuer Lauf räumt auf");
        }
        finally
        {
            foreach (var pc in made) try { Directory.Delete(pc.Dir, true); } catch (Exception) { }
        }
    }
}
