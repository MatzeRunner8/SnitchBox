// Ablauf einer Installation oder Aktualisierung. Getrennt vom übrigen Setup, damit die Prüfungen (tests/SnitchBox.Tests) ihn mit einem
// nachgebildeten PC und Fehlern an jeder Stelle durchspielen können. C# 5 wie Setup.cs, dazu ohne null (die Prüfungen übersetzen die Datei
// mit Nullable, das der Compiler des Setups nicht kennt).
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Threading;

namespace SnitchBoxSetup
{
    /// <summary>Was der Ablauf vom PC braucht.</summary>
    internal interface IInstallSteps
    {
        bool Running { get; }
        /// <summary>false als SYSTEM (Softwareverteilung): In dessen Sitzung gibt es keine Oberfläche, SnitchBox startet erst bei der Anmeldung.</summary>
        bool CanStart { get; }
        /// <summary>Voraussetzungen schaffen: die Laufzeit von Microsoft laden, falls sie fehlt. Scheitert der Download, trägt die Ausnahme eine
        /// <see cref="WebException"/> in sich.</summary>
        void Provide();
        /// <summary>Die neuen Dateien neben die alten schreiben, während SnitchBox noch läuft.</summary>
        void Prepare(FileSwap files);
        /// <summary>Beendet SnitchBox und wartet auf sein Ende; Ausnahme, wenn es weiterläuft.</summary>
        void Stop();
        /// <summary>Verknüpfungen, Autostart und Eintrag in „Apps“.</summary>
        void Configure();
        /// <summary>Startet das installierte SnitchBox (<paramref name="hidden"/>: nur im Infobereich) und wartet, bis es läuft. Ausnahme, wenn
        /// Windows den Start ablehnt; ob es läuft, sagt danach <see cref="Running"/>.</summary>
        void Start(bool hidden);
    }

    /// <summary>Die Installation ist gescheitert. Die Meldung nennt die Ursache und den Zustand, in dem der PC jetzt ist.</summary>
    internal sealed class InstallException : Exception
    {
        public readonly string State;
        public InstallException(string cause, string state) : base(cause + "\n\n" + state) { State = state; }
        public InstallException(Exception cause, string state) : base(cause.Message + "\n\n" + state, cause) { State = state; }
    }

    internal static class SafeInstall
    {
        /// <summary>Erst alles, was scheitern kann (Laufzeit laden, Dateien schreiben), dann SnitchBox beenden, austauschen und wieder starten: So
        /// ist der Netzwerkfilter nur kurz aus. Scheitert ein Schritt, gilt wieder der alte Stand, und SnitchBox läuft wieder, wenn es vorher lief.
        /// Gibt die Abschlussmeldung zurück.</summary>
        public static string Run(IInstallSteps pc, FileSwap files, bool launch)
        {
            var wasRunning = pc.Running;
            var stopped = false;
            try { pc.Provide(); }
            catch (Exception e)
            {
                // SnitchBox kann den Download selbst aufhalten („alles verbieten“, „Internet sperren“, eine Regel): dann einmal ohne Filter versuchen,
                // aber nur, wenn es sich danach wieder starten lässt.
                if (!pc.Running || !pc.CanStart || !(e.InnerException is WebException))
                {
                    files.Discard(); // zum Laden der Laufzeit entsteht der Programmordner schon
                    throw new InstallException(e, Unchanged + AppState(pc, wasRunning));
                }
                Halt(pc, files);
                stopped = true;
                try { pc.Provide(); }
                catch (Exception again)
                {
                    files.Discard();
                    throw new InstallException(again, Unchanged + Restart(pc, true));
                }
            }
            try { pc.Prepare(files); }
            catch (Exception e)
            {
                files.Discard();
                throw new InstallException(e, Unchanged + (stopped ? Restart(pc, true) : AppState(pc, wasRunning)));
            }

            wasRunning = stopped || pc.Running; // das Laden der Laufzeit kann Minuten dauern: Es zählt, was jetzt läuft
            if (pc.Running) Halt(pc, files);

            try { files.Swap(); }
            catch (Exception e)
            {
                var restored = files.Undo();
                files.Discard();
                throw new InstallException(e, (restored
                    ? L.T("Der bisherige Stand ist wiederhergestellt.", "The previous state has been restored.")
                    : L.T("Der bisherige Stand ließ sich nicht vollständig wiederherstellen. Führe das Setup bitte noch einmal aus.", "The previous state could not be restored completely. Please run the setup again."))
                    + Restart(pc, wasRunning));
            }
            files.Finish();

            // Ab hier ist die neue Version vollständig da und lauffähig; ein Fehler beim Einrichten hält sie nicht auf.
            var start = (launch || wasRunning) && pc.CanStart;
            try { pc.Configure(); }
            catch (Exception e)
            {
                if (start) TryStart(pc, false);
                throw new InstallException(e, L.T("SnitchBox ist installiert, aber nicht vollständig eingerichtet.", "SnitchBox is installed but not set up completely.")
                                              + AppState(pc, start || wasRunning));
            }
            if (start)
            {
                var cause = TryStart(pc, false);
                if (!pc.Running)
                    throw new InstallException(L.T("SnitchBox ist installiert, ließ sich aber nicht starten.", "SnitchBox is installed but could not be started.")
                                               + (cause.Length > 0 ? "\n" + cause : ""), AppState(pc, true).Trim());
            }
            return wasRunning && !start
                ? L.T("SnitchBox ist installiert. Es startet bei der nächsten Anmeldung; bis dahin ist der Netzwerkfilter aus.", "SnitchBox is installed. It starts at the next sign-in; until then the network filter is off.")
                : L.T("Fertig. SnitchBox ist installiert.", "Done. SnitchBox is installed.");
        }

        static string Unchanged { get { return L.T("Es wurde nichts geändert.", "Nothing was changed."); } }

        /// <summary>Beendet SnitchBox; geht das nicht, bleibt alles beim Alten.</summary>
        static void Halt(IInstallSteps pc, FileSwap files)
        {
            try { pc.Stop(); }
            catch (Exception e)
            {
                files.Discard();
                // Die Meldung von Stop sagt schon, dass SnitchBox noch läuft; ist es inzwischen doch beendet, muss es wieder starten.
                throw new InstallException(e, Unchanged + (pc.Running ? "" : Restart(pc, true)));
            }
        }

        static string Restart(IInstallSteps pc, bool wasRunning)
        {
            if (wasRunning && !pc.Running && pc.CanStart) TryStart(pc, true);
            return AppState(pc, wasRunning);
        }

        /// <summary>Liefert, warum Windows den Start ablehnt; leer, wenn es nichts sagt.</summary>
        static string TryStart(IInstallSteps pc, bool hidden)
        {
            try { pc.Start(hidden); return ""; }
            catch (Exception e) { return e.Message; }
        }

        /// <summary>Läuft SnitchBox? Nur wenn es laufen sollte – bei einer ersten Installation versteht sich „nein“ von selbst.</summary>
        static string AppState(IInstallSteps pc, bool expected)
        {
            if (!expected) return "";
            return " " + (pc.Running
                ? L.T("SnitchBox läuft.", "SnitchBox is running.")
                : L.T("SnitchBox läuft nicht. Der Netzwerkfilter ist aus, bis du es wieder startest.", "SnitchBox is not running. The network filter is off until you start it again."));
        }
    }

    /// <summary>Tauscht mehrere Dateien gemeinsam aus: Danach gelten alle neuen oder wieder alle alten.</summary>
    internal sealed class FileSwap
    {
        sealed class Entry
        {
            public readonly string Target, Fresh, Old;
            public bool Saved, Placed; // die alte ist beiseite, die neue am Platz

            public Entry(string target)
            {
                var part = target + "." + Guid.NewGuid().ToString("N").Substring(0, 8);
                Target = target;
                Fresh = part + FreshEnd;
                Old = part + OldEnd;
            }
        }

        const string FreshEnd = ".neu", OldEnd = ".alt";
        readonly List<Entry> _entries = new List<Entry>();
        readonly string _dir;
        readonly Action<string> _deleteLater;

        /// <summary>Virenscanner halten frische oder eben beendete Programme oft kurz fest; so oft und mit diesen Pausen wird das Umbenennen versucht.</summary>
        public int Tries = 12, PauseMs = 250;
        /// <summary>Für Prüfungen austauschbar (Fehler an jeder Stelle).</summary>
        public Action<string, string> Rename = File.Move;

        /// <param name="dir">Programmordner.</param>
        /// <param name="deleteLater">Löscht eine Datei, die noch in Benutzung ist, beim nächsten Windows-Start.</param>
        public FileSwap(string dir, Action<string> deleteLater)
        {
            _dir = dir;
            _deleteLater = deleteLater;
        }

        /// <summary>Schreibt die neue Fassung neben die alte: im selben Ordner, damit später nur noch umzubenennen ist.</summary>
        public void Prepare(string name, Action<Stream> write)
        {
            var e = new Entry(Path.Combine(_dir, name));
            _entries.Add(e);
            using (var f = new FileStream(e.Fresh, FileMode.CreateNew, FileAccess.Write))
            {
                write(f);
                f.Flush(true); // ganz auf der Platte, bevor umbenannt wird: Auch nach einem Stromausfall steht unter dem Namen keine halbe Datei.
            }
        }

        public void Swap()
        {
            foreach (var e in _entries)
            {
                if (File.Exists(e.Target))
                {
                    Move(e.Target, e.Old); // umbenennen geht auch bei einem Programm, das noch läuft
                    e.Saved = true;
                }
                Move(e.Fresh, e.Target);
                e.Placed = true;
            }
        }

        /// <summary>Stellt den Stand vor <see cref="Swap"/> wieder her; false, wenn das nicht bei jeder Datei gelang.</summary>
        public bool Undo()
        {
            var ok = true;
            for (var i = _entries.Count - 1; i >= 0; i--)
            {
                var e = _entries[i];
                try
                {
                    if (e.Placed) { Move(e.Target, e.Fresh); e.Placed = false; }
                    if (e.Saved) { Move(e.Old, e.Target); e.Saved = false; }
                }
                catch (Exception) { ok = false; }
            }
            return ok;
        }

        /// <summary>Nach einem Fehler: die nicht gebrauchten neuen Dateien löschen, nach einer ersten Installation auch den dann leeren Ordner.
        /// Alte Dateien bleiben liegen, falls eine nicht an ihren Platz zurückkam.</summary>
        public void Discard()
        {
            foreach (var e in _entries) Delete(e.Fresh);
            try { if (Directory.Exists(_dir) && Directory.GetFileSystemEntries(_dir).Length == 0) Directory.Delete(_dir); }
            catch (Exception) { } // ein leerer Ordner stört nicht
        }

        /// <summary>Nach dem Austausch: die alten Fassungen löschen, auch Reste eines früher unterbrochenen Setups.</summary>
        public void Finish() { DeleteLeftovers(_dir, _deleteLater); }

        public static void DeleteLeftovers(string dir, Action<string> deleteLater)
        {
            if (!Directory.Exists(dir)) return;
            foreach (var end in new[] { FreshEnd, OldEnd })
                foreach (var file in Directory.GetFiles(dir, "*" + end))
                    Delete(file, deleteLater);
        }

        void Delete(string file) { Delete(file, _deleteLater); }

        /// <summary>Löscht eine Datei; ist sie noch in Benutzung, beim nächsten Windows-Start. Windows merkt sich dafür nur den Namen. Sie bekommt
        /// deshalb vorher einen anderen: Sonst träfe es die neue Datei, wenn SnitchBox bis dahin wieder installiert ist.</summary>
        public static void Remove(string file, Action<string> deleteLater)
        {
            try { if (File.Exists(file)) File.Delete(file); }
            catch (Exception) { deleteLater(SetAside(file)); }
        }

        /// <summary>Gibt der Datei einen einmaligen Namen, den ein späteres Setup als Rest erkennt; geht auch bei einem laufenden Programm. Liefert
        /// den Pfad, unter dem sie jetzt liegt.</summary>
        public static string SetAside(string file)
        {
            var aside = file + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + OldEnd;
            try { File.Move(file, aside); return aside; }
            catch (Exception) { return file; }
        }

        static void Delete(string file, Action<string> deleteLater)
        {
            try { File.Delete(file); }
            catch (Exception) { deleteLater(file); }
        }

        void Move(string from, string to)
        {
            for (var i = 1; ; i++)
            {
                try { Rename(from, to); return; }
                catch (Exception e)
                {
                    if (i >= Tries || e is FileNotFoundException || !(e is IOException || e is UnauthorizedAccessException)) throw;
                    Thread.Sleep(PauseMs);
                }
            }
        }
    }
}
