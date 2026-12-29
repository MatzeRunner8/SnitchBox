// Abläufe der App zum Prüfbericht über Build 51 (Nummern wie dort, V1–V7 = weitere Verbesserungen).
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Threading;
using SnitchBox;
using SnitchBox.Core;
using static Program;
using static Stage;

internal static class AppTests
{
    private static readonly TimeSpan Soon = TimeSpan.FromSeconds(3), Moment = TimeSpan.FromMilliseconds(250);
    /// <summary>Zeilen, die eine Liste wirklich aufgebaut hat (nicht nur enthält).</summary>
    private static readonly HashSet<object> BuiltRows = [];

    static AppTests() => EventManager.RegisterClassHandler(typeof(ListViewItem), FrameworkElement.SizeChangedEvent, new SizeChangedEventHandler((row, _) => BuiltRows.Add(row)));

    public static IEnumerable<(string, Action)> Sections()
    {
        yield return ("12 Nachfrage während des Starts", () =>
        {
            var s = new Stage(OperationMode.Alert);
            // Der erste Versuch fragt, noch bevor der Start fertig ist; der zweite wartet auf dieselbe Nachfrage und meldet nichts Neues.
            TheApp.Connect(() => { s.Send(50001); s.Send(50001); });
            Pump(Soon, () => Alerts.Count > 0);
            Pump(Moment);
            Check(s.Engine.Alerts.Count == 1 && Alerts.Count == 1 && Alerts[0].Alert.Id == s.Engine.Alerts[0].Id, $"genau ein Fenster ({Alerts.Count})");
        });

        yield return ("12 Nachfrage vor der Anmeldung", () =>
        {
            var s = new Stage(OperationMode.Alert);
            s.Send(50001);
            s.Send(50002, remote: "198.51.100.8", process: @"C:\Apps\andere.exe");
            TheApp.Connect(() => { });
            Pump(Soon, () => Alerts.Count > 0);
            Pump(Moment);
            Check(Alerts.Count == 1 && Alerts[0].Alert.Id == s.Engine.Alerts[0].Id, $"die älteste offene Nachfrage erscheint, nur ein Fenster ({Alerts.Count})");
            var first = Alerts[0].Alert.Id;
            Click(Alerts[0].AllowButton);
            Pump(Soon, () => Alerts.Any(a => a.Alert.Id != first));
            Check(Alerts.Count == 1 && Alerts[0].Alert.Id != first, "nach der Antwort die nächste");
            Click(Alerts[0].DenyButton);
            Pump(Soon, () => Alerts.Count == 0);
            Check(Alerts.Count == 0 && s.Engine.Alerts.Count == 0 && s.Send(50001) == Verdict.Pass && s.Send(50002, remote: "198.51.100.8", process: @"C:\Apps\andere.exe") == Verdict.Drop,
                "danach keins mehr, beide Antworten gelten");
        });

        yield return ("13 Nachfrage erledigt sich bei offenem Fenster", () =>
        {
            var s = new Stage(OperationMode.Alert);
            TheApp.Connect(() => s.Send(50001));
            Pump(Soon, () => Alerts.Count > 0);
            var window = Alerts.Single();
            var rules = s.Store.Rules.Count;
            s.Engine.Mutate(st => st.Settings.Mode = OperationMode.SilentDeny); // erledigt sie; das Fenster schließt erst mit der nächsten Nachricht
            Click(window.AllowButton);
            Pump(Soon, () => Alerts.Count == 0);
            Check(Alerts.Count == 0 && s.Store.Rules.Count == rules && Store.Load().Rules.Count == rules, "ein Klick im selben Augenblick legt keine Regel mehr an");
        });

        yield return ("15 offene Listenansicht", () =>
        {
            var list = new Blocklist { Name = "Werbung", Url = "https://lists.example/ads.txt", Domains = ["ads.example", "update.microsoft.example"], Count = 2, Updated = DateTime.Now, Format = Blocklist.CurrentFormat };
            var s = new Stage(OperationMode.SilentAllow, st => st.Blocklists.Add(list));
            var w = s.OpenMain();
            Open(w, 2);
            var row = ((List<BlocklistRow>)w.BlocklistList.ItemsSource).Single();
            Check(Texts(w.BlocklistList).Contains("–") && w.BlocklistWarning.Visibility != Visibility.Visible, "noch kein Treffer");
            s.Send(50001, "ads.example", tcp: true);
            Check(list.Hits == 1 && Pump(Soon, () => Texts(w.BlocklistList).Any(t => t.StartsWith("1 · "))), "ein Treffer erscheint von selbst: " + string.Join(" | ", Texts(w.BlocklistList)));
            s.Send(50002, "fe2.update.microsoft.example", "198.51.100.9", true, Environment.GetFolderPath(Environment.SpecialFolder.System) + @"\svchost.exe", "wuauserv");
            Check(Pump(Soon, () => w.BlocklistWarning.IsVisible && w.BlocklistWarning.Text.Contains("Windows Update") && Texts(w.BlocklistList).Any(t => t.StartsWith("⚠ 2 · "))),
                "sperrt die Liste Windows Update, erscheint auch die Warnung von selbst: " + w.BlocklistWarning.Text);
            Check(ReferenceEquals(((List<BlocklistRow>)w.BlocklistList.ItemsSource).Single(), row), "die Zeilen (Auswahl, Rollposition) bleiben dabei stehen");
            // 06: Die tägliche Aktualisierung läuft im Hintergrund; scheitert sie, ändert sich an den Regeln nichts.
            list.UpdateError = "Keine Verbindung";
            Check(Pump(Soon, () => Texts(w.BlocklistList).Any(t => t.StartsWith("⚠ " + list.Updated!.Value.ToString("d", DailyChart.CultureFor())))),
                "eine gescheiterte Aktualisierung erscheint von selbst: " + string.Join(" | ", Texts(w.BlocklistList)));
        });

        yield return ("V5 langer Verlauf im Netzwerkmonitor", () =>
        {
            var s = new Stage(OperationMode.SilentAllow, st => st.Settings.HistoryDays = 30);
            var now = DateTime.Now;
            s.Engine.History.Restore(Enumerable.Range(0, 1000).Select(i => new HistoryEntry
            {
                ProcessPath = $@"C:\Apps\app{i % 40}.exe", Host = $"host{i}.example", Remote = $"198.51.{i / 250}.{i % 250 + 1}", Port = 443, Protocol = Proto.Tcp,
                LastSeen = now.AddMinutes(-i), Count = 1, Allowed = true, Reason = "", Down = 1000, Up = 1000,
            }), HistoryFile.RowCutoff(30, now), HistoryFile.KeepFrom(30, now));
            var w = s.OpenMain();
            BuiltRows.Clear();
            Open(w, 1);
            Check(w.ConnectionList.Items.Count == 1000 && BuiltRows.Count is > 5 and < 200, $"schon die erste Anzeige baut nur die sichtbaren Zeilen auf ({BuiltRows.Count} von {w.ConnectionList.Items.Count}); sonst stünde das Fenster sekundenlang still");
        });

        yield return ("V5 Seiten füllen und rollen", () =>
        {
            var s = new Stage(OperationMode.SilentAllow, st =>
            {
                st.Settings.HistoryDays = 30;
                st.Blocklists.Add(new Blocklist { Name = "Werbung", Domains = ["ads.example"], Count = 1, Format = Blocklist.CurrentFormat });
            });
            var w = s.OpenMain();
            foreach (var (view, page, list) in new[] { (1, w.MonitorPage, w.ConnectionList), (2, w.BlocklistPage, w.BlocklistList) })
            {
                var name = view == 1 ? "Netzwerkmonitor" : "Blocklisten";
                (w.Width, w.Height) = (1280, 900);
                Open(w, view);
                var free = page.ActualHeight - list.TransformToAncestor(page).Transform(new Point(0, list.ActualHeight)).Y;
                Check(page.ScrollableHeight == 0 && free is >= 0 and < 80, $"{name}: im großen Fenster reicht die Liste bis unten ({free:0} übrig)");
                (w.Width, w.Height) = (753, 397);
                Settle(w);
                Check(page.ScrollableHeight > 0, name + ": im kleinen Fenster rollt die Seite");
                Check(Wheel(list, -120) && page.VerticalOffset > 0, name + ": auch mit dem Mausrad über der Liste, wenn diese nichts zu rollen hat");
                Check(Wheel(list, 120) && page.VerticalOffset == 0, name + ": und wieder zurück");
            }
            var now = DateTime.Now;
            s.Engine.History.Restore(Enumerable.Range(0, 100).Select(i => new HistoryEntry
            {
                ProcessPath = $@"C:\Apps\app{i}.exe", Host = $"host{i}.example", Remote = $"198.51.100.{i + 1}", Port = 443, Protocol = Proto.Tcp,
                LastSeen = now.AddMinutes(-i), Count = 1, Allowed = true, Reason = "", Down = 1000, Up = 1000,
            }), HistoryFile.RowCutoff(30, now), HistoryFile.KeepFrom(30, now));
            Open(w, 1);
            Check(!Wheel(w.ConnectionList, -120) && w.MonitorPage.VerticalOffset == 0, "hat die Liste selbst zu rollen, bleibt die Seite stehen");

            // Wie das Mausrad über dem Inhalt der Liste; true, wenn die Seite es übernimmt.
            static bool Wheel(DependencyObject list, int delta)
            {
                var inside = All<ScrollContentPresenter>(list).First();
                var e = new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, delta) { RoutedEvent = UIElement.PreviewMouseWheelEvent };
                inside.RaiseEvent(e);
                Settle(inside);
                return e.Handled;
            }
        });

        yield return ("V5 geschlossenes Fenster", () =>
        {
            var s = new Stage(OperationMode.SilentAllow);
            int Listeners() => ((Delegate?)typeof(FirewallEngine).GetField(nameof(FirewallEngine.RulesChanged), BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(s.Engine))?.GetInvocationList().Length ?? 0;
            var before = Listeners();
            var w = s.OpenMain();
            Check(Listeners() == before + 1, "das offene Fenster erfährt von Regeländerungen");
            w.Close();
            Check(Listeners() == before, "das geschlossene nicht mehr – sonst bliebe jedes je geöffnete im Speicher und baute sich weiter neu auf");
        });

        yield return ("16 Bedienung ohne Einfluss auf das Urteil", () =>
        {
            var s = new Stage(OperationMode.Alert, st => st.Settings.HistoryDays = 30);
            s.Send(50001);
            s.Engine.Resolve(s.Engine.Alerts[0].Id, true, null);
            Check(s.Send(50001) == Verdict.Pass, "einmal erlaubt");
            void Still(string what, bool saved = true)
            {
                Check(saved, what + ": gespeichert");
                Check(s.Send(50001) == Verdict.Pass && s.Engine.Alerts.Count == 0, what + ": keine neue Nachfrage");
            }
            var w = s.OpenMain();
            Open(w, 3);
            var grouped = s.Store.Settings.GroupLists;
            Click(w.GroupListsBox);
            Still("Listen gruppieren", Store.Load().Settings.GroupLists != grouped);
            Check((w.RulesList.Items.Groups != null) == !grouped, "die Regelliste ordnet sich sofort neu");
            var auto = s.Store.Settings.BlocklistAutoUpdate;
            Click(w.AutoUpdateBox);
            Still("Blocklisten täglich aktualisieren", Store.Load().Settings.BlocklistAutoUpdate != auto);
            foreach (var days in new[] { 0, 7 })
            {
                w.HistoryDaysBox.SelectedItem = w.HistoryDaysBox.Items.Cast<ComboBoxItem>().First(i => (int)i.Tag == days);
                Still($"Verlauf {days} Tage", Store.Load().Settings.HistoryDays == days);
            }
            Open(w, 1);
            Click(w.MapToggle);
            Click(w.DaysToggle);
            Still("Weltkarte und Tagesdiagramm", Store.Load().Settings is { MonitorMap: true, MonitorDays: true });
            w.LanguageBox.SelectedIndex = Array.FindIndex(Loc.Languages, l => l.Code == "fr") + 1;
            Pump(Soon, () => Application.Current.Windows.OfType<MainWindow>().Any(n => n != w && n.IsVisible));
            var french = Application.Current.Windows.OfType<MainWindow>().Single(n => n.IsVisible);
            Still("Sprache", french != w && Store.Load().Settings.Language == "fr" && Loc.Language == "fr");
            french.Close();
            Still("Fenster schließen (merkt sich die Lage)", Store.Load().Settings.MainWindow != null);
            Loc.Language = "de";
            w = s.OpenMain();
            Click(w.IncomingBox);
            Check(s.Send(50001) == Verdict.Hold && s.Engine.Alerts.Count == 1, "eingehende Verbindungen überwachen ändert Urteile: hier wird neu gefragt");
        });

        yield return ("11 Verlauf aus- und wieder einschalten", () =>
        {
            var s = new Stage(OperationMode.SilentAllow, st => st.Settings.HistoryDays = 30);
            var now = DateTime.Now;
            var old = now.AddDays(-4);
            s.Engine.History.Restore([new HistoryEntry { ProcessPath = Stage.Program, Host = "alt.example", Remote = "198.51.100.9", Port = 443, Protocol = Proto.Tcp, LastSeen = old, Count = 5, Allowed = true, Reason = "", Down = 100, Up = 10 }],
                HistoryFile.RowCutoff(30, now), HistoryFile.KeepFrom(30, now));
            s.Send(50001, "neu.example");
            var w = s.OpenMain();
            void Choose(int days) => w.HistoryDaysBox.SelectedItem = w.HistoryDaysBox.Items.Cast<ComboBoxItem>().First(i => (int)i.Tag == days);
            App.SaveHistory(background: false, force: true);
            Check(HistoryFile.Load(HistoryFile.DefaultPath, out _)!.Connections.Count == 2, "alte und neue Zeile sind gesichert");
            Choose(0);
            Check(!File.Exists(HistoryFile.DefaultPath) && s.Engine.History.Snapshot().Single().Host == "neu.example", "„Nur bis zum Beenden“ löscht die Datei und die alten Zeilen, die Sitzung bleibt");
            Choose(30);
            Pump(Soon, () => File.Exists(HistoryFile.DefaultPath));
            Check(HistoryFile.Load(HistoryFile.DefaultPath, out _)!.Connections.Single().Host == "neu.example", "beim Wiedereinschalten kommt nichts Altes zurück");
        });

        yield return ("V2 Filter endet unerwartet", () =>
        {
            var s = new Stage(OperationMode.Alert);
            s.Service.Attach(s.Engine);
            using var end = new ManualResetEventSlim();
            TheApp.Connect(() => s.Service.Begin(() => { end.Wait(); return 995; }));
            var w = s.OpenMain();
            Check(s.Service.Running && w.StatusText.Text == "Filter aktiv" && ReferenceEquals(w.StatusPill.Background, Ui.Allow), "erst läuft er: " + w.StatusText.Text);
            Check(s.Send(50001) == Verdict.Hold, "eine Verbindung wartet auf Antwort");
            var good = w.Icon;
            Dialogs.Expect(Dialogs.No);
            end.Set();
            Pump(Soon, () => Dialogs.Open == 0 && !w.StatusText.Text.StartsWith("Filter aktiv"));
            Pump(Moment);
            Check(Dialogs.Seen.LastOrDefault() is { } text && text.Contains("995") && text.Contains("neu starten"), "eine Meldung nennt den Grund: " + Dialogs.Seen.LastOrDefault());
            Check(!s.Service.Running && w.StatusText.Text.Contains("unerwartet aufgehört") && ReferenceEquals(w.StatusPill.Background, Ui.Deny) && !ReferenceEquals(w.Icon, good), "Kopfzeile und Symbol zeigen es: " + w.StatusText.Text);
            Check(w.DriverText.Text.Contains("995") && (string)w.StatusText.ToolTip == w.StatusText.Text, "die Einstellungen auch: " + w.DriverText.Text);
            Check(s.Engine.Alerts.Count == 0 && Alerts.Count == 0, "Wartendes ist freigegeben");
            // Neu gestartet läuft er wieder; das Ende des ersten Laufs hält den zweiten nicht an.
            using var second = new ManualResetEventSlim();
            Check(s.Service.Begin(() => { second.Wait(); return 0; }), "neuer Start");
            TheApp.ShowFilterState();
            Pump(Moment);
            Check(s.Service.Running && s.Service.Error == null && w.StatusText.Text == "Filter aktiv" && ReferenceEquals(w.Icon, good), "Anzeige wieder grün");
            var stopping = Task.Run(s.Service.Stop);
            Pump(Moment); // wie beim Treiber: Die Schleife endet erst, weil angehalten wird
            second.Set();
            Pump(Soon, () => stopping.IsCompleted);
            Pump(Moment);
            Check(!s.Service.Running && s.Service.Error == null && Dialogs.Unexpected.Count == 0, "gewolltes Anhalten meldet nichts");
        });

        yield return ("V2 inzwischen wieder gestartet", () =>
        {
            var s = new Stage(OperationMode.SilentAllow);
            s.Service.Attach(s.Engine);
            using var end = new ManualResetEventSlim();
            TheApp.Connect(() => s.Service.Begin(() => { end.Wait(); return 995; }));
            var w = s.OpenMain();
            // Bis die Meldung an der Reihe ist, hat der Nutzer den Filter schon selbst neu gestartet.
            end.Set();
            SpinWait.SpinUntil(() => !s.Service.Running, Soon);
            Thread.Sleep(100);
            using var second = new ManualResetEventSlim();
            Check(s.Service.Begin(() => { second.Wait(); return 0; }), "neuer Start");
            Pump(Moment);
            Check(Dialogs.Unexpected.Count == 0 && w.StatusText.Text == "Filter aktiv", "dann fragt SnitchBox nicht mehr danach: " + string.Join(" / ", Dialogs.Unexpected));
            s.StopFilter(second);
        });

        yield return ("V2 neu starten", () =>
        {
            var s = new Stage(OperationMode.SilentAllow);
            s.Service.Attach(s.Engine);
            using var end = new ManualResetEventSlim();
            using var again = new ManualResetEventSlim();
            TheApp.Connect(() => s.Service.Begin(() => { end.Wait(); return 995; }));
            var w = s.OpenMain();
            var starts = 0;
            StartFilter = () => { starts++; return s.Service.Begin(() => { again.Wait(); return 0; }); };
            Dialogs.Expect(Dialogs.Yes);
            end.Set();
            Check(Pump(Soon, () => starts == 1 && w.StatusText.Text == "Filter aktiv") && s.Service.Running, "„Ja“ startet ihn: " + w.StatusText.Text);
            s.StopFilter(again);
            // Er lässt sich nicht starten: Das steht in einer zweiten Meldung und in der Kopfzeile.
            using var last = new ManualResetEventSlim();
            Check(s.Service.Begin(() => { last.Wait(); return 995; }), "läuft noch einmal");
            StartFilter = () => { starts++; return false; };
            Dialogs.Expect(Dialogs.Yes);
            Dialogs.Expect(Dialogs.Ok);
            last.Set();
            Check(Pump(Soon, () => Dialogs.Open == 0 && starts == 2) && !s.Service.Running, "auch ein Fehlschlag wird gemeldet");
            Pump(Moment);
            Check(!w.StatusText.Text.StartsWith("Filter aktiv") && Dialogs.Seen[^1].Contains("konnte nicht gestartet werden"), "und angezeigt: " + w.StatusText.Text);
        });

        yield return ("V2 einzelne Empfangsfehler", () =>
        {
            var f = new ReceiveFailures();
            var lasting = false;
            for (long t = 0; t < 3_600_000; t += 6000) lasting |= f.Lasting(t);
            Check(!lasting, "ein Fehler alle paar Sekunden beendet den Filter nicht, auch wenn dazwischen kein Paket kam");
            f = new ReceiveFailures();
            for (long t = 0; t < 60_000; t += 2)
            {
                lasting |= f.Lasting(t);
                if (t % 4000 == 0) f.Clear();
            }
            Check(!lasting, "Fehler zwischen lauter Paketen auch nicht");
            f = new ReceiveFailures();
            long end = 100;
            while (!f.Lasting(end)) end += 2;
            Check(end is > 5000 and < 5200, $"fünf Sekunden lang nur Fehler: Der Treiber ist weg ({end - 100} ms)");
        });

        yield return ("V2 spätes Ende eines früheren Laufs", () =>
        {
            var s = new Stage(OperationMode.SilentAllow);
            s.Service.Attach(s.Engine);
            using var first = new ManualResetEventSlim();
            using var second = new ManualResetEventSlim();
            TheApp.Connect(() => s.Service.Begin(() => { first.Wait(); return 995; }));
            s.Service.Stop(); // Der Treiber antwortet nicht: Nach zwei Sekunden geht es ohne die Schleife weiter.
            Check(!s.Service.Running && s.Service.Begin(() => { second.Wait(); return 0; }), "angehalten und neu gestartet");
            first.Set();
            Pump(Moment);
            Check(s.Service.Running && s.Service.Error == null, "endet die alte Schleife erst jetzt, hält das den neuen Lauf nicht an");
            s.StopFilter(second);
        });

        yield return ("V2 Ausnahme in der Empfangsschleife", () =>
        {
            var s = new Stage(OperationMode.SilentAllow);
            s.Service.Attach(s.Engine);
            Dialogs.Expect(Dialogs.No);
            TheApp.Connect(() => s.Service.Begin(() => throw new InvalidOperationException("Probe")));
            Check(Pump(Soon, () => Dialogs.Open == 0 && !s.Service.Running) && s.Service.Error!.Contains("Probe"), "auch sie beendet den Filter geordnet statt das Programm");
            Pump(Moment);
        });

        yield return ("V4 Hinweis auf alte Listen", () =>
        {
            var s = new Stage(OperationMode.SilentAllow, st => st.Blocklists.AddRange(
            [
                new Blocklist { Name = "Abo", Url = "https://lists.example/a.txt", Domains = ["a.example"], Count = 1, Updated = DateTime.Now },
                new Blocklist { Name = "Datei", Domains = ["b.example"], Count = 1 }, new Blocklist { Name = "Neu", Domains = ["c.example"], Count = 1, Format = Blocklist.CurrentFormat },
            ]));
            var w = s.OpenMain();
            Open(w, 2);
            Check(w.BlocklistHint.IsVisible && w.BlocklistHint.Text.Split('\n') is [var sub, var file] && sub.Contains("Abo") && sub.Contains("Jetzt aktualisieren") && file.Contains("Datei") && file.Contains("Importiere"),
                "je Liste, was zu tun ist: " + w.BlocklistHint.Text);
            Check(w.BlocklistWarning.Visibility != Visibility.Visible, "es ist keine Warnung");
            s.Engine.Mutate(st => { st.Blocklists[0].Format = Blocklist.CurrentFormat; st.Blocklists[1].Enabled = false; });
            Check(Pump(Soon, () => !w.BlocklistHint.IsVisible), "nach der Aktualisierung ist der Hinweis weg");
        });

        yield return ("01 gesperrte Konfiguration beim Start", () =>
        {
            var s = new Stage(OperationMode.SilentDeny, st => st.Rules.Add(new Rule { Action = RuleAction.Deny, Process = Stage.Program, Notes = "eigene" }));
            var file = Path.Combine(Paths.DataDir, "config.json");
            var held = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None);
            Dialogs.Expect(_ => { held.Dispose(); return Dialogs.Retry; });
            Check(App.LoadStore() is { } loaded && loaded.Rules.Single().Notes == "eigene" && loaded.Settings.Mode == OperationMode.SilentDeny, "„Wiederholen“ lädt die eigenen Regeln, sobald die Datei frei ist");
            using (new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                Dialogs.Expect(Dialogs.Cancel);
                Check(App.LoadStore() == null, "„Abbrechen“ startet nicht mit Werkseinstellungen");
            }
        });

        yield return ("Sockets: Ereignisse des Treibers lesen", () =>
        {
            // Aufbau wie in windivert.h (WINDIVERT_ADDRESS mit WINDIVERT_DATA_SOCKET), die Werte wie in der Test-VM gemessen
            static SocketEvent? Read(int kind, byte protocol, string local, ushort localPort, string remote, ushort remotePort, int pid = 8136, ulong parent = 0, bool loopback = false)
            {
                var b = new byte[80];
                var v6 = local.Contains(':');
                BinaryPrimitives.WriteInt64LittleEndian(b, 123456789);
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), 3u | (uint)kind << 8 | 1u << 16 | 1u << 17 | (loopback ? 1u << 18 : 0) | (v6 ? 1u << 20 : 0));
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(16), 0x1_0000_1064);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(24), parent);
                BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(32), pid);
                foreach (var (offset, text) in new[] { (36, local), (52, remote) })
                {
                    var address = IPAddress.Parse(text).MapToIPv6().GetAddressBytes(); // Wörter in Host-Reihenfolge, das niedrigste zuerst
                    if (text == "0.0.0.0") Array.Clear(address, 10, 2);
                    for (var i = 0; i < 4; i++) BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(offset + 4 * i), BinaryPrimitives.ReadUInt32BigEndian(address.AsSpan(12 - 4 * i)));
                }
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(68), localPort);
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(70), remotePort);
                b[72] = protocol;
                return MemoryMarshal.Read<WinDivertAddress>(b).ToSocketEvent();
            }
            static IpKey Ip(string text) => IpKey.From(IPAddress.Parse(text));
            Check(Marshal.SizeOf<WinDivertAddress>() == 80, "80 Byte");
            Check(Read(4, 6, "10.77.0.2", 42108, "203.0.113.10", 7000, parent: 1060) == new SocketEvent(SocketEventKind.Connect, true, false, 42108, 8136, 0x1_0000_1064, 1060, Ip("203.0.113.10"), 7000, false, 123456789), "TCP über IPv4");
            Check(Read(4, 17, "2001:db8:77::2", 42109, "2001:db8:1::10", 7001) == new SocketEvent(SocketEventKind.Connect, false, true, 42109, 8136, 0x1_0000_1064, 0, Ip("2001:db8:1::10"), 7001, false, 123456789), "UDP über IPv6");
            foreach (var (kind, expected) in new[] { (3, SocketEventKind.Bind), (5, SocketEventKind.Listen), (6, SocketEventKind.Accept), (7, SocketEventKind.Close) })
                Check(Read(kind, 17, "0.0.0.0", 5353, "0.0.0.0", 0) is { Tcp: false, V6: false, Port: 5353, Pid: 8136, Loopback: false } e && e.Kind == expected, $"{expected}");
            Check(Read(7, 17, "127.0.0.1", 6000, "0.0.0.0", 0) is { Loopback: true } && Read(7, 17, "::1", 6000, "::", 0) is { Loopback: true }, "am eigenen Rechner – auch ohne Kennzeichen des Treibers");
            Check(Read(3, 17, "::", 6000, "::", 0) is { V6: true, Loopback: false }, "[::] ist nach außen offen");
            Check(Read(4, 1, "10.77.0.2", 1, "203.0.113.10", 0) == null && Read(3, 17, "0.0.0.0", 0, "0.0.0.0", 0) == null && Read(1, 17, "0.0.0.0", 5, "0.0.0.0", 0) == null, "anderes zählt nicht");
        });

        yield return ("Sockets: Port-Tabellen von Windows lesen", () =>
        {
            // Gegenprobe mit .NET; zwischen den Abfragen kann sich etwas ändern, deshalb davor und danach.
            var table = new WindowsPortTable();
            foreach (var v6 in new[] { false, true })
            {
                HashSet<ushort> Listed() => [.. IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners().Where(l => l.AddressFamily == (v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork) && !IPAddress.IsLoopback(l.Address)).Select(l => (ushort)l.Port)];
                var before = Listed();
                var ours = table.Udp(v6);
                var after = Listed();
                Check(before.Intersect(after).All(ours.ContainsKey) && ours.Keys.All(p => before.Contains(p) || after.Contains(p)), $"UDP über {(v6 ? "IPv6" : "IPv4")}: dieselben Ports ({ours.Count}, .NET {before.Count})");
                Check(ours.Values.All(pids => pids.Count > 0 && pids.All(pid => pid > 0) && pids.Distinct().Count() == pids.Count), "jeder mit Besitzer");
            }
            var open = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections().Where(c => c.State == TcpState.Established && !IPAddress.IsLoopback(c.RemoteEndPoint.Address)).ToList();
            var found = open.Count(c => table.Tcp(c.RemoteEndPoint.AddressFamily == AddressFamily.InterNetworkV6, (ushort)c.LocalEndPoint.Port, IpKey.From(c.RemoteEndPoint.Address), (ushort)c.RemoteEndPoint.Port) > 0);
            Check(found * 2 >= open.Count, $"TCP: {found} von {open.Count} Verbindungen haben einen Besitzer");
            Check(open.All(c => table.Tcp(c.RemoteEndPoint.AddressFamily == AddressFamily.InterNetworkV6, (ushort)c.LocalEndPoint.Port, IpKey.From(c.RemoteEndPoint.Address), 1) == 0), "eine andere Gegenstelle nicht");
        });
    }

    /// <summary>Das Beenden schließt die App – deshalb ganz zum Schluss.</summary>
    public static IEnumerable<(string, Action)> LastSections()
    {
        yield return ("15 Beenden sichert die Treffer", () =>
        {
            var s = new Stage(OperationMode.SilentAllow, st => st.Blocklists.Add(new Blocklist { Name = "Werbung", Domains = ["ads.example"], Count = 1, Format = Blocklist.CurrentFormat }));
            s.Send(50001, "ads.example", tcp: true);
            Check(Store.Load().Blocklists.Single().Hits == 0, "der Paketweg schreibt nicht");
            // V1: So beendet das Setup SnitchBox. (Eigener Name: Der echte gehörte einem laufenden SnitchBox.)
            var name = @"Local\SnitchBox.Quit." + Guid.NewGuid().ToString("N");
            using var quit = TheApp.ListenForQuit(name)!;
            Check(TheApp.ListenForQuit(name) == null, "V1: ein schon vergebener Name wird nicht benutzt");
            if (!Environment.IsPrivilegedProcess)
                foreach (var rights in new[] { EventWaitHandleRights.Modify, EventWaitHandleRights.ChangePermissions, EventWaitHandleRights.TakeOwnership })
                {
                    var refused = false;
                    try { EventWaitHandleAcl.OpenExisting(name, rights).Dispose(); }
                    catch (UnauthorizedAccessException) { refused = true; }
                    Check(refused, $"V1: ohne Administratorrechte lässt sich das Beenden nicht auslösen ({rights})");
                }
            var ended = false;
            TheApp.Exit += (_, _) => ended = true;
            // V2: Der Filter ist gerade ausgefallen, und SnitchBox fragt, ob es ihn neu starten soll. „Ja“ kommt erst, als das Setup SnitchBox schon beendet.
            s.Service.Attach(s.Engine);
            using var end = new ManualResetEventSlim();
            TheApp.Connect(() => s.Service.Begin(() => { end.Wait(); return 995; }));
            Dialogs.Expect(_ =>
            {
                quit.Set();
                SpinWait.SpinUntil(() => Store.Load().Blocklists.Single().Hits > 0, Soon);
                Thread.Sleep(200);
                return Dialogs.Yes;
            });
            end.Set();
            Check(Pump(Soon, () => ended), "V1: das Setup beendet SnitchBox geordnet");
            Check(Store.Load().Blocklists.Single() is { Hits: 1, LastHit: not null }, "nach dem Beenden steht der Treffer in der Datei");
            Check(!s.Service.Running, "V2: der Filter startet dann nicht wieder"); // sonst meldet sich auch StartFilter
        });
    }
}
