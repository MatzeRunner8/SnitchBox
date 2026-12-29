// Fund aus der Test-VM: Windows vergibt lokale Ports neu. Was SnitchBox sich zu einer Verbindung gemerkt hat (Urteil, wartende Nachfrage), gilt nur
// für das Programm, für das es entstanden ist – nicht für den nächsten Besitzer desselben Ports.
using SnitchBox.Core;
using static TestPackets;

static partial class ReportTests
{
    private const string Other = @"C:\Apps\andere.exe";

    private static IEnumerable<(string, Action)> PortSections()
    {
        Rule Deny(string process) => new() { Action = RuleAction.Deny, Process = process };
        ConnectionRecord Row(Bench b, string process) => b.Rows.Single(r => r.ProcessPath == process);

        foreach (var tcp in new[] { false, true })
        {
            var proto = tcp ? "TCP" : "UDP";
            Verdict Send(Bench b, ushort port, string process) => tcp ? b.Tcp(port, process: process) : b.Udp(port, process: process);
            var denied = tcp ? Verdict.Reject : Verdict.Drop;

            yield return ($"Port {proto}: erlaubt, dann verboten", () =>
            {
                var b = new Bench(OperationMode.SilentAllow, Deny(Other));
                Check(Send(b, 50001, App) == Verdict.Pass, "das erste Programm darf");
                b.Procs.Rebind(tcp, 50001);
                b.Now = b.Now.AddSeconds(1);
                Check(Send(b, 50001, Other) == denied, "das zweite erbt die Erlaubnis nicht");
                Check(Send(b, 50001, Other) == denied && Row(b, Other) is { Allowed: false, Count: 1 }, "seine Wiederholung zählt nicht noch einmal");
                Check(Row(b, App) is { Allowed: true, Count: 1 }, "die Zeile des ersten bleibt, wie sie war");
            });

            yield return ($"Port {proto}: verboten, dann erlaubt", () =>
            {
                var b = new Bench(OperationMode.SilentAllow, Deny(Other));
                Check(Send(b, 50001, Other) == denied, "das erste Programm darf nicht");
                b.Procs.Rebind(tcp, 50001);
                Check(Send(b, 50001, App) == Verdict.Pass && Row(b, App).Allowed == true, "das zweite erbt das Verbot nicht");
            });

            yield return ($"Port {proto}: derselbe Besitzer", () =>
            {
                var b = new Bench(OperationMode.SilentAllow);
                Send(b, 50001, App);
                var finds = b.Procs.Finds;
                for (var i = 0; i < 100; i++) Send(b, 50001, App);
                Check(b.Procs.Finds == finds, "ohne Ereignis am Port wird der Prozess nicht noch einmal gesucht");
                b.Procs.Rebind(tcp, 50001); // z. B. „verbunden“, das erst nach dem ersten Paket eintrifft
                for (var i = 0; i < 100; i++) Send(b, 50001, App);
                Check(b.Procs.Finds == finds + 1, "nach einem Ereignis genau einmal");
                Check(Row(b, App).Count == 1, "die Verbindung zählt dabei nicht noch einmal");
                b.Procs.Rebind(tcp, 50001);
                Check(Send(b, 50001, "") == Verdict.Pass && b.Rows.Count == 1, "das letzte Paket eines gerade beendeten Programms (Pfad nicht mehr lesbar) gehört noch dazu");
            });

            yield return ($"Port {proto}: Nachfrage wartet noch", () =>
            {
                var b = new Bench(OperationMode.Alert);
                Check(Send(b, 50001, App) == Verdict.Hold, "das erste Programm wartet");
                var first = b.Alert.Id;
                b.Procs.Rebind(tcp, 50001);
                Check(Send(b, 50001, Other) == Verdict.Hold && b.Engine.Alerts.Count == 2, "für das zweite kommt eine eigene Nachfrage");
                b.Engine.Resolve(first, true, null);
                Check(b.Sent.Count == 0 && b.Alert.Connection.ProcessPath == Other, "die Erlaubnis für das erste gibt nichts vom zweiten frei");
                Check(Send(b, 50001, Other) == Verdict.Hold && Row(b, Other).Pending && Row(b, App).Allowed == true, "das zweite wartet weiter");
                b.Engine.Resolve(b.Alert.Id, false, null);
                Check(Send(b, 50001, Other) == denied && Row(b, Other).Allowed == false, "seine eigene Antwort gilt");
            });

            yield return ($"Port {proto}: dasselbe Programm neu gestartet", () =>
            {
                var b = new Bench(OperationMode.Alert);
                Send(b, 50001, App);
                b.Procs.Rebind(tcp, 50001);
                b.Procs.Ports[(tcp, 50001)] = new ProcessInfo(101, App);
                var packet = tcp ? V4(6, "192.168.1.10", "198.51.100.7", TcpSyn(50001, 443, 9)) : V4(17, "192.168.1.10", "198.51.100.7", UdpSeg(50001, 5000, [9]));
                Check(b.Engine.Process(packet, Out, out _) == Verdict.Hold && b.Engine.Alerts.Count == 1, "der neue Prozess hängt sich an dieselbe Nachfrage");
                b.Engine.Resolve(b.Alert.Id, true, null);
                Check(b.Engine.Process(packet, Out, out _) == Verdict.Pass && b.Sent.Count == 1, "die Antwort gilt auch für ihn, eingespeist wird nur sein Paket");
            });
        }

        yield return ("Port eingehend: anderer Lauscher", () =>
        {
            var b = new Bench(OperationMode.SilentAllow, new Rule { Action = RuleAction.Deny, Process = Other, Direction = Direction.Incoming });
            b.Store.Settings.MonitorIncoming = true;
            Verdict Knock(string? process)
            {
                if (process == null) b.Procs.Ports.Remove((true, 8080));
                else b.Procs.Ports[(true, 8080)] = new ProcessInfo(100, process);
                return b.Engine.Process(V4(6, "198.51.100.7", "192.168.1.10", TcpSyn(40000, 8080, 1)), In, out _);
            }
            Check(Knock(App) == Verdict.Pass, "der erste Lauscher darf annehmen");
            b.Procs.Rebind(true, 8080);
            Check(Knock(Other) == Verdict.Drop, "der nächste erbt das nicht");
            b.Procs.Rebind(true, 8080);
            Check(Knock(null) == Verdict.Pass, "lauscht niemand mehr, antwortet Windows selbst");
        });
    }
}
