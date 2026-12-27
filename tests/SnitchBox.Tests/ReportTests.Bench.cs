using SnitchBox.Core;
using static TestPackets;

static partial class ReportTests
{
    /// <summary>Engine mit eigener Uhr, eigenem Bestand und Paketen von Hand.</summary>
    private sealed class Bench
    {
        public DateTime Now = new(2026, 12, 27, 12, 0, 0);
        public readonly FakeProcs Procs = new();
        public readonly Store Store = new();
        public readonly FirewallEngine Engine;
        public readonly List<(byte[] Packet, PacketMeta Meta)> Sent = [];

        public Bench(OperationMode mode, params Rule[] rules)
        {
            Store.Settings.Mode = mode;
            Store.Rules.AddRange(rules);
            Engine = new FirewallEngine(Store, Procs, "boot", () => Now) { Injector = (p, m) => Sent.Add((p, m)) };
        }

        public Verdict Udp(ushort port, string remote = "198.51.100.7", ushort remotePort = 5000, string process = App)
        {
            Procs.Ports[(false, port)] = new ProcessInfo(100, process);
            return Engine.Process(V4(17, "192.168.1.10", remote, UdpSeg(port, remotePort, [1, 2, 3])), Out, out _);
        }

        public Verdict Tcp(ushort port, string remote = "198.51.100.7", ushort remotePort = 443, string process = App)
        {
            Procs.Ports[(true, port)] = new ProcessInfo(100, process);
            return Engine.Process(V4(6, "192.168.1.10", remote, TcpSyn(port, remotePort, 1)), Out, out _);
        }

        public PendingAlert Alert => Engine.Alerts.Single();
        public List<ConnectionRecord> Rows => Engine.History.Snapshot();
    }
}
