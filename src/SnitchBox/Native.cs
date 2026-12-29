using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SnitchBox.Core;

namespace SnitchBox;

/// <summary>Adresse eines WinDivert-Pakets oder -Ereignisses (windivert.h, WINDIVERT_ADDRESS, 80 Byte).</summary>
[StructLayout(LayoutKind.Explicit, Size = 80)]
internal struct WinDivertAddress
{
    [FieldOffset(0)] public long Timestamp;
    /// <summary>Bitfeld: Layer 0–7, Event 8–15, Sniffed 16, Outbound 17, Loopback 18, Impostor 19, IPv6 20,
    /// IPChecksum 21, TCPChecksum 22, UDPChecksum 23.</summary>
    [FieldOffset(8)] public uint Flags;
    [FieldOffset(12)] public uint Reserved;
    // Netzwerk-Schicht
    [FieldOffset(16)] public uint IfIdx;
    [FieldOffset(20)] public uint SubIfIdx;
    // Socket-Schicht (EndpointId, ParentEndpointId, ProcessId, LocalAddr[4], RemoteAddr[4], LocalPort, RemotePort, Protocol)
    [FieldOffset(16)] public ulong EndpointId;
    [FieldOffset(24)] public ulong ParentEndpointId;
    [FieldOffset(32)] public uint ProcessId;
    // LocalAddr[4] (UINT32, Host-Reihenfolge, niedrigstes Wort zuerst; IPv4 als ::ffff:a.b.c.d, also [0] = IPv4, [1] = 0xFFFF)
    [FieldOffset(36)] public uint LocalAddr0;
    [FieldOffset(40)] public uint LocalAddr1;
    [FieldOffset(44)] public uint LocalAddr2;
    [FieldOffset(48)] public uint LocalAddr3;
    [FieldOffset(52)] public uint RemoteAddr0;
    [FieldOffset(56)] public uint RemoteAddr1;
    [FieldOffset(60)] public uint RemoteAddr2;
    [FieldOffset(64)] public uint RemoteAddr3;
    [FieldOffset(68)] public ushort LocalPort;
    [FieldOffset(70)] public ushort RemotePort;
    [FieldOffset(72)] public byte Protocol;

    public const uint OutboundBit = 1u << 17, LoopbackBit = 1u << 18, IPv6Bit = 1u << 20, ChecksumBits = 7u << 21;
    public readonly bool Outbound => (Flags & OutboundBit) != 0;
    public readonly bool Loopback => (Flags & LoopbackBit) != 0;
    /// <summary>Socket auf der Wildcard-Adresse (0.0.0.0 bzw. ::), unabhängig von der Wortreihenfolge.</summary>
    public readonly bool LocalIsWildcard => LocalAddr0 == 0 && LocalAddr2 == 0 && LocalAddr3 == 0
                                           && (IPv6 ? LocalAddr1 == 0 : LocalAddr1 is 0 or 0xFFFF or 0xFFFF0000);
    public readonly bool IPv6 => (Flags & IPv6Bit) != 0;
    public readonly int Event => (int)(Flags >> 8 & 0xFF);

    private readonly IpKey Address(uint a0, uint a1, uint a2, uint a3) =>
        IPv6 ? new IpKey((ulong)a3 << 32 | a2, (ulong)a1 << 32 | a0) : new IpKey(0, 0x0000FFFF00000000UL | a0);

    /// <summary>Das Ereignis der Socket-Schicht; null, wenn es für die Zuordnung der Ports nicht zählt (weder TCP noch UDP). Ob der Socket an
    /// 127.x hängt, zeigt die lokale Adresse: Das Kennzeichen des Treibers fehlt beim Schließen.</summary>
    public readonly SocketEvent? ToSocketEvent()
    {
        if (Protocol is not (6 or 17) || LocalPort == 0) return null;
        SocketEventKind? kind = Event switch
        {
            WinDivert.EventBind => SocketEventKind.Bind,
            WinDivert.EventConnect => SocketEventKind.Connect,
            WinDivert.EventListen => SocketEventKind.Listen,
            WinDivert.EventAccept => SocketEventKind.Accept,
            WinDivert.EventClose => SocketEventKind.Close,
            _ => null,
        };
        return kind is not { } k ? null : new SocketEvent(k, Protocol == 6, IPv6, LocalPort, (int)ProcessId, EndpointId, ParentEndpointId,
            Address(RemoteAddr0, RemoteAddr1, RemoteAddr2, RemoteAddr3), RemotePort, Address(LocalAddr0, LocalAddr1, LocalAddr2, LocalAddr3).IsLoopback, Timestamp);
    }
}

/// <summary>Die Port-Tabellen von Windows für <see cref="PortOwners"/>.</summary>
internal sealed class WindowsPortTable : IPortTable
{
    public Dictionary<ushort, List<int>> Udp(bool v6) => Native.UdpOwners(v6);
    public int Tcp(bool v6, ushort port, IpKey remote, ushort remotePort) => Native.TcpOwner(v6, port, remote, remotePort);
}

internal static unsafe class WinDivert
{
    public const int LayerNetwork = 0, LayerSocket = 3;
    public const ulong FlagSniff = 1, FlagRecvOnly = 4;
    public const int ParamQueueLength = 0, ParamQueueTime = 1, ParamQueueSize = 2;
    public const int EventBind = 3, EventConnect = 4, EventListen = 5, EventAccept = 6, EventClose = 7;
    public static readonly IntPtr Invalid = new(-1);

    [DllImport("WinDivert.dll", SetLastError = true, CharSet = CharSet.Ansi, BestFitMapping = false, EntryPoint = "WinDivertOpen")]
    public static extern IntPtr Open(string filter, int layer, short priority, ulong flags);

    [DllImport("WinDivert.dll", SetLastError = true, EntryPoint = "WinDivertRecv")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Recv(IntPtr handle, byte* packet, uint packetLen, uint* recvLen, WinDivertAddress* address);

    /// <summary>Wie Recv, liefert aber bis zu 255 Pakete auf einmal (hintereinander im Puffer, je eine Adresse).</summary>
    [DllImport("WinDivert.dll", SetLastError = true, EntryPoint = "WinDivertRecvEx")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool RecvEx(IntPtr handle, byte* packet, uint packetLen, uint* recvLen, ulong flags, WinDivertAddress* address, uint* addressLen, IntPtr overlapped);

    [DllImport("WinDivert.dll", SetLastError = true, EntryPoint = "WinDivertSend")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Send(IntPtr handle, byte* packet, uint packetLen, uint* sendLen, WinDivertAddress* address);

    [DllImport("WinDivert.dll", SetLastError = true, EntryPoint = "WinDivertShutdown")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Shutdown(IntPtr handle, int how);

    [DllImport("WinDivert.dll", SetLastError = true, EntryPoint = "WinDivertClose")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool Close(IntPtr handle);

    [DllImport("WinDivert.dll", SetLastError = true, EntryPoint = "WinDivertSetParam")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetParam(IntPtr handle, int param, ulong value);
}

internal static unsafe class Native
{
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool IsWow64Process2(IntPtr process, out ushort processMachine, out ushort nativeMachine);
    [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();

    [StructLayout(LayoutKind.Sequential)] private struct CodeIntegrityInformation { public uint Length; public uint Options; }
    [DllImport("ntdll.dll")] private static extern int NtQuerySystemInformation(int infoClass, ref CodeIntegrityInformation info, int length, out int returned);

    /// <summary>Ist der Testsignatur-Modus von Windows an („bcdedit /set testsigning on“)? Nur dann lädt ein Treiber ohne
    /// Microsoft-Signatur – etwa der selbst übersetzte WinDivert für ARM64.</summary>
    public static bool IsTestSigningOn()
    {
        const int SystemCodeIntegrityInformation = 103;
        const uint TestSign = 0x02;
        var info = new CodeIntegrityInformation { Length = (uint)Marshal.SizeOf<CodeIntegrityInformation>() };
        try { return NtQuerySystemInformation(SystemCodeIntegrityInformation, ref info, (int)info.Length, out _) == 0 && (info.Options & TestSign) != 0; }
        catch (EntryPointNotFoundException) { return false; }
    }

    /// <summary>Läuft Windows selbst auf einem ARM64-Prozessor? Gilt auch, wenn SnitchBox (x64) dort emuliert läuft – dann meldet
    /// PROCESSOR_ARCHITECTURE „AMD64“, IsWow64Process2 aber die echte Maschine (ab Windows 10 1709).</summary>
    public static bool IsArm64Windows()
    {
        const ushort Arm64 = 0xAA64;
        try { if (IsWow64Process2(GetCurrentProcess(), out _, out var native)) return native == Arm64; }
        catch (EntryPointNotFoundException) { }
        return RuntimeInformation.OSArchitecture == Architecture.Arm64;
    }

    [DllImport("iphlpapi.dll")] private static extern uint GetExtendedTcpTable(byte* table, ref int size, bool order, int family, int tableClass, uint reserved);
    [DllImport("iphlpapi.dll")] private static extern uint GetExtendedUdpTable(byte* table, ref int size, bool order, int family, int tableClass, uint reserved);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, char* name, ref int size);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool DestroyIcon(IntPtr icon);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SHGetFileInfoW(string path, uint attributes, ref SHFILEINFOW info, uint size, uint flags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEINFOW
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szDisplayName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)] public string szTypeName;
    }

    private const int AfInet = 2, AfInet6 = 23;

    private const int TcpTableOwnerPidAll = 5, TcpTableOwnerPidListener = 3, TcpTableOwnerPidConnections = 4;

    [DllImport("iphlpapi.dll")] private static extern uint SetTcpEntry(byte* row);

    /// <summary>Eine bestehende IPv4-TCP-Verbindung; <see cref="Row"/> ist die Tabellenzeile zum Trennen.</summary>
    public sealed record TcpConnectionV4(int Pid, ushort LocalPort, IpKey Remote, ushort RemotePort, byte[] Row);

    /// <summary>Alle IPv4-TCP-Verbindungen außer Lauschern, mit Besitzer (ohne Loopback und ohne Zeilen ohne Besitzer).</summary>
    public static List<TcpConnectionV4> TcpConnectionsV4()
    {
        var result = new List<TcpConnectionV4>();
        var t = Table(true, AfInet, TcpTableOwnerPidConnections);
        if (t == null) return result;
        var n = BitConverter.ToInt32(t, 0);
        // MIB_TCPROW_OWNER_PID, 24 Byte: Zustand 0, lokale Adresse 4, lokaler Port 8, Gegenadresse 12, Gegenport 16, PID 20
        for (var i = 0; i < n; i++)
        {
            var o = 4 + i * 24;
            if (o + 24 > t.Length) break;
            var pid = BitConverter.ToInt32(t, o + 20);
            if (pid == 0) continue;
            var remote = IpKey.FromV4(t.AsSpan(o + 12, 4));
            if (remote.IsLoopback || remote == IpKey.FromV4([0, 0, 0, 0])) continue;
            result.Add(new TcpConnectionV4(pid, Port(t, o + 8), remote, Port(t, o + 16), t.AsSpan(o, 20).ToArray()));
        }
        return result;
    }

    /// <summary>Eine bestehende IPv6-TCP-Verbindung (Windows hat zum Trennen keine Funktion; SnitchBox schickt RST-Pakete).</summary>
    public readonly record struct TcpConnectionV6(int Pid, ushort LocalPort, IpKey Remote, ushort RemotePort);

    /// <summary>Alle IPv6-TCP-Verbindungen außer Lauschern, mit Besitzer (ohne Loopback und ohne Zeilen ohne Besitzer).</summary>
    public static List<TcpConnectionV6> TcpConnectionsV6()
    {
        var result = new List<TcpConnectionV6>();
        var t = Table(true, AfInet6, TcpTableOwnerPidConnections);
        if (t == null) return result;
        var n = BitConverter.ToInt32(t, 0);
        // MIB_TCP6ROW_OWNER_PID, 56 Byte: lokale Adresse 0, lokaler Port 20, Gegenadresse 24, Gegenport 44, Zustand 48, PID 52
        for (var i = 0; i < n; i++)
        {
            var o = 4 + i * 56;
            if (o + 56 > t.Length) break;
            var pid = BitConverter.ToInt32(t, o + 52);
            if (pid == 0) continue;
            var remote = IpKey.FromV6(t.AsSpan(o + 24, 16));
            if (remote.IsLoopback || remote == default) continue;
            result.Add(new TcpConnectionV6(pid, Port(t, o + 20), remote, Port(t, o + 44)));
        }
        return result;
    }

    /// <summary>Trennt eine IPv4-TCP-Verbindung (Windows schickt der Gegenstelle ein RST). Braucht Administratorrechte;
    /// für IPv6 gibt es keine solche Schnittstelle. Liefert den Windows-Fehlercode, 0 = getrennt.</summary>
    public static uint CloseTcpV4(TcpConnectionV4 c)
    {
        var row = (byte[])c.Row.Clone();
        BitConverter.TryWriteBytes(row.AsSpan(0, 4), 12); // MIB_TCP_STATE_DELETE_TCB
        fixed (byte* p = row) return SetTcpEntry(p);
    }

    private static byte[]? Table(bool tcp, int family, int tcpClass = TcpTableOwnerPidAll)
    {
        var size = 0;
        // TCP: TCP_TABLE_OWNER_PID_ALL = 5 bzw. TCP_TABLE_OWNER_PID_LISTENER = 3; UDP_TABLE_OWNER_PID = 1
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var buffer = new byte[Math.Max(size, 16)];
            fixed (byte* b = buffer)
            {
                size = buffer.Length;
                var rc = tcp ? GetExtendedTcpTable(b, ref size, false, family, tcpClass, 0) : GetExtendedUdpTable(b, ref size, false, family, 1, 0);
                if (rc == 0) return buffer;
                if (rc != 122 /*ERROR_INSUFFICIENT_BUFFER*/) return null;
                size += 4096;
            }
        }
        return null;
    }

    private static ushort Port(byte[] t, int offset) => (ushort)(t[offset] << 8 | t[offset + 1]);

    /// <summary>Zeilen einer Port-Tabelle, die zu Sockets nach außen gehören (nicht nur auf 127.x oder ::1) und einen Besitzer haben (TIME_WAIT hat
    /// keinen). Aufbau: TCPv4 24 Byte (lokale Adresse 4, Port 8, Zieladresse 12, Zielport 16, PID 20), TCPv6 56 (0, 20, 24, 44, 52),
    /// UDPv4 12 (0, 4, PID 8), UDPv6 28 (0, 20, PID 24). Ein Socket für IPv4 und IPv6 steht in beiden Tabellen.</summary>
    private static IEnumerable<(ushort Port, int Pid, int Offset)> Rows(byte[]? t, bool tcp, bool v6)
    {
        if (t == null) yield break;
        var n = BitConverter.ToInt32(t, 0);
        var (row, address, port, pid) = tcp ? (v6 ? (56, 0, 20, 52) : (24, 4, 8, 20)) : (v6 ? (28, 0, 20, 24) : (12, 0, 4, 8));
        for (var i = 0; i < n; i++)
        {
            var o = 4 + i * row;
            if (o + row > t.Length) yield break;
            var owner = BitConverter.ToInt32(t, o + pid);
            if (owner != 0 && !Address(t, o + address, v6).IsLoopback) yield return (Port(t, o + port), owner, o);
        }
    }

    private static IpKey Address(byte[] t, int offset, bool v6) => v6 ? IpKey.FromV6(t.AsSpan(offset, 16)) : IpKey.FromV4(t.AsSpan(offset, 4));

    public static Dictionary<ushort, List<int>> UdpOwners(bool v6)
    {
        var result = new Dictionary<ushort, List<int>>();
        foreach (var (port, pid, _) in Rows(Table(false, v6 ? AfInet6 : AfInet), false, v6))
            if (!result.TryGetValue(port, out var pids)) result[port] = [pid];
            else if (!pids.Contains(pid)) pids.Add(pid);
        return result;
    }

    /// <summary>Nur die Zeile mit genau dieser Gegenstelle zählt – eine andere Verbindung über denselben lokalen Port gehört womöglich einem
    /// anderen Programm.</summary>
    public static int TcpOwner(bool v6, ushort localPort, IpKey remote, ushort remotePort)
    {
        var t = Table(true, v6 ? AfInet6 : AfInet);
        foreach (var (port, pid, o) in Rows(t, true, v6))
            if (port == localPort && Port(t!, o + (v6 ? 44 : 16)) == remotePort && Address(t!, o + (v6 ? 24 : 12), v6) == remote) return pid;
        return 0;
    }

    /// <summary>Alle lokalen Ports mit ihrem Besitzer, für die Zuordnung der Datenmengen.</summary>
    public static Dictionary<(bool V6, ushort Port), int> PortTable(bool tcp)
    {
        var result = new Dictionary<(bool, ushort), int>();
        foreach (var v6 in new[] { false, true })
            foreach (var (port, pid, _) in Rows(Table(tcp, v6 ? AfInet6 : AfInet), tcp, v6)) result[(v6, port)] = pid;
        return result;
    }

    /// <summary>Lauschende TCP-Ports mit ihrem Besitzer, je Adressfamilie. Lauscher nur auf 127.x/::1 zählen nicht (von außen
    /// unerreichbar). Ein IPv6-Lauscher auf „::“ kann Dual-Stack sein und gilt daher auch für IPv4, sofern dort kein eigener
    /// IPv4-Lauscher steht. Abgefragt wird die Tabelle nur der Lauscher (TCP_TABLE_OWNER_PID_LISTENER) statt aller Zeilen mit
    /// Zustand LISTEN: auf manchen Windows-Builds (gemessen 26300) steht im Zustandsfeld der Lauscher Unsinn (0, 1, 6) –
    /// eine Prüfung darauf übersah dort fast alle Lauscher und ließ eingehende Verbindungen ungefragt durch.</summary>
    public static Dictionary<(bool V6, ushort Port), int> ListeningTcpPorts()
    {
        var result = new Dictionary<(bool, ushort), int>();
        foreach (var family in new[] { AfInet, AfInet6 })
        {
            var t = Table(true, family, TcpTableOwnerPidListener);
            if (t == null) continue;
            var n = BitConverter.ToInt32(t, 0);
            var v6 = family == AfInet6;
            // Zeilen: TCPv4 24 Byte (lokale Adresse 4, Port 8, PID 20), TCPv6 56 Byte (lokale Adresse 0, Port 20, PID 52)
            var (row, la, lp, pid) = v6 ? (56, 0, 20, 52) : (24, 4, 8, 20);
            for (var i = 0; i < n; i++)
            {
                var o = 4 + i * row;
                if (o + row > t.Length) break;
                var local = v6 ? IpKey.FromV6(t.AsSpan(o + la, 16)) : IpKey.FromV4(t.AsSpan(o + la, 4));
                if (local.IsLoopback) continue;
                var port = Port(t, o + lp);
                var owner = BitConverter.ToInt32(t, o + pid);
                result.TryAdd((v6, port), owner);
                if (v6 && local == default) result.TryAdd((false, port), owner);
            }
        }
        return result;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool EnumServicesStatusExW(IntPtr scm, int infoLevel, uint serviceType, uint serviceState, byte* services, uint bufSize,
        out uint bytesNeeded, out uint servicesReturned, ref uint resumeHandle, string? groupName);

    [StructLayout(LayoutKind.Sequential)]
    private struct ENUM_SERVICE_STATUS_PROCESSW
    {
        public IntPtr ServiceName, DisplayName;
        public uint Type, State, ControlsAccepted, Win32ExitCode, SpecificExitCode, CheckPoint, WaitHint, ProcessId, Flags;
    }

    /// <summary>Win32-Dienste mit Prozessnummer (0 = läuft nicht). Benutzerdienst-Instanzen („CDPUserSvc_3f2a1“) heißen ohne die
    /// je Anmeldung wechselnde Endung – sonst passte eine Regel nach dem nächsten Anmelden nicht mehr.</summary>
    public static List<(string Name, string Display, int Pid)> Services(bool runningOnly)
    {
        var result = new List<(string, string, int)>();
        var scm = OpenSCManagerW(null, null, 0x0004 /*SC_MANAGER_ENUMERATE_SERVICE*/);
        if (scm == IntPtr.Zero) return result;
        try
        {
            uint resume = 0, size = 128 * 1024;
            for (var round = 0; round < 16; round++)
            {
                var buffer = new byte[size];
                fixed (byte* p = buffer)
                {
                    var ok = EnumServicesStatusExW(scm, 0 /*SC_ENUM_PROCESS_INFO*/, 0x30 /*SERVICE_WIN32*/, runningOnly ? 1u : 3u,
                        p, size, out var needed, out var count, ref resume, null);
                    var error = ok ? 0 : Marshal.GetLastWin32Error();
                    var rows = (ENUM_SERVICE_STATUS_PROCESSW*)p;
                    for (var i = 0; i < count; i++)
                    {
                        var name = Marshal.PtrToStringUni(rows[i].ServiceName) ?? "";
                        var display = Marshal.PtrToStringUni(rows[i].DisplayName) ?? "";
                        if ((rows[i].Type & 0x80 /*SERVICE_USERSERVICE_INSTANCE*/) != 0 && name.LastIndexOf('_') is var cut and > 0)
                        {
                            var suffix = name[cut..];
                            name = name[..cut];
                            if (display.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) display = display[..^suffix.Length];
                        }
                        if (name.Length > 0) result.Add((name, display, (int)rows[i].ProcessId));
                    }
                    if (ok || error != 234 /*ERROR_MORE_DATA*/) break;
                    size = Math.Max(size, needed + 4096);
                }
            }
        }
        finally { CloseServiceHandle(scm); }
        return result;
    }

    private static readonly object ServiceNamesGate = new();
    private static Dictionary<string, string> _serviceNames = new(StringComparer.OrdinalIgnoreCase);
    private static long _serviceNamesTick = -1_000_000;

    /// <summary>Anzeigename eines Dienstes in der Sprache von Windows (z. B. „Benutzererfahrung und Telemetrie im verbundenen Modus“
    /// für DiagTrack); null, wenn es ihn nicht gibt. Die Liste wird höchstens alle 30 s neu gelesen.</summary>
    public static string? ServiceDisplayName(string name)
    {
        lock (ServiceNamesGate)
        {
            if (!_serviceNames.ContainsKey(name) && Environment.TickCount64 - _serviceNamesTick > 30_000)
            {
                var all = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    // Benutzerdienst-Instanzen heißen oft nur wie ihr Kurzname; dann gilt der Anzeigename der Vorlage (gleicher Kurzname).
                    foreach (var s in Services(false))
                        if (!all.TryGetValue(s.Name, out var known) || known.Equals(s.Name, StringComparison.OrdinalIgnoreCase))
                            all[s.Name] = s.Display;
                }
                catch { }
                _serviceNames = all;
                _serviceNamesTick = Environment.TickCount64;
            }
            return _serviceNames.TryGetValue(name, out var display) && display.Length > 0 ? display : null;
        }
    }

    public static string? PathOfProcess(int pid)
    {
        if (pid == 4) return SnitchBox.Core.Rule.KernelProcess;
        if (pid == 0) return null;
        var h = OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var buffer = stackalloc char[1024];
            var size = 1024;
            return QueryFullProcessImageNameW(h, 0, buffer, ref size) ? new string(buffer, 0, size) : null;
        }
        finally { CloseHandle(h); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);

    /// <summary>Startzeit eines Prozesses (FILETIME); 0, wenn nicht lesbar. Unterscheidet einen Prozess von einem späteren mit
    /// derselben, von Windows neu vergebenen Prozessnummer.</summary>
    public static long ProcessStartTime(int pid)
    {
        if (pid is 0 or 4) return 0;
        var h = OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, false, pid);
        if (h == IntPtr.Zero) return 0;
        try { return GetProcessTimes(h, out var creation, out _, out _, out _) ? creation : 0; }
        finally { CloseHandle(h); }
    }

    public static bool IsProcessAlive(int pid)
    {
        if (pid is 0 or 4) return true;
        var h = OpenProcess(0x00100000 /*SYNCHRONIZE*/, false, pid);
        if (h == IntPtr.Zero) return Marshal.GetLastWin32Error() == 5; // Zugriff verweigert heißt: es gibt ihn
        try { return WaitForSingleObject(h, 0) == 258 /*WAIT_TIMEOUT*/; }
        finally { CloseHandle(h); }
    }

    private static readonly ConcurrentDictionary<string, ImageSource?> Icons = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Programmsymbol für Listen und Warnfenster; null, wenn die Datei keines hat. Ein Fehlschlag wird nicht gemerkt (die Datei
    /// war vielleicht gerade im Austausch – aufgerufen wird nur für vorhandene Dateien), und nach 4000 Pfaden beginnt der Speicher neu:
    /// SnitchBox läuft wochenlang, und Programme in Temp- oder Versionsordnern bringen immer neue Pfade.</summary>
    public static ImageSource? IconOf(string path)
    {
        if (path.Length == 0 || path == "System") return null;
        if (Icons.TryGetValue(path, out var cached)) return cached;
        ImageSource? icon = null;
        try
        {
            var info = new SHFILEINFOW();
            if (SHGetFileInfoW(path, 0, ref info, (uint)Marshal.SizeOf<SHFILEINFOW>(), 0x100 /*SHGFI_ICON, groß*/) != IntPtr.Zero && info.hIcon != IntPtr.Zero)
            {
                try
                {
                    var src = Imaging.CreateBitmapSourceFromHIcon(info.hIcon, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
                    src.Freeze();
                    icon = src;
                }
                finally { DestroyIcon(info.hIcon); }
            }
        }
        catch { icon = null; }
        if (icon != null)
        {
            if (Icons.Count >= 4000) Icons.Clear();
            Icons[path] = icon;
        }
        return icon;
    }

    private static readonly ConcurrentDictionary<string, (string Title, string Publisher)> Infos = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Anzeigename (Dateibeschreibung) und Herausgeber laut eingebetteter Signatur, nur ausgelesen (schnell, für Listen).
    /// Geprüft wird die Signatur mit <see cref="Signature.Check"/> (Warnfenster).</summary>
    public static (string Title, string Publisher) InfoOf(string path)
    {
        if (path.Length == 0 || path == "System") return ("", "");
        if (Infos.Count >= 4000 && !Infos.ContainsKey(path)) Infos.Clear(); // wochenlanger Lauf: nicht ohne Grenze wachsen
        return Infos.GetOrAdd(path, static p =>
        {
            string title = "", publisher = "";
            try { title = FileVersionInfo.GetVersionInfo(p).FileDescription?.Trim() ?? ""; } catch { }
            try
            {
#pragma warning disable SYSLIB0057
                using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(p));
#pragma warning restore SYSLIB0057
                publisher = cert.GetNameInfo(X509NameType.SimpleName, false);
            }
            catch { }
            return (title, publisher);
        });
    }
}
