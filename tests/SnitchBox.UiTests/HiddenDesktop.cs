using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

/// <summary>Startet die Prüfungen in einem zweiten Prozess auf einem eigenen, unsichtbaren Desktop: Die Fenster von SnitchBox erscheinen dort
/// wirklich, blitzen aber nicht auf dem Bildschirm auf und nehmen niemandem die Eingabe weg.</summary>
internal static class HiddenDesktop
{
    private const string Marker = "--auf-desktop";

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string? Reserved, Desktop, Title;
        public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        public short Show, Reserved2;
        public IntPtr Reserved3, StdInput, StdOutput, StdError;
    }

    [StructLayout(LayoutKind.Sequential)] private struct ProcessInformation { public IntPtr Process, Thread; public int ProcessId, ThreadId; }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktopW(string name, IntPtr device, IntPtr mode, uint flags, uint access, IntPtr security);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string? application, StringBuilder command, IntPtr processSecurity, IntPtr threadSecurity, bool inherit,
        uint flags, IntPtr environment, string? directory, ref StartupInfo startup, out ProcessInformation info);
    [DllImport("kernel32.dll")] private static extern IntPtr GetStdHandle(int which);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("kernel32.dll")] private static extern bool GetExitCodeProcess(IntPtr process, out int code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);

    /// <summary>Im ersten Prozess: auf dem unsichtbaren Desktop neu starten und dessen Ergebnis liefern. Im zweiten: null und die übrigen
    /// Argumente (er endet mit, falls der erste beendet wird).</summary>
    public static int? Run(ref string[] args)
    {
        if (args.Length >= 2 && args[0] == Marker)
        {
            var parent = Process.GetProcessById(int.Parse(args[1]));
            new Thread(() => { parent.WaitForExit(); Environment.Exit(3); }) { IsBackground = true }.Start();
            args = args[2..];
            return null;
        }
        var name = "SnitchBoxUiTests-" + Environment.ProcessId;
        var desktop = CreateDesktopW(name, IntPtr.Zero, IntPtr.Zero, 0, 0x10000000 /*GENERIC_ALL*/, IntPtr.Zero);
        if (desktop == IntPtr.Zero)
        {
            Console.WriteLine($"Kein eigener Desktop möglich (Windows-Fehler {Marshal.GetLastWin32Error()})");
            return 2;
        }
        try
        {
            var startup = new StartupInfo
            {
                Size = Marshal.SizeOf<StartupInfo>(), Desktop = name, Flags = 0x100 /*STARTF_USESTDHANDLES*/,
                StdInput = GetStdHandle(-10), StdOutput = GetStdHandle(-11), StdError = GetStdHandle(-12),
            };
            var command = new StringBuilder($"\"{Environment.ProcessPath}\" {Marker} {Environment.ProcessId}");
            foreach (var a in args) command.Append(" \"").Append(a.TrimEnd('\\')).Append('"');
            Console.Out.Flush();
            if (!CreateProcessW(null, command, IntPtr.Zero, IntPtr.Zero, true, 0, IntPtr.Zero, null, ref startup, out var info))
            {
                Console.WriteLine($"Prüfprozess ließ sich nicht starten (Windows-Fehler {Marshal.GetLastWin32Error()})");
                return 2;
            }
            _ = WaitForSingleObject(info.Process, 0xFFFFFFFF);
            GetExitCodeProcess(info.Process, out var code);
            CloseHandle(info.Thread);
            CloseHandle(info.Process);
            return code;
        }
        finally { CloseDesktop(desktop); }
    }
}
