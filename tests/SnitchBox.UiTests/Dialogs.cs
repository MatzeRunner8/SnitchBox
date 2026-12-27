using System.Runtime.InteropServices;
using System.Text;

/// <summary>Beantwortet die Meldungsfenster von SnitchBox: Ein eigener Thread wartet auf sie, merkt sich ihren Text und drückt den vorgesehenen
/// Knopf. Ein Fenster, mit dem niemand rechnet, gilt als Fehler.</summary>
internal static class Dialogs
{
    public const int Ok = 1, Cancel = 2, Retry = 4, Yes = 6, No = 7;

    private delegate bool EnumProc(IntPtr hwnd, IntPtr l);
    [DllImport("user32.dll")] private static extern bool EnumThreadWindows(uint thread, EnumProc proc, IntPtr l);
    [DllImport("user32.dll")] private static extern bool EnumChildWindows(IntPtr parent, EnumProc proc, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassNameW(IntPtr hwnd, StringBuilder text, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowTextW(IntPtr hwnd, StringBuilder text, int max);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] private static extern bool PostMessageW(IntPtr hwnd, uint message, IntPtr w, IntPtr l);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();

    private static readonly Queue<Func<string, int>> Expected = new();
    private static readonly HashSet<IntPtr> Done = [];

    /// <summary>Texte der erwarteten Meldungen in ihrer Reihenfolge, und die unerwarteten.</summary>
    public static readonly List<string> Seen = [], Unexpected = [];

    /// <summary>Die nächste Meldung so beantworten; <paramref name="answer"/> bekommt ihren Text und läuft im Wächter-Thread.</summary>
    public static void Expect(Func<string, int> answer)
    {
        lock (Expected) Expected.Enqueue(answer);
    }
    public static void Expect(int button) => Expect(_ => button);

    public static int Open { get { lock (Expected) return Expected.Count; } }

    /// <summary>Vom Thread der Oberfläche aufrufen.</summary>
    public static void Watch()
    {
        var ui = GetCurrentThreadId();
        new Thread(() =>
        {
            while (true)
            {
                var found = new List<IntPtr>();
                EnumThreadWindows(ui, (h, _) => { if (IsWindowVisible(h) && ClassOf(h) == "#32770") found.Add(h); return true; }, IntPtr.Zero);
                Done.IntersectWith(found);
                foreach (var h in found.Where(h => Done.Add(h))) Answer(h);
                Thread.Sleep(20);
            }
        }) { IsBackground = true, Name = "Meldungen" }.Start();
    }

    private static void Answer(IntPtr dialog)
    {
        var text = "";
        EnumChildWindows(dialog, (h, _) =>
        {
            if (ClassOf(h) != "Static") return true;
            var b = new StringBuilder(8000);
            GetWindowTextW(h, b, b.Capacity);
            text += b;
            return true;
        }, IntPtr.Zero);
        Func<string, int>? answer;
        lock (Expected) Expected.TryDequeue(out answer);
        lock (Seen) (answer == null ? Unexpected : Seen).Add(text);
        // Hat ein Fenster nur „OK“, trägt der Knopf die Nummer von „Abbrechen“ (damit schließt es auch mit Esc).
        var buttons = answer == null ? [No, Cancel, Ok] : answer(text) is var id && id == Ok ? new[] { Ok, Cancel } : [id];
        foreach (var button in buttons) PostMessageW(dialog, 0x111 /*WM_COMMAND*/, button, IntPtr.Zero);
    }

    private static string ClassOf(IntPtr hwnd)
    {
        var b = new StringBuilder(64);
        GetClassNameW(hwnd, b, b.Capacity);
        return b.ToString();
    }
}
