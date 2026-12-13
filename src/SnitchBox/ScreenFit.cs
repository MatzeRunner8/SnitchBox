using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using SnitchBox.Core;

namespace SnitchBox;

/// <summary>Arbeitsbereich des Bildschirms eines Fensters und Hilfen, damit Fenster auch bei geringer Auflösung ganz sichtbar bleiben:
/// das Hauptfenster merkt sich seine Lage (GetWindowPlacement/SetWindowPlacement – Windows holt eine Lage auf einem abgesteckten
/// Bildschirm selbst zurück) und passt beim Start in den Arbeitsbereich; Dialoge werden nie höher als der Bildschirm (Inhalt rollt).</summary>
internal static class ScreenFit
{
    [StructLayout(LayoutKind.Sequential)] private struct RectI { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct PointI { public int X, Y; }
    [StructLayout(LayoutKind.Sequential)] private struct MonitorInfo { public int Size; public RectI Monitor, Work; public uint Flags; }
    [StructLayout(LayoutKind.Sequential)]
    private struct WindowPlacement { public int Length, Flags, ShowCmd; public PointI MinPosition, MaxPosition; public RectI NormalPosition; }

    [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);
    [DllImport("user32.dll")] private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hwnd, out RectI rect);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int w, int h, uint flags);
    [DllImport("user32.dll")] private static extern bool GetWindowPlacement(IntPtr hwnd, ref WindowPlacement placement);
    [DllImport("user32.dll")] private static extern bool SetWindowPlacement(IntPtr hwnd, ref WindowPlacement placement);

    private const uint MonitorDefaultToNearest = 2, SwpNoZOrder = 0x0004, SwpNoActivate = 0x0010;
    private const int SwHide = 0, RestoreToMaximized = 0x0002;

    /// <summary>Arbeitsbereich (WPF-Einheiten) des Bildschirms, auf dem das Fenster liegt; ohne Fenstergriff der des Hauptbildschirms.</summary>
    public static Rect WorkArea(Window window)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd != IntPtr.Zero && WorkPixels(hwnd) is { } work)
        {
            var dpi = VisualTreeHelper.GetDpi(window);
            return new Rect(work.Left / dpi.DpiScaleX, work.Top / dpi.DpiScaleY, work.Width / dpi.DpiScaleX, work.Height / dpi.DpiScaleY);
        }
        return SystemParameters.WorkArea;
    }

    private static PixelRect? WorkPixels(IntPtr hwnd)
    {
        var info = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
        var monitor = MonitorFromWindow(hwnd, MonitorDefaultToNearest);
        if (monitor == IntPtr.Zero || !GetMonitorInfo(monitor, ref info)) return null;
        return new PixelRect(info.Work.Left, info.Work.Top, info.Work.Right, info.Work.Bottom);
    }

    /// <summary>Für Dialoge mit Höhe nach Inhalt: nie höher und breiter als der Arbeitsbereich von <paramref name="reference"/> (der
    /// Inhalt rollt dann, die Knöpfe bleiben unten sichtbar).</summary>
    public static void LimitDialog(Window dialog, Window? reference, double margin = 24)
    {
        var work = reference is { IsLoaded: true } ? WorkArea(reference) : SystemParameters.WorkArea;
        dialog.MaxHeight = Math.Max(240, work.Height - 2 * margin);
        if (dialog.Width > work.Width - 2 * margin) dialog.Width = Math.Max(320, work.Width - 2 * margin);
    }

    /// <summary>Beim Öffnen (SourceInitialized) des Hauptfensters: gemerkte Lage wiederherstellen und dann ganz in den Arbeitsbereich
    /// bringen; beim ersten Start höchstens <see cref="WindowFit.FirstStartFraction"/> des Bildschirms. Die Mindestgröße wird auf
    /// kleinen Bildschirmen auf den Arbeitsbereich gesenkt. Gibt zurück, ob das Fenster maximiert war.</summary>
    public static bool Restore(Window window, WindowBounds? saved)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return false;
        var restored = false;
        if (saved is { Right: var r, Left: var l, Bottom: var b, Top: var t } && r - l >= 200 && b - t >= 150)
        {
            var placement = new WindowPlacement { Length = Marshal.SizeOf<WindowPlacement>() };
            if (GetWindowPlacement(hwnd, ref placement))
            {
                // Das Fenster ist noch unsichtbar: nur die Lage setzen, nicht schon jetzt zeigen (WPF zeigt es gleich selbst).
                placement.ShowCmd = SwHide;
                placement.Flags = 0;
                placement.NormalPosition = new RectI { Left = l, Top = t, Right = r, Bottom = b };
                // Zweimal: liegt die Lage auf einem Bildschirm mit anderer Skalierung, rechnet Windows die Größe beim Wechsel um
                // (WM_DPICHANGED); beim zweiten Mal steht das Fenster schon dort, und die gemerkte Pixelgröße bleibt.
                restored = SetWindowPlacement(hwnd, ref placement) && SetWindowPlacement(hwnd, ref placement);
            }
        }
        if (WorkPixels(hwnd) is { } work && GetWindowRect(hwnd, out var rect))
        {
            var dpi = VisualTreeHelper.GetDpi(window);
            var fit = WindowFit.Fit(new PixelRect(rect.Left, rect.Top, rect.Right, rect.Bottom), work, firstStart: !restored);
            // Mindestgröße nie größer als die berechnete Größe – Windows erzwänge sie sonst, und das Fenster ragte über den Rand.
            window.MinWidth = Math.Min(window.MinWidth, Math.Floor(fit.Width / dpi.DpiScaleX));
            window.MinHeight = Math.Min(window.MinHeight, Math.Floor(fit.Height / dpi.DpiScaleY));
            if (fit != new PixelRect(rect.Left, rect.Top, rect.Right, rect.Bottom))
                SetWindowPos(hwnd, IntPtr.Zero, fit.Left, fit.Top, fit.Width, fit.Height, SwpNoZOrder | SwpNoActivate);
        }
        return restored && saved!.Maximized;
    }

    /// <summary>Beim Schließen: normale Lage (auch wenn gerade maximiert oder minimiert) und „maximiert“ merken.</summary>
    public static WindowBounds? Capture(Window window)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        var placement = new WindowPlacement { Length = Marshal.SizeOf<WindowPlacement>() };
        if (hwnd == IntPtr.Zero || !GetWindowPlacement(hwnd, ref placement)) return null;
        var n = placement.NormalPosition;
        return new WindowBounds
        {
            Left = n.Left, Top = n.Top, Right = n.Right, Bottom = n.Bottom,
            Maximized = window.WindowState == WindowState.Maximized
                        || (window.WindowState == WindowState.Minimized && (placement.Flags & RestoreToMaximized) != 0),
        };
    }
}
