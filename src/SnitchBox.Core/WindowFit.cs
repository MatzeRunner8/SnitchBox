namespace SnitchBox.Core;

/// <summary>Ganzzahliges Rechteck in Bildschirmpunkten (links, oben, rechts, unten).</summary>
public readonly record struct PixelRect(int Left, int Top, int Right, int Bottom)
{
    public int Width => Right - Left;
    public int Height => Bottom - Top;
}

/// <summary>Bringt ein Fenster ganz in den Arbeitsbereich seines Bildschirms – auch bei geringer Auflösung oder hoher Skalierung, wo die
/// Standardgröße des Hauptfensters (1280 × 780) größer wäre als der Bildschirm und die Knöpfe unten nicht mehr erreichbar wären.</summary>
public static class WindowFit
{
    /// <summary>Beim ersten Start höchstens dieser Anteil des Arbeitsbereichs (etwas Rand bleibt frei).</summary>
    public const double FirstStartFraction = 0.92;

    /// <param name="window">Aktuelles Fenster (bei gemerkter Lage deren Rechteck, sonst die Standardgröße).</param>
    /// <param name="work">Arbeitsbereich des Bildschirms (ohne Taskleiste).</param>
    /// <param name="firstStart">Noch keine gemerkte Lage: Größe auf <see cref="FirstStartFraction"/> begrenzen und mittig setzen.</param>
    public static PixelRect Fit(PixelRect window, PixelRect work, bool firstStart)
    {
        if (work.Width <= 0 || work.Height <= 0) return window;
        var maxW = firstStart ? (int)(work.Width * FirstStartFraction) : work.Width;
        var maxH = firstStart ? (int)(work.Height * FirstStartFraction) : work.Height;
        var w = Math.Clamp(window.Width, 1, Math.Max(1, maxW));
        var h = Math.Clamp(window.Height, 1, Math.Max(1, maxH));
        int x, y;
        if (firstStart)
        {
            x = work.Left + (work.Width - w) / 2;
            y = work.Top + (work.Height - h) / 2;
        }
        else
        {
            x = Math.Clamp(window.Left, work.Left, work.Right - w);
            y = Math.Clamp(window.Top, work.Top, work.Bottom - h);
        }
        return new PixelRect(x, y, x + w, y + h);
    }
}
