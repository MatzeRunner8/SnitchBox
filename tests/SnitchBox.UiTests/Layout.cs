using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Media;

/// <summary>Sucht in einem gezeigten Fenster nach abgeschnittenen Texten, unerreichbaren Bedienelementen, Überlappungen und schlecht lesbaren
/// Farben. Was sich heranrollen lässt, gilt als erreichbar.</summary>
internal static class Layout
{
    /// <param name="Real">Sichtbarer Teil in Fensterkoordinaten, so wie gerade gerollt ist.</param>
    /// <param name="Full">Volle Größe des Elements.</param>
    /// <param name="Reach">Davon höchstens sichtbar, wenn man rollt.</param>
    private sealed record Leaf(FrameworkElement Element, FrameworkElement? Owner, Rect Real, Size Full, Size Reach);

    public static List<string> Problems(FrameworkElement root)
    {
        var leaves = new List<Leaf>();
        Collect(root, root, null, leaves);
        var found = new List<string>();
        foreach (var l in leaves)
        {
            var (w, h) = (l.Full.Width - l.Reach.Width, l.Full.Height - l.Reach.Height);
            if (l.Reach.Width < 2 || l.Reach.Height < 2) found.Add("nicht erreichbar: " + Name(l.Element));
            else if (w > 1.5 || h > 1.5) found.Add($"abgeschnitten ({(w > 1.5 ? $"{w:0} breit" : $"{h:0} hoch")}): {Name(l.Element)}");
            if (l.Element is TextBlock t && Trimmed(t) && !HasTip(t, root)) found.Add("gekürzt ohne Tooltip: " + Name(t));
        }
        foreach (var list in Stage.All<ListView>(root).Where(v => v.IsVisible && v.ActualHeight < 90)) found.Add($"Liste nur {list.ActualHeight:0} hoch: {list.Name}");
        for (var i = 0; i < leaves.Count; i++)
            for (var j = i + 1; j < leaves.Count; j++)
            {
                var (a, b) = (leaves[i], leaves[j]);
                if ((a.Owner ?? a.Element) == (b.Owner ?? b.Element) || a.Real.IsEmpty || b.Real.IsEmpty) continue;
                var both = Rect.Intersect(a.Real, b.Real);
                if (both.IsEmpty || both.Width < 3 || both.Height < 3 || a.Element.IsAncestorOf(b.Element) || b.Element.IsAncestorOf(a.Element)) continue;
                found.Add($"überlappen sich ({both.Width:0}×{both.Height:0}): {Name(a.Element)} / {Name(b.Element)}");
            }
        // Windows 11 legt die Rollleiste über den Inhalt: Darunter darf kein Bedienelement geraten (Spaltenköpfe rollen waagerecht darunter durch).
        foreach (var bar in Stage.All<ScrollBar>(root).Where(b => b.IsVisible && b.ActualWidth > 0 && b.ActualHeight > 0))
        {
            var at = bar.TransformToAncestor(root).TransformBounds(new Rect(bar.RenderSize));
            foreach (var l in leaves.Where(l => l.Element is (ButtonBase and not GridViewColumnHeader) or ComboBox or TextBoxBase && !l.Real.IsEmpty && !l.Element.IsAncestorOf(bar)))
            {
                var both = Rect.Intersect(at, l.Real);
                if (!both.IsEmpty && both.Width >= 3 && both.Height >= 3) found.Add($"unter der Rollleiste ({both.Width:0}×{both.Height:0}): {Name(l.Element)}");
            }
        }
        return found.Distinct().ToList();
    }

    private static void Collect(DependencyObject at, FrameworkElement root, FrameworkElement? owner, List<Leaf> leaves)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(at); i++)
        {
            var visual = VisualTreeHelper.GetChild(at, i);
            if (visual is not UIElement child)
            {
                Collect(visual, root, owner, leaves); // etwa die Hülle im Innern einer Viewbox
                continue;
            }
            if (!child.IsVisible || child is ScrollBar) continue;
            var next = owner;
            if (child is FrameworkElement e && e.IsHitTestVisible)
            {
                var control = e is ButtonBase or ComboBox or TextBoxBase;
                if (control && owner == null) next = e;
                // Innenleben eines Auswahl- oder Eingabefelds: nur seine Texte prüfen, nicht die Teile seiner Vorlage.
                if ((control && owner == null && e is not GridViewColumnHeader { Role: not GridViewColumnHeaderRole.Normal }) || (e is TextBlock t && Readable(t))) leaves.Add(Measure(e, owner, root));
            }
            Collect(child, root, next, leaves);
        }
    }

    /// <summary>Text, nicht nur ein Zeichen aus einer Symbolschrift.</summary>
    private static bool Readable(TextBlock t) => t.Text.Any(c => !char.IsWhiteSpace(c) && c is < '\uE000' or > '\uF8FF');

    private static Leaf Measure(FrameworkElement e, FrameworkElement? owner, FrameworkElement root)
    {
        Rect real = new(e.RenderSize), reach = real, full = real;
        for (Visual v = e; ; )
        {
            if (VisualTreeHelper.GetClip(v) is { } clip) (real, reach) = (Cut(real, clip.Bounds), Cut(reach, clip.Bounds));
            if (v is UIElement { ClipToBounds: true } u) (real, reach) = (Cut(real, new Rect(u.RenderSize)), Cut(reach, new Rect(u.RenderSize)));
            if (v == root || VisualTreeHelper.GetParent(v) is not Visual parent) break;
            var t = v.TransformToAncestor(parent);
            full = t.TransformBounds(full);
            if (!real.IsEmpty) real = t.TransformBounds(real);
            if (!reach.IsEmpty) reach = t.TransformBounds(reach);
            if (parent is ScrollContentPresenter { TemplatedParent: ScrollViewer viewer } p && !reach.IsEmpty)
            {
                if (viewer.ComputedVerticalScrollBarVisibility == Visibility.Visible) reach = Within(reach, p.RenderSize, vertical: true);
                // Die Spaltenköpfe einer Liste rollen mit deren waagerechter Rollleiste mit.
                var across = viewer.TemplatedParent as ScrollViewer ?? viewer;
                if (across.ComputedHorizontalScrollBarVisibility == Visibility.Visible) reach = Within(reach, p.RenderSize, vertical: false);
            }
            v = parent;
        }
        var window = new Rect(root.RenderSize);
        (real, reach) = (Cut(real, window), Cut(reach, window));
        return new Leaf(e, owner, real, full.Size, reach.IsEmpty ? new Size(0, 0) : reach.Size);
    }

    private static Rect Cut(Rect a, Rect b) => a.IsEmpty || b.IsEmpty ? Rect.Empty : Rect.Intersect(a, b);

    /// <summary>In den sichtbaren Bereich gerollt; was größer ist als er, lässt sich stückweise lesen und zählt als erreichbar.</summary>
    private static Rect Within(Rect r, Size view, bool vertical) => vertical
        ? new Rect(r.X, Math.Clamp(r.Y, 0, Math.Max(0, view.Height - r.Height)), r.Width, r.Height)
        : new Rect(Math.Clamp(r.X, 0, Math.Max(0, view.Width - r.Width)), r.Y, r.Width, r.Height);

    private static bool Trimmed(TextBlock t)
    {
        if (t.TextTrimming == TextTrimming.None || t.TextWrapping != TextWrapping.NoWrap) return false;
        var probe = new TextBlock { Text = t.Text, FontFamily = t.FontFamily, FontSize = t.FontSize, FontWeight = t.FontWeight, FontStyle = t.FontStyle, FontStretch = t.FontStretch };
        probe.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
        return probe.DesiredSize.Width > t.ActualWidth + 1;
    }

    private static bool HasTip(DependencyObject e, FrameworkElement root)
    {
        for (var at = e; at != null && at != root; at = VisualTreeHelper.GetParent(at))
            if (at is FrameworkElement { ToolTip: not null }) return true;
        return false;
    }

    private static string Name(FrameworkElement e)
    {
        var text = e is TextBlock t ? t.Text : e is ContentControl { Content: string s } ? s : string.Join(" ", Stage.Texts(e));
        text = text.Replace('\n', ' ');
        return $"{e.GetType().Name}{(e.Name.Length > 0 ? " " + e.Name : "")} „{(text.Length > 70 ? text[..70] + "…" : text)}“";
    }

    /// <summary>Texte, die sich kaum vom Grund abheben, etwa dunkle Schrift im Dunkelmodus (Kontrast unter 2:1; das Orange für „fragt nach“
    /// kommt auf hellem Grund auf gut 2). Verweise müssen auf 3:1 kommen: Ihre Farbe richtet sich sonst nach der Akzentfarbe von Windows, und
    /// die kann fast schwarz sein.</summary>
    public static List<string> Unreadable(FrameworkElement root, bool dark)
    {
        var found = new List<string>();
        foreach (var t in Stage.All<TextBlock>(root))
        {
            var links = LogicalTreeHelper.GetChildren(t).OfType<Hyperlink>().ToList();
            if (!t.IsVisible || !t.IsEnabled || (!Readable(t) && links.Count == 0)) continue;
            var path = new List<UIElement>();
            for (DependencyObject at = t; at != null; at = at == root ? null! : VisualTreeHelper.GetParent(at)) if (at is UIElement u) path.Insert(0, u);
            var back = dark ? Color.FromRgb(0x20, 0x20, 0x20) : Color.FromRgb(0xFA, 0xFA, 0xFA);
            var opacity = 1.0;
            foreach (var u in path)
            {
                opacity *= u.Opacity;
                var brush = u switch { Border b => b.Background, Panel p => p.Background, _ => null } as SolidColorBrush;
                if (brush != null) back = Blend(back, brush.Color, brush.Opacity * opacity);
            }
            Compare(t.Foreground, 2, Name(t));
            foreach (var link in links) Compare(link.Foreground, 3, $"Verweis „{new TextRange(link.ContentStart, link.ContentEnd).Text}“");

            void Compare(Brush brush, double least, string what)
            {
                if (brush is not SolidColorBrush text) return;
                var front = Blend(back, text.Color, text.Opacity * opacity);
                var ratio = Contrast(front, back);
                if (ratio < least) found.Add($"Kontrast {ratio:0.0}: {what} ({front} auf {back})");
            }
        }
        return found.Distinct().ToList();
    }

    private static Color Blend(Color back, Color front, double opacity)
    {
        var a = front.A / 255.0 * opacity;
        byte Mix(byte b, byte f) => (byte)Math.Round(b + (f - b) * a);
        return Color.FromRgb(Mix(back.R, front.R), Mix(back.G, front.G), Mix(back.B, front.B));
    }

    private static double Contrast(Color a, Color b)
    {
        static double Light(Color c)
        {
            static double L(byte v) => v / 255.0 is var x && x <= 0.03928 ? x / 12.92 : Math.Pow((x + 0.055) / 1.055, 2.4);
            return 0.2126 * L(c.R) + 0.7152 * L(c.G) + 0.0722 * L(c.B);
        }
        var (x, y) = (Light(a), Light(b));
        return (Math.Max(x, y) + 0.05) / (Math.Min(x, y) + 0.05);
    }
}
