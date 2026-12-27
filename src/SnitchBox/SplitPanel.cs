using System.Windows;
using System.Windows.Controls;

namespace SnitchBox;

/// <summary>Zwei Gruppen in einer Zeile: die erste links, die zweite rechts. Reicht die Breite nicht (kleiner Bildschirm, lange Texte einer
/// Sprache), rückt die zweite in eine eigene Zeile, statt aus dem Fenster zu ragen.</summary>
public sealed class SplitPanel : Panel
{
    private const double Gap = 12, RowGap = 8;
    private bool _stacked;

    protected override Size MeasureOverride(Size available)
    {
        var (left, right) = (InternalChildren[0], InternalChildren[1]);
        var open = new Size(double.PositiveInfinity, double.PositiveInfinity);
        left.Measure(open);
        right.Measure(open);
        var width = left.DesiredSize.Width + Gap + right.DesiredSize.Width;
        _stacked = width > available.Width;
        if (!_stacked)
        {
            left.Measure(new Size(available.Width - Gap - right.DesiredSize.Width, double.PositiveInfinity)); // die linke füllt den Rest
            return new Size(width, Math.Max(left.DesiredSize.Height, right.DesiredSize.Height));
        }
        var row = new Size(available.Width, double.PositiveInfinity);
        left.Measure(row);
        right.Measure(row);
        return new Size(Math.Max(left.DesiredSize.Width, right.DesiredSize.Width), left.DesiredSize.Height + RowGap + right.DesiredSize.Height);
    }

    protected override Size ArrangeOverride(Size size)
    {
        var (left, right) = (InternalChildren[0], InternalChildren[1]);
        if (_stacked)
        {
            left.Arrange(new Rect(0, 0, size.Width, left.DesiredSize.Height));
            right.Arrange(new Rect(0, left.DesiredSize.Height + RowGap, size.Width, right.DesiredSize.Height));
        }
        else
        {
            left.Arrange(new Rect(0, 0, Math.Max(0, size.Width - Gap - right.DesiredSize.Width), size.Height));
            right.Arrange(new Rect(size.Width - right.DesiredSize.Width, 0, right.DesiredSize.Width, size.Height));
        }
        return size;
    }
}

/// <summary>Der Inhalt bekommt die Breite, die übrig ist, verlangt selbst aber keine (Suchfeld: Sein Text soll das Layout nicht verschieben).</summary>
public sealed class FreeWidth : Decorator
{
    protected override Size MeasureOverride(Size available) => new(0, base.MeasureOverride(available).Height);
}
