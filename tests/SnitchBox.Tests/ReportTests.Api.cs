// Aufrufe, die in der App stecken (Klickbehandlung) und hier als Kernfunktion geprüft werden.
using SnitchBox.Core;

static partial class ReportTests
{
    /// <summary>„Sichern“ im Regeleditor; null = während der Bearbeitung abgelaufen.</summary>
    private static Rule? SaveFromEditor(Store store, Rule edited, bool isNew, DateTime now) => RuleCleanup.Place(store.Rules, edited, isNew, now)?.Rule;

    /// <summary>Sagt der Editor beim Sichern, dass ab jetzt ein Regelpaket zurücktritt?</summary>
    private static bool SaysPackageYields(Store store, Rule edited, bool isNew) => RuleCleanup.Place(store.Rules, edited, isNew, DateTime.Now)?.PresetYields == true;

    /// <summary>Regeln in einem abonnierten Dokument, die das Abonnement nicht übernimmt.</summary>
    private static int RulesSkipped(Blocklist list) => list.SkippedRules;

    /// <summary>Wie der Filter nach einer Regeländerung: Wird eine bestehende Verbindung erst jetzt verboten (und deshalb getrennt)?</summary>
    private static bool NewlyDenied(RuleSet before, RuleSet after, Connection c, DateTime now) => RuleSet.NewlyDenied(before, after, c, now, out _);

    /// <summary>„Exportieren …“: welche Regeln.</summary>
    private static List<Rule> ChooseExport(List<Rule> selected, List<Rule> all) => LsRules.Choose(selected, all);

    /// <summary>„Importieren …“: Regeln einer Datei übernehmen.</summary>
    private static (int Added, int Known, int Expired, string Profiles) Import(Store store, List<Rule> rules, DateTime now)
    {
        var r = LsRules.Adopt(store, rules, Windows, now);
        return (r.Added, r.Known, r.Expired, string.Join(",", r.Profiles));
    }

    /// <summary>„Verlauf aufheben: nur bis zum Beenden“: was früheren Sitzungen gehört, verwerfen.</summary>
    private static void Forget(FirewallEngine engine) => engine.ForgetEarlierSessions();

    /// <summary>Trefferzähler sichern, wie alle fünf Minuten und beim Beenden.</summary>
    private static void SaveHits(FirewallEngine engine) => engine.SaveStatistics();

    /// <summary>Gescheitertes Speichern nachholen, wie alle zwei Sekunden.</summary>
    private static void Retry(FirewallEngine engine) => engine.SavePending();
}
