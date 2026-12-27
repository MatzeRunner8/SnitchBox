namespace SnitchBox.Core;

/// <summary>Ergebnis von <see cref="RuleCleanup.Plan"/>: die aufgeräumte Regelliste (Kopien, Kennungen bleiben) und was sich ändert.</summary>
public sealed record CleanupPlan(List<Rule> Rules, int Before, int Generalized, int Vanished, int Redundant, int MergedFrom, int MergedInto)
{
    public bool Empty => Generalized + Vanished + Redundant + MergedFrom == 0;
}

/// <summary>Ergebnis von <see cref="RuleCleanup.Place"/>: die stehende Regel und ob ab jetzt (vorher nicht) eine Regel eines Pakets hinter sie
/// zurücktritt.</summary>
public sealed record PlacedRule(Rule Rule, bool PresetYields);

/// <summary>Hält die Regelliste klein, ohne eine Entscheidung zu ändern: Regeln gleicher Art (nur andere Gegenstellen) werden
/// zu einer zusammengefasst, und Regeln entfallen, die eine umfassendere Regel überflüssig macht.</summary>
public static class RuleCleanup
{
    private static string Norm(string t) => t.Trim().TrimEnd('.').ToLowerInvariant();

    private static bool SameLifetime(Rule a, Rule b) =>
        a.Lifetime == b.Lifetime && a.Expires == b.Expires && a.BootId == b.BootId && a.QuitPid == b.QuitPid;

    private static bool SamePorts(string a, string b) =>
        PortSet.TryParse(a, out var pa) && PortSet.TryParse(b, out var pb) ? pa.SameAs(pb) : a.Trim() == b.Trim();

    /// <summary>Lassen sich zwei Regeln zu einer mit beiden Gegenstellen-Listen zusammenfassen? Nur wenn sie sich allein
    /// in den Hosts, Domains bzw. Adressen unterscheiden – dann entscheidet die gemeinsame Regel genau wie die beiden, auch bei Adressen mit
    /// mehreren Namen (siehe RuleSet.Suspended). Regeln eines Pakets nie: Sie verschwinden mit dem Paket.</summary>
    public static bool Mergeable(Rule a, Rule b) =>
        a.Enabled && b.Enabled && !a.Factory && !b.Factory && a.Preset == null && b.Preset == null && a.Action == b.Action && a.Direction == b.Direction
        && a.Remote == b.Remote && a.Remote is RemoteKind.Hosts or RemoteKind.Domains or RemoteKind.Addresses && a.YieldsTo == null && b.YieldsTo == null
        && a.Process.Equals(b.Process, StringComparison.OrdinalIgnoreCase) && a.Service.Equals(b.Service, StringComparison.OrdinalIgnoreCase)
        && a.Protocol == b.Protocol && a.Profile == b.Profile
        && a.HighPriority == b.HighPriority && SamePorts(a.Ports, b.Ports) && SameLifetime(a, b)
        && (a.Notes == b.Notes || a.Notes.Length == 0 || b.Notes.Length == 0);

    /// <summary>Kopie von <paramref name="a"/> (gleiche Kennung) mit den Gegenstellen beider Regeln.</summary>
    public static Rule Merge(Rule a, Rule b)
    {
        var r = a.Clone();
        var seen = r.Targets.Select(Norm).ToHashSet();
        foreach (var t in b.Targets)
            if (seen.Add(Norm(t))) r.Targets.Add(a.Remote == RemoteKind.Addresses ? t.Trim() : Norm(t));
        if (r.Notes.Length == 0) r.Notes = b.Notes;
        if (b.Created < r.Created) r.Created = b.Created;
        return r;
    }

    private static bool ProcessCovers(string wide, string narrow)
    {
        if (wide.Equals(narrow, StringComparison.OrdinalIgnoreCase)) return true;
        if (wide.Length == 0 || narrow.Length == 0 || (narrow.Contains('*') && !WindowsComponents.IsComponent(wide))) return false;
        if (WindowsComponents.IsComponent(wide)) return WindowsComponents.Of(narrow) == wide;
        if (WindowsComponents.IsComponent(narrow)) return false;
        var nameOnly = wide.IndexOfAny(['\\', '/']) < 0;
        if (nameOnly && wide.Equals(Rule.KernelProcess, StringComparison.OrdinalIgnoreCase)) return false;
        var subject = nameOnly ? Rule.NameOf(narrow) : narrow;
        return RuleSet.ProcessGlob(wide) is { } glob ? glob.IsMatch(subject) : nameOnly && subject.Equals(wide, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Könnte eine Regel mit <paramref name="o"/> als Prozess für dasselbe Programm gelten wie <paramref name="n"/>? Großzügig
    /// geschätzt über den Dateinamen: verschiedene Dateinamen schließen sich aus, ein Muster im Dateinamen nur, wenn es nicht passt.</summary>
    private static bool ProcessMayOverlap(Rule o, Rule n)
    {
        if (o.AnyProcess || n.AnyProcess || WindowsComponents.IsComponent(o.Process) || WindowsComponents.IsComponent(n.Process)) return true;
        string a = Rule.NameOf(o.Process), b = Rule.NameOf(n.Process);
        if (a.Contains('*') && b.Contains('*')) return true;
        if (a.Contains('*')) return RuleSet.ProcessGlob(a)!.IsMatch(b);
        if (b.Contains('*')) return RuleSet.ProcessGlob(b)!.IsMatch(a);
        return a.Equals(b, StringComparison.OrdinalIgnoreCase);
    }

    private static bool RemoteCovers(Rule w, Rule n)
    {
        if (w.Remote == RemoteKind.Any) return true;
        if (w.Remote != n.Remote)
            return w.Remote == RemoteKind.Domains && n.Remote == RemoteKind.Hosts && n.Targets.Count > 0
                   && n.Targets.All(h => !IpKey.TryParse(Norm(h), out _) && w.Targets.Any(d => RuleSet.DomainMatches(Norm(h), Norm(d))));
        return w.Remote switch
        {
            RemoteKind.LocalNet or RemoteKind.DnsServers => true,
            RemoteKind.Domains => n.Targets.All(t => w.Targets.Any(d => RuleSet.DomainMatches(Norm(t), Norm(d)))),
            _ => n.Targets.All(t => w.Targets.Any(x => Norm(x) == Norm(t))),
        };
    }

    /// <summary>Unterscheidet sich <paramref name="w"/> höchstens durch weitere Gegenstellen von <paramref name="n"/>? Dann greift sie überall, wo n greift.</summary>
    private static bool Includes(Rule w, Rule n)
    {
        var like = n.Clone();
        like.Targets = w.Targets;
        return like.SameScope(w) && n.Targets.All(t => w.Targets.Any(x => Norm(x) == Norm(t)));
    }

    /// <summary>Können beide für dieselbe Verbindung gelten? „Nein“ nur, wenn sie sich sicher ausschließen; bei Adressbereichen im Zweifel „ja“.</summary>
    internal static bool MayOverlap(Rule a, Rule b)
    {
        static bool Differ(string? x, string? y) => !string.IsNullOrEmpty(x) && !string.IsNullOrEmpty(y) && !x.Equals(y, StringComparison.OrdinalIgnoreCase);
        if (a.Direction != b.Direction || !ProcessMayOverlap(a, b) || Differ(a.Service, b.Service) || Differ(a.Profile, b.Profile)) return false;
        if (a.Protocol != b.Protocol && a.Protocol != Proto.Any && b.Protocol != Proto.Any) return false;
        if (PortSet.TryParse(a.Ports, out var ap) && PortSet.TryParse(b.Ports, out var bp) && !ap.Overlaps(bp)) return false;
        if (a.Remote is not (RemoteKind.Hosts or RemoteKind.Domains) || b.Remote is not (RemoteKind.Hosts or RemoteKind.Domains)) return true;
        HashSet<string> x = a.Targets.Select(Norm).ToHashSet(), y = b.Targets.Select(Norm).ToHashSet();
        return x.Any(n => Among(n, y, b.Remote)) || y.Any(n => Among(n, x, a.Remote));

        // Steht der Name in der Liste, bei Domains auch unter einer davon?
        static bool Among(string name, HashSet<string> list, RemoteKind kind)
        {
            while (!list.Contains(name))
            {
                var dot = kind == RemoteKind.Domains ? name.IndexOf('.') : -1;
                if (dot < 0) return false;
                name = name[(dot + 1)..];
            }
            return true;
        }
    }

    /// <summary>Gilt <paramref name="w"/> mindestens so lange wie <paramref name="n"/>?</summary>
    internal static bool Outlives(Rule w, Rule n) => w.Lifetime switch
    {
        LifetimeKind.Forever => true,
        LifetimeKind.Timed => n.Lifetime == LifetimeKind.Timed && n.Expires <= w.Expires,
        LifetimeKind.UntilRestart => n.Lifetime == LifetimeKind.UntilRestart && n.BootId == w.BootId,
        _ => n.Lifetime == LifetimeKind.UntilQuit && n.QuitPid == w.QuitPid,
    };

    /// <summary>Nimmt die Regel Verbindungen von Blocklisten aus (wie in <see cref="RuleSet.Evaluate"/>)? 2 = immer, 1 = sobald die DNS-Server
    /// ermittelt sind, 0 = nie.</summary>
    private static int Exempts(Rule r) =>
        r.Action != RuleAction.Allow ? 0
        : r.HighPriority || r.Remote is RemoteKind.Addresses or RemoteKind.Domains or RemoteKind.Hosts ? 2
        : r.Remote == RemoteKind.DnsServers ? 1 : 0;

    /// <summary>Macht <paramref name="w"/> die Regel <paramref name="n"/> überflüssig? Das gilt, wenn w dieselbe Aktion hat, mindestens
    /// dieselben Verbindungen erfasst, mindestens so lange gilt und nach dem Entfernen von n keine Regel mit der Gegen-Aktion an ihre
    /// Stelle treten kann (keine liegt in der Rangfolge zwischen w und n). Dann entscheidet SnitchBox ohne n genau wie mit ihr.</summary>
    public static bool MakesRedundant(Rule w, Rule n, IReadOnlyList<Rule> all)
    {
        // Regeln eines Pakets („Windows-Telemetrie sperren“) bleiben vollständig – sonst schiene der Schalter ohne Grund halb aus. Sie machen
        // auch keine eigene überflüssig: Mit dem Ausschalten des Pakets wären sonst beide weg.
        if (ReferenceEquals(w, n) || w.Id == n.Id || !w.Enabled || !n.Enabled || w.Factory || n.Factory || w.Preset != null || n.Preset != null) return false;
        if (w.Action != n.Action || w.Direction != n.Direction || (w.Profile != null && w.Profile != n.Profile)) return false;
        if (w.Protocol != Proto.Any && w.Protocol != n.Protocol) return false;
        // Eine Regel für einen Dienst erfasst nur dessen Verbindungen; eine ohne Dienst erfasst auch die jedes Dienstes.
        if (w.Service.Length > 0 && !w.Service.Equals(n.Service, StringComparison.OrdinalIgnoreCase)) return false;
        if (!PortSet.TryParse(w.Ports, out var wp) || !PortSet.TryParse(n.Ports, out var np) || (!wp.Any && !wp.SameAs(np))) return false;
        if (!ProcessCovers(w.Process, n.Process) || !RemoteCovers(w, n) || !Outlives(w, n)) return false;
        if (Exempts(n) > Exempts(w)) return false; // n hielte eine Blockliste fern, w nicht
        // Adressen mit mehreren Namen (RuleSet.Suspended): Eine Erlauben-Regel mit Namen setzt Namens-Verbote bis zu ihrem Rang aus, ein
        // Namens-Verbot wird von Erlauben-Regeln ab seinem Rang ausgesetzt. Ohne n muss w das ebenso leisten bzw. darf nicht leichter aussetzen.
        // Ob ein Name wirklich frei ist, entscheidet dort die Rangfolge; dass zwischen w und n nichts liegt, prüft der Rest hier.
        if (RuleSet.NamesRemote(n) && (n.Action == RuleAction.Allow || RuleSet.NamesRemote(w))
            && !(RuleSet.NamesRemote(w) && RuleSet.OwnerRank(w) >= RuleSet.OwnerRank(n))) return false;
        // Eine Ausnahme bleibt (ohne sie gälte wieder das Paket oder die eigene dauerhafte Regel); was hinter sie zurücktritt, ersetzt keine andere.
        if (w.YieldsTo != null || all.Any(o => o.YieldsTo?.Contains(n.Id) == true)) return false;
        int sw = RuleSet.Score(w, wp), sn = RuleSet.Score(n, np);
        if (sw > sn) return true; // w schlägt n ohnehin überall, wo n gilt
        foreach (var o in all)
        {
            if (!o.Enabled || o.Action == n.Action || o.Direction != n.Direction || !ProcessMayOverlap(o, n)) continue;
            if (!PortSet.TryParse(o.Ports, out var op)) continue;
            var so = RuleSet.Score(o, op);
            if (so > sw && so < sn) return false;
        }
        return true;
    }

    /// <summary>Tritt eine Regel hinter <paramref name="own"/> zurück, die mehr erfasst als diese? Dann darf own keine weiteren Gegenstellen
    /// aufnehmen: Jene träte sonst auch dort zurück.</summary>
    private static bool ExceptsPart(Rule own, List<Rule> rules) => rules.Exists(p => p.YieldsTo?.Contains(own.Id) == true && !Includes(own, p));

    /// <summary>Was hinter <paramref name="from"/> zurücktrat, tritt hinter <paramref name="to"/> zurück.</summary>
    private static void Repoint(List<Rule> rules, Guid from, Guid to)
    {
        for (var i = 0; i < rules.Count; i++)
        {
            if (rules[i].YieldsTo is not { } own || !own.Contains(from)) continue;
            rules[i] = rules[i].Clone(); // Kopie statt Änderung: die alte Regel steckt noch im bisherigen Regelstand
            rules[i].YieldsTo = own.Where(id => id != from).Append(to).Distinct().ToList();
        }
    }

    /// <summary>Nimmt eine neue Regel auf: passt sie zu einer bestehenden gleicher Art (nur andere Gegenstellen), kommen ihre
    /// Gegenstellen dorthin; danach entfallen eigene Regeln, die die stehende Regel überflüssig macht. Liefert die stehende Regel.</summary>
    public static Rule Absorb(List<Rule> rules, Rule added)
    {
        Rule standing;
        var host = rules.FindIndex(r => r.Id != added.Id && Mergeable(r, added) && !ExceptsPart(r, rules));
        if (host >= 0 && !ExceptsPart(added, rules))
        {
            standing = Merge(rules[host], added);
            rules[host] = standing; // Kopie statt Änderung: die alte Regel steckt noch im bisherigen Regelstand
            rules.RemoveAll(r => r.Id == added.Id);
            Repoint(rules, added.Id, standing.Id);
        }
        else
        {
            if (!rules.Any(r => r.Id == added.Id)) rules.Add(added);
            standing = added;
        }
        var snapshot = rules.ToList();
        rules.RemoveAll(n => MakesRedundant(standing, n, snapshot));
        return standing;
    }

    /// <summary>„Sichern“ im Regeleditor: neue oder geänderte Regel eintragen. Eine andere eigene Regel für genau dieselben Verbindungen ist
    /// ein Doppel oder ein Widerspruch: Bei Gleichstand gewinnt „Verbieten“, ein „Erlauben“ für eine schon verbotene Verbindung bliebe also
    /// wirkungslos. Die neue ersetzt sie. Nur zurücktreten, solange die neue gilt (<see cref="Rule.YieldsTo"/>), müssen Regeln mit der
    /// Gegen-Aktion, die danach noch gebraucht werden: eine eigene, die länger gilt – nach „zehn Minuten erlauben“ ist wieder verboten –, und die
    /// eines Pakets. Diese gehören dem Paket: Sie verdrängen keine eigene und werden weder gelöscht noch abgeschaltet. Mit geänderter Wirkung
    /// wird eine Paketregel zur eigenen und bleibt auch nach dem Ausschalten des Pakets. Eine abgeschaltete Regel verdrängt keine andere.
    /// Eine Ausnahme bleibt eine, auch wenn sie enger oder weiter gefasst wird: Wo sie greift, gilt sie, sonst die ältere Regel.
    /// null: Die Regel ist während der Bearbeitung abgelaufen und weggeräumt (nicht mit der alten Frist neu anlegen).</summary>
    public static PlacedRule? Place(List<Rule> rules, Rule edited, bool isNew, DateTime now)
    {
        bool StepsBack(Rule r, bool enabledOnly = false) => r.YieldsTo is { } to && rules.Exists(o => (o.Enabled || !enabledOnly) && to.Contains(o.Id));
        var already = rules.Where(r => StepsBack(r, enabledOnly: true)).Select(r => r.Id).ToHashSet();
        var at = rules.FindIndex(r => r.Id == edited.Id);
        edited.YieldsTo = null; // die jüngste Entscheidung
        if (at >= 0)
        {
            var old = rules[at];
            rules[at] = edited;
            if (!SameEffect(old, edited)) edited.Preset = null;
            else if (StepsBack(old))
            {
                // Nur eine andere Notiz: Sie tritt weiter zurück.
                edited.YieldsTo = old.YieldsTo;
                return new PlacedRule(edited, false);
            }
        }
        else if (!isNew && (edited.Lifetime == LifetimeKind.UntilQuit || (edited.Lifetime == LifetimeKind.Timed && edited.Expires <= now))) return null;
        else rules.Add(edited);
        if (edited.Preset != null) return new PlacedRule(edited, false);

        var same = rules.Where(r => r.Id != edited.Id && !r.Factory && r.SameScope(edited)).ToList();
        var replaced = new HashSet<Guid>();
        void Replace(Predicate<Rule> obsolete)
        {
            if (!edited.Enabled) return;
            foreach (var r in same.Where(r => r.Preset == null && obsolete(r)).ToList())
            {
                replaced.Add(r.Id);
                same.Remove(r);
            }
            rules.RemoveAll(r => replaced.Contains(r.Id));
        }
        var needed = same.Where(r => StepsBack(r, enabledOnly: true)).ToHashSet();
        Replace(r => Outlives(edited, r));
        // Ein Doppel, das länger gälte: Die neue Dauer zählt. Trat es bisher hinter eine Ausnahme zurück, wird es danach noch gebraucht.
        Replace(r => r.Action == edited.Action && !needed.Contains(r));
        // Hinter ihr stehen jetzt die übrigen für genau dieselben Verbindungen und was schon hinter ihr oder einer ersetzten stand, solange beide noch
        // für dieselbe Verbindung gelten können.
        var present = rules.Select(r => r.Id).ToHashSet();
        var yields = false;
        for (var i = 0; i < rules.Count; i++)
        {
            var p = rules[i];
            var was = p.YieldsTo ?? [];
            var to = was.Where(id => id != edited.Id && present.Contains(id)).ToList();
            if (p.Action != edited.Action && (same.Contains(p) || (was.Any(id => id == edited.Id || replaced.Contains(id)) && MayOverlap(edited, p))))
            {
                to.Add(edited.Id);
                yields |= p.Preset != null && p.Enabled && edited.Enabled && !already.Contains(p.Id);
            }
            if (to.Count == was.Count && to.All(was.Contains)) continue;
            rules[i] = p.Clone(); // Kopie statt Änderung: die alte Regel steckt noch im bisherigen Regelstand
            rules[i].YieldsTo = to.Count > 0 ? to : null;
        }
        // Neue Regel: in eine gleichartige einfügen (nur andere Gegenstelle). Danach entfallen Regeln, die sie überflüssig macht.
        if (isNew) return new PlacedRule(Absorb(rules, edited), yields);
        var all = rules.ToList();
        rules.RemoveAll(n => MakesRedundant(edited, n, all));
        return new PlacedRule(edited, yields);
    }

    /// <summary>Die Regeln so geordnet, dass jede nach denen kommt, hinter die sie zurücktritt (<see cref="Rule.YieldsTo"/>); sonst bleibt die
    /// Reihenfolge. <paramref name="circular"/>: am Ende die, bei denen das nicht geht. Sie treten reihum voreinander zurück oder hinter solche.</summary>
    internal static List<Rule> ByPrecedence(List<Rule> rules, out List<Rule> circular)
    {
        circular = [];
        if (!rules.Exists(r => r.YieldsTo != null)) return rules;
        var present = rules.Select(r => r.Id).ToHashSet();
        var ahead = rules.Select(r => (r.YieldsTo ?? []).Where(present.Contains).ToHashSet()).ToList(); // was vor ihr noch fehlt
        var behind = Enumerable.Range(0, rules.Count).SelectMany(i => ahead[i].Select(id => (Id: id, Index: i))).ToLookup(x => x.Id, x => x.Index);
        var order = Enumerable.Range(0, rules.Count).Where(i => ahead[i].Count == 0).ToList();
        for (var next = 0; next < order.Count; next++)
        {
            var id = rules[order[next]].Id;
            order.AddRange(behind[id].Where(i => ahead[i].Remove(id) && ahead[i].Count == 0));
        }
        circular = rules.Where((_, i) => ahead[i].Count > 0).ToList();
        return [.. order.Select(i => rules[i]), .. circular];
    }

    /// <summary>Welche von Regeln gälte, die reihum voreinander zurücktreten, wäre Zufall. SnitchBox legt das nie so an; steht es in einer Datei,
    /// gilt jede dieser Regeln wieder für sich.</summary>
    internal static void Untangle(List<Rule> rules)
    {
        ByPrecedence(rules, out var circular);
        for (var i = 0; i < rules.Count && circular.Count > 0; i++)
        {
            if (!circular.Contains(rules[i])) continue;
            rules[i] = rules[i].Clone(); // Kopie statt Änderung: die alte Regel steckt noch im bisherigen Regelstand
            rules[i].YieldsTo = null;
        }
    }

    /// <summary>Dieselbe Wirkung (alles außer Notizen)?</summary>
    internal static bool SameEffect(Rule a, Rule b) =>
        a.Action == b.Action && a.Enabled == b.Enabled && a.HighPriority == b.HighPriority && SameLifetime(a, b) && a.SameScope(b);

    /// <summary>Plan zum Aufräumen der ganzen Liste: Programme in Temp-Ordnern verallgemeinern (<see cref="AlertRules.ProcessPattern"/>),
    /// Regeln für nicht mehr vorhandene Programme (<paramref name="vanished"/>, volle Pfade) entfernen, überflüssige Regeln entfernen,
    /// gleichartige zusammenfassen. Werksregeln bleiben unberührt.</summary>
    public static CleanupPlan Plan(IReadOnlyList<Rule> rules, ISet<string> vanished)
    {
        var list = rules.Select(r => r.Clone()).ToList();
        var generalized = 0;
        foreach (var r in list)
        {
            if (r.Factory || r.Preset != null) continue;
            var p = AlertRules.ProcessPattern(r.Process);
            if (p != r.Process) { r.Process = p; generalized++; }
        }
        // Paketregeln bleiben, auch wenn es ihr Programm (noch) nicht gibt: wsqmcons.exe etwa fehlt in manchen Windows-Fassungen.
        var gone = list.RemoveAll(r => !r.Factory && r.Preset == null && r.Process.Length > 0 && vanished.Contains(r.Process));
        // Wer hinter Regeln zurücktrat, die es nicht mehr gibt, gilt wieder wie jede andere.
        var present = list.Select(r => r.Id).ToHashSet();
        foreach (var r in list)
            if (r.YieldsTo is { } to && !to.All(present.Contains)) r.YieldsTo = to.Where(present.Contains).ToList() is { Count: > 0 } left ? left : null;
        var redundant = 0;
        for (var i = 0; i < list.Count; i++)
        {
            var n = list[i];
            if (!list.Any(w => !ReferenceEquals(w, n) && MakesRedundant(w, n, list))) continue;
            list.RemoveAt(i--);
            redundant++;
        }
        int mergedFrom = 0, mergedInto = 0;
        for (var i = 0; i < list.Count; i++)
        {
            var a = list[i];
            var joined = 0;
            for (var j = i + 1; j < list.Count; j++)
            {
                var b = list[j];
                if (!Mergeable(a, b) || ExceptsPart(a, list) || ExceptsPart(b, list)) continue;
                a = Merge(a, b);
                list.RemoveAt(j--);
                Repoint(list, b.Id, a.Id); // was hinter ihr stand, steht jetzt hinter der gemeinsamen
                joined++;
            }
            if (joined == 0) continue;
            list[i] = a;
            mergedFrom += joined + 1;
            mergedInto++;
        }
        return new CleanupPlan(list, rules.Count, generalized, gone, redundant, mergedFrom, mergedInto);
    }
}
