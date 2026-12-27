namespace SnitchBox.Core;

/// <summary>Lädt abonnierte Blocklisten (.lsrules oder Textlisten) und trägt sie in den Bestand ein.</summary>
public static class BlocklistUpdater
{
    /// <summary>Gilt nur, bis die Kopfzeilen da sind; das Lesen des Inhalts begrenzt <see cref="Deadline"/>.</summary>
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(90) };

    /// <summary>Größte Liste in Bytes – gezählt beim Lesen, denn nicht jeder Server nennt die Länge vorher.</summary>
    internal static int MaxBytes { get; set; } = 60_000_000;
    /// <summary>Frist für das ganze Herunterladen; sonst wartete eine hängende Verbindung ewig.</summary>
    internal static TimeSpan Deadline { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Lädt eine Blockliste. Dokumente ohne Einträge sind ein Fehler, auch reine Regelgruppen (.lsrules mit „rules“): Als Blockliste
    /// wären sie leer und ersetzten bei einer Aktualisierung die bisherigen Einträge durch nichts.</summary>
    public static async Task<LsRules.Document> DownloadAsync(string url, CancellationToken ct = default)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http"))
            throw new FormatException(Loc.T("Keine gültige Web-Adresse.", "Not a valid web address."));
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(Deadline);
        string text;
        try
        {
            using var resp = await GetAsync(uri, deadline.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                throw new HttpRequestException(resp.StatusCode == System.Net.HttpStatusCode.NotFound
                    ? Loc.T("Unter dieser Adresse gibt es keine Liste (Fehler 404).", "There is no list at this address (error 404).")
                    : Loc.F("Der Server antwortet mit Fehler {0}.", "The server answered with error {0}.", (int)resp.StatusCode));
            if (resp.Content.Headers.ContentLength > MaxBytes) throw TooLarge();
            await using var content = await resp.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
            using var bytes = await LimitedStream.ReadAsync(content, MaxBytes, deadline.Token).ConfigureAwait(false) ?? throw TooLarge();
            using var reader = new StreamReader(bytes, EncodingOf(resp.Content));
            text = reader.ReadToEnd();
        }
        catch (OperationCanceledException e) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException(Loc.T("Zeitüberschreitung beim Herunterladen der Liste.", "The download of the list timed out."), e);
        }
        var doc = LsRules.Parse(text);
        if (doc.Count > 0) return doc;
        throw new InvalidDataException(doc.Rules.Count > 0
            ? Loc.T("Unter dieser Adresse stehen nur Regeln, keine Blocklisten-Einträge. Regeln übernimmst du in der Regelliste über „Importieren …“.",
                    "This address contains only rules, no blocklist entries. To use the rules, import them in the rule list via “Import…”.")
            : Loc.T("Die Datei enthält keine Einträge.", "The file contains no entries."));
    }

    private static InvalidDataException TooLarge() => new(Loc.T("Die Liste ist zu groß.", "The list is too large."));

    /// <summary>Zeichensatz laut Server; unbekannt oder nicht genannt: UTF-8 (eine BOM hat Vorrang).</summary>
    private static System.Text.Encoding EncodingOf(HttpContent content)
    {
        try
        {
            return content.Headers.ContentType?.CharSet is { Length: > 0 } name ? System.Text.Encoding.GetEncoding(name.Trim('"', '\'')) : System.Text.Encoding.UTF8;
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException) { return System.Text.Encoding.UTF8; }
    }

    /// <summary>Holt die Adresse; scheitert schon der Verbindungsaufbau, folgt nach kurzer Pause ein zweiter Versuch.</summary>
    private static async Task<HttpResponseMessage> GetAsync(Uri uri, CancellationToken ct)
    {
        try { return await Http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false); }
        catch (HttpRequestException e)
        {
            Log.Write($"Blockliste {uri}: erster Versuch gescheitert: {Describe(e)}");
            await Task.Delay(1500, ct).ConfigureAwait(false);
            return await Http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        }
    }

    /// <summary>Fehlertext samt der inneren Ursachen (bei TLS-Fehlern steht der eigentliche Grund erst dort).</summary>
    public static string Describe(Exception e)
    {
        var text = e.Message;
        if (e is TimeoutException) return text;
        for (var inner = e.InnerException; inner != null; inner = inner.InnerException) text += " → " + inner.Message;
        return text;
    }

    /// <summary>Aktualisiert eine Liste; null = gelungen, sonst der Fehlertext. Jeder Fehler, auch beim Speichern, lässt die alte Fassung in
    /// Speicher und Datei bestehen: Erst wenn die neue Datei an ihrem Platz ist, gelten die neuen Einträge. Je Liste läuft nur eine
    /// Aktualisierung – sonst könnten Datei und Speicher zu verschiedenen Fassungen gehören.</summary>
    public static async Task<string?> UpdateAsync(FirewallEngine engine, Blocklist list)
    {
        await list.Updating.WaitAsync().ConfigureAwait(false);
        try
        {
            var doc = await DownloadAsync(list.Url).ConfigureAwait(false);
            if (doc.Rules.Count > 0) Log.Write($"Blockliste {list.Url}: {doc.Rules.Count} Regeln nicht übernommen (ein Abonnement nimmt nur die Einträge)");
            // Die Datei entsteht außerhalb der Sperre der Engine (große Listen bremsen sonst den Netzverkehr).
            engine.Store.SaveBlocklist(list, doc.Denied, doc.DeniedHosts);
            var subscribed = false;
            engine.Mutate(s =>
            {
                if (!s.Blocklists.Contains(list)) return; // inzwischen entfernt
                subscribed = true;
                list.Take(doc);
                list.SkippedRules = doc.Rules.Count;
                list.UpdateError = null; // schon hier: Gleich danach erfährt die Oberfläche vom neuen Stand
                if (list.Name.Length == 0) list.Name = doc.Name.Length > 0 ? doc.Name : new Uri(list.Url).Host;
            });
            if (!subscribed) engine.Store.DeleteBlocklistFile(list);
            return null;
        }
        catch (Exception e)
        {
            Log.Write($"Blockliste {list.Url}: {Describe(e)}");
            return list.UpdateError = Describe(e);
        }
        finally { list.Updating.Release(); }
    }
}
