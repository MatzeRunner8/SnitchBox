using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace SnitchBox.Core;

/// <summary>Dateien aus Store-Paketen (C:\Program Files\WindowsApps) tragen keine eigene Signatur – signiert ist das Paket, und Windows
/// prüft es beim Installieren; danach kann den Ordner nur Windows selbst beschreiben. Damit das Warnfenster solche Programme (etwa die
/// Widgets von Microsoft) nicht als „nicht signiert“ zeigt, nennt <see cref="SignerOf"/> den Herausgeber des Pakets – aber nur, wenn die
/// Herausgeber-Kennung im Ordnernamen (z. B. „8wekyb3d8bbwe“) zum Herausgeber im Paketmanifest passt.</summary>
public static class StorePackage
{
    private const string Alphabet = "0123456789abcdefghjkmnpqrstvwxyz";

    /// <summary>Herausgeber-Kennung, wie Windows sie bildet: SHA-256 über den Herausgeber (UTF-16), die ersten 64 Bit plus ein Null-Bit
    /// in 13 Zeichen zu je 5 Bit (Crockford-Base32 in Kleinbuchstaben).</summary>
    public static string PublisherId(string publisher)
    {
        var hash = SHA256.HashData(Encoding.Unicode.GetBytes(publisher));
        var v = BinaryPrimitives.ReadUInt64BigEndian(hash.AsSpan(0, 8));
        var sb = new StringBuilder(13);
        for (var shift = 60; shift >= 0; shift -= 5)
            sb.Append(Alphabet[(int)(shift >= 1 ? (v >> (shift - 1)) & 31 : (v << 1) & 31)]);
        return sb.ToString();
    }

    /// <summary>Herausgeber (CN) des Store-Pakets, zu dem <paramref name="path"/> gehört; null, wenn die Datei nicht in einem Paket unter
    /// <paramref name="windowsAppsRoot"/> liegt oder Manifest und Ordnername nicht zusammenpassen.</summary>
    public static string? SignerOf(string path, string windowsAppsRoot)
    {
        try
        {
            if (path.Length == 0 || windowsAppsRoot.Length == 0) return null;
            var full = Path.GetFullPath(path);
            var root = Path.GetFullPath(windowsAppsRoot).TrimEnd('\\') + "\\";
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return null;
            var rest = full[root.Length..];
            var cut = rest.IndexOf('\\');
            if (cut <= 0 || cut == rest.Length - 1) return null; // die Datei muss in einem Paketordner liegen
            var package = rest[..cut];
            // Name_Version_Architektur_Ressource_Herausgeber, z. B. Microsoft.StartExperiencesApp_1.380.0.0_x64__8wekyb3d8bbwe
            var parts = package.Split('_');
            if (parts.Length != 5 || parts[4].Length != 13) return null;
            var manifest = Path.Combine(root, package, "AppxManifest.xml");
            var info = new FileInfo(manifest);
            if (!info.Exists || info.Length > 4 << 20) return null;
            var publisher = ReadPublisher(manifest);
            if (publisher == null || !string.Equals(PublisherId(publisher), parts[4], StringComparison.OrdinalIgnoreCase)) return null;
            return CommonName(publisher);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or XmlException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    private static string? ReadPublisher(string manifest)
    {
        using var reader = XmlReader.Create(manifest, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, IgnoreComments = true });
        while (reader.Read())
            if (reader.NodeType == XmlNodeType.Element && reader.LocalName == "Identity")
                return reader.GetAttribute("Publisher");
        return null;
    }

    /// <summary>„CN=Microsoft Corporation, O=…“ → „Microsoft Corporation“ (auch mit Anführungszeichen um den Wert).</summary>
    public static string CommonName(string distinguishedName)
    {
        var i = distinguishedName.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
        if (i < 0) return distinguishedName;
        var value = distinguishedName[(i + 3)..].TrimStart();
        if (value.StartsWith('"'))
        {
            var end = value.IndexOf('"', 1);
            return end > 0 ? value[1..end] : value.Trim('"');
        }
        var comma = value.IndexOf(',');
        return (comma >= 0 ? value[..comma] : value).Trim();
    }
}
