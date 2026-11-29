// Tests der Paket-Signatur von Store-Apps (Build 46): Herausgeber-Kennung wie Windows, Herausgeber aus dem Manifest nur bei passender Kennung.
using SnitchBox.Core;

static class StorePackageTests
{
    public static void Run(Action<bool, string> check)
    {
        const string microsoft = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
        const string windows = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
        check(StorePackage.PublisherId(microsoft) == "8wekyb3d8bbwe", $"Store-Paket: Kennung Microsoft ({StorePackage.PublisherId(microsoft)})");
        check(StorePackage.PublisherId(windows) == "cw5n1h2txyewy", $"Store-Paket: Kennung Microsoft Windows ({StorePackage.PublisherId(windows)})");
        check(StorePackage.CommonName("CN=\"Foo, Inc.\", O=Foo") == "Foo, Inc." && StorePackage.CommonName(microsoft) == "Microsoft Corporation",
            "Store-Paket: Name aus dem Herausgeber");

        var root = Path.Combine(Path.GetTempPath(), "snb-store-" + Guid.NewGuid().ToString("N")[..8], "WindowsApps");
        try
        {
            string Package(string folder, string publisher)
            {
                var dir = Path.Combine(root, folder);
                Directory.CreateDirectory(Path.Combine(dir, "app"));
                File.WriteAllText(Path.Combine(dir, "AppxManifest.xml"),
                    $"<?xml version=\"1.0\" encoding=\"utf-8\"?><Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\"><Identity Name=\"X\" Publisher=\"{publisher}\" Version=\"1.0.0.0\"/></Package>");
                var exe = Path.Combine(dir, "app", "x.exe");
                File.WriteAllText(exe, "x");
                return exe;
            }
            var good = Package("Microsoft.Test_1.0.0.0_x64__8wekyb3d8bbwe", microsoft);
            check(StorePackage.SignerOf(good, root) == "Microsoft Corporation", "Store-Paket: Herausgeber bei passender Kennung");
            // Kennung im Ordnernamen passt nicht zum Herausgeber im Manifest (etwa ein nachgebautes „Microsoft“-Paket): nicht signiert.
            var fake = Package("Fake.App_1.0.0.0_x64__cw5n1h2txyewy", microsoft);
            check(StorePackage.SignerOf(fake, root) == null, "Store-Paket: falsche Kennung abgelehnt");
            var odd = Package("Kaputt_x64_8wekyb3d8bbwe", microsoft);
            check(StorePackage.SignerOf(odd, root) == null, "Store-Paket: Ordnername ohne Paketform abgelehnt");
            check(StorePackage.SignerOf(Path.Combine(root, "..", "x.exe"), root) == null && StorePackage.SignerOf(good, root + "X") == null
                  && StorePackage.SignerOf(Path.Combine(root, "Microsoft.Test_1.0.0.0_x64__8wekyb3d8bbwe"), root) == null,
                "Store-Paket: nur Dateien in einem Paket unter WindowsApps");
            File.WriteAllText(Path.Combine(root, "Microsoft.Test_1.0.0.0_x64__8wekyb3d8bbwe", "AppxManifest.xml"), "<!DOCTYPE x [<!ENTITY a \"b\">]><Package/>");
            check(StorePackage.SignerOf(good, root) == null, "Store-Paket: Manifest mit DTD abgelehnt");
        }
        finally
        {
            try { Directory.Delete(Path.GetDirectoryName(root)!, true); } catch (Exception) { }
        }
    }
}
