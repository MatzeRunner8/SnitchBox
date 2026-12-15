namespace SnitchBox.Core;

/// <summary>Regelpakete für Windows, ein- und ausschaltbar mit einem Schalter: „Windows-Telemetrie sperren“ und „Fehlerberichte sperren“.
/// Ihre Regeln tragen <see cref="Rule.Preset"/>, stehen ganz normal in der Regelliste und lassen sich dort einzeln abschalten. Sie sperren
/// Programme und Dienste statt Hostnamen – das wirkt auch, wenn Windows neue Adressen nutzt oder die Namen nicht sichtbar sind.</summary>
public static class WindowsPresets
{
    public const string Telemetry = "windows-telemetry", ErrorReports = "windows-error-reports";

    /// <summary>Die Regeln eines Pakets. Nicht dabei: AggregatorHost.exe und dmwappushservice (dienen auch anderem) sowie Windows Update,
    /// Zertifikate und Virenschutz (bleiben erlaubt).</summary>
    public static List<Rule> Create(string preset, string systemRoot)
    {
        var root = systemRoot.TrimEnd('\\');
        string sys = root + @"\System32\", wow = root + @"\SysWOW64\";
        Rule Deny(string process, string service, string notes) => new()
        {
            Action = RuleAction.Deny, Process = process, Service = service, Direction = Direction.Outgoing, Preset = preset, Notes = notes,
        };
        if (preset == Telemetry)
        {
            var t = Loc.T("Windows-Telemetrie sperren: ", "Block Windows telemetry: ");
            return
            [
                Deny(sys + "svchost.exe", "DiagTrack", t + Loc.T("Dienst „Benutzererfahrung und Telemetrie im verbundenen Modus“", "service “Connected User Experiences and Telemetry”")),
                Deny(sys + "CompatTelRunner.exe", "", t + Loc.T("Kompatibilitätsdaten (Microsoft Compatibility Appraiser)", "compatibility data (Microsoft Compatibility Appraiser)")),
                Deny(sys + "DeviceCensus.exe", "", t + Loc.T("Geräteinventar (Device Census)", "device inventory (Device Census)")),
                Deny(sys + "wsqmcons.exe", "", t + Loc.T("Programm zur Verbesserung der Benutzerfreundlichkeit", "Customer Experience Improvement Program")),
            ];
        }
        if (preset == ErrorReports)
        {
            var w = Loc.T("Fehlerberichte sperren: ", "Block error reports: ");
            return
            [
                Deny(sys + "svchost.exe", "WerSvc", w + Loc.T("Dienst „Windows-Fehlerberichterstattung“", "service “Windows Error Reporting”")),
                Deny(sys + "WerFault.exe", "", w + Loc.T("Absturzberichte", "crash reports")),
                Deny(wow + "WerFault.exe", "", w + Loc.T("Absturzberichte (32-Bit-Programme)", "crash reports (32-bit programs)")),
                Deny(sys + "wermgr.exe", "", w + Loc.T("Versand gesammelter Berichte", "upload of queued reports")),
                Deny(wow + "wermgr.exe", "", w + Loc.T("Versand gesammelter Berichte (32 Bit)", "upload of queued reports (32-bit)")),
            ];
        }
        return [];
    }

    /// <summary>Ist das Paket an (mindestens eine seiner Regeln vorhanden und eingeschaltet)?</summary>
    public static bool IsOn(Store store, string preset) => store.Rules.Any(r => r.Preset == preset && r.Enabled);

    /// <summary>Schaltet das Paket: an = alle seine Regeln (neu) anlegen, aus = alle entfernen. Ausschalten der Telemetrie schaltet die
    /// Fehlerberichte mit aus (sie sind ein Unterpunkt).</summary>
    public static void Set(Store store, string preset, bool on, string systemRoot)
    {
        store.Rules.RemoveAll(r => r.Preset == preset);
        if (on) store.Rules.AddRange(Create(preset, systemRoot));
        else if (preset == Telemetry) store.Rules.RemoveAll(r => r.Preset == ErrorReports);
    }
}

/// <summary>Netzwerkadapter einordnen.</summary>
public static class NetAdapters
{
    // Kennungen bekannter VPN-Adapter in Beschreibung oder Name (TAP-Treiber melden sich als Ethernet).
    private static readonly string[] VpnWords =
    [
        "TAP-Windows", "TAP-NordVPN", "TAP-ProtonVPN", "TAP-Surfshark", "Wintun", "WireGuard", "OpenVPN", "NordLynx", "AnyConnect", "PANGP",
        "GlobalProtect", "Fortinet", "FortiClient", "SonicWall", "Juniper", "Pulse Secure", "Ivanti", "Zscaler", "Mullvad", "ProtonVPN",
        "Surfshark", "ExpressVPN", "CyberGhost", "Windscribe", "Private Internet Access", "VPN",
    ];

    /// <summary>VPN- oder Tunneladapter? Typ 53 (virtuell: NordLynx, WireGuard, OpenVPN-DCO, Wintun), 131 (Tunnel: Teredo, 6to4, IP-HTTPS),
    /// 23 (PPP: Einwahl-VPN, PPPoE) oder ein bekannter Name. Ihre Netze zählen für „Internet sperren“ nicht als lokal, und ihr Verkehr
    /// nicht zur Datenrate (er läuft ein zweites Mal über den echten Adapter).</summary>
    public static bool IsVpn(int ifType, string description, string name)
    {
        if (ifType is 53 or 131 or 23) return true;
        foreach (var w in VpnWords)
            if (description.Contains(w, StringComparison.OrdinalIgnoreCase) || name.Contains(w, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
}
