# NemesIIS Detector

Read-only PowerShell exposure inventory and IIS/HTTPERR log hunting for **CVE-2026-142748 (NemesIIS)**.

> **Not a definitive vulnerability or compromise determination.** Affectedness depends on OS, .NET version, and Microsoft security updates. This tool does not claim to validate patch applicability. Matching log patterns are hunting leads, not proof of exploitation.

## Features
- Inventory OS, IIS service, ASP.NET application pools, .NET Framework 4.x release and .NET 3.5 feature state.
- List hotfixes installed on or after 2026-12-08 (inventory only, **not** patch verification).
- Scan recent IIS and HTTPERR W3C logs for suspicious encoded punctuation and line separators.
- Export JSON summary and CSV findings; does not modify IIS or Windows settings.
- Supports `-LogRoot` to scan a custom log directory and `-Days` for lookback.

## Run
Open **Windows PowerShell 5.1 as Administrator** (recommended for log access):

```powershell
.\src\Detect-NemesIIS.ps1 -Days 30 -OutputPath C:\Temp\NemesIIS
```

For offline log analysis:

```powershell
.\src\Detect-NemesIIS.ps1 -LogRoot C:\CollectedIISLogs -Days 90 -OutputPath C:\Temp\NemesIIS
```

Results: `summary.json` and `findings.csv` in the output folder. The CSV is created with headers even when no findings exist.

## Interpret results
- `IISInstalled=true`: assess exposure and verify applicable MSRC updates; it does **not** mean vulnerable.
- `RecentHotfixes`: only a coarse inventory; updates may be cumulative or installed via other servicing mechanisms.
- `Findings`: inspect source IP, URL path, timestamps, response status and correlated EDR/WAF telemetry. Encoded quotes alone are common and may be benign.
- No matches **does not** rule out compromise. Default log directories may not include custom IIS logging locations.

## Remediation
Follow the [CISA advisory](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerability-impacting-aspnet-and-net-framework-requires-immediate-patching) and [Microsoft MSRC guidance](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748#securityUpdates). Apply the applicable December 2026 .NET updates, reboot and verify, then rotate ASP.NET machine keys as recommended by CISA. WAF mitigations are temporary.

## Security and privacy
Run only on systems you administer. Logs can contain tokens, IPs and personal data: secure report output and do not commit reports to Git. The scanner never sends telemetry or makes network requests.

## Tests
Run `pwsh -NoProfile -File tests/Test-Patterns.ps1` on a machine with PowerShell 7, or run in Windows PowerShell 5.1. The GitHub Actions workflow runs the offline pattern tests.

## License
MIT. Contributions welcome via issues and pull requests.
