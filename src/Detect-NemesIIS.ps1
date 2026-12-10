[CmdletBinding()]
param(
    [ValidateRange(1,3650)][int]$Days = 14,
    [string]$OutputPath = (Join-Path $env:TEMP 'NemesIIS'),
    [string]$LogRoot
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Patterns.ps1')
New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
$cutoff = (Get-Date).AddDays(-$Days)
$summary = [ordered]@{
    Computer = $env:COMPUTERNAME; ScanTimeUtc = (Get-Date).ToUniversalTime().ToString('o')
    Days = $Days; IISInstalled = $false; IISServiceStatus = $null
    OS = $null; OSBuild = $null; Net4Release = $null; NetFx3State = $null
    AppPools = @(); RecentHotfixes = @(); LogsScanned = 0; Matches = 0
    Warnings = @('Recent hotfixes are inventory only, not proof of CVE patch status.')
}
try {
    $os = Get-CimInstance Win32_OperatingSystem
    $summary.OS = $os.Caption; $summary.OSBuild = $os.BuildNumber
} catch { $summary.Warnings += "OS inventory failed: $($_.Exception.Message)" }
try {
    $svc = Get-Service -Name W3SVC -ErrorAction Stop
    $summary.IISInstalled = $true; $summary.IISServiceStatus = [string]$svc.Status
} catch { $summary.Warnings += 'W3SVC not detected or inaccessible.' }
try {
    $reg = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop
    $summary.Net4Release = $reg.Release
} catch { $summary.Warnings += '.NET Framework 4.x Full registry key not found or inaccessible.' }
try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName NetFx3 -ErrorAction Stop
    $summary.NetFx3State = [string]$feature.State
} catch { $summary.Warnings += 'Could not query NetFx3 optional feature.' }
try {
    $summary.RecentHotfixes = @(Get-HotFix -ErrorAction Stop | Where-Object {
        $_.InstalledOn -and $_.InstalledOn -ge [datetime]'2026-12-08'
    } | ForEach-Object { [pscustomobject]@{ KB=$_.HotFixID; InstalledOn=$_.InstalledOn.ToString('yyyy-MM-dd') } })
} catch { $summary.Warnings += "Hotfix inventory failed: $($_.Exception.Message)" }
if ($summary.IISInstalled) {
    try {
        Import-Module WebAdministration -ErrorAction Stop
        $summary.AppPools = @(Get-ChildItem IIS:\AppPools | ForEach-Object {
            [pscustomobject]@{ Name=$_.Name; Runtime=$_.managedRuntimeVersion; State=[string]$_.State }
        })
    } catch { $summary.Warnings += "IIS app pool inventory failed: $($_.Exception.Message)" }
}
$roots = if ($LogRoot) { @($LogRoot) } else {
    @((Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'), (Join-Path $env:windir 'System32\LogFiles\HTTPERR'))
}
$findings = New-Object System.Collections.Generic.List[object]
foreach ($root in $roots) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        $summary.Warnings += "Log directory missing: $root"; continue
    }
    try {
        $logs = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.log' -ErrorAction Stop |
            Where-Object { $_.LastWriteTime -ge $cutoff })
    } catch { $summary.Warnings += "Log discovery failed at $root : $($_.Exception.Message)"; continue }
    foreach ($log in $logs) {
        $summary.LogsScanned++
        try {
            $lineNumber = 0
            foreach ($line in [System.IO.File]::ReadLines($log.FullName)) {
                $lineNumber++
                if ($line.StartsWith('#')) { continue }
                $hits = @(Get-NemesIISPatternMatches -Text $line)
                if ($hits.Count -gt 0) {
                    $findings.Add([pscustomobject]@{
                        Computer=$env:COMPUTERNAME; File=$log.FullName; Line=$lineNumber
                        Indicators=($hits -join ';'); RawLine=$line
                    })
                }
            }
        } catch { $summary.Warnings += "Could not read $($log.FullName): $($_.Exception.Message)" }
    }
}
$summary.Matches = $findings.Count
$csv = Join-Path $OutputPath 'findings.csv'
if ($findings.Count) { $findings | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 }
else { '"Computer","File","Line","Indicators","RawLine"' | Set-Content -LiteralPath $csv -Encoding UTF8 }
$summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutputPath 'summary.json') -Encoding UTF8
Write-Host "NemesIIS inventory complete. IIS=$($summary.IISInstalled); logs=$($summary.LogsScanned); matches=$($summary.Matches)"
Write-Host "Reports: $OutputPath"
Write-Warning 'This tool does not verify patch applicability or prove exploitation.'
