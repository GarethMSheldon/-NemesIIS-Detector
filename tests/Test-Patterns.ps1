$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\src\Patterns.ps1')
$cases = @(
    @{ Text='/hello'; Expected=$false },
    @{ Text='/page%22test'; Expected=$true },
    @{ Text='/path%E2%80%A8x'; Expected=$true },
    @{ Text='/path%u201D'; Expected=$true },
    @{ Text='/path%0D%0A'; Expected=$true }
)
foreach ($case in $cases) {
    $actual = @(Get-NemesIISPatternMatches -Text $case.Text).Count -gt 0
    if ($actual -ne $case.Expected) { throw "Pattern test failed: $($case.Text)" }
}
Write-Host 'All pattern tests passed.'
