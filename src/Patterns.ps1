# Broad hunting indicators inspired by CISA guidance; may match legitimate requests.
$script:NemesIISPatterns = [ordered]@{
    EncodedDoubleQuote = '(?i)%22|%u0022'
    EncodedSingleQuote = '(?i)%27|%u0027'
    UnicodeQuotes = '(?i)%u201[89a-f]|%e2%80%(?:98|99|9a|9b|9c|9d|9e|9f)|[\u2018-\u201f]'
    LineSeparators = '(?i)%u202[89]|%e2%80%a[89]|[\u2028\u2029]'
    EncodedCRLF = '(?i)%0[ad]|%u000[ad]'
}
function Get-NemesIISPatternMatches {
    param([AllowEmptyString()][string]$Text)
    $matches = @()
    foreach ($name in $script:NemesIISPatterns.Keys) {
        if ($Text -match $script:NemesIISPatterns[$name]) { $matches += $name }
    }
    return $matches
}
