param(
    [string]$Executable = "$PSScriptRoot\..\x64\Release\vanity-generator.exe",
    [switch]$Gpu
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Assert-CliError([string[]]$Arguments, [string]$Expected) {
    $message = (& $Executable @Arguments --duration 2s 2>&1 | Select-String '^error:') -join ' '
    if ($LASTEXITCODE -ne 2 -or !$message.Contains($Expected)) {
        throw "Expected '$Expected' for '$Arguments', got '$message' (exit $LASTEXITCODE)"
    }
}

function Assert-CliPattern([string[]]$Arguments, [string]$Pattern) {
    $output = @(& $Executable @Arguments --ui plain --voltage off --duration 5s 2>&1 |
        Where-Object { $_ -match '^(pattern|self-test|address)\s+:' })
    $address = $output -match '^address\s+:'
    $expected = '^address\s+: ' + $Pattern.Replace('*', '.') + '$'
    $matched = if ($Arguments -contains '--case-sensitive') { $address -cmatch $expected } else { $address -match $expected }
    if ($LASTEXITCODE -ne 0 -or !$matched -or $output -cnotcontains "pattern      : $Pattern" -or $output -notcontains 'self-test    : passed') {
        throw "Unexpected result for '$Arguments' (exit $LASTEXITCODE) $output"
    }
}

foreach ($pair in @(@('eth', 'ethereum'), @('onion', 'tor'))) {
    $name, $aliasName = $pair
    $help = (& $Executable $name --help) -join "`n"
    $aliasHelp = (& $Executable $aliasName --help) -join "`n"
    $topic = (& $Executable help $aliasName) -join "`n"
    if (!$help.Contains("vanity-generator $name ") -or $aliasHelp -cne $help -or $topic -cne $help) {
        throw "Inconsistent help for $name and $aliasName"
    }
}

Assert-CliError @('ethereum', '0x') 'digits after 0x'
Assert-CliError @('eth', '--prefix', '0X', '--suffix', '8') 'digits after 0x'
Assert-CliError @('eth', '--suffix', '0x88') 'only once at the start'
Assert-CliError @('eth', ('0x' + 'a' * 41)) 'more than 40'
Assert-CliError @('eth', '0xAd*B*C') 'exactly 40'
Assert-CliError @('eth', '0xAb', '--middle', 'C') 'either --pattern'
Assert-CliError @('tron', '--prefix', 'Abc') "must be 'T'"
Assert-CliError @('tron', '--prefix', 'T') 'at least one more'
Assert-CliError @('tron', 'T8*') '9ABCDEFGHJKLMNPQRSTUVWXYZ'
Assert-CliError @('tron', 'Tabc*') '--ignore-case'
Assert-CliError @('tron', '--prefix', 'T91') 'outside the Base58 range'
Assert-CliError @('tron', 'TZz*') 'outside the Base58 range'
Assert-CliError @('tron', '--ignore-case', '--suffix', '80') "--suffix character 2 ('0')"
Assert-CliError @('tron', '--middle', 'xI') "--middle character 2 ('I')"
Assert-CliError @('tron', 'TX*O') "pattern character 4 ('O')"
Assert-CliError @('tron', '--prefix', 'TX*') 'Use wildcards in a pattern'
Assert-CliError @('tron', '--prefix', 'TX', '--middle', 'Ab', '--middle-at', '1') '2 to 32'

if ($Gpu) {
    $expected = '0xAbC' + '*' * 37
    Assert-CliPattern @('ethereum', '0xAbC', '--case-sensitive') $expected
    Assert-CliPattern @('eth', 'AbC') $expected
    Assert-CliPattern @('eth', '--pattern', '0XAbC') $expected
    Assert-CliPattern @('eth', '--prefix', '0xAbC') $expected
    Assert-CliPattern @('eth', '0xAbC*88') ('0xAbC' + '*' * 35 + '88')
    Assert-CliPattern @('eth', '--prefix', '0Xab', '--middle', 'D', '--middle-at', '10', '--suffix', '6') ('0xab' + '*' * 8 + 'D' + '*' * 28 + '6')
    Assert-CliPattern @('tron', '--ignore-case', '--prefix', 'tab') ('Tab' + '*' * 31)
}

Write-Output 'CLI tests passed.'
