[CmdletBinding()]
param()

# Checks the exit code rules of run-service-trial.ps1 with made-up values. The script is parsed, never
# run or dot-sourced: only the bodies of its two pure functions are called. Needs no elevation.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'

function Get-PureFunction([System.Management.Automation.Language.ScriptBlockAst] $Script, [string] $Name) {
    $found = @($Script.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $Name })
    if ($found.Count -ne 1) { throw ('Expected exactly one function: ' + $Name) }
    # Checked before the call. Without commands and method calls it cannot reach the host.
    $calls = @($found[0].Body.FindAll({ param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -or
        $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))
    if ($calls.Count -ne 0) { throw ('The function is not pure: ' + $Name) }
    return $found[0].Body.GetScriptBlock()
}

$script:failed = 0
$script:checked = 0
function Compare-Result([string] $Case, $Expected, $Actual) {
    $script:checked++
    if ($Actual -is $Expected.GetType() -and $Actual -eq $Expected) { return }
    $script:failed++
    [Console]::Out.WriteLine('FAILED ' + $Case + ': expected ' + $Expected + ', got ' + $Actual)
}

$path = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($PSScriptRoot), 'run-service-trial.ps1')
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref] $tokens, [ref] $errors)
if ($errors.Count -ne 0) { throw 'The script has syntax errors.' }
$test = Get-PureFunction $ast 'Test-ManagerExitCode'
$get = Get-PureFunction $ast 'Get-LaunchExitCode'

$valid = @(
    0x53CC9649, # Completed and passed, only the profile is left for cleanup
    0x53E816DB, # Connect, no key
    0x53F9165B, 0x53F9965B, 0x53FA165B, 0x53FA965B, # Key: failed, may remain, signed but may remain, unknown
    0x5388965B, 0x5389165B, 0x5389965B, 0x538A165B, 0x538A965B, # Stop with each result of a used key
    0x5398965B, 0x53A8965B, 0x53BC9659, # Recheck, RemoveService, RemoveFiles
    0x53001249, # Artifact, nothing changed or left
    0x53280000, # Place, everything unknown
    0x53282492, # Place, everything present and to be investigated
    0x532836DB, # Place, everything present and to be cleaned up
    0x53D08000, 0x53D10000, 0x53D18000, 0x53D20000, 0x53D28000, 0x53D30000, 0x53D38000 # Refusals 1 to 7
)
$invalid = @(
    0, 1, 10, 20, 30, 40, -1, -532462766, # Old codes, a killed process and an unhandled .NET exception
    0x52CC1649, 0x54CC1649, 0x55100001,
    0x53F8165B, 0x53F8965B, # Key without a result, or passed
    0x5388165B, 0x538B165B, 0x538B965B, # Stop without a key, or with a reserved result
    0x53E8965B, 0x5378965B, 0x53288000, # A key before it can exist
    0x5398165B, 0x5399165B, 0x53AA965B, 0x53BC1659, # Removal without a key that passed
    0x53D00000, 0x53D88000, 0x53D48000, 0x53D08001, 0x53D0C000, # NotRun without a refusal, or with more
    0x53CC1649, 0x53CD1649, 0x53CD9649, # Completed without a key that passed
    0x53280004, 0x53280020, 0x53280100, 0x53280800, 0x53284000, 0x53280007 # Reserved item values
)
foreach ($code in $valid) { Compare-Result ('valid 0x' + $code.ToString('X8')) $true (& $test -Code $code) }
foreach ($code in $invalid) { Compare-Result ('invalid 0x' + $code.ToString('X8')) $false (& $test -Code $code) }

# Start attempted, reported, manager code, directory, step, line, expected
$launches = @(
    @($true, $true, 0x53CC9649, 'Removed', 0, 0, 0x53CC9649),
    @($true, $true, 0x53CC9649, 'Left', 0, 0, 0x54CC9649),
    @($true, $true, 0x53D08000, 'Removed', 0, 0, 0x53D08000),
    @($true, $true, 0x53D08000, 'Left', 0, 0, 0x54D08000),
    @($true, $false, 0, 'Left', 0, 250, 40),
    @($true, $false, 0x53F00000, 'Left', 0, 250, 40),
    @($false, $false, 0, 'NotCreated', 1, 200, 0x551000C8),
    @($false, $false, 0, 'Removed', 5, 1, 0x55540001),
    @($false, $false, 0, 'Left', 4, 1, 0x55480001),
    @($false, $false, 0, 'Unknown', 4, 1, 0x554C0001),
    @($false, $false, 0, 'NotCreated', 2, 65535, 0x5520FFFF),
    @($false, $false, 0, 'NotCreated', 2, 65536, 0x55200000)
)
foreach ($case in $launches) {
    $actual = & $get -StartAttempted $case[0] -Reported $case[1] -ManagerExitCode $case[2] `
        -StageState $case[3] -Step $case[4] -Line $case[5]
    Compare-Result ('launch ' + ($case -join ' ')) $case[6] $actual
}

[Console]::Out.WriteLine('checked=' + $script:checked + ' failed=' + $script:failed)
if ($script:failed -ne 0) { exit 1 }
exit 0
