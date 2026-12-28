#Requires -Version 5.1
# Single-process diagnostic. No child, IPC, hashes, identifier output or settings.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$stage = 'host'
try {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
        throw 'Unsupported host'
    }
    $stage = 'current-token'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $stage = 'standard-user'
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Expected standard user'
        }
        $stage = 'session'
        $process = [Diagnostics.Process]::GetCurrentProcess()
        try { $interactiveSession = $process.SessionId -gt 0 }
        finally { $process.Dispose() }
        $stage = 'token-groups'
        $groups = $identity.Groups
        $stage = 'logon-sid'
        $matchesFound = 0
        foreach ($group in $groups) {
            if ($group.Value -cmatch '\AS-1-5-5-[0-9]+-[0-9]+\z') { $matchesFound++ }
        }
        $stage = 'result'
        if ($matchesFound -eq 0) { $count = 'none' }
        elseif ($matchesFound -eq 1) { $count = 'one' }
        else { $count = 'multiple' }
        Write-Output ('nonzeroSession={0} logonSidCount={1}' -f $interactiveSession, $count)
    } finally { $identity.Dispose() }
    if ($interactiveSession -and $matchesFound -eq 1) { exit 0 }
    exit 1
} catch {
    Write-Output ('stopped=' + $stage)
    exit 2
}
