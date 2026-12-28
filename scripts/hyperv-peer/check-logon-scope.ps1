# Compare two local processes without emitting user, logon or session identifiers.
# A matching logon SID is not proof of active presence or freshness across reboot.
#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

try {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
        throw 'Unsupported host'
    }
    $snapshot = {
        $ErrorActionPreference = 'Stop'
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            if ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                throw 'Expected standard user'
            }
            $logons = @($identity.Groups | Where-Object { $_.Value -cmatch '\AS-1-5-5-[0-9]+-[0-9]+\z' })
            if ($logons.Count -ne 1) { throw 'Expected one logon SID' }
            $process = [Diagnostics.Process]::GetCurrentProcess()
            try {
                if ($process.SessionId -le 0) { throw 'Expected interactive session' }
                $hash = [Security.Cryptography.SHA256]::Create()
                try {
                    $logon = [Text.Encoding]::ASCII.GetBytes($env:MITOMEIN_LOGON_SALT + ':' + $logons[0].Value)
                    $tag = [Convert]::ToBase64String($hash.ComputeHash($logon))
                    [pscustomobject]@{ Logon = $tag; Session = $process.SessionId; Process = $PID }
                } finally { $hash.Dispose() }
            } finally { $process.Dispose() }
        } finally { $identity.Dispose() }
    }
    if (Test-Path Env:MITOMEIN_LOGON_SALT) { throw 'Unexpected inherited setting' }
    $env:MITOMEIN_LOGON_SALT = [Guid]::NewGuid().ToString('N')
    $before = & $snapshot
    # Only the static script block crosses the command line. Capture CLIXML in memory.
    $child = @(& "$PSHOME\powershell.exe" -NoProfile -NonInteractive -Command $snapshot 2>$null)
    if ($LASTEXITCODE -ne 0 -or $child.Count -ne 1) { throw 'Child failed' }
    $after = & $snapshot
    $differentProcess = $before.Process -ne $child[0].Process
    $sameSession = $before.Session -eq $child[0].Session -and $before.Session -eq $after.Session
    $sameLogon = $before.Logon -ceq $child[0].Logon -and $before.Logon -ceq $after.Logon
    [pscustomobject]@{ differentProcess = $differentProcess; sameSession = $sameSession; sameLogon = $sameLogon } | ConvertTo-Json -Compress
    if (-not ($differentProcess -and $sameSession -and $sameLogon)) { exit 1 }
    exit 0
} catch {
    Write-Output 'logon-scope-unavailable'
    exit 2
}
