[CmdletBinding()]
param(
    [Guid] $ExpectedVmId = [Guid]::Empty,
    [ValidateRange(49152, 65535)] [int] $Port = 50098,
    [ValidateRange(1, 120)] [int] $TimeoutSeconds = 60,
    [switch] $CompileOnly,
    [switch] $SignedObservation
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$probe = $null
$signer = $null
$stage = 'preflight'
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or [IntPtr]::Size -ne 8) {
        throw 'This probe requires 64-bit Windows PowerShell on the Hyper-V host.'
    }
    Add-Type -Path (Join-Path $PSScriptRoot 'HyperVPeer.cs')
    Add-Type -Path (Join-Path $PSScriptRoot 'HyperVSignedObservation.cs')
    $serviceId = [Guid] ('{0:x8}-facb-11e6-bd58-64006a7986d3' -f $Port)
    if ($CompileOnly) {
        [pscustomobject]@{ result = 'compiled-only'; port = $Port; serviceId = $serviceId.ToString() } | ConvertTo-Json -Compress
        exit 0
    }
    if ($ExpectedVmId -eq [Guid]::Empty) { throw 'ExpectedVmId must come from the host Get-VM inventory.' }
    $vm = Get-VM -Id $ExpectedVmId -ErrorAction Stop
    if ($vm.State.ToString() -ne 'Running') { throw 'Expected VM is not currently Running.' }
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices\' + $serviceId.ToString()
    if (-not (Test-Path -LiteralPath $key)) {
        throw ('Service registration is absent. The user must review the README before manually creating: ' + $key)
    }
    $registration = Get-ItemProperty -LiteralPath $key -Name ElementName
    if ($registration.ElementName -ne 'Mitomein peer probe temporary') {
        throw 'Registration is not marked as the temporary probe. Do not overwrite an existing service.'
    }
    if ($SignedObservation) {
        $stage = 'ephemeral-key'
        $signer = New-Object HyperVSignedObservation
        [pscustomobject]@{
            result = 'trial-key-pin-not-host-authentication'
            publicPointSha256 = $signer.Fingerprint
            instruction = 'Transfer this fingerprint independently to the Linux operator before connecting.'
        } | ConvertTo-Json -Compress
    }
    $stage = 'listen'
    $probe = New-Object HyperVPeerProbe -ArgumentList $serviceId, $TimeoutSeconds
    [pscustomobject]@{
        result = 'listening-not-verified'
        listenVmId = [Guid]::Empty.ToString()
        expectedVmId = $ExpectedVmId.ToString()
        serviceId = $serviceId.ToString()
        port = $Port
        socketDeadlineSeconds = $TimeoutSeconds
    } | ConvertTo-Json -Compress
    $stage = 'accept-and-request'
    $probe.ReceiveOnce($ExpectedVmId, [bool] $SignedObservation)
    $stage = 'running-query'
    $vm = Get-VM -Id $probe.PeerVmId -ErrorAction Stop
    $observed = [DateTimeOffset]::UtcNow
    $observedAt = $observed.ToString('o')
    if ($vm.Id -ne $probe.PeerVmId -or $vm.State.ToString() -ne 'Running') {
        throw 'The accepted peer is not a matching currently Running VM.'
    }
    if ($SignedObservation) {
        $stage = 'sign-observation'
        $response = $signer.SignObservation($probe.PeerVmId, $probe.Challenge, $observed.ToUnixTimeSeconds())
        $stage = 'acknowledgement'
        $probe.Acknowledge($response)
    } else {
        $stage = 'acknowledgement'
        $probe.Acknowledge()
    }
    [pscustomobject]@{
        result = 'peer-running-observed'
        peerSource = 'winsock-accept-SOCKADDR_HV'
        peerVmId = $probe.PeerVmId.ToString()
        inventoryVmId = $vm.Id.ToString()
        state = $vm.State.ToString()
        observedAtUtc = $observedAt
        signedObservation = [bool] $SignedObservation
        attestation = $false
    } | ConvertTo-Json -Compress
}
catch {
    [Console]::Error.WriteLine(('NOT VERIFIED at {0}: {1}' -f $stage, $_.Exception.Message))
    exit 1
}
finally {
    if ($null -ne $probe) { $probe.Dispose() }
    if ($null -ne $signer) { $signer.Dispose() }
}
