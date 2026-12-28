[CmdletBinding(DefaultParameterSetName = 'CompileOnly')]
param(
    [Parameter(ParameterSetName = 'CompileOnly')] [switch] $CompileOnly,
    [Parameter(Mandatory = $true, ParameterSetName = 'PublicData')] [switch] $TestPublicData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or [IntPtr]::Size -ne 8 -or
        $PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
        $PSVersionTable.PSVersion.Minor -ne 1) {
        throw 'Use standard Windows PowerShell 5.1 x64. Do not change protection settings.'
    }
    Add-Type -Path (Join-Path $PSScriptRoot 'HyperVHostSetupPolicy.cs')
    if ($PSCmdlet.ParameterSetName -eq 'PublicData') {
        # Synthetic SID only; this does not resolve or register a real Windows service.
        $sid = 'S-1-5-80-1-2-3-4-5'
        $other = 'S-1-5-80-5-4-3-2-1'
        $candidate = [HyperVHostSetupPolicy]::CreateCandidateKeyDescriptor($sid)
        [HyperVHostSetupPolicy]::RequireCandidateKeyDescriptor($sid, $candidate)
        $roundTrip = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList $candidate, 0
        $sddl = $roundTrip.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All)
        if ($sddl -cne ('O:SYG:SYD:P(A;;GR;;;' + $sid + ')')) {
            throw 'Unexpected candidate owner or access rights.'
        }
        $unsafeDescriptors = @(
            ('O:BAG:SYD:P(A;;GR;;;' + $sid + ')'),
            ('O:SYG:BAD:P(A;;GR;;;' + $sid + ')'),
            ('O:SYG:SYD:(A;;GR;;;' + $sid + ')'),
            'O:SYG:SYD:P',
            ('O:SYG:SYD:P(A;;GA;;;' + $sid + ')'),
            ('O:SYG:SYD:P(A;;GR;;;' + $sid + ')(A;;GR;;;BA)'),
            ('O:SYG:SYD:P(A;;GR;;;' + $sid + ')(A;;GR;;;SY)'),
            ('O:SYG:SYD:P(A;;GR;;;' + $other + ')'),
            ('O:SYG:SYD:P(A;ID;GR;;;' + $sid + ')'),
            ('O:SYG:SYD:P(A;CI;GR;;;' + $sid + ')'),
            ('O:SYG:SYD:P(D;;GR;;;' + $sid + ')')
        )
        $rejected = 0
        foreach ($unsafe in $unsafeDescriptors) {
            $descriptor = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList $unsafe
            $bytes = New-Object byte[] $descriptor.BinaryLength
            $descriptor.GetBinaryForm($bytes, 0)
            try { [HyperVHostSetupPolicy]::RequireCandidateKeyDescriptor($sid, $bytes) }
            catch {
                if ($_.Exception.GetBaseException() -isnot [ArgumentException]) { throw }
                $rejected++
            }
        }
        if ($rejected -ne $unsafeDescriptors.Count) { throw 'Unsafe candidate descriptor was accepted.' }
        $roundTrip.DiscretionaryAcl = $null
        $nullDacl = New-Object byte[] $roundTrip.BinaryLength
        $roundTrip.GetBinaryForm($nullDacl, 0)
        $trailing = New-Object byte[] ($candidate.Length + 1)
        $candidate.CopyTo($trailing, 0)
        foreach ($invalid in @($null, (New-Object byte[] 0), (New-Object byte[] 8), $nullDacl, $trailing)) {
            $wasRejected = $false
            try { [HyperVHostSetupPolicy]::RequireCandidateKeyDescriptor($sid, $invalid) }
            catch {
                if ($_.Exception.GetBaseException() -isnot [ArgumentException]) { throw }
                $wasRejected = $true
            }
            if (-not $wasRejected) { throw 'Null DACL or malformed descriptor was accepted.' }
        }
        foreach ($notService in @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-0', 'S-1-5-21-1-2-3-1000')) {
            $wasRejected = $false
            try { [void] [HyperVHostSetupPolicy]::CreateCandidateKeyDescriptor($notService) }
            catch {
                if ($_.Exception.GetBaseException() -isnot [ArgumentException]) { throw }
                $wasRejected = $true
            }
            if (-not $wasRejected) { throw 'Non-dedicated service SID was accepted.' }
        }
        # Caller mutations cannot change a later candidate descriptor.
        $candidate[0] = 0
        $fresh = [HyperVHostSetupPolicy]::CreateCandidateKeyDescriptor($sid)
        [HyperVHostSetupPolicy]::RequireCandidateKeyDescriptor($sid, $fresh)
        [pscustomobject]@{
            result = 'setup-policy-public-data-tests-passed'
            unsafeDescriptorsRejected = $rejected
            descriptorPolicyOnly = $true
            serviceOpened = $false
            keyOpened = $false
            provisioningReady = $false
        } | ConvertTo-Json -Compress
    } else {
        [pscustomobject]@{
            result = 'compiled-only'
            serviceName = [HyperVHostSetupPolicy]::ServiceName
            serviceAccount = [HyperVHostSetupPolicy]::ServiceAccount
            serviceType = [HyperVHostSetupPolicy]::ServiceOwnProcess
            startType = [HyperVHostSetupPolicy]::ServiceDemandStart
            serviceSidType = [HyperVHostSetupPolicy]::ServiceSidTypeUnrestricted
            serviceOpened = $false
            keyOpened = $false
            provisioningReady = $false
        } | ConvertTo-Json -Compress
    }
    exit 0
}
catch {
    [Console]::Error.WriteLine(('NOT VERIFIED: {0}' -f $_.Exception.Message))
    exit 1
}
