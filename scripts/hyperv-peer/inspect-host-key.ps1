[CmdletBinding(DefaultParameterSetName = 'CompileOnly')]
param(
    [Parameter(ParameterSetName = 'CompileOnly')] [switch] $CompileOnly,
    [Parameter(Mandatory = $true, ParameterSetName = 'PublicData')] [switch] $TestPublicData,
    [Parameter(Mandatory = $true, ParameterSetName = 'Inspect')] [switch] $Inspect,
    [Parameter(Mandatory = $true, ParameterSetName = 'Inspect')] [string] $ExpectedServiceSid
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or [IntPtr]::Size -ne 8) {
        throw 'Use 64-bit Windows PowerShell 5.1 or later. Do not change protection settings.'
    }
    Add-Type -Path (Join-Path $PSScriptRoot 'HyperVHostKeyInspection.cs')
    if ($PSCmdlet.ParameterSetName -eq 'CompileOnly') {
        [pscustomobject]@{ result = 'compiled-only'; keyOpened = $false } | ConvertTo-Json -Compress
    } elseif ($PSCmdlet.ParameterSetName -eq 'PublicData') {
        # NIST P-256 generator point: published public data, no private key or provider.
        $xy = '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'
        $blob = New-Object byte[] 72
        $blob[0] = 0x45; $blob[1] = 0x43; $blob[2] = 0x53; $blob[3] = 0x31; $blob[4] = 32
        for ($i = 0; $i -lt 64; $i++) { $blob[$i + 8] = [Convert]::ToByte($xy.Substring($i * 2, 2), 16) }
        $point = [HyperVHostKeyInspection]::PublicPointFromBlob($blob)
        if ($point.Length -ne 65 -or $point[0] -ne 4) { throw 'Incorrect public point encoding.' }
        for ($i = 0; $i -lt 64; $i++) {
            if ($point[$i + 1] -ne $blob[$i + 8]) { throw 'Public point coordinates changed.' }
        }
        $fingerprint = [HyperVHostKeyInspection]::FingerprintFromBlob($blob)
        if ($fingerprint -cne '698bea63dc44a344663ff1429aea10842df27b6b991ef25866b2c6c02cdcc5be') {
            throw 'Public point SHA-256 disagrees with the independent vector.'
        }
        # The conversion result must not alias its caller-owned input.
        $point[1] = $point[1] -bxor 1
        if ([HyperVHostKeyInspection]::FingerprintFromBlob($blob) -cne $fingerprint) { throw 'Public data aliasing.' }
        $badMagic = [byte[]] $blob.Clone(); $badMagic[0] = 0
        $badSize = [byte[]] $blob.Clone(); $badSize[4] = 31
        $cases = @($null, (New-Object byte[] 71), (New-Object byte[] 73), $badMagic, $badSize)
        $rejected = 0
        foreach ($case in $cases) {
            try { [void] [HyperVHostKeyInspection]::PublicPointFromBlob($case) }
            catch {
                if ($_.Exception.GetBaseException() -isnot [ArgumentException]) { throw }
                $rejected++
            }
        }
        if ($rejected -ne $cases.Count) { throw 'Invalid public blob was accepted.' }
        [pscustomobject]@{ result = 'public-data-tests-passed'; invalidBlobsRejected = $rejected; keyOpened = $false } |
            ConvertTo-Json -Compress
    } else {
        $observation = [HyperVHostKeyInspection]::InspectDedicatedMachineKey($ExpectedServiceSid)
        [pscustomobject]@{
            result = 'local-key-attributes-observed-only'
            observation = $observation
            keyPossessionProof = 'not-performed'
            independentTpmProof = 'not-performed'
            registration = 'not-performed'
        } | ConvertTo-Json -Depth 6 -Compress
    }
    exit 0
}
catch {
    [Console]::Error.WriteLine(('NOT VERIFIED: {0}' -f $_.Exception.Message))
    exit 1
}
