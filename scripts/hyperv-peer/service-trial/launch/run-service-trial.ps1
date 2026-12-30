[CmdletBinding()]
param(
    # All three are required, but not marked so: Windows PowerShell would wait for them to be typed.
    [string] $SourceDirectory,
    # Both must come from the approval, never from the source directory or its build output.
    [string] $ManagerSha256,
    [string] $PayloadSha256
)

# Places the two approved files in a new protected directory and starts the manager once.
# Never elevates, retries, ends a process, changes an existing ACL or touches the service.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# An ordinary user can write to the first module path. Only the core commands and .NET are used,
# and no Add-Type, whose compiler works in that user's TEMP.
$PSModuleAutoLoadingPreference = 'None'

$Parent = 'C:\Program Files'
$StageName = 'MitomeinHyperVTrialLaunch'
$Stage = $Parent + '\' + $StageName
$ManagerPath = $Stage + '\TrialManager.exe'
$PayloadPath = $Stage + '\TrialPayload.exe'
$StageSddl = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'
$TimeLimitMilliseconds = 300000
$Administrators = @('S-1-5-18', 'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') # The last is TrustedInstaller.
$OwnerAndAccess = [System.Security.AccessControl.AccessControlSections] 'Owner, Access'
# The steps before the start. The exit code carries the position, counted from 1.
$PreparationSteps = @('Host', 'Protection', 'Artifacts', 'Place', 'Recheck')

# The two functions with a param block decide the exit code. They use their parameters only and call
# nothing, so that tests/check-exit-codes.ps1 can run them without running this script.

# True only for a result that the manager may report. See docs/contracts/hyperv-peer/service-trial.html#launch-exit-code.
function Test-ManagerExitCode {
    param([int] $Code)
    if (($Code -shr 24) -ne 0x53) { return $false }
    $stage = ($Code -shr 20) -band 0xF
    $refusal = ($Code -shr 15) -band 7
    if ($stage -eq 13) { return ($refusal -ne 0 -and ($Code -band 0xC7FFF) -eq 0) }
    # In all other stages these bits are the result of the key. The rule of ResultCode.Fits.
    $key = $refusal
    if ($key -gt 5) { return $false }
    if ($stage -eq 15) { if ($key -lt 2) { return $false } }
    elseif ($stage -eq 8) { if ($key -eq 0) { return $false } }
    elseif ($stage -ge 9 -and $stage -le 12) { if ($key -ne 1) { return $false } }
    elseif ($key -ne 0) { return $false }
    foreach ($shift in @(0, 3, 6, 9, 12)) {
        if ((($Code -shr $shift) -band 7) -gt 3) { return $false }
    }
    return $true
}

function Get-LaunchExitCode {
    param([bool] $StartAttempted, [bool] $Reported, [int] $ManagerExitCode, [string] $StageState, [int] $Step, [int] $Line)
    if ($StartAttempted) {
        if (-not $Reported) { return 40 }
        if ($StageState -ceq 'Removed') { return $ManagerExitCode }
        return (0x54000000 -bor ($ManagerExitCode -band 0xFFFFFF))
    }
    $remains = 3
    if ($StageState -ceq 'NotCreated') { $remains = 0 }
    if ($StageState -ceq 'Removed') { $remains = 1 }
    if ($StageState -ceq 'Left') { $remains = 2 }
    if ($Line -lt 0 -or $Line -gt 0xFFFF) { $Line = 0 }
    return (0x55000000 -bor ($Step -shl 20) -bor ($remains -shl 18) -bor $Line)
}

function Assert([bool] $Condition) {
    if ($Condition) { return }
    $failure = [System.InvalidOperationException]::new('A launch condition is not met.')
    # The line of the condition. The error record would only name the throw below.
    $failure.Data['Line'] = $MyInvocation.ScriptLineNumber
    throw $failure
}

function Read-Descriptor([string] $Path) {
    $attributes = [System.IO.File]::GetAttributes($Path)
    Assert (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)
    if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
        $security = [System.IO.Directory]::GetAccessControl($Path, $OwnerAndAccess)
    } else {
        $security = [System.IO.File]::GetAccessControl($Path, $OwnerAndAccess)
    }
    return [System.Security.AccessControl.RawSecurityDescriptor]::new($security.GetSecurityDescriptorBinaryForm(), 0)
}

# The rule of TrialPolicy.RequireFileDescriptor, which cannot be loaded here without a compiler.
function Assert-AdministratorsOnly([string] $Path) {
    $readAndExecute = 0x1200A9 -bor 0xA0000000
    $descriptor = Read-Descriptor $Path
    Assert ($null -ne $descriptor.Owner -and $Administrators -ccontains $descriptor.Owner.Value)
    # A missing DACL grants everything to everyone.
    Assert ($null -ne $descriptor.DiscretionaryAcl)
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        Assert ($ace -is [System.Security.AccessControl.CommonAce])
        Assert (-not $ace.IsCallback -and
            $ace.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessAllowed)
        $sid = $ace.SecurityIdentifier.Value
        # CREATOR OWNER only shapes entries of future children, whose owner is an administrator.
        # AceFlags has a byte underlying type. Avoid PowerShell 5.1's enum bitwise conversion.
        $futureOwner = $sid -ceq 'S-1-3-0' -and
            $ace.AceFlags.HasFlag([System.Security.AccessControl.AceFlags]::InheritOnly)
        Assert ($Administrators -ccontains $sid -or $futureOwner -or
            ($ace.AccessMask -band (-bnot $readAndExecute)) -eq 0)
    }
}

function ConvertTo-AclText([System.Security.AccessControl.RawSecurityDescriptor] $Descriptor) {
    $bytes = [byte[]]::new($Descriptor.DiscretionaryAcl.BinaryLength)
    $Descriptor.DiscretionaryAcl.GetBinaryForm($bytes, 0)
    return [Convert]::ToBase64String($bytes)
}

# Exactly what was set at creation, not merely something acceptable.
function Assert-StageDescriptor([string] $Path) {
    $actual = Read-Descriptor $Path
    # Through the same .NET class as the descriptor that was read, because it may reorder entries.
    $security = [System.Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($StageSddl)
    $expected = [System.Security.AccessControl.RawSecurityDescriptor]::new($security.GetSecurityDescriptorBinaryForm(), 0)
    Assert ($null -ne $actual.Owner -and $actual.Owner.Value -ceq $expected.Owner.Value)
    Assert ($actual.ControlFlags.HasFlag([System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected))
    Assert ($null -ne $actual.DiscretionaryAcl)
    Assert ((ConvertTo-AclText $actual) -ceq (ConvertTo-AclText $expected))
}

function Open-ForReading([string] $Path) {
    # A buffer of 1 turns buffering off, so that every later check reads the file again.
    return [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::Read, 1)
}

function Read-Approved([System.IO.FileStream] $Stream, [int] $Limit, [string] $Sha256) {
    $length = $Stream.Length
    Assert ($length -ge 1 -and $length -le $Limit)
    $bytes = [byte[]]::new([int] $length)
    $Stream.Position = 0
    $offset = 0
    while ($offset -lt $bytes.Length) {
        $count = $Stream.Read($bytes, $offset, $bytes.Length - $offset)
        Assert ($count -gt 0)
        $offset += $count
    }
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $algorithm.ComputeHash($bytes) } finally { $algorithm.Dispose() }
    Assert ([BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant() -ceq $Sha256)
    return , $bytes
}

function Write-NewFile([string] $Path, [byte[]] $Content) {
    $security = [System.Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($StageSddl)
    # CreateNew with a descriptor: never opens an existing file, and is protected from the start.
    $stream = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::CreateNew,
        [System.Security.AccessControl.FileSystemRights]::Write, [System.IO.FileShare]::None, 4096,
        [System.IO.FileOptions]::None, $security)
    try { $stream.Write($Content, 0, $Content.Length) } finally { $stream.Dispose() }
}

function Assert-Stage {
    Assert-AdministratorsOnly $Parent
    Assert-StageDescriptor $Stage
    $entries = @([System.IO.Directory]::GetFileSystemEntries($Stage))
    # Any other entry could be a DLL or a configuration file that the manager would load.
    Assert ($entries.Count -eq 2 -and $entries -ccontains $ManagerPath -and $entries -ccontains $PayloadPath)
    foreach ($file in $files) {
        Assert-StageDescriptor $file.Path
        Assert ($null -ne $file.Held)
        [void] (Read-Approved $file.Held $file.Limit $file.Sha256)
    }
}

$files = @(
    @{ Name = 'TrialManager.exe'; Path = $ManagerPath; Sha256 = $ManagerSha256; Limit = 8MB; Content = $null; Held = $null },
    @{ Name = 'TrialPayload.exe'; Path = $PayloadPath; Sha256 = $PayloadSha256; Limit = 1MB; Content = $null; Held = $null }
)
$step = 'Host'
$stageState = 'NotCreated'
$managerState = 'NotStarted'
$managerExitCode = 0
$reported = $false
$line = 0

try {
    try {
        Assert ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and [IntPtr]::Size -eq 8)
        Assert ($PSVersionTable.PSEdition -ceq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5 -and
            $PSVersionTable.PSVersion.Minor -eq 1)
        Assert ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage')
        $principal = [System.Security.Principal.WindowsPrincipal]::new(
            [System.Security.Principal.WindowsIdentity]::GetCurrent())
        Assert ($principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator))
        # The console host only, and -File without -NoExit: otherwise the caller gets no exit code.
        Assert ([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName -eq
            'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')
        $arguments = [Environment]::GetCommandLineArgs()
        Assert ($arguments -contains '-File' -and $arguments -notcontains '-NoExit')
        # The manager inherits these, and its report belongs on the console only.
        Assert (-not [Console]::IsOutputRedirected -and -not [Console]::IsErrorRedirected)
        # These two only reveal a mistake: code that got in this way has already run.
        Assert ($arguments -contains '-NoProfile')
        foreach ($name in [Environment]::GetEnvironmentVariables().Keys) {
            Assert ($name -notmatch '^(COR_|COMPLUS_|APPDOMAIN_MANAGER_|DEVPATH$)')
        }
        $system = [Environment]::SystemDirectory
        $windows = [System.IO.Path]::GetDirectoryName($system)
        Assert ($windows -eq 'C:\Windows' -and $system -eq 'C:\Windows\System32')
        Assert ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles) -ceq $Parent)

        $step = 'Protection'
        Assert-AdministratorsOnly $Parent
        # This script has to be as protected as what it starts: one level below the parent.
        $scriptDirectory = [System.IO.Path]::GetDirectoryName($PSCommandPath)
        Assert ([System.IO.Path]::GetDirectoryName($scriptDirectory) -eq $Parent)
        Assert-AdministratorsOnly $scriptDirectory
        Assert-AdministratorsOnly $PSCommandPath

        $step = 'Artifacts'
        Assert ($ManagerSha256 -cmatch '\A[0-9a-f]{64}\z' -and $PayloadSha256 -cmatch '\A[0-9a-f]{64}\z')
        Assert ($SourceDirectory -match '\A[A-Za-z]:\\')
        Assert ([System.IO.DriveInfo]::new($SourceDirectory.Substring(0, 3)).DriveType -eq [System.IO.DriveType]::Fixed)
        foreach ($file in $files) {
            $source = Open-ForReading ([System.IO.Path]::Combine($SourceDirectory, $file.Name))
            # The bytes that were checked are the bytes that get written; the source is not read again.
            try { $file.Content = Read-Approved $source $file.Limit $file.Sha256 } finally { $source.Dispose() }
        }

        $step = 'Place'
        # Lists the name instead of asking whether it exists, which also answers no on an error.
        Assert (@([System.IO.Directory]::GetFileSystemEntries($Parent, $StageName)).Count -eq 0)
        $security = [System.Security.AccessControl.DirectorySecurity]::new()
        $security.SetSecurityDescriptorSddlForm($StageSddl)
        $stageState = 'Unknown'
        [void] [System.IO.Directory]::CreateDirectory($Stage, $security)
        $stageState = 'Left'
        Assert-StageDescriptor $Stage
        foreach ($file in $files) {
            Write-NewFile $file.Path $file.Content
            # Held until the end. Others can read and run the file, but not write or replace it.
            $file.Held = Open-ForReading $file.Path
        }

        $start = [System.Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $ManagerPath
        $start.Arguments = $PayloadSha256
        $start.WorkingDirectory = $Stage
        # Shares this console instead of a pipe: if this script ended first, a broken pipe could
        # disturb the manager while it stops the service. Its exit code carries the result.
        $start.UseShellExecute = $false
        $start.EnvironmentVariables.Clear()
        $start.EnvironmentVariables.Add('SystemRoot', $windows)
        $start.EnvironmentVariables.Add('windir', $windows)
        $start.EnvironmentVariables.Add('SystemDrive', 'C:')
        $start.EnvironmentVariables.Add('PATH', $system + ';' + $windows)
        $start.EnvironmentVariables.Add('TEMP', $Stage)
        $start.EnvironmentVariables.Add('TMP', $Stage)

        $step = 'Recheck'
        Assert-Stage

        # From here on an exception does not tell whether the manager ran.
        $step = 'Start'
        $managerState = 'Unknown'
        $process = [System.Diagnostics.Process]::Start($start)
        $managerState = 'Running'

        $step = 'Watch'
        if (-not $process.WaitForExit($TimeLimitMilliseconds)) {
            # Never let closing this console cut short the manager's stop sequence.
            # The outer observer can report a timeout without killing either process.
            $step = 'TimedOut'
            try { [Console]::Out.WriteLine('launch.timeout=True') } catch { }
            $process.WaitForExit()
            throw 'Manager exceeded the observation deadline.'
        }
        $managerExitCode = $process.ExitCode
        $managerState = 'Exited'
        $reported = Test-ManagerExitCode $managerExitCode
        Assert $reported
        $step = 'Completed'
    }
    catch {
        # The step and the line say where it ended. The message may contain paths.
        if ($_.Exception.Data.Contains('Line')) { $line = $_.Exception.Data['Line'] }
        elseif ($null -ne $_.InvocationInfo) { $line = $_.InvocationInfo.ScriptLineNumber }
    }

    # An unknown result leaves everything in place: the manager may still run, or needs a look.
    if ($stageState -ceq 'Left' -and ($managerState -ceq 'NotStarted' -or $reported)) {
        try {
            Assert-Stage
            foreach ($file in $files) { $file.Held.Dispose() }
            [System.IO.File]::Delete($ManagerPath)
            [System.IO.File]::Delete($PayloadPath)
            # Not recursive: fails if anything else has appeared.
            [System.IO.Directory]::Delete($Stage, $false)
            $stageState = 'Removed'
        }
        catch { }
    }
}
finally {
    foreach ($file in $files) { if ($null -ne $file.Held) { $file.Held.Dispose() } }
}

$exitCode = Get-LaunchExitCode -StartAttempted ($managerState -cne 'NotStarted') -Reported $reported `
    -ManagerExitCode $managerExitCode -StageState $stageState `
    -Step ([Array]::IndexOf($PreparationSteps, $step) + 1) -Line $line
try {
    [Console]::Out.WriteLine('launch.step=' + $step)
    [Console]::Out.WriteLine('launch.line=' + $line)
    [Console]::Out.WriteLine('launch.manager=' + $managerState)
    if ($managerState -ceq 'Exited') {
        [Console]::Out.WriteLine('launch.managerExitCode=0x' + $managerExitCode.ToString('X8'))
    }
    [Console]::Out.WriteLine('launch.stage=' + $stageState)
    [Console]::Out.WriteLine('launch.exitCode=0x' + $exitCode.ToString('X8'))
}
catch { } # Only a display. An uncaught error would replace the exit code.
exit $exitCode
