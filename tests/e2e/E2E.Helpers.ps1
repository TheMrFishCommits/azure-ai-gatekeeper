<#
.SYNOPSIS
    Helper functions for the end-to-end install job in .github/workflows/ci.yml.
.DESCRIPTION
    FOR DISPOSABLE CI MACHINES ONLY. The functions here create a local user account,
    grant it a logon right, register scheduled tasks and read the product's folders.
    Dot-source this file; it defines functions and changes nothing when loaded.
    Must run under Windows PowerShell 5.1 and PowerShell 7.

    Nothing in this file is used by the product, and nothing here replaces a product
    check: the assertions read back what the real installer, service, agent and
    uninstaller did.
#>

$script:E2EFailures = @()

$script:E2ESidSystem = 'S-1-5-18'
$script:E2ESidAdministrators = 'S-1-5-32-544'
$script:E2ESidUsers = 'S-1-5-32-545'

function Assert-E2E {
    <# Records one check. Failures are collected and thrown together by Complete-E2EStep. #>
    param([Parameter(Mandatory = $true)][AllowNull()]$Condition, [Parameter(Mandatory = $true)][string]$Message)
    if ($Condition) {
        Write-Host "  ok    $Message"
    } else {
        Write-Host "  FAIL  $Message"
        $script:E2EFailures += $Message
    }
}

function Assert-E2EEqual {
    param([AllowNull()]$Actual, [AllowNull()]$Expected, [Parameter(Mandatory = $true)][string]$Message)
    $same = ([string]$Actual -ceq [string]$Expected)
    if ($same) {
        Write-Host "  ok    $Message ($Actual)"
    } else {
        Write-Host "  FAIL  $Message (expected '$Expected', got '$Actual')"
        $script:E2EFailures += "$Message (expected '$Expected', got '$Actual')"
    }
}

function Complete-E2EStep {
    <# Throws if any check of the current step failed. Call it last in every step. #>
    if ($script:E2EFailures.Count -gt 0) {
        throw ("$($script:E2EFailures.Count) check(s) failed:`n  - " + ($script:E2EFailures -join "`n  - "))
    }
    Write-Host "All checks of this step passed."
    # The runner ends a step with the exit code of the last native program; tools such
    # as robocopy use non-zero codes for success.
    $global:LASTEXITCODE = 0
}

function Wait-E2E {
    <# Polls a script block until it returns something true or the time is up. #>
    param([Parameter(Mandatory = $true)][scriptblock]$Condition, [int]$TimeoutSeconds = 30, [int]$IntervalMilliseconds = 500)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        $value = & $Condition
        if ($value) { return $value }
        if ((Get-Date) -ge $deadline) { return $null }
        Start-Sleep -Milliseconds $IntervalMilliseconds
    }
}

# ---------------------------------------------------------------------------
# Access lists
# ---------------------------------------------------------------------------

function Get-E2EAclSummary {
    <#
    Owner SID, whether inheritance is switched off, and every access entry as
    "<Allow|Deny> <sid> 0x<mask> <inheritance flags>/<propagation flags>".
    #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $entries = @()
    foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
        $entries += ('{0} {1} 0x{2:X} {3}/{4}' -f $rule.AccessControlType, $rule.IdentityReference.Value,
            [int]$rule.FileSystemRights, ($rule.InheritanceFlags -replace ' ', ''), ($rule.PropagationFlags -replace ' ', ''))
    }
    return [pscustomobject]@{
        Owner     = $acl.GetOwner($sidType).Value
        Protected = $acl.AreAccessRulesProtected
        Entries   = @($entries | Sort-Object)
    }
}

function Assert-E2EAcl {
    <#
    Requires: owner Administrators, inheritance switched off, and exactly the given
    entries. With -AllowInherited, inheritance may be on and inheritance flags are not
    compared (for files the service creates later inside a protected folder).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$Expected,
        [switch]$AllowInherited
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        Assert-E2E $false "'$Path' exists (needed for its access list check)"
        return
    }
    $summary = Get-E2EAclSummary -Path $Path
    $actual = $summary.Entries
    $wanted = @($Expected | Sort-Object)
    if ($AllowInherited) {
        $actual = @($actual | ForEach-Object { ($_ -split ' ')[0..2] -join ' ' } | Sort-Object -Unique)
        $wanted = @($wanted | ForEach-Object { ($_ -split ' ')[0..2] -join ' ' } | Sort-Object -Unique)
        Assert-E2E (@($script:E2ESidAdministrators, $script:E2ESidSystem) -contains $summary.Owner) `
            "'$Path' is owned by Administrators or SYSTEM ($($summary.Owner))"
    } else {
        Assert-E2EEqual $summary.Owner $script:E2ESidAdministrators "'$Path' is owned by Administrators"
        Assert-E2E $summary.Protected "'$Path' does not inherit permissions from its parent"
    }
    Assert-E2EEqual ($actual -join '; ') ($wanted -join '; ') "'$Path' has exactly the documented access entries"
}

# ---------------------------------------------------------------------------
# A throw-away standard user and tasks that run as that user
# ---------------------------------------------------------------------------

function New-E2ERandomPassword {
    <# 24 random bytes as text, with a prefix that satisfies the complexity rules. Never print the result. #>
    $bytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ('Gk1!' + [Convert]::ToBase64String($bytes))
}

function Grant-E2ELogonAsBatchJob {
    <#
    Gives one account the "Log on as a batch job" right, which Task Scheduler needs to
    start a task for an account that is not logged on. Test scaffolding: a real user gets
    the agent from the logon task in an interactive session and needs no such right.
    #>
    param([Parameter(Mandatory = $true)][string]$Sid)
    if (-not ('GkE2E.Lsa' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace GkE2E
{
    public static class Lsa
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct LSA_UNICODE_STRING
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LSA_OBJECT_ATTRIBUTES
        {
            public int Length;
            public IntPtr RootDirectory;
            public IntPtr ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor;
            public IntPtr SecurityQualityOfService;
        }

        [DllImport("advapi32.dll")]
        private static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attributes, uint access, out IntPtr policy);

        [DllImport("advapi32.dll")]
        private static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, LSA_UNICODE_STRING[] rights, uint count);

        [DllImport("advapi32.dll")]
        private static extern uint LsaClose(IntPtr handle);

        [DllImport("advapi32.dll")]
        private static extern int LsaNtStatusToWinError(uint status);

        public static void AddRight(string sidText, string right)
        {
            SecurityIdentifier sid = new SecurityIdentifier(sidText);
            byte[] sidBytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(sidBytes, 0);

            LSA_OBJECT_ATTRIBUTES attributes = new LSA_OBJECT_ATTRIBUTES();
            attributes.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
            IntPtr policy;
            // POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES
            uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, 0x00000810, out policy);
            if (status != 0) { throw new Win32Exception(LsaNtStatusToWinError(status)); }
            IntPtr buffer = Marshal.StringToHGlobalUni(right);
            try
            {
                LSA_UNICODE_STRING[] rights = new LSA_UNICODE_STRING[1];
                rights[0].Buffer = buffer;
                rights[0].Length = (ushort)(right.Length * 2);
                rights[0].MaximumLength = (ushort)((right.Length + 1) * 2);
                status = LsaAddAccountRights(policy, sidBytes, rights, 1);
                if (status != 0) { throw new Win32Exception(LsaNtStatusToWinError(status)); }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
                LsaClose(policy);
            }
        }
    }
}
'@
    }
    [GkE2E.Lsa]::AddRight($Sid, 'SeBatchLogonRight')
}

function New-E2EStandardUser {
    <#
    Creates a local account that is a member of Users and of nothing else, lets it log on
    as a batch job (unless -NoBatchLogonRight), and returns its SID. The password is used
    and not stored or printed.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][string]$Password,
        [string]$Description = 'End-to-end install test (throw-away)',
        [switch]$NoBatchLogonRight
    )
    $secure = ConvertTo-SecureString -String $Password -AsPlainText -Force
    $user = New-LocalUser -Name $UserName -Password $secure -PasswordNeverExpires -AccountNeverExpires `
        -UserMayNotChangePassword -Description $Description -ErrorAction Stop
    $sid = $user.SID.Value
    $members = @(Get-LocalGroupMember -SID $script:E2ESidUsers -ErrorAction SilentlyContinue | ForEach-Object { $_.SID.Value })
    if ($members -notcontains $sid) {
        Add-LocalGroupMember -SID $script:E2ESidUsers -Member $UserName -ErrorAction Stop
    }
    if (-not $NoBatchLogonRight) { Grant-E2ELogonAsBatchJob -Sid $sid }
    return $sid
}

function Invoke-E2EScript {
    <#
    Runs a PowerShell script file in a new Windows PowerShell 5.1 process (the shell
    Install-Windows.cmd and Uninstall-Windows.cmd start), prints what it wrote and returns
    its exit code and output. Standard output and standard error are kept in
    <LogBase>.out.log and <LogBase>.err.log.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Script,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $true)][string]$LogBase
    )
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $all = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Script) + $Arguments
    $quoted = @()
    foreach ($a in $all) {
        if ($a -match '"') { throw "Invoke-E2EScript does not pass arguments that contain a quote: $a" }
        if ($a -eq '' -or $a -match '\s') { $quoted += ('"' + $a + '"') } else { $quoted += $a }
    }
    $outFile = "$LogBase.out.log"
    $errFile = "$LogBase.err.log"
    Write-Host "> powershell.exe $($quoted -join ' ')"
    $process = Start-Process -FilePath $psExe -ArgumentList ($quoted -join ' ') -Wait -PassThru -NoNewWindow `
        -WorkingDirectory $env:SystemRoot -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    $out = Read-E2ETextFile -Path $outFile
    $err = Read-E2ETextFile -Path $errFile
    Write-Host $out
    if ($err.Trim()) {
        Write-Host '--- standard error ---'
        Write-Host $err
    }
    Write-Host "> exit code $($process.ExitCode)"
    return [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $out; Error = $err }
}

function Register-E2EUserTask {
    <#
    Registers a task that runs one command line as a given local account with its
    standard (not elevated) token, whether or not that account is logged on. The task
    has no trigger; it is started with Start-ScheduledTask.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][string]$Password,
        [Parameter(Mandatory = $true)][string]$Execute,
        [string]$Arguments = '',
        [string]$WorkingDirectory = ''
    )
    $actionArgs = @{ Execute = $Execute }
    if ($Arguments) { $actionArgs['Argument'] = $Arguments }
    if ($WorkingDirectory) { $actionArgs['WorkingDirectory'] = $WorkingDirectory }
    $action = New-ScheduledTaskAction @actionArgs
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew
    try {
        Register-ScheduledTask -TaskName $TaskName -Action $action -Settings $settings `
            -User "$env:COMPUTERNAME\$UserName" -Password $Password -RunLevel Limited -Force -ErrorAction Stop | Out-Null
    } catch {
        # The message of the original error is passed on; the parameters are not.
        throw "Registering task '$TaskName' for '$UserName' failed: $($_.Exception.Message)"
    }
}

function Register-E2EInteractiveUserTask {
    <#
    Registers a task that runs one command line as a given local account in that account's
    interactive session ("run only when the user is logged on"): no password is stored,
    and the task runs only while the account is logged on, in its desktop session. The task
    has no trigger; it is started with Start-ScheduledTask.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][string]$Execute,
        [string]$Arguments = '',
        [string]$WorkingDirectory = ''
    )
    $actionArgs = @{ Execute = $Execute }
    if ($Arguments) { $actionArgs['Argument'] = $Arguments }
    if ($WorkingDirectory) { $actionArgs['WorkingDirectory'] = $WorkingDirectory }
    $action = New-ScheduledTaskAction @actionArgs
    $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$UserName" -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
}

function Start-E2EAsUser {
    <#
    Starts one command line as a test user, through the task registered for that purpose
    (it executes <ControlDir>\<RunFile>), and returns without waiting. Standard output and
    standard error go to <OutDir>\<Id>.log. Pass the result to Wait-E2EAsUser.

    <ControlDir> is writable by administrators only, so the test user cannot change what
    the task runs; <OutDir> is where the test user may write.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$CommandLine,
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][string]$ControlDir,
        [Parameter(Mandatory = $true)][string]$OutDir,
        [string]$RunFile = 'run.cmd'
    )
    $logFile = Join-Path $OutDir "$Id.log"
    $exitFile = Join-Path $OutDir "$Id.exit"
    foreach ($f in @($logFile, $exitFile)) {
        if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    }
    $lines = @(
        '@echo off',
        ('{0} > "{1}" 2>&1 < NUL' -f $CommandLine, $logFile),
        # Redirection first: "echo 0> file" would redirect handle 0 instead of writing "0".
        ('> "{0}" echo %errorlevel%' -f $exitFile)
    )
    [System.IO.File]::WriteAllLines((Join-Path $ControlDir $RunFile), $lines, [System.Text.Encoding]::ASCII)
    Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    return [pscustomobject]@{ Id = $Id; TaskName = $TaskName; LogFile = $logFile; ExitFile = $exitFile }
}

function Wait-E2EAsUser {
    <# Waits for a command started with Start-E2EAsUser; returns its exit code and output text. #>
    param([Parameter(Mandatory = $true)]$Run, [int]$TimeoutSeconds = 180)
    $exitFile = $Run.ExitFile
    $done = Wait-E2E -TimeoutSeconds $TimeoutSeconds -Condition { (Read-E2ETextFile -Path $exitFile).Trim() -match '^-?\d+$' }
    if (-not $done) {
        $info = Get-ScheduledTaskInfo -TaskName $Run.TaskName -ErrorAction SilentlyContinue
        $state = (Get-ScheduledTask -TaskName $Run.TaskName -ErrorAction SilentlyContinue).State
        $partial = Read-E2ETextFile -Path $Run.LogFile
        throw ("Command '$($Run.Id)' run as a test user did not finish within $TimeoutSeconds s " +
            "(task state: $state; last task result: 0x{0:X}). Output so far:`n{1}" -f [int64]$info.LastTaskResult, $partial)
    }
    $exitCode = [int]((Read-E2ETextFile -Path $exitFile).Trim())
    return [pscustomobject]@{ ExitCode = $exitCode; Output = (Read-E2ETextFile -Path $Run.LogFile) }
}

function Invoke-E2EAsUser {
    <# Start-E2EAsUser followed by Wait-E2EAsUser: runs one command line as a test user and waits for it. #>
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$CommandLine,
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][string]$ControlDir,
        [Parameter(Mandatory = $true)][string]$OutDir,
        [string]$RunFile = 'run.cmd',
        [int]$TimeoutSeconds = 180
    )
    $run = Start-E2EAsUser -Id $Id -CommandLine $CommandLine -TaskName $TaskName -ControlDir $ControlDir -OutDir $OutDir -RunFile $RunFile
    return (Wait-E2EAsUser -Run $run -TimeoutSeconds $TimeoutSeconds)
}

# ---------------------------------------------------------------------------
# Processes, pipes, HTTP
# ---------------------------------------------------------------------------

function Get-E2EProcessOwnerSid {
    param([Parameter(Mandatory = $true)]$CimProcess)
    $owner = Invoke-CimMethod -InputObject $CimProcess -MethodName GetOwnerSid -ErrorAction SilentlyContinue
    if ($owner -and $owner.ReturnValue -eq 0) { return [string]$owner.Sid }
    return ''
}

function Get-E2EGatekeeperProcesses {
    <# Python processes whose command line runs "-m azure_ai_gatekeeper ... <Command>". #>
    param([Parameter(Mandatory = $true)][ValidateSet('agent', 'service')][string]$Command)
    $result = @()
    $all = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue)
    foreach ($p in $all) {
        $cl = [string]$p.CommandLine
        if ($cl -match '-m\s+azure_ai_gatekeeper(\s|$)' -and $cl -match "\s$Command(\s|$)") {
            $result += [pscustomobject]@{
                ProcessId       = $p.ProcessId
                ParentProcessId = $p.ParentProcessId
                Name            = $p.Name
                SessionId       = $p.SessionId
                OwnerSid        = (Get-E2EProcessOwnerSid -CimProcess $p)
                Executable      = $p.ExecutablePath
                CreationDate    = $p.CreationDate
                CommandLine     = $cl
            }
        }
    }
    return $result
}

function Test-E2EPipeExists {
    <# True if a named pipe with exactly this name exists. Lists the pipe folder; never opens the pipe. #>
    param([Parameter(Mandatory = $true)][string]$Name)
    try {
        $names = @([System.IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { $_.Substring('\\.\pipe\'.Length) })
    } catch {
        $names = @(Get-ChildItem -Path '\\.\pipe\' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    }
    return ($names -contains $Name)
}

function Invoke-E2EHealth {
    <# Calls the health endpoint; returns the parsed answer or $null. #>
    param([int]$Port = 4000)
    try {
        return (Invoke-RestMethod -Uri "http://127.0.0.1:$Port/_proxy/health" -TimeoutSec 5 -UseBasicParsing)
    } catch {
        return $null
    }
}

function Read-E2ETextFile {
    <# File content as one string ('' if the file is missing or empty). #>
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '' }
    $text = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
    if ($null -eq $text) { return '' }
    return [string]$text
}

function Read-E2EFileBytes {
    <#
    The bytes of a file that another process may hold open for writing (NSSM keeps the
    service's log files open; File.ReadAllBytes refuses to share with a writer).
    #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $buffer = New-Object System.IO.MemoryStream
        $stream.CopyTo($buffer)
        return , $buffer.ToArray()
    } finally { $stream.Dispose() }
}

function Get-E2EBytesHash {
    <# SHA-256 (base64) of the first $Count bytes. #>
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes, [Parameter(Mandatory = $true)][int64]$Count)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToBase64String($sha.ComputeHash($Bytes, 0, [int]$Count)) } finally { $sha.Dispose() }
}

function Get-E2EServiceLogBaseline {
    <#
    Length and SHA-256 of every service log file now, for Get-E2EServiceLogText -Baseline
    and Test-E2EServiceLogKept.
    #>
    param([Parameter(Mandatory = $true)][string]$LogDir)
    $baseline = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $LogDir -File -ErrorAction SilentlyContinue)) {
        $bytes = Read-E2EFileBytes -Path $f.FullName
        $baseline[$f.Name] = @{ Length = [int64]$bytes.Length; Sha256 = (Get-E2EBytesHash -Bytes $bytes -Count $bytes.Length) }
    }
    return $baseline
}

function Get-E2EServiceLogText {
    <#
    Everything the service has logged (NSSM writes its standard error and output to files).
    With -Baseline (from Get-E2EServiceLogBaseline), only what was written since: NSSM
    appends to the files of an earlier installation, and renames them when it rotates them
    at a start. A file that starts with what the baseline recorded for any file (under its
    name or, rotated, under another) is read from the end of that content; any other file
    is read whole.
    #>
    param([Parameter(Mandatory = $true)][string]$LogDir, [hashtable]$Baseline = $null)
    $text = ''
    foreach ($f in @(Get-ChildItem -LiteralPath $LogDir -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
        $bytes = [byte[]]@()
        try { $bytes = Read-E2EFileBytes -Path $f.FullName } catch { Write-Host "        cannot read $($f.Name): $($_.Exception.Message)"; continue }
        $offset = [int64]0
        if ($null -ne $Baseline) {
            foreach ($before in $Baseline.Values) {
                if ($before.Length -gt $offset -and $bytes.Length -ge $before.Length -and
                    (Get-E2EBytesHash -Bytes $bytes -Count $before.Length) -eq $before.Sha256) {
                    $offset = $before.Length
                }
            }
        }
        if ($bytes.Length -gt $offset) {
            $text += [System.Text.Encoding]::UTF8.GetString($bytes, [int]$offset, [int]($bytes.Length - $offset))
        }
    }
    return $text
}

function Test-E2EServiceLogKept {
    <#
    Whether what a baseline file held is still in the log folder: at the start of the file
    of that name, or of another one (NSSM of 0.1.0 rotates files on start, renaming them).
    #>
    param([Parameter(Mandatory = $true)][string]$LogDir, [Parameter(Mandatory = $true)][hashtable]$Entry)
    foreach ($f in @(Get-ChildItem -LiteralPath $LogDir -File -ErrorAction SilentlyContinue)) {
        if ($f.Length -lt $Entry.Length) { continue }
        $bytes = Read-E2EFileBytes -Path $f.FullName
        if ($bytes.Length -ge $Entry.Length -and (Get-E2EBytesHash -Bytes $bytes -Count $Entry.Length) -eq $Entry.Sha256) { return $true }
    }
    return $false
}

function Get-E2ESha256Hex {
    <# SHA-256 of a string's UTF-8 bytes, as lower-case hex (what the stand-ins record instead of values). #>
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
    } finally { $sha.Dispose() }
    return (-join ($hash | ForEach-Object { $_.ToString('x2') }))
}

function Read-E2EJsonLines {
    <# One object per non-empty line of a JSON-lines file (none if the file is missing). #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $result = @()
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        foreach ($line in @(Get-Content -LiteralPath $Path -Encoding UTF8)) {
            if ($line.Trim()) { $result += ($line | ConvertFrom-Json) }
        }
    }
    return $result
}

function ConvertFrom-E2ELoginOutput {
    <#
    Splits what 'azure-ai-gatekeeper login' printed with the device code flow: the
    instructions (Text, everything before the first line that starts with '{') and the
    JSON answer it printed when the sign-in ended (Json; $null if there is none).
    #>
    param([AllowEmptyString()][string]$Output)
    $text = [string]$Output
    $m = [regex]::Match($text, '(?m)^\{')
    if (-not $m.Success) { return [pscustomobject]@{ Text = $text; Json = $null } }
    $json = $null
    try { $json = $text.Substring($m.Index) | ConvertFrom-Json } catch { Write-Host 'the login output does not end with JSON' }
    return [pscustomobject]@{ Text = $text.Substring(0, $m.Index); Json = $json }
}

# ---------------------------------------------------------------------------
# Name resolution for the stand-in sign-in service
# ---------------------------------------------------------------------------

$script:E2EHostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$script:E2EHostsTag = '# azure-ai-gatekeeper e2e stand-in'

function Add-E2EHostsEntries {
    <#
    Points a host name at the loopback addresses for this machine (hosts file), tagged so
    that Remove-E2EHostsEntries takes out exactly these lines. FOR DISPOSABLE CI MACHINES ONLY.
    #>
    param([Parameter(Mandatory = $true)][string]$HostName)
    $lines = @("127.0.0.1 $HostName $script:E2EHostsTag", "::1 $HostName $script:E2EHostsTag")
    $existing = [System.IO.File]::ReadAllText($script:E2EHostsFile)
    $prefix = ''
    if ($existing.Length -gt 0 -and -not $existing.EndsWith("`n")) { $prefix = "`r`n" }
    [System.IO.File]::AppendAllText($script:E2EHostsFile, $prefix + ($lines -join "`r`n") + "`r`n", [System.Text.Encoding]::ASCII)
    & "$env:SystemRoot\System32\ipconfig.exe" /flushdns | Out-Null
}

function Remove-E2EHostsEntries {
    <# Removes the lines Add-E2EHostsEntries added. #>
    if (-not (Test-Path -LiteralPath $script:E2EHostsFile -PathType Leaf)) { return }
    $kept = @([System.IO.File]::ReadAllLines($script:E2EHostsFile) | Where-Object { -not $_.EndsWith($script:E2EHostsTag) })
    [System.IO.File]::WriteAllLines($script:E2EHostsFile, [string[]]$kept, [System.Text.Encoding]::ASCII)
    & "$env:SystemRoot\System32\ipconfig.exe" /flushdns | Out-Null
}

function Set-E2EStandinControl {
    <#
    Writes the control file of the stand-in sign-in service (tests\e2e\standin_idp.py,
    --control): it applies from the stand-in's next request on. The file is replaced in
    one operation, so the stand-in never reads half of it.
    #>
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][hashtable]$Settings)
    $json = $Settings | ConvertTo-Json -Compress
    $tmp = "$Path.tmp"
    [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        # [NullString]::Value: PowerShell would pass $null to a string parameter as "".
        [System.IO.File]::Replace($tmp, $Path, [NullString]::Value)
    } else {
        [System.IO.File]::Move($tmp, $Path)
    }
    Write-Host "        stand-in sign-in service now: $json"
}

# ---------------------------------------------------------------------------
# A real desktop logon: Remote Desktop from this machine to itself
# ---------------------------------------------------------------------------

function Initialize-E2EWts {
    if ('GkE2E.Wts' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace GkE2E
{
    public class WtsSession
    {
        public int SessionId;
        public string WinStation;
        public string State;
        public string UserName;
        public string Domain;
    }

    public static class Wts
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO
        {
            public int SessionId;
            public IntPtr pWinStationName;
            public int State;
        }

        [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", SetLastError = true)]
        private static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr info, out int count);

        [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
        private static extern bool WTSQuerySessionInformation(IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int bytes);

        [DllImport("wtsapi32.dll")]
        private static extern void WTSFreeMemory(IntPtr memory);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSLogoffSession(IntPtr server, int sessionId, bool wait);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        private static extern bool WTSDisconnectSession(IntPtr server, int sessionId, bool wait);

        private static readonly string[] States = { "Active", "Connected", "ConnectQuery", "Shadow", "Disconnected", "Idle", "Listen", "Reset", "Down", "Init" };

        private static string Query(int sessionId, int infoClass)
        {
            IntPtr buffer;
            int bytes;
            if (!WTSQuerySessionInformation(IntPtr.Zero, sessionId, infoClass, out buffer, out bytes)) { return ""; }
            try { return Marshal.PtrToStringUni(buffer) ?? ""; } finally { WTSFreeMemory(buffer); }
        }

        public static WtsSession[] List()
        {
            IntPtr info;
            int count;
            if (!WTSEnumerateSessions(IntPtr.Zero, 0, 1, out info, out count))
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
            List<WtsSession> result = new List<WtsSession>();
            try
            {
                int size = Marshal.SizeOf(typeof(WTS_SESSION_INFO));
                for (int i = 0; i < count; i++)
                {
                    WTS_SESSION_INFO s = (WTS_SESSION_INFO)Marshal.PtrToStructure(new IntPtr(info.ToInt64() + i * size), typeof(WTS_SESSION_INFO));
                    WtsSession item = new WtsSession();
                    item.SessionId = s.SessionId;
                    item.WinStation = Marshal.PtrToStringUni(s.pWinStationName) ?? "";
                    item.State = (s.State >= 0 && s.State < States.Length) ? States[s.State] : s.State.ToString();
                    item.UserName = Query(s.SessionId, 5);
                    item.Domain = Query(s.SessionId, 7);
                    result.Add(item);
                }
            }
            finally { WTSFreeMemory(info); }
            return result.ToArray();
        }

        public static bool Logoff(int sessionId)
        {
            return WTSLogoffSession(IntPtr.Zero, sessionId, true);
        }

        public static bool Disconnect(int sessionId, bool wait)
        {
            return WTSDisconnectSession(IntPtr.Zero, sessionId, wait);
        }
    }

    public static class Cred
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CREDENTIAL
        {
            public int Flags;
            public int Type;
            public string TargetName;
            public string Comment;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
            public int CredentialBlobSize;
            public IntPtr CredentialBlob;
            public int Persist;
            public int AttributeCount;
            public IntPtr Attributes;
            public string TargetAlias;
            public string UserName;
        }

        [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredWrite(ref CREDENTIAL credential, int flags);

        // A generic credential (CRED_TYPE_GENERIC), kept for this machine
        // (CRED_PERSIST_LOCAL_MACHINE): what "cmdkey /generic:<target>" stores, without the
        // password on a command line.
        public static void WriteGeneric(string target, string userName, string password)
        {
            byte[] blob = System.Text.Encoding.Unicode.GetBytes(password);
            IntPtr buffer = Marshal.AllocHGlobal(blob.Length);
            try
            {
                Marshal.Copy(blob, 0, buffer, blob.Length);
                CREDENTIAL c = new CREDENTIAL();
                c.Type = 1;
                c.TargetName = target;
                c.CredentialBlobSize = blob.Length;
                c.CredentialBlob = buffer;
                c.Persist = 2;
                c.UserName = userName;
                if (!CredWrite(ref c, 0)) { throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); }
            }
            finally
            {
                Marshal.Copy(new byte[blob.Length], 0, buffer, blob.Length);
                Array.Clear(blob, 0, blob.Length);
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}
'@
}

function Get-E2EWtsSessions {
    <# Every Windows session on this machine: id, window station, state, user and domain. #>
    Initialize-E2EWts
    return @([GkE2E.Wts]::List())
}

function Invoke-E2ELogoff {
    <# Logs a session off and waits until it is gone. #>
    param([Parameter(Mandatory = $true)][int]$SessionId)
    Initialize-E2EWts
    return [GkE2E.Wts]::Logoff($SessionId)
}

function Invoke-E2EDisconnect {
    <#
    Disconnects a session (what tsdiscon does): it stays logged on, without a client, and
    its processes keep running. -NoWait returns at once (for this process's own session).
    #>
    param([Parameter(Mandatory = $true)][int]$SessionId, [switch]$NoWait)
    Initialize-E2EWts
    return [GkE2E.Wts]::Disconnect($SessionId, -not $NoWait)
}

function Set-E2ERdpCredential {
    <#
    Stores the credential mstsc.exe uses for TERMSRV/<Address> in the runner account's
    credential store, as "cmdkey /generic:TERMSRV/<Address>" does, but through CredWrite,
    so that the password never appears on a command line. Remove it with
    "cmdkey /delete:TERMSRV/<Address>".
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Address,
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][string]$Password
    )
    Initialize-E2EWts
    [GkE2E.Cred]::WriteGeneric("TERMSRV/$Address", "$env:COMPUTERNAME\$UserName", $Password)
}

function Start-E2ERdpClient {
    <#
    Starts mstsc.exe /v:<Address> from this (the runner's) desktop session as <UserName>:
    Default.rdp names the account and the client's user name hint for that address is
    set, so the credential stored for TERMSRV/<Address> is used without a prompt.
    Returns the mstsc.exe process.
    #>
    param([Parameter(Mandatory = $true)][string]$Address, [Parameter(Mandatory = $true)][string]$UserName)
    [void](Write-E2EDefaultRdpFile -UserName $UserName)
    $hint = "HKCU:\Software\Microsoft\Terminal Server Client\Servers\$Address"
    New-Item -Path $hint -Force | Out-Null
    Set-ItemProperty -LiteralPath $hint -Name 'UsernameHint' -Value "$env:COMPUTERNAME\$UserName" -Type String
    return (Start-Process -FilePath "$env:SystemRoot\System32\mstsc.exe" -ArgumentList "/v:$Address" -PassThru)
}

function Write-E2ERdpDiagnostics {
    <# What explains a Remote Desktop logon that did not happen: client processes, sessions, failed logons, Remote Desktop events. #>
    param([Parameter(Mandatory = $true)][datetime]$Since, [string]$Screenshot = '')
    if ($Screenshot) { Save-E2EScreenshot -Path $Screenshot }
    Get-Process -Name mstsc, CredentialUIBroker, consent -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "        process $($_.ProcessName) ($($_.Id)) session $($_.SessionId) window '$($_.MainWindowTitle)'" }
    Write-E2ESessions -Label 'Sessions'
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $Since } -ErrorAction SilentlyContinue | Select-Object -First 5 | ForEach-Object {
        $x = [xml]$_.ToXml(); $d = @{}; foreach ($e in @($x.Event.EventData.Data)) { $d[[string]$e.Name] = [string]$e.InnerText }
        Write-Host "        failed logon: account $($d['TargetUserName']), type $($d['LogonType']), status $($d['Status']), sub-status $($d['SubStatus'])"
    }
    foreach ($log in @('Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational')) {
        Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $Since } -ErrorAction SilentlyContinue | Select-Object -First 20 | ForEach-Object {
            $m = ($_.Message -replace '\s+', ' ')
            Write-Host "        [$log $($_.Id) $($_.TimeCreated.ToString('HH:mm:ss'))] $($m.Substring(0, [Math]::Min(240, $m.Length)))"
        }
    }
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $Since; Level = 1, 2, 3 } -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object {
        $m = ($_.Message -replace '\s+', ' ')
        Write-Host "        [Application $($_.ProviderName) $($_.Id) $($_.TimeCreated.ToString('HH:mm:ss'))] $($m.Substring(0, [Math]::Min(240, $m.Length)))"
    }
}

function Write-E2ERdpSettings {
    <# The Remote Desktop settings that limit sessions and connections (registry and policy), for the log. #>
    $keys = @(
        'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server',
        'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services')
    $names = 'fDenyTSConnections|fSingleSessionPerUser|MaxInstanceCount|fInheritMaxSessionTime|MaxConnectionTime|MaxDisconnectionTime|MaxIdleTime|UserAuthentication|SecurityLayer|MaxSessions|fAllowToGetHelp|TSAppCompat|TSServerDrainMode|fEnableWinStation'
    foreach ($key in $keys) {
        $item = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        if (-not $item) { Write-Host "        $key : (none)"; continue }
        $values = @($item.PSObject.Properties | Where-Object { $_.Name -match "^($names)$" } | ForEach-Object { "$($_.Name)=$($_.Value)" })
        Write-Host "        $key : $($values -join ', ')"
    }
}

function Wait-E2ERdpLogon {
    <#
    Waits until <UserName> has an active session, watching the mstsc.exe process that was
    started for it: if that client exits first, says when and with which exit code, and
    keeps a screenshot (screenshots are also kept 3 and 12 seconds after the start).
    Returns the session or $null.
    #>
    param(
        [Parameter(Mandatory = $true)]$Client,
        [Parameter(Mandatory = $true)][string]$UserName,
        [int]$TimeoutSeconds = 150,
        [string]$ScreenshotBase = ''
    )
    $started = Get-Date
    $deadline = $started.AddSeconds($TimeoutSeconds)
    $shots = @(3, 12)
    $exitedAt = $null
    while ((Get-Date) -lt $deadline) {
        $s = @(Get-E2EWtsSessions | Where-Object { $_.UserName -eq $UserName -and $_.State -eq 'Active' }) | Select-Object -First 1
        if ($s) { return $s }
        $elapsed = ((Get-Date) - $started).TotalSeconds
        if ($ScreenshotBase -and $shots.Count -gt 0 -and $elapsed -ge $shots[0]) {
            Save-E2EScreenshot -Path ("{0}-{1}s.png" -f $ScreenshotBase, $shots[0])
            $shots = @($shots | Select-Object -Skip 1)
        }
        if (-not $exitedAt -and $Client.HasExited) {
            $exitedAt = Get-Date
            Write-Host ("        mstsc.exe ({0}) exited after {1:N1} s with exit code {2}" -f $Client.Id, ($exitedAt - $started).TotalSeconds, $Client.ExitCode)
            if ($ScreenshotBase) { Save-E2EScreenshot -Path "$ScreenshotBase-client-exited.png" }
        }
        # A client that has gone gets a little time for a session that is still being set up.
        if ($exitedAt -and ((Get-Date) - $exitedAt).TotalSeconds -gt 15) { return $null }
        Start-Sleep -Seconds 1
    }
    return $null
}

function Get-E2EDeskUsers {
    <#
    The two desktop users of the sessions job, from the job's environment: GK_USER_<k>,
    GK_ADDR_<k>, and once known GK_SID_<k>, GK_SESSION_<k>, GK_ACCOUNT_<k> (k = A, B).
    Run holds the parameters of Invoke-E2EAsUser for that user's "run only when the user
    is logged on" task (gk-e2e-run-a / gk-e2e-run-b).
    #>
    param([Parameter(Mandatory = $true)][string]$Work)
    $result = [ordered]@{}
    foreach ($k in @('A', 'B')) {
        $other = 'A'
        if ($k -eq 'A') { $other = 'B' }
        $lower = $k.ToLowerInvariant()
        $sid = [string][Environment]::GetEnvironmentVariable("GK_SID_$k")
        $session = [string][Environment]::GetEnvironmentVariable("GK_SESSION_$k")
        $sessionId = -1
        if ($session) { $sessionId = [int]$session }
        $result[$k] = [pscustomobject]@{
            Key     = $k
            Other   = $other
            Name    = [string][Environment]::GetEnvironmentVariable("GK_USER_$k")
            Address = [string][Environment]::GetEnvironmentVariable("GK_ADDR_$k")
            Sid     = $sid
            Session = $sessionId
            Account = [string][Environment]::GetEnvironmentVariable("GK_ACCOUNT_$k")
            Pipe    = "AzureAIGatekeeper-$sid"
            Run     = @{ TaskName = "gk-e2e-run-$lower"; RunFile = "run-$lower.cmd"; ControlDir = "$Work\ctl"; OutDir = "$Work\out" }
        }
    }
    return $result
}

function Get-E2EUserAgents {
    <#
    The agent processes of one account: all of them (Processes), their sorted IDs (Ids),
    and the ones whose parent is not one of them (Roots: one per agent started, the
    virtual environment's launcher, whose child is the interpreter).
    #>
    param([Parameter(Mandatory = $true)][string]$Sid)
    $all = @(Get-E2EGatekeeperProcesses -Command agent | Where-Object { $_.OwnerSid -eq $Sid })
    $ids = @($all | ForEach-Object { [int]$_.ProcessId } | Sort-Object)
    $roots = @($all | Where-Object { $ids -notcontains [int]$_.ParentProcessId })
    return [pscustomobject]@{ Processes = $all; Ids = $ids; Roots = $roots }
}

function Read-E2EJsonFile {
    <# A JSON file another process replaces now and then ($null if missing or unreadable after a few tries). #>
    param([Parameter(Mandatory = $true)][string]$Path)
    for ($i = 0; $i -lt 10; $i++) {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
        try { return ([System.IO.File]::ReadAllText($Path) | ConvertFrom-Json) } catch { Start-Sleep -Milliseconds 200 }
    }
    return $null
}

function Write-E2ESessions {
    param([string]$Label = 'Sessions')
    Write-Host "        $($Label):"
    foreach ($s in @(Get-E2EWtsSessions)) {
        Write-Host ("          {0,3}  {1,-14} {2,-12} {3}" -f $s.SessionId, $s.WinStation, $s.State, $(if ($s.UserName) { "$($s.Domain)\$($s.UserName)" } else { '' }))
    }
}

function Enable-E2ERemoteDesktop {
    <#
    Lets a standard account log on through Remote Desktop from this machine to itself.
    FOR DISPOSABLE CI MACHINES ONLY: switches Remote Desktop on, adds the account to Remote
    Desktop Users, and lets the client use a saved credential for TERMSRV/* with NTLM (a
    workgroup machine has no Kerberos). -WithoutNla switches Network Level Authentication off.
    #>
    param([Parameter(Mandatory = $true)][string]$UserName, [switch]$WithoutNla)
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    Set-ItemProperty -LiteralPath $ts -Name 'fDenyTSConnections' -Value 0 -Type DWord
    Set-ItemProperty -LiteralPath "$ts\WinStations\RDP-Tcp" -Name 'UserAuthentication' -Value $(if ($WithoutNla) { 0 } else { 1 }) -Type DWord
    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-555' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    if (-not ($members | Where-Object { $_ -like "*\$UserName" })) {
        Add-LocalGroupMember -SID 'S-1-5-32-555' -Member $UserName -ErrorAction Stop
    }
    $delegation = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation'
    foreach ($name in @('AllowSavedCredentials', 'AllowSavedCredentialsWhenNTLMOnly')) {
        New-Item -Path "$delegation\$name" -Force | Out-Null
        Set-ItemProperty -LiteralPath $delegation -Name $name -Value 1 -Type DWord
        Set-ItemProperty -LiteralPath "$delegation\$name" -Name '1' -Value 'TERMSRV/*' -Type String
    }
    Set-ItemProperty -LiteralPath $delegation -Name 'ConcatenateDefaults_AllowSaved' -Value 1 -Type DWord
    Set-ItemProperty -LiteralPath $delegation -Name 'ConcatenateDefaults_AllowSavedNTLMOnly' -Value 1 -Type DWord
    # The client of this (runner) account: connect although the server's certificate is self-signed.
    $client = 'HKCU:\Software\Microsoft\Terminal Server Client'
    New-Item -Path $client -Force | Out-Null
    Set-ItemProperty -LiteralPath $client -Name 'AuthenticationLevelOverride' -Value 0 -Type DWord
    $svc = Get-Service -Name 'TermService'
    if ($svc.Status -ne 'Running') { Start-Service -Name 'TermService' }
}

function Write-E2EDefaultRdpFile {
    <#
    Writes the settings mstsc.exe uses with /v: (Default.rdp in the runner account's
    Documents): no credential prompt, no server authentication prompt, no redirection.
    #>
    param([Parameter(Mandatory = $true)][string]$UserName, [switch]$WithoutCredSsp)
    $lines = @(
        'screen mode id:i:1', 'desktopwidth:i:1024', 'desktopheight:i:768', 'session bpp:i:16',
        "username:s:$env:COMPUTERNAME\$UserName",
        'prompt for credentials:i:0', 'promptcredentialonce:i:0', 'authentication level:i:0',
        "enablecredsspsupport:i:$(if ($WithoutCredSsp) { 0 } else { 1 })", 'negotiate security layer:i:1',
        'autoreconnection enabled:i:0', 'redirectclipboard:i:0', 'redirectprinters:i:0', 'redirectcomports:i:0',
        'redirectsmartcards:i:0', 'redirectdrives:i:0', 'drivestoredirect:s:', 'audiomode:i:2', 'audiocapturemode:i:0',
        'camerastoredirect:s:', 'devicestoredirect:s:', 'usbdevicestoredirect:s:', 'connection type:i:7',
        'networkautodetect:i:0', 'bandwidthautodetect:i:0', 'displayconnectionbar:i:0', 'administrative session:i:0')
    $documents = [Environment]::GetFolderPath('MyDocuments')
    New-Item -ItemType Directory -Path $documents -Force | Out-Null
    $path = Join-Path $documents 'Default.rdp'
    [System.IO.File]::WriteAllLines($path, $lines, [System.Text.Encoding]::Unicode)
    return $path
}

function Save-E2EScreenshot {
    <# A picture of this process's desktop, for the diagnostics (nothing secret is on it: prompts mask passwords). #>
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bitmap = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
        $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
        try {
            $graphics.CopyFromScreen($bounds.Left, $bounds.Top, 0, 0, $bitmap.Size)
            $bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
        } finally { $graphics.Dispose(); $bitmap.Dispose() }
        Write-Host "        screenshot ($($bounds.Width)x$($bounds.Height)) saved as $Path"
    } catch {
        Write-Host "        no screenshot: $($_.Exception.Message)"
    }
}

function Get-E2ETaskSchedulerEvents {
    <# Task Scheduler operational events for one task since a time, with their named data fields. #>
    param([Parameter(Mandatory = $true)][string]$TaskPath, [Parameter(Mandatory = $true)][datetime]$Since)
    $result = @()
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; StartTime = $Since } -ErrorAction SilentlyContinue)
    foreach ($e in $events) {
        $xml = [xml]$e.ToXml()
        $data = @{}
        foreach ($d in @($xml.Event.EventData.Data)) { if ($d -and $d.Name) { $data[[string]$d.Name] = [string]$d.InnerText } }
        if ($data['TaskName'] -eq $TaskPath) {
            $result += [pscustomobject]@{ Id = $e.Id; Time = $e.TimeCreated; Data = $data; Message = ($e.Message -replace '\s+', ' ') }
        }
    }
    return @($result | Sort-Object Time)
}

# ---------------------------------------------------------------------------
# Release folder
# ---------------------------------------------------------------------------

function Initialize-E2ERelease {
    <#
    What the README "Prerequisites" ask an administrator for, under a folder only
    administrators can write to: a machine-wide Python (a copy of the runner's Python),
    the release package (built wheel, scripts, lock file, tests\e2e) and nssm.exe from the
    pinned NSSM archive, checked by SHA-256 before anything is taken from it.
    Run from the repository checkout. Returns the version of the wheel and the SHA-256 of
    nssm.exe.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$Release,
        [Parameter(Mandatory = $true)][string]$PythonExe,
        [Parameter(Mandatory = $true)][string]$NssmPackageVersion,
        [Parameter(Mandatory = $true)][string]$NssmZipName,
        [Parameter(Mandatory = $true)][string]$NssmZipSha256,
        [string]$NssmExeSha256 = '',
        [Parameter(Mandatory = $true)][string]$DownloadDir
    )
    $ProgressPreference = 'SilentlyContinue'
    New-Item -ItemType Directory -Path $Root, $Release -Force | Out-Null

    # Python: the runner's Python sits in a folder standard users can write to, which the
    # installer refuses. A copy under Program Files stands in for a machine-wide installation.
    $pythonDir = Split-Path -Parent $PythonExe
    $basePrefix = (& python -c "import sys; print(sys.base_prefix)").Trim()
    & "$env:SystemRoot\System32\robocopy.exe" $basePrefix $pythonDir /E /NFL /NDL /NJH /NJS /NP /R:2 /W:1 | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copying Python from '$basePrefix' failed (robocopy exit code $LASTEXITCODE)." }
    $pythonVersion = (& $PythonExe -I -c "import sys, ssl, venv; print(sys.version.split()[0])").Trim()
    if ($LASTEXITCODE -ne 0) { throw "The copied Python does not start." }
    Write-Host "Python $pythonVersion copied from $basePrefix to $pythonDir"

    # The release: what the README says a release package holds, plus tests\e2e.
    foreach ($name in @('Install-Windows.cmd', 'Uninstall-Windows.cmd', 'Check-MyProxy.cmd', 'config.example.toml', 'README.md', 'LICENSE')) {
        Copy-Item -LiteralPath $name -Destination $Release
    }
    New-Item -ItemType Directory -Path "$Release\scripts", "$Release\requirements", "$Release\dist", "$Release\tools", "$Release\tests\e2e" -Force | Out-Null
    Copy-Item -Path 'scripts\*.ps1' -Destination "$Release\scripts"
    Copy-Item -Path 'requirements\agent.txt' -Destination "$Release\requirements"
    Copy-Item -Path 'tests\e2e\*' -Destination "$Release\tests\e2e"
    $wheels = @(Get-ChildItem -Path 'dist\azure_ai_gatekeeper-*.whl')
    if ($wheels.Count -ne 1) { throw "Expected exactly one wheel in dist\, found $($wheels.Count)." }
    Copy-Item -LiteralPath $wheels[0].FullName -Destination "$Release\dist"
    $version = ($wheels[0].Name -split '-')[1]

    # NSSM, pinned by version and verified by SHA-256 before anything is taken from it.
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $package = Join-Path $DownloadDir 'nssm-package.zip'
    $archivePath = Join-Path $DownloadDir $NssmZipName
    Invoke-WebRequest -Uri "https://community.chocolatey.org/api/v2/package/NSSM/$NssmPackageVersion" -OutFile $package -UseBasicParsing
    $zip = [System.IO.Compression.ZipFile]::OpenRead($package)
    try {
        $entry = @($zip.Entries | Where-Object { $_.FullName -eq "tools/$NssmZipName" })
        if ($entry.Count -ne 1) { throw "The NSSM package does not contain tools/$NssmZipName." }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry[0], $archivePath, $true)
    } finally { $zip.Dispose() }
    $archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($archiveHash -ne $NssmZipSha256) {
        throw "$NssmZipName has SHA-256 $archiveHash, expected $NssmZipSha256. Nothing was taken from it."
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
    try {
        $entry = @($zip.Entries | Where-Object { $_.FullName -match '(^|/)win64/nssm\.exe$' })
        if ($entry.Count -ne 1) { throw "Expected one win64/nssm.exe in $NssmZipName, found $($entry.Count)." }
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry[0], "$Release\tools\nssm.exe", $true)
    } finally { $zip.Dispose() }
    $nssmHash = (Get-FileHash -LiteralPath "$Release\tools\nssm.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "NSSM archive SHA-256 : $archiveHash (matches the pinned value)"
    Write-Host "nssm.exe SHA-256     : $nssmHash"
    if ($NssmExeSha256 -and $nssmHash -ne $NssmExeSha256) {
        throw "win64\nssm.exe has SHA-256 $nssmHash, expected $NssmExeSha256."
    }
    return [pscustomobject]@{ Version = $version; NssmSha256 = $nssmHash; PythonVersion = $pythonVersion }
}

function Get-E2EStandinRequests {
    <# The requests the stand-in gateway recorded, as objects. #>
    param([Parameter(Mandatory = $true)][string]$LogPath)
    $result = @()
    if (Test-Path -LiteralPath $LogPath -PathType Leaf) {
        foreach ($line in @(Get-Content -LiteralPath $LogPath)) {
            if ($line.Trim()) { $result += ($line | ConvertFrom-Json) }
        }
    }
    return $result
}

function Copy-E2EDiagnostics {
    <#
    Copies what helps to understand a failed run into one folder: service logs, the
    configuration (it holds made-up identifiers only), the stand-in's request log (header
    names only) and what the commands run as the test user printed. No passwords, tokens
    or private keys are written to any of these files.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Destination,
        [string]$DataDir = '',
        [string]$OutDir = '',
        [string]$ControlDir = ''
    )
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    if ($DataDir -and (Test-Path -LiteralPath $DataDir)) {
        $target = Join-Path $Destination 'data-folder'
        New-Item -ItemType Directory -Path $target -Force | Out-Null
        Copy-Item -Path (Join-Path $DataDir '*') -Destination $target -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($OutDir -and (Test-Path -LiteralPath $OutDir)) {
        $target = Join-Path $Destination 'test-user-output'
        New-Item -ItemType Directory -Path $target -Force | Out-Null
        Copy-Item -Path (Join-Path $OutDir '*') -Destination $target -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($ControlDir -and (Test-Path -LiteralPath $ControlDir)) {
        $target = Join-Path $Destination 'job'
        New-Item -ItemType Directory -Path $target -Force | Out-Null
        foreach ($f in @(Get-ChildItem -LiteralPath $ControlDir -File -ErrorAction SilentlyContinue)) {
            # The stand-in's private key stays where it is.
            if ($f.Extension -ieq '.key') { continue }
            Copy-Item -LiteralPath $f.FullName -Destination $target -Force -ErrorAction SilentlyContinue
        }
    }
}

# ---------------------------------------------------------------------------
# What an installation must look like
# ---------------------------------------------------------------------------

function Assert-E2EInstalledState {
    <#
    Reads back what the installer is documented to leave behind: the service, its
    process, the listener, the program folder, the data folder, the access lists and the
    logon task.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$InstallDir,
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][string]$Upstream,
        [Parameter(Mandatory = $true)][string]$NssmSha256,
        [Parameter(Mandatory = $true)][string]$PackageVersion,
        [string]$ServiceName = 'AzureAIGatekeeper',
        [string]$TaskName = 'AzureAIGatekeeper-UserAgent',
        # What an earlier installation left in the log files, from Get-E2EServiceLogBaseline.
        [hashtable]$ServiceLogBaseline = $null,
        # Log text of the earlier installation that may still be written after the baseline
        # (a regex); removed before the traceback check and reported.
        [string]$EarlierServiceLogPattern = ''
    )
    $sy = $script:E2ESidSystem
    $ba = $script:E2ESidAdministrators
    $bu = $script:E2ESidUsers
    $configPath = Join-Path $DataDir 'config.toml'
    $logDir = Join-Path $DataDir 'logs'

    Write-Host "Service"
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    Assert-E2E $svc "service '$ServiceName' exists"
    if ($svc) {
        Assert-E2EEqual $svc.StartName 'LocalSystem' 'service account'
        Assert-E2EEqual $svc.State 'Running' 'service state'
        Assert-E2EEqual $svc.StartMode 'Auto' 'service start mode'
        Assert-E2EEqual $svc.PathName ('"' + (Join-Path $InstallDir 'bin\nssm.exe') + '"') 'service program is the private NSSM copy, quoted'
        $params = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\Parameters" -ErrorAction SilentlyContinue
        Assert-E2EEqual $params.Application (Join-Path $InstallDir 'venv-service\Scripts\python.exe') 'NSSM starts the interpreter of the service environment'
        Assert-E2EEqual $params.AppParameters "-I -m azure_ai_gatekeeper --config $configPath service" 'NSSM passes the documented arguments'
        Assert-E2EEqual $params.AppDirectory $InstallDir 'service working directory'
    }
    $serviceProcesses = @(Get-E2EGatekeeperProcesses -Command service)
    Assert-E2E ($serviceProcesses.Count -ge 1) "a service process is running ($($serviceProcesses.Count) found)"
    foreach ($p in $serviceProcesses) {
        Assert-E2EEqual $p.OwnerSid $sy "service process $($p.ProcessId) ($($p.Executable)) runs as SYSTEM"
        Assert-E2EEqual $p.SessionId 0 "service process $($p.ProcessId) runs in session 0"
    }

    Write-Host "Health endpoint and listener"
    $health = Wait-E2E -TimeoutSeconds 30 -Condition { Invoke-E2EHealth -Port $Port }
    Assert-E2E $health "health endpoint answers on http://127.0.0.1:$Port/_proxy/health"
    if ($health) {
        Assert-E2EEqual $health.status 'ok' 'health status'
        Assert-E2EEqual $health.upstream $Upstream 'health reports the configured gateway'
        Assert-E2EEqual $health.version $PackageVersion 'health reports the version of the wheel that was installed'
    }
    $listeners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress } | Sort-Object -Unique)
    Assert-E2EEqual ($listeners -join ', ') '::1, 127.0.0.1' "port $Port is listened on at the loopback addresses only"

    Write-Host "Program folder"
    foreach ($relative in @(
            '.azure-ai-gatekeeper-install', 'config-path.txt', 'Check-MyProxy.cmd', 'Uninstall-Windows.cmd',
            'bin\nssm.exe', 'pkg\agent.txt', 'scripts\uninstall.ps1', 'scripts\Gatekeeper.Common.ps1',
            'venv-service\Scripts\python.exe', 'venv-service\pyvenv.cfg',
            'venv-agent\Scripts\python.exe', 'venv-agent\Scripts\pythonw.exe', 'venv-agent\pyvenv.cfg')) {
        Assert-E2E (Test-Path -LiteralPath (Join-Path $InstallDir $relative) -PathType Leaf) "program folder contains $relative"
    }
    $wheels = @(Get-ChildItem -LiteralPath (Join-Path $InstallDir 'pkg') -Filter 'azure_ai_gatekeeper-*.whl' -ErrorAction SilentlyContinue)
    Assert-E2EEqual $wheels.Count 1 'program folder contains one copy of the package wheel in pkg\'
    $nssmCopy = Join-Path $InstallDir 'bin\nssm.exe'
    if (Test-Path -LiteralPath $nssmCopy) {
        Assert-E2EEqual (Get-FileHash -LiteralPath $nssmCopy -Algorithm SHA256).Hash.ToLowerInvariant() $NssmSha256.ToLowerInvariant() 'bin\nssm.exe is the binary whose hash was pinned'
    }
    $pointer = (Read-E2ETextFile -Path (Join-Path $InstallDir 'config-path.txt')).Trim()
    Assert-E2EEqual $pointer $configPath 'config-path.txt names the configuration file'
    $serviceSite = Join-Path $InstallDir 'venv-service\Lib\site-packages'
    $foreign = @(Get-ChildItem -LiteralPath $serviceSite -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'azure_ai_gatekeeper*' } | ForEach-Object { $_.Name })
    Assert-E2EEqual ($foreign -join ', ') '' 'service environment holds this package and nothing else'
    Assert-E2E (-not (Test-Path -LiteralPath (Join-Path $InstallDir 'venv-service\Scripts\pip.exe'))) 'service environment has no pip'
    foreach ($package in @('msal', 'pymsalruntime', 'pystray', 'PIL', 'azure_ai_gatekeeper')) {
        Assert-E2E (Test-Path -LiteralPath (Join-Path $InstallDir "venv-agent\Lib\site-packages\$package")) "agent environment contains $package"
    }

    Write-Host "Access lists"
    $full = 'ContainerInherit,ObjectInherit/None'
    Assert-E2EAcl -Path $InstallDir -Expected @("Allow $sy 0x1F01FF $full", "Allow $ba 0x1F01FF $full", "Allow $bu 0x1200A9 $full")
    foreach ($relative in @('bin\nssm.exe', 'venv-service\Scripts\python.exe', 'venv-agent\Scripts\pythonw.exe', 'scripts\uninstall.ps1', 'venv-agent\Lib\site-packages\msal\__init__.py')) {
        Assert-E2EAcl -Path (Join-Path $InstallDir $relative) -AllowInherited `
            -Expected @("Allow $sy 0x1F01FF", "Allow $ba 0x1F01FF", "Allow $bu 0x1200A9")
    }
    Assert-E2EAcl -Path $DataDir -Expected @("Allow $sy 0x1F01FF $full", "Allow $ba 0x1F01FF $full", "Allow $bu 0x1200A0 None/None")
    Assert-E2EAcl -Path $configPath -Expected @("Allow $sy 0x1F01FF None/None", "Allow $ba 0x1F01FF None/None", "Allow $bu 0x120089 None/None")
    Assert-E2EAcl -Path $logDir -Expected @("Allow $sy 0x1F01FF $full", "Allow $ba 0x1F01FF $full")
    Assert-E2EAcl -Path (Join-Path $DataDir '.azure-ai-gatekeeper-data') -Expected @("Allow $sy 0x1F01FF None/None", "Allow $ba 0x1F01FF None/None")
    $logFiles = @(Get-ChildItem -LiteralPath $logDir -File -ErrorAction SilentlyContinue)
    Assert-E2E ($logFiles.Count -ge 1) "the service has written log files ($($logFiles.Count))"
    foreach ($f in $logFiles) {
        Assert-E2EAcl -Path $f.FullName -AllowInherited -Expected @("Allow $sy 0x1F01FF", "Allow $ba 0x1F01FF")
    }

    Write-Host "Configuration"
    $bytes = [System.IO.File]::ReadAllBytes($configPath)
    Assert-E2E (-not ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)) 'config.toml has no byte-order mark'
    $configText = Read-E2ETextFile -Path $configPath
    Assert-E2E ($configText.Contains("upstream_base_url = `"$Upstream`"")) 'config.toml names the stand-in gateway'
    Assert-E2E ($configText.Contains('verify_tls = true')) 'config.toml keeps TLS verification on'

    Write-Host "Logon task"
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Assert-E2E $task "logon task '$TaskName' exists"
    if ($task) {
        $group = [string]$task.Principal.GroupId
        Assert-E2E ($group -eq $bu -or $group -match '(^|\\)Users$') "logon task runs for the Users group ($group)"
        Assert-E2EEqual $task.Principal.RunLevel 'Limited' 'logon task runs without elevation'
        Assert-E2EEqual @($task.Triggers).Count 1 'logon task has one trigger'
        Assert-E2EEqual $task.Triggers[0].CimClass.CimClassName 'MSFT_TaskLogonTrigger' 'logon task trigger is "at logon"'
        Assert-E2E (-not $task.Triggers[0].UserId) 'logon trigger applies to any user'
        Assert-E2EEqual $task.Settings.MultipleInstances 'Parallel' 'logon task allows one instance per session'
        Assert-E2EEqual $task.Actions[0].Execute (Join-Path $InstallDir 'venv-agent\Scripts\pythonw.exe') 'logon task starts the interpreter of the agent environment'
        Assert-E2EEqual $task.Actions[0].Arguments "-I -m azure_ai_gatekeeper --config $configPath agent" 'logon task passes the documented arguments'
    }

    Write-Host "Service log"
    $logText = Wait-E2E -TimeoutSeconds 15 -Condition {
        $t = Get-E2EServiceLogText -LogDir $logDir -Baseline $ServiceLogBaseline
        if ($t.Contains("listening on http://127.0.0.1:$Port")) { $t }
    }
    Assert-E2E $logText "service log reports the IPv4 loopback listener on port $Port"
    if ($logText) {
        Assert-E2E ($logText.Contains("listening on http://::1:$Port")) 'service log reports the IPv6 loopback listener'
        if ($EarlierServiceLogPattern) {
            $earlier = [regex]::Matches($logText, $EarlierServiceLogPattern).Count
            Write-Host "        output of the earlier installation written after the baseline: $earlier time(s)"
            $logText = [regex]::Replace($logText, $EarlierServiceLogPattern, '')
        }
        Assert-E2E (-not ($logText -match 'Traceback')) 'service log holds no traceback'
    }
}

function Get-E2EInstallationSnapshot {
    <#
    What an installer could change, in a form that compares as text: the service and what
    NSSM starts, the logon task's program, the configuration's bytes, the data folder's
    owner, access list and marker, whether the program folder exists, and the version of
    the package installed into the machine-wide Python (releases before 0.2.0 put it there).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][string]$InstallDir,
        [Parameter(Mandatory = $true)][string]$BasePythonExe,
        [string]$ServiceName = 'AzureAIGatekeeper',
        [string]$TaskName = 'AzureAIGatekeeper-UserAgent'
    )
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    $params = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName\Parameters" -ErrorAction SilentlyContinue
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $configPath = Join-Path $DataDir 'config.toml'
    $configHash = ''
    if (Test-Path -LiteralPath $configPath -PathType Leaf) { $configHash = (Get-FileHash -LiteralPath $configPath -Algorithm SHA256).Hash }
    $dataSddl = ''
    if (Test-Path -LiteralPath $DataDir) { $dataSddl = (Get-Acl -LiteralPath $DataDir).Sddl }
    $basePackage = (& $BasePythonExe -I -c "import importlib.metadata as m`ntry: print(m.version('azure-ai-gatekeeper'))`nexcept m.PackageNotFoundError: print('not installed')")
    $global:LASTEXITCODE = 0
    return [pscustomobject][ordered]@{
        ServiceExists      = [bool]$svc
        ServicePathName    = [string]$svc.PathName
        ServiceStartName   = [string]$svc.StartName
        NssmApplication    = [string]$params.Application
        NssmAppParameters  = [string]$params.AppParameters
        TaskExecute        = [string]$(if ($task) { $task.Actions[0].Execute } else { '' })
        TaskArguments      = [string]$(if ($task) { $task.Actions[0].Arguments } else { '' })
        ConfigSha256       = $configHash
        DataFolderSddl     = $dataSddl
        DataMarker         = (Test-Path -LiteralPath (Join-Path $DataDir '.azure-ai-gatekeeper-data'))
        ProgramFolder      = (Test-Path -LiteralPath $InstallDir)
        BasePythonPackage  = ([string]$basePackage).Trim()
    }
}

function Invoke-E2EUpgradeOverOldRelease {
    <#
    Runs the current installer (release folder, -NonInteractive, no settings) over an
    installation of 0.1.0 and checks the documented upgrade: the unmarked default data
    folder is taken over, the configuration is kept (without a byte-order mark if it had
    one), the old service is removed first, everything Assert-E2EInstalledState checks
    holds, the data folder is marked, the old log files are kept, and the 0.1.0 package
    stays in the machine-wide Python.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Release,
        [Parameter(Mandatory = $true)][string]$InstallDir,
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][string]$Upstream,
        [Parameter(Mandatory = $true)][string]$NssmSha256,
        [Parameter(Mandatory = $true)][string]$PackageVersion,
        [Parameter(Mandatory = $true)][string]$PythonExe,
        [Parameter(Mandatory = $true)][string]$OldRelease,
        [Parameter(Mandatory = $true)][string]$LogBase,
        [switch]$ExpectByteOrderMarkRemoved
    )
    $configPath = Join-Path $DataDir 'config.toml'
    $logDir = Join-Path $DataDir 'logs'
    $original = [System.IO.File]::ReadAllBytes($configPath)
    $baseline = Get-E2EServiceLogBaseline -LogDir $logDir
    Write-Host "        service log files before the upgrade: $((@($baseline.Keys | Sort-Object | ForEach-Object { "$_ ($($baseline[$_].Length) bytes)" })) -join ', ')"
    # A 0.1.0 service that cannot read its configuration is restarted by NSSM until the
    # installer removes it, and may log its traceback once more after the baseline.
    $earlierPattern = ''
    if ($ExpectByteOrderMarkRemoved) {
        $earlierPattern = '(?s)Traceback \(most recent call last\):.*?tomllib\.TOMLDecodeError: Invalid statement \(at line 1, column 1\)\r?\n?'
    }

    $result = Invoke-E2EScript -Script (Join-Path $Release 'scripts\Install-AzureAIGatekeeper.ps1') -LogBase $LogBase -Arguments @(
        '-PythonExe', $PythonExe, '-NssmSha256', $NssmSha256, '-NonInteractive')
    # Warnings and errors may be wrapped at the console width; compare without line breaks.
    $flat = ($result.Output + $result.Error) -replace "\r?\n", ''
    Assert-E2EEqual $result.ExitCode 0 'the current installer exits with 0'
    Assert-E2E ($result.Output.Contains('existing folder without a marker file is taken over (legacy-default)')) 'it takes over the unmarked 0.1.0 data folder (CHANGELOG 0.2.0: the default folder of an earlier release is accepted)'
    Assert-E2E ($result.Output.Contains('the existing config.toml is kept')) 'it keeps the 0.1.0 configuration'
    $bomWarning = $flat.Contains('The existing config.toml started with a UTF-8 byte-order mark')
    if ($ExpectByteOrderMarkRemoved) {
        Assert-E2E $bomWarning '... says it removed the byte-order mark'
    } else {
        Assert-E2E (-not $bomWarning) '... which has no byte-order mark to remove'
    }
    Assert-E2E ($result.Output.Contains("Removed existing service 'AzureAIGatekeeper'")) 'it removed the 0.1.0 service first'
    Assert-E2E ($result.Output.Contains('Installation complete')) 'it reports completion'

    $expected = $original
    if ($ExpectByteOrderMarkRemoved) { $expected = [byte[]]($original[3..($original.Length - 1)]) }
    $now = [System.IO.File]::ReadAllBytes($configPath)
    Assert-E2EEqual ([Convert]::ToBase64String($now)) ([Convert]::ToBase64String($expected)) 'config.toml is the 0.1.0 file byte for byte (less the mark, if it had one)'
    if ($result.ExitCode -eq 0) {
        Assert-E2EInstalledState -InstallDir $InstallDir -DataDir $DataDir -Port $Port -Upstream $Upstream `
            -NssmSha256 $NssmSha256 -PackageVersion $PackageVersion -ServiceLogBaseline $baseline -EarlierServiceLogPattern $earlierPattern
    }
    Assert-E2E (Test-Path -LiteralPath (Join-Path $DataDir '.azure-ai-gatekeeper-data') -PathType Leaf) 'the data folder now carries the marker file'
    Write-Host "        service log files after the upgrade: $((@(Get-ChildItem -LiteralPath $logDir -File | Sort-Object Name | ForEach-Object { "$($_.Name) ($($_.Length) bytes)" })) -join ', ')"
    foreach ($name in @($baseline.Keys | Sort-Object)) {
        Assert-E2E (Test-E2EServiceLogKept -LogDir $logDir -Entry $baseline[$name]) "what the 0.1.0 log $name held is still in the log folder"
    }
    $snap = Get-E2EInstallationSnapshot -DataDir $DataDir -InstallDir $InstallDir -BasePythonExe $PythonExe
    Assert-E2EEqual $snap.BasePythonPackage '0.1.0' 'the 0.1.0 package stays in the machine-wide Python, unused (README: removed by hand)'
    Assert-E2E (Test-Path -LiteralPath (Join-Path $OldRelease 'scripts\Install-AzureAIGatekeeper.ps1') -PathType Leaf) 'untouched: the 0.1.0 release folder'
    foreach ($gone in @('scripts\install-service-nssm.ps1', 'requirements-service.txt')) {
        Assert-E2E (-not (Test-Path -LiteralPath (Join-Path $InstallDir $gone))) "the program folder has no $gone (removed in 0.2.0)"
    }
}

function Invoke-E2EPurgeAfterUpgrade {
    <# Runs uninstall.ps1 -Purge from the program folder after an upgrade from 0.1.0 and checks what it removes and keeps. #>
    param(
        [Parameter(Mandatory = $true)][string]$InstallDir,
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][string]$PythonExe,
        [Parameter(Mandatory = $true)][string]$OldRelease,
        [Parameter(Mandatory = $true)][string]$LogBase
    )
    $result = Invoke-E2EScript -Script (Join-Path $InstallDir 'scripts\uninstall.ps1') -Arguments @('-Purge') -LogBase $LogBase
    Assert-E2EEqual $result.ExitCode 0 'the uninstaller exits with 0'
    Assert-E2E (-not (Get-Service -Name 'AzureAIGatekeeper' -ErrorAction SilentlyContinue)) 'the service is gone'
    Assert-E2E (-not (Get-ScheduledTask -TaskName 'AzureAIGatekeeper-UserAgent' -ErrorAction SilentlyContinue)) 'the logon task is gone'
    Assert-E2E (-not (Test-Path -LiteralPath $InstallDir)) 'the program folder is gone'
    Assert-E2E (-not (Test-Path -LiteralPath $DataDir)) 'the data folder taken over from 0.1.0 is gone (it carries the marker now)'
    Assert-E2E ($result.Output.Contains('Packages installed into a machine-wide Python by releases that predate the virtual-environment layout')) 'the uninstaller lists the 0.1.0 package in the machine-wide Python as kept'
    $snap = Get-E2EInstallationSnapshot -DataDir $DataDir -InstallDir $InstallDir -BasePythonExe $PythonExe
    Assert-E2EEqual $snap.BasePythonPackage '0.1.0' '... and it is still there'
    Assert-E2E (Test-Path -LiteralPath (Join-Path $OldRelease 'scripts\Install-AzureAIGatekeeper.ps1') -PathType Leaf) 'untouched: the 0.1.0 release folder'
    Assert-E2E (Test-Path -LiteralPath $PythonExe -PathType Leaf) 'untouched: the machine-wide Python'
}

function Invoke-E2EOldInstaller {
    <#
    Runs the 0.1.0 installer from its release folder the way its README says (Windows
    PowerShell 5.1, the unattended command line), with the machine-wide Python first on
    PATH, which is where that installer looks for python.exe.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$OldRelease,
        [Parameter(Mandatory = $true)][string]$PythonExe,
        [Parameter(Mandatory = $true)][string]$LogBase,
        [string[]]$Arguments = @()
    )
    $pythonDir = Split-Path -Parent $PythonExe
    $savedPath = $env:PATH
    try {
        $env:PATH = "$pythonDir;$pythonDir\Scripts;$savedPath"
        Assert-E2EEqual (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source $PythonExe 'python.exe on PATH is the machine-wide Python'
        return (Invoke-E2EScript -Script (Join-Path $OldRelease 'scripts\Install-AzureAIGatekeeper.ps1') -LogBase $LogBase -Arguments $Arguments)
    } finally {
        $env:PATH = $savedPath
    }
}

function Get-E2EProbeCommandLine {
    <# The command line that runs tests\e2e\probe_client.py. #>
    param(
        [Parameter(Mandatory = $true)][string]$PythonExe,
        [Parameter(Mandatory = $true)][string]$ProbeScript,
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][string]$ApiKey,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][string]$InstallDir,
        [string]$TryPipe = ''
    )
    $line = ('"{0}" -I "{1}" --port {2} --api-key {3} --out "{4}" --data-dir "{5}" --install-dir "{6}"' -f `
            $PythonExe, $ProbeScript, $Port, $ApiKey, $OutFile, $DataDir, $InstallDir)
    if ($TryPipe) { $line += " --try-pipe $TryPipe" }
    return $line
}

function Get-E2ESignedClientLine {
    <#
    The command line that runs tests\e2e\signed_client.py; by default --scenario single
    (one request). -Whoami adds the service's whoami answer; -StopFile, -IntervalSeconds
    and -MaxSeconds are for -Scenario loop.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$PythonExe,
        [Parameter(Mandatory = $true)][string]$ClientScript,
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][string]$ApiKey,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [string]$Mode = '',
        [int]$TimeoutSeconds = 120,
        [ValidateSet('single', 'burst', 'full', 'loop')][string]$Scenario = 'single',
        [int]$Count = 0,
        [switch]$Whoami,
        [string]$StopFile = '',
        [double]$IntervalSeconds = 0,
        [int]$MaxSeconds = 0
    )
    $line = ('"{0}" -I "{1}" --port {2} --api-key {3} --out "{4}" --scenario {5} --timeout {6}' -f `
            $PythonExe, $ClientScript, $Port, $ApiKey, $OutFile, $Scenario, $TimeoutSeconds)
    if ($Mode) { $line += " --mode $Mode" }
    if ($Count -gt 0) { $line += " --count $Count" }
    if ($Whoami) { $line += ' --whoami' }
    if ($StopFile) { $line += " --stop-file `"$StopFile`"" }
    if ($IntervalSeconds -gt 0) { $line += ' --interval ' + $IntervalSeconds.ToString([System.Globalization.CultureInfo]::InvariantCulture) }
    if ($MaxSeconds -gt 0) { $line += " --max-seconds $MaxSeconds" }
    return $line
}

function Read-E2ESignedClientRequest {
    <# The one request record signed_client.py --scenario single wrote ($null if there is none). #>
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $result = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $requests = @($result.requests)
    if ($requests.Count -lt 1) { return $null }
    return $requests[0]
}

function Get-E2EUnixTime {
    <# Seconds since 1970 (UTC), as the stand-ins record time. #>
    return ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0)
}

function Assert-E2EProbe {
    <#
    Compares what probe_client.py observed with what is expected for the account it ran as.

    -AgentRunning  whether that account has an agent. With one, the service must reach it
                   and pass on the agent's own answer; without one, the service must say
                   that the agent is not running.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$ExpectedSid,
        [Parameter(Mandatory = $true)][bool]$AgentRunning,
        [Parameter(Mandatory = $true)][bool]$Elevated,
        [Parameter(Mandatory = $true)][string]$Upstream,
        [string]$TenantId = '',
        [string]$ExpectedPipeOpen = ''
    )
    Write-Host "Probe: $Label"
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Assert-E2E $false "[$Label] the probe wrote its result file"
        return
    }
    $probe = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $r = $probe.requests
    Assert-E2EEqual $probe.is_admin $Elevated "[$Label] probe process is elevated"

    Assert-E2EEqual $r.health.status 200 "[$Label] health answers"
    Assert-E2EEqual $r.health.json.upstream $Upstream "[$Label] health names the gateway"

    foreach ($name in @('whoami', 'whoami_ipv6', 'whoami_localhost_name')) {
        $w = $r.$name
        Assert-E2EEqual $w.status 200 "[$Label] $name answers"
        Assert-E2EEqual $w.json.sid $ExpectedSid "[$Label] ${name}: the service identifies the caller by its Windows SID"
        Assert-E2EEqual $w.json.caller_pid $probe.pid "[$Label] ${name}: the service names the calling process"
        Assert-E2EEqual $w.json.agent.connected $AgentRunning "[$Label] ${name}: agent reached"
    }
    Assert-E2E ([string]$r.whoami.json.windows_user -like "*\$($probe.username)") "[$Label] whoami names the account ($($r.whoami.json.windows_user))"

    if ($AgentRunning) {
        Assert-E2EEqual $r.whoami.json.agent.signed_in $false "[$Label] the agent's own status answer comes back: not signed in"
        foreach ($name in @('forward', 'forward_bearer')) {
            $f = $r.$name
            Assert-E2EEqual $f.status 401 "[$Label] $name is refused with 401 (no token without a sign-in)"
            Assert-E2EEqual $f.error_code 'authority_unavailable' "[$Label] $name carries the agent's own answer, not 'agent not running'"
            Assert-E2E ([string]$f.error_message -like "*$TenantId*") "[$Label] ${name}: the agent's message names the configured authority"
        }
    } else {
        Assert-E2E ([string]$r.whoami.json.agent.reason -match 'pipe not found') "[$Label] whoami says there is no agent pipe for this account ($($r.whoami.json.agent.reason))"
        foreach ($name in @('forward', 'forward_bearer')) {
            $f = $r.$name
            Assert-E2EEqual $f.status 401 "[$Label] $name is refused with 401"
            Assert-E2EEqual $f.error_code 'agent_not_running' "[$Label] ${name}: the service says this account has no agent"
        }
    }

    Assert-E2EEqual $r.no_api_key.status 401 "[$Label] a request without an API key is refused"
    Assert-E2EEqual $r.no_api_key.error_code 'missing_api_key' "[$Label] ... before the agent is asked"
    foreach ($name in @('bad_host', 'bad_host_forward')) {
        Assert-E2EEqual $r.$name.status 403 "[$Label] ${name}: a foreign Host header is refused"
        Assert-E2EEqual $r.$name.error_code 'host_not_allowed' "[$Label] ${name}: refused by the Host gate"
    }
    foreach ($name in @('bad_origin', 'bad_origin_health', 'cross_site')) {
        Assert-E2EEqual $r.$name.status 403 "[$Label] ${name}: a request from a web page is refused"
        Assert-E2EEqual $r.$name.error_code 'origin_not_allowed' "[$Label] ${name}: refused by the Origin gate"
    }
    Assert-E2EEqual $r.dot_segment.status 400 "[$Label] a path with a '..' segment is refused"
    Assert-E2EEqual $r.dot_segment.error_code 'invalid_path' "[$Label] ... by the path gate"

    if (-not $Elevated) {
        $expectedFiles = [ordered]@{
            config_read         = 'allowed'
            config_append       = 'denied'
            data_dir_list       = 'denied'
            data_dir_create     = 'denied'
            data_marker_read    = 'denied'
            logs_list           = 'denied'
            service_log_read    = 'denied'
            install_dir_list    = 'allowed'
            install_dir_create  = 'denied'
            agent_python_read   = 'allowed'
            agent_python_append = 'denied'
            nssm_append         = 'denied'
        }
        foreach ($key in $expectedFiles.Keys) {
            Assert-E2EEqual $probe.files.$key $expectedFiles[$key] "[$Label] file access as a standard user: $key"
        }
    }
    if ($ExpectedPipeOpen) {
        Assert-E2EEqual $probe.pipe_open $ExpectedPipeOpen "[$Label] opening the other user's agent pipe"
    }
}
