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
    as a batch job, and returns its SID. The password is used and not stored or printed.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][string]$Password,
        [string]$Description = 'End-to-end install test (throw-away)'
    )
    $secure = ConvertTo-SecureString -String $Password -AsPlainText -Force
    $user = New-LocalUser -Name $UserName -Password $secure -PasswordNeverExpires -AccountNeverExpires `
        -UserMayNotChangePassword -Description $Description -ErrorAction Stop
    $sid = $user.SID.Value
    $members = @(Get-LocalGroupMember -SID $script:E2ESidUsers -ErrorAction SilentlyContinue | ForEach-Object { $_.SID.Value })
    if ($members -notcontains $sid) {
        Add-LocalGroupMember -SID $script:E2ESidUsers -Member $UserName -ErrorAction Stop
    }
    Grant-E2ELogonAsBatchJob -Sid $sid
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

function Invoke-E2EAsUser {
    <#
    Runs one command line as the test user, through the task registered for that purpose
    (it executes <ControlDir>\<RunFile>). Standard output and standard error go to
    <OutDir>\<Id>.log. Returns the exit code and the output text.

    <ControlDir> is writable by administrators only, so the test user cannot change what
    the task runs; <OutDir> is where the test user may write.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$CommandLine,
        [Parameter(Mandatory = $true)][string]$TaskName,
        [Parameter(Mandatory = $true)][string]$ControlDir,
        [Parameter(Mandatory = $true)][string]$OutDir,
        [string]$RunFile = 'run.cmd',
        [int]$TimeoutSeconds = 180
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
    $done = Wait-E2E -TimeoutSeconds $TimeoutSeconds -Condition { (Read-E2ETextFile -Path $exitFile).Trim() -match '^-?\d+$' }
    if (-not $done) {
        $info = Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue
        $state = (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue).State
        $partial = ''
        if (Test-Path -LiteralPath $logFile) { $partial = (Get-Content -LiteralPath $logFile -Raw -ErrorAction SilentlyContinue) }
        throw ("Command '$Id' run as the test user did not finish within $TimeoutSeconds s " +
            "(task state: $state; last task result: 0x{0:X}). Output so far:`n{1}" -f [int64]$info.LastTaskResult, $partial)
    }
    $exitCode = [int]((Read-E2ETextFile -Path $exitFile).Trim())
    $output = ''
    if (Test-Path -LiteralPath $logFile) { $output = [string](Get-Content -LiteralPath $logFile -Raw) }
    return [pscustomobject]@{ ExitCode = $exitCode; Output = $output }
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
                ProcessId   = $p.ProcessId
                Name        = $p.Name
                SessionId   = $p.SessionId
                OwnerSid    = (Get-E2EProcessOwnerSid -CimProcess $p)
                Executable  = $p.ExecutablePath
                CommandLine = $cl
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

function Get-E2EServiceLogText {
    <# Everything the service has logged (NSSM writes its standard error and output to files). #>
    param([Parameter(Mandatory = $true)][string]$LogDir)
    $text = ''
    foreach ($f in @(Get-ChildItem -LiteralPath $LogDir -File -ErrorAction SilentlyContinue | Sort-Object Name)) {
        $text += (Read-E2ETextFile -Path $f.FullName)
    }
    return $text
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
        [string]$TaskName = 'AzureAIGatekeeper-UserAgent'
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
        $t = Get-E2EServiceLogText -LogDir $logDir
        if ($t.Contains("listening on http://127.0.0.1:$Port")) { $t }
    }
    Assert-E2E $logText "service log reports the IPv4 loopback listener on port $Port"
    if ($logText) {
        Assert-E2E ($logText.Contains("listening on http://::1:$Port")) 'service log reports the IPv6 loopback listener'
        Assert-E2E (-not ($logText -match 'Traceback')) 'service log holds no traceback'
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
