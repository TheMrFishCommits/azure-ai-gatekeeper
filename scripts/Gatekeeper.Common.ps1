<#
.SYNOPSIS
    Shared helper functions for the Azure AI Gatekeeper install and uninstall scripts.
.DESCRIPTION
    Dot-source this file; it defines functions only and changes nothing when loaded.
    Every function must run unchanged on Windows PowerShell 5.1 and PowerShell 7.

    The helpers cover these things:
      * running native programs with an exact command line and a checked exit code,
      * writing text files as UTF-8 without a byte-order mark,
      * deciding whether a path may be trusted by a LocalSystem service,
      * deciding whether a folder may be used (or removed) as the product's data folder,
      * replacing the owner and access list of a file or folder, and verifying the result,
      * checking a configuration with the packaged validator before anything is installed.
#>

# Well-known SIDs. SIDs are used instead of names so the scripts work on any display language.
$script:GkSidSystem         = 'S-1-5-18'
$script:GkSidAdministrators = 'S-1-5-32-544'
$script:GkSidUsers          = 'S-1-5-32-545'
$script:GkSidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$script:GkSidCreatorOwner   = 'S-1-3-0'
$script:GkSidOwnerRights    = 'S-1-3-4'

$script:GkInstallMarkerName = '.azure-ai-gatekeeper-install'
# Written into the data folder by the installer. Only a folder that carries it is treated
# as the product's own on a later installation, and only such a folder is ever purged.
$script:GkDataMarkerName = '.azure-ai-gatekeeper-data'
# One line with the path of config.toml, written into the program folder so that
# Check-MyProxy.cmd uses the configuration of this installation.
$script:GkConfigPointerName = 'config-path.txt'

# Access masks (see the Windows "File Security and Access Rights" documentation).
$script:GkMaskFileRead        = 0x120089   # FILE_GENERIC_READ
$script:GkMaskReadExecute     = 0x1200A9   # FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
$script:GkMaskTraverseOnly    = 0x1200A0   # traverse + read attributes + read permissions + synchronize
$script:GkMaskFullControl     = 0x1F01FF

$script:GkRightWriteData      = 0x2        # also "add file" on a folder
$script:GkRightAppendData     = 0x4        # also "add subfolder" on a folder
$script:GkRightDeleteChild    = 0x40
$script:GkRightDelete         = 0x10000
$script:GkRightWriteDac       = 0x40000
$script:GkRightWriteOwner     = 0x80000
$script:GkRightGenericAll     = 0x10000000
$script:GkRightGenericWrite   = 0x40000000

function Get-GkTrustedSids {
    <# SIDs whose write access to a path does not make the path untrusted. #>
    return @($script:GkSidSystem, $script:GkSidAdministrators, $script:GkSidTrustedInstaller)
}

function Test-GkIsAdministrator {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-GkSystemTool {
    <# Absolute path of a tool in System32, so that PATH is never consulted for it. #>
    param([Parameter(Mandatory = $true)][string]$Name)
    $path = Join-Path (Join-Path $env:SystemRoot 'System32') $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Required Windows tool not found: $path"
    }
    return $path
}

# ---------------------------------------------------------------------------
# Native programs
# ---------------------------------------------------------------------------

function ConvertTo-GkNativeArgument {
    <#
    Quotes one argument the way the Microsoft C runtime parses a command line, so the
    receiving program sees exactly $Value. Windows PowerShell 5.1 and PowerShell 7 pass
    arguments that contain quotes differently; building the command line here removes
    that difference.
    #>
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    if ($Value -ne '' -and $Value -notmatch '[\s"]') {
        return $Value
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($ch in $Value.ToCharArray()) {
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            [void]$sb.Append('\', ($backslashes * 2) + 1)
            [void]$sb.Append('"')
            $backslashes = 0
        } else {
            if ($backslashes -gt 0) { [void]$sb.Append('\', $backslashes) }
            [void]$sb.Append($ch)
            $backslashes = 0
        }
    }
    if ($backslashes -gt 0) { [void]$sb.Append('\', $backslashes * 2) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Join-GkNativeArguments {
    param([string[]]$ArgumentList = @())
    $parts = @()
    foreach ($a in $ArgumentList) { $parts += (ConvertTo-GkNativeArgument -Value $a) }
    return ($parts -join ' ')
}

function Invoke-GkNative {
    <#
    Runs a program by absolute path, waits for it, and throws unless it exits with 0.
    Returns the captured standard output as one string. Nothing is passed through a shell.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [Parameter(Mandatory = $true)][string]$What,
        [System.Text.Encoding]$OutputEncoding = $null,
        [switch]$AllowFailure
    )
    if (-not [System.IO.Path]::IsPathRooted($FilePath)) {
        throw "$What`: refusing to run '$FilePath' because it is not an absolute path."
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = Join-GkNativeArguments -ArgumentList $ArgumentList
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($OutputEncoding) {
        $psi.StandardOutputEncoding = $OutputEncoding
        $psi.StandardErrorEncoding = $OutputEncoding
    }
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
    } catch {
        throw "$What`: could not start '$FilePath': $($_.Exception.Message)"
    }
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $stdoutTask.Result
    $stderr = $stderrTask.Result
    $code = $proc.ExitCode
    $proc.Dispose()
    $script:GkLastNativeExitCode = $code
    if ($code -ne 0 -and -not $AllowFailure) {
        $detail = (($stdout + [Environment]::NewLine + $stderr).Trim())
        throw "$What failed (exit code $code).`n  Command: $FilePath $($psi.Arguments)`n  Output: $detail"
    }
    return $stdout
}

# ---------------------------------------------------------------------------
# Text files
# ---------------------------------------------------------------------------

function Write-GkUtf8NoBom {
    <#
    Writes text as UTF-8 without a byte-order mark. "Set-Content -Encoding UTF8" adds a
    byte-order mark under Windows PowerShell 5.1, and Python's TOML parser rejects it.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text
    )
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $encoding)
}

function Test-GkUtf8Bom {
    param([Parameter(Mandatory = $true)][string]$Path)
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $buffer = New-Object byte[] 3
        $read = $stream.Read($buffer, 0, 3)
    } finally {
        $stream.Dispose()
    }
    return ($read -eq 3 -and $buffer[0] -eq 0xEF -and $buffer[1] -eq 0xBB -and $buffer[2] -eq 0xBF)
}

function Remove-GkUtf8Bom {
    <# Rewrites a UTF-8 file without its byte-order mark. Returns $true if one was removed. #>
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-GkUtf8Bom -Path $Path)) { return $false }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $rest = New-Object byte[] ($bytes.Length - 3)
    [System.Array]::Copy($bytes, 3, $rest, 0, $rest.Length)
    [System.IO.File]::WriteAllBytes($Path, $rest)
    return $true
}

function ConvertTo-GkTomlString {
    <# Returns $Value as the inside of a TOML basic string. Control characters are refused. #>
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    if ($Value -match '[\x00-\x1F\x7F]') {
        throw "Configuration values must not contain control characters or line breaks."
    }
    return $Value.Replace('\', '\\').Replace('"', '\"')
}

function New-GkConfigToml {
    <# Renders the service/agent configuration file. Pure function: no file access. #>
    param(
        [Parameter(Mandatory = $true)][string]$UpstreamBaseUrl,
        [Parameter(Mandatory = $true)][string]$TenantId,
        [Parameter(Mandatory = $true)][string]$ClientId,
        [Parameter(Mandatory = $true)][string]$Scope,
        [ValidateSet('both', 'apim', 'api-key')][string]$ApiKeyHeaderMode = 'both',
        [ValidateRange(1, 65535)][int]$ListenPort = 4000
    )
    if ($UpstreamBaseUrl -notmatch '^https://[^/\s]+') {
        throw "The gateway URL must start with https:// (got '$UpstreamBaseUrl')."
    }
    $headerListToml = '["Ocp-Apim-Subscription-Key", "api-key"]'
    if ($ApiKeyHeaderMode -eq 'apim') { $headerListToml = '["Ocp-Apim-Subscription-Key"]' }
    if ($ApiKeyHeaderMode -eq 'api-key') { $headerListToml = '["api-key"]' }

    $lines = @(
        '# Azure AI Gatekeeper configuration (generated by Install-AzureAIGatekeeper.ps1)',
        '[proxy]',
        'listen_host = "127.0.0.1"',
        'listen_ipv6 = true',
        "listen_port = $ListenPort",
        ('upstream_base_url = "{0}"' -f (ConvertTo-GkTomlString -Value $UpstreamBaseUrl.TrimEnd('/'))),
        'connect_timeout_seconds = 30.0',
        'read_timeout_seconds = 600.0',
        'max_concurrent_requests = 256',
        'pipe_prefix = "AzureAIGatekeeper"',
        'pipe_wait_timeout_ms = 5000',
        'reject_system_callers = true',
        'retry_on_upstream_401 = true',
        'verify_tls = true',
        'log_level = "INFO"',
        '',
        '[headers]',
        'extract_api_key_headers = ["Ocp-Apim-Subscription-Key", "api-key", "x-api-key", "x-goog-api-key", "Authorization"]',
        'extract_api_key_query_params = ["subscription-key", "api-key", "key"]',
        'strip_extracted_query_param = true',
        "upstream_api_key_headers = $headerListToml",
        'jwt_header_name = "Authorization"',
        'jwt_header_prefix = "Bearer "',
        'require_api_key = true',
        'strip_client_auth_headers = ["Authorization", "Ocp-Apim-Subscription-Key", "api-key", "x-api-key", "x-goog-api-key"]',
        '',
        '[auth]',
        ('tenant_id = "{0}"' -f (ConvertTo-GkTomlString -Value $TenantId)),
        ('client_id = "{0}"' -f (ConvertTo-GkTomlString -Value $ClientId)),
        ('scopes = ["{0}"]' -f (ConvertTo-GkTomlString -Value $Scope)),
        'auth_flow = "auto"',
        'auto_interactive_login = true',
        'token_expiry_buffer_seconds = 120',
        'enable_tray = true',
        ''
    )
    return ($lines -join "`r`n")
}

# ---------------------------------------------------------------------------
# Path trust
# ---------------------------------------------------------------------------

function Test-GkReparsePoint {
    <# True for junctions, symbolic links and other reparse points. #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Get-GkAclInfo {
    <# Owner SID and access rules (with SIDs, not names) of a file or folder. #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $owner = $acl.GetOwner($sidType)
    $ownerValue = ''
    if ($owner) { $ownerValue = $owner.Value }
    $rules = @()
    foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
        $rules += [pscustomobject]@{
            Sid         = $rule.IdentityReference.Value
            Allow       = ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow)
            Mask        = [int]$rule.FileSystemRights
            InheritOnly = (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)
            Inherited   = $rule.IsInherited
        }
    }
    return [pscustomobject]@{
        Owner     = $ownerValue
        Protected = $acl.AreAccessRulesProtected
        Rules     = $rules
    }
}

function Get-GkPathTrustProblems {
    <#
    .SYNOPSIS
        Lists the reasons a path must not be trusted by a LocalSystem service.
        An empty result means the path passed every check.
    .DESCRIPTION
        The check walks from the item up to the drive root and applies these rules:

        Every level     must be on a local fixed drive, must not be a reparse point, and
                        must be owned by SYSTEM, Administrators or TrustedInstaller (or a
                        SID in -AdditionalTrustedSids).
        The item        no other account may write, append, delete, change permissions or
                        take ownership.
        Its folder      (the folder itself when -Path is a folder) no other account may
                        create files or subfolders in it, delete from it, delete it, change
                        its permissions or take ownership. Entries that only apply to child
                        objects count here, because the children are what will be loaded.
        Higher folders  no other account may delete or rename children, delete the folder,
                        change its permissions or take ownership. Creating new siblings is
                        tolerated (the drive root normally allows it).

        "Other account" means any SID that is not trusted. CREATOR OWNER and OWNER RIGHTS
        entries are ignored because they only take effect for an owner, and ownership is
        checked separately. Deny entries are ignored (they can only reduce access).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string[]]$AdditionalTrustedSids = @()
    )
    $problems = @()
    if ($Path -notmatch '^[A-Za-z]:\\') {
        return @("'$Path' is not an absolute path on a local drive.")
    }
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch {
        return @("'$Path' does not exist or cannot be read.")
    }
    try {
        $drive = New-Object System.IO.DriveInfo ($item.FullName.Substring(0, 3))
        if ($drive.DriveType -ne [System.IO.DriveType]::Fixed) {
            $problems += "'$($item.FullName)' is on a $($drive.DriveType) drive, not a local fixed drive."
        }
    } catch {
        $problems += "The drive of '$($item.FullName)' could not be examined."
    }

    $trusted = @(Get-GkTrustedSids) + @($AdditionalTrustedSids)
    $ignored = @($script:GkSidCreatorOwner, $script:GkSidOwnerRights)

    $itemMask = $script:GkRightWriteData -bor $script:GkRightAppendData -bor $script:GkRightDelete -bor `
        $script:GkRightWriteDac -bor $script:GkRightWriteOwner -bor $script:GkRightGenericAll -bor $script:GkRightGenericWrite
    $folderMask = $itemMask -bor $script:GkRightDeleteChild
    $ancestorMask = $script:GkRightDeleteChild -bor $script:GkRightDelete -bor $script:GkRightWriteDac -bor `
        $script:GkRightWriteOwner -bor $script:GkRightGenericAll

    $levels = @()
    if ($item.PSIsContainer) {
        $levels += [pscustomobject]@{ Path = $item.FullName; Role = 'folder' }
        $dir = $item.Parent
    } else {
        $levels += [pscustomobject]@{ Path = $item.FullName; Role = 'item' }
        $levels += [pscustomobject]@{ Path = $item.Directory.FullName; Role = 'folder' }
        $dir = $item.Directory.Parent
    }
    while ($dir) {
        $levels += [pscustomobject]@{ Path = $dir.FullName; Role = 'ancestor' }
        $dir = $dir.Parent
    }

    foreach ($level in $levels) {
        try {
            if (Test-GkReparsePoint -Path $level.Path) {
                $problems += "'$($level.Path)' is a junction, symbolic link or other reparse point."
                continue
            }
            $info = Get-GkAclInfo -Path $level.Path
        } catch {
            $problems += "The permissions of '$($level.Path)' could not be read: $($_.Exception.Message)"
            continue
        }
        if ($trusted -notcontains $info.Owner) {
            $problems += "'$($level.Path)' is owned by $($info.Owner), not by SYSTEM, Administrators or TrustedInstaller."
        }
        $mask = $ancestorMask
        if ($level.Role -eq 'item') { $mask = $itemMask }
        if ($level.Role -eq 'folder') { $mask = $folderMask }
        foreach ($rule in $info.Rules) {
            if (-not $rule.Allow) { continue }
            if ($trusted -contains $rule.Sid) { continue }
            if ($ignored -contains $rule.Sid) { continue }
            if ($rule.InheritOnly -and $level.Role -ne 'folder') { continue }
            if (($rule.Mask -band $mask) -ne 0) {
                $problems += ("'{0}' can be modified by {1} (access mask 0x{2:X})." -f $level.Path, $rule.Sid, $rule.Mask)
            }
        }
    }
    return $problems
}

function Assert-GkTrustedPath {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$What,
        [string[]]$AdditionalTrustedSids = @()
    )
    $problems = @(Get-GkPathTrustProblems -Path $Path -AdditionalTrustedSids $AdditionalTrustedSids)
    if ($problems.Count -gt 0) {
        throw ("$What '$Path' is in a location that accounts other than SYSTEM and Administrators can change, " +
            "so it must not be used by a LocalSystem service:`n  - " + ($problems -join "`n  - "))
    }
}

# ---------------------------------------------------------------------------
# Data folder guard
# ---------------------------------------------------------------------------

function ConvertTo-GkComparablePath {
    <#
    Full path without a trailing backslash (drive roots keep theirs), or '' if unusable.
    The text is taken literally: "%NAME%" is never expanded, so the result always names the
    same folder that the file system calls would reach with the path as given.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Path)
    if (-not $Path) { return '' }
    try {
        $full = [System.IO.Path]::GetFullPath($Path)
    } catch {
        return ''
    }
    if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
    return $full
}

function Test-GkPathIsOrContains {
    <# True if $Outer is $Inner or one of its ancestors (case-insensitive, whole segments). #>
    param([string]$Outer, [string]$Inner)
    if (-not $Outer -or -not $Inner) { return $false }
    if ($Outer -ieq $Inner) { return $true }
    return $Inner.StartsWith($Outer.TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-GkProfilesDirectory {
    <# The folder that holds the user profiles (normally <system drive>\Users). #>
    $dir = ''
    try {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        $dir = [string](Get-ItemProperty -LiteralPath $key -Name 'ProfilesDirectory' -ErrorAction Stop).ProfilesDirectory
    } catch {
        $dir = ''
    }
    if (-not $dir -and $env:SystemDrive) { $dir = Join-Path $env:SystemDrive 'Users' }
    # The registry value is stored with "%SystemDrive%"; make sure it is expanded.
    return (ConvertTo-GkComparablePath -Path ([Environment]::ExpandEnvironmentVariables($dir)))
}

function Get-GkSystemLocations {
    <#
    Well-known Windows locations that must never be re-owned, re-permissioned or deleted as
    a "data folder": the Windows folder, the Program Files folders, ProgramData itself, the
    profiles folder and every user profile folder. Read-only: the list comes from
    environment variables and the profile list in the registry.
    #>
    $result = @()
    $candidates = @(
        $env:SystemRoot,
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        $env:ProgramW6432,
        $env:CommonProgramFiles,
        $env:ProgramData,
        $env:ALLUSERSPROFILE,
        $env:PUBLIC,
        $env:USERPROFILE
    )
    if ($env:SystemDrive) { $candidates += (Join-Path $env:SystemDrive 'Users') }
    $candidates += (Get-GkProfilesDirectory)
    try {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        foreach ($sub in @(Get-ChildItem -LiteralPath $key -ErrorAction Stop)) {
            $image = $sub.GetValue('ProfileImagePath')
            if ($image) { $candidates += [Environment]::ExpandEnvironmentVariables([string]$image) }
        }
    } catch {
        # The profiles folder itself is on the list; its children are also caught by rule.
        $candidates += ''
    }
    $seen = @{}
    foreach ($candidate in $candidates) {
        $full = ConvertTo-GkComparablePath -Path $candidate
        if (-not $full) { continue }
        $key = $full.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $result += $full
    }
    return $result
}

function Get-GkDataLocationProblems {
    <#
    .SYNOPSIS
        Reasons why $Path must not be used as the data folder because of WHERE it is.
        An empty result means the location is acceptable. Nothing is read from the folder.
    .DESCRIPTION
        Refused: a path that contains "%" (an environment variable reference would have
        to be expanded, and the folder checked could then differ from the folder used);
        anything that is not a full path on a drive letter; short (8.3) names,
        because they hide the real location; a drive root; a folder directly below a drive
        root; a system location (see Get-GkSystemLocations) or a folder that contains one;
        anything inside the Windows folder; a folder directly below the profiles folder;
        and a folder that is, contains or lies inside the program folder (-InstallDir).
    #>
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path,
        [string]$InstallDir = ''
    )
    if ($Path.Contains('%')) {
        return @("'$Path' contains '%'. Environment variable references are not expanded; give the real path of the folder, without '%'.")
    }
    if ($Path -notmatch '^[A-Za-z]:\\') {
        return @("'$Path' is not a full path on a local drive.")
    }
    if ($Path -match '~\d') {
        return @("'$Path' contains a short (8.3) name. Give the full name of every folder.")
    }
    $full = ConvertTo-GkComparablePath -Path $Path
    if (-not $full) {
        return @("'$Path' is not a valid path.")
    }
    $root = [System.IO.Path]::GetPathRoot($full)
    if ($full -ieq $root -or $full.TrimEnd('\') -ieq $root.TrimEnd('\')) {
        return @("'$full' is a drive root.")
    }
    $problems = @()
    $parent = Split-Path -Parent $full
    if (-not $parent -or $parent.TrimEnd('\') -ieq $root.TrimEnd('\')) {
        $problems += "'$full' is a top-level folder of its drive."
    }
    foreach ($location in @(Get-GkSystemLocations)) {
        if (Test-GkPathIsOrContains -Outer $full -Inner $location) {
            $problems += "'$full' is, or contains, the system location '$location'."
        }
    }
    $windows = ConvertTo-GkComparablePath -Path $env:SystemRoot
    if ($windows -and $full -ine $windows -and (Test-GkPathIsOrContains -Outer $windows -Inner $full)) {
        $problems += "'$full' is inside the Windows folder."
    }
    $profiles = Get-GkProfilesDirectory
    if ($profiles -and $parent -and $parent.TrimEnd('\') -ieq $profiles) {
        $problems += "'$full' is a user profile folder."
    }
    $install = ConvertTo-GkComparablePath -Path $InstallDir
    if ($install) {
        if ((Test-GkPathIsOrContains -Outer $full -Inner $install) -or (Test-GkPathIsOrContains -Outer $install -Inner $full)) {
            $problems += "'$full' overlaps the program folder '$install'."
        }
    }
    return $problems
}

function Test-GkDataMarker {
    <# True if the folder carries the data folder marker as an ordinary file. #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $marker = Join-Path $Path $script:GkDataMarkerName
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) { return $false }
    return (-not (Test-GkReparsePoint -Path $marker))
}

function Write-GkDataMarker {
    param([Parameter(Mandatory = $true)][string]$Path)
    Write-GkUtf8NoBom -Path (Join-Path $Path $script:GkDataMarkerName) `
        -Text "Azure AI Gatekeeper data folder. Created by Install-AzureAIGatekeeper.ps1.`r`n"
}

function Test-GkOwnerTrusted {
    <# True if the item is owned by SYSTEM, Administrators or TrustedInstaller (or -AdditionalTrustedSids). #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string[]]$AdditionalTrustedSids = @()
    )
    $owner = (Get-GkAclInfo -Path $Path).Owner
    return ((@(Get-GkTrustedSids) + @($AdditionalTrustedSids)) -contains $owner)
}

function Get-GkDataDirectoryState {
    <#
    .SYNOPSIS
        The single check both the installer and the uninstaller run before they touch a
        data folder. Reads only; changes nothing.
    .DESCRIPTION
        Returns an object:
          Path          the normalised path
          Exists        whether the folder exists
          Kind          'missing', 'empty', 'marked' (carries the marker of an earlier
                        installation), 'legacy-default' (no marker, but it is the default
                        folder <ProgramData>\AzureAIGatekeeper used by releases that did
                        not write one), 'adopted' (-AllowUnmarked), or 'foreign'
          OwnerTrusted  owner is SYSTEM, Administrators or TrustedInstaller
          Problems      reasons the folder must not be used; empty when it may be

        -Purpose Install  accepts 'missing', 'empty', 'marked', 'legacy-default' and
                          'adopted'. Ownership is reported, not judged: the installer moves
                          a folder with an untrusted owner aside instead of adopting it.
        -Purpose Purge    accepts 'marked' only, and only with a trusted owner. Nothing that
                          the installer did not mark is ever deleted.
        Both refuse the locations listed by Get-GkDataLocationProblems, anything that is not
        a folder, and reparse points - the folder itself and every existing folder above it
        (the drive root excepted), whether or not the folder itself exists yet.
    #>
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet('Install', 'Purge')][string]$Purpose,
        [string]$InstallDir = '',
        [switch]$AllowUnmarked,
        [string[]]$AdditionalTrustedSids = @()
    )
    $state = [pscustomobject]@{
        Path         = $Path
        Exists       = $false
        Kind         = 'missing'
        OwnerTrusted = $false
        Problems     = @()
    }
    $problems = @(Get-GkDataLocationProblems -Path $Path -InstallDir $InstallDir)
    if ($problems.Count -gt 0) {
        $state.Problems = $problems
        return $state
    }
    $full = ConvertTo-GkComparablePath -Path $Path
    $state.Path = $full
    # No existing folder above the data folder may be a link: the folder would otherwise be
    # created, re-permissioned or deleted somewhere other than where its path says.
    $driveRoot = [System.IO.Path]::GetPathRoot($full).TrimEnd('\')
    $ancestor = Split-Path -Parent $full
    while ($ancestor -and $ancestor.TrimEnd('\') -ine $driveRoot) {
        if (Test-Path -LiteralPath $ancestor) {
            $isLink = $true
            try { $isLink = Test-GkReparsePoint -Path $ancestor } catch { $isLink = $true }
            if ($isLink) {
                $state.Problems = @("'$full' lies below '$ancestor', which is a junction, symbolic link or other reparse point (or could not be inspected).")
                return $state
            }
        }
        $ancestor = Split-Path -Parent $ancestor
    }
    if (-not (Test-Path -LiteralPath $full)) {
        if ($Purpose -eq 'Purge') { $state.Problems = @("'$full' does not exist.") }
        return $state
    }
    $state.Exists = $true
    $state.Kind = 'foreign'
    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        $state.Problems = @("'$full' exists and is not a folder.")
        return $state
    }
    if (Test-GkReparsePoint -Path $full) {
        $state.Problems = @("'$full' is a junction, symbolic link or other reparse point.")
        return $state
    }
    $state.OwnerTrusted = Test-GkOwnerTrusted -Path $full -AdditionalTrustedSids $AdditionalTrustedSids

    $defaultDir = ''
    if ($env:ProgramData) { $defaultDir = ConvertTo-GkComparablePath -Path (Join-Path $env:ProgramData 'AzureAIGatekeeper') }
    if (Test-GkDataMarker -Path $full) {
        $state.Kind = 'marked'
    } elseif (@(Get-ChildItem -LiteralPath $full -Force -ErrorAction Stop).Count -eq 0) {
        $state.Kind = 'empty'
    } elseif ($defaultDir -and $full -ieq $defaultDir) {
        $state.Kind = 'legacy-default'
    } elseif ($AllowUnmarked) {
        $state.Kind = 'adopted'
    }

    if ($Purpose -eq 'Purge') {
        if ($state.Kind -ne 'marked') {
            $problems += "'$full' does not carry the marker file '$($script:GkDataMarkerName)' that the installer writes, so it is not known to be this product's data folder."
        } elseif (-not $state.OwnerTrusted) {
            $problems += "'$full' is not owned by SYSTEM, Administrators or TrustedInstaller."
        }
    } elseif ($state.Kind -eq 'foreign') {
        $problems += ("'$full' exists, is not empty and was not created by this installer (the marker file " +
            "'$($script:GkDataMarkerName)' is missing). Choose another folder, empty it, or - if it really is this " +
            "product's data folder from an earlier installation - run the installer with -AdoptExistingDataDir.")
    }
    $state.Problems = $problems
    return $state
}

function Move-GkDirectoryAside {
    <#
    Renames a folder to "<name>.<Suffix>-<timestamp>" next to where it was and returns the
    new path. The folder is renamed as one object; nothing inside it is opened. Refuses
    reparse points.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$Suffix = 'untrusted'
    )
    $full = ConvertTo-GkComparablePath -Path $Path
    if (-not $full -or -not (Test-Path -LiteralPath $full -PathType Container)) {
        throw "Cannot move '$Path' aside: it is not an existing folder."
    }
    if (Test-GkReparsePoint -Path $full) {
        throw "Refusing to move '$full' aside: it is a junction, symbolic link or other reparse point."
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $aside = "$full.$Suffix-$stamp"
    $n = 1
    while (Test-Path -LiteralPath $aside) {
        $aside = "$full.$Suffix-$stamp-$n"
        $n++
    }
    try {
        [System.IO.Directory]::Move($full, $aside)
    } catch {
        throw "Could not move '$full' aside to '$aside': $($_.Exception.Message)"
    }
    return $aside
}

# ---------------------------------------------------------------------------
# Owner and access list replacement
# ---------------------------------------------------------------------------

function Get-GkTreeItems {
    <#
    Lists every file and folder below $Root (not $Root itself), parents before children.
    Throws on a reparse point instead of following it.
    #>
    param([Parameter(Mandatory = $true)][string]$Root)
    $result = @()
    foreach ($child in @(Get-ChildItem -LiteralPath $Root -Force -ErrorAction Stop)) {
        if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "'$($child.FullName)' is a junction, symbolic link or other reparse point. Remove it and run the script again."
        }
        $result += $child.FullName
        if ($child.PSIsContainer) {
            $result += @(Get-GkTreeItems -Root $child.FullName)
        }
    }
    return $result
}

function Get-GkAclProblems {
    <# Compares the owner and access list of $Path with what Set-GkProtectedAcl should have written. #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$OwnerSid,
        [Parameter(Mandatory = $true)][string[]]$FullControlSids,
        [string[]]$ReadSids = @(),
        [int]$ReadMask = 0
    )
    $problems = @()
    $info = Get-GkAclInfo -Path $Path
    if ($info.Owner -ne $OwnerSid) {
        $problems += "owner is $($info.Owner), expected $OwnerSid"
    }
    if (-not $info.Protected) {
        $problems += "permissions are still inherited from the parent folder"
    }
    $seen = @{}
    foreach ($rule in $info.Rules) {
        if (-not $rule.Allow) {
            $problems += "unexpected deny entry for $($rule.Sid)"
            continue
        }
        if ($FullControlSids -contains $rule.Sid) {
            $seen[$rule.Sid] = $true
            continue
        }
        if ($ReadSids -contains $rule.Sid) {
            if (($rule.Mask -band (-bnot $ReadMask)) -ne 0) {
                $problems += ("{0} has more than read access (mask 0x{1:X})" -f $rule.Sid, $rule.Mask)
            }
            $seen[$rule.Sid] = $true
            continue
        }
        $problems += ("unexpected entry for {0} (mask 0x{1:X})" -f $rule.Sid, $rule.Mask)
    }
    foreach ($sid in (@($FullControlSids) + @($ReadSids))) {
        if (-not $seen.ContainsKey($sid)) {
            $problems += "expected entry for $sid is missing"
        }
    }
    return $problems
}

function Set-GkProtectedAcl {
    <#
    .SYNOPSIS
        Sets the owner of one file or folder and REPLACES its whole access list.
    .DESCRIPTION
        1. Refuses reparse points.
        2. Sets the owner with icacls /setowner and checks the exit code.
        3. Writes a protected access list (inheritance from the parent switched off, every
           earlier entry dropped): full control for -FullControlSids, and for -ReadSids
           the access selected by -ReadMode:
             None            no entry
             ReadFile        read (for a single file)
             TraverseOnly    pass through a folder without listing it; not inherited
             ReadExecuteTree read and execute, inherited by everything below a folder
        4. Reads the result back and throws unless owner and entries are exactly as written.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$OwnerSid,
        [Parameter(Mandatory = $true)][string[]]$FullControlSids,
        [string[]]$ReadSids = @(),
        [ValidateSet('None', 'ReadFile', 'TraverseOnly', 'ReadExecuteTree')][string]$ReadMode = 'None'
    )
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to change permissions on '$Path': it is a junction, symbolic link or other reparse point."
    }
    $isDir = $item.PSIsContainer
    $fullPath = $item.FullName

    $icacls = Get-GkSystemTool -Name 'icacls.exe'
    [void](Invoke-GkNative -FilePath $icacls -ArgumentList @($fullPath, '/setowner', "*$OwnerSid", '/L', '/Q') `
        -What "Setting the owner of '$fullPath'")

    $inherit = ''
    if ($isDir) { $inherit = 'OICI' }
    $sddl = 'D:P'
    foreach ($sid in $FullControlSids) {
        $sddl += "(A;$inherit;FA;;;$sid)"
    }
    $readMask = 0
    $effectiveReadSids = @()
    if ($ReadMode -ne 'None' -and $ReadSids.Count -gt 0) {
        $effectiveReadSids = $ReadSids
        $readInherit = ''
        if ($ReadMode -eq 'ReadFile') {
            $readMask = $script:GkMaskFileRead
        } elseif ($ReadMode -eq 'TraverseOnly') {
            if (-not $isDir) { throw "ReadMode TraverseOnly applies to folders only ('$fullPath')." }
            $readMask = $script:GkMaskTraverseOnly
        } else {
            $readMask = $script:GkMaskReadExecute
            if ($isDir) { $readInherit = 'OICI' }
        }
        foreach ($sid in $ReadSids) {
            $sddl += ("(A;{0};0x{1:x};;;{2})" -f $readInherit, $readMask, $sid)
        }
    }

    if ($isDir) {
        $security = New-Object System.Security.AccessControl.DirectorySecurity
    } else {
        $security = New-Object System.Security.AccessControl.FileSecurity
    }
    $security.SetSecurityDescriptorSddlForm($sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    try {
        # Written through the .NET API rather than Set-Acl: only the access list is sent to
        # Windows (the object marks nothing else as changed), so no audit-related privilege
        # is involved. .NET Framework has an instance method; .NET (PowerShell 7) an extension.
        if ($item.PSObject.Methods['SetAccessControl']) {
            $item.SetAccessControl($security)
        } else {
            [System.IO.FileSystemAclExtensions]::SetAccessControl($item, $security)
        }
    } catch {
        throw "Setting the permissions of '$fullPath' failed: $($_.Exception.Message)"
    }

    $problems = @(Get-GkAclProblems -Path $fullPath -OwnerSid $OwnerSid -FullControlSids $FullControlSids `
        -ReadSids $effectiveReadSids -ReadMask $readMask)
    if ($problems.Count -gt 0) {
        throw "The permissions of '$fullPath' are not as required after setting them: $($problems -join '; ')"
    }
}

function Protect-GkDataDirectory {
    <#
    .SYNOPSIS
        Locks down the configuration/data folder and everything already inside it.
    .DESCRIPTION
        Folder itself      owner -OwnerSid; full control for -FullControlSids; -ReaderSids
                           may pass through it but not list or write.
        config.toml        full control for -FullControlSids; read for -ReaderSids (the
                           per-user agent and the per-user CLI read this one file).
        Everything else    (logs, backups, anything found) full control for
                           -FullControlSids only.
        New files inherit full control for -FullControlSids and nothing else.
        Any failure throws; nothing is left half-reported.

        The location is checked first (Get-GkDataLocationProblems): a drive root, a
        top-level folder or a system location is never re-owned or re-permissioned,
        whoever calls this function.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$OwnerSid = $script:GkSidAdministrators,
        [string[]]$FullControlSids = @($script:GkSidSystem, $script:GkSidAdministrators),
        [string[]]$ReaderSids = @($script:GkSidUsers),
        [string]$ConfigFileName = 'config.toml'
    )
    $root = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName
    $locationProblems = @(Get-GkDataLocationProblems -Path $root)
    if ($locationProblems.Count -gt 0) {
        throw ("Refusing to change the owner and permissions of '$root':`n  - " + ($locationProblems -join "`n  - "))
    }
    Set-GkProtectedAcl -Path $root -OwnerSid $OwnerSid -FullControlSids $FullControlSids `
        -ReadSids $ReaderSids -ReadMode TraverseOnly
    $configPath = Join-Path $root $ConfigFileName
    foreach ($child in @(Get-GkTreeItems -Root $root)) {
        $isConfig = ($child -ieq $configPath) -and (Test-Path -LiteralPath $child -PathType Leaf)
        if ($isConfig) {
            Set-GkProtectedAcl -Path $child -OwnerSid $OwnerSid -FullControlSids $FullControlSids `
                -ReadSids $ReaderSids -ReadMode ReadFile
        } else {
            Set-GkProtectedAcl -Path $child -OwnerSid $OwnerSid -FullControlSids $FullControlSids
        }
    }
}

function Protect-GkInstallDirectory {
    <#
    Locks down the program folder: owner -OwnerSid, full control for -FullControlSids,
    read and execute for -ReaderSids on the folder and everything below it (the per-user
    agents run the interpreter from here). Existing children are reset to the same rules.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [string]$OwnerSid = $script:GkSidAdministrators,
        [string[]]$FullControlSids = @($script:GkSidSystem, $script:GkSidAdministrators),
        [string[]]$ReaderSids = @($script:GkSidUsers)
    )
    $root = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName
    Set-GkProtectedAcl -Path $root -OwnerSid $OwnerSid -FullControlSids $FullControlSids `
        -ReadSids $ReaderSids -ReadMode ReadExecuteTree
    foreach ($child in @(Get-GkTreeItems -Root $root)) {
        Set-GkProtectedAcl -Path $child -OwnerSid $OwnerSid -FullControlSids $FullControlSids `
            -ReadSids $ReaderSids -ReadMode ReadExecuteTree
    }
}

# ---------------------------------------------------------------------------
# Executables
# ---------------------------------------------------------------------------

function Get-GkPythonInfo {
    <# Runs a trusted interpreter in isolated mode and returns its version and layout. #>
    param([Parameter(Mandatory = $true)][string]$PythonExe)
    $code = "import sys; print('%d.%d' % sys.version_info[:2]); print(sys.prefix); print(sys.base_prefix); print(sys.executable)"
    $out = Invoke-GkNative -FilePath $PythonExe -ArgumentList @('-I', '-c', $code) -What "Querying Python at '$PythonExe'"
    $parts = @($out -split "`r?`n" | Where-Object { $_ -ne '' })
    if ($parts.Count -lt 4) {
        throw "Unexpected answer from Python at '$PythonExe'."
    }
    return [pscustomobject]@{
        Version    = [version]$parts[0]
        Prefix     = $parts[1]
        BasePrefix = $parts[2]
        Executable = $parts[3]
    }
}

function Resolve-GkBasePython {
    <#
    .SYNOPSIS
        Chooses the Python interpreter the virtual environments are created from.
    .DESCRIPTION
        With -Requested, only that file is considered. Otherwise every python.exe found
        on PATH is considered in PATH order, followed by Python folders directly under
        Program Files. A candidate is used only if Get-GkPathTrustProblems reports
        nothing; untrusted candidates are never executed, and the reasons are printed.
        The interpreter must be version -MinimumVersion or newer and must not itself be
        a virtual environment.
    #>
    param(
        [string]$Requested = '',
        [version]$MinimumVersion = '3.11'
    )
    $candidates = @()
    if ($Requested) {
        if (-not (Test-Path -LiteralPath $Requested -PathType Leaf)) {
            throw "Python interpreter not found: $Requested"
        }
        $candidates += (Get-Item -LiteralPath $Requested -Force).FullName
    } else {
        foreach ($cmd in @(Get-Command -Name 'python.exe' -CommandType Application -All -ErrorAction SilentlyContinue)) {
            $candidates += $cmd.Source
        }
        foreach ($root in @($env:ProgramFiles)) {
            if (-not $root) { continue }
            foreach ($dir in @(Get-ChildItem -LiteralPath $root -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending)) {
                $exe = Join-Path $dir.FullName 'python.exe'
                if (Test-Path -LiteralPath $exe -PathType Leaf) { $candidates += $exe }
            }
        }
    }
    $rejected = @()
    $seen = @{}
    foreach ($candidate in $candidates) {
        $key = $candidate.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $problems = @(Get-GkPathTrustProblems -Path $candidate)
        if ($problems.Count -gt 0) {
            $shown = @($problems | Select-Object -First 3)
            if ($problems.Count -gt 3) { $shown += "(and $($problems.Count - 3) more)" }
            $rejected += "$candidate`n      - " + ($shown -join "`n      - ")
            continue
        }
        try {
            $info = Get-GkPythonInfo -PythonExe $candidate
        } catch {
            $rejected += "$candidate`n      - $($_.Exception.Message)"
            continue
        }
        if ($info.Version -lt $MinimumVersion) {
            $rejected += "$candidate`n      - Python $($info.Version) is older than $MinimumVersion."
            continue
        }
        if ($info.Prefix -ne $info.BasePrefix) {
            $rejected += "$candidate`n      - it is a virtual environment; a machine-wide base installation is required."
            continue
        }
        return [pscustomobject]@{ Path = $candidate; Version = $info.Version; Rejected = $rejected }
    }
    $message = "No usable Python $MinimumVersion+ interpreter was found. Install Python machine-wide into a folder " +
        "that only administrators can change (for example under Program Files), or pass -PythonExe."
    if ($rejected.Count -gt 0) {
        $message += "`nCandidates that were refused:`n  * " + ($rejected -join "`n  * ")
    }
    throw $message
}

function Resolve-GkNssm {
    <#
    Finds nssm.exe: -Requested if given, else tools\nssm.exe next to the package, else the
    first nssm.exe on PATH. The file must pass the same location check as Python. If
    -ExpectedSha256 is given the file must match it.
    #>
    param(
        [string]$Requested = '',
        [string]$PackageRoot = '',
        [string]$ExpectedSha256 = '',
        [string[]]$AdditionalTrustedSids = @()
    )
    $path = ''
    if ($Requested) {
        if (-not (Test-Path -LiteralPath $Requested -PathType Leaf)) { throw "NSSM not found: $Requested" }
        $path = (Get-Item -LiteralPath $Requested -Force).FullName
    } else {
        if ($PackageRoot) {
            $bundled = Join-Path (Join-Path $PackageRoot 'tools') 'nssm.exe'
            if (Test-Path -LiteralPath $bundled -PathType Leaf) { $path = (Get-Item -LiteralPath $bundled -Force).FullName }
        }
        if (-not $path) {
            $cmd = @(Get-Command -Name 'nssm.exe' -CommandType Application -ErrorAction SilentlyContinue) | Select-Object -First 1
            if ($cmd) { $path = $cmd.Source }
        }
    }
    if (-not $path) {
        throw ("NSSM (nssm.exe) was not found. Obtain it from a source you trust, place it in a folder that only " +
            "administrators can change, and pass -NssmExe <path> (optionally with -NssmSha256 <hash>).")
    }
    Assert-GkTrustedPath -Path $path -What 'NSSM' -AdditionalTrustedSids $AdditionalTrustedSids
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ExpectedSha256) {
        if ($hash -ne $ExpectedSha256.Trim().ToLowerInvariant()) {
            throw "NSSM at '$path' has SHA-256 $hash, which does not match the expected value $ExpectedSha256."
        }
    }
    return [pscustomobject]@{ Path = $path; Sha256 = $hash; HashVerified = [bool]$ExpectedSha256 }
}

# ---------------------------------------------------------------------------
# Configuration check before installation
# ---------------------------------------------------------------------------

function Test-GkConfigWithPackage {
    <#
    .SYNOPSIS
        Checks a configuration with the validator of the package that is about to be
        installed, before anything is installed. Changes nothing.
    .DESCRIPTION
        Runs -PythonExe in isolated mode with the wheel on its import path (a wheel is a
        zip archive Python can import from) and applies the package's own parser and
        service validation: TOML syntax, value types, https:// upstream without
        credentials, TLS verification on, loopback listener, numeric limits. Both files
        must already have passed the location checks; the caller is responsible for that.

        Give either -ConfigPath (an existing file; a leading byte-order mark is ignored
        because the installer removes it later) or -ConfigText.

        listen_port = 0 is refused here although the validator accepts it: it asks Windows
        for a free port at every start, so an installed service would have no known address.

        Returns an object: Ok, Message (the reason for the refusal when not Ok) and
        ListenPort (the port the service will listen on when Ok).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$PythonExe,
        [Parameter(Mandatory = $true)][string]$WheelPath,
        [string]$ConfigPath = '',
        [AllowEmptyString()][string]$ConfigText = ''
    )
    $code = @(
        'import base64, os, sys, tomllib',
        'wheel = os.path.normcase(os.path.abspath(sys.argv[1]))',
        'sys.path.insert(0, wheel)',
        'import azure_ai_gatekeeper.config as c',
        'if not os.path.normcase(os.path.abspath(c.__file__)).startswith(wheel + os.sep):',
        '    print("the validator was loaded from %s, not from the wheel" % c.__file__)',
        '    sys.exit(4)',
        'data = open(sys.argv[3], "rb").read() if sys.argv[2] == "file" else base64.b64decode(sys.argv[3])',
        'data = data[3:] if data[:3] == bytes((0xEF, 0xBB, 0xBF)) else data',
        'try:',
        '    cfg = c.parse_config_dict(tomllib.loads(data.decode("utf-8")))',
        '    c.validate_service_config(cfg)',
        'except Exception as exc:',
        '    print("%s: %s" % (type(exc).__name__, exc))',
        '    sys.exit(3)',
        'print("listen_port=%d" % cfg.proxy.listen_port)'
    ) -join "`n"
    if (-not (Test-Path -LiteralPath $WheelPath -PathType Leaf)) {
        throw "Package wheel not found: $WheelPath"
    }
    if ($ConfigPath) {
        $source = @('file', $ConfigPath)
    } else {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $source = @('text', [Convert]::ToBase64String($utf8.GetBytes($ConfigText)))
    }
    $out = Invoke-GkNative -FilePath $PythonExe -ArgumentList (@('-I', '-c', $code, $WheelPath) + $source) `
        -What 'Checking the configuration with the packaged validator' -AllowFailure
    $exit = $script:GkLastNativeExitCode
    $text = ([string]$out).Trim()
    if ($exit -eq 0 -and $text -match '^listen_port=(\d+)$') {
        $port = [int]$Matches[1]
        if ($port -eq 0) {
            return [pscustomobject]@{
                Ok         = $false
                Message    = ("proxy.listen_port is 0, which lets Windows pick a different free port at every start. " +
                    "An installed service needs a fixed port: set listen_port to a number from 1 to 65535.")
                ListenPort = 0
            }
        }
        return [pscustomobject]@{ Ok = $true; Message = ''; ListenPort = $port }
    }
    if ($exit -eq 3) {
        return [pscustomobject]@{ Ok = $false; Message = $text; ListenPort = 0 }
    }
    throw "The packaged configuration validator could not be run (exit code $exit) with '$PythonExe' and '$WheelPath'. Output: $text"
}

function ConvertTo-GkConfigPointerText {
    <#
    The content of the file that tells Check-MyProxy.cmd where config.toml is: the path on
    one line. The command interpreter reads it in the OEM code page, so a path that cannot
    be written in that code page, or that contains characters the command interpreter
    treats specially, is refused (returns $null) and the caller reports it.
    #>
    param([Parameter(Mandatory = $true)][string]$ConfigPath)
    if ($ConfigPath -match '[%!^&<>|"\x00-\x1F]') { return $null }
    $oem = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
    if ($oem.GetString($oem.GetBytes($ConfigPath)) -cne $ConfigPath) { return $null }
    return $ConfigPath
}

function Write-GkConfigPointer {
    <# Writes the pointer file into the program folder. Returns $false if the path cannot be recorded. #>
    param(
        [Parameter(Mandatory = $true)][string]$InstallDir,
        [Parameter(Mandatory = $true)][string]$ConfigPath
    )
    $text = ConvertTo-GkConfigPointerText -ConfigPath $ConfigPath
    if ($null -eq $text) { return $false }
    $oem = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
    [System.IO.File]::WriteAllText((Join-Path $InstallDir $script:GkConfigPointerName), ($text + "`r`n"), $oem)
    return $true
}

# ---------------------------------------------------------------------------
# Running agents, per-user caches
# ---------------------------------------------------------------------------

function Test-GkAgentCommandLine {
    <# True if a process command line is "python -m azure_ai_gatekeeper ... agent". #>
    param([AllowNull()][AllowEmptyString()][string]$CommandLine)
    if (-not $CommandLine) { return $false }
    return ($CommandLine -match '-m\s+azure_ai_gatekeeper(\s|$)' -and $CommandLine -match '\sagent(\s|$)')
}

function Stop-GkAgentProcesses {
    <# Stops the per-user agents of all users. Returns the number of processes stopped. #>
    $stopped = 0
    $processes = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue)
    foreach ($p in $processes) {
        if (Test-GkAgentCommandLine -CommandLine $p.CommandLine) {
            try {
                Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
                $stopped++
            } catch {
                # A launcher exits by itself when its child interpreter is stopped.
                if (Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue) {
                    Write-Warning "Could not stop agent process $($p.ProcessId): $($_.Exception.Message)"
                }
            }
        }
    }
    return $stopped
}

function Remove-GkUserCache {
    <#
    .SYNOPSIS
        Removes one user's token cache below a profile folder. Returns what it did.
    .DESCRIPTION
        Only the known cache files are deleted, by name, and the cache folder is removed
        only if it is then empty. A cache folder (or AppData\Local) that is a reparse
        point is skipped: the folder belongs to the user, and an administrator must not
        be led into deleting through a link.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ProfilePath,
        [string]$FolderName = 'AzureAIGatekeeper'
    )
    $local = Join-Path (Join-Path $ProfilePath 'AppData') 'Local'
    $cacheDir = Join-Path $local $FolderName
    if (-not (Test-Path -LiteralPath $cacheDir -PathType Container)) {
        return 'none'
    }
    foreach ($p in @((Join-Path $ProfilePath 'AppData'), $local, $cacheDir)) {
        if (Test-GkReparsePoint -Path $p) { return 'skipped-link' }
    }
    $removed = $false
    foreach ($name in @('msal_token_cache.dpapi', 'msal_token_cache.tmp')) {
        $file = Join-Path $cacheDir $name
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            if (Test-GkReparsePoint -Path $file) { return 'skipped-link' }
            Remove-Item -LiteralPath $file -Force -ErrorAction Stop
            $removed = $true
        }
    }
    if (@(Get-ChildItem -LiteralPath $cacheDir -Force).Count -eq 0) {
        Remove-Item -LiteralPath $cacheDir -Force -ErrorAction Stop
        return 'removed'
    }
    if ($removed) { return 'removed-files-kept-folder' }
    return 'kept-unknown-content'
}

function Wait-GkServiceStopped {
    param([Parameter(Mandatory = $true)][string]$ServiceName, [int]$TimeoutSeconds = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -eq 'Stopped') { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Remove-GkService {
    <#
    Stops and deletes a Windows service and checks that it is gone (or marked for
    deletion). Uses nssm.exe if given, otherwise sc.exe. Returns $false if there was no
    such service.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ServiceName,
        [string]$NssmExe = ''
    )
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if (-not $svc) { return $false }
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        if (-not (Wait-GkServiceStopped -ServiceName $ServiceName)) {
            throw "Service '$ServiceName' did not stop within 30 seconds. Stop it manually and run the script again."
        }
    }
    $removed = $false
    if ($NssmExe -and (Test-Path -LiteralPath $NssmExe -PathType Leaf)) {
        [void](Invoke-GkNative -FilePath $NssmExe -ArgumentList @('remove', $ServiceName, 'confirm') `
            -What "Removing service '$ServiceName' with NSSM" -OutputEncoding ([System.Text.Encoding]::Unicode) -AllowFailure)
        $removed = ($script:GkLastNativeExitCode -eq 0)
    }
    if (-not $removed) {
        $sc = Get-GkSystemTool -Name 'sc.exe'
        [void](Invoke-GkNative -FilePath $sc -ArgumentList @('delete', $ServiceName) -What "Deleting service '$ServiceName'")
    }
    return $true
}
