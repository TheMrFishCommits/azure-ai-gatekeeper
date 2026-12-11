<#
.SYNOPSIS
    Uninstalls Azure AI Gatekeeper. Must be run by an administrator.
.DESCRIPTION
    Works under Windows PowerShell 5.1 and PowerShell 7.

    Always removed:
      * the logon task that starts the per-user agents (one machine-wide task; it is the
        only autostart entry the product creates, so removing it covers every user);
      * running agent processes of all users;
      * the Windows service (stopped first, then deleted);
      * the program folder with both virtual environments and the private nssm.exe copy.

    Kept unless -Purge is given:
      * the data folder (config.toml and service logs);
      * each user's encrypted token cache in %LOCALAPPDATA%\AzureAIGatekeeper.

    Never removed (not reachable or not owned by this product):
      * token caches in profiles that are not on this machine at the time (roaming or
        container profiles that are not attached), and caches in a custom auth.cache_dir;
      * cache folders that are junctions or links (they are skipped and reported);
      * sign-in state held by Windows itself (the account broker) or by Microsoft Entra ID.
        Deleting a cache does not revoke tokens that were already issued;
      * packages that a release before the virtual-environment layout installed into a
        machine-wide Python. Remove those with "python -m pip uninstall azure-ai-gatekeeper".

    What was removed and what was kept is printed at the end.
.PARAMETER Purge
    Also delete the data folder and every reachable per-user token cache. The data folder
    is deleted only if it carries the marker file the installer writes into it
    (.azure-ai-gatekeeper-data), is owned by SYSTEM, Administrators or TrustedInstaller,
    and is not a drive root, a top-level folder, a system location, a link or a folder
    reached through a link, and its path contains no "%". Otherwise it is left alone and
    reported.
.PARAMETER ProgramDataDir
    The data folder. Give it when the installation used a custom -ProgramDataDir.
#>
[CmdletBinding()]
param(
    [string]$ServiceName = "AzureAIGatekeeper",
    [string]$TaskName = "AzureAIGatekeeper-UserAgent",
    [string]$InstallDir = "$env:ProgramFiles\AzureAIGatekeeper",
    [string]$ProgramDataDir = "$env:ProgramData\AzureAIGatekeeper",
    [switch]$Purge
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "Gatekeeper.Common.ps1")

if (-not (Test-GkIsAdministrator)) {
    throw "Please run this script from an elevated (Administrator) PowerShell prompt."
}

$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$ProgramDataDir = [System.IO.Path]::GetFullPath($ProgramDataDir)
$removed = @()
$kept = @()
$warnings = @()

# Do not hold the program folder open as the working directory while deleting it.
Set-Location -LiteralPath $env:SystemRoot

if ($Purge) {
    Write-Host "Mode: -Purge. Program files, configuration, logs and per-user token caches will be removed." -ForegroundColor Yellow
} else {
    Write-Host "Mode: default. Program files are removed; configuration, logs and per-user token caches are KEPT." -ForegroundColor Yellow
    Write-Host "      Run again with -Purge to remove those as well."
}
Write-Host ""

# 1. Autostart for all users
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        throw "Scheduled task '$TaskName' is still present after removing it."
    }
    $removed += "Logon task '$TaskName' (agent autostart for all users)"
} else {
    Write-Host "Logon task '$TaskName' was not present."
}

# 2. Service
$installedNssm = Join-Path $InstallDir "bin\nssm.exe"
if (Remove-GkService -ServiceName $ServiceName -NssmExe $installedNssm) {
    $removed += "Windows service '$ServiceName'"
} else {
    Write-Host "Windows service '$ServiceName' was not present."
}

# 3. Running agents of all users
$stopped = Stop-GkAgentProcesses
if ($stopped -gt 0) {
    $removed += "$stopped running agent process(es)"
}

# 4. Program folder
if (Test-Path -LiteralPath $InstallDir) {
    $marker = Join-Path $InstallDir $script:GkInstallMarkerName
    if (Test-GkReparsePoint -Path $InstallDir) {
        $warnings += "Program folder '$InstallDir' is a junction or link and was not removed."
    } elseif (-not (Test-Path -LiteralPath $marker -PathType Leaf)) {
        $warnings += "Program folder '$InstallDir' was not created by the installer (marker file missing) and was not removed."
    } else {
        $done = $false
        $lastError = ""
        for ($attempt = 1; $attempt -le 5 -and -not $done; $attempt++) {
            try {
                Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction Stop
                $done = $true
            } catch {
                $lastError = $_.Exception.Message
                Start-Sleep -Seconds 1
            }
        }
        if ($done) {
            $removed += "Program folder '$InstallDir' (virtual environments, nssm.exe copy, helper scripts)"
        } else {
            $warnings += "Program folder '$InstallDir' could not be removed completely ($lastError). Close programs that use it and delete it manually."
        }
    }
} else {
    Write-Host "Program folder '$InstallDir' was not present."
}

# 5. Data folder and per-user caches
if ($Purge) {
    if (Test-Path -LiteralPath $ProgramDataDir) {
        # The same check the installer runs. Only a folder that carries the installer's
        # marker file, in an acceptable location, is ever deleted.
        $dataState = Get-GkDataDirectoryState -Path $ProgramDataDir -Purpose Purge -InstallDir $InstallDir
        if ($dataState.Problems.Count -gt 0) {
            $warnings += ("Data folder '$ProgramDataDir' was NOT removed: " + ($dataState.Problems -join ' ') +
                " If it is this product's data folder, inspect it and delete it manually.")
        } else {
            # Only the path that passed the check is listed and deleted.
            $dataDir = $dataState.Path
            try {
                # Refuses to descend into links; lists files before folders are removed.
                $items = @(Get-GkTreeItems -Root $dataDir)
                [array]::Reverse($items)
                foreach ($item in $items) {
                    Remove-Item -LiteralPath $item -Force -ErrorAction Stop
                }
                Remove-Item -LiteralPath $dataDir -Force -ErrorAction Stop
                $removed += "Data folder '$dataDir' (config.toml, logs)"
            } catch {
                $warnings += "Data folder '$dataDir' could not be removed completely: $($_.Exception.Message)"
            }
        }
    }

    $profiles = @(Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.LocalPath })
    $cacheRemoved = 0
    foreach ($userProfile in $profiles) {
        if (-not (Test-Path -LiteralPath $userProfile.LocalPath -PathType Container)) { continue }
        try {
            $result = Remove-GkUserCache -ProfilePath $userProfile.LocalPath
        } catch {
            $warnings += "Token cache under '$($userProfile.LocalPath)' could not be removed: $($_.Exception.Message)"
            continue
        }
        if ($result -eq 'removed' -or $result -eq 'removed-files-kept-folder') { $cacheRemoved++ }
        if ($result -eq 'removed-files-kept-folder' -or $result -eq 'kept-unknown-content') {
            $warnings += "Cache folder under '$($userProfile.LocalPath)' contains files this product did not create; they were left in place."
        }
        if ($result -eq 'skipped-link') {
            $warnings += "Cache folder under '$($userProfile.LocalPath)' is (or is reached through) a junction or link and was skipped."
        }
    }
    $removed += "Token caches in $cacheRemoved of $($profiles.Count) local user profile(s)"
    $kept += "Token caches in profiles not present on this machine, or in a custom auth.cache_dir"
} else {
    if (Test-Path -LiteralPath $ProgramDataDir) {
        $kept += "Data folder '$ProgramDataDir' (config.toml, logs)"
    }
    $kept += "Per-user token caches in %LOCALAPPDATA%\AzureAIGatekeeper of every profile (encrypted for that user)"
}
$kept += "Sign-in state held by Windows or Microsoft Entra ID (deleting a cache does not revoke issued tokens)"
$kept += "Packages installed into a machine-wide Python by releases that predate the virtual-environment layout"

Write-Host ""
Write-Host "Removed:" -ForegroundColor Green
if ($removed.Count -eq 0) { Write-Host "  (nothing was installed)" }
foreach ($line in $removed) { Write-Host "  - $line" }
Write-Host "Kept / not touched:" -ForegroundColor Yellow
foreach ($line in $kept) { Write-Host "  - $line" }
if (-not $Purge) {
    Write-Host ""
    Write-Host "To also remove configuration, logs and token caches, run scripts\uninstall.ps1 -Purge"
    Write-Host "from the release package (the copy in the program folder has just been removed)."
}
if ($warnings.Count -gt 0) {
    Write-Host ""
    foreach ($line in $warnings) { Write-Warning $line }
    exit 1
}
exit 0
