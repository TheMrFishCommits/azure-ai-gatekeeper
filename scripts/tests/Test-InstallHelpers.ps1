<#
.SYNOPSIS
    Self-test for scripts\Gatekeeper.Common.ps1. Safe to run without administrator rights.
.DESCRIPTION
    Exercises the installer/uninstaller helper functions against a temporary folder only.
    It never changes services, scheduled tasks, the registry, Program Files or ProgramData.
    System folders are only named in read-only location checks; every function that changes
    permissions, moves or deletes is given paths below the temporary folder only.

    Run it under both shells the scripts support:
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\tests\Test-InstallHelpers.ps1
        pwsh -NoProfile -File scripts\tests\Test-InstallHelpers.ps1

    -PythonExe is optional. When given, the generated configuration is parsed with Python's
    tomllib and command-line quoting is checked against a real child process.
    -WheelPath is optional too. With both, configurations are checked with the validator
    inside that azure_ai_gatekeeper wheel, the way the installer does before it changes
    anything.

    Without administrator rights a file's owner cannot be set to the Administrators group,
    so the ownership checks then use the current user as the owner. The access-list logic
    under test is the same.
#>
[CmdletBinding()]
param(
    [string]$PythonExe = '',
    [string]$WheelPath = '',
    [string]$WorkRoot = $env:TEMP
)

$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'Gatekeeper.Common.ps1')

$script:Failures = 0
$script:Passes = 0

function Assert-True {
    param([bool]$Condition, [string]$Name)
    if ($Condition) {
        $script:Passes++
        Write-Host "  ok    $Name"
    } else {
        $script:Failures++
        Write-Host "  FAIL  $Name" -ForegroundColor Red
    }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$Name)
    $threw = $false
    try { & $Action | Out-Null } catch { $threw = $true }
    Assert-True -Condition $threw -Name $Name
}

$isAdmin = Test-GkIsAdministrator
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$ownerSid = $me
if ($isAdmin) { $ownerSid = 'S-1-5-32-544' }
$fullSids = @('S-1-5-18', 'S-1-5-32-544')
if (-not $isAdmin) { $fullSids += $me }   # keep access to the temporary files
$everyone = 'S-1-1-0'
$icacls = Get-GkSystemTool -Name 'icacls.exe'

$work = Join-Path $WorkRoot ("gk-helper-test-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
Write-Host "PowerShell $($PSVersionTable.PSVersion); administrator: $isAdmin"

try {
    Write-Host "Text files"
    $cfgText = New-GkConfigToml -UpstreamBaseUrl 'https://gateway.example.net/' -TenantId 'contoso.example' `
        -ClientId '11111111-1111-1111-1111-111111111111' -Scope 'api://22222222-2222-2222-2222-222222222222/AI.Access' `
        -ApiKeyHeaderMode apim -ListenPort 4100
    $cfgFile = Join-Path $work 'config.toml'
    Write-GkUtf8NoBom -Path $cfgFile -Text ($cfgText + "# caf" + [char]0xE9 + "`r`n")
    $bytes = [System.IO.File]::ReadAllBytes($cfgFile)
    Assert-True (-not (Test-GkUtf8Bom -Path $cfgFile)) 'config is written without a byte-order mark'
    Assert-True ($bytes[0] -eq 0x23) 'first byte of the config is "#"'
    $tail = $bytes[($bytes.Length - 4)..($bytes.Length - 1)]
    Assert-True ($tail[0] -eq 0xC3 -and $tail[1] -eq 0xA9) 'non-ASCII text is encoded as UTF-8'
    Assert-True ($cfgText -match 'listen_port = 4100') 'listen port is rendered'
    Assert-True ($cfgText -match 'upstream_base_url = "https://gateway.example.net"') 'trailing slash is trimmed from the gateway URL'
    Assert-True ($cfgText -match 'upstream_api_key_headers = \["Ocp-Apim-Subscription-Key"\]') 'header mode is rendered'
    Assert-Throws { New-GkConfigToml -UpstreamBaseUrl 'http://gateway.example.net' -TenantId 't' -ClientId 'c' -Scope 's' } 'http:// gateway URL is refused'
    Assert-Throws { ConvertTo-GkTomlString -Value "a`nb" } 'line break in a config value is refused'
    Assert-True ((ConvertTo-GkTomlString -Value 'a\b"c') -eq 'a\\b\"c') 'backslash and quote are escaped for TOML'

    $bomFile = Join-Path $work 'bom.toml'
    [System.IO.File]::WriteAllBytes($bomFile, [byte[]](0xEF, 0xBB, 0xBF, 0x61, 0x3D, 0x31))
    Assert-True (Test-GkUtf8Bom -Path $bomFile) 'byte-order mark is detected'
    Assert-True (Remove-GkUtf8Bom -Path $bomFile) 'byte-order mark is removed'
    Assert-True ([System.IO.File]::ReadAllText($bomFile) -eq 'a=1') 'content is intact after removing the mark'
    Assert-True (-not (Remove-GkUtf8Bom -Path $bomFile)) 'removing the mark twice is a no-op'

    Write-Host "Native command lines"
    Assert-True ((ConvertTo-GkNativeArgument -Value 'plain') -eq 'plain') 'plain argument is not quoted'
    Assert-True ((ConvertTo-GkNativeArgument -Value 'a b') -eq '"a b"') 'argument with a space is quoted'
    Assert-True ((ConvertTo-GkNativeArgument -Value 'C:\a b\') -eq '"C:\a b\\"') 'trailing backslash is doubled inside quotes'
    Assert-True ((ConvertTo-GkNativeArgument -Value 'say "hi"') -eq '"say \"hi\""') 'embedded quotes are escaped'
    Assert-True ((ConvertTo-GkNativeArgument -Value '') -eq '""') 'empty argument is preserved'
    Assert-Throws { Invoke-GkNative -FilePath 'icacls.exe' -What 'relative path' } 'a program given without an absolute path is refused'
    Assert-Throws { Invoke-GkNative -FilePath $icacls -ArgumentList @((Join-Path $work 'does-not-exist'), '/Q') -What 'icacls on a missing path' } 'non-zero exit code throws'
    $cmdExe = Get-GkSystemTool -Name 'cmd.exe'
    $echo = Invoke-GkNative -FilePath $cmdExe -ArgumentList @('/c', 'echo', 'hello') -What 'echo'
    Assert-True ($echo.Trim() -eq 'hello') 'standard output is captured'

    if ($PythonExe) {
        $tricky = @('C:\Program Files\x y\config.toml', 'say "hi"', 'trail\', '', 'a\"b')
        $pyArgs = @('-I', '-c', 'import sys, json; print(json.dumps(sys.argv[1:]))') + $tricky
        $json = Invoke-GkNative -FilePath $PythonExe -ArgumentList $pyArgs -What 'argument round trip'
        $parsed = ConvertFrom-Json -InputObject $json
        $back = @()
        foreach ($element in $parsed) { $back += [string]$element }
        $same = ($back.Count -eq $tricky.Count)
        for ($i = 0; $same -and $i -lt $tricky.Count; $i++) { if ($back[$i] -cne $tricky[$i]) { $same = $false } }
        Assert-True $same 'arguments reach a child process unchanged'

        $parse = 'import sys, tomllib; d = tomllib.load(open(sys.argv[1], "rb")); print(d["proxy"]["listen_port"], d["auth"]["tenant_id"])'
        $out = Invoke-GkNative -FilePath $PythonExe -ArgumentList @('-I', '-c', $parse, $cfgFile) -What 'tomllib parse'
        Assert-True ($out.Trim() -eq '4100 contoso.example') 'generated config is accepted by Python tomllib'

        $legacy = Join-Path $work 'legacy-bom.toml'
        $utf8Bom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText($legacy, $cfgText, $utf8Bom)
        Assert-Throws { Invoke-GkNative -FilePath $PythonExe -ArgumentList @('-I', '-c', $parse, $legacy) -What 'tomllib parse of a file with a mark' } 'a config with a byte-order mark is rejected by tomllib (the defect being guarded against)'
        [void](Remove-GkUtf8Bom -Path $legacy)
        $out2 = Invoke-GkNative -FilePath $PythonExe -ArgumentList @('-I', '-c', $parse, $legacy) -What 'tomllib parse after repair'
        Assert-True ($out2.Trim() -eq '4100 contoso.example') 'the same config parses once the mark is removed'
    } else {
        Write-Host "  skip  Python checks (no -PythonExe given)"
    }

    Write-Host "Data folder permissions"
    $data = Join-Path $work 'data'
    $logs = Join-Path $data 'logs'
    New-Item -ItemType Directory -Path $data, $logs | Out-Null
    Copy-Item -LiteralPath $cfgFile -Destination (Join-Path $data 'config.toml')
    Set-Content -LiteralPath (Join-Path $logs 'service-stdout.log') -Value 'log'
    Set-Content -LiteralPath (Join-Path $data 'stray.txt') -Value 'stray'
    # Simulate a folder prepared in advance with loose explicit entries.
    foreach ($p in @($data, (Join-Path $data 'config.toml'), (Join-Path $logs 'service-stdout.log'))) {
        [void](Invoke-GkNative -FilePath $icacls -ArgumentList @($p, '/grant', "*$($everyone):(M)", '/Q') -What 'granting a loose entry')
    }
    $before = Get-GkAclInfo -Path (Join-Path $data 'config.toml')
    Assert-True (@($before.Rules | Where-Object { $_.Sid -eq $everyone }).Count -gt 0) 'test setup: loose entry is present before hardening'
    Assert-True (@(Get-GkPathTrustProblems -Path (Join-Path $data 'config.toml') -AdditionalTrustedSids @($me)).Count -gt 0) 'loose entry is reported as a trust problem'

    Protect-GkDataDirectory -Path $data -OwnerSid $ownerSid -FullControlSids $fullSids

    $dirInfo = Get-GkAclInfo -Path $data
    Assert-True ($dirInfo.Owner -eq $ownerSid) 'data folder owner is set'
    Assert-True $dirInfo.Protected 'data folder no longer inherits permissions'
    Assert-True (@($dirInfo.Rules | Where-Object { $_.Sid -eq $everyone }).Count -eq 0) 'loose entry is gone from the data folder'
    $usersOnDir = @($dirInfo.Rules | Where-Object { $_.Sid -eq 'S-1-5-32-545' })
    Assert-True ($usersOnDir.Count -eq 1 -and $usersOnDir[0].Mask -eq 0x1200A0) 'Users may only pass through the data folder'
    $cfgInfo = Get-GkAclInfo -Path (Join-Path $data 'config.toml')
    $usersOnCfg = @($cfgInfo.Rules | Where-Object { $_.Sid -eq 'S-1-5-32-545' })
    Assert-True ($usersOnCfg.Count -eq 1 -and $usersOnCfg[0].Mask -eq 0x120089) 'Users have read-only access to config.toml'
    Assert-True (@($cfgInfo.Rules | Where-Object { $_.Sid -eq $everyone }).Count -eq 0) 'loose entry is gone from config.toml'
    Assert-True ($cfgInfo.Protected -and $cfgInfo.Owner -eq $ownerSid) 'config.toml is protected and owned as required'
    foreach ($p in @($logs, (Join-Path $logs 'service-stdout.log'), (Join-Path $data 'stray.txt'))) {
        $info = Get-GkAclInfo -Path $p
        $extra = @($info.Rules | Where-Object { $fullSids -notcontains $_.Sid })
        Assert-True ($extra.Count -eq 0 -and $info.Protected) "only full-control principals remain on $(Split-Path -Leaf $p)"
    }
    $newLog = Join-Path $logs 'new.log'
    Set-Content -LiteralPath $newLog -Value 'x'
    $newInfo = Get-GkAclInfo -Path $newLog
    Assert-True (@($newInfo.Rules | Where-Object { $fullSids -notcontains $_.Sid }).Count -eq 0) 'a file created later inherits no access for other accounts'
    Assert-True (@(Get-GkPathTrustProblems -Path (Join-Path $data 'config.toml') -AdditionalTrustedSids @($me) |
        Where-Object { $_ -like "*$data*" }).Count -eq 0) 'no trust problem is reported inside the data folder after hardening'
    Assert-True (@(Get-GkAclProblems -Path $data -OwnerSid $ownerSid -FullControlSids @('S-1-5-18') -ReadSids @() -ReadMask 0).Count -gt 0) 'verification reports entries that should not be there'

    Write-Host "Program folder permissions"
    $inst = Join-Path $work 'install'
    New-Item -ItemType Directory -Path $inst, (Join-Path $inst 'bin') | Out-Null
    Set-Content -LiteralPath (Join-Path $inst 'bin\tool.txt') -Value 'x'
    Protect-GkInstallDirectory -Path $inst -OwnerSid $ownerSid -FullControlSids $fullSids
    $toolInfo = Get-GkAclInfo -Path (Join-Path $inst 'bin\tool.txt')
    $usersOnTool = @($toolInfo.Rules | Where-Object { $_.Sid -eq 'S-1-5-32-545' })
    Assert-True ($usersOnTool.Count -eq 1 -and $usersOnTool[0].Mask -eq 0x1200A9) 'Users have read and execute, nothing more, below the program folder'

    Write-Host "Reparse points"
    $target = Join-Path $work 'elsewhere'
    New-Item -ItemType Directory -Path $target | Out-Null
    $junction = Join-Path $data 'link'
    [void](Invoke-GkNative -FilePath $cmdExe -ArgumentList @('/c', 'mklink', '/J', $junction, $target) -What 'creating a junction')
    Assert-True (Test-GkReparsePoint -Path $junction) 'junction is recognised'
    Assert-Throws { Protect-GkDataDirectory -Path $data -OwnerSid $ownerSid -FullControlSids $fullSids } 'hardening stops at a junction inside the data folder'
    Assert-Throws { Set-GkProtectedAcl -Path $junction -OwnerSid $ownerSid -FullControlSids $fullSids } 'permissions are not changed through a junction'
    Assert-True (@(Get-GkPathTrustProblems -Path $junction -AdditionalTrustedSids @($me) | Where-Object { $_ -like '*reparse point*' }).Count -gt 0) 'junction is reported as a trust problem'
    [System.IO.Directory]::Delete($junction)

    Write-Host "Path trust"
    $systemCmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $sysProblems = @(Get-GkPathTrustProblems -Path $systemCmd)
    foreach ($p in $sysProblems) { Write-Host "        $p" }
    Assert-True ($sysProblems.Count -eq 0) 'a program in System32 is trusted'
    $userFile = Join-Path $work 'python.exe'
    Set-Content -LiteralPath $userFile -Value 'not a program'
    if ($isAdmin) {
        # An elevated process creates files owned by Administrators; make the file plainly user-writable instead.
        [void](Invoke-GkNative -FilePath $icacls -ArgumentList @($userFile, '/grant', "*$($everyone):(M)", '/Q') -What 'granting a loose entry')
    }
    Assert-True (@(Get-GkPathTrustProblems -Path $userFile).Count -gt 0) 'a file in a user-writable location is not trusted'
    Assert-Throws { Assert-GkTrustedPath -Path $userFile -What 'Python' } 'Assert-GkTrustedPath throws for it'
    Assert-Throws { Resolve-GkBasePython -Requested $userFile } 'an interpreter in a user-writable location is refused without being run'
    Assert-True (@(Get-GkPathTrustProblems -Path '\\server\share\python.exe').Count -gt 0) 'a network path is not trusted'
    Assert-True (@(Get-GkPathTrustProblems -Path 'python.exe').Count -gt 0) 'a relative path is not trusted'
    Assert-Throws { Resolve-GkNssm -Requested $userFile } 'NSSM in a user-writable location is refused'
    $wrongHash = '0' * 64
    Assert-Throws { Resolve-GkNssm -Requested $systemCmd -ExpectedSha256 $wrongHash } 'a SHA-256 mismatch is refused'
    $goodHash = (Get-FileHash -LiteralPath $systemCmd -Algorithm SHA256).Hash
    $resolved = Resolve-GkNssm -Requested $systemCmd -ExpectedSha256 $goodHash
    Assert-True ($resolved.HashVerified -and $resolved.Path -ieq $systemCmd) 'a matching SHA-256 is accepted'

    Write-Host "Agent detection and per-user cache removal"
    Assert-True (Test-GkAgentCommandLine -CommandLine '"C:\Program Files\AzureAIGatekeeper\venv-agent\Scripts\pythonw.exe" -I -m azure_ai_gatekeeper --config "C:\ProgramData\AzureAIGatekeeper\config.toml" agent') 'agent command line is recognised'
    Assert-True (Test-GkAgentCommandLine -CommandLine 'pythonw -m azure_ai_gatekeeper agent --no-tray') 'agent command line with options is recognised'
    Assert-True (-not (Test-GkAgentCommandLine -CommandLine 'python.exe -I -m azure_ai_gatekeeper --config c.toml service')) 'service command line is not an agent'
    Assert-True (-not (Test-GkAgentCommandLine -CommandLine 'python.exe -m some_other_agent agent')) 'unrelated process is not an agent'
    Assert-True (-not (Test-GkAgentCommandLine -CommandLine $null)) 'missing command line is not an agent'

    $profileA = Join-Path $work 'profiles\a'
    $cacheA = Join-Path $profileA 'AppData\Local\AzureAIGatekeeper'
    New-Item -ItemType Directory -Path $cacheA -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $cacheA 'msal_token_cache.dpapi') -Value 'x'
    Set-Content -LiteralPath (Join-Path $cacheA 'msal_token_cache.tmp') -Value 'x'
    Assert-True ((Remove-GkUserCache -ProfilePath $profileA) -eq 'removed') 'cache files and the empty cache folder are removed'
    Assert-True (-not (Test-Path -LiteralPath $cacheA)) 'cache folder is gone'

    $profileB = Join-Path $work 'profiles\b'
    $cacheB = Join-Path $profileB 'AppData\Local\AzureAIGatekeeper'
    New-Item -ItemType Directory -Path $cacheB -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $cacheB 'msal_token_cache.dpapi') -Value 'x'
    Set-Content -LiteralPath (Join-Path $cacheB 'notes.txt') -Value 'keep me'
    Assert-True ((Remove-GkUserCache -ProfilePath $profileB) -eq 'removed-files-kept-folder') 'unknown files in a cache folder are kept'
    Assert-True (Test-Path -LiteralPath (Join-Path $cacheB 'notes.txt')) 'the unknown file still exists'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $cacheB 'msal_token_cache.dpapi'))) 'the cache file next to it is removed'

    $profileC = Join-Path $work 'profiles\c'
    New-Item -ItemType Directory -Path (Join-Path $profileC 'AppData\Local') -Force | Out-Null
    $victim = Join-Path $work 'victim'
    New-Item -ItemType Directory -Path $victim | Out-Null
    Set-Content -LiteralPath (Join-Path $victim 'msal_token_cache.dpapi') -Value 'not a cache'
    $linkC = Join-Path $profileC 'AppData\Local\AzureAIGatekeeper'
    [void](Invoke-GkNative -FilePath $cmdExe -ArgumentList @('/c', 'mklink', '/J', $linkC, $victim) -What 'creating a junction')
    Assert-True ((Remove-GkUserCache -ProfilePath $profileC) -eq 'skipped-link') 'a cache folder that is a junction is skipped'
    Assert-True (Test-Path -LiteralPath (Join-Path $victim 'msal_token_cache.dpapi')) 'nothing is deleted through the junction'
    [System.IO.Directory]::Delete($linkC)

    Assert-True ((Remove-GkUserCache -ProfilePath (Join-Path $work 'profiles\none')) -eq 'none') 'a profile without a cache is reported as such'

    Write-Host "Data folder guard: location"
    $refusedLocations = @(
        "$env:SystemDrive\",
        "$env:SystemDrive\SomeTopLevelFolder",
        $env:SystemRoot,
        (Join-Path $env:SystemRoot 'System32\config\gatekeeper'),
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        $env:ProgramData,
        (Join-Path $env:SystemDrive 'Users'),
        $env:USERPROFILE,
        (Join-Path (Get-GkProfilesDirectory) 'some-other-user'),
        'relative\folder',
        '\\server\share\data',
        "$env:SystemDrive\PROGRA~1\AzureAIGatekeeper",
        ''
    )
    foreach ($location in $refusedLocations) {
        if ($null -eq $location) { continue }
        Assert-True (@(Get-GkDataLocationProblems -Path $location).Count -gt 0) "refused as a data folder: '$location'"
        $refusedState = Get-GkDataDirectoryState -Path $location -Purpose Purge
        Assert-True ($refusedState.Problems.Count -gt 0) "never purged: '$location'"
    }
    $defaultData = Join-Path $env:ProgramData 'AzureAIGatekeeper'
    Assert-True (@(Get-GkDataLocationProblems -Path $defaultData).Count -eq 0) 'the default data folder location is accepted'
    Assert-True (@(Get-GkDataLocationProblems -Path (Join-Path $env:ProgramData 'Vendor\Gatekeeper Data')).Count -eq 0) 'a custom folder below ProgramData is accepted'
    Assert-True (@(Get-GkDataLocationProblems -Path $defaultData -InstallDir $defaultData).Count -gt 0) 'the program folder itself is refused as the data folder'
    Assert-True (@(Get-GkDataLocationProblems -Path (Join-Path $defaultData 'data') -InstallDir $defaultData).Count -gt 0) 'a folder inside the program folder is refused'
    Assert-True (@(Get-GkDataLocationProblems -Path $defaultData -InstallDir (Join-Path $defaultData 'app')).Count -gt 0) 'a folder that contains the program folder is refused'
    Assert-True (Test-GkPathIsOrContains -Outer 'C:\A\B' -Inner 'c:\a\b\c') 'an ancestor is recognised regardless of case'
    Assert-True (-not (Test-GkPathIsOrContains -Outer 'C:\A\B' -Inner 'C:\A\Bc')) 'a name that merely starts the same is not an ancestor'

    # A path with "%" is never expanded and never accepted, so the folder that is checked
    # is always the folder that is then used.
    $percentPath = Join-Path $env:ProgramData 'Vendor\%TEMP%\Gatekeeper Data'
    Assert-True ((ConvertTo-GkComparablePath -Path $percentPath) -ceq $percentPath) 'an environment variable reference in a path is not expanded'
    Assert-True ((@(Get-GkDataLocationProblems -Path $percentPath) -join ' ') -like "*contains '%'*") 'a data folder path with "%" is refused'
    Assert-True (@(Get-GkDataLocationProblems -Path '%ProgramData%\AzureAIGatekeeper').Count -gt 0) 'a data folder given as an unexpanded variable is refused'
    foreach ($purpose in @('Install', 'Purge')) {
        $percentState = Get-GkDataDirectoryState -Path $percentPath -Purpose $purpose
        Assert-True ($percentState.Problems.Count -gt 0 -and $percentState.Path -ceq $percentPath) "a path with `"%`" is refused unchanged ($purpose)"
    }
    $uninstallScript = Join-Path (Split-Path -Parent $PSScriptRoot) 'uninstall.ps1'
    $uninstallText = [System.IO.File]::ReadAllText($uninstallScript)
    Assert-True ($uninstallText -match '\$dataDir = \$dataState\.Path' -and $uninstallText -match 'Get-GkTreeItems -Root \$dataDir' -and
        $uninstallText -notmatch '(Get-GkTreeItems -Root|Remove-Item -LiteralPath) \$ProgramDataDir') 'uninstall.ps1 lists and deletes only the path that passed the check'

    Write-Host "Data folder guard: content, marker and owner"
    $trustMe = @($me)
    $guard = Join-Path $work 'guard'
    New-Item -ItemType Directory -Path $guard | Out-Null
    $candidate = Join-Path $guard 'candidate'

    $st = Get-GkDataDirectoryState -Path $candidate -Purpose Install
    Assert-True ($st.Kind -eq 'missing' -and -not $st.Exists -and $st.Problems.Count -eq 0) 'a folder that does not exist yet may be used'
    Assert-True ((Get-GkDataDirectoryState -Path $candidate -Purpose Purge).Problems.Count -gt 0) 'a folder that does not exist is not purged'

    New-Item -ItemType Directory -Path $candidate | Out-Null
    $st = Get-GkDataDirectoryState -Path $candidate -Purpose Install
    Assert-True ($st.Kind -eq 'empty' -and $st.Exists -and $st.Problems.Count -eq 0) 'an empty folder may be used'
    Assert-True ((Get-GkDataDirectoryState -Path $candidate -Purpose Purge -AdditionalTrustedSids $trustMe).Problems.Count -gt 0) 'an empty folder without the marker is not purged'

    Set-Content -LiteralPath (Join-Path $candidate 'someone-elses.txt') -Value 'not ours'
    $st = Get-GkDataDirectoryState -Path $candidate -Purpose Install
    Assert-True ($st.Kind -eq 'foreign' -and $st.Problems.Count -gt 0) 'a non-empty folder without the marker is refused for installation'
    Assert-True (($st.Problems -join ' ') -like '*AdoptExistingDataDir*') 'the refusal names the switch that takes such a folder over'
    $st = Get-GkDataDirectoryState -Path $candidate -Purpose Purge -AdditionalTrustedSids $trustMe
    Assert-True ($st.Problems.Count -gt 0 -and ($st.Problems -join ' ') -like '*marker*') 'a non-empty folder without the marker is never purged'
    $st = Get-GkDataDirectoryState -Path $candidate -Purpose Install -AllowUnmarked
    Assert-True ($st.Kind -eq 'adopted' -and $st.Problems.Count -eq 0) 'an unmarked folder may be taken over only on explicit request'
    $st = Get-GkDataDirectoryState -Path $candidate -Purpose Purge -AllowUnmarked -AdditionalTrustedSids $trustMe
    Assert-True ($st.Problems.Count -gt 0) 'the explicit request does not extend to purging'

    New-Item -ItemType Directory -Path (Join-Path $candidate $script:GkDataMarkerName) | Out-Null
    Assert-True (-not (Test-GkDataMarker -Path $candidate)) 'a folder with the marker name is not a marker'
    Remove-Item -LiteralPath (Join-Path $candidate $script:GkDataMarkerName) -Force
    Write-GkDataMarker -Path $candidate
    Assert-True (Test-GkDataMarker -Path $candidate) 'the marker file is written'
    $st = Get-GkDataDirectoryState -Path $candidate -Purpose Install
    Assert-True ($st.Kind -eq 'marked' -and $st.Problems.Count -eq 0) 'a folder with the marker may be used again'
    $st = Get-GkDataDirectoryState -Path $candidate -Purpose Purge -AdditionalTrustedSids $trustMe
    Assert-True ($st.Kind -eq 'marked' -and $st.OwnerTrusted -and $st.Problems.Count -eq 0) 'a marked folder with a trusted owner may be purged'
    if (-not $isAdmin) {
        $st = Get-GkDataDirectoryState -Path $candidate -Purpose Install
        Assert-True (-not $st.OwnerTrusted) 'a folder owned by a standard user is reported as not trusted'
        $st = Get-GkDataDirectoryState -Path $candidate -Purpose Purge
        Assert-True ($st.Problems.Count -gt 0 -and ($st.Problems -join ' ') -like '*owned*') 'a marked folder owned by a standard user is not purged'
        Assert-True (-not (Test-GkOwnerTrusted -Path $candidate)) 'owner check: standard user is not trusted'
    } else {
        Write-Host "  skip  untrusted-owner checks (running as administrator, files are owned by Administrators)"
    }
    Assert-True (Test-GkOwnerTrusted -Path (Join-Path $env:SystemRoot 'System32')) 'owner check: a Windows folder has a trusted owner'

    $notAFolder = Join-Path $guard 'file.txt'
    Set-Content -LiteralPath $notAFolder -Value 'x'
    Assert-True ((Get-GkDataDirectoryState -Path $notAFolder -Purpose Install).Problems.Count -gt 0) 'a file is refused as the data folder'
    $guardTarget = Join-Path $guard 'target'
    New-Item -ItemType Directory -Path $guardTarget | Out-Null
    Write-GkDataMarker -Path $guardTarget
    $guardLink = Join-Path $guard 'link'
    [void](Invoke-GkNative -FilePath $cmdExe -ArgumentList @('/c', 'mklink', '/J', $guardLink, $guardTarget) -What 'creating a junction')
    Assert-True ((Get-GkDataDirectoryState -Path $guardLink -Purpose Install).Problems.Count -gt 0) 'a junction is refused as the data folder'
    Assert-True ((Get-GkDataDirectoryState -Path $guardLink -Purpose Purge -AdditionalTrustedSids $trustMe).Problems.Count -gt 0) 'a junction to a marked folder is not purged'
    [System.IO.Directory]::Delete($guardLink)

    # A junction anywhere above the data folder is refused as well.
    $deepTarget = Join-Path $guard 'deep-target'
    $deepInner = Join-Path $deepTarget 'inner'
    New-Item -ItemType Directory -Path $deepInner -Force | Out-Null
    Write-GkDataMarker -Path $deepInner
    $ancestorLink = Join-Path $guard 'ancestor-link'
    $ancestorLinkMade = $false
    try {
        [void](Invoke-GkNative -FilePath $cmdExe -ArgumentList @('/c', 'mklink', '/J', $ancestorLink, $deepTarget) -What 'creating a junction')
        $ancestorLinkMade = $true
    } catch {
        Write-Host "  skip  junction-above-the-data-folder checks (a junction could not be created: $($_.Exception.Message))"
    }
    if ($ancestorLinkMade) {
        try {
            $st = Get-GkDataDirectoryState -Path (Join-Path $ancestorLink 'not-there-yet') -Purpose Install
            Assert-True ($st.Problems.Count -gt 0 -and ($st.Problems -join ' ') -like '*ancestor-link*reparse point*') 'a new data folder below a junction is refused'
            $st = Get-GkDataDirectoryState -Path (Join-Path $ancestorLink 'inner') -Purpose Install
            Assert-True ($st.Problems.Count -gt 0 -and ($st.Problems -join ' ') -like '*ancestor-link*reparse point*') 'an existing data folder below a junction is refused'
            $st = Get-GkDataDirectoryState -Path (Join-Path $ancestorLink 'inner') -Purpose Purge -AdditionalTrustedSids $trustMe
            Assert-True ($st.Problems.Count -gt 0) 'a marked folder reached through a junction is not purged'
            $st = Get-GkDataDirectoryState -Path $deepInner -Purpose Purge -AdditionalTrustedSids $trustMe
            Assert-True ($st.Kind -eq 'marked' -and $st.Problems.Count -eq 0) 'the same folder under its real path may be purged'
        } finally {
            [System.IO.Directory]::Delete($ancestorLink)
        }
    }

    # The default-location rule and the refusal inside Protect-GkDataDirectory are tested
    # against a stand-in for ProgramData: the variable is pointed at a temporary folder for
    # the duration of these checks, so no real system folder is ever passed to a function
    # that changes permissions.
    $realProgramData = $env:ProgramData
    $fakeProgramData = Join-Path $guard 'ProgramDataStandIn'
    $legacy = Join-Path $fakeProgramData 'AzureAIGatekeeper'
    New-Item -ItemType Directory -Path $legacy -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $legacy 'config.toml') -Value '# earlier installation'
    try {
        $env:ProgramData = $fakeProgramData
        $st = Get-GkDataDirectoryState -Path $legacy -Purpose Install
        Assert-True ($st.Kind -eq 'legacy-default' -and $st.Problems.Count -eq 0) 'the unmarked default folder of an earlier release may be used'
        Assert-True ((Get-GkDataDirectoryState -Path $legacy -Purpose Purge -AdditionalTrustedSids $trustMe).Problems.Count -gt 0) 'the unmarked default folder is still not purged'
        Assert-True (@(Get-GkDataLocationProblems -Path $fakeProgramData).Count -gt 0) 'the stand-in for ProgramData is itself refused'
        $aclBefore = (Get-Acl -LiteralPath $fakeProgramData).Sddl
        Assert-Throws { Protect-GkDataDirectory -Path $fakeProgramData -OwnerSid $ownerSid -FullControlSids $fullSids } 'Protect-GkDataDirectory refuses a system location'
        Assert-True ((Get-Acl -LiteralPath $fakeProgramData).Sddl -eq $aclBefore) 'its permissions were left untouched'
    } finally {
        $env:ProgramData = $realProgramData
    }

    Write-Host "Moving a folder aside"
    $squatted = Join-Path $guard 'squatted'
    New-Item -ItemType Directory -Path $squatted | Out-Null
    Set-Content -LiteralPath (Join-Path $squatted 'config.toml') -Value 'planted'
    $aside1 = Move-GkDirectoryAside -Path $squatted
    Assert-True (-not (Test-Path -LiteralPath $squatted)) 'the original folder name is free after moving aside'
    Assert-True ($aside1 -like "$squatted.untrusted-*" -and (Test-Path -LiteralPath (Join-Path $aside1 'config.toml'))) 'the content is kept under a timestamped name'
    New-Item -ItemType Directory -Path $squatted | Out-Null
    $aside2 = Move-GkDirectoryAside -Path $squatted
    Assert-True ($aside2 -ne $aside1 -and (Test-Path -LiteralPath $aside1) -and (Test-Path -LiteralPath $aside2)) 'a second move within the same second does not overwrite the first'
    Assert-Throws { Move-GkDirectoryAside -Path (Join-Path $guard 'no-such-folder') } 'moving a missing folder aside throws'
    $asideLink = Join-Path $guard 'aside-link'
    [void](Invoke-GkNative -FilePath $cmdExe -ArgumentList @('/c', 'mklink', '/J', $asideLink, $guardTarget) -What 'creating a junction')
    Assert-Throws { Move-GkDirectoryAside -Path $asideLink } 'a junction is not moved aside'
    [System.IO.Directory]::Delete($asideLink)

    Write-Host "Configuration path for Check-MyProxy.cmd"
    $pointerDir = Join-Path $work 'program folder'
    New-Item -ItemType Directory -Path $pointerDir | Out-Null
    $customConfig = 'D:\Gatekeeper Data (prod)\config.toml'
    Assert-True ((ConvertTo-GkConfigPointerText -ConfigPath $customConfig) -ceq $customConfig) 'an ordinary path is recorded unchanged'
    Assert-True ($null -eq (ConvertTo-GkConfigPointerText -ConfigPath 'D:\a&b\config.toml')) 'a path with "&" is not recorded'
    Assert-True ($null -eq (ConvertTo-GkConfigPointerText -ConfigPath 'D:\100%\config.toml')) 'a path with "%" is not recorded'
    Assert-True (Write-GkConfigPointer -InstallDir $pointerDir -ConfigPath $customConfig) 'the pointer file is written'
    Assert-True (-not (Write-GkConfigPointer -InstallDir $pointerDir -ConfigPath 'D:\a&b\config.toml')) 'an unusable path is reported, not written'
    # Read it back the way Check-MyProxy.cmd does.
    $probe = Join-Path $pointerDir 'probe.cmd'
    $probeText = "@echo off`r`nsetlocal DisableDelayedExpansion`r`nset `"GK_HOME=%~dp0.`"`r`nset `"GK_CONFIG=`"`r`n" +
        "if exist `"%GK_HOME%\$($script:GkConfigPointerName)`" set /p GK_CONFIG=<`"%GK_HOME%\$($script:GkConfigPointerName)`"`r`n" +
        "if not defined GK_CONFIG set `"GK_CONFIG=default`"`r`necho [--config `"%GK_CONFIG%`"]`r`n"
    [System.IO.File]::WriteAllText($probe, $probeText, [System.Text.Encoding]::ASCII)
    $probeOut = Invoke-GkNative -FilePath $cmdExe -ArgumentList @('/d', '/c', $probe) -What 'reading the pointer file from a batch file'
    Assert-True ($probeOut.Trim() -ceq "[--config `"$customConfig`"]") 'a batch file reads the recorded path back exactly'
    Remove-Item -LiteralPath (Join-Path $pointerDir $script:GkConfigPointerName) -Force
    $probeOut = Invoke-GkNative -FilePath $cmdExe -ArgumentList @('/d', '/c', $probe) -What 'reading a missing pointer file from a batch file'
    Assert-True ($probeOut.Trim() -ceq '[--config "default"]') 'without the pointer file the default is used'
    $checkCmd = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'Check-MyProxy.cmd'
    if (Test-Path -LiteralPath $checkCmd -PathType Leaf) {
        $checkText = [System.IO.File]::ReadAllText($checkCmd)
        Assert-True ($checkText -match [regex]::Escape($script:GkConfigPointerName)) 'Check-MyProxy.cmd reads the pointer file'
        $invocations = @([regex]::Matches($checkText, '(?m)^.*-m azure_ai_gatekeeper .*$') | ForEach-Object { $_.Value })
        $withConfig = @($invocations | Where-Object { $_ -match '-m azure_ai_gatekeeper --config "%GK_CONFIG%" ' })
        Assert-True ($invocations.Count -ge 4 -and $withConfig.Count -eq $invocations.Count) 'every command in Check-MyProxy.cmd passes --config'
    }

    Write-Host "Configuration check with the packaged validator"
    if ($PythonExe -and $WheelPath) {
        $ok = Test-GkConfigWithPackage -PythonExe $PythonExe -WheelPath $WheelPath -ConfigText $cfgText
        Assert-True ($ok.Ok -and $ok.ListenPort -eq 4100) 'a generated configuration is accepted and its port is reported'
        $keptFile = Join-Path $work 'kept.toml'
        Write-GkUtf8NoBom -Path $keptFile -Text ($cfgText -replace 'listen_port = 4100', 'listen_port = 4321')
        $kept = Test-GkConfigWithPackage -PythonExe $PythonExe -WheelPath $WheelPath -ConfigPath $keptFile
        Assert-True ($kept.Ok -and $kept.ListenPort -eq 4321) 'the port of an existing configuration file is reported'
        $utf8WithBom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText($keptFile, $cfgText, $utf8WithBom)
        Assert-True ((Test-GkConfigWithPackage -PythonExe $PythonExe -WheelPath $WheelPath -ConfigPath $keptFile).Ok) 'a byte-order mark (removed later by the installer) does not fail the early check'
        $badCases = @(
            @{ Name = 'an http:// gateway URL'; Text = ($cfgText -replace 'https://gateway\.example\.net', 'http://gateway.example.net'); Expect = 'https://' },
            @{ Name = 'verify_tls = false'; Text = ($cfgText -replace 'verify_tls = true', 'verify_tls = false'); Expect = 'verify_tls' },
            @{ Name = 'a gateway URL with embedded credentials'; Text = ($cfgText -replace 'https://gateway\.example\.net', 'https://user:pw@gateway.example.net'); Expect = 'credentials' },
            @{ Name = 'a non-loopback listen address'; Text = ($cfgText -replace 'listen_host = "127\.0\.0\.1"', 'listen_host = "0.0.0.0"'); Expect = 'listen_host' },
            @{ Name = 'a TOML syntax error'; Text = ($cfgText + "`r`n[proxy`r`n"); Expect = '' },
            @{ Name = 'a value of the wrong type'; Text = ($cfgText -replace 'listen_port = 4100', 'listen_port = "4100"'); Expect = 'listen_port' },
            @{ Name = 'listen_port = 0 (a port chosen by Windows at every start)'; Text = ($cfgText -replace 'listen_port = 4100', 'listen_port = 0'); Expect = 'fixed port' }
        )
        foreach ($case in $badCases) {
            Assert-True ($case.Text -cne $cfgText) "test setup: '$($case.Name)' differs from the good configuration"
            Write-GkUtf8NoBom -Path $keptFile -Text $case.Text
            $bad = Test-GkConfigWithPackage -PythonExe $PythonExe -WheelPath $WheelPath -ConfigPath $keptFile
            Assert-True (-not $bad.Ok -and $bad.Message -and $bad.Message -like "*$($case.Expect)*") "refused before installation: $($case.Name)"
        }
        $zeroPort = Test-GkConfigWithPackage -PythonExe $PythonExe -WheelPath $WheelPath -ConfigText ($cfgText -replace 'listen_port = 4100', 'listen_port = 0')
        Assert-True (-not $zeroPort.Ok -and $zeroPort.Message -like '*listen_port is 0*') 'listen_port = 0 is refused in a new configuration too'
        Assert-Throws { Test-GkConfigWithPackage -PythonExe $PythonExe -WheelPath (Join-Path $work 'no-such.whl') -ConfigText $cfgText } 'a validator that cannot be loaded is an error, not an acceptance'
    } else {
        Write-Host "  skip  packaged validator checks (need -PythonExe and -WheelPath)"
    }
}
finally {
    try {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Stop
    } catch {
        Write-Warning "Could not remove the temporary folder ${work}: $($_.Exception.Message)"
    }
}

Write-Host ""
Write-Host "$script:Passes passed, $script:Failures failed."
if ($script:Failures -gt 0) { exit 1 }
exit 0
