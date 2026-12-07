#Requires -Version 7.0
<#
.SYNOPSIS
    Puts SnapCenter plug-in hosts (e.g. SQL Servers) in or out of maintenance mode via the SnapCenter REST API.

.DESCRIPTION
    Intended to be run before and after maintenance work (patching, reboots) on SQL Servers so that
    SnapCenter does not start backups while the server is being worked on.

    -Action Enable
        1. Sets the host(s) to "UnderMaintenance" (PUT /hosts/maintenance). No new scheduled jobs start.
        2. Waits until no SnapCenter jobs related to the host(s) are Running/Queued/Retry/Validating.
           Exits with code 2 if jobs are still running after -JobTimeoutMinutes. The host is then LEFT in
           maintenance, but it is NOT safe to reboot yet.
        3. Optionally registers a local scheduled task that runs -Action Disable after -AutoResumeHours,
           as a safety net against forgotten maintenance.

    -Action Disable
        Sets the host(s) back to "Production" and removes any auto-resume task and state file.

    -Action Status
        Lists active SnapCenter jobs (and whether they are matched to the host(s)), the host
        information returned by the API (best effort) and the local state file.

    -Action SaveCredential
        Prompts for the SnapCenter service account and stores it in a file encrypted with DPAPI
        (LocalMachine scope), readable by SYSTEM and local administrators only. Use this once per
        machine so that both SCCM (running as SYSTEM) and manual runs can use the same credential.

    Exit codes:
        0 = OK
        1 = API/communication error
        2 = Timeout waiting for running jobs (host is in maintenance, but NOT safe to reboot yet)
        3 = Configuration/credential error

.PARAMETER Action
    Enable, Disable, Status or SaveCredential.

.PARAMETER SnapCenterServer
    FQDN of the SnapCenter server.

.PARAMETER Port
    (Optional) SnapCenter API port. Default 8146.

.PARAMETER ApiVersion
    (Optional) SnapCenter REST API version. Default 6.1.

.PARAMETER HostName
    (Optional) Host name(s) as registered in SnapCenter. Default: FQDN of the local computer.
    For Always On, specify the node(s) being worked on.

.PARAMETER Credential
    (Optional) Credential for SnapCenter. If omitted, -CredentialPath is used, and if that file does not
    exist and the session is interactive, a prompt is shown.

.PARAMETER CredentialPath
    (Optional) Path to the credential file created with -Action SaveCredential.
    Default: $env:ProgramData\SCMaintenance\credential.json

.PARAMETER RoleName
    (Optional) SnapCenter role to log in with. Default "SQL Maintenance Operator".

.PARAMETER JobScope
    (Optional) Host = only wait for jobs that reference the host name(s) or any -JobMatch string (default).
               All  = wait for ALL active jobs in SnapCenter (safest, may wait longer).

.PARAMETER JobMatch
    (Optional) Additional strings (e.g. resource group or Availability Group names) that identify jobs
    belonging to the host(s).

.PARAMETER JobTimeoutMinutes
    (Optional) Maximum time to wait for running jobs. Default 60.

.PARAMETER PollSeconds
    (Optional) Polling interval when waiting for jobs. Default 30.

.PARAMETER NoWait
    (Optional) Do not wait for running jobs after enabling maintenance.

.PARAMETER AutoResumeHours
    (Optional) Register a local scheduled task (as SYSTEM) that sets the host(s) back to Production
    after this many hours. Requires a credential file (-Action SaveCredential). 0 = off (default).

.PARAMETER Reason
    (Optional) Free text that is written to the log and state file, e.g. change number.

.PARAMETER LogDirectory
    (Optional) Directory for log files. Default: $env:ProgramData\SCMaintenance\logs

.EXAMPLE
    .\SnapCenterHostMaintenance.ps1 -Action SaveCredential
    Stores the SnapCenter service account credential on this machine (run once, as administrator).

.EXAMPLE
    .\SnapCenterHostMaintenance.ps1 -Action Enable -SnapCenterServer sc01.domain.local -Reason "CHG12345"
    Puts the local host in maintenance and waits up to 60 minutes for running jobs.

.EXAMPLE
    .\SnapCenterHostMaintenance.ps1 -Action Enable -SnapCenterServer sc01.domain.local -HostName sqlag01.domain.local -JobMatch 'AG_PROD' -AutoResumeHours 6
    Puts an Always On node in maintenance, also treats jobs mentioning AG_PROD as related, and
    automatically returns the host to Production after 6 hours if nobody does it earlier.

.EXAMPLE
    .\SnapCenterHostMaintenance.ps1 -Action Disable -SnapCenterServer sc01.domain.local
    Returns the local host to Production.

.EXAMPLE
    .\SnapCenterHostMaintenance.ps1 -Action Status -SnapCenterServer sc01.domain.local -HostName sql01.domain.local,sql02.domain.local
    Shows active jobs and host information for two hosts.

.NOTES
    Verified against the Swagger of SnapCenter REST API 6.1:
        PUT  /api/6.1/hosts/maintenance   (HostNames comma separated, body { "MaintenanceStatus": ... })
        GET  /api/6.1/jobs?Status=<status>
    Login: POST /api/6.1/auth/login (UserOperationContext body), token returned in User.Token and sent
    in the "Token" header.
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Enable', 'Disable', 'Status', 'SaveCredential')][string]$Action,
    [string]$SnapCenterServer,
    [int]$Port = 8146,
    [string]$ApiVersion = '6.1',
    [string[]]$HostName = @([System.Net.Dns]::GetHostEntry('').HostName),
    [pscredential]$Credential,
    [string]$CredentialPath = (Join-Path $env:ProgramData 'SCMaintenance\credential.json'),
    [string]$RoleName = 'SQL Maintenance Operator',
    [ValidateSet('Host', 'All')][string]$JobScope = 'Host',
    [string[]]$JobMatch = @(),
    [ValidateRange(1, 1440)][int]$JobTimeoutMinutes = 60,
    [ValidateRange(5, 600)][int]$PollSeconds = 30,
    [switch]$NoWait,
    [ValidateRange(0, 168)][int]$AutoResumeHours = 0,
    [string]$Reason = '',
    [string]$LogDirectory = (Join-Path $env:ProgramData 'SCMaintenance\logs')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ExitOk = 0; $ExitApiError = 1; $ExitJobTimeout = 2; $ExitConfigError = 3

# Job statuses that mean "something may be touching the host right now"
$ActiveJobStatuses = @('Running', 'Queued', 'Retry', 'Validating')

$StateDirectory = Join-Path $env:ProgramData 'SCMaintenance'
$HostName = @($HostName | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$HostKey = (($HostName | Sort-Object) -join '_') -replace '[^\w\.-]', '_'

#region Logging
$null = New-Item -ItemType Directory -Path $LogDirectory -Force
$LogFile = Join-Path $LogDirectory ("SCMaintenance_{0:yyyyMMdd}.log" -f (Get-Date))

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] [{2}] [{3}] {4}' -f (Get-Date), $Level, $env:USERNAME, $Action, $Message
    Add-Content -Path $LogFile -Value $line
    switch ($Level) {
        'INFO'  { Write-Host $line }
        'WARN'  { Write-Warning $Message }
        'ERROR' { Write-Host "$($PSStyle.Foreground.Red)$line$($PSStyle.Reset)" }
    }
}
#endregion

#region Credential handling (DPAPI LocalMachine)
function Initialize-DpapiType {
    try {
        Add-Type -AssemblyName System.Security.Cryptography.ProtectedData -ErrorAction Stop
    }
    catch {
        throw 'System.Security.Cryptography.ProtectedData is not available in this PowerShell installation.'
    }
}

function Save-ScCredential {
    param([Parameter(Mandatory)][string]$Path)
    if (-not $IsWindows) { throw 'SaveCredential is only supported on Windows (DPAPI).' }
    Initialize-DpapiType

    $cred = Get-Credential -Message 'SnapCenter service account (DOMAIN\user)'
    if (-not $cred) { throw 'No credential entered.' }

    $plainBytes = [Text.Encoding]::UTF8.GetBytes($cred.GetNetworkCredential().Password)
    try {
        $protected = [Security.Cryptography.ProtectedData]::Protect(
            $plainBytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    }
    finally {
        [Array]::Clear($plainBytes, 0, $plainBytes.Length)
    }

    $dir = Split-Path $Path -Parent
    $null = New-Item -ItemType Directory -Path $dir -Force
    [pscustomobject]@{
        UserName = $cred.UserName
        Password = [Convert]::ToBase64String($protected)
        Created  = (Get-Date).ToString('o')
        Creator  = "$env:USERDOMAIN\$env:USERNAME"
    } | ConvertTo-Json | Set-Content -Path $Path -Encoding utf8

    # Restrict access to SYSTEM and local Administrators (well-known SIDs, language independent)
    $null = & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(F)' '*S-1-5-32-544:(F)'
    if ($LASTEXITCODE -ne 0) { throw "icacls failed to set permissions on $Path" }
}

function Read-ScCredential {
    param([Parameter(Mandatory)][string]$Path)
    Initialize-DpapiType
    $data = Get-Content -Path $Path -Raw | ConvertFrom-Json
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect(
        [Convert]::FromBase64String($data.Password), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    try {
        $secure = ConvertTo-SecureString -String ([Text.Encoding]::UTF8.GetString($bytes)) -AsPlainText -Force
    }
    finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
    [pscredential]::new($data.UserName, $secure)
}

function Resolve-ScCredential {
    if ($Credential) { return $Credential }
    if (Test-Path $CredentialPath) {
        Write-Log "Using credential file $CredentialPath"
        return Read-ScCredential -Path $CredentialPath
    }
    if ([Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost') {
        return Get-Credential -Message 'SnapCenter account (DOMAIN\user)'
    }
    throw "No credential given and no credential file found at $CredentialPath. Run -Action SaveCredential first."
}
#endregion

#region SnapCenter API
$script:BaseUri = $null
$script:Token = $null

function Get-ApiErrorText {
    param($ErrorRecord)
    $msg = $ErrorRecord.Exception.Message
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $msg += " | $($ErrorRecord.ErrorDetails.Message)" }
    $msg
}

function Invoke-ScApi {
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PUT')][string]$Method,
        [Parameter(Mandatory)][string]$Path,
        [hashtable]$Query,
        $Body,
        [int]$Retries = 3
    )
    $uri = "$script:BaseUri/$Path"
    if ($Query -and $Query.Count) {
        $qs = ($Query.GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, [uri]::EscapeDataString([string]$_.Value) }) -join '&'
        $uri = "${uri}?$qs"
    }
    $params = @{
        Method      = $Method
        Uri         = $uri
        Headers     = @{ Token = $script:Token; Accept = 'application/json' }
        ContentType = 'application/json'
        TimeoutSec  = 120
    }
    if ($null -ne $Body) { $params.Body = ($Body | ConvertTo-Json -Depth 10) }

    for ($i = 1; $i -le $Retries; $i++) {
        try {
            Write-Verbose "$Method $uri"
            return Invoke-RestMethod @params
        }
        catch {
            $status = $_.Exception.Response.StatusCode.value__
            # Retry only on transient errors (no response or 5xx)
            if ($i -lt $Retries -and (-not $status -or $status -ge 500)) {
                Write-Log "API call $Method $Path failed (attempt $i/$Retries): $(Get-ApiErrorText $_)" -Level WARN
                Start-Sleep -Seconds (5 * $i)
                continue
            }
            throw "API call $Method $Path failed: $(Get-ApiErrorText $_)"
        }
    }
}

function Connect-SnapCenter {
    param([Parameter(Mandatory)][pscredential]$Cred)
    $script:BaseUri = "https://${SnapCenterServer}:$Port/api/$ApiVersion"
    $body = @{
        UserOperationContext = @{
            User = @{
                Name       = $Cred.UserName
                Passphrase = $Cred.GetNetworkCredential().Password
                Rolename   = $RoleName
            }
        }
    } | ConvertTo-Json -Depth 5
    try {
        $resp = Invoke-RestMethod -Method POST -Uri "$script:BaseUri/auth/login?TokenNeverExpires=false" `
            -Body $body -ContentType 'application/json' -TimeoutSec 60
    }
    catch {
        throw "Login to $SnapCenterServer as $($Cred.UserName) ($RoleName) failed: $(Get-ApiErrorText $_)"
    }
    finally {
        $body = $null
    }
    $script:Token = $resp.User.Token
    if (-not $script:Token) { throw 'Login succeeded but no token was returned (User.Token).' }
    Write-Log "Logged in to $SnapCenterServer as $($Cred.UserName) with role '$RoleName'"
}

function Get-ResultItems {
    # The API wraps lists in different properties; return the first array found, or the object itself.
    param($Response)
    if ($null -eq $Response) { return @() }
    if ($Response -is [array]) { return $Response }
    foreach ($p in $Response.PSObject.Properties) {
        if ($p.Value -is [array]) { return $p.Value }
    }
    @($Response)
}

function Set-ScHostMaintenance {
    param(
        [Parameter(Mandatory)][string[]]$Hosts,
        [Parameter(Mandatory)][ValidateSet('UnderMaintenance', 'Production')][string]$Status
    )
    $names = $Hosts -join ','
    if ($PSCmdlet.ShouldProcess($names, "Set SnapCenter MaintenanceStatus = $Status")) {
        $null = Invoke-ScApi -Method PUT -Path 'hosts/maintenance' -Query @{ HostNames = $names } `
            -Body @{ MaintenanceStatus = $Status }
        Write-Log "MaintenanceStatus set to '$Status' for: $names"
    }
}

function Get-ScActiveJobs {
    $jobs = foreach ($s in $ActiveJobStatuses) {
        Get-ResultItems (Invoke-ScApi -Method GET -Path 'jobs' -Query @{ Status = $s })
    }
    # Same job may appear under several statuses between calls; de-duplicate on Id when present
    $seen = @{}
    foreach ($j in $jobs) {
        $id = if ($j.PSObject.Properties['Id']) { $j.Id } else { ($j | ConvertTo-Json -Depth 3 -Compress) }
        if (-not $seen.ContainsKey("$id")) { $seen["$id"] = $true; $j }
    }
}

function Test-JobMatchesHost {
    param($Job, [switch]$IgnoreScope)
    if ($JobScope -eq 'All' -and -not $IgnoreScope) { return $true }
    $text = $Job | ConvertTo-Json -Depth 10 -Compress
    $patterns = @($HostName) + @($HostName | ForEach-Object { ($_ -split '\.')[0] }) + @($JobMatch) |
        Where-Object { $_ } | Select-Object -Unique
    foreach ($p in $patterns) {
        # Avoid SQL1 matching SQL10: name must not be surrounded by word characters or hyphens
        if ($text -match "(?i)(?<![\w-])$([regex]::Escape($p))(?![\w-])") { return $true }
    }
    $false
}

function Format-Job {
    param($Job)
    $props = 'Id', 'Name', 'Status', 'StartTime', 'Owner'
    $o = [ordered]@{}
    foreach ($p in $props) { if ($Job.PSObject.Properties[$p]) { $o[$p] = $Job.$p } }
    [pscustomobject]$o
}

function Wait-ScJobsCompleted {
    $deadline = (Get-Date).AddMinutes($JobTimeoutMinutes)
    while ($true) {
        $related = @(Get-ScActiveJobs | Where-Object { Test-JobMatchesHost $_ })
        if ($related.Count -eq 0) {
            Write-Log 'No active SnapCenter jobs related to the host(s).'
            return $true
        }
        $summary = ($related | ForEach-Object { $j = Format-Job $_; "[$($j.Id)] $($j.Name) ($($j.Status))" }) -join '; '
        if ((Get-Date) -ge $deadline) {
            Write-Log "Timeout after $JobTimeoutMinutes min. Still active: $summary" -Level ERROR
            return $false
        }
        Write-Log "Waiting for $($related.Count) active job(s): $summary"
        Start-Sleep -Seconds $PollSeconds
    }
}
#endregion

#region State file and auto-resume
$StateFile = Join-Path $StateDirectory "state_$HostKey.json"
$TaskName = "SCMaintenance-AutoResume-$HostKey"

function Write-State {
    $null = New-Item -ItemType Directory -Path $StateDirectory -Force
    [pscustomobject]@{
        Hosts            = $HostName
        SnapCenterServer = $SnapCenterServer
        EnabledAt        = (Get-Date).ToString('o')
        EnabledBy        = "$env:USERDOMAIN\$env:USERNAME"
        Computer         = $env:COMPUTERNAME
        Reason           = $Reason
        AutoResumeAt     = if ($AutoResumeHours -gt 0) { (Get-Date).AddHours($AutoResumeHours).ToString('o') } else { $null }
    } | ConvertTo-Json | Set-Content -Path $StateFile -Encoding utf8
}

function Register-AutoResume {
    if (-not $IsWindows) { Write-Log 'Auto-resume is only supported on Windows.' -Level WARN; return }
    if (-not (Test-Path $CredentialPath)) {
        Write-Log "Auto-resume requires a credential file ($CredentialPath). Run -Action SaveCredential. Auto-resume NOT registered." -Level WARN
        return
    }
    $pwsh = (Get-Process -Id $PID).Path
    $arguments = @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', "`"$PSCommandPath`"",
        '-Action', 'Disable',
        '-SnapCenterServer', $SnapCenterServer,
        '-Port', $Port,
        '-ApiVersion', $ApiVersion,
        '-HostName', "`"$($HostName -join ',')`"",
        '-CredentialPath', "`"$CredentialPath`"",
        '-RoleName', "`"$RoleName`"",
        '-Reason', '"Auto-resume"'
    ) -join ' '
    $at = (Get-Date).AddHours($AutoResumeHours)
    if ($PSCmdlet.ShouldProcess($TaskName, "Register auto-resume task at $at")) {
        $taskAction = New-ScheduledTaskAction -Execute $pwsh -Argument $arguments
        $trigger = New-ScheduledTaskTrigger -Once -At $at
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
        $null = Register-ScheduledTask -TaskName $TaskName -TaskPath '\SCMaintenance\' -Action $taskAction `
            -Trigger $trigger -Principal $principal -Settings $settings -Force
        Write-Log "Auto-resume task '$TaskName' registered for $at"
    }
}

function Unregister-AutoResume {
    if (-not $IsWindows) { return }
    $task = Get-ScheduledTask -TaskName $TaskName -TaskPath '\SCMaintenance\' -ErrorAction SilentlyContinue
    if ($task -and $PSCmdlet.ShouldProcess($TaskName, 'Remove auto-resume task')) {
        Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\SCMaintenance\' -Confirm:$false
        Write-Log "Auto-resume task '$TaskName' removed"
    }
}
#endregion

#region Main
$exitCode = $ExitOk
try {
    if ($Action -eq 'SaveCredential') {
        Save-ScCredential -Path $CredentialPath
        Write-Log "Credential saved to $CredentialPath (DPAPI LocalMachine, SYSTEM + Administrators only)"
        exit $ExitOk
    }

    if (-not $SnapCenterServer) { throw '-SnapCenterServer is required.' }
    if (-not $HostName) { throw '-HostName resolved to an empty value.' }

    try {
        $cred = Resolve-ScCredential
    }
    catch {
        Write-Log $_.Exception.Message -Level ERROR
        exit $ExitConfigError
    }

    Write-Log ("Start. Hosts: {0}. Reason: '{1}'. JobScope: {2}" -f ($HostName -join ','), $Reason, $JobScope)
    Connect-SnapCenter -Cred $cred

    switch ($Action) {
        'Enable' {
            Set-ScHostMaintenance -Hosts $HostName -Status UnderMaintenance
            if (-not $WhatIfPreference) { Write-State }
            if ($AutoResumeHours -gt 0) { Register-AutoResume }

            if ($NoWait) {
                Write-Log 'NoWait specified: not checking for running jobs.' -Level WARN
            }
            elseif (Wait-ScJobsCompleted) {
                Write-Log 'Host(s) in maintenance and no related jobs running. Safe to proceed.'
            }
            else {
                Write-Log 'Host(s) are in maintenance but jobs are still running. Do NOT reboot yet.' -Level ERROR
                $exitCode = $ExitJobTimeout
            }
        }
        'Disable' {
            Set-ScHostMaintenance -Hosts $HostName -Status Production
            Unregister-AutoResume
            if ((Test-Path $StateFile) -and -not $WhatIfPreference) { Remove-Item $StateFile -Force }
            Write-Log 'Host(s) back in Production. Scheduled backups will run again.'
        }
        'Status' {
            Write-Host "`n== Active SnapCenter jobs ($($ActiveJobStatuses -join '/')) ==" -ForegroundColor Cyan
            $jobs = @(Get-ScActiveJobs)
            if ($jobs.Count -eq 0) { Write-Host 'None.' }
            else {
                $jobs | ForEach-Object {
                    $j = Format-Job $_
                    $j | Add-Member -NotePropertyName MatchesHost -NotePropertyValue (Test-JobMatchesHost $_) -PassThru
                } | Format-Table -AutoSize | Out-Host
            }

            Write-Host '== Host information from SnapCenter (best effort) ==' -ForegroundColor Cyan
            try {
                $hosts = @(Get-ResultItems (Invoke-ScApi -Method GET -Path 'hosts'))
                $mine = $hosts | Where-Object { Test-JobMatchesHost $_ -IgnoreScope }
                if ($mine) {
                    $mine | ForEach-Object {
                        $_.PSObject.Properties |
                            Where-Object { $_.Name -match 'Name|Status|Maintenance|Version' -and $_.Value -isnot [array] } |
                            ForEach-Object { '{0,-28} {1}' -f $_.Name, $_.Value }
                        ''
                    } | Out-Host
                }
                else { Write-Host 'Host(s) not found in GET /hosts response.' }
            }
            catch { Write-Log "Could not read host information: $($_.Exception.Message)" -Level WARN }

            Write-Host '== Local state ==' -ForegroundColor Cyan
            if (Test-Path $StateFile) { Get-Content $StateFile | Out-Host } else { Write-Host "No state file ($StateFile)." }
        }
    }
}
catch {
    Write-Log $_.Exception.Message -Level ERROR
    $exitCode = $ExitApiError
}
finally {
    $script:Token = $null
}

Write-Log "Done. Exit code $exitCode"
exit $exitCode
#endregion
