<#
.SYNOPSIS
    Run a low-priority incremental agent-graph refresh, or register scheduled tasks.

.DESCRIPTION
    With no switches, runs one low-priority incremental extraction + FTS5 search index refresh
    (`agent-graph refresh`) and appends a concise line to ~/.agent-graph/refresh.log.
    Use -NightlyVerify (or -RegisterNightlyVerify) for full mirror chunk verification and
    read-only `agent-graph doctor --json` checks.

.EXAMPLE
    .\refresh.ps1
    .\refresh.ps1 -Register                  # every 15 minutes at low priority while logged in
    .\refresh.ps1 -Register -IntervalMinutes 5
    .\refresh.ps1 -RegisterNightlyVerify     # daily 03:30 AM mirror verify + doctor check
    .\refresh.ps1 -Status
    .\refresh.ps1 -Unregister
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Register')][switch]$Register,
    [Parameter(ParameterSetName = 'Register')][ValidateRange(1, 1440)][int]$IntervalMinutes = 15,
    [Parameter(ParameterSetName = 'RegisterNightly')][switch]$RegisterNightlyVerify,
    [Parameter(ParameterSetName = 'Unregister')][switch]$Unregister,
    [Parameter(ParameterSetName = 'Status')][switch]$Status,
    [Parameter(ParameterSetName = 'Run')][switch]$NightlyVerify,
    [Parameter(ParameterSetName = 'Run')][string]$Out
)

$ErrorActionPreference = 'Stop'
$TaskName = 'agent-graph refresh'
$NightlyTaskName = 'agent-graph nightly verify'
$RepoDir = $PSScriptRoot
$LogPath = Join-Path $HOME '.agent-graph\refresh.log'

try {
    [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal
} catch {}

function Get-Runner {
    $candidates = @(
        (Join-Path $RepoDir 'target\release\agent-graph.exe'),
        (Join-Path $HOME '.cargo\bin\agent-graph.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) {
            return $candidate
        }
    }
    $bin = Get-Command agent-graph -ErrorAction SilentlyContinue
    if ($bin) {
        return $bin.Source
    }
    throw 'agent-graph.exe not found. Build with: cargo build --release --workspace'
}

function Invoke-Refresh {
    $exe = Get-Runner
    $refreshArgs = @('refresh', '--quiet')
    if ($Out) { $refreshArgs += @('--out', $Out) }

    New-Item -ItemType Directory -Force -Path (Split-Path $LogPath) | Out-Null
    Push-Location $RepoDir
    $prior = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $exe @refreshArgs 2>&1
        $code = $LASTEXITCODE
        if ($code -eq 0 -and $NightlyVerify) {
            $verifyArgs = @('mirror', 'verify')
            $doctorArgs = @('doctor', '--json')
            if ($Out) {
                $verifyArgs += @('--out', $Out)
                $doctorArgs += @('--out', $Out)
            }
            $verifyOut = & $exe @verifyArgs 2>&1
            if ($LASTEXITCODE -ne 0) { $code = $LASTEXITCODE }
            $doctorOut = & $exe @doctorArgs 2>&1
            if ($LASTEXITCODE -ne 0) { $code = $LASTEXITCODE }
            $output = @($output) + @($verifyOut) + @($doctorOut)
        }
    }
    finally {
        $ErrorActionPreference = $prior
        Pop-Location
    }

    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $summary = ($output | Select-String -Pattern 'incremental:|full rebuild|Nothing changed|rows:|search_index|verified' |
        Select-Object -First 3 | ForEach-Object { $_.Line.Trim() }) -join ' | '
    if (-not $summary) { $summary = ($output | Select-Object -Last 1) }
    $modeTag = if ($NightlyVerify) { 'nightly ' } else { '' }
    Add-Content -Path $LogPath -Value "$stamp [${modeTag}exit $code] $summary"

    $lines = @(Get-Content $LogPath -ErrorAction SilentlyContinue)
    if ($lines.Count -gt 2000) {
        Set-Content -Path $LogPath -Value ($lines | Select-Object -Last 1000)
    }

    $output | ForEach-Object { Write-Host $_ }
    exit $code
}

function Register-Refresh {
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\conhost.exe" `
        -Argument "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`"" `
        -WorkingDirectory $RepoDir

    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)

    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -MultipleInstances IgnoreNew `
        -Priority 7 `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
        -LogonType Interactive -RunLevel Limited

    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal -Force `
        -Description 'Low-priority incremental agent-graph extraction and FTS5 index refresh.' | Out-Null

    Write-Host "Registered '$TaskName', every $IntervalMinutes minutes at low CPU priority while signed in."
    Write-Host "  log:    $LogPath"
    Write-Host "  status: .\refresh.ps1 -Status"
}

function Register-Nightly {
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\conhost.exe" `
        -Argument "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" -NightlyVerify" `
        -WorkingDirectory $RepoDir

    $trigger = New-ScheduledTaskTrigger -Daily -At 3:30AM
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -MultipleInstances IgnoreNew `
        -Priority 7 `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 60)

    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
        -LogonType Interactive -RunLevel Limited

    Register-ScheduledTask -TaskName $NightlyTaskName -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal -Force `
        -Description 'Nightly low-priority agent-graph mirror verification and doctor check.' | Out-Null

    Write-Host "Registered '$NightlyTaskName' daily at 03:30 AM at low CPU priority."
}

function Show-Status {
    foreach ($name in @($TaskName, $NightlyTaskName)) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        if (-not $task) {
            Write-Host "'$name' is not registered."
            continue
        }
        $info = Get-ScheduledTaskInfo -TaskName $name
        Write-Host "$name"
        Write-Host "  state:     $($task.State)"
        Write-Host "  last run:  $($info.LastRunTime)  (result $($info.LastTaskResult))"
        Write-Host "  next run:  $($info.NextRunTime)"
    }
    if (Test-Path $LogPath) {
        Write-Host "  recent:"
        Get-Content $LogPath -Tail 5 | ForEach-Object { Write-Host "    $_" }
    }
}

switch ($PSCmdlet.ParameterSetName) {
    'Register' { Register-Refresh }
    'RegisterNightly' { Register-Nightly }
    'Unregister' {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $NightlyTaskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "Removed scheduled tasks. The database and manifest are untouched."
    }
    'Status' { Show-Status }
    default { Invoke-Refresh }
}
