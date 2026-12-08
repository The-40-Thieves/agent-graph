<#
.SYNOPSIS
    Run an incremental agent-graph refresh, or register it as a scheduled task.

.DESCRIPTION
    With no switches, runs one incremental extraction and appends a line to
    ~/.agent-graph/refresh.log. That is the body of the scheduled task, and it
    is also the thing to run by hand when you want the graph current now.

    A watcher would be the wrong shape here: agents append to transcripts in
    bursts at the end of a turn, not continuously, and nothing downstream needs
    sub-minute freshness. A short interval and a sub-second no-op pass gets the
    same result with no daemon to keep alive.

.EXAMPLE
    .\refresh.ps1
    .\refresh.ps1 -Register                  # every 15 minutes while logged in
    .\refresh.ps1 -Register -IntervalMinutes 5
    .\refresh.ps1 -Status
    .\refresh.ps1 -Unregister
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Register')][switch]$Register,
    [Parameter(ParameterSetName = 'Register')][ValidateRange(1, 1440)][int]$IntervalMinutes = 15,
    [Parameter(ParameterSetName = 'Unregister')][switch]$Unregister,
    [Parameter(ParameterSetName = 'Status')][switch]$Status,
    [Parameter(ParameterSetName = 'Run')][string]$Out
)

$ErrorActionPreference = 'Stop'
$TaskName = 'agent-graph refresh'
$RepoDir = $PSScriptRoot
$LogPath = Join-Path $HOME '.agent-graph\refresh.log'

function Get-Runner {
    $candidates = @(
        (Join-Path $RepoDir 'target\release\agent-graph.exe'),
        (Join-Path $HOME '.cargo\bin\agent-graph.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) {
            return @{ Exe = $candidate; Args = @('extract') }
        }
    }
    $bin = Get-Command agent-graph -ErrorAction SilentlyContinue
    if ($bin) {
        return @{ Exe = $bin.Source; Args = @('extract') }
    }
    throw 'agent-graph.exe not found. Build with: cargo build --release --workspace'
}

function Invoke-Refresh {
    $runner = Get-Runner
    $extractArgs = $runner.Args + @('--incremental', '--quiet')
    if ($Out) { $extractArgs += @('--out', $Out) }

    New-Item -ItemType Directory -Force -Path (Split-Path $LogPath) | Out-Null
    Push-Location $RepoDir
    $prior = $ErrorActionPreference
    try {
        # Windows PowerShell promotes any native stderr write to a terminating
        # error while ErrorActionPreference is Stop, and the extractor reports
        # its progress on stderr. pwsh 7 does not, so this failed only under
        # the scheduler, which runs powershell.exe. $LASTEXITCODE is still the
        # real exit code, so nothing else needs to change.
        $ErrorActionPreference = 'Continue'
        $output = & $runner.Exe @extractArgs 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prior
        Pop-Location
    }

    # One line per run: the plan summary is the only part worth keeping, and the
    # whole point of a 15-minute cadence is that most runs have nothing to say.
    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $summary = ($output | Select-String -Pattern 'incremental:|full rebuild|Nothing changed|rows:' |
        Select-Object -First 2 | ForEach-Object { $_.Line.Trim() }) -join ' | '
    if (-not $summary) { $summary = ($output | Select-Object -Last 1) }
    Add-Content -Path $LogPath -Value "$stamp [exit $code] $summary"

    # Keep the log bounded. Nothing reads beyond the recent past.
    $lines = @(Get-Content $LogPath -ErrorAction SilentlyContinue)
    if ($lines.Count -gt 2000) {
        Set-Content -Path $LogPath -Value ($lines | Select-Object -Last 1000)
    }

    $output | ForEach-Object { Write-Host $_ }
    exit $code
}

function Register-Refresh {
    # powershell.exe is a console app, so under an Interactive principal Windows
    # creates its window before -WindowStyle Hidden can take effect, and it
    # flashes on every run. conhost --headless never creates the window at all.
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\conhost.exe" `
        -Argument "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`"" `
        -WorkingDirectory $RepoDir

    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)

    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 30)

    # Interactive logon type needs no stored password, at the cost of only
    # running while the user is signed in. For a personal history graph that is
    # the right trade: nothing is missed, the next run catches up.
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
        -LogonType Interactive -RunLevel Limited

    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
        -Settings $settings -Principal $principal -Force `
        -Description 'Incremental agent-graph extraction of Claude Code, Codex and Antigravity transcripts.' | Out-Null

    Write-Host "Registered '$TaskName', every $IntervalMinutes minutes while signed in."
    Write-Host "  log:    $LogPath"
    Write-Host "  status: .\refresh.ps1 -Status"
}

function Show-Status {
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $task) {
        Write-Host "'$TaskName' is not registered. Register it with: .\refresh.ps1 -Register"
        return
    }
    $info = Get-ScheduledTaskInfo -TaskName $TaskName
    $every = $task.Triggers[0].Repetition.Interval
    Write-Host "$TaskName"
    Write-Host "  state:     $($task.State)"
    Write-Host "  every:     $every"
    Write-Host "  last run:  $($info.LastRunTime)  (result $($info.LastTaskResult))"
    Write-Host "  next run:  $($info.NextRunTime)"
    if (Test-Path $LogPath) {
        Write-Host "  recent:"
        Get-Content $LogPath -Tail 5 | ForEach-Object { Write-Host "    $_" }
    }
}

switch ($PSCmdlet.ParameterSetName) {
    'Register' { Register-Refresh }
    'Unregister' {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "Removed '$TaskName'. The database and manifest are untouched."
    }
    'Status' { Show-Status }
    default { Invoke-Refresh }
}
