# Claude Code SessionEnd freshness hook (Windows PowerShell 5.1+).
# Triggers a detached, below-normal-priority `agent-graph refresh` with a 60s cooldown lock.
# Always fail-open (`exit 0`, no noisy stdout) so session teardown is never delayed.

$ErrorActionPreference = "SilentlyContinue"

try {
    # Drain stdin JSON payload if provided by Claude Code SessionEnd.
    $null = [Console]::In.ReadToEnd()

    $outDir = if ($env:AGENT_GRAPH_OUT) { $env:AGENT_GRAPH_OUT } else { Join-Path $env:USERPROFILE ".agent-graph" }
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null

    $lockPath = Join-Path $outDir "refresh.lock"
    if (Test-Path $lockPath) {
        $age = ((Get-Date) - (Get-Item $lockPath).LastWriteTime).TotalSeconds
        if ($age -lt 60) {
            exit 0
        }
    }

    $bin = Get-Command "agent-graph.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $bin) {
        $bin = Get-Command "agent-graph" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    }
    if (-not $bin) {
        $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin\agent-graph.exe"
        if (Test-Path $cargoBin) { $bin = $cargoBin }
    }
    if (-not $bin) {
        exit 0
    }

    "pid=$PID started_at=$((Get-Date).ToUniversalTime().ToString('o'))" | Set-Content -Path $lockPath

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $bin
    $psi.Arguments = "refresh --out `"$outDir`" --quiet"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -ne $proc) {
        try { $proc.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal } catch {}
    }
} catch {
    # Never fail or block Claude Code SessionEnd.
}

exit 0
