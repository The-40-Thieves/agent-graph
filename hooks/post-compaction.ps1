# Claude Code SessionStart post-compaction recovery hook (Windows PowerShell 5.1+).
# Fires silently (`exit 0`, empty stdout) for non-compaction SessionStart events.
# On `source == "compact"`, prints the trailing redacted session slice via `agent-graph session-slice`
# and points the agent at `get_session` / `file_history` / `pack` MCP tools.

$ErrorActionPreference = "SilentlyContinue"

try {
    $raw = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($raw)) {
        exit 0
    }
    $payload = $raw | ConvertFrom-Json
    if ($null -eq $payload -or $payload.source -ne "compact") {
        exit 0
    }

    $sessionId = $payload.session_id
    if ([string]::IsNullOrWhiteSpace($sessionId)) {
        exit 0
    }

    $bin = Get-Command "agent-graph.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $bin) {
        $bin = Get-Command "agent-graph" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    }
    if (-not $bin) {
        $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin\agent-graph.exe"
        if (Test-Path $cargoBin) { $bin = $cargoBin }
    }

    Write-Output '=== agent-graph post-compaction recovery ==='
    Write-Output "Compacted session: $sessionId"
    Write-Output 'Use MCP `get_session` (start_seq / around_step / tail), `file_history`, or `pack` to inspect earlier pre-compaction context.'

    if ($bin) {
        $slice = & $bin session-slice --session-id $sessionId --tail 12 --max-tokens 1500 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace(($slice | Out-String))) {
            Write-Output ""
            Write-Output $slice
        }
    }
} catch {
    # Never block SessionStart if transcript is not indexed yet.
}

exit 0
