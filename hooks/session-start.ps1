# Active SessionStart memory loop hook (Windows PowerShell 5.1+).
# - On `source == "compact"`: emits redacted trailing pre-compaction context via `session-slice`.
# - On fresh/startup/resume sessions: injects a token-budgeted `brief` (verified lessons,
#   live git branch/commits/working tree, recent sessions, and memory paths).
# Always exits 0 fail-open.

$ErrorActionPreference = "SilentlyContinue"

try {
    [Console]::InputEncoding = [System.Text.Encoding]::UTF8
    $raw = [Console]::In.ReadToEnd()
    $source = ""
    $sessionId = ""
    $cwdVal = ""

    if (-not [string]::IsNullOrWhiteSpace($raw)) {
        $payload = $raw | ConvertFrom-Json
        if ($null -ne $payload) {
            if ($payload.source) { $source = [string]$payload.source }
            if ($payload.session_id) { $sessionId = [string]$payload.session_id }
            if ($payload.cwd) { $cwdVal = [string]$payload.cwd }
        }
    }

    $bin = Get-Command "agent-graph.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $bin) {
        $bin = Get-Command "agent-graph" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    }
    if (-not $bin) {
        $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin\agent-graph.exe"
        if (Test-Path -LiteralPath $cargoBin) { $bin = $cargoBin }
    }
    if (-not $bin) {
        exit 0
    }

    $outDir = if ($env:AGENT_GRAPH_OUT) { $env:AGENT_GRAPH_OUT } else { Join-Path $env:USERPROFILE ".agent-graph" }

    if ($source -eq "compact" -and -not [string]::IsNullOrWhiteSpace($sessionId)) {
        $slice = & $bin session-slice --out $outDir --session-id $sessionId --tail 12 --max-tokens 1500 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace(($slice | Out-String))) {
            Write-Output "=== agent-graph post-compaction recovery ==="
            Write-Output "Compacted session: $sessionId"
            Write-Output ""
            Write-Output $slice
        }
        exit 0
    }

    $targetRepo = if (-not [string]::IsNullOrWhiteSpace($cwdVal)) { $cwdVal } else { (Get-Location).Path }
    if (-not [string]::IsNullOrWhiteSpace($targetRepo) -and (Test-Path -LiteralPath $targetRepo)) {
        $brief = & $bin brief --out $outDir --repo $targetRepo --budget 1000 --format prompt 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace(($brief | Out-String))) {
            Write-Output $brief
        }
    }
} catch {
    # Fail open cleanly on any JSON/binary/index issue.
}

exit 0
