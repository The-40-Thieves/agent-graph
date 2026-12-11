# Active PreCompact memory loop hook (Windows PowerShell 5.1+).
# Refreshes recent session transcripts and mines redacted candidate lessons for the
# current repository right before context compaction. Always exits 0 fail-open.

$ErrorActionPreference = "SilentlyContinue"

try {
    [Console]::InputEncoding = [System.Text.Encoding]::UTF8
    $raw = [Console]::In.ReadToEnd()
    $cwdVal = ""
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
        $payload = $raw | ConvertFrom-Json
        if ($null -ne $payload -and $payload.cwd) {
            $cwdVal = [string]$payload.cwd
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
    & $bin refresh --out $outDir --quiet *> $null
    $targetRepo = if (-not [string]::IsNullOrWhiteSpace($cwdVal)) { $cwdVal } else { (Get-Location).Path }
    if (-not [string]::IsNullOrWhiteSpace($targetRepo) -and (Test-Path -LiteralPath $targetRepo)) {
        & $bin lessons --out $outDir --repo $targetRepo --limit 25 *> $null
    }
} catch {
    # Never block compaction.
}

exit 0
