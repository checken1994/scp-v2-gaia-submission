<#
.SYNOPSIS
    1-Command Judge Custom Question Evaluator for SCP-V2 Sealed Portable Runtime v15.0.0 (Windows 11 x86_64).
.DESCRIPTION
    Evaluates any unseen `.jsonl` question file (or single `-Question` prompt) against SCP-V2:
      1. If an SCP-V2 gateway is already live at `-BaseUrl` (default `http://127.0.0.1:8080`), evaluates directly.
      2. Otherwise, automatically unpacks (or downloads from GitHub Release `v15.0.0`) the Sealed Binary-Only
         `scp_v2_portable_win11_x86_64.zip` bundle (`0%` `.py`/`.cpp` source, governed by `LICENSE-RUNTIME`),
         verifies `RUN_SCP.cmd --check` (Nuitka C-backend + C++20 `scp_native.dll` + `Key-C` Ed25519 daemon + Z3),
         starts `:8080` with an ephemeral in-memory bearer key, runs `run_judge_questions.py`, and shuts down cleanly.
#>
[CmdletBinding()]
param(
    [string]$Questions = "",
    [string]$Question = "",
    [string]$AttachmentsDir = "",
    [string]$GroundTruth = "",
    [string]$BaseUrl = "http://127.0.0.1:8080",
    [string]$ApiKey = "",
    [string]$PortableZip = "",
    [string]$OutDir = "judge_eval_output",
    [int]$Concurrency = 4,
    [switch]$Fresh,
    [switch]$FreeTierOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$KitDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = Split-Path -Parent $KitDir
$RunnerPy = Join-Path $KitDir "run_judge_questions.py"
$ReleaseTagUrl = "https://github.com/checken1994/scp-v2-gaia-submission/releases/download/v15.0.0/scp_v2_portable_win11_x86_64.zip"

function Test-ScpGatewayHealthy([string]$Url) {
    try {
        $resp = Invoke-WebRequest -Uri "$($Url.TrimEnd('/'))/health" -TimeoutSec 3 -UseBasicParsing
        return ($resp.StatusCode -eq 200)
    } catch {
        return $false
    }
}

$StartedServerProc = $null
$PortableRoot = Join-Path $RepoDir "scp_v2_portable"

try {
    if (-not (Test-ScpGatewayHealthy -Url $BaseUrl)) {
        Write-Host "[JUDGE-KIT] No live SCP-V2 detected at $BaseUrl -- preparing Sealed Binary Portable Runtime v15.0.0..." -ForegroundColor Cyan
        if (-not (Test-Path -LiteralPath (Join-Path $PortableRoot "START_SCP_V2.ps1"))) {
            $ZipPath = if ($PortableZip) { $PortableZip } else { Join-Path $RepoDir "scp_v2_portable_win11_x86_64.zip" }
            if (-not (Test-Path -LiteralPath $ZipPath)) {
                Write-Host "[JUDGE-KIT] Downloading $ReleaseTagUrl ..." -ForegroundColor Cyan
                & curl.exe -fsSL --retry 3 -o $ZipPath $ReleaseTagUrl
                if ($LASTEXITCODE -ne 0) {
                    throw "Failed to download scp_v2_portable_win11_x86_64.zip from GitHub Release v15.0.0."
                }
            }
            Write-Host "[JUDGE-KIT] Extracting $ZipPath ..." -ForegroundColor Cyan
            Expand-Archive -LiteralPath $ZipPath -DestinationPath $RepoDir -Force
        }

        Write-Host "[JUDGE-KIT] Verifying Sealed Binary Runtime (Nuitka C-Backend + C++20 Native ABI + Z3)..." -ForegroundColor Cyan
        & cmd.exe /c "`"$(Join-Path $PortableRoot 'RUN_SCP.cmd')`" --check"
        if ($LASTEXITCODE -ne 0) {
            throw "RUN_SCP.cmd --check failed."
        }

        if (-not $ApiKey -and -not $env:SCP_API_KEY) {
            $Bytes = New-Object byte[] 24
            [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($Bytes)
            $ApiKey = "scp_judge_" + ([System.BitConverter]::ToString($Bytes).Replace("-", "").ToLowerInvariant())
        } elseif (-not $ApiKey) {
            $ApiKey = $env:SCP_API_KEY
        }

        $env:SCP_API_KEY = $ApiKey
        $env:SCP_OPENAI_COMPAT_API_KEY = $ApiKey
        $env:SCP_ADMIN_KEY = $ApiKey
        $env:SCP_V2_DISABLE_PARENT_DOTENV = "1"
        if ($FreeTierOnly) {
            $env:SCP_LLM_FREE_TIER_ONLY = "1"
            Remove-Item Env:\SCP_MAX_BUDGET_USD -ErrorAction SilentlyContinue
        } elseif ($env:OPENROUTER_API_KEY -and -not $env:SCP_LLM_ONLY_PROVIDERS) {
            $env:SCP_LLM_FREE_TIER_ONLY = "0"
            $env:SCP_LLM_ONLY_PROVIDERS = "openrouter"
            if (-not $env:OPENROUTER_MODELS) {
                $env:OPENROUTER_MODELS = "google/gemini-3.8-flash,qwen/qwen3.8-omni-flash"
            }
        }

        Write-Host "[JUDGE-KIT] Starting SCP-V2 Sealed Binary Gateway on $BaseUrl (Profile=core)..." -ForegroundColor Cyan
        $StartedServerProc = Start-Process -FilePath "powershell.exe" `
            -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $PortableRoot "START_SCP_V2.ps1"), "-Profile", "core") `
            -WorkingDirectory $PortableRoot `
            -WindowStyle Hidden `
            -PassThru

        $Ready = $false
        for ($i = 0; $i -lt 45; $i++) {
            Start-Sleep -Seconds 2
            if (Test-ScpGatewayHealthy -Url $BaseUrl) {
                $Ready = $true
                break
            }
        }
        if (-not $Ready) {
            throw "SCP-V2 gateway did not become ready at $BaseUrl within 90 seconds."
        }
    }

    $PyExe = if ($env:PYTHON_EXE) { $env:PYTHON_EXE } else { "python" }
    $PortablePy = Join-Path $PortableRoot ".venv\Scripts\python.exe"
    if (Test-Path -LiteralPath $PortablePy) {
        $PyExe = $PortablePy
    }

    $PyArgs = @("-B", $RunnerPy, "--base-url", $BaseUrl, "--out-dir", $OutDir, "--concurrency", "$Concurrency")
    if ($Fresh) { $PyArgs += @("--fresh") }
    if (Test-Path -LiteralPath $PortableRoot) { $PyArgs += @("--scp-root", $PortableRoot) }
    if ($ApiKey) { $PyArgs += @("--api-key", $ApiKey) }
    if ($Question) { $PyArgs += @("--question", $Question) }
    elseif ($Questions) { $PyArgs += @("--questions", $Questions) }
    if ($AttachmentsDir) { $PyArgs += @("--attachments-dir", $AttachmentsDir) }
    if ($GroundTruth) { $PyArgs += @("--ground-truth", $GroundTruth) }

    & $PyExe @PyArgs
    exit $LASTEXITCODE
} finally {
    if ($StartedServerProc) {
        Write-Host "[JUDGE-KIT] Stopping temporary SCP-V2 Sealed Binary server..." -ForegroundColor DarkGray
        $StopScript = Join-Path $PortableRoot "STOP_SCP_V2.ps1"
        if (Test-Path -LiteralPath $StopScript) {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $StopScript | Out-Null
        }
        if (-not $StartedServerProc.HasExited) {
            Stop-Process -Id $StartedServerProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
