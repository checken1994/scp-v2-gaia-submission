<#
.SYNOPSIS
    1-Command Cryptographic Proof & Submission Binding Verifier for SCP-V2 Official GAIA Submissions (Windows).
.DESCRIPTION
    Verifies both `scp_proof_bundle_gaia_test.zip` (301 blind items) and
    `scp_proof_bundle_gaia_validation.zip` (165 blind items) offline against:
      1. Pinned Ed25519 Bundle Public Key & Key-C Hardware-Isolated Verifier Public Key,
      2. Unconditional `worm_snapshot.bin` consecutive `+1` frame monotonicity & Ed25519 chain,
      3. Direct `task_id` + authoritative `FINAL ANSWER:` cross-binding against
         `submissions/gaia_{test,validation}_official_submission.jsonl`.
#>
[CmdletBinding()]
param(
    [string]$PythonExe = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VerifierPy = Join-Path $RepoDir "verify_scp_proof.py"

$PinnedBundlePub = "4e5a2ff53f2387f026054b53e48313d4b3cda781e9619b588d68742e24b23537"
$PinnedKeycPub   = "d0da7a418453d6f2f8146abda789615cdd9d509717c8852b050eab1b130b21af"

if (-not $PythonExe) {
    $PythonExe = "python"
}

$Targets = @(
    @{
        Bundle     = Join-Path $RepoDir "proofs\scp_proof_bundle_gaia_test.zip"
        Submission = Join-Path $RepoDir "submissions\gaia_test_official_submission.jsonl"
    }
    @{
        Bundle     = Join-Path $RepoDir "proofs\scp_proof_bundle_gaia_validation.zip"
        Submission = Join-Path $RepoDir "submissions\gaia_validation_official_submission.jsonl"
    }
)

foreach ($T in $Targets) {
    Write-Host "=== Verifying $(Split-Path -Leaf $T.Bundle) + $(Split-Path -Leaf $T.Submission) ===" -ForegroundColor Cyan
    & $PythonExe -B $VerifierPy $T.Bundle `
        --expected-bundle-pubkey $PinnedBundlePub `
        --expected-keyc-pubkey $PinnedKeycPub `
        --submission-jsonl $T.Submission
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Cryptographic verification FAILED for $($T.Bundle) (exit $LASTEXITCODE)"
        exit $LASTEXITCODE
    }
}

Write-Host "`n[PASS] Both GAIA Test (301) and GAIA Validation (165) cryptographic proof bundles, WORM +1 chains, and JSONL submissions verified 100%." -ForegroundColor Green
exit 0
