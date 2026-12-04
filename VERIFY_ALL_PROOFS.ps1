<#
.SYNOPSIS
    1-Command Cryptographic Proof Verifier for SCP-V2 Official GAIA Submissions (Windows).
.DESCRIPTION
    Verifies both `scp_proof_bundle_gaia_test.zip` (301 blind items) and
    `scp_proof_bundle_gaia_validation.zip` (165 blind items) offline against the
    pinned Ed25519 Bundle Public Key and Key-C Hardware-Isolated Verifier Public Key.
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
    $PortablePy = Join-Path $RepoDir "scp_v2_portable\.venv\Scripts\python.exe"
    if (Test-Path -LiteralPath $PortablePy) {
        $PythonExe = $PortablePy
    } else {
        $PythonExe = "python"
    }
}

$Bundles = @(
    Join-Path $RepoDir "proofs\scp_proof_bundle_gaia_test.zip"
    Join-Path $RepoDir "proofs\scp_proof_bundle_gaia_validation.zip"
)

foreach ($Bundle in $Bundles) {
    Write-Host "=== Verifying $(Split-Path -Leaf $Bundle) ===" -ForegroundColor Cyan
    & $PythonExe -B $VerifierPy $Bundle `
        --expected-bundle-pubkey $PinnedBundlePub `
        --expected-keyc-pubkey $PinnedKeycPub
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Cryptographic verification FAILED for $Bundle (exit $LASTEXITCODE)"
        exit $LASTEXITCODE
    }
}

Write-Host "`n[PASS] Both GAIA Test (301) and GAIA Validation (165) cryptographic proof bundles verified 100%." -ForegroundColor Green
exit 0
