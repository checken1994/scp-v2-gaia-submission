#!/usr/bin/env bash
# ==============================================================================
# 1-Command Cryptographic Proof Verifier for SCP-V2 Official GAIA Submissions
# ==============================================================================
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PINNED_BUNDLE_PUB="4e5a2ff53f2387f026054b53e48313d4b3cda781e9619b588d68742e24b23537"
PINNED_KEYC_PUB="d0da7a418453d6f2f8146abda789615cdd9d509717c8852b050eab1b130b21af"

PY_BIN="${PYTHON_EXE:-python3}"
if [[ -x "${REPO_DIR}/scp_v2_portable/.venv/bin/python" ]]; then
    PY_BIN="${REPO_DIR}/scp_v2_portable/.venv/bin/python"
fi

for BUNDLE in \
    "${REPO_DIR}/proofs/scp_proof_bundle_gaia_test.zip" \
    "${REPO_DIR}/proofs/scp_proof_bundle_gaia_validation.zip"; do
    echo "=== Verifying $(basename "${BUNDLE}") ==="
    "${PY_BIN}" -B "${REPO_DIR}/verify_scp_proof.py" "${BUNDLE}" \
        --expected-bundle-pubkey "${PINNED_BUNDLE_PUB}" \
        --expected-keyc-pubkey "${PINNED_KEYC_PUB}"
done

echo ""
echo "[PASS] Both GAIA Test (301) and GAIA Validation (165) cryptographic proof bundles verified 100%."
