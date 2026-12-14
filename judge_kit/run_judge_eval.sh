#!/usr/bin/env bash
# ==============================================================================
# 1-Command Judge Custom Question Evaluator for SCP-V2 Sealed Binary v14.0.0 (Linux x86_64)
#
# Usage examples:
#   export OPENROUTER_API_KEY="sk-or-v1-..."
#   bash judge_kit/run_judge_eval.sh --questions my_questions.jsonl --ground-truth my_answers.jsonl
#
#   # Or $0.00 Free-Tier Multi-Lineage mode:
#   export GROQ_API_KEY="gsk_..." NVIDIA_API_KEY="nvapi-..." SCP_LLM_FREE_TIER_ONLY=1
#   bash judge_kit/run_judge_eval.sh --question "What is 17 * 29?"
# ==============================================================================
set -euo pipefail

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${KIT_DIR}/.." && pwd)"
PORTABLE_ROOT="${REPO_DIR}/scp_v2_portable"
BASE_URL="${SCP_BASE_URL:-http://127.0.0.1:8080}"
RELEASE_ZIP_URL="https://github.com/checken1994/scp-v2-gaia-submission/releases/download/v14.0.0/scp_v2_portable_linux_x86_64.zip"

STARTED_PID=""
cleanup() {
    if [[ -n "${STARTED_PID}" ]]; then
        echo "[JUDGE-KIT] Stopping temporary SCP-V2 Sealed Binary server (PID=${STARTED_PID})..."
        if [[ -f "${PORTABLE_ROOT}/STOP_SCP_V2.sh" ]]; then
            bash "${PORTABLE_ROOT}/STOP_SCP_V2.sh" >/dev/null 2>&1 || true
        fi
        if kill -0 "${STARTED_PID}" 2>/dev/null; then
            kill "${STARTED_PID}" 2>/dev/null || true
        fi
    fi
}
trap cleanup EXIT

is_healthy() {
    curl -fsS --max-time 3 "${BASE_URL%/}/health" >/dev/null 2>&1
}

if ! is_healthy; then
    echo "[JUDGE-KIT] No live SCP-V2 detected at ${BASE_URL} — preparing Sealed Binary Linux runtime v14.0.0..."
    if [[ ! -f "${PORTABLE_ROOT}/START_SCP_V2.sh" ]]; then
        ZIP_PATH="${REPO_DIR}/scp_v2_portable_linux_x86_64.zip"
        if [[ ! -f "${ZIP_PATH}" ]]; then
            echo "[JUDGE-KIT] Downloading ${RELEASE_ZIP_URL} ..."
            curl -fsSL --retry 3 -o "${ZIP_PATH}" "${RELEASE_ZIP_URL}"
        fi
        echo "[JUDGE-KIT] Extracting ${ZIP_PATH} ..."
        python3 -m zipfile -e "${ZIP_PATH}" "${REPO_DIR}"
        chmod +x "${PORTABLE_ROOT}"/*.sh "${PORTABLE_ROOT}/bin/"* 2>/dev/null || true
    fi

    echo "[JUDGE-KIT] Verifying Sealed Binary Runtime (Nuitka C-Backend + C++20 libscp_native.so + Z3)..."
    bash "${PORTABLE_ROOT}/run_scp.sh" --check

    if [[ -z "${SCP_API_KEY:-}" ]]; then
        SCP_API_KEY="scp_judge_$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
        export SCP_API_KEY
    fi
    export SCP_OPENAI_COMPAT_API_KEY="${SCP_OPENAI_COMPAT_API_KEY:-${SCP_API_KEY}}"
    export SCP_ADMIN_KEY="${SCP_ADMIN_KEY:-${SCP_API_KEY}}"
    export SCP_V2_DISABLE_PARENT_DOTENV=1
    if [[ "${SCP_LLM_FREE_TIER_ONLY:-}" == "1" ]]; then
        unset SCP_MAX_BUDGET_USD || true
    elif [[ -n "${OPENROUTER_API_KEY:-}" && -z "${SCP_LLM_FREE_TIER_ONLY:-}" ]]; then
        export SCP_LLM_FREE_TIER_ONLY=0
        export SCP_LLM_ONLY_PROVIDERS="${SCP_LLM_ONLY_PROVIDERS:-openrouter}"
        export OPENROUTER_MODELS="${OPENROUTER_MODELS:-google/gemini-3.8-flash,qwen/qwen3.8-omni-flash}"
    fi

    echo "[JUDGE-KIT] Starting SCP-V2 Sealed Binary gateway on ${BASE_URL} (--profile core)..."
    bash "${PORTABLE_ROOT}/START_SCP_V2.sh" --profile core >/tmp/scp_v2_judge_server.log 2>&1 &
    STARTED_PID="$!"

    READY=0
    for _ in $(seq 1 60); do
        sleep 2
        if is_healthy; then
            READY=1
            break
        fi
    done
    if [[ "${READY}" -ne 1 ]]; then
        echo "[JUDGE-KIT] ERROR: SCP-V2 failed to start within 120s. Tail of /tmp/scp_v2_judge_server.log:" >&2
        tail -n 40 /tmp/scp_v2_judge_server.log >&2 || true
        exit 2
    fi
fi

PY_BIN="${PYTHON_EXE:-python3}"
if [[ -x "${PORTABLE_ROOT}/.venv/bin/python" ]]; then
    PY_BIN="${PORTABLE_ROOT}/.venv/bin/python"
fi

EXTRA_ROOT_ARGS=()
if [[ -d "${PORTABLE_ROOT}" ]]; then
    EXTRA_ROOT_ARGS=(--scp-root "${PORTABLE_ROOT}")
fi

exec "${PY_BIN}" -B "${KIT_DIR}/run_judge_questions.py" --base-url "${BASE_URL}" "${EXTRA_ROOT_ARGS[@]}" "$@"
