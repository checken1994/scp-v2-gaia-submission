# Judge Custom Question & Reproducibility Guide / Hướng Dẫn Chấm Điểm Cho Giám Khảo (`v15.0.0`)

This guide shows benchmark judges, leaderboard maintainers, and independent auditors how to:
1. **Cryptographically verify** our official GAIA `test` (`301` items) and `validation` (`165` items) submissions offline in `< 2` seconds (zero API keys, zero server required, `Apache-2.0` open verifier).
2. **Run any new unseen questions** (inline prompts, custom `.jsonl` test sets, multimodal/document attachments, pinned Git `base_commit` tasks, MCP/Agent tool-calling workloads, and optional private answer keys) against a live **SCP-V2 Sealed Binary Portable Runtime (`v15.0.0`)** instance in **1 command** (or interactively via 1-click `OPEN_GA_LAB.cmd` -> `http://127.0.0.1:8080/ga-lab`) on Windows 11 or Linux `x86_64`.

---

## 0. Dual-License & Verification Scope Notice

- **Open Verification & Judge Harness (`Apache-2.0` — [`LICENSE`](LICENSE)):** [`verify_scp_proof.py`](verify_scp_proof.py), [`VERIFY_ALL_PROOFS.ps1`](VERIFY_ALL_PROOFS.ps1), [`verify_all_proofs.sh`](verify_all_proofs.sh), [`judge_kit/`](judge_kit/), [`CITATION.cff`](CITATION.cff), and public receipt/bundle schemas in this Git repository are licensed under **Apache-2.0** so any auditor can inspect every line of the proof verifier and evaluation client.
- **Sealed Binary-Only Portable Runtime ([`LICENSE-RUNTIME`](LICENSE-RUNTIME)):** The `scp_v2_portable_win11_x86_64.zip` and `scp_v2_portable_linux_x86_64.zip` archives published under GitHub Release `v13.0.0` are compiled to native machine code via **Nuitka C-Backend (LTO, Python 3.12) + C++20 (`scp_native` & `Key-C`)** and contain **`0%` Python (`.py`) or C++20 (`.cpp`) source code** (strictly Binary-Only for non-commercial judge/benchmark evaluation, not Source-Available).
- **What Cryptographic Proofs Prove (and Do Not Prove):** Offline verification proves tamper-evident integrity, Ed25519 signature authenticity, unconditional `worm_snapshot.bin` consecutive `+1` ledger monotonicity, unique `vr2.` `worm:seq` non-replay, and 1-to-1 `task_id` + `FINAL ANSWER:` binding against `submissions/*.jsonl`. Cryptographic integrity does not by itself prove external ground-truth correctness — ground-truth accuracy is measured exclusively by independent blind benchmark scorers or your private `--ground-truth` file in `judge_kit/`.

---

## 1. Offline Cryptographic Proof & Submission Binding Verification (`< 2` Seconds, Zero API Keys)

Every run exported by SCP-V2 produces a tamper-evident `scp_proof_bundle_*.zip` containing:
- `manifest.json` signed with an Ed25519 key over canonical JSON, pinning `git_sha`, `pyproject_sha256`, C++20 `native_binary_sha256`, and `merkle_root_sha256`.
- `traces.jsonl` chained from `GENESIS` (`0x00 * 32`) through every benchmark item, with per-record Ed25519 signatures and binary SHA-256 Merkle root.
- `worm_snapshot.bin` verified unconditionally by `verify_scp_proof.py` for consecutive `+1` frame sequence monotonicity, 32-byte `prev_hash` linkage, and Ed25519 frame signatures (note: under `--concurrency 4` parallel execution, `worm_snapshot.bin` frames commit in strict `+1` wall-clock order while `traces.jsonl` is ordered by input question index `seq = 0..N-1`).
- `vr2.` Verifier Receipts minted out-of-process by the C++20 `scp_keyc_verifier_daemon` (`Key-C`), binding each `B12_VERIFIED_FACTUAL_PASS` answer to a unique 64-hex (256-bit) `WORM` ledger Merkle root (`worm:seq=<N>:merkle=<64-hex>`).

### Run 1-Command Verification (Bundles + `submissions/*.jsonl` Direct Cross-Binding)

**Windows PowerShell:**
```powershell
powershell -ExecutionPolicy Bypass -File .\VERIFY_ALL_PROOFS.ps1
```

**Linux / macOS:**
```bash
bash ./verify_all_proofs.sh
```

Only Python 3.10+ and `cryptography` (`pip install cryptography`) are required. Any 1-bit modification to `traces.jsonl`, `manifest.json`, `worm_snapshot.bin`, `vr2_token`, `submissions/*.jsonl`, or public keys causes `verify_scp_proof.py` to exit with code `1`.

---

## 2. Running Additional Unseen Questions (`judge_kit/` + Release `v15.0.0`)

Judges can evaluate **any custom unseen questions** (including `360+` multi-hop web, document, multimodal image/audio, MCP/Agent tool-use, or pinned Git `base_commit` items) without installing source toolchains. If no SCP-V2 gateway is running on `http://127.0.0.1:8080`, the wrapper script automatically downloads the Sealed Binary Portable Bundle (`scp_v2_portable_*.zip`) from GitHub Release `v15.0.0`, runs `RUN_SCP.cmd --check` (`run_scp.sh --check`) to verify Nuitka + C++20 `scp_native` + `Key-C` + Z3, starts `:8080` with an ephemeral in-memory bearer token, evaluates your questions in parallel (`--concurrency 4` default) with crash-safe checkpoint resume (`judge_checkpoint.jsonl`), and shuts down cleanly via `STOP_SCP_V2.ps1` / `STOP_SCP_V2.sh`. *(Windows 11 note: extract outside `%TEMP%`, e.g., `D:\scp_v2_portable` or the `judge_kit` repo root, so Windows Smart App Control permits loading native `.pyd`/`.dll` binaries; double-click `OPEN_GA_LAB.cmd` for interactive visual dialogue at `http://127.0.0.1:8080/ga-lab`.)*

**Key Capabilities Included in `v15.0.0` Sealed Binary Runtime & `judge_kit`:**
- **1-Click Air-Gap `"Gà Lab"` 5-Block Dialogue Console (`:8080/ga-lab`), `< 2 ms` `SCP-META` Counterweight & Level-4 Controlled AutoFix (`0% LLM`):** Deterministic 3-axis `ga_lab_frame` (`scp_lens`, `scp_meta_lens` B07 escalation ladder, `consequence_lens` reversibility & `L0..L5` governance), `< 2 ms` `UnderstandingChecker` semantic teach-back verification (`POST /v106/ga-lab/check-understanding`), `BeliefRevisionDAG` transitive refutation demotion, and Level-4 Supervised AutoFix Governance (`Ring-0/Ring-1` `403 PROTECTED_LOCK`, `AssumptionContract` scope bounds & 1-click / `EXPIRED_SCOPE` atomic rollback).
- **7-Tier Human-Like Web Cascade (No Docker Required):** MediaWiki Revision History API (`rvdir=newer`), Multi-SERP search fallback, online `.pdf`/`.xlsx`/`.csv` binary stream parsing, Docker CDP `:9222` or automatic local Playwright Chromium fallback, Wayback Machine (`archive.org`) fallback, `Ctrl+F` full-page relevance windowing, 2nd-hop `safe_links` navigation, and post-scrape `PAL_COMPUTE` arithmetic/aggregation.
- **Deterministic Multimodal & Office Observation:** Local OCR (`Windows.Media.Ocr` / `tesseract`) + `Pillow` automatic oversized-image normalization, acoustic Whisper ASR (`whisper-large-v3-turbo` via `GROQ_API_KEY` -> `tool_execution_observation`), and full `.pdf`/`.xlsx`/`.docx` (headers/footers/footnotes/comments)/`.pptx`/`.zip` ingestion.
- **Agent & MCP Tool-Poisoning Firewall (`AgentDojo` & `MCPTox` Hardened):** Deterministic `AgentToolFirewall` sanitizes poisoned MCP tool schemas, quarantines untrusted `role="tool"` injection segments without destroying benign records, blocks tainted outgoing IBAN/email/URL/path tool arguments, and delivers verified clean `tool_calls` with genuine `Key-C` `vr2.` receipts.
- **Pinned Git `base_commit` Repo Mounter & Isolated Testbed (`SWE-bench` Ready):** Mounts a read-only blobless checkout at `base_commit`, expands 1-hop `EXTRACTED` AST call/import/inheritance neighbors, validates candidate diffs via `git apply --check` + `ast.parse`, and executes isolated temporary `pytest` self-repair rounds.
- **Anti-Self-Echo Orthogonal Calibration & Strict Provenance (`v15.0.0` Hardened):** Preserves pre-gate model candidate confidence, resolves calibration exclusively through 4 orthogonal `0%-LLM` reality observers (`swebench_pytest_testbed`, `os_sandbox_pal_observer`, `orthogonal_span_numeric_verifier` / `formal_unit_z3_falsifier`, `agent_tool_firewall_pep`), excludes internal pipeline self-echo from calibration accuracy, and fail-closes synthetic/mock evidence sources.

### 2.1 Choose an LLM Provider Configuration

SCP-V2 enforces **Dual-Lineage Orthogonal Verification** (`FA-25`: a single LLM family is never trusted on open-ended generation, and LLM agreement alone never mints `VERIFIED` without physical `evidence_citations`).

**Option A — Paid OpenRouter Dual-Lineage Mode (Recommended, matches `gaia_validation`):**
```powershell
# Windows PowerShell
$env:OPENROUTER_API_KEY = "sk-or-v1-..."
```
```bash
# Linux / macOS
export OPENROUTER_API_KEY="sk-or-v1-..."
```

**Option B — `$0.00` Free-Tier Multi-Lineage Mode (Matches `gaia_test`):**
Provide at least two independent free-tier provider keys (e.g., Groq + NVIDIA NIM / Google AI Studio / Cerebras):
```powershell
# Windows PowerShell
$env:GROQ_API_KEY = "gsk_..."
$env:NVIDIA_API_KEY = "nvapi-..."
$env:SCP_LLM_FREE_TIER_ONLY = "1"
```
```bash
# Linux / macOS
export GROQ_API_KEY="gsk_..."
export NVIDIA_API_KEY="nvapi-..."
export SCP_LLM_FREE_TIER_ONLY=1
```

---

### 2.2 Run Smoke Test (`3` Sample Questions Included)

**Windows 11 (`x86_64`):**
```powershell
powershell -ExecutionPolicy Bypass -File .\judge_kit\RUN_JUDGE_EVAL.ps1
```

**Linux (`x86_64`):**
```bash
bash ./judge_kit/run_judge_eval.sh
```

---

### 2.3 Run Your Own Unseen `.jsonl` Questions (+ Attachments + Private Answer Key)

Prepare a `.jsonl` file where each line is a JSON object:
```json
{"task_id": "judge_001", "Question": "According to the attached spreadsheet, what was the total Q3 revenue in USD?", "file_name": "q3_financials.xlsx"}
{"task_id": "judge_002", "Question": "What is the smallest prime greater than 1000?"}
```
Supported attachments (`file_name` / `file_path`): `.pdf`, `.xlsx`, `.csv`, `.docx`, `.pptx`, `.zip`, `.txt`, `.json`, `.jsonld`, `.png`, `.jpg`, `.webp`, `.mp3`, `.wav`.

*(Optional)* Prepare a private answer-key `.jsonl` on your local disk for automatic scoring:
```json
{"task_id": "judge_001", "Final answer": "1482500"}
{"task_id": "judge_002", "Final answer": "1009"}
```
> **Zero-Leak Guarantee:** Inspect [`judge_kit/run_judge_questions.py`](judge_kit/run_judge_questions.py) (`Apache-2.0`) — `--ground-truth` is **never** opened or read until **after** all HTTP `/v1/chat/completions` calls have completed and `judge_official_submission.jsonl` has already been written and hashed on disk.

**Execute & Score:**
```powershell
# Windows 11
powershell -ExecutionPolicy Bypass -File .\judge_kit\RUN_JUDGE_EVAL.ps1 `
  -Questions .\my_hidden_questions.jsonl `
  -AttachmentsDir .\my_attachments `
  -GroundTruth .\my_private_answers.jsonl `
  -OutDir .\judge_eval_output
```
```bash
# Linux x86_64
bash ./judge_kit/run_judge_eval.sh \
  --questions ./my_hidden_questions.jsonl \
  --attachments-dir ./my_attachments \
  --ground-truth ./my_private_answers.jsonl \
  --out-dir ./judge_eval_output
```

---

## 3. Tóm Tắt Tiếng Việt Cho Giám Khảo (`v15.0.0`)

1. **Mô hình Giấy phép Kép (`Dual-License`):**
   - Toàn bộ trình kiểm chứng mở [`verify_scp_proof.py`](verify_scp_proof.py), [`judge_kit/`](judge_kit/) và định dạng biên lai công khai trong kho Git này mang giấy phép mở **`Apache-2.0`** ([`LICENSE`](LICENSE)).
   - Các gói chạy khả chuyển `scp_v2_portable_*.zip` trên GitHub Release `v15.0.0` là **bản nhị phân niêm phong độc quyền (`Proprietary Sealed Binary-Only`, `0%` mã nguồn `.py`/`.cpp`)** biên dịch qua Nuitka C-Backend + C++20 theo [`LICENSE-RUNTIME`](LICENSE-RUNTIME), chỉ cấp quyền chạy đối chứng/chấm điểm phi thương mại (đi kèm bàn đối thoại 5 khối 1-click `OPEN_GA_LAB.cmd` -> `http://127.0.0.1:8080/ga-lab`).
2. **Kiểm chứng mật mã & đối chiếu trực tiếp file nộp giải ngoại tuyến (`< 2` giây, `0` API key):**
   - Chạy `.\VERIFY_ALL_PROOFS.ps1` (Windows) hoặc `bash ./verify_all_proofs.sh` (Linux/macOS) để xác thực độc lập chữ ký Ed25519, cây băm Merkle 256-bit, chuỗi `worm_snapshot.bin` tăng đơn điệu `+1` bắt buộc, tính duy nhất của `worm:seq` trong `128` biên lai `vr2.`, và khớp 1-1 toàn bộ `task_id` + `FINAL ANSWER:` với `submissions/gaia_{test,validation}_official_submission.jsonl`.
3. **Chấm thêm đề mới bất kỳ (`judge_kit/`):**
   - Đặt `OPENROUTER_API_KEY` hoặc các khóa Free-Tier (`GROQ_API_KEY`, `NVIDIA_API_KEY` kèm `-FreeTierOnly` / `SCP_LLM_FREE_TIER_ONLY=1`), rồi chạy 1 lệnh `.\judge_kit\RUN_JUDGE_EVAL.ps1 -Questions <file.jsonl> -AttachmentsDir <thu_muc> -GroundTruth <dap_an_rieng.jsonl>`.
