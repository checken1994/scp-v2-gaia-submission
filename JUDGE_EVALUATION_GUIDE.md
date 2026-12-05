# Judge Custom Question & Reproducibility Guide / Hướng Dẫn Chấm Điểm Cho Giám Khảo

This guide shows benchmark judges, leaderboard maintainers, and independent auditors how to:
1. **Cryptographically verify** our official GAIA `test` (`301` items) and `validation` (`165` items) submissions offline in `< 2` seconds (zero API keys, zero server required).
2. **Run any new unseen questions** (inline prompts, custom `.jsonl` test sets, multimodal/document attachments, and optional private answer keys) against a live **SCP-V2 Epistemic Kernel** instance in **1 command** on Windows 11 or Linux `x86_64`.

---

## 1. Offline Cryptographic Proof Verification (`< 2` Seconds, Zero API Keys)

Every run exported by SCP-V2 produces a tamper-evident `scp_proof_bundle_*.zip` containing:
- `manifest.json` signed with an Ed25519 key over canonical JSON, pinning `git_sha`, `pyproject_sha256`, C++20 `native_binary_sha256`, and `merkle_root_sha256`.
- `traces.jsonl` chained from `GENESIS` (`0x00 * 32`) through every benchmark item, with per-record Ed25519 signatures and binary SHA-256 Merkle root.
- `vr2.` Verifier Receipts minted out-of-process by the C++20 `scp_keyc_verifier_daemon` (`Key-C`), binding each `B12_VERIFIED_FACTUAL_PASS` answer to a 64-hex (256-bit) append-only `WORM` ledger Merkle root (`worm:seq=<N>:merkle=<64-hex>`).

### Run 1-Command Verification

**Windows PowerShell:**
```powershell
powershell -ExecutionPolicy Bypass -File .\VERIFY_ALL_PROOFS.ps1
```

**Linux / macOS:**
```bash
bash ./verify_all_proofs.sh
```

Only Python 3.10+ and `cryptography` (`pip install cryptography`) are required. Any 1-bit modification to `traces.jsonl`, `manifest.json`, `vr2_token`, or public keys causes `verify_scp_proof.py` to exit with code `1`.

---

## 2. Running Additional Unseen Questions (`judge_kit/`)

Judges can evaluate **any custom unseen questions** (including `360+` multi-hop web, document, multimodal image/audio, or pinned Git `base_commit` items) without installing complex toolchains. If no SCP-V2 gateway is running on `http://127.0.0.1:8080`, the wrapper script automatically downloads the Zero-Secret Portable Bundle from GitHub Release `v12.4.0`, bootstraps Python 3.12 + C++20 native core + SQLite FTS5/CSR warehouse, starts `:8080` with an ephemeral in-memory bearer token, evaluates your questions in parallel (`--concurrency 4` default) with crash-safe checkpoint resume (`judge_checkpoint.jsonl`), and shuts down cleanly.

**Key Capabilities Included in `v12.4.0` Runtime & `judge_kit` v2:**
- **7-Tier Human-Like Web Cascade (No Docker Required):** MediaWiki Revision History API (`rvdir=newer`), Multi-SERP search fallback, online `.pdf`/`.xlsx`/`.csv` binary stream parsing, Docker CDP `:9222` or automatic local Playwright Chromium fallback, Wayback Machine (`archive.org`) fallback, `Ctrl+F` full-page relevance windowing, 2nd-hop `safe_links` navigation, and mandatory post-scrape `PAL_COMPUTE` arithmetic/aggregation.
- **Deterministic Multimodal & Office Observation:** Local OCR (`Windows.Media.Ocr` / `tesseract`) + `Pillow` automatic oversized-image normalization, acoustic Whisper ASR (`whisper-large-v3-turbo` via `GROQ_API_KEY` -> `tool_execution_observation`), and full `.pdf`/`.xlsx`/`.docx` (headers/footers/footnotes/comments)/`.pptx`/`.zip` ingestion.
- **Pinned Git `base_commit` Repo Mounter (SWE-bench Ready):** When an item includes `"repo"` and `"base_commit"`, mounts a read-only blobless checkout at the exact commit, expands 1-hop `EXTRACTED` AST call/import/inheritance neighbors, and validates candidate diffs via `git apply --check` + `ast.parse`.
- **Parallel Workers & Crash-Safe Resume:** `--concurrency 4` (`-Concurrency 4`) evaluates 4 items concurrently while preserving exact `seq = 0..N-1` ordering and `fsync`-flushing every completed item to `judge_checkpoint.jsonl` (`--fresh` / `-Fresh` to reset).

### 2.1 Choose an LLM Provider Configuration

SCP-V2 enforces **Dual-Lineage Orthogonal Verification** (`FA-25`: a single LLM family is never trusted on open-ended generation, and LLM agreement alone never mints `VERIFIED` without physical `evidence_citations`).

**Option A — Paid OpenRouter Dual-Lineage Mode (Recommended, matches `gaia_validation`):**
Routes strictly across two independent model families (`google/gemini-3.8-flash` + `qwen/qwen3.8-omni-flash`) using a single OpenRouter API key:
```powershell
# Windows PowerShell
$env:OPENROUTER_API_KEY = "sk-or-v1-..."
```
```bash
# Linux / macOS
export OPENROUTER_API_KEY="sk-or-v1-..."
```

**Option B — `$0.00` Free-Tier Multi-Lineage Mode (Matches `gaia_test`):**
Provide at least two independent free-tier provider keys (e.g., Groq + NVIDIA NIM / Google AI Studio / Cerebras / Mistral):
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
> **Zero-Leak Guarantee:** Inspect `judge_kit/run_judge_questions.py` — `--ground-truth` is **never** opened or read until **after** all HTTP `/v1/chat/completions` calls have completed and `judge_official_submission.jsonl` has already been written and hashed on disk.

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

**Single Inline Question Spot-Check:**
```powershell
powershell -ExecutionPolicy Bypass -File .\judge_kit\RUN_JUDGE_EVAL.ps1 `
  -Question "Calculate 1994 * 2026 + 137 and return the exact integer."
```

---

### 2.4 Output Artifacts Produced for Judges

Inside `judge_eval_output/`:
1. `judge_official_submission.jsonl` — Official HuggingFace GAIA Leaderboard JSONL format:
   `{"task_id": "...", "model_answer": "...", "reasoning_trace": "..."}`
2. `judge_detailed_epistemic_report.json` — Complete per-item epistemic audit report:
   - `verdict` (`PASS`, `PARTIAL`, or `ABSTAIN`) and `delivery_branch` (`B12_VERIFIED_FACTUAL_PASS`, `B10_PRUNED_PARTIAL_DELIV`, `B06_HONEST_ABSTAIN_ESC`, etc.)
   - `vr2_token` + local Ed25519 signature & 64-hex WORM Merkle verification (`vr2_audit`)
   - `evidence_citations` (`formal_deterministic_proof`, `tool_execution_observation`, `context_span`, `knowledge_db_record`)
   - `lineage_models_used` & `provider_generation_ids`
   - `scoring` summary (`exact_match_correct`, `overall_accuracy_pct`, and `selective_precision_on_delivered_pct` when `--ground-truth` is provided)

---

## 3. Tóm Tắt Tiếng Việt Cho Giám Khảo

1. **Kiểm chứng mật mã ngoại tuyến (`< 2` giây, không cần API key):**
   - Chạy `.\VERIFY_ALL_PROOFS.ps1` (Windows) hoặc `bash ./verify_all_proofs.sh` (Linux/macOS) để xác thực độc lập toàn bộ chuỗi băm SHA-256 từ `GENESIS`, cây nhị phân Merkle 256-bit, chữ ký Ed25519 của gói bằng chứng và toàn bộ biên lai phần cứng logic `vr2.` (`Key-C` + sổ cái bất biến `WORM`).
2. **Chấm thêm bất kỳ bộ câu hỏi mới nào (`judge_kit/`):**
   - Đặt biến môi trường `OPENROUTER_API_KEY` (chế độ 2 họ mô hình trả phí `google/gemini-3.8-flash` + `qwen/qwen3.8-omni-flash`) hoặc các khóa miễn phí (`GROQ_API_KEY`, `NVIDIA_API_KEY` kèm `-FreeTierOnly` / `SCP_LLM_FREE_TIER_ONLY=1`).
   - Chạy đúng 1 lệnh `.\judge_kit\RUN_JUDGE_EVAL.ps1 -Questions <file.jsonl> -AttachmentsDir <thu_muc_dinh_kem> -GroundTruth <dap_an_rieng.jsonl>`.
   - Công cụ tự động tải/giải nén bản SCP-V2 Portable không chứa secret từ GitHub Release `v12.4.0` (nếu cổng `:8080` chưa bật), khởi chạy lõi C++20 + `Key-C`, giải đề song song (`-Concurrency 4` kèm lưu vết tự hồi phục `judge_checkpoint.jsonl`), cào web 7 tầng không cần Docker + tự tính `PAL_COMPUTE`, đọc OCR ảnh / Whisper âm thanh / gắn cây Git `base_commit`, kiểm chứng chữ ký `vr2.` và chấm điểm đối chiếu cục bộ mà tuyệt đối không gửi đáp án vào mô hình.
