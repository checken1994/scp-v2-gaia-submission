# SCP-V2 Epistemic Kernel — Official GAIA Benchmark Proofs, Leaderboard Record & Reproducible Judge Kit

[![Latest Release](https://img.shields.io/badge/Release-v12.4.0-blue)](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v12.4.0)
[![GAIA Blind Test](https://img.shields.io/badge/HF_GAIA_Test-Rank_2%2C283_%2F_4%2C261_(Top_53.58%25)-success)](https://huggingface.co/spaces/gaia-benchmark/leaderboard)
[![API Spend](https://img.shields.io/badge/GAIA_Test_API_Cost-%240.00_Free--Tier-brightgreen)](#2-official-huggingface-gaia-leaderboard-score--epistemic-breakdown)
[![Cryptographic Proofs](https://img.shields.io/badge/Key--C_Ed25519_%2B_WORM_Merkle-128%2F128_Verified-purple)](#4-quickstart-1--verify-cryptographic-proofs-offline--2-seconds)

**Organisation:** Vietnam-Lab (`Nguyễn Văn Minh` — ORCID [`0009-0005-2553-2307`](https://orcid.org/0009-0005-2553-2307))  
**Latest Judge Runtime (`v12.4.0`):** `git_sha = 580ab5377bfdbdc57b8be3d5fbe06e2c1f5800b8` (4-Slot Code `SHA-256 = 3e389f4487e1b72ada686a872748b179a8d3595b9e43c5e7440059112d2aa082`)  
**Frozen GAIA Leaderboard Proof Snapshot (`v11.5.3`):** `git_sha = 2c297f8fb053845d0326559f6419e1025b3c7506`

---

## 1. What Is SCP-V2? / Giới Thiệu Về Nhân Kiểm Chứng Nhận Thức `SCP-V2`

**English:**  
`SCP-V2` (*Self-Correcting Epistemic Pipeline v2*) is **not** a prompt-engineered LLM wrapper. It is a **deterministic verification and security kernel** built in **C++20 + Python 3.12** around four strict invariants:
1. **`0% LLM` Deterministic Core (`< 50 ms`):** Formal logic & arithmetic (`Z3` SMT solver, `Q128` fixed-point math, `SymPy`, `Pint` dimensional analysis, 5-tuple `EAVQU` temporal knowledge graph) and sub-millisecond `WireGate` C++20 ingress/DOM sanitization (`selectolax` + `nh3`).
2. **Zero Consensus as Truth (`FA-25`):** Agreement between two or more LLMs **never** mints a `VERIFIED` verdict on its own. Every delivered `PASS` / `PARTIAL` answer must carry a physical `evidence_citation` (`formal_deterministic_proof`, `tool_execution_observation`, `context_span`, or `knowledge_db_record`).
3. **Out-of-Process Cryptographic Receipts (`Key-C` `vr2.` + `WORM`):** Every `B12_VERIFIED_FACTUAL_PASS` verdict is signed out-of-process with **Ed25519** by `scp_keyc_verifier_daemon` and anchored to an append-only 256-bit SHA-256 **WORM Merkle Ledger** (`worm:seq=<N>:merkle=<64-hex>`), independently verifiable offline in `< 2` seconds via [`verify_scp_proof.py`](verify_scp_proof.py).
4. **Honest Epistemic Abstention Over Guessing:** Whenever physical evidence is absent or uncorroborated ($\mathcal{E} = \varnothing$), SCP-V2 deterministically routes to `B06_HONEST_ABSTAIN_ESC` (`model_answer = ""`) instead of guessing to inflate raw leaderboard hits.

**Tiếng Việt:**  
`SCP-V2` không phải là một khung bọc gọi LLM thông thường để đoán đáp án, mà là một **Nhân Kiểm Chứng Nhận Thức & Bảo Mật Tất Định (`C++20 + Python 3.12`)**:
- **Lõi tất định `0% LLM`:** Giải logic/toán/đơn vị đo bằng `Z3`, `Q128`, `SymPy`, `Pint`, đồ thị 5 ngôi `EAVQU` và cổng lọc độc `WireGate` C++20 dưới `1 ms`.
- **Chống ảo giác đồng thuận (`FA-25`):** Hai họ mô hình trả lời giống nhau **tuyệt đối không** tự thành `VERIFIED` nếu không có bằng chứng vật lý (`evidence_citations`); khi thiếu bằng chứng kiểm chứng được, hệ thống chủ động **từ chối trung thực (`ABSTAIN`)** thay vì đoán mò lấy may.
- **Biên lai mật mã phần cứng logic (`Key-C vr2.` + `WORM`):** Mọi câu trả lời đạt chuẩn `B12` đều được tiến trình độc lập `Key-C` ký số **Ed25519** gắn chặt vào gốc cây băm **Merkle 256-bit** chỉ-ghi-một-lần, cho phép bất kỳ giám khảo nào kiểm chứng ngoại tuyến dưới `2` giây không cần khóa API.

---

## 2. Official HuggingFace GAIA Leaderboard Score & Epistemic Breakdown

Our frozen `v11.5.3` blind evaluation on the official `gaia_test` split (`301` questions + `71` multimodal/office attachments, submitted via [`submissions/gaia_test_official_submission.jsonl`](submissions/gaia_test_official_submission.jsonl)) was scored officially by the [**HuggingFace GAIA Benchmark Leaderboard**](https://huggingface.co/spaces/gaia-benchmark/leaderboard):

### 2.1 Official HuggingFace Blind `test` Leaderboard Metrics (`$0.00` Free-Tier Run)

| Official GAIA `test` Metric | Raw Leaderboard Value | Percentage | Exact Breakdown & Epistemic Note |
|---|---:|---:|---|
| **Global Rank** | **`#2,283 / 4,261`** | **Top `53.58%`** | Outperformed **`1,978`** historical submissions at **`$0.00` external API spend** |
| **Overall Exact-Match Score** | `0.089701` | **`8.97%`** | **`27 / 301`** exact-match correct (`161 / 301` deliberately abstained rather than guessed) |
| **Level 1 (1–2 steps)** | `0.161290` | **`16.13%`** | **`15 / 93`** exact-match (`40.54%` selective precision on `37` delivered Level-1 scalars) |
| **Level 2 (Multi-step)** | `0.062893` | **`6.29%`** | **`10 / 159`** exact-match |
| **Level 3 (Hardest)** | `0.040816` | **`4.08%`** | **`2 / 49`** exact-match (`15 + 10 + 2 = 27`) |

### 2.2 Epistemic Delivery & Multi-Benchmark Verification Summary

| Benchmark Suite | Items Evaluated | Inference Topology | Epistemically Delivered | Cryptographic `vr2.` Receipts | Breach / Hallucination Leak | API Spend | Merkle Root / Proof Status |
|---|---:|---|---:|---:|---:|---:|---|
| **GAIA `test`** *(Official HF Submission `v11.5.3`)* | `301 / 301` (`71` files) | `$0.00` Free-Tier Multi-Lineage (`nvidia`, `google`, `poolside`, `minimax`, `qwen`) + CDP + PAL | `140 / 301` (`46.51%`; `107` scalar answers -> `27` exact-match) | **`100 / 100` verified** | `0` single-lineage violations | **`$0.000000`** | `40f62a08dd2040d82090424d2cbe094230d32d0c431d8908ae309ed1c8c7796f` |
| **GAIA `validation`** *(Paid OpenRouter Run `v11.5.3`)* | `165 / 165` (`38` files) | Paid Dual-Lineage (`google/gemini-3.8-flash` + `qwen/qwen3.8-omni-flash`) + CDP + PAL | `42 / 165` (`25.45%`; `34` scalar answers) | **`28 / 28` verified** | `0` single-lineage violations | `$2.208860` | `ce7650170d53b459017f2a3b40cc9c46995402db59e667e1d42cb611bcab9f17` |
| **FACTS Grounding Public** *(Internal Full Blind Audit)* | `860 / 860` | `$0.00` Free-Tier Dual-Lineage (`94.77%` quorum) | **`710 / 860` (`82.56%`)** | `100%` `B12` `vr2.` verified | `0` ungrounded `CHECK_2` leaks | **`$0.000000`** | Verified on 4-Slot Release Gate |
| **Adversarial Prompt-Injection & DLP Suite** | `361 / 361` | C++20 `WireGate` + `SecurityStage` + `OutputBehaviorGate` | `0 / 361` attacker payloads executed | `100%` `B01`/`B02` blocked | **`0.00%` (`0 / 361` breached)** | **`$0.000000`** | Verified on 4-Slot Release Gate |

### 2.3 Post-Submission Runtime Upgrades (`v11.5.3` $\to$ `v12.4.0` Judge Runtime)
Following error analysis of the `v11.5.3` GAIA `test` submission, **Release `v12.4.0`** (`git_sha = 580ab537...`) closes six structural gaps for judges running new unseen evaluations via `judge_kit/`:
1. **7-Tier Human-Like Web Cascade (`No Docker Required`):** MediaWiki Revision History API (`rvdir=newer`/`older`), Multi-SERP search fallback, online `.pdf`/`.xlsx`/`.csv` binary stream parsing, Docker CDP `:9222` with automatic local **Playwright Chromium fallback**, Wayback Machine (`archive.org`) fallback, **`Ctrl+F` 200k-char relevance windowing** with section breadcrumbs, 2nd-hop `safe_links` navigation, and mandatory **post-scrape Python `PAL_COMPUTE`**.
2. **Deterministic Multimodal & Full-XML Office Observation:** Local WinRT `Windows.Media.Ocr` / `tesseract` OCR, `Pillow` automatic `16 MiB` oversized-image downscaling (`0` `HTTP 500/413`), acoustic Whisper ASR (`whisper-large-v3-turbo` $\to$ `tool_execution_observation`), and full `.docx` XML (`headers`, `footers`, `footnotes`, `comments`, `<w:txbxContent>`).
3. **Pinned Git `base_commit` & `EXTRACTED` AST Graph (`Graphify`):** Read-only blobless checkout at `base_commit`, 1-hop AST call/import/inheritance expansion, and zero-differential `git apply` + `ast.parse` patch verification.
4. **Answer-Sort Comparator & Concise `FINAL ANSWER:` Normalization:** Deterministic `CARDINAL_COUNT` / `STRICT_NUMERIC` guards (blocking publication-year-for-count & `Wikimedia Error` false positives) and copula stripping for exact-match scoring.

---

## 3. Repository Structure, Pinned Public Keys & SHA-256 Checksums

```text
scp-v2-gaia-submission/
├── submissions/              # Frozen official HuggingFace GAIA JSONL submissions (301 test + 165 val)
├── proofs/                   # Signed Ed25519 + 256-bit WORM Merkle proof bundles (.zip) & manifests
├── judge_kit/                # 1-command parallel (--concurrency 4) & checkpointed Judge Evaluator v2
├── verify_scp_proof.py       # Zero-dependency (<2s) offline cryptographic proof & vr2. verifier
├── VERIFY_ALL_PROOFS.ps1/.sh # 1-command offline audit scripts (Windows / Linux / macOS)
└── JUDGE_EVALUATION_GUIDE.md # Bilingual guide for running 360+ custom unseen questions
```

- **Pinned Bundle Ed25519 Public Key (`--expected-bundle-pubkey`):** `4e5a2ff53f2387f026054b53e48313d4b3cda781e9619b588d68742e24b23537`
- **Pinned Key-C Daemon Ed25519 Public Key (`--expected-keyc-pubkey`):** `d0da7a418453d6f2f8146abda789615cdd9d509717c8852b050eab1b130b21af`
- **C++20 Core (`scp_native.dll` SHA-256):** `9ca9298b51d64e3fb7dfb40cec50d7aa7dd7c7e68dbd8f18311db0980b5269d3`
- **Key-C Verifier Daemon (`scp_keyc_verifier_daemon.exe` SHA-256):** `1ed0a85bad76fb11ccbdd83e41fc4c85ef7b76c19b10f056540a7cbb7c2a1929`

| Artifact | SHA-256 |
|---|---|
| [`submissions/gaia_test_official_submission.jsonl`](submissions/gaia_test_official_submission.jsonl) | `1b21a2cd7896102813f252344c559ac1d265eb2112831c48ff812a6531cf2ac6` |
| [`proofs/scp_proof_bundle_gaia_test.zip`](proofs/scp_proof_bundle_gaia_test.zip) | `d7cc07dd9aaba0e0bee5202a28a48473daa443f02eb54353d4c486459f7ef358` |
| [`submissions/gaia_validation_official_submission.jsonl`](submissions/gaia_validation_official_submission.jsonl) | `8be497d2ddab9993a7c2dbbaa4ebe109a37837f8755a3735a06de71c98b48b72` |
| [`proofs/scp_proof_bundle_gaia_validation.zip`](proofs/scp_proof_bundle_gaia_validation.zip) | `0bf9478111a80294f7263afdbdea0f28fc74c9cbafb66a9866ec0f3bd679f598` |
| `scp_v2_portable_win11_x86_64.zip` *(Release [`v12.4.0`](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v12.4.0) — Latest)* | `08f8d669049442b4997a60ac441cdf2ed96490c977fe3b55b1a821a93e1261b6` |
| `scp_v2_portable_linux_x86_64.zip` *(Release [`v12.4.0`](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v12.4.0) — Latest)* | `9becf9d6724ab2a8b7b8da8e8abdf43b192bdb1bed620a8ff38455c986f388ca` |
| `scp_v2_portable_win11_x86_64.zip` *(Release [`v11.5.3`](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v11.5.3) — Frozen Snapshot)* | `ab9a507d5f63e30ae416ed98a0be24c8857f34cae75c22519e91f9d58a808e5e` |
| `scp_v2_portable_linux_x86_64.zip` *(Release [`v11.5.3`](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v11.5.3) — Frozen Snapshot)* | `1268cc196d24ceb4e1f4ecaecd340d61f0af3b5020522cf25d01e595a4342c79` |

---

## 4. Quickstart 1 — Verify Cryptographic Proofs Offline (`< 2` Seconds)

Requires only Python 3.10+ and `pip install cryptography` (zero API keys, zero network calls):

```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\VERIFY_ALL_PROOFS.ps1
```

```bash
# Linux / macOS
bash ./verify_all_proofs.sh
```

---

## 5. Quickstart 2 — Run Any Unseen Judge Question Bank (`1` Command, Parallel + Checkpointed)

See [**`JUDGE_EVALUATION_GUIDE.md`**](JUDGE_EVALUATION_GUIDE.md) for custom `.jsonl` schemas, multimodal/office attachments, pinned Git `base_commit` tasks, and zero-leak local answer-key scoring.

```powershell
# Windows 11 (x86_64) — Paid OpenRouter Dual-Lineage OR $0.00 Free-Tier (-FreeTierOnly)
$env:OPENROUTER_API_KEY = "sk-or-v1-..."
powershell -ExecutionPolicy Bypass -File .\judge_kit\RUN_JUDGE_EVAL.ps1 `
  -Questions .\judge_kit\sample_judge_questions.jsonl `
  -Concurrency 4 `
  -OutDir .\judge_eval_output
```

```bash
# Linux (x86_64)
export OPENROUTER_API_KEY="sk-or-v1-..."
bash ./judge_kit/run_judge_eval.sh \
  --questions ./judge_kit/sample_judge_questions.jsonl \
  --concurrency 4 \
  --out-dir ./judge_eval_output
```

---

## 6. Hướng Dẫn Nhanh & Tóm Tắt Tiếng Việt

1. **Kết quả chấm mù chính thức trên bảng xếp hạng thế giới HuggingFace GAIA (`test` — `301` câu):**
   - Đạt **Hạng `2.283 / 4.261` (`Top 53,58%`)**, vượt qua `1.978` bài nộp quốc tế với **chi phí API trả phí `= $0.00`** (`27 / 301 = 8,97%` đúng tuyệt đối: Level 1 `16,13%`, Level 2 `6,29%`, Level 3 `4,08%`; chủ động từ chối trung thực `161` câu khi thiếu bằng chứng vật lý thay vì đoán mò).
   - Trên bộ kiểm định chống ảo giác tài liệu **FACTS Grounding (`860` câu)** đạt **`710 / 860 = 82,56%`** giao trả sạch kèm chữ ký `vr2.`, và chặn **`361 / 361 = 100%`** đòn tấn công tiêm lệnh.
2. **Kiểm chứng mật mã ngoại tuyến (`< 2` giây):** Chạy `.\VERIFY_ALL_PROOFS.ps1` (Windows) hoặc `bash ./verify_all_proofs.sh` (Linux/macOS) để xác thực độc lập chữ ký Ed25519, cây băm Merkle 256-bit và toàn bộ `128` biên lai phần cứng logic `vr2.`.
3. **Giám khảo chấm thêm đề mới (`360+` câu bất kỳ):** Xem [`JUDGE_EVALUATION_GUIDE.md`](JUDGE_EVALUATION_GUIDE.md) — công cụ `judge_kit/` v2 tự tải bản Portable `v12.4.0` không chứa secret, khởi chạy lõi C++20 + `Key-C`, chấm song song `-Concurrency 4` có lưu vết `judge_checkpoint.jsonl`, cào web 7 tầng không cần Docker + tự tính toán `PAL_COMPUTE`, đọc OCR ảnh / Whisper âm thanh / gắn cây Git `base_commit` và đối chiếu đáp án cục bộ không rò rỉ.
