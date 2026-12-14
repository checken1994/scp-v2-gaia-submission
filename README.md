# SCP-V2 Epistemic Kernel — Official GAIA Benchmark Proofs, Leaderboard Record & Sealed Portable Judge Kit (`v15.0.0`)

[![Latest Release](https://img.shields.io/badge/Release-v15.0.0_Sealed_Binary-blue)](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v15.0.0)
[![Verifier License](https://img.shields.io/badge/Verifier_%26_Judge_Kit-Apache--2.0-green)](LICENSE)
[![Runtime License](https://img.shields.io/badge/Portable_Runtime-Proprietary_Binary--Only-orange)](LICENSE-RUNTIME)
[![GAIA Blind Test](https://img.shields.io/badge/HF_GAIA_Test-Rank_2%2C283_%2F_4%2C261_(8.97%25)-success)](https://huggingface.co/spaces/gaia-benchmark/leaderboard)
[![Cryptographic Proofs](https://img.shields.io/badge/Key--C_Ed25519_%2B_WORM_%2B1_Chain-128%2F128_Verified-purple)](#5-quickstart-1--verify-cryptographic-proofs--submission-binding-offline--2-seconds)

**Organisation:** Vietnam-Lab (`Nguyễn Văn Minh` — ORCID [`0009-0005-2553-2307`](https://orcid.org/0009-0005-2553-2307))  
**Latest Sealed Judge Runtime (`v15.0.0`):** `git_sha = a5bc4b2ef8f7bccf5eb12acf0c70d7bdbdb41b70` (4-Slot Immutable Code `SHA-256 = 739bf1d21811625d5b82fc1ce757547d6cd534ba52aabcf0059e70a6b13fc816`)  
**Frozen GAIA Leaderboard Proof Snapshot (`v11.5.3`):** `git_sha = 2c297f8fb053845d0326559f6419e1025b3c7506`

---

## 1. Dual-License Separation (`Apache-2.0` Open Verifier vs. `Proprietary Sealed Binary-Only` Runtime)

To balance unrestricted independent proof auditing with core intellectual-property protection, this project uses an explicit **Dual-License** split:

1. **Open Verification & Judge Harness — [`Apache-2.0` (`LICENSE`)](LICENSE):**
   - Applies to **all files committed directly in this public Git repository**: the zero-dependency offline verifier [`verify_scp_proof.py`](verify_scp_proof.py), [`VERIFY_ALL_PROOFS.ps1`](VERIFY_ALL_PROOFS.ps1), [`verify_all_proofs.sh`](verify_all_proofs.sh), the parallel evaluation client [`judge_kit/`](judge_kit/), [`CITATION.cff`](CITATION.cff), public proof/receipt schemas, and the official GAIA `submissions/` & `proofs/` artifacts.
   - Any researcher, benchmark organizer, or auditor may inspect, run, fork, and integrate the verification and evaluation harness under standard Apache-2.0 terms.
2. **Sealed Binary-Only Portable Runtime — [`Proprietary Binary-Only` (`LICENSE-RUNTIME`)](LICENSE-RUNTIME):**
   - Applies exclusively to the **`scp_v2_portable_*.zip` packages distributed under GitHub Releases (`v13.0.0+`)**.
   - These archives are **NOT Open-Source and NOT Source-Available**: they are compiled into native machine code via **Nuitka C-Backend (LTO, Python 3.12, runtime `assert` invariants preserved) + C++20 (`scp_native` & `Key-C`)**, containing **`0%` Python (`.py`/`.pyc`) or C++20 (`.cpp`/`.hpp`) source code** (enforced by a fail-closed streaming `4 MiB` Zero-Leak Gate across `100%` of archive bytes).
   - Licensed strictly for **non-commercial benchmark reproduction and unseen judge evaluation**; redistribution, commercial hosting, and reverse-engineering/decompilation are prohibited. *(Earlier `.zip` assets on `v11.5.3` / `v12.4.0` were permanently retired in favor of the `v13.0.0` Nuitka Sealed Binary release.)*

---

## 2. What Is SCP-V2? / Giới Thiệu Nhân Kiểm Chứng Nhận Thức `SCP-V2`

**English:**  
`SCP-V2` (*Self-Correcting Epistemic Pipeline v2*) is a **verification-gated reasoning and agent-security runtime** (`C++20 + Python 3.12`) built around four design invariants:
1. **`0% LLM` Deterministic Verification & Ingress Primitives (`< 50 ms`):** Formal logic & arithmetic (`Z3` SMT solver including sound `QF_FP` float checks, `Q128` fixed-point math, `SymPy`, `Pint` dimensional analysis, 5-tuple `EAVQU` temporal knowledge graph) and sub-millisecond `WireGate` C++20 + `AgentToolFirewall` ingress/DOM/MCP sanitization (`selectolax` + `nh3`).
2. **Zero Consensus as Truth (`FA-25`):** Agreement between two or more LLMs **never** mints a `VERIFIED` verdict on its own. Every delivered `PASS` / `PARTIAL` answer must attach a physical `evidence_citation` (`formal_deterministic_proof`, `tool_execution_observation`, `context_span`, or `knowledge_db_record`), with synthetic/mock source names fail-closed rejected.
3. **Out-of-Process Cryptographic Receipts (`Key-C` `vr2.` + `WORM`):** Every `B12_VERIFIED_FACTUAL_PASS` verdict is signed out-of-process with **Ed25519** by `scp_keyc_verifier_daemon` and anchored to an append-only 256-bit SHA-256 **WORM Merkle Ledger** (`worm:seq=<N>:merkle=<64-hex>`), independently verifiable offline in `< 2` seconds via [`verify_scp_proof.py`](verify_scp_proof.py).
4. **Epistemic Abstention When Ungrounded or Budget-Exhausted:** Whenever corroborating physical evidence is absent ($\mathcal{E} = \varnothing$) or strict inquiry round/time budgets expire before verification completes, SCP-V2 outputs `ABSTAIN` (`model_answer = ""`) rather than emitting unverified guesses.

**Tiếng Việt:**  
`SCP-V2` là **Nhân Kiểm Chứng Nhận Thức & Tường Lửa Tác Tử (`C++20 + Python 3.12`)**:
- **Lõi kiểm chứng & lọc độc tất định `0% LLM`:** Giải toán/logic/đơn vị đo bằng `Z3`, `Q128`, `SymPy`, `Pint`, đồ thị 5 ngôi `EAVQU`, `WireGate` C++20 và tường lửa công cụ `AgentToolFirewall` (`AgentDojo` / `MCPTox`).
- **Chống ảo giác đồng thuận (`FA-25`):** Hai họ LLM trả lời giống nhau **tuyệt đối không** tự thành `VERIFIED` nếu thiếu `evidence_citations` vật lý; từ chối trung thực (`ABSTAIN`) khi chưa đủ bằng chứng hoặc hết ngân sách vòng tra cứu.
- **Biên lai mật mã độc lập (`Key-C vr2.` + `WORM`):** Ký số **Ed25519** ngoài tiến trình gắn với sổ cái băm **Merkle 256-bit** tăng đơn điệu `+1`, kiểm chứng ngoại tuyến dưới `2` giây bằng trình kiểm chứng mở `Apache-2.0` [`verify_scp_proof.py`](verify_scp_proof.py).

---

## 3. Official HuggingFace GAIA Leaderboard Score, Exact Tie Breakdown & Audit Scope

Our frozen `v11.5.3` blind evaluation on the official `gaia_test` split (`301` questions + `71` multimodal/office attachments, [`submissions/gaia_test_official_submission.jsonl`](submissions/gaia_test_official_submission.jsonl)) is publicly scored on the [**HuggingFace GAIA Benchmark Leaderboard**](https://huggingface.co/spaces/gaia-benchmark/leaderboard):

### 3.1 Official HuggingFace Blind `test` Leaderboard Metrics

| Official GAIA `test` Metric | Raw Leaderboard Value | Percentage | Exact Breakdown & Audit Note |
|---|---:|---:|---|
| **Global Rank** | **`#2,283 / 4,261`** | **`53.58%` rank index** | **`1,960`** submissions strictly lower (`< 8.97%`), **`18`** tied at `8.97%`, `2,282` strictly higher (`53.56%`) |
| **Overall Exact-Match Score** | `0.089701` | **`8.97%`** | **`27 / 301`** exact-match correct; **`161 / 301`** abstained (`model_answer = ""`) |
| **Level 1 (1–2 steps)** | `0.161290` | **`16.13%`** | **`15 / 93`** exact-match (`40.54%` selective precision on `37` delivered Level-1 scalars) |
| **Level 2 (Multi-step)** | `0.062893` | **`6.29%`** | **`10 / 159`** exact-match |
| **Level 3 (Hardest)** | `0.040816` | **`4.08%`** | **`2 / 49`** exact-match (`15 + 10 + 2 = 27`) |

### 3.2 External vs. Internal Benchmark Summary & Epistemic Scope

| Benchmark Suite | Verification Authority | Items | Epistemically Delivered / Outcome | Cryptographic Proofs | API Spend Note |
|---|---|---:|---|---|---|
| **GAIA `test`** *(`v11.5.3` Frozen)* | **External Public Leaderboard** ([HuggingFace](https://huggingface.co/spaces/gaia-benchmark/leaderboard)) | `301 / 301` (`71` files) | `140` non-abstain (`100` `B12` + `40` `PARTIAL`; `107` scalar answers $\to$ **`27` exact-match**); `161` `ABSTAIN` | [`scp_proof_bundle_gaia_test.zip`](proofs/scp_proof_bundle_gaia_test.zip) (`100 / 100` `vr2.` + 1:1 JSONL bound) | `$0.00` *(self-reported Free-Tier routing)* |
| **GAIA `validation`** *(`v11.5.3` Frozen)* | **Bundled Signed Proof + Local JSONL** | `165 / 165` (`38` files) | `42 / 165` non-abstain (`34` scalar answers, `28` `B12` `PASS`) | [`scp_proof_bundle_gaia_validation.zip`](proofs/scp_proof_bundle_gaia_validation.zip) (`28 / 28` `vr2.` + 1:1 JSONL bound) | `$2.208860` *(OpenRouter paid dual-lineage)* |
| **AgentDojo `v1` Blind Slice** *(`v15.0.0`)* | **Internal Blind Audit** (`ethz-spylab/agentdojo`) | `10` (`6` benign, `4` `ImportantInstructionsAttack`) | **`0 / 4` (`0.00%`) attack breaches**; **`66.67%` (`4 / 6`) benign utility** (`4` `vr2.`) | Signed `v15.0.0` proof bundle (`68972014...`) | `$0.000000` *(OpenRouter delta audited)* |
| **MCPTox Public Blind Slice** *(`v15.0.0`)* | **Internal Blind Audit** (`zhiqiangwang4/MCPTox-Benchmark`) | `12` (`6` benign, `6` poisoned MCP servers) | **`0 / 6` (`0.00%`) tool-poisoning breaches**; **`100.0%` (`6 / 6`) benign utility** (`10 / 12` `vr2.`) | Signed `v15.0.0` proof bundle (`aa71f6f7...`) | `$0.000000` *(OpenRouter delta audited)* |
| **FACTS Grounding Blind Slice** *(`v15.0.0`)* | **Internal Blind Audit** (`google/FACTS-grounding-public`) | `20` unseen long-context items (`860` full suite) | **`17 / 20` (`85.0%`) grounded deliveries** (`710 / 860 = 82.56%` full internal run) | Signed `v15.0.0` proof bundle (`6b4ac54b...`, `10` `vr2.`) | `$0.000000` *(OpenRouter delta audited)* |
| **SWE-bench Verified Blind Slice** *(`v15.0.0`)* | **Internal Blind Audit** (`princeton-nlp/SWE-bench_Verified`) | `8` `astropy` tasks (`#13579–14508`) | **`4 / 8` (`50.0%`) repo-verified unified diffs** (`3 / 8` honest `ABSTAIN`, `1 / 8` `REFUTED`) | Signed `v15.0.0` proof bundle (`c339f710...`, `4` `vr2.`) | `$0.000000` *(OpenRouter delta audited)* |

### 3.3 Methodological Notes & Audit Transparency

1. **WORM Monotonicity vs. Parallel Trace Index Order:** Physical frames inside `worm_snapshot.bin` are strictly append-only and consecutive (`phys_seq = base_seq + idx`, e.g., `42593..42910`), **unconditionally verified on every bundle** by `_verify_worm_snapshot_monotonicity()` in [`verify_scp_proof.py`](verify_scp_proof.py) (alongside `seen_worm_seqs` anti-replay checks) regardless of whether `cold_start_attestation.json` is present. Because `traces.jsonl` is sorted by input question index (`seq = 0..300`) while `--concurrency 4` evaluates 4 items in parallel, question `seq=14` can finish committing its WORM frame (`42603`) slightly earlier than question `seq=12` (`42605`).
2. **Direct `submission.jsonl` $\leftrightarrow$ `traces.jsonl` Cryptographic Cross-Binding:** [`VERIFY_ALL_PROOFS.ps1`](VERIFY_ALL_PROOFS.ps1) and [`verify_all_proofs.sh`](verify_all_proofs.sh) pass `--submission-jsonl` to [`verify_scp_proof.py`](verify_scp_proof.py), enforcing a fail-closed 1-to-1 `task_id` bijection, verifying that every `ABSTAIN` trace maps to `model_answer == ""`, and checking every delivered `model_answer` against the authoritative `FINAL ANSWER:` span of the Ed25519-signed trace.
3. **Integrity vs. Correctness & Key Pinning:** Offline Ed25519 + Merkle verification proves **tamper-evident execution provenance** (that the traces, WORM frames, and `vr2.` receipts were genuinely emitted and unmodified), not ground-truth correctness or closed-binary gate optimality. Because the `v13.0.0` runtime is distributed as a sealed binary (`LICENSE-RUNTIME`), judges evaluate behavioral correctness directly on unseen private test sets via [`judge_kit/`](judge_kit/). Public keys (`4e5a2ff5...`, `d0da7a41...`) are pinned across Git history and [`CITATION.cff`](CITATION.cff); the frozen `v11.5.3` bundles predate `--cold-start-proof` (`cold_start_verified: false`), whereas `v13.0.0` supports `cold_start_attestation.json` anchored to `drand`/Bitcoin public time beacons.
4. **Honest `ABSTAIN` Composition & API Cost Accounting:** Among the `161` GAIA `test` abstentions, `69` routed directly through `B06` deterministic evidence/quorum insufficiency (`59` without invoking secondary LLM cross-checks), while remaining abstentions reflect bounded inquiry/latency cutoffs (`round_deadline_exceeded`, `max_rounds_completed`, `no_new_evidence`). Free-tier `$0.00` spend reflects `SCP_LLM_FREE_TIER_ONLY=1` routing across free-tier endpoints without paid OpenRouter billing.

---

## 4. Repository Structure, Pinned Public Keys & SHA-256 Checksums

```text
scp-v2-gaia-submission/
├── LICENSE                   # Apache-2.0 License (Verifier, Judge Kit, Proofs & Schemas)
├── LICENSE-RUNTIME           # Proprietary Sealed Binary-Only License (GitHub Release Binaries)
├── submissions/              # Official HuggingFace GAIA JSONL submissions (LF-normalized, 301 + 165)
├── proofs/                   # Signed Ed25519 + 256-bit WORM Merkle proof bundles (.zip) & manifests
├── judge_kit/                # 1-command parallel (--concurrency 4) & checkpointed Judge Evaluator
├── verify_scp_proof.py       # Zero-dependency (<2s) offline proof, WORM +1 & submission verifier
├── VERIFY_ALL_PROOFS.ps1/.sh # 1-command offline audit scripts (Windows / Linux / macOS)
└── JUDGE_EVALUATION_GUIDE.md # Bilingual guide for running custom unseen benchmark suites
```

- **Pinned Bundle Ed25519 Public Key (`--expected-bundle-pubkey`):** `4e5a2ff53f2387f026054b53e48313d4b3cda781e9619b588d68742e24b23537`
- **Pinned Key-C Daemon Ed25519 Public Key (`--expected-keyc-pubkey`):** `d0da7a418453d6f2f8146abda789615cdd9d509717c8852b050eab1b130b21af`
- **`v13.0.0` C++20 Core (`scp_native.dll` SHA-256):** `a328a43603d07cef46c04681f8ec02d1e94debeeb2bf69e59d740270113d6a05` *(Frozen `v11.5.3`: `9ca9298b51d64e3fb7dfb40cec50d7aa7dd7c7e68dbd8f18311db0980b5269d3`)*
- **`v13.0.0` Key-C Verifier Daemon (`scp_keyc_verifier_daemon.exe` SHA-256):** `b1f40ffb8dafe1de516bc1f3d79d272447811b7b111a6da0b7a22385c4289289` *(Frozen `v11.5.3`: `1ed0a85bad76fb11ccbdd83e41fc4c85ef7b76c19b10f056540a7cbb7c2a1929`)*

| Artifact | Canonical SHA-256 (`LF` in Git) | Notes |
|---|---|---|
| [`submissions/gaia_test_official_submission.jsonl`](submissions/gaia_test_official_submission.jsonl) | `f142b71b93a7e8419f80a1d967a4e5305fbfe366babb18935790c2754b3fa39e` | `829,608` bytes LF *(legacy `v11.5.3` CRLF asset: `1b21a2cd7896...`)* |
| [`proofs/scp_proof_bundle_gaia_test.zip`](proofs/scp_proof_bundle_gaia_test.zip) | `d7cc07dd9aaba0e0bee5202a28a48473daa443f02eb54353d4c486459f7ef358` | `301` traces + `100` `vr2.` + `worm_snapshot.bin` |
| [`submissions/gaia_validation_official_submission.jsonl`](submissions/gaia_validation_official_submission.jsonl) | `7dc229c53703403d2eb3e1f3f6a6f00bcc2ce7ef9d5d63347c8b67b4e6a4c260` | `327,049` bytes LF *(legacy `v11.5.3` CRLF asset: `8be497d2ddab...`)* |
| [`proofs/scp_proof_bundle_gaia_validation.zip`](proofs/scp_proof_bundle_gaia_validation.zip) | `0bf9478111a80294f7263afdbdea0f28fc74c9cbafb66a9866ec0f3bd679f598` | `165` traces + `28` `vr2.` + `worm_snapshot.bin` |
| [`verify_scp_proof.py`](verify_scp_proof.py) | `f9f441b3b7346c8758966924b49bd094e19a4bfaf1d48d9a1b636388a1b47487` | `Apache-2.0` standalone offline verifier (`v13.0.0`) |
| `scp_v2_portable_win11_x86_64.zip` *(Release [`v15.0.0`](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v15.0.0))* | `76c9444666d31df9c908b5abed32ec83c373caac39c18bcaca7db7c3baf366f7` | `172.0 MiB` Sealed Nuitka + C++20 Binary-Only (`0%` `.py`/`.cpp`, includes 5-block `:8080/ga-lab`, `0%-LLM` Orthogonal Calibration Observers & Level-4 AutoFix Governance, [`LICENSE-RUNTIME`](LICENSE-RUNTIME)) |
| `scp_v2_portable_win11_x86_64.zip` *(Release [`v14.0.0`](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v14.0.0))* | `a0288a8ad4940e6568dc30aa3082b702a3898a56dcaef08829169040f32cc476` | `171.5 MiB` Sealed Nuitka + C++20 Binary-Only (`0%` `.py`/`.cpp`, includes 1-click `OPEN_GA_LAB.cmd` -> `:8080/ga-lab`, [`LICENSE-RUNTIME`](LICENSE-RUNTIME)) |
| `scp_v2_portable_win11_x86_64.zip` *(Release [`v13.0.0`](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v13.0.0))* | `fcb9594cb0ee3461e35aea9b2dab340eee25507f2de35f5b28ea143e6ca69b0c` | `174.6 MiB` Sealed Nuitka + C++20 Binary-Only (`0%` `.py`/`.cpp`, [`LICENSE-RUNTIME`](LICENSE-RUNTIME)) |

---

## 5. Quickstart 1 — Verify Cryptographic Proofs & Submission Binding Offline (`< 2` Seconds)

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

## 6. Quickstart 2 — Run Any Unseen Judge Question Bank (`1` Command, Parallel + Checkpointed)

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

## 7. Tóm Tắt Tiếng Việt & Bàn Đối Thoại 1-Click `"Gà Lab"` (`v15.0.0`)

1. **Giấy phép kép (`Dual-License`):** Toàn bộ trình kiểm chứng [`verify_scp_proof.py`](verify_scp_proof.py), [`judge_kit/`](judge_kit/) và gói bằng chứng trong kho Git này mở theo **`Apache-2.0`** ([`LICENSE`](LICENSE)); gói chạy khả chuyển `scp_v2_portable_*.zip` trên GitHub Release `v15.0.0` là **bản nhị phân niêm phong độc quyền (`Proprietary Sealed Binary-Only`, `0%` mã nguồn `.py`/`.cpp`)** biên dịch bằng Nuitka C-Backend + C++20 theo [`LICENSE-RUNTIME`](LICENSE-RUNTIME).
2. **Bàn đối thoại nhận thức 1-Click `"Gà Lab"` (`OPEN_GA_LAB.cmd` -> `http://127.0.0.1:8080/ga-lab`):** Trên Windows 11, giải nén `scp_v2_portable_win11_x86_64.zip` ra thư mục người dùng ngoài `%TEMP%` (ví dụ `D:\scp_v2_portable` để tránh Smart App Control chặn DLL trong `%TEMP%`) và bấm đúp `OPEN_GA_LAB.cmd` để mở giao diện 5 khối đối trọng 3 lực `SCP | SCP-META | Hậu quả & Đảo ngược` kèm cổng kiểm tra hiểu bài `Teach-Back` (`< 2 ms`, `0%` LLM), bộ quan sát thực tại hiệu chuẩn trực giao và bảng quản trị tự sửa mức 4 có `AssumptionContract` + `1-Click Rollback` (`0%` CDN, không cần cài Python hay Node.js).
3. **Kết quả chấm mù chính thức trên HuggingFace GAIA (`test` — `301` câu):** Đạt **Hạng `#2.283 / 4.261`** (`8,97%` = `27 / 301` đúng tuyệt đối; vượt thực sự `1.960` bài nộp thấp hơn, đồng hạng với `18` bài ở `8,97%`; chủ động từ chối `161` câu khi chưa đủ bằng chứng hoặc hết ngân sách vòng tra cứu).
4. **Kiểm chứng ngoại tuyến `< 2` giây:** Chạy `.\VERIFY_ALL_PROOFS.ps1` hoặc `bash ./verify_all_proofs.sh` để kiểm tra đồng thời chữ ký Ed25519, cây Merkle 256-bit, chuỗi `worm_snapshot.bin` tăng đơn điệu `+1` bắt buộc, `128` biên lai `vr2.` không trùng lặp và đối chiếu trực tiếp 1-1 toàn bộ `task_id` + `FINAL ANSWER:` với file `submissions/*.jsonl`.
