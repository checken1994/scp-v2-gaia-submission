# SCP-V2 Epistemic Kernel — Official GAIA Benchmark Submission & Reproducible Judge Kit (`v12.4.0`)

**Organisation:** Vietnam-Lab  
**Latest Judge Runtime (`v12.4.0`):** `SCP-V2 Epistemic Kernel` (`git_sha = 580ab5377bfdbdc57b8be3d5fbe06e2c1f5800b8`, 4-Slot Code `SHA-256 = 3e389f4487e1b72ada686a872748b179a8d3595b9e43c5e7440059112d2aa082`)  
**Historical GAIA Leaderboard Proof Snapshot (`v11.5.3`):** `git_sha = 2c297f8fb053845d0326559f6419e1025b3c7506`  
**Architecture:** Deterministic C++20 Formal Verification Core (`Z3` + `Q128` + `SymPy` + `Pint` + `EAVQU` + `Key-C` Out-of-Process Ed25519 Verifier Daemon + 256-bit Append-Only `WORM` Ledger) coupled with Dual-Lineage Orthogonal LLM Verification, 7-Tier Human-Like Web Cascade (Dockerless Playwright + MediaWiki History + Wayback + Online PDF/XLSX + `Ctrl+F` Windowing + Post-Scrape `PAL_COMPUTE`), Local Multimodal OCR/Whisper ASR, and Pinned Git `base_commit` AST Graph Mounter (`FA-24` / `FA-25`).

This public repository contains:
1. **Official GAIA Leaderboard Submissions (`submissions/`):**
   - [`submissions/gaia_test_official_submission.jsonl`](submissions/gaia_test_official_submission.jsonl) — **Official `test` split (`301/301` blind items + `71` attachments)** evaluated live at `$0.00` Free-Tier Multi-Lineage (`140/301 = 46.51%` epistemically delivered, `107/301 = 35.55%` non-empty scalar answers, `100/100` `vr2.` Ed25519 + 64-hex Merkle verified, `0` single-lineage violations).
   - [`submissions/gaia_validation_official_submission.jsonl`](submissions/gaia_validation_official_submission.jsonl) — **Official `validation` split (`165/165` blind items + `38` attachments)** evaluated live on isolated Paid OpenRouter Dual-Lineage (`google/gemini-3.8-flash` + `qwen/qwen3.8-omni-flash`, `42/165 = 25.45%` epistemically delivered, `28/28` `vr2.` Ed25519 + 64-hex Merkle verified, total API spend `$2.208860 USD`).
2. **Self-Verifying Cryptographic Proof Bundles (`proofs/` + `verify_scp_proof.py`):**
   - Offline third-party verifier ([`verify_scp_proof.py`](verify_scp_proof.py)) requiring **zero SCP modules** (only Python 3.10+ stdlib + `cryptography`) to audit every SHA-256 digest, `GENESIS`-to-Root Merkle hash chain, Ed25519 manifest signature, and `Key-C` `vr2.` hardware-isolated receipt in `< 2` seconds.
3. **1-Command Parallel Judge Custom Question Kit (`judge_kit/` v2 + GitHub Release `v12.4.0` Portable Runtimes):**
   - Allows benchmark judges and independent auditors to run **any new unseen `.jsonl` (`360+` items) or inline questions** (with bounded `--concurrency 4` parallel workers, crash-safe `judge_checkpoint.jsonl` resume, PDF/Excel/Word/PowerPoint/Archive/Image/Audio attachments, Pinned Git `repo` + `base_commit` mounting, 7-Tier Dockerless Web Cascade + `PAL_COMPUTE`, and optional zero-leak local private answer-key scoring) on a blank Windows 11 or Linux `x86_64` machine.
   - Zero-Secret Portable Runtime Bundles attached to [**GitHub Release `v12.4.0`**](https://github.com/checken1994/scp-v2-gaia-submission/releases/tag/v12.4.0):
     - `scp_v2_portable_win11_x86_64.zip` (`SHA-256: 08f8d669049442b4997a60ac441cdf2ed96490c977fe3b55b1a821a93e1261b6`)
     - `scp_v2_portable_linux_x86_64.zip` (`SHA-256: 9becf9d6724ab2a8b7b8da8e8abdf43b192bdb1bed620a8ff38455c986f388ca`)

---

## Summary of Official Live Benchmark Runs

| Split | Items | Inference Mode & Families | Epistemically Delivered | `B12` Verified (`vr2.` Receipts) | Scalar `model_answer` | External API Spend | Merkle Root (`SHA-256`) |
|---|---:|---|---:|---:|---:|---:|---|
| **`gaia_test`** *(Official Leaderboard)* | `301/301` (`71` files) | `$0.00` Free-Tier Multi-Lineage (`nvidia`, `google`, `poolside`, `minimax`, `qwen`) + CDP `:9222` + PAL | **`140 / 301` (`46.51%`)** | **`100 / 100` verified** | **`107 / 301` (`35.55%`)** | **`$0.000000`** | `40f62a08dd2040d82090424d2cbe094230d32d0c431d8908ae309ed1c8c7796f` |
| **`gaia_validation`** | `165/165` (`38` files) | Paid OpenRouter Dual-Lineage (`google/gemini-3.8-flash` + `qwen/qwen3.8-omni-flash`) + CDP `:9222` + PAL | **`42 / 165` (`25.45%`)** | **`28 / 28` verified** | **`34 / 165` (`20.61%`)** | **`$2.208860`** | `ce7650170d53b459017f2a3b40cc9c46995402db59e667e1d42cb611bcab9f17` |

### Pinned Cryptographic Public Keys & Binary Digests

- **Pinned Bundle Ed25519 Public Key (`--expected-bundle-pubkey`):**
  `4e5a2ff53f2387f026054b53e48313d4b3cda781e9619b588d68742e24b23537`
- **Pinned Key-C Daemon Ed25519 Public Key (`--expected-keyc-pubkey`):**
  `d0da7a418453d6f2f8146abda789615cdd9d509717c8852b050eab1b130b21af`
- **Latest Runtime Commit (`v12.4.0` `git_sha`):** `580ab5377bfdbdc57b8be3d5fbe06e2c1f5800b8`
- **Historical GAIA Leaderboard Run Commit (`v11.5.3` `git_sha`):** `2c297f8fb053845d0326559f6419e1025b3c7506`
- **C++20 Core (`scp_native.dll` SHA-256):** `9ca9298b51d64e3fb7dfb40cec50d7aa7dd7c7e68dbd8f18311db0980b5269d3`
- **Key-C Verifier Daemon (`scp_keyc_verifier_daemon.exe` SHA-256):** `1ed0a85bad76fb11ccbdd83e41fc4c85ef7b76c19b10f056540a7cbb7c2a1929`

### File SHA-256 Checksums

| Artifact | SHA-256 |
|---|---|
| `submissions/gaia_test_official_submission.jsonl` | `1b21a2cd7896102813f252344c559ac1d265eb2112831c48ff812a6531cf2ac6` |
| `proofs/scp_proof_bundle_gaia_test.zip` | `d7cc07dd9aaba0e0bee5202a28a48473daa443f02eb54353d4c486459f7ef358` |
| `submissions/gaia_validation_official_submission.jsonl` | `8be497d2ddab9993a7c2dbbaa4ebe109a37837f8755a3735a06de71c98b48b72` |
| `proofs/scp_proof_bundle_gaia_validation.zip` | `0bf9478111a80294f7263afdbdea0f28fc74c9cbafb66a9866ec0f3bd679f598` |
| `scp_v2_portable_win11_x86_64.zip` *(Release `v12.4.0` — Latest)* | `08f8d669049442b4997a60ac441cdf2ed96490c977fe3b55b1a821a93e1261b6` |
| `scp_v2_portable_linux_x86_64.zip` *(Release `v12.4.0` — Latest)* | `9becf9d6724ab2a8b7b8da8e8abdf43b192bdb1bed620a8ff38455c986f388ca` |
| `scp_v2_portable_win11_x86_64.zip` *(Release `v11.5.3` — Historical)* | `ab9a507d5f63e30ae416ed98a0be24c8857f34cae75c22519e91f9d58a808e5e` |
| `scp_v2_portable_linux_x86_64.zip` *(Release `v11.5.3` — Historical)* | `1268cc196d24ceb4e1f4ecaecd340d61f0af3b5020522cf25d01e595a4342c79` |

---

## Quickstart 1: Verify Cryptographic Proofs Offline (`< 2` Seconds)

Requires Python 3.10+ and `pip install cryptography`. Zero API keys or network calls needed:

```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\VERIFY_ALL_PROOFS.ps1
```

```bash
# Linux / macOS
bash ./verify_all_proofs.sh
```

Or run `verify_scp_proof.py` directly on either bundle:
```bash
python verify_scp_proof.py proofs/scp_proof_bundle_gaia_test.zip \
  --expected-bundle-pubkey 4e5a2ff53f2387f026054b53e48313d4b3cda781e9619b588d68742e24b23537 \
  --expected-keyc-pubkey d0da7a418453d6f2f8146abda789615cdd9d509717c8852b050eab1b130b21af
```

---

## Quickstart 2: How Judges Can Run Additional Unseen Questions (`1` Command)

See [**`JUDGE_EVALUATION_GUIDE.md`**](JUDGE_EVALUATION_GUIDE.md) for full details (custom `.jsonl` schema, `.pdf`/`.xlsx`/image/audio attachments, and local private answer-key scoring).

### Windows 11 (`x86_64`)
```powershell
$env:OPENROUTER_API_KEY = "sk-or-v1-..."   # Or set GROQ_API_KEY + NVIDIA_API_KEY and pass -FreeTierOnly
powershell -ExecutionPolicy Bypass -File .\judge_kit\RUN_JUDGE_EVAL.ps1 `
  -Questions .\judge_kit\sample_judge_questions.jsonl `
  -OutDir .\judge_eval_output
```

### Linux (`x86_64`)
```bash
export OPENROUTER_API_KEY="sk-or-v1-..."   # Or export GROQ_API_KEY + NVIDIA_API_KEY + SCP_LLM_FREE_TIER_ONLY=1
bash ./judge_kit/run_judge_eval.sh \
  --questions ./judge_kit/sample_judge_questions.jsonl \
  --out-dir ./judge_eval_output
```

If `:8080` is not already running, `RUN_JUDGE_EVAL.ps1` / `run_judge_eval.sh` automatically downloads the Zero-Secret Portable Bundle from GitHub Release `v12.4.0`, bootstraps Python 3.12 + C++20 `scp_native` + `Key-C` verifier daemon + SQLite FTS5/CSR warehouse, evaluates your unseen questions in parallel (`--concurrency 4` default, resuming automatically from `judge_checkpoint.jsonl` if interrupted), verifies every `vr2.` Ed25519 receipt, optionally scores against `--ground-truth` locally (opened strictly *after* all HTTP inference completes), and writes:
- `judge_eval_output/judge_official_submission.jsonl` (HuggingFace GAIA JSONL format)
- `judge_eval_output/judge_detailed_epistemic_report.json` (per-item epistemic verdict, `vr2_token`, `evidence_citations`, and exact-match score)

---

## Hướng Dẫn Nhanh Tiếng Việt

1. **Kiểm chứng bằng chứng mật mã ngoại tuyến (`< 2` giây):** Chạy `.\VERIFY_ALL_PROOFS.ps1` (Windows) hoặc `bash ./verify_all_proofs.sh` (Linux/macOS) để xác thực độc lập chữ ký Ed25519, gốc cây nhị phân Merkle 256-bit và toàn bộ `128` biên lai `vr2.` (`100` của `gaia_test` + `28` của `gaia_validation`).
2. **Giám khảo chạy thêm câu hỏi mới bất kỳ:** Xem chi tiết tại [`JUDGE_EVALUATION_GUIDE.md`](JUDGE_EVALUATION_GUIDE.md) — chỉ cần đặt `OPENROUTER_API_KEY` (hoặc khóa miễn phí kèm `-FreeTierOnly`) rồi chạy 1 lệnh `.\judge_kit\RUN_JUDGE_EVAL.ps1 -Questions <bo_cau_hoi_moi.jsonl> -GroundTruth <dap_an_rieng.jsonl>`.
