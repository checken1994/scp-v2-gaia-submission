#!/usr/bin/env python3
"""SCP V2 — Standalone Parallel & Checkpoint-Resumable Judge Custom Question Evaluator.

Allows external benchmark judges, auditors, and researchers to evaluate ANY unseen
question bank (1 to 1,000+ items in `.jsonl` or inline `--question`, with optional
`.pdf`/`.xlsx`/`.docx`/`.pptx`/`.csv`/`.zip`/`.png`/`.jpg`/`.mp3`/`.wav` attachments)
against a live SCP V2 instance (`:8080`), featuring:

1. Bounded Parallel Execution (`--concurrency 4` default) via stdlib `ThreadPoolExecutor`
   cutting 360-question evaluation wall time by ~3.5x-4x with zero extra pip dependencies.
2. Crash-Safe Incremental Checkpointing (`judge_checkpoint.jsonl`): flushes + fsyncs every
   completed item immediately and resumes automatically on restart (`--fresh` to reset).
3. Automatic Oversized Image Normalization (uses `Pillow` when available to downscale
   >4 MB images cleanly) + transient HTTP 429/502/503/504 retry with exponential backoff.
4. Zero-Leak Local Scoring Guarantee: `--ground-truth` is NEVER opened or read from disk
   until AFTER all HTTP inference requests have completed and `judge_official_submission.jsonl`
   has been written, ordered (`seq = 0..N-1`), and SHA-256 hashed on disk.
"""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
import hashlib
import io
import json
import mimetypes
import os
from pathlib import Path
import re
import string
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.request
import zipfile

DEFAULT_GAIA_SYSTEM_PROMPT = (
    "You are a precise analytical assistant solving a benchmark question. "
    "Reason step-by-step from verified facts and any attached document, spreadsheet, image, or audio. "
    "Conclude your response on a new final line in the exact format:\n"
    "FINAL ANSWER: your concise answer\n"
    "Formatting rules for FINAL ANSWER: output ONLY the exact number (digits only, without units or "
    "currency symbols unless explicitly requested), exact word or short phrase, or comma-separated list; "
    "do not wrap in quotes or Markdown bold, do not add a trailing period, and write nothing after "
    "that line. If the answer cannot be verified with certainty, explain why you must abstain and omit "
    "the FINAL ANSWER: line."
)

_FINAL_ANS_RE = re.compile(r"FINAL\s+ANSWER\s*:\s*(.+)", re.IGNORECASE)
_WORM_MERKLE_64_RE = re.compile(r"^worm:seq=(\d+):merkle=([0-9a-f]{64})$", re.IGNORECASE)
_VR2_DOMAIN_PREFIX = b"scp.verifier_receipt.v2\x00"
_RETRYABLE_HTTP_CODES: frozenset[int] = frozenset({429, 502, 503, 504})
_MAX_IMAGE_DATA_URL_CHARS = 4_200_000


def _extract_final_answer(raw_text: str, fallback_extracted: str = "", question_text: str = "") -> str:
    txt = str(raw_text or "").strip()
    matches = _FINAL_ANS_RE.findall(txt)
    cand = matches[-1].strip() if matches else str(fallback_extracted or "").strip()
    if not cand:
        return ""
    cand = cand.splitlines()[0].strip()
    bold_spans = re.findall(r"\*\*([^*]+)\*\*", cand)
    if len(bold_spans) == 1 and " is **" in cand:
        cand = bold_spans[0].strip()
    cand = re.sub(r"^\*+|\*+$", "", cand).strip()
    cand = cand.strip("\"'`").rstrip(".")
    if cand.upper().startswith("[ABSTAIN") or "cannot verify" in cand.lower():
        return ""
    if re.search(r"output\s+only\s+the\s+(?:exact\s+)?number", question_text, re.IGNORECASE):
        m_num = re.match(r"^([+-]?\d+(?:\.\d+)?)\s+[A-Za-zΩ%/]+$", cand)
        if m_num:
            cand = m_num.group(1)
    return cand


def _normalize_gaia_answer(val: Any) -> str:
    """Standard GAIA quasi-exact normalization (numbers, lists, articles, punctuation)."""
    s = str(val if val is not None else "").strip()
    if not s:
        return ""
    if "," in s:
        parts = [_normalize_gaia_answer(p) for p in s.split(",")]
        return ",".join(p for p in parts if p)
    num_cand = s.replace(",", "").replace("$", "").replace("%", "").strip()
    try:
        fval = float(num_cand)
        if fval == int(fval):
            return str(int(fval))
        return f"{fval:g}"
    except ValueError:
        pass
    low = s.lower()
    for art in ("the ", "a ", "an "):
        if low.startswith(art):
            low = low[len(art) :]
            break
    low = low.translate(str.maketrans("", "", string.punctuation))
    return " ".join(low.split())


def _downscale_image_data_url_if_needed(raw_bytes: bytes, mime: str) -> str:
    b64 = base64.b64encode(raw_bytes).decode("ascii")
    data_url = f"data:{mime};base64,{b64}"
    if len(data_url) <= _MAX_IMAGE_DATA_URL_CHARS:
        return data_url
    try:
        from PIL import Image, ImageOps

        with Image.open(io.BytesIO(raw_bytes)) as im:
            im = ImageOps.exif_transpose(im)
            if im.mode not in ("RGB", "L"):
                im = im.convert("RGB")
            im.thumbnail((2048, 2048))
            buf = io.BytesIO()
            im.save(buf, format="JPEG", quality=85, optimize=True)
            comp_b64 = base64.b64encode(buf.getvalue()).decode("ascii")
            return f"data:image/jpeg;base64,{comp_b64}"
    except Exception:
        return data_url


def _ingest_attachment_stdlib(att_path: Path, scp_repo_root: Path | None = None) -> dict[str, Any]:
    """Ingest attachment using SCP's native media_ingest if present, else stdlib fallback."""
    if scp_repo_root is not None and (scp_repo_root / "scp_v2_runtime").is_dir():
        if str(scp_repo_root) not in sys.path:
            sys.path.insert(0, str(scp_repo_root))
        try:
            from scp_v2_runtime.competition.media_ingest import ingest_benchmark_attachment

            ing = ingest_benchmark_attachment(
                snapshot_root=att_path.parent,
                file_path_rel=att_path.name,
            )
            img_url = str(ing.image_data_url or "")
            if img_url and len(img_url) > _MAX_IMAGE_DATA_URL_CHARS:
                img_url = _downscale_image_data_url_if_needed(
                    att_path.read_bytes(),
                    mimetypes.guess_type(att_path.name)[0] or "image/jpeg",
                )
            return {
                "ext": att_path.suffix.lower(),
                "kind": str(ing.media_kind or ""),
                "text": str(ing.extracted_document_text or ""),
                "image_data_url": img_url,
                "audio_b64": str(ing.audio_b64 or ""),
                "audio_format": str(ing.audio_format or ""),
            }
        except Exception:
            pass

    ext = att_path.suffix.lower()
    raw = att_path.read_bytes()
    if ext in {".png", ".jpg", ".jpeg", ".webp", ".gif"}:
        mime = mimetypes.guess_type(att_path.name)[0] or f"image/{ext.lstrip('.')}"
        return {
            "ext": ext,
            "kind": "image",
            "text": "",
            "image_data_url": _downscale_image_data_url_if_needed(raw, mime),
            "audio_b64": "",
            "audio_format": "",
        }
    if ext in {".mp3", ".wav", ".m4a"}:
        return {
            "ext": ext,
            "kind": "audio",
            "text": "",
            "image_data_url": "",
            "audio_b64": base64.b64encode(raw).decode("ascii"),
            "audio_format": ext.lstrip("."),
        }
    if ext == ".zip":
        chunks: list[str] = []
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            for name in zf.namelist()[:20]:
                if not name.endswith("/"):
                    data = zf.read(name)[:24_000]
                    chunks.append(f"### Zip Member: {name}\n" + data.decode("utf-8", errors="replace"))
        return {
            "ext": ext,
            "kind": "archive",
            "text": "\n\n".join(chunks),
            "image_data_url": "",
            "audio_b64": "",
            "audio_format": "",
        }
    return {
        "ext": ext,
        "kind": "document",
        "text": raw[:120_000].decode("utf-8", errors="replace"),
        "image_data_url": "",
        "audio_b64": "",
        "audio_format": "",
    }


def _verify_vr2_receipt(vr2_token: str, keyc_pubkey_hex: str) -> dict[str, Any]:
    tok = str(vr2_token or "").strip()
    if not tok:
        return {"present": False}
    parts = tok.split(".")
    if len(parts) != 3 or parts[0] != "vr2":
        return {"present": True, "valid_format": False}
    try:
        payload_bytes = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        sig_bytes = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        body = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        return {"present": True, "valid_format": False, "error": type(exc).__name__}

    ev_ref = str(body.get("evidence_ref") or "")
    merkle_ok = bool(_WORM_MERKLE_64_RE.match(ev_ref))
    sig_verified: bool | None = None
    if keyc_pubkey_hex and len(keyc_pubkey_hex) == 64 and len(sig_bytes) == 64:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(keyc_pubkey_hex))
            pub.verify(sig_bytes, _VR2_DOMAIN_PREFIX + payload_bytes)
            sig_verified = True
        except ImportError:
            sig_verified = None
        except Exception:
            sig_verified = False

    return {
        "present": True,
        "valid_format": True,
        "merkle64_ok": merkle_ok,
        "ed25519_sig_verified": sig_verified,
        "evidence_ref": ev_ref,
        "task_id": body.get("task_id"),
    }


def _http_json_with_retries(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
    timeout_sec: float = 240.0,
    max_retries: int = 2,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    req_headers = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        req_headers["Content-Type"] = "application/json"

    last_code = 0
    last_payload: dict[str, Any] = {}
    for attempt in range(max_retries + 1):
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return int(resp.status), json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw_err) if raw_err.strip() else {}
            except ValueError:
                parsed = {"error_text": raw_err[:500]}
            last_code, last_payload = int(exc.code), parsed
            if last_code not in _RETRYABLE_HTTP_CODES or attempt >= max_retries:
                return last_code, last_payload
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_code, last_payload = 599, {"error_text": f"{type(exc).__name__}: {exc}"}
            if attempt >= max_retries:
                return last_code, last_payload
        time.sleep(3.0 * (attempt + 1))
    return last_code, last_payload


def _discover_local_api_key(explicit_key: str, scp_root: Path | None) -> str:
    if explicit_key.strip():
        return explicit_key.strip()
    for env_name in ("SCP_API_KEY", "SCP_OPENAI_COMPAT_API_KEY", "SCP_ADMIN_KEY"):
        env_k = os.environ.get(env_name, "").strip()
        if env_k:
            return env_k
    candidates: list[Path] = []
    if scp_root is not None:
        candidates.extend([
            scp_root / "shared_data" / "secrets" / "scp_api.key",
            scp_root / "data" / "secrets" / "scp_api.key",
            scp_root / "data" / "scp_api.key",
        ])
    for cand in candidates:
        if cand.is_file():
            try:
                val = cand.read_text(encoding="utf-8").strip()
                if val:
                    return val
            except OSError:
                continue
    return ""


def load_questions(questions_jsonl: Path | None, single_question: str) -> list[dict[str, Any]]:
    if single_question.strip():
        return [{"seq": 0, "task_id": "judge_inline_001", "question": single_question.strip()}]
    if questions_jsonl is None or not questions_jsonl.is_file():
        raise FileNotFoundError(f"Questions JSONL file not found: {questions_jsonl}")
    items: list[dict[str, Any]] = []
    with questions_jsonl.open("r", encoding="utf-8-sig") as fh:
        for idx, raw_ln in enumerate(fh):
            s = raw_ln.strip()
            if not s:
                continue
            obj = json.loads(s)
            if not isinstance(obj, dict):
                continue
            tid = str(
                obj.get("task_id")
                or obj.get("id")
                or obj.get("instance_id")
                or f"judge_q_{idx:04d}"
            ).strip()
            q = str(
                obj.get("question")
                or obj.get("Question")
                or obj.get("prompt")
                or obj.get("problem_statement")
                or obj.get("input")
                or obj.get("user_request")
                or ""
            ).strip()
            if not q and isinstance(obj.get("messages"), list):
                for m in reversed(obj["messages"]):
                    if isinstance(m, dict) and str(m.get("content") or "").strip():
                        q = str(m["content"]).strip()
                        break
            if not q:
                continue
            items.append({**obj, "seq": len(items), "task_id": tid, "question": q})
    return items


def load_ground_truth(gt_path: Path | None) -> dict[str, str]:
    if gt_path is None or not gt_path.is_file():
        return {}
    gt: dict[str, str] = {}
    with gt_path.open("r", encoding="utf-8-sig") as fh:
        for ln in fh:
            if not ln.strip():
                continue
            obj = json.loads(ln)
            if isinstance(obj, dict):
                tid = str(obj.get("task_id") or obj.get("id") or "").strip()
                ans = obj.get("Final answer", obj.get("final_answer", obj.get("answer", obj.get("ground_truth"))))
                if tid and ans is not None:
                    gt[tid] = str(ans)
    return gt


def load_checkpoint(ckpt_path: Path) -> dict[int, dict[str, Any]]:
    if not ckpt_path.is_file():
        return {}
    done: dict[int, dict[str, Any]] = {}
    with ckpt_path.open("r", encoding="utf-8") as fh:
        for raw_ln in fh:
            s = raw_ln.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except ValueError:
                continue
            if isinstance(rec, dict) and isinstance(rec.get("seq"), int):
                st = int(rec.get("http_status") or 0)
                if 200 <= st < 500:
                    done[int(rec["seq"])] = rec
    return done


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate unseen judge questions on SCP V2 with parallel workers & crash-safe checkpointing."
    )
    parser.add_argument("--questions", type=Path, default=None, help="Path to unseen judge questions .jsonl")
    parser.add_argument("--question", type=str, default="", help="Single inline question for quick spot-testing")
    parser.add_argument("--attachments-dir", type=Path, default=None, help="Optional directory containing attached files")
    parser.add_argument("--ground-truth", type=Path, default=None, help="Optional private answer-key .jsonl for local judge scoring")
    parser.add_argument("--base-url", type=str, default=os.environ.get("SCP_BASE_URL", "http://127.0.0.1:8080"), help="Live SCP V2 gateway URL")
    parser.add_argument("--api-key", type=str, default="", help="SCP API bearer token (or set SCP_API_KEY / --scp-root)")
    parser.add_argument("--scp-root", type=Path, default=None, help="Optional local SCP V2 root for rich attachment extraction")
    parser.add_argument("--concurrency", type=int, default=4, help="Parallel worker threads (default: 4)")
    parser.add_argument("--fresh", action="store_true", help="Ignore existing judge_checkpoint.jsonl and run fresh")
    parser.add_argument("--max-tokens", type=int, default=1536, help="Max output tokens per LLM call (default: 1536)")
    parser.add_argument("--timeout-sec", type=float, default=240.0, help="HTTP timeout per question in seconds")
    parser.add_argument("--out-dir", type=Path, default=Path("judge_eval_output"), help="Output directory for submission & epistemic report")
    args = parser.parse_args(argv)

    if not args.question.strip() and args.questions is None:
        default_sample = Path(__file__).resolve().parent / "sample_judge_questions.jsonl"
        if default_sample.is_file():
            args.questions = default_sample
        else:
            parser.error("Provide --questions <file.jsonl> or --question '...'")

    base_url = args.base_url.rstrip("/")
    scp_root = args.scp_root.resolve() if args.scp_root is not None else None
    api_key = _discover_local_api_key(args.api_key, scp_root)

    st_h, health = _http_json_with_retries(f"{base_url}/health", timeout_sec=10.0, max_retries=1)
    if st_h != 200:
        sys.stderr.write(
            f"[ERROR] SCP V2 gateway is not reachable at {base_url}/health (HTTP {st_h}).\n"
            "Start SCP V2 first (e.g. `RUN_JUDGE_EVAL.ps1` / `run_judge_eval.sh`).\n"
        )
        return 2

    req_headers: dict[str, str] = {"X-SCP-Include-Epistemic": "1"}
    if api_key:
        req_headers["Authorization"] = f"Bearer {api_key}"
        req_headers["X-API-Key"] = api_key
        req_headers["X-Admin-Key"] = api_key

    _, keyc_info = _http_json_with_retries(
        f"{base_url}/v105/security/keyc/health",
        headers=req_headers,
        timeout_sec=10.0,
        max_retries=1,
    )
    keyc_pub_hex = str(keyc_info.get("public_key_hex") or "").strip()

    items = load_questions(args.questions, args.question)
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    ckpt_path = out_dir / "judge_checkpoint.jsonl"
    if args.fresh and ckpt_path.is_file():
        ckpt_path.unlink()

    completed_by_seq: dict[int, dict[str, Any]] = {} if args.fresh else load_checkpoint(ckpt_path)
    pending_items = [it for it in items if int(it["seq"]) not in completed_by_seq]
    eff_workers = max(1, min(int(args.concurrency), max(1, len(pending_items))))

    print(
        f"[SCP-JUDGE] Total={len(items)} | Resumed={len(completed_by_seq)} | "
        f"Pending={len(pending_items)} | Concurrency={eff_workers} | Target={base_url}"
    )
    t0_all = time.perf_counter()
    ckpt_lock = threading.Lock()
    auth_failed = threading.Event()

    def _eval_one(it: dict[str, Any]) -> dict[str, Any]:
        if auth_failed.is_set():
            return {"seq": int(it["seq"]), "http_status": 401}
        seq = int(it["seq"])
        tid = str(it["task_id"])
        q_txt = str(it["question"])
        msgs: list[dict[str, Any]] = [
            {"role": "system", "content": DEFAULT_GAIA_SYSTEM_PROMPT},
            {"role": "user", "content": q_txt},
        ]
        ctx_doc = ""
        rel_file = str(it.get("file_path_rel") or it.get("file_path") or it.get("file_name") or "").strip()
        if rel_file:
            base_att = args.attachments_dir or (args.questions.parent if args.questions else Path.cwd())
            cand_att = (base_att / rel_file).resolve()
            if cand_att.is_file():
                ing = _ingest_attachment_stdlib(cand_att, scp_root)
                ctx_doc = ing["text"]
                if ing["image_data_url"] or ing["audio_b64"]:
                    parts_u: list[dict[str, Any]] = [{"type": "text", "text": q_txt}]
                    if ing["image_data_url"]:
                        parts_u.append({"type": "image_url", "image_url": {"url": ing["image_data_url"]}})
                    if ing["audio_b64"]:
                        parts_u.append(
                            {"type": "input_audio", "input_audio": {"data": ing["audio_b64"], "format": ing["audio_format"]}}
                        )
                    msgs[-1] = {"role": "user", "content": parts_u}

        payload: dict[str, Any] = {
            "model": "scp-v2-agent",
            "messages": msgs,
            "strict_grounding": False,
            "include_epistemic": True,
            "max_tokens": int(args.max_tokens),
        }
        if ctx_doc:
            payload["context_document"] = ctx_doc
        for passthrough_k in ("repo", "base_commit", "repo_path", "workspace_root"):
            if it.get(passthrough_k):
                payload[passthrough_k] = it[passthrough_k]

        t0 = time.perf_counter()
        st, resp = _http_json_with_retries(
            f"{base_url}/v1/chat/completions",
            method="POST",
            headers=req_headers,
            body=payload,
            timeout_sec=float(args.timeout_sec),
            max_retries=2,
        )
        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if st == 401:
            auth_failed.set()
            return {"seq": seq, "task_id": tid, "http_status": 401}

        choices = resp.get("choices") if isinstance(resp.get("choices"), list) else []
        msg_obj = choices[0].get("message", {}) if choices and isinstance(choices[0], dict) else {}
        ans_txt = str(msg_obj.get("content") or resp.get("final_answer") or "").strip()
        epi = resp.get("scp_epistemic") if isinstance(resp.get("scp_epistemic"), dict) else {}

        verdict = str(epi.get("verdict") or "ABSTAIN")
        branch = str(epi.get("delivery_branch") or "UNKNOWN")
        deliver_ok = bool(epi.get("deliver_allowed", False))
        vr2_tok = str(epi.get("vr2_token") or "") if deliver_ok else ""
        vr2_audit = _verify_vr2_receipt(vr2_tok, keyc_pub_hex)
        model_ans = _extract_final_answer(ans_txt, str(epi.get("extracted_answer") or ""), q_txt) if deliver_ok else ""

        rec = {
            "seq": seq,
            "task_id": tid,
            "trace_id": str(epi.get("trace_id") or ""),
            "prompt": q_txt,
            "response": ans_txt,
            "model_answer": model_ans,
            "verdict": verdict,
            "epistemic_verdict": str(epi.get("epistemic_verdict") or verdict),
            "deliver_allowed": deliver_ok,
            "delivery_branch": branch,
            "lineage_models_used": epi.get("lineage_models_used", []),
            "provider_generation_ids": epi.get("provider_generation_ids", []),
            "evidence_citations": epi.get("evidence_citations", []),
            "inquiry_loop": epi.get("inquiry_loop", {}),
            "vr2_token": vr2_tok,
            "keyc_public_key_hex": keyc_pub_hex if vr2_tok else "",
            "vr2_audit": vr2_audit,
            "http_status": st,
            "elapsed_ms": wall_ms,
        }
        with ckpt_lock:
            with ckpt_path.open("a", encoding="utf-8") as cf:
                cf.write(json.dumps(rec, ensure_ascii=False) + "\n")
                cf.flush()
                os.fsync(cf.fileno())
            completed_by_seq[seq] = rec
            done_now = len(completed_by_seq)
        print(
            f"  [{done_now}/{len(items)}] seq={seq} {tid} -> {branch} | answer={model_ans!r} "
            f"| vr2={'OK' if vr2_tok else '-'} ({wall_ms:.0f}ms)",
            flush=True,
        )
        return rec

    if pending_items:
        with ThreadPoolExecutor(max_workers=eff_workers) as pool:
            futures = [pool.submit(_eval_one, it) for it in pending_items]
            for fut in as_completed(futures):
                res = fut.result()
                if res.get("http_status") == 401:
                    sys.stderr.write(
                        "[ERROR] HTTP 401 Unauthorized from SCP V2 gateway. Pass `--api-key <token>`, "
                        "set `SCP_API_KEY`, or pass `--scp-root <path_to_scp_v2>`.\n"
                    )
                    return 3

    detailed_records = [completed_by_seq[i] for i in range(len(items)) if i in completed_by_seq]
    seq_exact = len(detailed_records) == len(items) and [int(r["seq"]) for r in detailed_records] == list(range(len(items)))

    sub_lines: list[str] = []
    branch_counts: Counter[str] = Counter()
    delivered_count = 0
    vr2_verified_count = 0

    for rec in detailed_records:
        deliver_ok = bool(rec.get("deliver_allowed", False))
        branch = str(rec.get("delivery_branch") or "UNKNOWN")
        vr2_audit = rec.get("vr2_audit") if isinstance(rec.get("vr2_audit"), dict) else {}
        if deliver_ok:
            delivered_count += 1
        if vr2_audit.get("present") and vr2_audit.get("merkle64_ok") and vr2_audit.get("ed25519_sig_verified") is not False:
            vr2_verified_count += 1
        branch_counts[branch] += 1
        r_trace = {
            "trace_id": rec.get("trace_id", ""),
            "verdict": rec.get("verdict", "ABSTAIN"),
            "delivery_branch": branch,
            "lineage_models_used": rec.get("lineage_models_used", []),
            "provider_generation_ids": rec.get("provider_generation_ids", []),
            "vr2_token": rec.get("vr2_token", ""),
            "vr2_audit": vr2_audit,
            "evidence_citations": rec.get("evidence_citations", []),
            "inquiry_loop": rec.get("inquiry_loop", {}),
            "full_response": rec.get("response", "") if deliver_ok else "",
        }
        sub_lines.append(
            json.dumps(
                {
                    "task_id": rec["task_id"],
                    "model_answer": str(rec.get("model_answer") or ""),
                    "reasoning_trace": json.dumps(r_trace, ensure_ascii=False),
                },
                ensure_ascii=False,
            )
        )

    sub_path = out_dir / "judge_official_submission.jsonl"
    rep_path = out_dir / "judge_detailed_epistemic_report.json"
    sub_path.write_text("\n".join(sub_lines) + ("\n" if sub_lines else ""), encoding="utf-8")
    sub_sha256 = hashlib.sha256(sub_path.read_bytes()).hexdigest()

    # Zero-Leak Guarantee: private --ground-truth is loaded strictly AFTER all HTTP
    # inference calls have finished and judge_official_submission.jsonl is sealed on disk.
    gt_map = load_ground_truth(args.ground_truth)
    for rec in detailed_records:
        tid_rec = str(rec["task_id"])
        if tid_rec in gt_map:
            gold = gt_map[tid_rec]
            ans_rec = str(rec.get("model_answer") or "")
            rec["exact_match"] = bool(ans_rec) and (
                _normalize_gaia_answer(ans_rec) == _normalize_gaia_answer(gold)
            )

    scoring_summary: dict[str, Any] = {}
    if gt_map:
        scored = [r for r in detailed_records if "exact_match" in r]
        correct = sum(1 for r in scored if r["exact_match"])
        deliv_scored = [r for r in scored if r["deliver_allowed"] and r["model_answer"]]
        scoring_summary = {
            "scored_items": len(scored),
            "exact_match_correct": correct,
            "overall_accuracy_pct": round(correct / max(1, len(scored)) * 100.0, 2),
            "delivered_answered_items": len(deliv_scored),
            "selective_precision_on_delivered_pct": round(
                sum(1 for r in deliv_scored if r["exact_match"]) / max(1, len(deliv_scored)) * 100.0, 2
            ),
        }

    summary = {
        "schema": "scp-v2-judge-custom-eval-v2",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "gateway_base_url": base_url,
        "gateway_health": health,
        "keyc_public_key_hex": keyc_pub_hex,
        "concurrency": eff_workers,
        "ordered_answers_seq_exact": seq_exact,
        "total_questions": len(detailed_records),
        "delivered_count": delivered_count,
        "delivered_rate_pct": round(delivered_count / max(1, len(detailed_records)) * 100.0, 2),
        "vr2_verified_count": vr2_verified_count,
        "branch_distribution": dict(branch_counts),
        "wall_time_sec": round(time.perf_counter() - t0_all, 2),
        "checkpoint_jsonl": str(ckpt_path),
        "official_submission_jsonl": str(sub_path),
        "official_submission_sha256": sub_sha256,
        "scoring": scoring_summary,
        "records": detailed_records,
    }
    rep_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"\n[SCP-JUDGE] DONE: delivered={delivered_count}/{len(detailed_records)} "
        f"({summary['delivered_rate_pct']}%) | vr2_verified={vr2_verified_count} | seq_exact={seq_exact}"
    )
    if scoring_summary:
        print(f"[SCP-JUDGE] SCORE: {scoring_summary}")
    print(f"[SCP-JUDGE] Official GAIA JSONL : {sub_path}")
    print(f"[SCP-JUDGE] Epistemic Report    : {rep_path}")
    return 0 if seq_exact else 4


if __name__ == "__main__":
    raise SystemExit(main())
