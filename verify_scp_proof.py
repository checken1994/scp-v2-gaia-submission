#!/usr/bin/env python3
"""Standalone Zero-Trust Third-Party Verifier for SCP Competition Proof Bundles.

Deliberately imports ZERO modules from ``scp_v2_runtime`` so international benchmark
judges (SWE-bench, GAIA, FACTS Grounding, OSWorld, LiveBench, Tau-bench) can audit any
``scp_proof_bundle.zip`` using only Python 3.10+ stdlib + standard ``cryptography`` Ed25519 primitives.

Verifies fail-closed (exit 0 only if 100% pass, exit 1 on any tampering):
  1. Every file listed in ``manifest.json["file_sha256"]`` exists and matches exact SHA-256.
  2. ``traces.jsonl`` hash chain is unbroken from ``GENESIS`` (0x00 * 32) through ``entry_count``.
  3. Every trace record's canonical payload signature verifies under ``public_key_ed25519_hex``.
  4. Binary Merkle root over ``entry_hash`` values matches ``manifest.json["merkle_root_sha256"]``.
  5. Detached ``manifest_signature_ed25519_hex`` over canonical unsigned manifest JSON is valid.
  6. When ``cold_start_attestation.json`` is present: verifies Ed25519 signature, payload digest
     binding, ``sqlite_total_rows_before_run == 0``, ``csr_index_files_before_run == 0``,
     ``blind_scorer_vault_isolated == True``, ``git_sha``/``native_binary_sha256`` parity, and
     ``worm:seq=1`` Genesis stamp.
  7. When ``cold_start_attestation.json`` is present: verifies every ``vr2.`` receipt in
     ``traces.jsonl`` carries a strictly monotonic ``worm:seq >= 2``.
  8. ``--compare-runs``: verifies cross-run invariance (identical Ed25519 public key, ``git_sha``,
     and ``native_binary_sha256`` across distinct ``run_id`` cold-start bundles).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_RE_WORM_SEQ = re.compile(r"^worm:seq=(\d+):merkle=([0-9a-f]{16,64})$")
_VR2_DOMAIN_PREFIX = b"scp.verifier_receipt.v2\x00"
_KID_DOMAIN_PREFIX = b"scp.verifier_key.kid.v1\x00"
_WORM_MAGIC_LE = 0x534350574F524D32
_WORM_HEADER_BYTES = 64
_WORM_FRAME_BYTES = 192


def _compute_keyc_kid(pub32: bytes) -> str:
    return hashlib.sha256(_KID_DOMAIN_PREFIX + pub32).hexdigest()[:16]


def _is_valid_hex64(val: str) -> bool:
    s = str(val or "").strip().lower()
    return len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def _vr2_task_matches_record(vr2_task_id: str, rec: dict[str, Any]) -> bool:
    v_tid = str(vr2_task_id or "").strip()
    r_tid = str(rec.get("task_id") or "").strip()
    r_trc = str(rec.get("trace_id") or "").strip()
    if not v_tid:
        return False
    allowed: set[str] = set()
    if r_tid:
        allowed.add(r_tid)
        allowed.add(f"ask_{r_tid}")
    if r_trc:
        allowed.add(f"ask_{r_trc}")
        if not r_tid:
            allowed.add(r_trc)
    if not allowed:
        return False
    return v_tid in allowed


def _verify_vr2_token_strict(
    vr2_token: str,
    *,
    seq_idx: int,
    rec: dict[str, Any],
    trusted_keyc_pub_hex: str,
    worm_snapshot_bytes: bytes | None,
    seen_jtis: set[str],
) -> None:
    parts = vr2_token.strip().split(".")
    if len(parts) != 3 or parts[0] != "vr2":
        raise ValueError(f"Malformed vr2_token segment structure at seq={seq_idx}")
    try:
        body_raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        sig_raw = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        body = json.loads(body_raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Corrupted vr2_token encoding or JSON at seq={seq_idx}: {exc}") from exc
    if len(sig_raw) != 64 or not isinstance(body, dict):
        raise ValueError(f"Invalid vr2_token signature length or body schema at seq={seq_idx}")
    if int(body.get("v", 0)) != 2 or body.get("verdict") != "VERIFIED":
        raise ValueError(f"Invalid vr2_token version or verdict at seq={seq_idx}")
    iat = int(body.get("iat", 0))
    exp = int(body.get("exp", 0))
    if exp <= iat or (exp - iat) > 300:
        raise ValueError(f"Invalid vr2_token TTL window at seq={seq_idx}")
    jti = str(body.get("jti") or "").strip()
    kid = str(body.get("kid") or "").strip()
    vr2_task_id = str(body.get("task_id") or "").strip()
    ev_ref = str(body.get("evidence_ref") or "")
    m_ev = _RE_WORM_SEQ.match(ev_ref)
    if not jti or not kid or not vr2_task_id or not m_ev:
        raise ValueError(f"Missing jti, kid, task_id, or WORM evidence_ref in vr2_token at seq={seq_idx}")

    pub_hex = str(trusted_keyc_pub_hex or "").strip().lower()
    if not _is_valid_hex64(pub_hex):
        raise ValueError(f"Missing or invalid 64-hex Key-C public key at seq={seq_idx}")
    raw_dc = rec.get("deterministic_checks")
    dc: dict[str, Any] = raw_dc if isinstance(raw_dc, dict) else {}
    for untrusted_field in (rec.get("keyc_public_key_hex"), dc.get("keyc_public_key_hex")):
        cand_hex = str(untrusted_field or "").strip().lower()
        if cand_hex and cand_hex != pub_hex:
            raise ValueError(
                f"Record keyc_public_key_hex mismatch against trusted Key-C public key at seq={seq_idx}"
            )
    pub32 = bytes.fromhex(pub_hex)
    if _compute_keyc_kid(pub32) != kid:
        raise ValueError(f"vr2_token kid mismatch against Key-C public key at seq={seq_idx}")
    keyc_vk = Ed25519PublicKey.from_public_bytes(pub32)
    try:
        keyc_vk.verify(sig_raw, _VR2_DOMAIN_PREFIX + body_raw)
    except InvalidSignature as exc:
        raise ValueError(f"Forged or invalid Key-C Ed25519 signature on vr2_token at seq={seq_idx}") from exc

    if jti in seen_jtis:
        raise ValueError(f"Replayed vr2_token jti={jti!r} detected at seq={seq_idx}")
    seen_jtis.add(jti)

    if not _vr2_task_matches_record(vr2_task_id, rec):
        raise ValueError(
            f"vr2_token task_id {vr2_task_id!r} does not match record task/trace at seq={seq_idx}"
        )

    if worm_snapshot_bytes is not None:
        wseq = int(m_ev.group(1))
        merkle_prefix = m_ev.group(2).lower()
        if len(worm_snapshot_bytes) < _WORM_HEADER_BYTES:
            raise ValueError("Truncated worm_snapshot.bin header")
        magic = int.from_bytes(worm_snapshot_bytes[:8], "little")
        hdr_written = int.from_bytes(worm_snapshot_bytes[8:16], "little")
        hdr_cap = int.from_bytes(worm_snapshot_bytes[16:24], "little")
        frame_count = hdr_written if hdr_written > 0 else hdr_cap
        first_phys_seq = (
            int.from_bytes(worm_snapshot_bytes[_WORM_HEADER_BYTES : _WORM_HEADER_BYTES + 8], "little")
            if frame_count > 0 and len(worm_snapshot_bytes) >= _WORM_HEADER_BYTES + _WORM_FRAME_BYTES
            else 0
        )
        rel_idx = (wseq - first_phys_seq) if first_phys_seq > 0 else wseq
        frame_off = _WORM_HEADER_BYTES + rel_idx * _WORM_FRAME_BYTES
        if (
            (magic != _WORM_MAGIC_LE and worm_snapshot_bytes[:8] != b"SCPWORM2")
            or frame_count <= 0
            or rel_idx < 0
            or rel_idx >= frame_count
            or frame_off + _WORM_FRAME_BYTES > len(worm_snapshot_bytes)
        ):
            raise ValueError(f"worm_snapshot.bin missing referenced WORM seq={wseq} at trace seq={seq_idx}")
        phys_seq = int.from_bytes(worm_snapshot_bytes[frame_off : frame_off + 8], "little")
        phys_merkle_hex = worm_snapshot_bytes[frame_off + 64 : frame_off + 96].hex()
        if phys_seq != wseq or not phys_merkle_hex.startswith(merkle_prefix):
            raise ValueError(
                f"WORM chain_merkle_root mismatch at seq={wseq}: expected prefix {merkle_prefix}, got {phys_merkle_hex}"
            )


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify_worm_snapshot_monotonicity(worm_snapshot_bytes: bytes) -> dict[str, Any]:
    """Verify global SCPWORM2 header, frame alignment, and strict `+1` `phys_seq` monotonicity across all written frames."""
    if len(worm_snapshot_bytes) < _WORM_HEADER_BYTES + _WORM_FRAME_BYTES:
        raise ValueError("Truncated worm_snapshot.bin (missing header or physical frames)")
    magic = int.from_bytes(worm_snapshot_bytes[:8], "little")
    if magic != _WORM_MAGIC_LE and worm_snapshot_bytes[:8] != b"SCPWORM2":
        raise ValueError("Invalid worm_snapshot.bin magic header (expected SCPWORM2)")
    payload_len = len(worm_snapshot_bytes) - _WORM_HEADER_BYTES
    if payload_len % _WORM_FRAME_BYTES != 0:
        raise ValueError(
            f"Unaligned worm_snapshot.bin payload size ({payload_len} bytes not divisible by {_WORM_FRAME_BYTES})"
        )
    avail_slots = payload_len // _WORM_FRAME_BYTES
    hdr_written = int.from_bytes(worm_snapshot_bytes[8:16], "little")
    hdr_cap = int.from_bytes(worm_snapshot_bytes[16:24], "little")
    if hdr_written > 0:
        if hdr_written > avail_slots or (hdr_cap > 0 and hdr_written > hdr_cap):
            raise ValueError(
                f"Invalid worm_snapshot.bin header counts: hdr_written={hdr_written}, hdr_cap={hdr_cap}, slots={avail_slots}"
            )
        active_frames = hdr_written
    else:
        if hdr_cap <= 0 or hdr_cap > avail_slots:
            raise ValueError(
                f"Invalid worm_snapshot.bin zero-written header counts: hdr_cap={hdr_cap}, slots={avail_slots}"
            )
        active_frames = hdr_cap

    base_seq = int.from_bytes(worm_snapshot_bytes[_WORM_HEADER_BYTES : _WORM_HEADER_BYTES + 8], "little")
    for idx in range(active_frames):
        off = _WORM_HEADER_BYTES + idx * _WORM_FRAME_BYTES
        p_seq = int.from_bytes(worm_snapshot_bytes[off : off + 8], "little")
        if p_seq != base_seq + idx:
            raise ValueError(
                f"Non-monotonic WORM physical frame sequence at index={idx}: expected {base_seq + idx}, got {p_seq}"
            )
    if avail_slots > active_frames:
        trailing_off = _WORM_HEADER_BYTES + active_frames * _WORM_FRAME_BYTES
        if any(worm_snapshot_bytes[trailing_off:]):
            raise ValueError("Unexpected non-zero bytes in unwritten trailing WORM capacity slots")
    return {
        "verified": True,
        "written_frames": active_frames,
        "capacity_slots": avail_slots,
        "first_phys_seq": base_seq,
        "last_phys_seq": base_seq + active_frames - 1,
    }


def _norm_answer_cmp(val: str) -> str:
    s = str(val or "").strip().strip("\"'`").rstrip(".").strip()
    s = re.sub(r"\s*,\s*", ",", s)
    return re.sub(r"\s+", " ", s).lower()


def _extract_explicit_final_answer(trace_resp: str) -> str | None:
    tr = str(trace_resp or "").strip()
    pos = tr.upper().rfind("FINAL ANSWER:")
    return None if pos == -1 else (lines[0].strip() if (lines := tr[pos + 13 :].strip().splitlines()) else "")


def _trace_response_matches_model_answer(trace_resp: str, model_ans: str) -> bool:
    tr = str(trace_resp or "").strip()
    ma = str(model_ans or "").strip()
    if not ma or not tr:
        return False
    if (explicit_tail := _extract_explicit_final_answer(tr)) is not None:
        return bool(_norm_answer_cmp(explicit_tail) == _norm_answer_cmp(ma))
    tr_n, ma_n = _norm_answer_cmp(tr), _norm_answer_cmp(ma)
    return tr == ma or tr_n == ma_n or (len(ma_n) >= 2 and re.search(rf"(?<![a-z0-9]){re.escape(ma_n)}(?![a-z0-9])", tr_n) is not None)


def _verify_submission_jsonl_binding(
    submission_jsonl: Path,
    trace_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Verify 1-to-1 `task_id` bijection and answer consistency between `traces.jsonl` and `submission.jsonl`."""
    sub_path = Path(submission_jsonl).resolve()
    if not sub_path.is_file():
        raise ValueError(f"Submission JSONL file does not exist: {sub_path}")
    with sub_path.open("r", encoding="utf-8-sig", newline="\n") as fh:
        raw_sub_lines = [ln.strip() for ln in fh if ln.strip()]
    if len(raw_sub_lines) != len(trace_records):
        raise ValueError(
            f"Submission entry count mismatch: traces={len(trace_records)}, submission={len(raw_sub_lines)}"
        )
    sub_by_tid: dict[str, dict[str, Any]] = {}
    for s_idx, s_line in enumerate(raw_sub_lines):
        obj = json.loads(s_line)
        if not isinstance(obj, dict):
            raise ValueError(f"Submission line {s_idx} is not a JSON object")
        tid = str(obj.get("task_id") or obj.get("instance_id") or "").strip()
        if not tid:
            raise ValueError(f"Missing task_id at submission line {s_idx}")
        if tid in sub_by_tid:
            raise ValueError(f"Duplicate task_id {tid!r} in submission JSONL")
        sub_by_tid[tid] = obj

    trace_by_tid: dict[str, dict[str, Any]] = {}
    for t_idx, tr in enumerate(trace_records):
        tid = str(tr.get("task_id") or tr.get("instance_id") or "").strip()
        if not tid:
            raise ValueError(f"Missing task_id at trace seq={t_idx}")
        if tid in trace_by_tid:
            raise ValueError(f"Duplicate task_id {tid!r} in traces.jsonl")
        trace_by_tid[tid] = tr

    missing_in_sub = sorted(set(trace_by_tid) - set(sub_by_tid))
    extra_in_sub = sorted(set(sub_by_tid) - set(trace_by_tid))
    if missing_in_sub or extra_in_sub:
        raise ValueError(
            f"Submission task_id bijection mismatch: missing={missing_in_sub[:5]}, extra={extra_in_sub[:5]}"
        )

    delivered_checked = 0
    abstain_checked = 0
    for tid, tr in trace_by_tid.items():
        sr = sub_by_tid[tid]
        verdict_up = str(tr.get("verdict") or "").strip().upper()
        trace_resp = str(tr.get("response") or "").strip()
        ans_val = sr.get("model_answer")
        if ans_val is None:
            ans_val = sr.get("model_patch") if "model_patch" in sr else sr.get("prediction", "")
        sub_ans = str(ans_val or "").strip()
        dc = tr.get("deterministic_checks")
        deliver_ok = bool(dc.get("deliver_allowed")) if isinstance(dc, dict) else False
        rt_raw = sr.get("reasoning_trace")
        if isinstance(rt_raw, str) and rt_raw.strip().startswith("{"):
            rt_obj = json.loads(rt_raw)
            if isinstance(rt_obj, dict):
                rt_fr = str(rt_obj.get("full_response") or "").strip()
                if "full_response" in rt_obj and (verdict_up not in {"ABSTAIN", "FAIL"} or deliver_ok) and rt_fr != trace_resp:
                    raise ValueError(f"Submission reasoning_trace.full_response mismatch for task_id={tid!r}")
                if "vr2_token" in rt_obj and str(rt_obj.get("vr2_token") or "").strip() != str(
                    tr.get("vr2_token") or ""
                ).strip():
                    raise ValueError(f"Submission reasoning_trace.vr2_token mismatch for task_id={tid!r}")
        if verdict_up == "ABSTAIN":
            if sub_ans:
                raise ValueError(f"Submission task_id={tid!r} has non-empty model_answer on ABSTAIN trace")
            abstain_checked += 1
        elif sub_ans:
            if (verdict_up == "FAIL" and not deliver_ok) or not _trace_response_matches_model_answer(trace_resp, sub_ans):
                raise ValueError(
                    f"Submission model_answer {sub_ans!r} inconsistent with signed trace response for task_id={tid!r}"
                )
            delivered_checked += 1
        elif (verdict_up == "VERIFIED" and trace_resp) or (deliver_ok and _extract_explicit_final_answer(trace_resp)):
            raise ValueError(f"Submission task_id={tid!r} wiped delivered model_answer to empty")

    return {
        "verified": True,
        "submission_file": sub_path.name,
        "entry_count": len(raw_sub_lines),
        "delivered_answers_verified": delivered_checked,
        "abstain_empty_verified": abstain_checked,
    }


def _extract_vr2_worm_seq(vr2_token: str, *, strict: bool = False) -> int | None:
    tok = (vr2_token or "").strip()
    if not tok:
        return None
    if not tok.startswith("vr2."):
        if strict:
            raise ValueError(f"Non-empty vr2_token must start with 'vr2.': {tok!r}")
        return None
    parts = tok.split(".")
    if len(parts) != 3:
        if strict:
            raise ValueError("Malformed vr2_token segment count")
        return None
    try:
        raw_b64 = parts[1]
        padded = raw_b64 + "=" * (-len(raw_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, TypeError) as exc:
        if strict:
            raise ValueError(f"Failed to decode vr2_token payload: {exc}") from exc
        return None
    if not isinstance(payload, dict):
        if strict:
            raise ValueError("Decoded vr2_token payload is not a JSON object")
        return None
    ev = str(payload.get("evidence_ref") or "")
    m = _RE_WORM_SEQ.match(ev)
    if not m:
        if strict:
            raise ValueError(f"Invalid or missing WORM evidence_ref in vr2_token: {ev!r}")
        return None
    return int(m.group(1))


def compute_merkle_root(hashes_hex: list[str]) -> str:
    if not hashes_hex:
        return _sha256_hex(b"SCP_EMPTY_MERKLE_TREE_V1")
    level = [bytes.fromhex(h) for h in hashes_hex]
    while len(level) > 1:
        nxt: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if (idx + 1) < len(level) else left
            nxt.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = nxt
    return level[0].hex()


def verify_cold_start_extension(
    bundle_dir: Path,
    manifest: dict[str, Any],
    pub_key: Ed25519PublicKey,
    trace_records: list[dict[str, Any]],
) -> dict[str, Any]:
    att_path = bundle_dir / "cold_start_attestation.json"
    file_digests = manifest.get("file_sha256")
    in_manifest = isinstance(file_digests, dict) and "cold_start_attestation.json" in file_digests
    if not att_path.is_file() and not in_manifest:
        return {"cold_start_verified": False, "reason": "no_cold_start_attestation_present"}
    if not in_manifest:
        raise ValueError("cold_start_attestation.json missing from signed manifest.file_sha256")
    if not att_path.is_file():
        raise ValueError("Missing cold_start_attestation.json declared in manifest.file_sha256")

    att = json.loads(att_path.read_text(encoding="utf-8"))
    if not isinstance(att, dict) or att.get("schema") != "scp-cold-start-attestation-v1":
        raise ValueError(f"Invalid cold_start_attestation schema: {att.get('schema') if isinstance(att, dict) else att!r}")
    if str(att.get("public_key_ed25519_hex") or "") != str(manifest.get("public_key_ed25519_hex") or ""):
        raise ValueError("Cold-start attestation public_key_ed25519_hex mismatch with manifest")

    sig_hex = str(att.get("attestation_signature_ed25519_hex") or "")
    if len(sig_hex) != 128:
        raise ValueError("Invalid cold_start_attestation Ed25519 signature length")
    unsigned_att = {k: v for k, v in att.items() if k != "attestation_signature_ed25519_hex"}
    try:
        pub_key.verify(bytes.fromhex(sig_hex), _canonical_json_bytes(unsigned_att))
    except (ValueError, InvalidSignature) as exc:
        raise ValueError("Cold-start attestation Ed25519 signature verification FAILED") from exc

    w_bind = att.get("worm_genesis_binding")
    if type(w_bind) is not dict:
        raise ValueError("Missing worm_genesis_binding in cold_start_attestation")
    pre_worm_payload = {
        k: v for k, v in unsigned_att.items() if k not in {"schema", "worm_genesis_binding"}
    }
    expected_payload_sha = _sha256_hex(_canonical_json_bytes(pre_worm_payload))
    if str(w_bind.get("attestation_payload_sha256") or "") != expected_payload_sha:
        raise ValueError("Cold-start attestation_payload_sha256 mismatch with pre-WORM payload")

    z_audit = att.get("zero_state_audit")
    if type(z_audit) is not dict:
        raise ValueError("Missing zero_state_audit in cold_start_attestation")
    if int(z_audit.get("sqlite_total_rows_before_run", -1)) != 0:
        raise ValueError("Cold-start violation: sqlite_total_rows_before_run != 0")
    if int(z_audit.get("csr_index_files_before_run", -1)) != 0:
        raise ValueError("Cold-start violation: csr_index_files_before_run != 0")
    if not bool(z_audit.get("blind_scorer_vault_isolated", False)):
        raise ValueError("Cold-start violation: blind _scorer_vault is not isolated from state_dir")

    c_inv = att.get("code_invariance")
    if type(c_inv) is not dict:
        raise ValueError("Missing code_invariance in cold_start_attestation")
    att_git_sha = str(c_inv.get("git_sha") or "").strip()
    att_native_sha = str(c_inv.get("native_binary_sha256") or "").strip()
    if not att_git_sha or not att_native_sha:
        raise ValueError("Cold-start violation: missing git_sha or native_binary_sha256")
    if att_git_sha != str(manifest.get("git_sha") or "").strip():
        raise ValueError("Cold-start git_sha mismatch between attestation and manifest")
    man_native_sha = str(manifest.get("native_binary_sha256") or "").strip()
    if man_native_sha and att_native_sha != man_native_sha:
        raise ValueError("Cold-start native_binary_sha256 mismatch between attestation and manifest")

    if int(w_bind.get("worm_seq_genesis", -1)) != 1:
        raise ValueError("WORM genesis violation: worm_seq_genesis != 1")
    ev_ref = str(w_bind.get("worm_genesis_evidence_ref") or "")
    m_gen = _RE_WORM_SEQ.match(ev_ref)
    if not m_gen or int(m_gen.group(1)) != 1:
        raise ValueError(f"Invalid WORM genesis evidence_ref: {ev_ref!r}")

    beacon = att.get("public_time_beacon")
    if type(beacon) is not dict:
        raise ValueError("Missing public_time_beacon in cold_start_attestation")
    beacon_mode = str(beacon.get("beacon_mode") or "")
    if beacon_mode not in {"LIVE_PUBLIC_BEACON", "OFFLINE_LOCAL_NONCE"}:
        raise ValueError(f"Invalid cold-start beacon_mode: {beacon_mode!r}")
    drand_obj = beacon.get("drand")
    if beacon_mode == "LIVE_PUBLIC_BEACON" and (
        type(drand_obj) is not dict
        or int(drand_obj.get("round", 0)) <= 0
        or len(str(drand_obj.get("randomness_hex") or "")) != 64
    ):
        raise ValueError("LIVE_PUBLIC_BEACON missing valid drand round/randomness_hex")

    worm_seqs: list[int] = []
    for idx, rec in enumerate(trace_records):
        wseq = _extract_vr2_worm_seq(str(rec.get("vr2_token") or ""), strict=True)
        if wseq is not None:
            if wseq < 2:
                raise ValueError(
                    f"Leftover/forged WORM state detected at trace seq={idx}: worm:seq={wseq} < 2"
                )
            if worm_seqs and wseq <= worm_seqs[-1]:
                raise ValueError(
                    f"Non-monotonic WORM sequence at trace seq={idx}: {wseq} <= {worm_seqs[-1]}"
                )
            worm_seqs.append(wseq)

    raw_lcfg = att.get("lineage_configuration")
    lcfg: dict[str, Any] = raw_lcfg if isinstance(raw_lcfg, dict) else {}
    return {
        "cold_start_verified": True,
        "run_id": str(att.get("run_id") or ""),
        "beacon_mode": beacon_mode,
        "drand_round": drand_obj.get("round") if isinstance(drand_obj, dict) else None,
        "git_sha": att_git_sha,
        "git_worktree_clean": bool(c_inv.get("git_worktree_clean", False)),
        "native_binary_sha256": att_native_sha,
        "pyproject_sha256": str(c_inv.get("pyproject_sha256") or ""),
        "isolate_per_task": bool(lcfg.get("isolate_per_task", False)),
        "lineage_models": list(lcfg.get("lineage_models") or []),
        "worm_seq_genesis": 1,
        "worm_seqs_observed": worm_seqs,
    }


def _read_pinned_key_dir(trust_key_dir: Path | None) -> tuple[str, str]:
    """Read pinned (bundle_pub_hex, keyc_pub_hex) from an external trust directory."""
    if trust_key_dir is None:
        return "", ""
    tdir = Path(trust_key_dir)
    if not tdir.is_dir():
        raise ValueError(f"trust_key_dir is not an existing directory: {tdir}")

    def _pub_from_file(p: Path, *, is_private_seed: bool) -> str:
        raw = p.read_bytes()
        txt = ""
        try:
            txt = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            txt = ""
        if _is_valid_hex64(txt):
            data = bytes.fromhex(txt)
        elif len(raw) == 32:
            data = raw
        else:
            raise ValueError(f"Invalid Ed25519 key material in {p}")
        if is_private_seed:
            return Ed25519PrivateKey.from_private_bytes(data).public_key().public_bytes_raw().hex().lower()
        return data.hex().lower()

    bundle_pub = ""
    for fname, is_priv in (
        ("competition_ed25519.pub", False),
        ("bundle_ed25519.pub", False),
        ("scp_competition_ed25519.key", True),
    ):
        fp = tdir / fname
        if fp.is_file():
            bundle_pub = _pub_from_file(fp, is_private_seed=is_priv)
            break

    keyc_pub = ""
    for fname, is_priv in (
        ("scp_v2_keyc_pub32.bin", False),
        ("keyc_ed25519.pub", False),
        ("scp_v2_keyc_ed25519.pub", False),
        ("scp_v2_keyc_ed25519.key", True),
    ):
        fp = tdir / fname
        if fp.is_file():
            if is_priv and fp.read_bytes()[:7] == b"SCPKCDP":
                continue
            keyc_pub = _pub_from_file(fp, is_private_seed=is_priv)
            break
    return bundle_pub, keyc_pub


def verify_proof_directory(
    bundle_dir: Path,
    *,
    expected_bundle_public_key_hex: str = "",
    expected_keyc_public_key_hex: str = "",
    trust_key_dir: Path | None = None,
    submission_jsonl: Path | None = None,
) -> dict[str, Any]:
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("Missing manifest.json in proof bundle")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "scp-competition-proof-v1":
        raise ValueError(f"Unsupported proof schema: {manifest.get('schema')!r}")

    dir_bundle_hex, dir_keyc_hex = _read_pinned_key_dir(trust_key_dir)
    pinned_bundle_hex = str(expected_bundle_public_key_hex or dir_bundle_hex or "").strip().lower()
    if not pinned_bundle_hex:
        raise ValueError("Pinned external bundle public key required; refusing self-asserted manifest key")
    if not _is_valid_hex64(pinned_bundle_hex):
        raise ValueError("Invalid expected_bundle_public_key_hex (expected 64 hex chars)")

    pub_hex = str(manifest.get("public_key_ed25519_hex") or "").strip().lower()
    sig_hex = str(manifest.get("manifest_signature_ed25519_hex") or "")
    if len(pub_hex) != 64 or len(sig_hex) != 128:
        raise ValueError("Invalid Ed25519 public key or manifest signature length")
    if pub_hex != pinned_bundle_hex:
        raise ValueError("Manifest public_key_ed25519_hex mismatch against pinned external bundle public key")

    pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_bundle_hex))
    unsigned_manifest = {k: v for k, v in manifest.items() if k != "manifest_signature_ed25519_hex"}
    try:
        pub_key.verify(bytes.fromhex(sig_hex), _canonical_json_bytes(unsigned_manifest))
    except InvalidSignature as exc:
        raise ValueError("Manifest Ed25519 signature verification FAILED") from exc

    file_digests = manifest.get("file_sha256")
    if not isinstance(file_digests, dict) or "traces.jsonl" not in file_digests:
        raise ValueError("manifest.file_sha256 missing traces.jsonl")
    for rel_name, expected_sha in file_digests.items():
        if ".." in Path(rel_name).parts:
            raise ValueError(f"Unsafe path in manifest: {rel_name!r}")
        fp = bundle_dir / rel_name
        if not fp.is_file():
            raise ValueError(f"Missing declared proof artifact: {rel_name}")
        actual_sha = _sha256_hex(fp.read_bytes())
        if actual_sha != expected_sha:
            raise ValueError(f"SHA-256 mismatch on {rel_name}: expected {expected_sha}, got {actual_sha}")

    traces_path = bundle_dir / "traces.jsonl"
    with traces_path.open("r", encoding="utf-8", newline="\n") as fh:
        raw_lines = [ln.rstrip("\r\n") for ln in fh if ln.strip()]
    expected_count = int(manifest.get("entry_count", -1))
    if len(raw_lines) != expected_count:
        raise ValueError(f"Trace count mismatch: manifest={expected_count}, actual={len(raw_lines)}")

    worm_snap_path = bundle_dir / "worm_snapshot.bin"
    worm_snap_bytes = worm_snap_path.read_bytes() if worm_snap_path.is_file() else None
    if worm_snap_bytes is not None:
        _verify_worm_snapshot_monotonicity(worm_snap_bytes)
    manifest_keyc_pub_hex = str(manifest.get("keyc_public_key_ed25519_hex") or "").strip().lower()
    if manifest_keyc_pub_hex and not _is_valid_hex64(manifest_keyc_pub_hex):
        raise ValueError("Invalid manifest keyc_public_key_ed25519_hex (expected 64 hex chars)")
    pinned_keyc_hex = str(expected_keyc_public_key_hex or dir_keyc_hex or "").strip().lower()
    if pinned_keyc_hex:
        if not _is_valid_hex64(pinned_keyc_hex):
            raise ValueError("Invalid expected_keyc_public_key_hex (expected 64 hex chars)")
        if manifest_keyc_pub_hex and manifest_keyc_pub_hex != pinned_keyc_hex:
            raise ValueError(
                "Manifest keyc_public_key_ed25519_hex mismatch against expected pinned Key-C public key"
            )
    trusted_keyc_pub_hex = pinned_keyc_hex
    seen_vr2_jtis: set[str] = set()
    seen_worm_seqs: set[int] = set()

    prev_hash = "0" * 64
    entry_hashes: list[str] = []
    trace_records: list[dict[str, Any]] = []
    vr2_count = 0
    total_lineage_calls = 0
    for idx, line in enumerate(raw_lines):
        rec = json.loads(line)
        if int(rec.get("seq", -1)) != idx:
            raise ValueError(f"Out-of-order trace sequence at index {idx}")
        if str(rec.get("prev_hash") or "") != prev_hash:
            raise ValueError(f"Broken hash chain at seq={idx}")
        if not isinstance(rec.get("epistemic_verdict"), str) or not rec["epistemic_verdict"].strip():
            raise ValueError(f"Missing or invalid epistemic_verdict at seq={idx}")
        lineages_used = rec.get("lineage_models_used")
        if not isinstance(lineages_used, list) or not all(isinstance(x, str) for x in lineages_used):
            raise ValueError(f"Missing or invalid lineage_models_used list at seq={idx}")
        if "provider_generation_ids" in rec:
            pgids = rec.get("provider_generation_ids")
            if not isinstance(pgids, list) or not all(isinstance(x, str) for x in pgids):
                raise ValueError(f"Invalid provider_generation_ids list at seq={idx}")
        total_lineage_calls += len(lineages_used)

        entry_sig = str(rec.get("ed25519_sig_hex") or "")
        claimed_hash = str(rec.get("entry_hash") or "")
        core = {k: v for k, v in rec.items() if k not in {"entry_hash", "ed25519_sig_hex"}}
        recomputed_hash = _sha256_hex(_canonical_json_bytes(core))
        if recomputed_hash != claimed_hash:
            raise ValueError(f"Entry hash tamper detected at seq={idx}")
        if recomputed_hash == claimed_hash:
            actual_p_sha = _sha256_hex(str(rec.get("prompt") or "").encode("utf-8"))
            actual_r_sha = _sha256_hex(str(rec.get("response") or "").encode("utf-8"))
            if actual_p_sha != str(rec.get("prompt_sha256") or "") or actual_r_sha != str(rec.get("response_sha256") or ""):
                raise ValueError(f"Prompt/response SHA-256 digest mismatch at seq={idx}")
        try:
            pub_key.verify(bytes.fromhex(entry_sig), bytes.fromhex(recomputed_hash))
        except (ValueError, InvalidSignature) as exc:
            raise ValueError(f"Entry Ed25519 signature invalid at seq={idx}") from exc

        raw_vr2 = str(rec.get("vr2_token") or "").strip()
        if raw_vr2:
            if not raw_vr2.startswith("vr2."):
                raise ValueError(f"Malformed non-empty vr2_token prefix at seq={idx}")
            verdict_up = str(rec.get("verdict") or "").strip().upper()
            ep_str = str(rec.get("epistemic_verdict") or "").strip()
            ep_up = ep_str.upper()
            raw_dc = rec.get("deterministic_checks")
            deliver_flag = raw_dc.get("deliver_allowed") if isinstance(raw_dc, dict) else None
            if verdict_up in {"ABSTAIN", "PARTIAL", "FAIL", "REFUTED", "CONTRADICTED", "BLOCKED"}:
                raise ValueError(
                    f"Epistemic violation at seq={idx}: vr2_token issued for verdict={verdict_up!r}"
                )
            if ep_up.startswith(
                (
                    "ABSTAIN",
                    "PARTIAL",
                    "UNKNOWN_WITH_REASON",
                    "REFUTED",
                    "UNTESTED_OR_LEGACY_INVALID",
                    "MISSING_OBSERVABILITY",
                    "OUT_OF_SCOPE",
                )
            ):
                raise ValueError(
                    f"Epistemic violation at seq={idx}: vr2_token issued for {ep_str!r}"
                )
            if deliver_flag is not True:
                raise ValueError(
                    f"Epistemic violation at seq={idx}: vr2_token issued when deliver_allowed={deliver_flag!r}"
                )
            if not _is_valid_hex64(trusted_keyc_pub_hex):
                raise ValueError(
                    f"Pinned external Key-C public key required for vr2_token verification at seq={idx}; refusing self-asserted manifest key"
                )
            wseq_global = _extract_vr2_worm_seq(raw_vr2, strict=True)
            if wseq_global is None or wseq_global < 1:
                raise ValueError(f"Invalid WORM sequence in vr2_token at seq={idx}: {wseq_global!r}")
            if wseq_global in seen_worm_seqs:
                raise ValueError(f"Duplicate WORM sequence replay (worm:seq={wseq_global}) at seq={idx}")
            seen_worm_seqs.add(wseq_global)
            vr2_count += 1
        prev_hash = recomputed_hash
        entry_hashes.append(recomputed_hash)
        trace_records.append(rec)

    manifest_topology = str(manifest.get("inference_topology") or "")
    if manifest_topology not in {"AIRGAP_DETERMINISTIC", "CLOUD_DUAL_LINEAGE", "DEDICATED_LOCAL_GPU"}:
        raise ValueError(f"Invalid manifest inference_topology: {manifest_topology!r}")
    if expected_count > 0 and total_lineage_calls == 0 and manifest_topology != "AIRGAP_DETERMINISTIC":
        raise ValueError(
            f"Dishonest inference_topology: {manifest_topology!r} declared when all {expected_count} trace records used 0 LLM lineages"
        )

    merkle_root = compute_merkle_root(entry_hashes)
    if merkle_root != manifest.get("merkle_root_sha256"):
        raise ValueError(
            f"Merkle root mismatch: expected {manifest.get('merkle_root_sha256')}, got {merkle_root}"
        )

    cold_start_report = verify_cold_start_extension(bundle_dir, manifest, pub_key, trace_records)

    for idx, rec in enumerate(trace_records):
        raw_vr2 = str(rec.get("vr2_token") or "").strip()
        ep_str = str(rec.get("epistemic_verdict") or "").strip()
        raw_dc_loop = rec.get("deterministic_checks")
        dc: dict[str, Any] = raw_dc_loop if isinstance(raw_dc_loop, dict) else {}
        claimed_vr2_ok = bool(
            dc.get("vr2_cryptographically_verified") is True
            or rec.get("vr2_cryptographically_verified") is True
        )
        ep_up = ep_str.upper()
        claims_verified_ep = (
            ep_str.startswith("UNREFUTED_IN_CURRENT_SCOPE")
            or ep_up == "VERIFIED"
            or ep_up.startswith("VERIFIED(")
            or ep_up.startswith("VERIFIED:")
        )
        if not (raw_vr2 or claimed_vr2_ok or claims_verified_ep):
            continue
        if not raw_vr2:
            raise ValueError(
                f"Missing vr2_token for verified/UNREFUTED claim or vr2_cryptographically_verified=True at seq={idx}"
            )
        if not _is_valid_hex64(trusted_keyc_pub_hex):
            raise ValueError(
                f"Missing trusted 64-hex keyc_public_key_ed25519_hex for vr2 verification at seq={idx}"
            )
        _verify_vr2_token_strict(
            raw_vr2,
            seq_idx=idx,
            rec=rec,
            trusted_keyc_pub_hex=trusted_keyc_pub_hex,
            worm_snapshot_bytes=worm_snap_bytes,
            seen_jtis=seen_vr2_jtis,
        )

    submission_report = (
        _verify_submission_jsonl_binding(submission_jsonl, trace_records)
        if submission_jsonl is not None
        else None
    )
    out_report: dict[str, Any] = {
        "ok": True,
        "schema": manifest["schema"],
        "benchmark_suite": manifest.get("benchmark_suite"),
        "git_sha": manifest.get("git_sha"),
        "native_binary_sha256": str(manifest.get("native_binary_sha256") or ""),
        "pyproject_sha256": str(manifest.get("pyproject_sha256") or ""),
        "inference_topology": manifest_topology,
        "entry_count": expected_count,
        "vr2_receipt_count": vr2_count,
        "merkle_root_sha256": merkle_root,
        "public_key_ed25519_hex": pub_hex,
        "worm_snapshot_monotonic_verified": bool(worm_snap_bytes is not None),
        "unique_vr2_worm_seqs_verified": True,
        "cold_start": cold_start_report,
    }
    if submission_report is not None:
        out_report["submission_binding"] = submission_report
    return out_report


def verify_proof_bundle(
    target: Path,
    *,
    expected_bundle_public_key_hex: str = "",
    expected_keyc_public_key_hex: str = "",
    keyc_public_key_hex: str = "",
    trust_key_dir: Path | None = None,
    submission_jsonl: Path | None = None,
) -> dict[str, Any]:
    pinned_bundle_hex = str(expected_bundle_public_key_hex or "").strip()
    pinned_hex = str(expected_keyc_public_key_hex or keyc_public_key_hex or "").strip()
    target = Path(target).resolve()
    if target.is_dir():
        return verify_proof_directory(
            target,
            expected_bundle_public_key_hex=pinned_bundle_hex,
            expected_keyc_public_key_hex=pinned_hex,
            trust_key_dir=trust_key_dir,
            submission_jsonl=submission_jsonl,
        )
    if zipfile.is_zipfile(target):
        with tempfile.TemporaryDirectory(prefix="scp_verify_proof_") as tmp:
            tdir = Path(tmp)
            with zipfile.ZipFile(target, "r") as zf:
                for member in zf.infolist():
                    if member.filename.startswith("/") or ".." in Path(member.filename).parts:
                        raise ValueError(f"Unsafe zip member: {member.filename}")
                zf.extractall(tdir)
            return verify_proof_directory(
                tdir,
                expected_bundle_public_key_hex=pinned_bundle_hex,
                expected_keyc_public_key_hex=pinned_hex,
                trust_key_dir=trust_key_dir,
                submission_jsonl=submission_jsonl,
            )
    raise ValueError(f"Unsupported proof target (must be directory or .zip): {target}")


def verify_multi_run_invariance(
    bundle_paths: list[Path],
    *,
    allow_offline_beacon: bool = False,
    expected_bundle_public_key_hex: str = "",
    expected_keyc_public_key_hex: str = "",
    trust_key_dir: Path | None = None,
) -> dict[str, Any]:
    if len(bundle_paths) < 2:
        raise ValueError("--compare-runs requires at least 2 proof bundles")
    reports = [
        verify_proof_bundle(
            Path(bp),
            expected_bundle_public_key_hex=expected_bundle_public_key_hex,
            expected_keyc_public_key_hex=expected_keyc_public_key_hex,
            trust_key_dir=trust_key_dir,
        )
        for bp in bundle_paths
    ]
    pubkeys: set[str] = set()
    git_shas: set[str] = set()
    native_shas: set[str] = set()
    pyproject_shas: set[str] = set()
    run_ids: list[str] = []

    for bp, rep in zip(bundle_paths, reports, strict=True):
        cs = rep.get("cold_start") or {}
        if not cs.get("cold_start_verified"):
            raise ValueError(f"Bundle {bp} lacks verified cold_start_attestation.json")
        if cs.get("beacon_mode") != "LIVE_PUBLIC_BEACON" and not allow_offline_beacon:
            raise ValueError(
                f"Bundle {bp} used {cs.get('beacon_mode')!r}; pass --allow-offline-beacon only for air-gap tests"
            )
        pubkeys.add(str(rep.get("public_key_ed25519_hex") or ""))
        git_shas.add(str(cs.get("git_sha") or ""))
        native_shas.add(str(cs.get("native_binary_sha256") or ""))
        pyproject_shas.add(str(cs.get("pyproject_sha256") or ""))
        run_ids.append(str(cs.get("run_id") or ""))

    if len(pubkeys) != 1 or not next(iter(pubkeys)):
        raise ValueError(f"Ed25519 public key mismatch across runs: {sorted(pubkeys)}")
    if len(git_shas) != 1 or not next(iter(git_shas)):
        raise ValueError(f"Git commit SHA changed across runs (code mutated!): {sorted(git_shas)}")
    if len(native_shas) != 1 or not next(iter(native_shas)):
        raise ValueError(f"Native C++20 binary SHA-256 changed across runs: {sorted(native_shas)}")
    if len(pyproject_shas) != 1:
        raise ValueError(f"pyproject.toml SHA-256 changed across runs: {sorted(pyproject_shas)}")
    if len(set(run_ids)) != len(bundle_paths) or any(not r for r in run_ids):
        raise ValueError(f"Duplicate or empty cold-start run_id detected (replay attack): {run_ids}")

    return {
        "ok": True,
        "multi_run_invariance_ok": True,
        "compared_bundles": len(bundle_paths),
        "invariant_public_key_ed25519": next(iter(pubkeys)),
        "invariant_git_sha": next(iter(git_shas)),
        "invariant_native_binary_sha256": next(iter(native_shas)),
        "invariant_pyproject_sha256": next(iter(pyproject_shas)),
        "runs": [
            {
                "bundle": str(bp),
                "benchmark_suite": r.get("benchmark_suite"),
                "run_id": r["cold_start"]["run_id"],
                "beacon_mode": r["cold_start"]["beacon_mode"],
                "drand_round": r["cold_start"]["drand_round"],
                "lineage_models": r["cold_start"]["lineage_models"],
                "isolate_per_task": r["cold_start"]["isolate_per_task"],
                "entry_count": r["entry_count"],
                "vr2_receipt_count": r["vr2_receipt_count"],
                "merkle_root_sha256": r["merkle_root_sha256"],
            }
            for bp, r in zip(bundle_paths, reports, strict=True)
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent Third-Party SCP Competition Proof Verifier")
    parser.add_argument(
        "bundles",
        nargs="*",
        type=Path,
        help="Path(s) to scp_proof_bundle.zip or extracted proof directory",
    )
    parser.add_argument(
        "--compare-runs",
        nargs="*",
        type=Path,
        default=None,
        help="Verify code/key invariance + distinct cold-start genesis across >= 2 proof bundles",
    )
    parser.add_argument(
        "--allow-offline-beacon",
        action="store_true",
        help="Allow OFFLINE_LOCAL_NONCE beacons during --compare-runs (air-gap tests only)",
    )
    parser.add_argument(
        "--expected-bundle-pubkey",
        default="",
        help="Pinned 64-hex bundle Ed25519 public key (required unless --trust-key-dir provides it)",
    )
    parser.add_argument(
        "--expected-keyc-pubkey",
        "--keyc-public-key-hex",
        dest="keyc_public_key_hex",
        default="",
        help="Pinned 64-hex Key-C Ed25519 public key to enforce on vr2 receipts",
    )
    parser.add_argument(
        "--trust-key-dir",
        type=Path,
        default=None,
        help="External directory holding trusted pinned bundle/Key-C .pub or .key files",
    )
    parser.add_argument(
        "--submission-jsonl",
        type=Path,
        default=None,
        help="Optional official submission JSONL to verify 1-to-1 task_id bijection and answer binding",
    )
    args = parser.parse_args(argv)
    try:
        if args.compare_runs is not None:
            cmp_paths = [*args.compare_runs, *args.bundles]
            report = verify_multi_run_invariance(
                cmp_paths,
                allow_offline_beacon=bool(args.allow_offline_beacon),
                expected_bundle_public_key_hex=str(args.expected_bundle_pubkey or ""),
                expected_keyc_public_key_hex=str(args.keyc_public_key_hex or ""),
                trust_key_dir=args.trust_key_dir,
            )
        elif len(args.bundles) == 1:
            report = verify_proof_bundle(
                Path(args.bundles[0]),
                expected_bundle_public_key_hex=str(args.expected_bundle_pubkey or ""),
                expected_keyc_public_key_hex=str(args.keyc_public_key_hex or ""),
                trust_key_dir=args.trust_key_dir,
                submission_jsonl=args.submission_jsonl,
            )
        else:
            parser.error("Provide either a single <bundle> path or --compare-runs <bundle1> <bundle2> ...")
            return 2
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        sys.stderr.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        return 1
    sys.stdout.write(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
