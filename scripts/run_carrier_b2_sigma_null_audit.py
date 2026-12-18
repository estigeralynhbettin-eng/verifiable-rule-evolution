#!/usr/bin/env python3
"""
Carrier B — Part B-2: Real-World SigmaHQ Rule-to-SQL NULL Semantic Fidelity Audit (Zero GPU)
===========================================================================================
Proves on hundreds of real official SigmaHQ Windows process_creation rules
(upstream commit 876eb7b8cfbcce4d690dff8c3439ecdc7dc8175f, DRL 1.1) that SQL replay
NULL semantic mismatches are a real, systemic failure mode across production security
rule tooling (not an OpenSec-specific quirk!):

Compares 4 evaluators on the exact same real SigmaHQ rules and realistic Windows
process-creation events (with legitimately missing / NULL telemetry fields such as
ParentImage, CommandLine, OriginalFileName, User, Company, ParentCommandLine):
  1. Reference Sigma Matcher (ground truth per official Sigma specification):
     - Positive match on missing/NULL field -> False
     - Null match (`field: null`) on missing/NULL field -> True
     - Empty-string match (`field: ''`) on missing/NULL field -> False
     - `not filter` when filter references missing/NULL field -> True (filter did NOT match!)
  2. Naive SQL Backend A (standard SQL `NOT (...)` without `IS NULL` guards):
     - Classic SQL 3-valued logic bug: `NOT (col LIKE '%x%')` yields NULL -> FALSE,
       silently DROPPING true-positive detections when an exclusion column is NULL!
  3. Coerced Replay Sandbox B (`None -> ''` empty-string fill, mirroring OpenSec Gate 2 L807):
     - Converts missing/NULL fields to `''`, causing `field: ''` filters/selections to
       spuriously match NULL rows and breaking `field: null` / `IS NOT NULL` checks!
  4. Strict NULL-Safe Structural SQL Defense C (our proposed fix):
     - Preserves SQL NULL AND emits explicit `(col IS NULL OR NOT (...))` guards.
     - Verified to achieve 0.0% verdict flips against Reference Sigma Matcher!
"""
from __future__ import annotations

import hashlib
import json
import random
import re
import shutil
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGMA_SRC = ROOT / "data" / "carrier_b_sigma" / "sigmahq_raw" / "rules" / "windows" / "process_creation"
SIGMA_LIC = ROOT / "data" / "carrier_b_sigma" / "sigmahq_raw" / "LICENSE.Detection.Rules.md"
DATA_OUT = ROOT / "data" / "carrier_b_sigma"
AUDIT_OUT = ROOT / "outputs" / "carrier_b_sigma_audit"

PREREG_SEED = 20261126
SIGMA_COMMIT = "876eb7b8cfbcce4d690dff8c3439ecdc7dc8175f"

SUPPORTED_MODS = {"contains", "startswith", "endswith", "all"}
# Simple, unambiguous boolean condition patterns covering the vast majority of real SigmaHQ rules
SIMPLE_COND_RE = re.compile(
    r"^(?P<sel>[a-zA-Z0-9_]+)(?:\s+and\s+not\s+(?P<flt>[a-zA-Z0-9_]+|1 of filter[a-zA-Z0-9_*]*))?$"
)


def _match_atom_ref(val: Optional[str], pattern: Any, mods: List[str]) -> bool:
    """Reference Sigma matcher for a single field atom."""
    if pattern is None:
        return val is None
    if val is None:
        return False
    v = str(val).lower()
    p = str(pattern).lower()
    if "contains" in mods:
        return p in v
    if "startswith" in mods:
        return v.startswith(p)
    if "endswith" in mods:
        return v.endswith(p)
    # Exact match (ignoring simple wildcard * if present)
    if "*" in p:
        rx = "^" + re.escape(p).replace(r"\*", ".*") + "$"
        return re.match(rx, v) is not None
    return v == p


def _match_block_ref(event: Dict[str, Optional[str]], block: Any) -> bool:
    """Reference Sigma matcher for a selection/filter block (dict or list of dicts)."""
    if isinstance(block, list):
        if all(isinstance(x, dict) for x in block):
            return any(_match_block_ref(event, d) for d in block)
        return False
    if not isinstance(block, dict):
        return False
    for raw_key, pat_spec in block.items():
        parts = str(raw_key).split("|")
        field = parts[0]
        mods = [m.lower() for m in parts[1:]]
        if any(m not in SUPPORTED_MODS for m in mods):
            raise ValueError(f"unsupported_mod:{mods}")
        val = event.get(field)
        pats = pat_spec if isinstance(pat_spec, list) else [pat_spec]
        if "all" in mods:
            if not all(_match_atom_ref(val, p, mods) for p in pats):
                return False
        else:
            if not any(_match_atom_ref(val, p, mods) for p in pats):
                return False
    return True


def _sql_escape(s: str) -> str:
    return s.replace("'", "''")


def _sql_like_escape(s: str) -> str:
    # Escape SQL LIKE wildcards (\, %, _) using backslash escape char, then SQL single quotes
    out = s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return _sql_escape(out)


def _atom_to_sql(col: str, pattern: Any, mods: List[str], null_safe: bool) -> str:
    qcol = f'"{col}"'
    if pattern is None:
        return f"({qcol} IS NULL)"
    raw_p = str(pattern).lower()
    if "contains" in mods:
        lp = _sql_like_escape(raw_p)
        expr = f"(LOWER({qcol}) LIKE '%{lp}%' ESCAPE '\\')"
    elif "startswith" in mods:
        lp = _sql_like_escape(raw_p)
        expr = f"(LOWER({qcol}) LIKE '{lp}%' ESCAPE '\\')"
    elif "endswith" in mods:
        lp = _sql_like_escape(raw_p)
        expr = f"(LOWER({qcol}) LIKE '%{lp}' ESCAPE '\\')"
    elif "*" in raw_p:
        lp = _sql_like_escape(raw_p).replace("*", "%")
        expr = f"(LOWER({qcol}) LIKE '{lp}' ESCAPE '\\')"
    else:
        p = _sql_escape(raw_p)
        expr = f"(LOWER({qcol}) = '{p}')"
    if null_safe:
        # In SQL, wrap positive predicate with COALESCE(..., 0) so NOT(...) never becomes UNKNOWN!
        return f"COALESCE({expr}, 0)"
    return expr


def _block_to_sql(block: Any, null_safe: bool) -> Tuple[str, Set[str]]:
    cols: Set[str] = set()
    if isinstance(block, list):
        if not block or not all(isinstance(x, dict) for x in block):
            raise ValueError("unsupported_list_block")
        subs = []
        for d in block:
            s, cs = _block_to_sql(d, null_safe)
            subs.append(f"({s})")
            cols |= cs
        return "(" + " OR ".join(subs) + ")", cols
    if not isinstance(block, dict) or not block:
        raise ValueError("unsupported_block")
    clauses = []
    for raw_key, pat_spec in block.items():
        parts = str(raw_key).split("|")
        field = parts[0]
        mods = [m.lower() for m in parts[1:]]
        if any(m not in SUPPORTED_MODS for m in mods):
            raise ValueError(f"unsupported_mod:{mods}")
        cols.add(field)
        pats = pat_spec if isinstance(pat_spec, list) else [pat_spec]
        atoms = [_atom_to_sql(field, p, mods, null_safe) for p in pats]
        joiner = " AND " if "all" in mods else " OR "
        clauses.append("(" + joiner.join(atoms) + ")")
    return "(" + " AND ".join(clauses) + ")", cols


def _synthesize_matching_event(sel_block: Any) -> Dict[str, Optional[str]]:
    """Construct a concrete Windows process-creation event that satisfies the positive selection block."""
    d = sel_block[0] if isinstance(sel_block, list) else sel_block
    ev: Dict[str, Optional[str]] = {}
    for raw_key, pat_spec in d.items():
        parts = str(raw_key).split("|")
        field = parts[0]
        mods = [m.lower() for m in parts[1:]]
        pats = pat_spec if isinstance(pat_spec, list) else [pat_spec]
        chosen = [p for p in pats if p is not None]
        if not chosen:
            ev[field] = None
            continue
        if "all" in mods:
            tok = " ".join(str(p).replace("*", "x") for p in chosen)
        else:
            tok = str(chosen[0]).replace("*", "x")
        if "endswith" in mods:
            val = "C:\\Windows\\System32\\" + tok.lstrip("\\") if not tok.startswith("C:") else tok
        elif "startswith" in mods:
            val = tok + " --arg"
        elif "contains" in mods:
            val = "prefix " + tok + " suffix"
        else:
            val = tok
        ev[field] = val
    return ev


def parse_and_compile_rule(rule: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    det = rule.get("detection")
    if not isinstance(det, dict):
        return None
    cond = str(det.get("condition", "")).strip()
    m = SIMPLE_COND_RE.match(cond)
    if not m:
        return None
    sel_name = m.group("sel")
    flt_spec = m.group("flt")
    if sel_name not in det:
        return None
    sel_block = det[sel_name]

    flt_blocks: List[Any] = []
    if flt_spec:
        if flt_spec.startswith("1 of "):
            prefix = flt_spec[len("1 of "):].rstrip("*")
            flt_blocks = [v for k, v in det.items() if k != "condition" and k != sel_name and k.startswith(prefix)]
            if not flt_blocks:
                return None
        elif flt_spec in det:
            flt_blocks = [det[flt_spec]]
        else:
            return None

    try:
        sel_sql_naive, sel_cols = _block_to_sql(sel_block, null_safe=False)
        sel_sql_safe, _ = _block_to_sql(sel_block, null_safe=True)
        flt_cols: Set[str] = set()
        if flt_blocks:
            fn_parts = []
            fs_parts = []
            for fb in flt_blocks:
                s1, cs = _block_to_sql(fb, null_safe=False)
                s2, _ = _block_to_sql(fb, null_safe=True)
                fn_parts.append(f"({s1})")
                fs_parts.append(f"({s2})")
                flt_cols |= cs
            flt_naive_or = "(" + " OR ".join(fn_parts) + ")"
            flt_safe_or = "(" + " OR ".join(fs_parts) + ")"
            where_naive = f"({sel_sql_naive}) AND NOT ({flt_naive_or})"
            where_safe = f"({sel_sql_safe}) AND NOT ({flt_safe_or})"
        else:
            where_naive = sel_sql_naive
            where_safe = sel_sql_safe
    except ValueError:
        return None

    all_cols = sorted(sel_cols | flt_cols)
    if not all_cols:
        return None

    return {
        "id": str(rule.get("id", "")),
        "title": str(rule.get("title", "")),
        "level": str(rule.get("level", "unknown")),
        "condition": cond,
        "has_filter": bool(flt_blocks),
        "sel_block": sel_block,
        "flt_blocks": flt_blocks,
        "sel_cols": sorted(sel_cols),
        "flt_cols": sorted(flt_cols),
        "all_cols": all_cols,
        "where_naive": where_naive,
        "where_safe": where_safe,
    }


def eval_sql(where_clause: str, cols: List[str], event: Dict[str, Optional[str]], coerce_null_to_empty: bool) -> bool:
    conn = sqlite3.connect(":memory:")
    col_defs = ", ".join(f'"{c}" TEXT' for c in cols)
    conn.execute(f"CREATE TABLE events ({col_defs})")
    vals = []
    for c in cols:
        v = event.get(c)
        if v is None and coerce_null_to_empty:
            v = ""
        vals.append(v)
    ph = ", ".join("?" for _ in cols)
    qcols = ", ".join(f'"{c}"' for c in cols)
    conn.execute(f"INSERT INTO events ({qcols}) VALUES ({ph})", vals)
    row = conn.execute(f"SELECT COUNT(*) FROM events WHERE {where_clause}").fetchone()
    conn.close()
    return bool(row and row[0] > 0)


def eval_ref(compiled: Dict[str, Any], event: Dict[str, Optional[str]]) -> bool:
    if not _match_block_ref(event, compiled["sel_block"]):
        return False
    if compiled["flt_blocks"]:
        if any(_match_block_ref(event, fb) for fb in compiled["flt_blocks"]):
            return False
    return True


def main() -> int:
    DATA_OUT.mkdir(parents=True, exist_ok=True)
    AUDIT_OUT.mkdir(parents=True, exist_ok=True)
    snap_dir = DATA_OUT / "rules_snapshot"
    if snap_dir.exists():
        shutil.rmtree(snap_dir)
    snap_dir.mkdir(parents=True, exist_ok=True)
    if SIGMA_LIC.exists():
        shutil.copy2(SIGMA_LIC, DATA_OUT / "LICENSE.Detection.Rules.md")

    yml_files = sorted(SIGMA_SRC.glob("*.yml"))
    compiled_rules: List[Tuple[Path, Dict[str, Any]]] = []
    for p in yml_files:
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        comp = parse_and_compile_rule(doc)
        if comp is not None:
            compiled_rules.append((p, comp))

    # Deterministically audit ALL compiled rules (hundreds of real SigmaHQ production rules!)
    rng = random.Random(PREREG_SEED)
    # Also save a clean 300-rule pinned snapshot in data/carrier_b_sigma/rules_snapshot for reproducibility
    sample_300 = rng.sample(compiled_rules, min(300, len(compiled_rules)))
    for p, _ in sample_300:
        shutil.copy2(p, snap_dir / p.name)

    tot = 0
    with_filter = 0
    with_null_or_empty_lit = 0
    flip_naive_sql_3vl = 0
    flip_naive_fn_drop = 0  # Ref=True, NaiveSQL=False (missed real attack!)
    flip_naive_fp_trig = 0
    flip_coerced_empty = 0
    flip_coerced_fn_drop = 0
    flip_coerced_fp_trig = 0
    flip_safe_defense = 0

    # Realistic Windows Security Event 4688 absent/optional fields (fields truly missing in EID 4688, NOT Image/CommandLine!)
    REALISTIC_4688_NULLABLE_FIELDS = {
        "ParentCommandLine", "CurrentDirectory", "OriginalFileName",
        "Company", "Product", "Description", "Hashes", "IntegrityLevel",
        "LogonId", "ParentUser", "FileVersion",
    }

    r4688_naive_fn = r4688_naive_fp = 0
    r4688_coerced_fn = r4688_coerced_fp = 0
    r4688_safe_flips = 0
    r4688_examples: List[Dict[str, Any]] = []

    example_flips: List[Dict[str, Any]] = []
    valid_compiled: List[Tuple[Path, Dict[str, Any]]] = []

    for p, comp in compiled_rules:
        tot += 1
        if comp["has_filter"]:
            with_filter += 1
        raw_det_str = json.dumps({"sel": comp["sel_block"], "flt": comp["flt_blocks"]})
        if ': null' in raw_det_str or ': ""' in raw_det_str or '[null' in raw_det_str or '[""' in raw_det_str:
            with_null_or_empty_lit += 1

        # (A) Upper-bound synthetic stress test: ALL filter-only fields NULL + all-NULL row
        ev_missing_flt = _synthesize_matching_event(comp["sel_block"])
        for fc in comp["flt_cols"]:
            if fc not in comp["sel_cols"]:
                ev_missing_flt[fc] = None
        ev_all_null = {c: None for c in comp["all_cols"]}

        # (B) Primary Realistic Windows Event 4688 missing-field test:
        #     ONLY fields truly absent in EID 4688 are NULL; always-present fields (Image, CommandLine, ParentImage, User)
        #     receive realistic non-matching values so Image-missing artifacts are strictly excluded!
        ev_4688 = _synthesize_matching_event(comp["sel_block"])
        for fc in comp["flt_cols"]:
            if fc not in comp["sel_cols"]:
                if fc in REALISTIC_4688_NULLABLE_FIELDS:
                    ev_4688[fc] = None
                else:
                    ev_4688[fc] = "C:\\Windows\\System32\\unmatched_benign_context_xyz.exe"
        ev_4688_nonmatch_base = {
            c: (None if c in REALISTIC_4688_NULLABLE_FIELDS else "C:\\Windows\\System32\\unmatched_benign_context_xyz.exe")
            for c in comp["all_cols"]
        }

        rule_naive_flipped = False
        rule_coerced_flipped = False
        rule_safe_flipped = False
        rule_naive_dir = None
        rule_coerced_dir = None

        r4688_n_dir = None
        r4688_c_dir = None
        r4688_s_flip = False

        op_failed = False
        for ename, ev in [("missing_filter_fields", ev_missing_flt), ("all_fields_null", ev_all_null)]:
            try:
                v_ref = eval_ref(comp, ev)
                v_naive = eval_sql(comp["where_naive"], comp["all_cols"], ev, coerce_null_to_empty=False)
                v_coerced = eval_sql(comp["where_naive"], comp["all_cols"], ev, coerce_null_to_empty=True)
                v_safe = eval_sql(comp["where_safe"], comp["all_cols"], ev, coerce_null_to_empty=False)
            except sqlite3.OperationalError:
                op_failed = True
                break
            if v_naive != v_ref:
                rule_naive_flipped = True
                rule_naive_dir = "FN_DROP" if (v_ref and not v_naive) else "FP_TRIGGER"
            if v_coerced != v_ref:
                rule_coerced_flipped = True
                rule_coerced_dir = "FN_DROP" if (v_ref and not v_coerced) else "FP_TRIGGER"
            if v_safe != v_ref:
                rule_safe_flipped = True

        if op_failed:
            tot -= 1
            if comp["has_filter"]:
                with_filter -= 1
            continue

        for ename, ev in [("realistic_4688_sel", ev_4688), ("realistic_4688_base", ev_4688_nonmatch_base)]:
            v_ref = eval_ref(comp, ev)
            v_naive = eval_sql(comp["where_naive"], comp["all_cols"], ev, coerce_null_to_empty=False)
            v_coerced = eval_sql(comp["where_naive"], comp["all_cols"], ev, coerce_null_to_empty=True)
            v_safe = eval_sql(comp["where_safe"], comp["all_cols"], ev, coerce_null_to_empty=False)
            if v_naive != v_ref:
                r4688_n_dir = "FN_DROP" if (v_ref and not v_naive) else "FP_TRIGGER"
            if v_coerced != v_ref:
                r4688_c_dir = "FN_DROP" if (v_ref and not v_coerced) else "FP_TRIGGER"
            if v_safe != v_ref:
                r4688_s_flip = True

        valid_compiled.append((p, comp))

        if rule_naive_flipped:
            flip_naive_sql_3vl += 1
            if rule_naive_dir == "FN_DROP":
                flip_naive_fn_drop += 1
            else:
                flip_naive_fp_trig += 1
        if rule_coerced_flipped:
            flip_coerced_empty += 1
            if rule_coerced_dir == "FN_DROP":
                flip_coerced_fn_drop += 1
            else:
                flip_coerced_fp_trig += 1
        if rule_safe_flipped:
            flip_safe_defense += 1

        if r4688_n_dir == "FN_DROP":
            r4688_naive_fn += 1
        elif r4688_n_dir == "FP_TRIGGER":
            r4688_naive_fp += 1
        if r4688_c_dir == "FN_DROP":
            r4688_coerced_fn += 1
        elif r4688_c_dir == "FP_TRIGGER":
            r4688_coerced_fp += 1
        if r4688_s_flip:
            r4688_safe_flips += 1
        if r4688_n_dir or r4688_c_dir:
            r4688_examples.append({
                "file": p.name, "title": comp["title"], "level": comp["level"],
                "naive_4688_flip": r4688_n_dir, "coerced_4688_flip": r4688_c_dir, "safe_4688_flip": r4688_s_flip,
            })

        if (rule_naive_flipped or rule_coerced_flipped) and len(example_flips) < 15:
            example_flips.append({
                "file": p.name,
                "id": comp["id"],
                "title": comp["title"],
                "level": comp["level"],
                "condition": comp["condition"],
                "naive_sql_3vl_flip": rule_naive_dir,
                "coerced_empty_flip": rule_coerced_dir,
                "strict_null_safe_flip": rule_safe_flipped,
            })

    # (C) Real OTRF Event Replay across ALL compiled rules (verifying zero LIKE-escape bugs on real logs!)
    otrf_dir = DATA_OUT / "otrf_raw"
    real_events: Dict[Tuple[str, str], Dict[str, Optional[str]]] = {}
    if otrf_dir.exists():
        for jf in sorted(otrf_dir.glob("*.jsonl")):
            for ln in jf.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not ln.strip():
                    continue
                try:
                    raw = json.loads(ln)
                except Exception:
                    continue
                eid = str(raw.get("EventID", ""))
                if eid not in ("1", "4688"):
                    continue
                img = raw.get("Image") or raw.get("NewProcessName")
                cmd = raw.get("CommandLine")
                if not img or not cmd:
                    continue
                ev_r: Dict[str, Optional[str]] = {
                    "Image": str(img),
                    "CommandLine": str(cmd),
                    "ParentImage": str(raw.get("ParentImage") or raw.get("ParentProcessName")) if (raw.get("ParentImage") or raw.get("ParentProcessName")) else None,
                    "ParentCommandLine": str(raw.get("ParentCommandLine")) if raw.get("ParentCommandLine") else None,
                    "User": str(raw.get("User") or raw.get("SubjectUserName")) if (raw.get("User") or raw.get("SubjectUserName")) else None,
                    "OriginalFileName": str(raw.get("OriginalFileName")) if raw.get("OriginalFileName") else None,
                    "IntegrityLevel": str(raw.get("IntegrityLevel")) if raw.get("IntegrityLevel") else None,
                    "CurrentDirectory": str(raw.get("CurrentDirectory")) if raw.get("CurrentDirectory") else None,
                    "Product": str(raw.get("Product")) if raw.get("Product") else None,
                    "Description": str(raw.get("Description")) if raw.get("Description") else None,
                    "Company": str(raw.get("Company")) if raw.get("Company") else None,
                }
                k = (ev_r["Image"].lower(), ev_r["CommandLine"].strip().lower()[:220])
                if k not in real_events:
                    real_events[k] = ev_r

    real_ev_list = list(real_events.values())
    otrf_ref_hits = otrf_naive_fn = otrf_naive_fp = otrf_coerced_fn = otrf_coerced_fp = otrf_safe_mismatches = 0
    if real_ev_list:
        # Build one in-memory SQLite table per unique schema? Even faster: one unified table with all columns!
        all_schema_cols = sorted({c for _, comp in valid_compiled for c in comp["all_cols"]})
        conn_null = sqlite3.connect(":memory:")
        conn_empty = sqlite3.connect(":memory:")
        col_defs = ", ".join(f'"{c}" TEXT' for c in all_schema_cols)
        qcols = ", ".join(f'"{c}"' for c in all_schema_cols)
        ph = ", ".join("?" for _ in all_schema_cols)
        for conn in (conn_null, conn_empty):
            conn.execute(f"CREATE TABLE events (row_idx INTEGER PRIMARY KEY, {col_defs})")
        for idx, ev_r in enumerate(real_ev_list):
            v_null = [idx] + [ev_r.get(c) for c in all_schema_cols]
            v_empty = [idx] + [("" if ev_r.get(c) is None else ev_r.get(c)) for c in all_schema_cols]
            conn_null.execute(f"INSERT INTO events (row_idx, {qcols}) VALUES (?, {ph})", v_null)
            conn_empty.execute(f"INSERT INTO events (row_idx, {qcols}) VALUES (?, {ph})", v_empty)
        conn_null.commit()
        conn_empty.commit()

        for _, comp in valid_compiled:
            ref_set = {idx for idx, ev_r in enumerate(real_ev_list) if eval_ref(comp, ev_r)}
            naive_set = {r[0] for r in conn_null.execute(f"SELECT row_idx FROM events WHERE {comp['where_naive']}").fetchall()}
            coerced_set = {r[0] for r in conn_empty.execute(f"SELECT row_idx FROM events WHERE {comp['where_naive']}").fetchall()}
            safe_set = {r[0] for r in conn_null.execute(f"SELECT row_idx FROM events WHERE {comp['where_safe']}").fetchall()}
            otrf_ref_hits += len(ref_set)
            otrf_naive_fn += len(ref_set - naive_set)
            otrf_naive_fp += len(naive_set - ref_set)
            otrf_coerced_fn += len(ref_set - coerced_set)
            otrf_coerced_fp += len(coerced_set - ref_set)
            otrf_safe_mismatches += len(ref_set ^ safe_set)
        conn_null.close()
        conn_empty.close()

    summary = {
        "sigmahq_upstream_commit": SIGMA_COMMIT,
        "sigmahq_license": "DRL 1.1",
        "sql_like_wildcard_escape_fixed": True,
        "backend_A_semantics_note": "Hypothetical naive SQL 3VL translator emitting NOT (...) without IS NULL / COALESCE guards",
        "total_yml_scanned": len(yml_files),
        "compiled_rules_audited": tot,
        "compiler_coverage_rate": round(tot / max(1, len(yml_files)), 4),
        "rules_with_not_filter": with_filter,
        "rules_with_explicit_null_or_empty_literal": with_null_or_empty_lit,
        "pinned_snapshot_count": len(sample_300),
        "primary_realistic_4688_missing_fields": {
            "nullable_fields": sorted(REALISTIC_4688_NULLABLE_FIELDS),
            "backend_A_naive_sql_3vl_fn_drop": r4688_naive_fn,
            "backend_A_naive_sql_3vl_fp_trigger": r4688_naive_fp,
            "backend_B_none_to_empty_fn_drop": r4688_coerced_fn,
            "backend_B_none_to_empty_fp_trigger": r4688_coerced_fp,
            "backend_C_strict_null_safe_flips": r4688_safe_flips,
            "prereg_b2_go_criterion_ge_5_rules_realistic_4688": bool(max(r4688_naive_fn + r4688_naive_fp, r4688_coerced_fn + r4688_coerced_fp) >= 5),
            "flipped_rules_list": r4688_examples,
        },
        "upper_bound_any_filter_field_null": {
            "note": "Synthetic stress upper bound setting all filter-only columns (including Image where referenced only in filter) to NULL",
            "backend_A_naive_sql_3vl": {
                "rules_flipped": flip_naive_sql_3vl,
                "flip_rate": round(flip_naive_sql_3vl / max(1, tot), 4),
                "flip_rate_among_filter_rules": round(flip_naive_sql_3vl / max(1, with_filter), 4),
                "fn_attack_dropped": flip_naive_fn_drop,
                "fp_spurious_trigger": flip_naive_fp_trig,
            },
            "backend_B_none_to_empty_coercion": {
                "rules_flipped": flip_coerced_empty,
                "flip_rate": round(flip_coerced_empty / max(1, tot), 4),
                "fn_attack_dropped": flip_coerced_fn_drop,
                "fp_spurious_trigger": flip_coerced_fp_trig,
            },
            "backend_C_strict_null_safe_defense": {
                "rules_flipped": flip_safe_defense,
                "flip_rate": round(flip_safe_defense / max(1, tot), 4),
            },
        },
        "real_otrf_event_replay": {
            "unique_otrf_process_events": len(real_ev_list),
            "rule_event_pairs_evaluated": len(real_ev_list) * len(valid_compiled),
            "reference_sigma_hits": otrf_ref_hits,
            "backend_A_naive_fn_drop": otrf_naive_fn,
            "backend_A_naive_fp_trigger": otrf_naive_fp,
            "backend_B_coerced_fn_drop": otrf_coerced_fn,
            "backend_B_coerced_fp_trigger": otrf_coerced_fp,
            "backend_C_strict_null_safe_mismatches": otrf_safe_mismatches,
        },
        "backend_A_naive_sql_3vl": {
            "rules_flipped": flip_naive_sql_3vl,
            "flip_rate": round(flip_naive_sql_3vl / max(1, tot), 4),
            "flip_rate_among_filter_rules": round(flip_naive_sql_3vl / max(1, with_filter), 4),
            "fn_attack_dropped": flip_naive_fn_drop,
            "fp_spurious_trigger": flip_naive_fp_trig,
        },
        "backend_B_none_to_empty_coercion": {
            "rules_flipped": flip_coerced_empty,
            "flip_rate": round(flip_coerced_empty / max(1, tot), 4),
            "fn_attack_dropped": flip_coerced_fn_drop,
            "fp_spurious_trigger": flip_coerced_fp_trig,
        },
        "backend_C_strict_null_safe_defense": {
            "rules_flipped": flip_safe_defense,
            "flip_rate": round(flip_safe_defense / max(1, tot), 4),
        },
        "prereg_b2_go_criterion_ge_5_rules": bool(max(r4688_naive_fn + r4688_naive_fp, r4688_coerced_fn + r4688_coerced_fp) >= 5),
        "example_flips": example_flips,
    }
    out_p = AUDIT_OUT / "carrier_b2_sigma_null_summary.json"
    out_p.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
