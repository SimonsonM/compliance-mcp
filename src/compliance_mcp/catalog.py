# Plain functions behind the MCP tools, so they can be tested (and reused)
# without an MCP client in the loop.
from __future__ import annotations

import re

from .data import CSF_CATEGORIES, CSF_FUNCTIONS, build_index

INDEX = build_index()
FRAMEWORKS = {"csf": "NIST CSF 2.0", "cis": "CIS Controls v8.1", "800-53": "NIST SP 800-53 Rev. 5"}

# A few synonyms people actually type, so "MFA" finds the access-control entries.
SYNONYMS = {
    "mfa": ["authentication", "authenticated", "access"], "2fa": ["authentication"],
    "iam": ["identity", "access", "account"], "pam": ["privilege", "admin", "access"],
    "logs": ["logging", "log", "audit"], "logging": ["log", "audit"], "siem": ["log", "monitoring", "monitor"],
    "patching": ["patched", "vulnerability", "flaw"], "patch": ["patched", "vulnerability"],
    "backup": ["backups", "recovery", "restore"], "backups": ["backup", "recovery", "restore"],
    "vendor": ["supplier", "provider", "supply"], "vendors": ["supplier", "provider", "supply"],
    "third-party": ["supplier", "provider"], "phishing": ["email", "awareness"],
    "encryption": ["encrypt", "data", "protected"], "ir": ["incident"], "pentest": ["penetration"],
}


def normalize_id(raw: str) -> str | None:
    s = raw.strip().upper().replace(" ", "")
    if s in INDEX:
        return s
    m = re.fullmatch(r"(?:CIS-?)?(?:CONTROL-?)?(\d{1,2})", s)
    if m and f"CIS-{int(m.group(1))}" in INDEX:
        return f"CIS-{int(m.group(1))}"
    m = re.fullmatch(r"([A-Z]{2})-?\d+.*", s)  # "AC-2", "IA-2(1)" -> family
    if m and m.group(1) in INDEX:
        return m.group(1)
    return None


def _brief(rec: dict) -> dict:
    return {"id": rec["id"], "framework": rec["framework"], "title": rec["title"], "summary": rec["summary"]}


def search(query: str, framework: str | None = None, limit: int = 8) -> list[dict]:
    words = [w for w in re.findall(r"[a-z0-9-]+", query.lower()) if len(w) > 1]
    terms = set(words)
    for w in words:
        terms.update(SYNONYMS.get(w, []))
    fw = FRAMEWORKS.get((framework or "").lower())
    scored = []
    for rec in INDEX.values():
        if fw and rec["framework"] != fw:
            continue
        title, summary = rec["title"].lower(), rec["summary"].lower()
        score = sum(3 * (t in title) + (t in summary) for t in terms)
        if score:
            scored.append((score, rec["kind"] != "function", rec["id"], rec))
    scored.sort(key=lambda x: (-x[0], not x[1], x[2]))
    return [_brief(r) for *_, r in scored[:limit]]


def get(control_id: str) -> dict | None:
    cid = normalize_id(control_id)
    if not cid:
        return None
    rec = dict(INDEX[cid])
    if rec["kind"] == "function":
        rec["categories"] = [_brief(INDEX[c]) for c in CSF_CATEGORIES if c.startswith(cid + ".")]
    return rec


def crosswalk(control_id: str) -> dict | None:
    """Related controls in the other frameworks, going through CSF categories."""
    cid = normalize_id(control_id)
    if not cid:
        return None
    rec = INDEX[cid]
    if rec["framework"] == "NIST CSF 2.0":
        cats = [cid] if rec["kind"] == "category" else [c for c in CSF_CATEGORIES if c.startswith(cid + ".")]
    else:
        cats = rec["maps_to"]
    related = sorted({x for c in cats for x in INDEX[c].get("mapped_from", []) if x != cid})
    return {
        "control": _brief(rec),
        "csf_categories": [_brief(INDEX[c]) for c in cats],
        "related": [_brief(INDEX[x]) for x in related],
        "note": "Indicative mapping via NIST CSF 2.0 categories, not the official crosswalk. Verify against "
                "NIST's and CIS's published mappings before using in an audit.",
    }


def coverage(implemented: list[str]) -> dict:
    """Which CSF categories are touched by what you have, and which aren't."""
    known, unknown, covered = [], [], set()
    for raw in implemented:
        cid = normalize_id(raw)
        if not cid:
            unknown.append(raw)
            continue
        known.append(cid)
        rec = INDEX[cid]
        if rec["kind"] == "category":
            covered.add(cid)
        elif rec["kind"] == "function":
            covered.update(c for c in CSF_CATEGORIES if c.startswith(cid + "."))
        else:
            covered.update(rec["maps_to"])
    by_function = {}
    for fid, (fname, _) in CSF_FUNCTIONS.items():
        cats = [c for c in CSF_CATEGORIES if c.startswith(fid + ".")]
        gaps = [c for c in cats if c not in covered]
        by_function[fid] = {
            "function": fname,
            "covered": len(cats) - len(gaps),
            "total": len(cats),
            "gaps": [{"id": g, "title": CSF_CATEGORIES[g][0]} for g in gaps],
        }
    total = len(CSF_CATEGORIES)
    return {
        "recognized": known,
        "unrecognized": unknown,
        "csf_categories_covered": f"{len(covered)}/{total}",
        "by_function": by_function,
        "note": "Coverage means a mapped control exists, not that it's effective. It's a starting point for a gap review.",
    }
