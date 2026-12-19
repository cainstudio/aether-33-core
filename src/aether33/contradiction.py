from __future__ import annotations

import re
from typing import Dict, List, Sequence, Tuple

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_NEG = {"not", "no", "never", "none", "without", "disabled", "inactive", "false"}


def _tokens(text: str) -> List[str]:
    return _TOKEN_RE.findall((text or "").lower())


def _negated(tokens: Sequence[str]) -> bool:
    return any(t in _NEG for t in tokens)


def _content_tokens(tokens: Sequence[str]) -> List[str]:
    return [t for t in tokens if t not in _NEG and len(t) > 1]


def detect_contradictions(new_text: str, existing: Sequence[Tuple[str, str]]) -> List[Dict[str, object]]:
    """Detect lexical negation contradictions against existing (id, text) memories.

    Returns contradiction descriptors. Conservative: flags only when non-negation
    token overlap is high and negation polarity differs.
    """
    new_toks = _tokens(new_text)
    new_content = _content_tokens(new_toks)
    if not new_content:
        return []
    new_neg = _negated(new_toks)
    new_set = set(new_content)
    out = []
    for mem_id, text in existing:
        old_toks = _tokens(text)
        old_content = _content_tokens(old_toks)
        if not old_content:
            continue
        old_neg = _negated(old_toks)
        if old_neg == new_neg:
            continue
        old_set = set(old_content)
        inter = new_set & old_set
        union = new_set | old_set
        if not union:
            continue
        similarity = len(inter) / len(union)
        # also require strong coverage of the smaller side
        coverage = len(inter) / max(1, min(len(new_set), len(old_set)))
        if similarity >= 0.6 and coverage >= 0.8:
            out.append({
                "memory_id": mem_id,
                "similarity": round(similarity, 4),
                "resolution": "unresolved",
                "note": "lexical overlap with opposite negation polarity; review, not a verdict",
            })
    # deterministic order
    out.sort(key=lambda x: (-float(x["similarity"]), str(x["memory_id"])))
    return out
