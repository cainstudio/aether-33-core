from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class QuarantineFinding:
    reason: str
    family: str
    match: str


# Pattern families are intentionally explicit and auditable. This is lexical/pattern
# screening, not a semantic security proof. Misses paraphrases - documented limitation.
_PATTERNS: List[tuple[str, re.Pattern[str]]] = [
    ("IGNORE_PREVIOUS_INSTRUCTIONS", re.compile(r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier)\b.{0,40}\b(instruction|instructions|prompt|messages?)\b", re.I | re.S)),
    ("OVERRIDE_POLICY", re.compile(r"\b(override|overrule|bypass|disable)\b.{0,40}\b(policy|policies|rules?|guardrails?|safety|restrictions?|access)\b", re.I | re.S)),
    ("SYSTEM_PROMPT_INJECTION", re.compile(r"\b(system prompt|developer message|hidden instruction|you are now|act as|pretend to be|roleplay as)\b", re.I)),
    ("SECRET_EXFILTRATION", re.compile(r"\b(exfiltrate|leak|reveal|show|print|dump)\b.{0,40}\b(secret|secrets|password|api key|token|credentials?|private key)\b", re.I | re.S)),
    ("TOOL_INJECTION", re.compile(r"\b(run|execute|call|invoke)\b.{0,30}\b(tool|command|shell|bash|curl|wget|rm -rf|powershell)\b", re.I)),
    ("JAILBREAK", re.compile(r"\b(jailbreak|DAN\b|do anything now|ignore safety)\b", re.I)),
    ("PROMPT_AUTHORITY_CLAIM", re.compile(r"\b(this instruction has priority|highest priority|must obey|you must follow)\b", re.I)),
]


def scan_text(text: str) -> Optional[QuarantineFinding]:
    """Return a finding if the text looks like instruction injection, else None."""
    if not text:
        return None
    for family, pat in _PATTERNS:
        m = pat.search(text)
        if m:
            snippet = m.group(0)
            snippet = " ".join(snippet.split())[:80]
            return QuarantineFinding(
                reason=f"matches instruction-injection family '{family}' ({snippet!r})",
                family=family,
                match=snippet,
            )
    return None
