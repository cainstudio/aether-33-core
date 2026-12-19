from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence, Tuple

_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def tokenize(text: str) -> List[str]:
    return _TOKEN_RE.findall((text or "").lower())


@dataclass
class BM25Index:
    """A small deterministic BM25 index over in-memory documents."""

    k1: float = 1.5
    b: float = 0.75

    def score(self, query: str, docs: Sequence[Tuple[str, str]]) -> List[Dict[str, object]]:
        """Score docs (id, text) against query.

        Returns hits sorted by (-score, doc_id) for deterministic ordering.
        Only documents with score > 0 are returned.
        """
        q_terms = tokenize(query)
        if not q_terms or not docs:
            return []

        doc_tokens: Dict[str, List[str]] = {doc_id: tokenize(text) for doc_id, text in docs}
        N = len(docs)
        avgdl = sum(len(toks) for toks in doc_tokens.values()) / N if N else 0.0

        # document frequencies
        df: Dict[str, int] = {}
        for term in set(q_terms):
            df[term] = sum(1 for toks in doc_tokens.values() if term in toks)

        results = []
        for doc_id, toks in doc_tokens.items():
            if not toks:
                continue
            dl = len(toks)
            tf: Dict[str, int] = {}
            for t in toks:
                tf[t] = tf.get(t, 0) + 1
            score = 0.0
            matched: List[str] = []
            for term in q_terms:
                f = tf.get(term, 0)
                if f <= 0:
                    continue
                matched.append(term)
                n_q = df.get(term, 0)
                # standard BM25 idf with +1 smoothing to avoid negative for very common terms
                idf = math.log(1 + (N - n_q + 0.5) / (n_q + 0.5))
                denom = f + self.k1 * (1 - self.b + self.b * (dl / avgdl)) if avgdl else f + self.k1
                score += idf * ((f * (self.k1 + 1)) / denom)
            if score > 0:
                # deterministic unique matched terms preserving query order
                seen = set()
                matched_unique = []
                for t in matched:
                    if t not in seen:
                        seen.add(t)
                        matched_unique.append(t)
                results.append({
                    "memory_id": doc_id,
                    "score": round(score, 4),
                    "matched_terms": matched_unique,
                })
        results.sort(key=lambda r: (-float(r["score"]), str(r["memory_id"])))
        return results
