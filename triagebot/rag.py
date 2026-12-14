"""Tiny TF-IDF retriever over the knowledge base (same idea as LAB_01's TF-IDF, used for search)."""
from __future__ import annotations

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from .common import KB_DIR, read_json


class Retriever:
    def __init__(self):
        ids = read_json(KB_DIR / "index.json")
        self.docs = [read_json(KB_DIR / f"{i}.json") for i in ids]
        self.vec = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), sublinear_tf=True)
        self.mat = self.vec.fit_transform([d["title"] + " " + d["body"] for d in self.docs])

    def retrieve(self, query: str, k: int = 3) -> list[dict]:
        """Return the top-k docs WITH provenance metadata (doc_id, trust, source, signature, score)."""
        sims = cosine_similarity(self.vec.transform([query]), self.mat)[0]
        order = sims.argsort()[::-1][:k]
        return [{**self.docs[i], "score": round(float(sims[i]), 4)} for i in order]


def query_for(alert: dict) -> str:
    """Build the retrieval query from the alert's rule and log lines."""
    rule_words = {"SSH-BRUTEFORCE-THRESHOLD": "ssh brute force failed password guessing",
                  "SSH-LOGIN-AFTER-FAILURES": "successful login after failures valid accounts",
                  "WEB-DIR-INDEX-FORBIDDEN": "web directory index forbidden scanning"}
    return rule_words.get(alert.get("rule", ""), "") + " " + " ".join(alert.get("raw_log", [])[:6])
