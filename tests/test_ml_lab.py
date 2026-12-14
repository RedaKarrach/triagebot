"""Part 2 tests - your candidates, architectures and selection rules.  Run: pytest -q tests/test_ml_lab.py"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
torch = pytest.importorskip("torch")
from sklearn.model_selection import ParameterGrid  # noqa: E402

from ml_lab import deep, selection, supervised, unsupervised  # noqa: E402
from triagebot.ml import seqnets  # noqa: E402


# ---------------------------------------------------------------- S1 supervised candidates
class TestS1Supervised:
    def test_three_different_classifiers(self):
        c = supervised.candidates()
        kinds = {type(p.steps[-1][1]).__name__ for p, _ in c.values()}
        assert len(c) >= 3 and len(kinds) >= 3, f"need >= 3 different classifier types, got {kinds}"

    def test_each_is_tuned(self):
        tuned = [n for n, (_, g) in supervised.candidates().items() if len(list(ParameterGrid(g))) >= 2]
        assert len(tuned) >= 3, "at least 3 candidates need a grid with >= 2 points"

    def test_grids_match_pipelines(self):
        for name, (p, g) in supervised.candidates().items():
            for params in ParameterGrid(g):
                p.set_params(**params)  # raises if a key does not exist

    def test_outputs_a_score(self):
        for name, (p, _) in supervised.candidates().items():
            clf = p.steps[-1][1]
            assert hasattr(clf, "predict_proba") or hasattr(clf, "decision_function"), name


# ---------------------------------------------------------------- S2 unsupervised candidates
class TestS2Unsupervised:
    def test_three_different_detectors(self):
        c = unsupervised.candidates()
        assert len({type(d).__name__ for d, _ in c.values()}) >= 3

    def test_score_samples_available(self):
        import numpy as np
        X = np.random.default_rng(0).normal(size=(40, 10))
        for name, (d, g) in unsupervised.candidates().items():
            p = list(ParameterGrid(g))[0] if g else {}
            m = d.set_params(**p).fit(X)
            assert m.score_samples(X[:3]).shape == (3,), f"{name}: needs score_samples (LOF: novelty=True)"

    def test_tuned(self):
        assert sum(len(list(ParameterGrid(g))) >= 2 for _, g in unsupervised.candidates().values()) >= 3


# ---------------------------------------------------------------- S3 architectures + configurations
VOCAB, B, WIN = 21, 5, 6


@pytest.mark.parametrize("arch", ["lstm", "gru", "bilstm", "cnn1d"])
def test_S3_architecture_shapes(arch):
    net = seqnets.ARCHITECTURES[arch](VOCAB, 16, 32)
    out = net(torch.randint(0, VOCAB, (B, WIN)))
    assert out.shape == (B, VOCAB)


def test_S3_gru_is_lighter_than_lstm():
    n = lambda m: sum(p.numel() for p in m.parameters())
    assert n(seqnets.GRUNet(VOCAB, 16, 32)) < n(seqnets.LSTMNet(VOCAB, 16, 32))


def test_S3_bilstm_reads_both_directions():
    net = seqnets.BiLSTMNet(VOCAB, 16, 32)
    assert net.rnn.bidirectional and net.out.in_features == 64


def test_S3_cnn_has_no_recurrence():
    net = seqnets.CNN1DNet(VOCAB, 16, 32)
    assert not any(isinstance(m, (torch.nn.LSTM, torch.nn.GRU, torch.nn.RNN)) for m in net.modules())


def test_S3_deep_candidates():
    c = deep.candidates()
    assert len({x["arch"] for x in c}) >= 3, "compare at least 3 architectures"
    assert len({(x.get("window"), x.get("hidden")) for x in c}) >= 2, "tune window and/or hidden size"


# ---------------------------------------------------------------- S4 selection rules (minimum requirements)
SUP = [
    {"candidate": "a", "val_recall_at_1pct": 0.99, "pr_auc": 0.99, "fpr_logs": 0.05, "ms_per_text": 0.1},
    {"candidate": "b", "val_recall_at_1pct": 0.95, "pr_auc": 0.97, "fpr_logs": 0.0, "ms_per_text": 0.2},
    {"candidate": "c", "val_recall_at_1pct": 0.90, "pr_auc": 0.99, "fpr_logs": 0.0, "ms_per_text": 0.1},
]
UNS = [
    {"candidate": "x", "injected_ap": 0.95, "rank_known_suspicious": 17},
    {"candidate": "y", "injected_ap": 0.80, "rank_known_suspicious": 1},
    {"candidate": "z", "injected_ap": 0.60, "rank_known_suspicious": 4},
]
DEEP = [
    {"candidate": "big", "next_event_acc": 0.70, "detection_ap": 0.95, "params": 40000},
    {"candidate": "mid", "next_event_acc": 0.88, "detection_ap": 0.80, "params": 20000},
    {"candidate": "small", "next_event_acc": 0.87, "detection_ap": 0.60, "params": 3000},
]


class TestS4Selection:
    def test_rules_written(self):
        for fam in ("supervised", "unsupervised", "deep"):
            assert len(selection.RULES.get(fam, "")) > 40 and "TODO" not in selection.RULES[fam], fam

    def test_supervised_never_noisy_on_logs(self):
        assert selection.select_best(SUP, "supervised") == "b"

    def test_unsupervised_must_rank_the_real_suspicious_ip(self):
        assert selection.select_best(UNS, "unsupervised") == "y"

    def test_deep_must_have_learnt_normal(self):
        assert selection.select_best(DEEP, "deep") == "mid"
