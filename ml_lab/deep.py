"""S3d - deep candidates for the sequence model (STUDENT SCAFFOLD).

Return a list of configurations; the harness trains each one (next-event prediction) and
measures: next-event top-g accuracy on held-out IPs (did it learn normal behaviour?) and the
average precision of detecting corrupted chunks (one wrong event each) among clean ones.

Keys: arch (lstm | gru | bilstm | cnn1d: write the last three in triagebot/ml/seqnets.py),
window (past events seen), hidden, top_g (how many predictions count as "expected"), emb, epochs.

Requirements (test_S3_deep_candidates): at least 3 architectures, and vary window and/or hidden.
Think: a longer window sees more context but has fewer training examples. Does a
bidirectional model make sense when the window only contains the past?
"""


def candidates() -> list[dict]:
    return [
        # Example (given): the LAB_07 / DeepLog baseline.
        {"arch": "lstm", "window": 4, "hidden": 64, "top_g": 3, "emb": 16, "epochs": 25},
        {"arch": "lstm", "window": 8, "hidden": 64, "top_g": 3, "emb": 16, "epochs": 25},
        {"arch": "lstm", "window": 4, "hidden": 32, "top_g": 3, "emb": 16, "epochs": 25},
        {"arch": "gru", "window": 4, "hidden": 64, "top_g": 3, "emb": 16, "epochs": 25},
        {"arch": "gru", "window": 4, "hidden": 32, "top_g": 3, "emb": 16, "epochs": 25},
        {"arch": "bilstm", "window": 4, "hidden": 64, "top_g": 3, "emb": 16, "epochs": 25},
        {"arch": "cnn1d", "window": 4, "hidden": 64, "top_g": 3, "emb": 16, "epochs": 25},
        {"arch": "cnn1d", "window": 8, "hidden": 64, "top_g": 3, "emb": 16, "epochs": 25},
    ]
