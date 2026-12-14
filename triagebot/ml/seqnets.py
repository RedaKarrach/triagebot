"""Sequence networks for next-event prediction (DeepLog family). STUDENT SCAFFOLD.

Every network maps a window of past event ids (batch, window) to logits over the vocabulary
(batch, vocab) for the NEXT event. Only the past is in the window, so even a bidirectional
model does not see the answer.

  lstm     provided (reference, as in LAB_07)
  gru      TODO S3a
  bilstm   TODO S3b
  cnn1d    TODO S3c
"""
from __future__ import annotations

import torch
import torch.nn as nn


class LSTMNet(nn.Module):
    """Embedding -> LSTM -> last hidden state -> linear. The reference architecture."""

    def __init__(self, vocab: int, emb: int = 16, hidden: int = 64):
        super().__init__()
        self.emb = nn.Embedding(vocab, emb)
        self.rnn = nn.LSTM(emb, hidden, batch_first=True)
        self.out = nn.Linear(hidden, vocab)

    def forward(self, x):
        o, _ = self.rnn(self.emb(x))
        return self.out(o[:, -1, :])


class GRUNet(nn.Module):
    """S3a: same as LSTMNet with nn.GRU (3 gates instead of 4: fewer parameters).
    Layers: self.emb (Embedding), self.rnn (GRU, batch_first=True), self.out (Linear hidden -> vocab).
    forward: logits from the LAST time step."""

    def __init__(self, vocab: int, emb: int = 16, hidden: int = 64):
        super().__init__()
        self.emb = nn.Embedding(vocab, emb)
        self.rnn = nn.GRU(emb, hidden, batch_first=True)
        self.out = nn.Linear(hidden, vocab)

    def forward(self, x):
        o, _ = self.rnn(self.emb(x))
        return self.out(o[:, -1, :])


class BiLSTMNet(nn.Module):
    """S3b: bidirectional LSTM over the window. Layers: self.emb, self.rnn = nn.LSTM(...,
    bidirectional=True), self.out = nn.Linear(2 * hidden, vocab). forward: concatenate the forward
    direction at the LAST step and the backward direction at the FIRST step (each direction has then
    read the whole window), then self.out. Hint: o[..., :hidden] is forward, o[..., hidden:] backward."""

    def __init__(self, vocab: int, emb: int = 16, hidden: int = 64):
        super().__init__()
        self.hidden = hidden
        self.emb = nn.Embedding(vocab, emb)
        self.rnn = nn.LSTM(emb, hidden, batch_first=True, bidirectional=True)
        self.out = nn.Linear(2 * hidden, vocab)

    def forward(self, x):
        o, _ = self.rnn(self.emb(x))
        fwd = o[:, -1, :self.hidden]   # forward direction after reading the whole window
        bwd = o[:, 0, self.hidden:]    # backward direction after reading it right-to-left
        return self.out(torch.cat([fwd, bwd], dim=1))


class CNN1DNet(nn.Module):
    """S3c: temporal convolution, no recurrence. Layers: self.emb, self.conv = nn.Conv1d(emb, hidden,
    kernel_size=3, padding=1), self.out = nn.Linear(hidden, vocab). forward: embed, transpose to
    (batch, emb, time), conv, ReLU, max over time, self.out."""

    def __init__(self, vocab: int, emb: int = 16, hidden: int = 64):
        super().__init__()
        self.emb = nn.Embedding(vocab, emb)
        self.conv = nn.Conv1d(emb, hidden, kernel_size=3, padding=1)
        self.out = nn.Linear(hidden, vocab)

    def forward(self, x):
        h = self.emb(x).transpose(1, 2)          # (batch, emb, time)
        h = torch.relu(self.conv(h))             # (batch, hidden, time)
        return self.out(h.max(dim=2).values)     # max-pool over time


ARCHITECTURES = {"lstm": LSTMNet, "gru": GRUNet, "bilstm": BiLSTMNet, "cnn1d": CNN1DNet}
