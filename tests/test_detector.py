import sys
from pathlib import Path

import numpy as np
import torch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from wafml.detector import STRIDE, Detector, windows
from wafml.model import MAX_LEN, CharCNN


def test_windows_cover_everything():
    for n in (1, MAX_LEN, MAX_LEN + 1, 1257, 5000):
        t = "".join(chr(97 + i % 26) for i in range(n))
        w = windows(t)
        assert all(len(x) <= MAX_LEN for x in w) and w[0] == t[:MAX_LEN] and t.endswith(w[-1])


def test_short_payload_never_cut():
    for pos in range(0, 2000, 37):
        p = "#" * STRIDE
        t = "a" * pos + p + "b" * 900
        assert any(p in w for w in windows(t))


def test_batching_does_not_change_scores():
    torch.manual_seed(0)
    d = Detector([CharCNN()])
    texts = ["a", "hello world" * 9, "x" * 700, "y" * 2000]
    assert np.allclose(d.score(texts), [d.score([t])[0] for t in texts], atol=1e-5)
