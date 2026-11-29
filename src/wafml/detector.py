"""Détecteur : ensemble de CNN + fenêtres glissantes. Réutilisé par l'évaluation et par le WAF."""
from pathlib import Path

import numpy as np
import torch

from .model import CLASSES, MAX_LEN, PAD, CharCNN, encode

STRIDE = MAX_LEN // 2  # recouvrement de 50 % : un payload de moins de 384 caractères n'est jamais coupé


def windows(text: str) -> list[str]:
    if len(text) <= MAX_LEN:
        return [text]
    starts = list(range(0, len(text) - MAX_LEN, STRIDE)) + [len(text) - MAX_LEN]
    return [text[i:i + MAX_LEN] for i in starts]


class Detector:
    def __init__(self, nets, threshold=0.5, device="cpu"):
        self.nets = [n.to(device).eval() for n in nets]
        self.threshold, self.device = threshold, device

    @classmethod
    def load(cls, path: Path, device="cpu"):
        ck = torch.load(path, map_location=device, weights_only=True)
        nets = []
        for s in ck["states"]:
            n = CharCNN()
            n.load_state_dict(s)
            nets.append(n)
        return cls(nets, ck["threshold"], device)

    @torch.no_grad()
    def probs(self, texts, batch=64):
        """Probabilités (bénin, sqli, xss) : moyenne des réseaux, fenêtre la plus suspecte."""
        flat, owner = [], []
        for i, t in enumerate(texts):
            for w in windows(t):
                flat.append(w)
                owner.append(i)
        out = np.zeros((len(flat), len(CLASSES)), dtype=np.float64)
        order = np.argsort([len(w) for w in flat], kind="stable")
        for a in range(0, len(order), batch):
            idx = order[a:a + batch]
            # Le remplissage est masqué dans le réseau : on peut le rogner sans changer le résultat.
            n = max(1, max(len(flat[j].lower()[:MAX_LEN]) for j in idx))
            x = torch.tensor([encode(flat[j], n) for j in idx], device=self.device)
            out[idx] = sum(torch.softmax(m(x), 1) for m in self.nets).cpu().numpy() / len(self.nets)
        best = np.zeros((len(texts), len(CLASSES)))
        best[:, 0] = 2
        for j, i in enumerate(owner):
            if out[j, 0] < best[i, 0]:
                best[i] = out[j]
        return best

    def score(self, texts):
        return 1 - self.probs(list(texts))[:, 0]
