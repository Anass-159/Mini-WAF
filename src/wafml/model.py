"""CNN 1D au niveau caractère."""
import torch
from torch import nn

MAX_LEN = 768  # quelques requêtes (max 1257) sont tronquées : le WAF devra analyser par fenêtres
PAD, UNK, VOCAB = 0, 1, 258
CLASSES = ["benign", "sqli", "xss"]


def encode(text: str, max_len: int = MAX_LEN) -> list[int]:
    """Minuscules (contre « SeLeCt »), puis un entier par caractère latin-1."""
    ids = [ord(c) + 2 if ord(c) < 256 else UNK for c in text.lower()[:max_len]]
    return ids + [PAD] * (max_len - len(ids))


class CharCNN(nn.Module):
    def __init__(self, emb=32, ch=96, drop=0.3):
        super().__init__()
        # 1. chaque caractère devient un vecteur appris de 32 nombres
        self.emb = nn.Embedding(VOCAB, emb, padding_idx=PAD)
        # 2. trois tailles de filtres : motifs de 3, 5 et 7 caractères
        self.convs = nn.ModuleList(nn.Conv1d(emb, ch, k, padding=k // 2) for k in (3, 5, 7))
        # 3. convolution dilatée : combine les motifs sur un contexte plus large (« union ... select »)
        self.mix = nn.Conv1d(3 * ch, 2 * ch, 5, padding=8, dilation=4)
        self.norm = nn.BatchNorm1d(2 * ch)
        # 4. décision finale
        self.head = nn.Sequential(nn.Dropout(drop), nn.Linear(5 * ch, 128), nn.ReLU(),
                                  nn.Dropout(drop), nn.Linear(128, len(CLASSES)))

    def forward(self, x):
        pad = (x == PAD).unsqueeze(1)
        e = self.emb(x).transpose(1, 2)
        h = torch.cat([torch.relu(c(e)) for c in self.convs], 1)
        g = torch.relu(self.norm(self.mix(h.masked_fill(pad, 0))))
        # Max global : « ce motif apparaît-il quelque part ? », quelle que soit sa position
        pooled = [t.masked_fill(pad, 0).amax(2) for t in (h, g)]
        return self.head(torch.cat(pooled, 1))
