"""Mette la stessa versione in pagina, script e dati, così il browser non mescola file vecchi e nuovi."""
import hashlib
import json
from pathlib import Path

SEGNO = "__VERSIONE__"


def versiona(sito):
    file = [sito / n for n in ("index.html", "stile.css", "app.js")]
    v = hashlib.sha256(b"".join(f.read_bytes() for f in file)).hexdigest()[:12]
    for f in file:
        f.write_text(f.read_text().replace(SEGNO, v))
    oggi = sito / "dati/oggi.json"
    oggi.write_text(json.dumps({**json.loads(oggi.read_text()), "versione": v}, ensure_ascii=False, separators=(",", ":")))
    return v


if __name__ == "__main__":
    print("versione", versiona(Path(__file__).resolve().parent.parent / "sito"))
