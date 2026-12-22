"""CVE dall'archivio ufficiale (CVEProject/cvelistV5), KEV da CISA, EPSS da FIRST. Tutto via GitHub."""
import csv
import gzip
import io
import json
import re
import zipfile
from datetime import timedelta

from .rete import esiste_non, scarica

BASE = "https://github.com/CVEProject/cvelistV5/releases/download"
GREZZO = "https://raw.githubusercontent.com"
KEV = f"{GREZZO}/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS = f"{GREZZO}/empiricalsec/epss_scores/main/{{anno}}/epss_scores-{{giorno}}.csv.gz"

GRAVITA = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "bassa"}
ID = re.compile(r"CVE-\d{4}-\d{4,}")
VUOTI = {"", "n/a", "unknown", "none", "unspecified", "*", "-"}


def pulisci(t, massimo=240):
    t = re.sub(r"\s+", " ", t or "").strip()
    return t if len(t) <= massimo else t[:massimo].rsplit(" ", 1)[0] + "…"


def riduci(r):
    """Tiene di un record CVE solo quello che serve al sito."""
    m = r["cveMetadata"]
    if m.get("state") != "PUBLISHED":
        return {"id": m["cveId"], "ritirato": True}
    cna = r["containers"]["cna"]
    voto = None
    sfruttamento = "none"
    for c in [cna, *r["containers"].get("adp", [])]:
        for x in c.get("metrics", []):
            for v in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if voto is None and isinstance(x.get(v), dict) and x[v].get("baseScore") is not None:
                    voto = x[v]
            altro = x.get("other", {})
            if altro.get("type") == "ssvc":
                for o in altro.get("content", {}).get("options", []):
                    sfruttamento = o.get("Exploitation", sfruttamento)
    ogg = [a for a in cna.get("affected", []) if isinstance(a, dict)]
    primo = ogg[0] if ogg else {}
    vend = pulisci(primo.get("vendor"), 60)
    prod = pulisci(primo.get("product"), 80)
    descr = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    return {
        "id": m["cveId"],
        "data": m.get("datePublished", ""),
        "voto": voto["baseScore"] if voto else None,
        "gravita": GRAVITA.get((voto or {}).get("baseSeverity", "").upper(), "senza"),
        "produttore": "" if vend.lower() in VUOTI else vend,
        "prodotto": "" if prod.lower() in VUOTI else prod,
        "titolo": pulisci(cna.get("title") or descr, 160),
        "descrizione": pulisci(descr, 420),
        "sfruttamento": sfruttamento.lower(),
    }


def leggi_zip(dati):
    fuori = []
    with zipfile.ZipFile(io.BytesIO(dati)) as z:
        for i in z.infolist():
            nome = i.filename.rsplit("/", 1)[-1]
            if nome.startswith("CVE-") and nome.endswith(".json") and i.file_size < 20_000_000:
                try:
                    fuori.append(riduci(json.loads(z.read(i))))
                except (KeyError, TypeError, ValueError):
                    continue
    return fuori


def giorno_chiuso(g):
    return leggi_zip(scarica(f"{BASE}/cve_{g}_at_end_of_day/{g}_delta_CVEs_at_end_of_day.zip"))


def giorno_in_corso(adesso):
    """Il pacchetto di ogni ora contiene tutto quello che è cambiato dalla mezzanotte UTC."""
    for ora in range(adesso.hour, -1, -1):
        h = f"{ora:02d}00Z"
        try:
            return leggi_zip(scarica(f"{BASE}/cve_{adesso.date()}_{h}/{adesso.date()}_delta_CVEs_at_{h}.zip"))
        except Exception as e:
            if not esiste_non(e):
                raise
    return []


def finestra(adesso, giorni, cache):
    """Record ridotti degli ultimi giorni; i giorni già chiusi restano nella cache."""
    cache.mkdir(parents=True, exist_ok=True)
    tutti, minimo = {}, (adesso - timedelta(days=giorni + 1)).isoformat()
    attesi = set()
    for n in range(giorni + 1, -1, -1):
        g = (adesso - timedelta(days=n)).date()
        f = cache / f"{g}.json"
        attesi.add(f.name)
        if n and f.exists():
            righe = json.loads(f.read_text())
        else:
            if n == 0:
                righe = giorno_in_corso(adesso)
            else:
                try:
                    righe = giorno_chiuso(g)
                except Exception as e:
                    # Poco dopo la mezzanotte il pacchetto di ieri può non esserci ancora.
                    if n > 1 or not esiste_non(e):
                        raise
                    righe = giorno_in_corso(
                        adesso.replace(hour=23, minute=59) - timedelta(days=1))
                    f = None
                righe = [r for r in righe if r.get("ritirato") or r["data"] >= minimo]
                if f:
                    f.write_text(json.dumps(righe, ensure_ascii=False))
        for r in righe:
            if r.get("ritirato"):
                tutti.pop(r["id"], None)
            elif r["data"] >= minimo:
                tutti[r["id"]] = r
    for f in cache.glob("*.json"):
        if f.name not in attesi:
            f.unlink()
    return tutti


def singolo(cve):
    """Un CVE fuori dalla finestra, per esempio uno vecchio il cui EPSS è salito oggi."""
    if not ID.fullmatch(cve):
        raise ValueError(cve)
    _, anno, num = cve.split("-")
    return riduci(json.loads(scarica(
        f"{GREZZO}/CVEProject/cvelistV5/main/cves/{anno}/{num[:-3]}xxx/{cve}.json", 20_000_000)))


def kev():
    voci = json.loads(scarica(KEV))["vulnerabilities"]
    if len(voci) < 1000:
        raise ValueError("catalogo KEV incompleto")
    return {v["cveID"]: v for v in voci}


def epss(adesso):
    """Gli ultimi due file giornalieri: (giorno, valori, valori del giorno prima)."""
    trovati = []
    for n in range(8):
        g = (adesso - timedelta(days=n)).date()
        try:
            testo = gzip.decompress(scarica(EPSS.format(anno=g.year, giorno=g), 30_000_000)).decode()
        except Exception as e:
            if esiste_non(e):
                continue
            raise
        righe = csv.DictReader(x for x in testo.splitlines() if not x.startswith("#"))
        modello = testo.split(",", 1)[0]
        trovati.append((str(g), {r["cve"]: float(r["epss"]) for r in righe}, modello))
        if len(trovati) == 2:
            break
    if len(trovati) < 2:
        raise ValueError("file EPSS non trovati")
    (g, oggi, m1), (_, ieri, m2) = trovati
    # Se cambia il modello si muovono tutti i valori: il confronto non avrebbe senso.
    return g, oggi, ieri if m1 == m2 else oggi
