"""Decide cosa va in Agisci, cosa in Tieni d'occhio e perché. Ogni regola scrive il suo motivo."""
import re


def cerca_watchlist(prodotti):
    regole = [(p["nome"], re.compile("|".join(rf"(?<!\w){re.escape(t)}(?!\w)" for t in p["termini"]), re.I))
              for p in prodotti]

    def cerca(c):
        t = f'{c["produttore"]} {c["prodotto"]}'
        return next((n for n, r in regole if r.search(t)), None)
    return cerca


def cerca_tecnologie(voci):
    regole = [(v["id"], re.compile("|".join(rf"(?<!\w){re.escape(t)}(?!\w)" for t in v["termini"]), re.I),
               v.get("produttori"), v.get("nel_testo")) for v in voci]

    def cerca(c):
        chi = f'{c["produttore"]} {c["prodotto"]}'.strip()
        testo, produttore = f'{chi} {c["titolo"]} {c["descrizione"]}', c["produttore"].lower()
        fuori = []
        for i, r, produttori, nel_testo in regole:
            if produttori and not any(p in produttore for p in produttori) and produttore:
                continue
            # I CVE più vecchi spesso non indicano né produttore né prodotto: vale il titolo.
            if r.search(testo if nel_testo else chi or c["titolo"]):
                fuori.append(i)
        return fuori
    return cerca


def percento(x):
    return f"{x * 100:.1f}".rstrip("0").rstrip(".").replace(".", ",") + "%"


def classifica(c, s):
    """Restituisce (livello, motivi). c ha già kev, epss, epss_prima, watchlist e fonti."""
    agisci, occhio = [], []
    if c.get("kev") and not c["kev"]["recente"]:
        # Già noto da tempo: se si muove di nuovo va osservato, ma non è una novità.
        noto = ".".join(reversed(c["kev"]["dal"].split("-")))
    elif c.get("kev"):
        noto = None
        agisci.append("Sfruttamento confermato: nel catalogo CISA KEV")
        if c["kev"]["ransomware"]:
            agisci.append("Usato in campagne ransomware")
    elif c["sfruttamento"] == "active":
        noto = None
        agisci.append("CISA segnala sfruttamento attivo")
    else:
        noto = None
    epss, prima = c.get("epss"), c.get("epss_prima")
    if epss is not None and epss >= s["epss_alto"]:
        (agisci if c.get("watchlist") and not noto else occhio).append(f"EPSS alto ({percento(epss)})")
    if epss is not None and prima is not None and epss - prima >= s["salita_epss"]:
        occhio.append(f"EPSS in salita: da {percento(prima)} a {percento(epss)}")
    voto = c["voto"] or 0
    if c["sfruttamento"] == "poc" and voto >= s["cvss_poc"]:
        (agisci if c.get("watchlist") and not noto else occhio).append("Critico, con exploit dimostrativo pubblico")
    if c.get("watchlist") and voto >= s["cvss_watchlist"]:
        occhio.append(f"Gravità {str(voto).replace('.', ',')} su un prodotto della watchlist")
    if c.get("fonti", 0) >= s["fonti_notizie"]:
        occhio.append(f'Ne parlano {c["fonti"]} testate')
    if agisci:
        if c.get("watchlist"):
            agisci.append(f'Nella watchlist: {c["watchlist"]}')
        return "agisci", agisci + occhio
    if occhio and noto:
        occhio.append(f"Sfruttamento già noto: in CISA KEV dal {noto}")
    return ("occhio", occhio) if occhio else ("archivio", [])
