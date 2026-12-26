"""Feed RSS/Atom, interessi e raggruppamento degli articoli che parlano della stessa storia."""
import html
import re
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from .cve import ID, pulisci
from .rete import scarica

COMUNI = set("""a ad ai al alla an and are as at by che con da dal dei del della di e for from gli has have how i il in
into is it its la le lo more new nel nella non of on or over per più si su sulla the that this to un una using via was
what when who why will with after against all can could says said warns warn attack attacks attacker attackers hacker
hackers hack security cyber cyberattack cybersecurity data flaw flaws vulnerability vulnerabilities critical exploited
exploit million users week year update patches patch malware attacchi attacco sicurezza breach breaches breached exposed exposes exposing information
account accounts personal discloses disclosed discloses stolen steal steals members people customers affects affected tied
linked used uses users used flaw bug bugs targeting targets target company companies""".split())


def testo(e):
    t = html.unescape(html.unescape("".join(e.itertext()) if e is not None else ""))
    return re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", t)).strip()


def data(t):
    for f in (parsedate_to_datetime, lambda x: datetime.fromisoformat(x.replace("Z", "+00:00"))):
        try:
            d = f(t.strip())
            return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        except (ValueError, TypeError, IndexError):
            continue
    return None


def leggi_feed(dati, fonte):
    if b"<!ENTITY" in dati[:4000]:
        raise ValueError("feed con entità non ammesse")
    radice = ET.fromstring(dati)
    fuori = []
    for e in radice.iter():
        if e.tag.rsplit("}", 1)[-1] not in ("item", "entry"):
            continue
        campi = {}
        for c in e:
            campi.setdefault(c.tag.rsplit("}", 1)[-1], c)
        l = campi.get("link")
        link = ((l.text or l.get("href") or "") if l is not None else "").strip()
        quando = data(testo(next((campi[k] for k in ("pubDate", "published", "updated", "date") if k in campi), None)))
        titolo = re.sub(r",? \(\w{3}, \w{3} \d+\w*\)$", "", pulisci(testo(campi.get("title")), 220))
        if not titolo or not quando or urlsplit(link).scheme not in ("http", "https"):
            continue
        corpo = testo(campi.get("description", campi.get("summary")))[:1500]
        fuori.append({
            "titolo": titolo, "link": link, "fonte": fonte["nome"], "lingua": fonte["lingua"],
            "data": quando.isoformat(timespec="seconds"),
            "cve": sorted(set(ID.findall(f"{titolo} {corpo}".upper())))[:12],
            "_testo": f"{titolo} {corpo}",
        })
    if not fuori:
        raise ValueError("nessun articolo nel feed")
    return fuori


def trova(t, voci, intere=False):
    """Gli id delle voci di configurazione che compaiono nel testo."""
    minuscolo, ok = t.lower(), []
    for i in voci:
        for x in i.get("notizie", i["termini"]):
            # Le sigle corte devono essere parole intere, i termini lunghi possono continuare.
            fine = r"(?!\w)" if intere or len(x) <= 4 and not x.endswith("-") else ""
            # Con una maiuscola il termine va trovato identico: "AI" non deve scattare su "ai fondi".
            if re.search(rf"(?<!\w){re.escape(x)}{fine}", t if x != x.lower() else minuscolo):
                ok.append(i["id"])
                break
    return ok


FILTRI = {"interessi": False, "settori": False, "paesi": True, "tecnologie": True}


def etichetta(a, testo, voci):
    for campo, intere in FILTRI.items():
        a[campo] = trova(testo, voci[campo], intere)


def scarica_feed(fonti, voci_filtri, escludi=()):
    def uno(f):
        try:
            return f, leggi_feed(scarica(f["url"], 8_000_000, 2, 25), f), None
        except Exception as e:
            return f, [], f"{type(e).__name__}: {e}"[:160]

    articoli, stato = [], []
    with ThreadPoolExecutor(6) as p:
        for f, voci, errore in p.map(uno, fonti):
            voci = [v for v in voci if not any(x in v["titolo"].lower() for x in escludi)]
            for v in voci:
                etichetta(v, v.pop("_testo"), voci_filtri)
            articoli += voci
            stato.append({"nome": f["nome"], "ok": errore is None, "dettaglio": errore or f"{len(voci)} articoli"})
    return articoli, stato


def unisci(vecchi, nuovi, adesso, giorni, voci_filtri):
    for a in vecchi:
        # Raccolti prima che esistesse un filtro: resta solo il titolo per classificarli.
        if any(c not in a for c in FILTRI):
            etichetta(a, a["titolo"], voci_filtri)
    per_link = {a["link"]: a for a in vecchi}
    per_link.update({a["link"]: a for a in nuovi})
    minimo = (adesso - timedelta(days=giorni)).isoformat()
    massimo = (adesso + timedelta(hours=2)).isoformat()
    return sorted((a for a in per_link.values() if minimo <= a["data"] <= massimo),
                  key=lambda a: a["data"], reverse=True)


def parole(t):
    return {p for p in re.findall(r"[a-zà-ÿ0-9][a-zà-ÿ0-9.\-]{2,}", t.lower()) if p not in COMUNI}


# Marchi troppo frequenti per dire che due articoli parlano dello stesso fatto.
MARCHI = {"OpenAI", "ChatGPT", "GitHub", "GitLab", "LinkedIn", "YouTube", "WhatsApp", "PayPal", "SharePoint", "PowerShell",
          "DevOps", "DevSecOps", "JavaScript", "TypeScript", "WordPress", "VMware", "ServiceNow", "CrowdStrike", "SentinelOne",
          "DeepSeek", "McAfee", "FedRAMP", "TikTok", "SaaS", "PaaS", "IaaS", "IoT", "APIs", "CVEs", "SecOps", "CISOs", "LLMs"}


def nomi_propri(t):
    """Nomi come ShinyHunters o LockBit: con una maiuscola interna, di solito identificano la storia."""
    return {p for p in re.findall(r"\b[A-Z][a-z]+[A-Z]\w+", t) if p not in MARCHI}


def stessa_storia(a, b):
    distanza = abs((datetime.fromisoformat(a["data"]) - datetime.fromisoformat(b["data"])).total_seconds())
    if distanza > 4 * 86400:
        return False
    if distanza < 2 * 86400 and nomi_propri(a["titolo"]) & nomi_propri(b["titolo"]):
        return True
    # I riepiloghi settimanali citano tanti CVE: non devono unire storie diverse.
    if len(a["cve"]) <= 3 and len(b["cve"]) <= 3 and set(a["cve"]) & set(b["cve"]):
        return True
    x, y = parole(a["titolo"]), parole(b["titolo"])
    comuni = len(x & y)
    return comuni >= 3 and comuni / min(len(x), len(y)) >= 0.5 or comuni == 2 and comuni / min(len(x), len(y)) >= 0.66


def storie(articoli):
    """Ogni articolo si confronta con il primo della storia, così le catene non si allungano."""
    gruppi = []
    for a in sorted(articoli, key=lambda x: x["data"]):
        for g in gruppi:
            if stessa_storia(g[0], a):
                g.append(a)
                break
        else:
            gruppi.append([a])
    fuori = []
    for g in gruppi:
        fuori.append({
            "titolo": g[0]["titolo"], "link": g[0]["link"], "prima": g[0]["data"], "ultima": g[-1]["data"],
            "fonti": len({a["fonte"] for a in g}),
            **{f: sorted({i for a in g for i in a.get(f, ())}) for f in FILTRI},
            "cve": sorted({c for a in g for c in a["cve"]})[:12],
            "articoli": [{k: a[k] for k in ("titolo", "link", "fonte", "data")} for a in reversed(g)],
        })
    return sorted(fuori, key=lambda s: s["ultima"], reverse=True)
