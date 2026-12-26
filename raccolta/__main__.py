"""Raccoglie i dati e scrive i file che il sito legge. Uso: python3 -m raccolta"""
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from . import cve, notizie
from .priorita import cerca_tecnologie, cerca_watchlist, classifica

QUI = Path(__file__).resolve().parent.parent
USCITA = QUI / "sito" / "dati"
LIVELLI = ("critica", "alta", "media", "bassa", "senza")


def leggi(p, altrimenti=None):
    return json.loads(p.read_text()) if p.exists() else altrimenti


def scrivi(p, d, **k):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(d, ensure_ascii=False, **k) + "\n")


def quando(t):
    d = datetime.fromisoformat(t.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def principale():
    cfg = leggi(QUI / "config/impostazioni.json")
    fuso, soglie, giorni = ZoneInfo(cfg["fuso_orario"]), cfg["soglie"], cfg["giorni_finestra"]
    adesso = datetime.now(timezone.utc)
    oggi = adesso.astimezone(fuso).date()
    ieri = str(oggi - timedelta(days=1))
    da_24h = adesso - timedelta(hours=24)
    stato = []

    def fonte(nome, f, vuoto):
        try:
            r = f()
            stato.append({"nome": nome, "ok": True, "dettaglio": ""})
            return r
        except Exception as e:
            print(f"ERRORE {nome}: {type(e).__name__}: {e}", file=sys.stderr)
            stato.append({"nome": nome, "ok": False, "dettaglio": f"{type(e).__name__}: {e}"[:160]})
            return vuoto

    # Senza i CVE non c'è sito: l'errore ferma tutto e resta online la versione precedente.
    fin = cve.finestra(adesso, giorni, QUI / ".cache")
    stato.append({"nome": "Archivio CVE", "ok": True, "dettaglio": f"{len(fin)} CVE"})
    kev = fonte("CISA KEV", cve.kev, {})
    g_epss, epss, epss_ieri = fonte("EPSS", lambda: cve.epss(adesso), (None, {}, {}))

    filtri = {f: leggi(QUI / f"config/{f}.json")[f] for f in notizie.FILTRI}
    cfg_fonti = leggi(QUI / "config/fonti.json")
    nuovi, stato_feed = notizie.scarica_feed(cfg_fonti["notizie"], filtri, cfg_fonti["escludi"])
    stato += stato_feed
    articoli = notizie.unisci(leggi(QUI / "dati/notizie.json", []), nuovi, adesso, cfg["giorni_notizie"], filtri)
    storie = notizie.storie(articoli)
    citati = {}
    for a in articoli:
        if quando(a["data"]) >= da_24h - timedelta(hours=24) and len(a["cve"]) <= 5:
            for c in a["cve"]:
                citati.setdefault(c, set()).add(a["fonte"])

    nella_watchlist = cerca_watchlist(leggi(QUI / "config/watchlist.json")["prodotti"])

    settimana = str(oggi - timedelta(days=7))

    tecnologie_di = cerca_tecnologie(filtri["tecnologie"])

    def completa(c):
        k = kev.get(c["id"])
        c["epss"], c["epss_prima"] = epss.get(c["id"]), epss_ieri.get(c["id"])
        c["kev"] = {"dal": k["dateAdded"], "recente": k["dateAdded"] >= settimana, "ransomware": k["knownRansomwareCampaignUse"] == "Known"} if k else None
        c["tecnologie"] = tecnologie_di(c)
        c["watchlist"] = nella_watchlist(c)
        c["fonti"] = len(citati.get(c["id"], ()))
        c["giorno"] = str(quando(c["data"]).astimezone(fuso).date())
        c["livello"], c["motivi"] = classifica(c, soglie)
        return c

    for c in fin.values():
        completa(c)

    # CVE più vecchi della finestra che si sono mossi adesso.
    recenti_kev = {i for i, k in kev.items() if k["dateAdded"] >= settimana}
    saliti = sorted((i for i in epss if i in epss_ieri and epss[i] - epss_ieri[i] >= soglie["salita_epss"]),
                    key=lambda i: epss_ieri[i] - epss[i])[:40]
    chiacchierati = {i for i, f in citati.items() if len(f) >= soglie["fonti_notizie"]}
    altri = {}
    for i in recenti_kev | set(saliti) | chiacchierati:
        if i in fin:
            continue
        try:
            r = cve.singolo(i)
            if not r.get("ritirato"):
                altri[i] = completa(r)
        except Exception as e:
            print(f"avviso {i}: {e}", file=sys.stderr)
    tutti = {**fin, **altri}

    def ingresso(c):
        """Il giorno in cui il CVE è diventato interessante: ingresso in KEV, movimento EPSS o pubblicazione."""
        d = [c["giorno"]]
        if c["kev"]:
            d.append(c["kev"]["dal"])
            if c["kev"]["recente"]:
                return max(d)
        if c["id"] in saliti:
            d.append(g_epss)
        if c["id"] in chiacchierati:
            d.append(str(oggi))
        return max(d)

    scelti = {"agisci": [], "occhio": []}
    for c in tutti.values():
        if c["livello"] == "archivio":
            continue
        c["dal"] = ingresso(c)
        if c["dal"] < settimana:
            continue
        v = {k: c[k] for k in ("id", "titolo", "descrizione", "produttore", "prodotto", "voto", "gravita", "epss",
                               "epss_prima", "watchlist", "motivi", "giorno", "dal", "tecnologie")}
        v["recente"] = c["dal"] >= ieri
        if c["id"] in kev:
            v["titolo"] = kev[c["id"]]["vulnerabilityName"] or v["titolo"]
        scelti[c["livello"]].append(v)
    for l in scelti.values():
        l.sort(key=lambda c: (c["dal"], c["watchlist"] is not None, c["epss"] or 0, c["voto"] or 0), reverse=True)

    ultime24 = [c for c in fin.values() if quando(c["data"]) >= da_24h]
    conteggi = {}
    for c in fin.values():
        conteggi.setdefault(c["giorno"], Counter())[c["gravita"]] += 1
    per_kev = Counter(k["dateAdded"] for k in kev.values())

    # Il primo giorno della finestra può essere parziale: nello storico entrano solo quelli completi.
    storico = leggi(QUI / "dati/storico.json", {})
    for n in range(giorni):
        g = str(oggi - timedelta(days=n))
        storico[g] = [conteggi.get(g, {}).get(l, 0) for l in LIVELLI]
    storico = dict(sorted(storico.items()))
    scrivi(QUI / "dati/storico.json", storico, indent=0)
    scrivi(QUI / "dati/notizie.json", articoli, indent=0)

    produttori = {}
    for c in fin.values():
        if c["produttore"] and c["giorno"] > settimana:
            produttori.setdefault(c["produttore"], Counter())[c["gravita"]] += 1
    primi = sorted(produttori.items(), key=lambda p: -sum(p[1].values()))[:60]

    scrivi(USCITA / "oggi.json", {
        "aggiornato": adesso.isoformat(timespec="seconds"),
        "oggi": str(oggi), "ieri": ieri, "epss_del": g_epss,
        "nuovi_24h": [sum(c["gravita"] == l for c in ultime24) for l in LIVELLI],
        "agisci": scelti["agisci"], "occhio": scelti["occhio"],
        "andamento": [[g, v, per_kev.get(g, 0)] for g, v in list(storico.items())[-90:]],
        "produttori": [[n, [v[l] for l in LIVELLI]] for n, v in primi],
        "filtri": {f: [[i["id"], i["nome"]] for i in v] for f, v in filtri.items()},
        "tecnologie": Counter(t for c in fin.values() for t in c["tecnologie"]),
        "kev_finestra": [[k["dateAdded"], tecnologie_di({
            "produttore": k["vendorProject"], "prodotto": k["product"], "titolo": k["vulnerabilityName"],
            "descrizione": k["shortDescription"]})] for k in kev.values()
            if k["dateAdded"] > str(oggi - timedelta(days=giorni))],
        "storie": storie[:250], "fonti": stato,
    }, separators=(",", ":"))
    scrivi(USCITA / "archivio.json", [
        [c["id"], c["giorno"], c["voto"], LIVELLI.index(c["gravita"]), c["produttore"], c["prodotto"], c["titolo"],
         None if c["epss"] is None else round(c["epss"], 4), 1 if c["kev"] else 0, 1 if c["watchlist"] else 0, c["tecnologie"]]
        for c in sorted(fin.values(), key=lambda c: c["data"], reverse=True)], separators=(",", ":"))

    print(f"{len(ultime24)} nuovi in 24 ore; agisci {len(scelti['agisci'])} "
          f"(da ieri {sum(c['recente'] for c in scelti['agisci'])}); occhio {len(scelti['occhio'])} "
          f"(da ieri {sum(c['recente'] for c in scelti['occhio'])}); {len(storie)} storie")
    for s in stato:
        print(("ok     " if s["ok"] else "ERRORE ") + s["nome"], s["dettaglio"])


if __name__ == "__main__":
    principale()
