import unittest
from datetime import datetime, timedelta, timezone

from raccolta import cve, notizie
from raccolta.priorita import cerca_tecnologie, cerca_watchlist, classifica

S = {"epss_alto": .1, "salita_epss": .03, "cvss_poc": 9, "cvss_watchlist": 8, "fonti_notizie": 2}


def voce(**k):
    return {"id": "CVE-2026-1000", "voto": 5, "sfruttamento": "none", "kev": None, "watchlist": None,
            "epss": .001, "epss_prima": .001, "fonti": 0, **k}


class Priorita(unittest.TestCase):
    def test_livelli(self):
        kev = {"dal": "2026-12-22", "ransomware": False, "recente": True}
        noto = {**kev, "dal": "2022-01-02", "recente": False}
        for atteso, c in [
            ("archivio", voce()), ("archivio", voce(voto=10)), ("archivio", voce(epss=None, epss_prima=None, voto=None)),
            ("agisci", voce(kev=kev)), ("archivio", voce(kev=noto)),
            ("occhio", voce(kev=noto, epss=.8, epss_prima=.2, watchlist="Citrix")), ("agisci", voce(sfruttamento="active")),
            ("occhio", voce(epss=.2, epss_prima=.2)), ("agisci", voce(epss=.2, epss_prima=.2, watchlist="Splunk")),
            ("occhio", voce(epss=.05, epss_prima=.01)), ("occhio", voce(sfruttamento="poc", voto=9.8)),
            ("agisci", voce(sfruttamento="poc", voto=9.8, watchlist="Splunk")),
            ("occhio", voce(watchlist="Splunk", voto=8.1)), ("occhio", voce(fonti=2)),
        ]:
            livello, motivi = classifica(c, S)
            self.assertEqual(livello, atteso, c)
            self.assertEqual(bool(motivi), atteso != "archivio")

    def test_watchlist_a_parole_intere(self):
        f = cerca_watchlist([{"nome": "Elastic", "termini": ["elastic"]}, {"nome": "F5", "termini": ["f5"]}])
        self.assertEqual(f({"produttore": "Elastic", "prodotto": "Kibana"}), "Elastic")
        self.assertIsNone(f({"produttore": "ElasticPress", "prodotto": "F50"}))


class Cve(unittest.TestCase):
    def test_riduci(self):
        r = cve.riduci({
            "cveMetadata": {"cveId": "CVE-2026-1000", "state": "PUBLISHED", "datePublished": "2026-12-22T10:00:00Z"},
            "containers": {
                "cna": {"descriptions": [{"lang": "en", "value": "Una\n falla"}], "affected": [{"vendor": "n/a", "product": "X"}]},
                "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
                                     {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}}]}]}})
        self.assertEqual((r["voto"], r["gravita"], r["produttore"], r["sfruttamento"], r["titolo"]),
                         (9.8, "critica", "", "active", "Una falla"))
        self.assertTrue(cve.riduci({"cveMetadata": {"cveId": "CVE-2026-1", "state": "REJECTED"}})["ritirato"])

    def test_id_non_valido(self):
        with self.assertRaises(ValueError):
            cve.singolo("CVE-2026-../../x")


F = {"nome": "Prova", "lingua": "en"}


def art(titolo, fonte="A", ore=0, c=()):
    d = datetime(2026, 12, 22, 12, tzinfo=timezone.utc) - timedelta(hours=ore)
    return {"titolo": titolo, "link": f"https://e.it/{fonte}/{ore}", "fonte": fonte, "lingua": "en",
            "data": d.isoformat(), "cve": list(c), "interessi": []}


class Notizie(unittest.TestCase):
    def test_feed(self):
        x = b"""<rss version="2.0"><channel><item><title>Falla &amp;#x3f; CVE-2026-1234</title><link>https://e.it/1</link>
        <description><![CDATA[<b>Patch</b> now]]></description><pubDate>Tue, 22 Dec 2026 07:17:34 -0500</pubDate></item>
        <item><title>No</title><link>javascript:alert(1)</link><pubDate>Tue, 22 Dec 2026 07:17:34 -0500</pubDate></item></channel></rss>"""
        v = notizie.leggi_feed(x, F)
        self.assertEqual(len(v), 1)
        self.assertEqual((v[0]["titolo"], v[0]["cve"], v[0]["data"]),
                         ("Falla ? CVE-2026-1234", ["CVE-2026-1234"], "2026-12-22T12:17:34+00:00"))

    def test_feed_rifiutati(self):
        for x in (b"<html><body></body></html>", b'<!DOCTYPE a [<!ENTITY b "c">]><rss/>'):
            with self.assertRaises(ValueError):
                notizie.leggi_feed(x, F)

    def test_storie(self):
        s = notizie.storie([
            art("US charges ShinyHunters members with operating BreachForums hacker forum", "A"),
            art("Alleged ShinyHunters Members Indicted as Murder-for-Hire Details Emerge", "B", 10),
            art("Nestle data breach exposed information of 1 million accounts", "A", 3),
            art("Coinbase data breach exposes information of accounts", "B", 4),
            art("Prima", "A", 5, ["CVE-2026-1"]), art("Seconda", "B", 6, ["CVE-2026-1"]),
            art("Riepilogo", "C", 7, [f"CVE-2026-{n}" for n in range(1, 9)])])
        gruppi = sorted(len(x["articoli"]) for x in s)
        self.assertEqual(sum(gruppi), 7)
        self.assertIn(2, [x["fonti"] for x in s if "ShinyHunters" in x["titolo"]])
        self.assertIn(2, [x["fonti"] for x in s if "CVE-2026-1" in x["cve"]])
        self.assertTrue(any(x["fonti"] == 1 and "Nestle" in x["titolo"] for x in s))

    def test_interessi(self):
        i = [{"id": "ai", "termini": ["AI"]}, {"id": "ot", "termini": ["PLC"]}, {"id": "vuln", "termini": ["exploit", "cve-"]}]
        self.assertEqual(notizie.trova("Said: tagli ai fondi, exploited CVE-2026-1", i), ["vuln"])
        self.assertEqual(notizie.trova("AI agents and PLC", i), ["ai", "ot"])

    def test_paesi_e_configurazione(self):
        import json
        from pathlib import Path
        base = Path(__file__).resolve().parent.parent / "config"
        v = {f: json.loads((base / f"{f}.json").read_text())[f] for f in notizie.FILTRI}
        for voci in v.values():
            self.assertEqual(len({x["id"] for x in voci}), len(voci))
        p = lambda t: notizie.trova(t, v["paesi"], True)
        self.assertEqual(p("Tell us about Indiana"), [])
        self.assertEqual(p("U.S. and UK blame China’s hackers"), ["us", "uk", "cn"])
        s = lambda t: notizie.trova(t, v["settori"])
        self.assertEqual(s("Campaign Targets Aerospace and Defense Firms in US"), ["spazio", "difesa"])
        self.assertEqual(s("Financially motivated group; build pipeline"), [])
        f = cerca_tecnologie(v["tecnologie"])
        c = lambda a, b, t="": f({"produttore": a, "prodotto": b, "titolo": t, "descrizione": ""})
        self.assertEqual(c("Microsoft", "Windows 11 version 24H2"), ["windows"])
        self.assertEqual(c("Zoom", "Client for Windows"), [])
        self.assertEqual(c("Palo Alto Networks", "Cloud NGFW"), ["paloalto"])
        self.assertEqual(notizie.trova("Dell'attacco e dell’azienda", v["tecnologie"], True), [])
        self.assertEqual(c("Tizio", "Galleria", "Galleria plugin for WordPress"), ["wordpress"])


if __name__ == "__main__":
    unittest.main()
