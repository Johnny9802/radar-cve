"""Download con limiti di tempo e dimensione, e nuovi tentativi."""
import time
import urllib.error
import urllib.request

AGENTE = "Mozilla/5.0 (compatible; radar-cve/1.0; +https://github.com)"


def scarica(url, massimo=150_000_000, tentativi=3, attesa=60):
    for n in range(tentativi):
        try:
            r = urllib.request.Request(url, headers={"User-Agent": AGENTE})
            with urllib.request.urlopen(r, timeout=attesa) as f:
                dati = f.read(massimo + 1)
            if len(dati) > massimo:
                raise ValueError(f"risposta troppo grande: {url}")
            return dati
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429 or n == tentativi - 1:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if n == tentativi - 1:
                raise
        time.sleep(3 * (n + 1))


def esiste_non(errore):
    return isinstance(errore, urllib.error.HTTPError) and errore.code == 404
