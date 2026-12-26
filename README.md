# Radar CVE

Un sito che ogni ora raccoglie i nuovi CVE e le notizie di sicurezza, mette in evidenza i pochi che contano e mostra come cambia la situazione giorno per giorno. Gira gratis su GitHub Actions e GitHub Pages, senza server né dipendenze.

## Metterlo online

1. Crea un repository **pubblico** chiamato `radar-cve` e carica questi file:

   ```bash
   git init -b main
   git add .
   git commit -m "Prima versione"
   gh repo create radar-cve --public --source . --push
   ```

2. Su GitHub apri **Settings → Pages** e in **Source** scegli **GitHub Actions**.
3. Apri **Actions → Aggiorna il radar → Run workflow**. Il primo avvio, partito con il caricamento, può fallire perché Pages non era ancora attivo.

Il sito sarà su `https://<utente>.github.io/radar-cve/`. Da lì si aggiorna da solo circa ogni ora; GitHub a volte ritarda gli avvii programmati.

## Come decide le priorità

Le regole sono in `raccolta/priorita.py`, le soglie in `config/impostazioni.json`.

| Livello | Quando |
|---|---|
| **Agisci** | È entrato nel catalogo CISA KEV negli ultimi 7 giorni, oppure CISA segnala sfruttamento attivo, oppure è nella watchlist e ha EPSS di almeno il 10% o è critico (CVSS 9+) con exploit pubblico |
| **Tieni d'occhio** | EPSS di almeno il 10%, EPSS salito di almeno 3 punti in un giorno, critico con exploit pubblico, CVSS 8+ su un prodotto della watchlist, o citato da almeno 2 testate. Anche i CVE già in KEV da tempo, se si muovono di nuovo |
| **Archivio** | Tutto il resto: ricercabile, ma fuori dalla vista principale |

I due elenchi mostrano solo ciò che si è mosso negli ultimi 7 giorni. Ogni voce riporta il motivo.

## Personalizzarlo

- `config/watchlist.json`: i prodotti che ti interessano. **Il repository è pubblico**: solo tecnologie generiche, mai l'inventario di un datore di lavoro.
- `config/tecnologie.json`: il filtro per prodotti (Windows, Palo Alto e altri), valido per CVE e notizie.
- `config/interessi.json`, `config/settori.json`, `config/paesi.json`: i filtri delle notizie e i termini che li attivano. Il paese è quello citato, non per forza la vittima.
- `config/fonti.json`: i feed RSS o Atom.
- `config/impostazioni.json`: soglie e giorni conservati.

## Provarlo sul computer

Serve Python 3.11 o successivo.

```bash
python3 -m unittest discover -s test
python3 -m raccolta
python3 -m http.server -d sito
```

Poi apri `http://localhost:8000`.

## Dati

- CVE: [cvelistV5](https://github.com/CVEProject/cvelistV5), l'archivio ufficiale del CVE Program
- Sfruttamento confermato: [catalogo KEV](https://github.com/cisagov/kev-data) di CISA
- Probabilità di sfruttamento: [EPSS](https://www.first.org/epss/) di FIRST
- Notizie: titolo e link alla testata, senza copiarne il testo

`dati/storico.json` contiene i conteggi giornalieri e cresce a ogni raccolta. Se una fonte non risponde, il sito lo segnala; se manca l'archivio CVE, resta online l'ultima versione valida.

Licenze e note di copyright: `LICENZE-DATI.md`.

## Limiti

- Titoli e descrizioni dei CVE sono in inglese, come alla fonte.
- Molti CVE nascono senza punteggio, per esempio quelli del kernel Linux: il filtro "Senza punteggio" serve a non perderli.
- Gli articoli si raggruppano per CVE citati e parole del titolo, quindi una storia può comparire divisa, soprattutto tra italiano e inglese.
