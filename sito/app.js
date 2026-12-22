'use strict';
{
const $ = (id) => document.getElementById(id);
// Titoli e descrizioni arrivano da fuori: entrano nella pagina solo come testo, mai come HTML.
const el = (tag, attr = {}, ...figli) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attr)) {
    if (k === 'click') e.addEventListener('click', v);
    else if (k === 'stile') for (const [p, x] of Object.entries(v)) e.style.setProperty(p, x);
    else if (v !== null && v !== false) e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...figli.flat().filter((f) => f !== null && f !== undefined));
  return e;
};
const num = (n) => n.toLocaleString('it-IT', { useGrouping: 'always' });
const perc = (x) => x === null || x === undefined ? 'n.d.' : (x * 100).toLocaleString('it-IT', { maximumFractionDigits: x < 0.1 ? 1 : 0 }) + '%';
const voto = (v) => v === null ? 'n.d.' : v.toLocaleString('it-IT', { minimumFractionDigits: 1 });
const giorno = (g, o) => new Date(g + 'T12:00:00').toLocaleDateString('it-IT', o);
const breve = (g) => giorno(g, { day: 'numeric', month: 'short' });
const sicuro = (u) => /^https?:\/\//i.test(u) ? u : '#';
const fuori = (href, t) => el('a', { href: sicuro(href), target: '_blank', rel: 'noopener noreferrer' }, t);
const scheda = (id) => 'https://www.cve.org/CVERecord?id=' + encodeURIComponent(id);

const nome = (v, p) => !p || p.toLowerCase().includes(v.toLowerCase()) ? p || v : v.toLowerCase().includes(p.toLowerCase()) ? v : `${v} ${p}`;

const LIVELLI = [['critica', 'Critica'], ['alta', 'Alta'], ['media', 'Media'], ['bassa', 'Bassa'], ['senza', 'Senza punteggio']];
const st = { gravita: [], interessi: [], periodo: 'ieri', giorni: 14 };
try { Object.assign(st, JSON.parse(localStorage.getItem('radar-filtri') || '{}')); } catch { /* si riparte dai valori iniziali */ }
const salva = () => { try { localStorage.setItem('radar-filtri', JSON.stringify(st)); } catch { /* solo una comodità */ } };
const aperti = { occhio: 8, notizie: 12, archivio: 50 };
const arch = { righe: null, kev: false, watchlist: false };
let D;

const vaBene = (g) => !st.gravita.length || st.gravita.includes(g);
const somma = (v) => v.reduce((s, n, i) => s + (vaBene(LIVELLI[i][0]) ? n : 0), 0);

function pulsante(testo, premuto, click, conto) {
  return el('button', { type: 'button', 'aria-pressed': String(premuto), click }, testo, conto === undefined ? null : el('span', {}, num(conto)));
}
// Ricostruire i pulsanti toglierebbe il fuoco a chi usa la tastiera: lo si rimette dov'era.
function gruppo(id, pulsanti) {
  const i = [...$(id).children].indexOf(document.activeElement);
  $(id).replaceChildren(...pulsanti);
  if (i >= 0) $(id).children[i]?.focus();
}
function multipla(id, campo, voci) {
  const cambia = (v) => { st[campo] = v; Object.assign(aperti, { occhio: 8, notizie: 12, archivio: 50 }); salva(); disegna(); };
  gruppo(id, [pulsante('Tutte', !st[campo].length, () => cambia([])), ...voci.map(([k, nome, n]) =>
    pulsante(nome, st[campo].includes(k), () => cambia(st[campo].includes(k) ? st[campo].filter((x) => x !== k) : [...st[campo], k]), n))]);
}
const altro = (n, click) => el('button', { type: 'button', class: 'altro', click }, `Mostra altri ${num(n)}`);
const vuoto = (t) => el('p', { class: 'vuoto' }, t);

function cve(c) {
  const chi = nome(c.produttore, c.prodotto);
  return el('article', { class: 'cve' },
    el('h3', {}, c.titolo),
    el('p', { class: 'tenue' }, el('span', { class: 'gravita ' + c.gravita }, LIVELLI.find((l) => l[0] === c.gravita)[1]), ' · ', fuori(scheda(c.id), c.id), chi ? ' · ' + chi : '', ' · dal ' + breve(c.dal)),
    el('div', { class: 'voti' }, el('span', {}, el('b', {}, voto(c.voto)), 'CVSS'), el('span', {}, el('b', {}, perc(c.epss)), 'EPSS')),
    el('ul', {}, c.motivi.map((m) => el('li', {}, m))),
    el('details', {}, el('summary', {}, 'Descrizione'), el('p', {}, c.descrizione)));
}

function elenchi() {
  const nelPeriodo = (c) => st.periodo === 'sette' || c.recente;
  const base = { agisci: D.agisci.filter(nelPeriodo), occhio: D.occhio.filter(nelPeriodo) };
  const quando = st.periodo === 'sette' ? 'negli ultimi 7 giorni' : 'da ieri';
  for (const k of ['agisci', 'occhio']) {
    const visti = base[k].filter((c) => vaBene(c.gravita)), nascosti = base[k].length - visti.length;
    const limite = k === 'occhio' ? aperti.occhio : Infinity;
    $('l-' + k).replaceChildren(...visti.slice(0, limite).map(cve),
      ...(visti.length ? [] : [vuoto(`Niente ${quando} con questi filtri.`)]),
      ...(visti.length > limite ? [altro(visti.length - limite, () => { aperti.occhio = Infinity; elenchi(); })] : []),
      ...(nascosti ? [vuoto(nascosti === 1 ? '1 voce nascosta dal filtro di gravità.' : `${nascosti} voci nascoste dal filtro di gravità.`)] : []));
  }
  const su = [...base.agisci, ...base.occhio].filter((c) => vaBene(c.gravita) && c.epss_prima !== null && c.epss - c.epss_prima >= 0.03)
    .sort((a, b) => (b.epss - b.epss_prima) - (a.epss - a.epss_prima)).slice(0, 6);
  $('l-salita').replaceChildren(...(su.length ? su.map((c) => el('div', { class: 'salita' },
    el('div', {}, el('span', {}, el('b', {}, c.prodotto || c.produttore || c.titolo.split(' ').slice(0, 2).join(' ')), el('br'), fuori(scheda(c.id), c.id)),
      el('span', {}, perc(c.epss_prima) + ' → ', el('b', {}, perc(c.epss)))),
    el('div', { class: 'barra', 'aria-hidden': 'true', stile: { '--da': c.epss_prima * 100 + '%', '--a': c.epss * 100 + '%' } }))) : [vuoto(`Nessuna salita rilevante ${quando}.`)]));
}

function andamento() {
  const durate = [14, 30, 90].filter((n) => n === 14 || D.andamento.length > n / 2);
  if (!durate.includes(st.giorni)) st.giorni = 14;
  gruppo('f-giorni', durate.map((n) => pulsante(n + ' giorni', st.giorni === n, () => { st.giorni = n; salva(); andamento(); })));
  const dati = D.andamento.slice(-st.giorni), valori = dati.map((d) => somma(d[1])), max = Math.max(1, ...valori);
  const tot = valori.reduce((a, b) => a + b, 0), kev = dati.reduce((a, d) => a + d[2], 0);
  $('t-andamento').textContent = `In ${dati.length} giorni ${num(tot)} CVE e ${num(kev)} ingressi in KEV`;
  const fitto = st.giorni > 14, g = $('grafico');
  $('n-andamento').textContent = 'Nuovi CVE al giorno con le gravità scelte sopra.' + (fitto ? '' : ' Nel cerchio, gli ingressi in CISA KEV.');
  g.className = 'grafico' + (fitto ? ' fitto' : '');
  g.replaceChildren(...dati.map((d, i) => {
    const nota = `${giorno(d[0], { weekday: 'long', day: 'numeric', month: 'long' })}: ${num(valori[i])} CVE, ${d[2]} in KEV`;
    return el('div', { title: nota, role: 'img', 'aria-label': nota }, el('span', {}, num(valori[i])),
      el('i', { stile: { height: Math.max(2, valori[i] / max * 180) + 'px' } }), el('span', { class: 'tenue' }, String(+d[0].slice(8))),
      el('b', { class: d[2] ? null : 'zero' }, String(d[2])));
  }));
  g.nextElementSibling?.remove();
  g.after(el('p', { class: 'tenue estremi' }, el('span', {}, breve(dati[0][0])), el('span', {}, `oggi, fino alle ${ora(D.aggiornato)}`)));
}

function produttori() {
  const v = D.produttori.map(([n, x]) => [n, somma(x)]).filter((x) => x[1]).sort((a, b) => b[1] - a[1]).slice(0, 12);
  $('l-produttori').replaceChildren(...(v.length ? v.map(([n, x]) => el('div', {}, el('span', {}, n),
    el('i', { 'aria-hidden': 'true', stile: { width: Math.max(1, x / v[0][1] * 100) + '%' } }), el('strong', {}, num(x)))) : [vuoto('Nessun CVE con questi filtri.')]));
}

const ora = (t) => new Date(t).toLocaleTimeString('it-IT', { hour: '2-digit', minute: '2-digit' });
const fa = (t) => {
  const h = (Date.now() - new Date(t)) / 36e5;
  return h < 1 ? 'meno di un’ora fa' : h < 24 ? (Math.floor(h) === 1 ? '1 ora fa' : `${Math.floor(h)} ore fa`) : Math.floor(h / 24) === 1 ? 'ieri' : `${Math.floor(h / 24)} giorni fa`;
};
function notizie() {
  const conta = (id) => D.storie.filter((s) => s.interessi.includes(id)).length;
  st.interessi = st.interessi.filter((i) => D.interessi.some((x) => x.id === i));
  multipla('f-interessi', 'interessi', D.interessi.map((i) => [i.id, i.nome, conta(i.id)]));
  const eta = (s) => Math.floor((Date.now() - new Date(s.ultima)) / 864e5);
  const v = D.storie.filter((s) => !st.interessi.length || s.interessi.some((i) => st.interessi.includes(i)))
    .sort((a, b) => eta(a) - eta(b) || b.fonti - a.fonti || (a.ultima < b.ultima ? 1 : -1));
  $('l-notizie').replaceChildren(...v.slice(0, aperti.notizie).map((s) => {
    const giorni = Math.round((new Date(s.ultima.slice(0, 10)) - new Date(s.prima.slice(0, 10))) / 864e5);
    return el('article', { class: 'storia' }, el('b', {}, s.fonti === 1 ? '1 fonte' : `${s.fonti} fonti`), el('div', {},
      el('h3', {}, fuori(s.link, s.titolo)),
      el('p', { class: 'tenue' }, [s.fonti === 1 ? s.articoli[0].fonte : null, fa(s.ultima), giorni > 0 ? `se ne parla da ${giorni + 1} giorni` : null,
        s.interessi.map((i) => D.interessi.find((x) => x.id === i)?.nome).filter(Boolean).join(', ') || null].filter(Boolean).join(' · ')),
      s.articoli.length > 1 ? el('details', {}, el('summary', {}, `Tutti gli articoli (${s.articoli.length})`),
        el('ul', {}, s.articoli.map((a) => el('li', {}, fuori(a.link, a.titolo), ` · ${a.fonte}`)))) : null));
  }), ...(v.length ? [] : [vuoto(D.storie.length ? 'Nessuna notizia con questi interessi.' : 'Nessuna notizia raccolta finora.')]),
  ...(v.length > aperti.notizie ? [altro(v.length - aperti.notizie, () => { aperti.notizie = Infinity; notizie(); })] : []));
}

function archivio() {
  gruppo('f-archivio', [pulsante('Solo KEV', arch.kev, () => { arch.kev = !arch.kev; carica(); }), pulsante('Solo watchlist', arch.watchlist, () => { arch.watchlist = !arch.watchlist; carica(); })]);
  if (!arch.righe) return;
  const parole = $('cerca').value.toLowerCase().split(/\s+/).filter(Boolean);
  const v = arch.righe.filter((r) => vaBene(LIVELLI[r[3]][0]) && (!arch.kev || r[8]) && (!arch.watchlist || r[9]) && parole.every((p) => r[10].includes(p)));
  $('n-archivio').textContent = v.length === 1 ? '1 risultato' : `${num(v.length)} risultati`;
  $('tabella').hidden = !v.length;
  $('tabella').tBodies[0].replaceChildren(...v.slice(0, aperti.archivio).map((r) => el('tr', {}, el('td', {}, fuori(scheda(r[0]), r[0])), el('td', {}, breve(r[1])),
    el('td', {}, voto(r[2])), el('td', {}, perc(r[7])), el('td', {}, nome(r[4], r[5]) || 'non indicato'), el('td', {}, r[6]))));
  $('altri').hidden = v.length <= aperti.archivio;
}
// L'archivio pesa qualche megabyte: si scarica solo quando serve.
let richiesta;
function carica() {
  if (arch.righe) return archivio();
  archivio();
  $('n-archivio').textContent = 'Carico l’archivio…';
  richiesta ??= fetch('dati/archivio.json').then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); })
    .then((d) => { arch.righe = d; for (const r of d) r[10] = `${r[0]} ${r[4]} ${r[5]} ${r[6]}`.toLowerCase(); archivio(); })
    .catch(() => { richiesta = undefined; $('n-archivio').textContent = 'Archivio non disponibile. Riprova con una ricerca.'; });
}

function disegna() {
  multipla('f-gravita', 'gravita', LIVELLI.map(([k, n], i) => [k, n, D.nuovi_24h[i]]));
  gruppo('f-periodo', [['ieri', 'Da ieri'], ['sette', 'Ultimi 7 giorni']].map(([k, n]) => pulsante(n, st.periodo === k, () => { st.periodo = k; aperti.occhio = 8; salva(); disegna(); })));
  elenchi(); andamento(); notizie(); produttori(); archivio();
}

function apri() {
  const tot = D.nuovi_24h.reduce((a, b) => a + b, 0), a = D.agisci.filter((c) => c.recente).length, o = D.occhio.filter((c) => c.recente).length;
  $('data').textContent = giorno(D.oggi, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }).replace(/^./, (c) => c.toUpperCase());
  $('aggiornato').textContent = `Aggiornato ${giorno(D.oggi, { day: 'numeric', month: 'short' })} alle ${ora(D.aggiornato)}`;
  $('titolo').textContent = `${num(tot)} nuovi CVE in 24 ore. ${a === 0 ? 'Nessuno' : num(a)} da gestire.`;
  $('livelli').replaceChildren(el('a', { href: '#agisci' }, el('strong', {}, num(a)), 'Agisci'), el('a', { href: '#occhio' }, el('strong', {}, num(o)), 'Tieni d’occhio'),
    el('a', { href: '#archivio' }, el('strong', {}, num(tot)), 'Nuovi, in archivio'));
  const ore = (Date.now() - new Date(D.aggiornato)) / 36e5, rotte = D.fonti.filter((f) => !f.ok);
  const gravi = rotte.filter((f) => ['CISA KEV', 'EPSS'].includes(f.nome)).map((f) => f.nome);
  const avvisi = [ore > 6 ? `Dati fermi da ${Math.floor(ore)} ore: controlla la raccolta su GitHub.` : null,
    gravi.length ? `Manca la fonte ${gravi.join(' e ')}: le priorità di questa pagina sono incomplete.` : null].filter(Boolean);
  $('avviso').hidden = !avvisi.length; $('avviso').textContent = avvisi.join(' ');
  $('fonti').replaceChildren(...D.fonti.map((f) => el('li', {}, `${f.nome}: ${f.ok ? 'ok' : 'non raggiunta'}${f.dettaglio ? ` (${f.dettaglio})` : ''}`)));
  document.querySelector('.piede summary').textContent = rotte.length ? `Stato delle fonti: ${rotte.length} non raggiunte su ${D.fonti.length}` : `Stato delle fonti: ${D.fonti.length} su ${D.fonti.length} ok`;
  disegna();
}

let attesa;
$('cerca').addEventListener('input', () => { clearTimeout(attesa); attesa = setTimeout(() => { aperti.archivio = 50; carica(); }, 150); });
$('altri').addEventListener('click', () => { aperti.archivio += 100; archivio(); });
new IntersectionObserver((v, o) => { if (D && v.some((x) => x.isIntersecting)) { o.disconnect(); carica(); } }, { rootMargin: '300px' }).observe($('archivio'));

const aggiorna = () => fetch('dati/oggi.json', { cache: 'no-cache' }).then((r) => { if (!r.ok) throw new Error(r.status); return r.json(); }).then((d) => {
  if (D && D.aggiornato === d.aggiornato) return;
  D = d; arch.righe = null; richiesta = undefined; apri();
  if ($('archivio').getBoundingClientRect().top < innerHeight + 300) carica();
});
aggiorna().catch(() => { $('titolo').textContent = 'I dati non sono ancora disponibili. Avvia la raccolta su GitHub.'; });
setInterval(() => { if (!document.hidden) aggiorna().catch(() => {}); }, 10 * 60 * 1000);
}
