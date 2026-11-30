# onion-verificati

Un elenco di indirizzi `.onion` di siti noti, con lo script che li ricontrolla. Gli elenchi di onion che
girano in rete sono pieni di cloni e di indirizzi morti: qui ogni indirizzo ha scritto **da dove viene la
fiducia**, e lo script verifica che sia ancora vero.

## Cosa controlla

Per ogni sito di `siti.json`, sempre passando da Tor ( anche la clearnet: niente richieste col proprio IP ):

1. che l'onion risponda;
2. che la versione clearnet annunci **lo stesso** onion con l'intestazione `Onion-Location`, se il sito la usa
   ( è lei che fa comparire in Tor Browser la pillola viola «.onion disponibile» );
3. per i siti che pubblicano una pagina firmata coi loro indirizzi: che la firma sia della chiave attesa e che
   l'onion stia **dentro** il testo firmato, non attorno.

Sulla firma: `gpg --verify` esce con 0 anche se la firma è di un'altra chiave che avete nel portachiavi.
Lo script usa `gpgv` con un portachiavi che contiene solo la chiave attesa e controlla l'impronta sulla riga
`VALIDSIG`.

## Da dove viene la fiducia

- **Onion-Location** — il sito ufficiale annuncia l'onion nelle sue intestazioni HTTP;
- **pagina ufficiale** — il sito non usa Onion-Location ma pubblica l'indirizzo in una sua pagina ( il link è
  nel campo `fonte` );
- **pagina firmata** — per i servizi che esistono solo come onion: una pagina con gli indirizzi, firmata con
  una chiave ottenuta una volta sola e da un altro canale.

Gli elenchi pubblici ( motori di ricerca, aggregatori, forum ) servono a **scoprire** un onion, non a
verificarlo.

## Uso

```
sudo apt install tor python3-requests python3-socks gpgv
python3 verifica.py                  # stampa l'esito
python3 verifica.py --html pagina.html   # e scrive la tabella HTML
```

Il demone tor ascolta sulla 9050; se usate quello di Tor Browser cambiate `TOR` in `verifica.py` con la
9150. Lo schema è `socks5h`: con `socks5` i nomi li risolverebbe il vostro DNS, e un `.onion` non si
risolve. Su Ubuntu 23.04 e successive `pip install` fuori da un virtualenv è bloccato ( PEP 668 ): si usano
i pacchetti di sistema.

L'esito va in `stato.json`, con la data dell'ultimo controllo riuscito; a ogni giro lo script segnala i siti
il cui esito è cambiato. Per lanciarlo da solo, un timer systemd o una riga di cron.

## Un sito nuovo

In `siti.json`:

```json
{
  "nome": "Nome del sito",
  "descrizione": "Un paio di righe su cos'è il sito.",
  "clearnet": "https://esempio.org/",
  "onion": "56 caratteri ... .onion",
  "onion_location": true,
  "fonte": "https://esempio.org/pagina-che-cita-l-onion"
}
```

Per un servizio solo onion: `"clearnet": null`, più `"firmato"` ( l'URL della pagina firmata ) e
`"impronta"` ( 40 cifre esadecimali, senza spazi ), con la chiave esportata in
`chiavi/<IMPRONTA>.gpg` ( `gpg --export IMPRONTA > chiavi/IMPRONTA.gpg` ).

### La chiave: i testimoni

La chiave non si prende dal sito che firma: se l'onion da cui si parte fosse un clone, chiave e firma le
avrebbe messe il clone, e la verifica tornerebbe giusta lo stesso. Per un servizio solo onion si elencano
dei **testimoni** indipendenti dell'impronta, e lo script ne vuole almeno `testimoni_minimi` ( 3 se manca )
d'accordo:

```json
"testimoni": [
  {"url": "https://keys.openpgp.org/vks/v1/by-fingerprint/IMPRONTA", "tipo": "chiave"},
  {"url": "https://esempio.org/pagina-con-l-impronta", "tipo": "archivio"},
  {"url": "https://altro-sito.org/pgp", "tipo": "pagina"}
],
"testimoni_minimi": 3
```

- `pagina` — l'impronta compare nel testo della pagina ( anche scritta a gruppi di quattro );
- `archivio` — come `pagina`, ma nell'istantanea **più vecchia** di archive.org: un falso di oggi non può
  retrodatarsi ( se web.archive.org da Tor non risponde, si passa dal suo onion );
- `chiave` — l'URL dà la chiave stessa, ad esempio da un keyserver, e la sua impronta è quella attesa.

La copia in `chiavi/` è l'archivio: una volta entrata, la chiave non cambia senza che la firma smetta di
tornare.

Una pull request con un onion nuovo deve dire da dove viene la fiducia: senza una fonte ufficiale non entra.
