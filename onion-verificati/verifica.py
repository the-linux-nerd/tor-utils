#!/usr/bin/env python3
"""Controlla un elenco di siti .onion, tutto passando da Tor.

Per ogni sito di siti.json:
- l'onion risponde?
- la versione clearnet annuncia lo stesso onion con l'intestazione Onion-Location?
- se il sito pubblica una pagina firmata coi suoi indirizzi, la firma e' della
  chiave attesa e l'onion sta dentro il testo firmato?
- se la chiave ha dei "testimoni" ( pagine, istantanee di archive.org, keyserver ),
  almeno "testimoni_minimi" di loro danno la stessa impronta?

Scrive stato.json ( l'esito, con la data dell'ultimo controllo riuscito ) e,
con --html FILE, una tabella HTML pronta da incollare in una pagina web.

Uso:  python3 verifica.py [--html pagina.html]
Serve il demone tor sulla 9050 ( 9150 se si usa il Tor di Tor Browser ) e, su
Debian e Ubuntu, apt install python3-requests python3-socks.
"""
import argparse
import html
import json
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import urllib3

QUI = Path(__file__).resolve().parent
TOR = "socks5h://127.0.0.1:9050"  # socks5h: anche i nomi li risolve Tor
PROXY = {"http": TOR, "https": TOR}
SITI = QUI / "siti.json"
STATO = QUI / "stato.json"
CHIAVI = QUI / "chiavi"
ARCHIVIO_ONION = "archivep75mbjunhxc6x4j5mwjmomyxb573v42baldlqu56ruil2oiad.onion"
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
ONION = re.compile(r"^(?:[a-z0-9-]+\.)*[a-z2-7]{56}\.onion$")


def errore(e: Exception) -> str:
    # Solo il tipo: il testo delle eccezioni contiene indirizzi di memoria
    # che cambiano a ogni giro e farebbero sembrare tutto "cambiato".
    return type(e).__name__


def scarica(url: str) -> requests.Response:
    # Anche la clearnet passa da Tor: niente richieste col proprio IP.
    # Su un onion il certificato TLS non si controlla: l'indirizzo e' gia' la
    # chiave del servizio, e i certificati degli onion sono quasi sempre autofirmati.
    onion = (urlparse(url).hostname or "").endswith(".onion")
    return requests.get(url, proxies=PROXY, timeout=60, verify=not onion,
                        headers={"User-Agent": "Mozilla/5.0"})


def dati_firmati(testo: bytes, impronta: str, chiave: Path) -> bytes | None:
    # gpgv con un portachiavi che contiene solo la chiave attesa, e in piu'
    # il controllo dell'impronta su VALIDSIG: una firma buona di un'altra
    # chiave non passa. Restituisce solo il testo coperto dalla firma.
    r = subprocess.run(["gpgv", "--keyring", str(chiave.resolve()),
                        "--status-fd", "2", "--output", "-"],
                       input=testo, capture_output=True)
    for riga in r.stderr.decode(errors="replace").splitlines():
        p = riga.split()
        if (len(p) > 2 and p[0] == "[GNUPG:]" and p[1] == "VALIDSIG"
                and p[2] == impronta.upper() and r.returncode == 0):
            return r.stdout
    return None


def impronte(testo: str) -> set[str]:
    # le impronte a 40 cifre esadecimali, anche scritte a gruppi di 4 con gli spazi
    t = re.sub(r"(?<=[0-9A-Fa-f]{4}) {1,2}(?=[0-9A-Fa-f]{4})", "", testo)
    trovate = {m.upper() for m in re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])", t)}
    # e quelle dei blocchi di chiave pubblica che la pagina mostra per intero
    # ( dark.fail, per esempio, non scrive l'impronta ma il blocco )
    piano = html.unescape(re.sub(r"<br\s*/?>", "\n", testo))
    piano = re.sub(r"<[^>]+>", "", piano)
    for blocco in re.findall(r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?"
                             r"-----END PGP PUBLIC KEY BLOCK-----", piano, re.S):
        r = subprocess.run(["gpg", "--show-keys", "--with-colons"],
                           input=blocco.encode(), capture_output=True)
        righe = r.stdout.decode().splitlines()
        # solo l'impronta della chiave primaria, non delle sottochiavi
        for i, l in enumerate(righe):
            if l.startswith("pub:") and i + 1 < len(righe) and righe[i + 1].startswith("fpr:"):
                trovate.add(righe[i + 1].split(":")[9])
    return trovate


def testimone(t: dict, impronta: str) -> tuple[bool, str]:
    """Un testimone dell'impronta: ( d'accordo?, descrizione ). Tre tipi:
    pagina   - l'impronta compare nel testo della pagina;
    archivio - come pagina, ma nell'istantanea piu' vecchia di archive.org: un
               falso di oggi non puo' retrodatarsi;
    chiave   - l'URL da' la chiave stessa ( un keyserver ): la sua impronta e'
               quella attesa e coincide con la copia in chiavi/."""
    url = t["url"]
    if t.get("tipo") == "archivio":
        a = scarica("https://archive.org/wayback/available?timestamp=19960101&url="
                    + requests.utils.quote(url, safe="")).json()
        ist = a.get("archived_snapshots", {}).get("closest")
        if not ist:
            return False, f"archivio: nessuna istantanea di {url}"
        data = ist["timestamp"][:8]
        url = re.sub(r"^http:", "https:", re.sub(r"/web/(\d+)/", r"/web/\1id_/", ist["url"]))
        try:
            pagina = scarica(url).text
        except requests.RequestException:
            # web.archive.org da Tor a volte non risponde: si riprova dal suo onion
            pagina = scarica(url.replace("web.archive.org", ARCHIVIO_ONION)).text
        ok = impronta in impronte(pagina)
        return ok, f"archivio {data[6:]}/{data[4:6]}/{data[:4]}: {t['url']}"
    testo = scarica(url).text
    if t.get("tipo") == "chiave":
        r = subprocess.run(["gpg", "--show-keys", "--with-colons"], input=testo.encode(),
                           capture_output=True)
        fpr = [l.split(":")[9] for l in r.stdout.decode().splitlines() if l.startswith("fpr:")]
        return bool(fpr) and fpr[0] == impronta, f"chiave: {url}"
    return impronta in impronte(testo), f"pagina: {url}"


def controlla(s: dict) -> dict:
    esito = {"onion_ok": False, "onion_location": None, "problemi": []}
    if not ONION.match(s["onion"]):
        esito["problemi"].append("indirizzo onion non valido")
        return esito
    try:
        scarica(f"http://{s['onion']}/")
        esito["onion_ok"] = True
    except requests.RequestException as e:
        esito["problemi"].append("onion: " + errore(e))
    if s.get("clearnet"):
        try:
            ol = scarica(s["clearnet"]).headers.get("Onion-Location")
            esito["onion_location"] = ol
            if ol and s["onion"] not in ol:
                esito["problemi"].append("Onion-Location diverso dall'atteso")
            elif not ol and s.get("onion_location"):
                esito["problemi"].append("Onion-Location sparito")
        except requests.RequestException as e:
            esito["problemi"].append("clearnet: " + errore(e))
    if s.get("firmato"):
        try:
            testo = scarica(s["firmato"]).content
            chiave = CHIAVI / (s["impronta"] + ".gpg")
            firmati = dati_firmati(testo, s["impronta"], chiave)
            if firmati is None:
                esito["problemi"].append("firma non valida")
            # Con la firma in chiaro conta solo il testo coperto dalla firma,
            # non quello che sta attorno ai blocchi BEGIN/END.
            elif s["onion"].encode() not in firmati:
                esito["problemi"].append("onion assente dal testo firmato")
        except requests.RequestException as e:
            esito["problemi"].append("firmato: " + errore(e))
    if s.get("testimoni"):
        # la chiave non si prende dal sito che firma: se l'onion di partenza fosse
        # un clone, chiave e firma le avrebbe messe il clone. Servono fonti
        # indipendenti che diano la stessa impronta.
        d, contro = 0, []
        for t in s["testimoni"]:
            try:
                ok, chi = testimone(t, s["impronta"].upper())
            except (requests.RequestException, ValueError) as e:
                ok, chi = False, f"{t['url']}: {errore(e)}"
            d += ok
            if not ok:
                contro.append(chi)
        esito["testimoni"] = f"{d}/{len(s['testimoni'])}"
        if d < s.get("testimoni_minimi", 3):
            esito["problemi"].append(f"impronta confermata da {d} testimoni su "
                                     f"{len(s['testimoni'])}: " + ", ".join(contro))
    return esito


def fiducia(s: dict) -> str:
    if s.get("firmato"):
        return "pagina firmata"
    if s.get("onion_location"):
        return "Onion-Location"
    return "pagina ufficiale"


def tabella(siti: list, stato: dict, adesso: str) -> str:
    e = html.escape
    righe = []
    for s in siti:
        st = stato[s["nome"]]
        if not st["problemi"]:
            segno = "verificato"
        else:
            segno = "problema: " + e("; ".join(st["problemi"]))
        righe.append(
            f'<tr><td>{e(s["nome"])}</td>'
            f'<td><code>{e(s["onion"])}</code></td>'
            f'<td><a href="{e(s["fonte"])}">{e(fiducia(s))}</a></td>'
            f'<td>{segno}</td>'
            f'<td>{e(st.get("ultimo_ok") or "mai")}</td></tr>')
    return ('<table class="onion-verificati">\n'
            '<thead><tr><th>Sito</th><th>Indirizzo .onion</th>'
            '<th>Da dove viene la fiducia</th><th>Esito</th>'
            '<th>Ultimo controllo riuscito ( UTC )</th></tr></thead>\n<tbody>\n'
            + "\n".join(righe) + "\n</tbody>\n</table>\n"
            f"<p>Controllo automatico via Tor del {e(adesso)} UTC.</p>\n")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--html", help="scrive anche la tabella HTML in questo file")
    a = ap.parse_args()
    siti = json.loads(SITI.read_text())
    prima = json.loads(STATO.read_text()) if STATO.exists() else {}
    adesso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    stato = {}
    for s in siti:
        esito = controlla(s)
        vecchio = prima.get(s["nome"], {})
        esito["ultimo_ok"] = adesso if not esito["problemi"] else vecchio.get("ultimo_ok")
        confronto = {k: v for k, v in vecchio.items() if k != "ultimo_ok"}
        cambiato = vecchio and confronto != {k: v for k, v in esito.items() if k != "ultimo_ok"}
        print(("OK " if not esito["problemi"] else "!! ") + s["nome"]
              + (" ( cambiato )" if cambiato else ""),
              "; ".join(esito["problemi"]))
        stato[s["nome"]] = esito
    with tempfile.NamedTemporaryFile("w", dir=QUI, delete=False) as f:
        json.dump(stato, f, indent=2, ensure_ascii=False)
    Path(f.name).replace(STATO)
    if a.html:
        Path(a.html).write_text(tabella(siti, stato, adesso))


if __name__ == "__main__":
    main()
