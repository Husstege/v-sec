# VSEC Core: read-only snapshot

**Emil Husstege**

In deze map komt de originele VSEC Core, byte voor byte. Hij hoort er compleet in te staan:
- broncode;
- Canon-documenten;
- testscripts;
- semantisch dode indexen;
- DataLense-projecties;
- Positive Bloom, als aparte module;
- historische meetresultaten.

De originele implementatie blijft het wetenschappelijke uitgangspunt. Wat in deze map staat wordt nooit gewijzigd, niet door de harness en niet door Claude.

## Aanleveren

**Voorkeur: met de snapshot-tool, op de ontwikkelmachine.**

```sh
python tools/vsec_snapshot.py inventory --root <map-met-VSEC> --exclude <map-buiten-scope> --out vsec_inventory.json
```

```sh
python tools/vsec_snapshot.py snapshot --manifest vsec_inventory.json --dest <lege-map>
```

Kopieer daarna de inhoud van `<lege-map>` naar deze map, samen met `vsec_inventory.json`. Commit en push naar de branch `research/vsec-pq`. `SHA256SUMS` en `SNAPSHOT.json` maken controle achteraf mogelijk.

**Alternatief: uploaden via GitHub.**

1. Open deze map op GitHub, branch `research/vsec-pq`.
2. Kies **Add file → Upload files**.
3. Sleep de mappen erheen en commit.

Zonder `SHA256SUMS` van de bronmachine is dan alleen de hash van de upload vast te stellen, niet die van het origineel.

## Regels

- **Geen secrets.** Dus geen wachtwoorden, sleutels, tokens of `.env`-bestanden. Eventuele persoonsgegevens in testdata eerst melden.
- **Geen administratieve dossiers** die niet over VSEC zelf gaan.
- **Byte-exact.** Git mag regeleinden niet aanpassen; zie `.gitattributes`. Anders kloppen de hashes niet meer.
- **Geen publicatie.** De repository blijft privé. Publicatie gebeurt alleen met toestemming van Emil Husstege.
