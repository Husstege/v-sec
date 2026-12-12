# VSEC benchmark-harness

**Emil Husstege · fase 1–3 van [ROADMAP.md](../ROADMAP.md)**

Kernvraag: niet of VSEC sneller is, maar of VSEC operationele bruikbaarheid combineert met aantoonbaar minder semantische blootstelling.

## Status

| Onderdeel | Status | Opmerking |
|---|---|---|
| Meetlaag (`meter.py`) | [G] | Telt alleen plaintextbuffers die het geteste systeem registreert. De dekking staat in elk manifest. |
| Synthetische fixtures en workload (`fixtures.py`) | [G] | Deterministisch via een seed; geen productiedata |
| B0 plaintextreferentie | [G] | Alleen voor correctheid |
| B1 conventionele kluis | [G] | Eén DEK, volledige AEAD per bestand. Dient ook als positieve controle voor volledige ontsleuteling. |
| B2 versleutelde segmenten met random access | [G] | Generieke referentie met een cleartext-index. Parquet Modular Encryption en SQLCipher zijn [V]. |
| B3 originele VSEC Core (`adapters/vsec_core.py`) | [G] als koppeling, nog niet gedraaid | Bouwt voort op de bestaande native bridge in `experiments/three_path/native_compare.py`. Vereist `VsecIndexPackReader.cs` met de beoordeelde SHA-256 `61f5d895…` en de .NET 8 SDK. |
| Token-simulator (`token_sim.py`) | [G] als simulator | Interface volgens yubikit 1.0.0-beta.0. Zegt niets over echte hardware. |
| Hybride wrap X25519 + ML-KEM-768 (`hybrid_wrap.py`) | [G] als code, [V] als ontwerp | De combiner is niet gereviewd |
| Snapshot-tool (`../tools/vsec_snapshot.py`) | [G] | Alleen standaardbibliotheek; werkt ook op Windows |
| Metingen | [M] per geregistreerde proef | Zie [EVIDENCE.md](../EVIDENCE.md) voor de meetgrenzen en herhalingen. |

## Gebruik

```sh
python -m pip install -r harness/requirements.txt
```

```sh
python -B -m unittest discover -s tests -v
```

```sh
python -B -m harness.vsecbench.run --systems B0,B1,B2 --seed 1 --records 10000 --out results/runs
```

Een run geldt pas als meting na registratie in [EVIDENCE.md](../EVIDENCE.md). Zie [results/README.md](../results/README.md).

## Fase 1: inventarisatie en snapshot van VSEC Core

Uitvoeren op de ontwikkelmachine waar de originele bestanden staan:

1. Inventariseer read-only. Geef elke bronmap op met `--root`. Sluit mappen die buiten scope vallen uit met `--exclude`; die worden niet gelezen en niet vermeld.

   ```sh
   python tools/vsec_snapshot.py inventory --root <map-met-VSEC> --exclude <map-buiten-scope> --out vsec_inventory.json
   ```

2. Controleer de inventaris. Kijk naar de categorieën (source, canon, test, measurement, index, projection, bloom, other), de Git-revisies en de overgeslagen bestanden.
3. Maak de snapshot in een nieuwe map. Bestaande snapshots worden nooit overschreven. Elk bestand wordt na het kopiëren opnieuw gehasht en daarna read-only gemaakt.

   ```sh
   python tools/vsec_snapshot.py snapshot --manifest vsec_inventory.json --dest <nieuwe-snapshotmap>
   ```

4. Registreer de hash van het manifest en van `SNAPSHOT.json` in EVIDENCE.md als bronbewijs. Dat is nog geen meting.

De originelen worden alleen gelezen. Canon-documenten worden alleen gekopieerd en gehasht, nooit gewijzigd. Of de snapshot naar deze private repository gaat of lokaal blijft, beslist Emil Husstege per categorie.

Positive Bloom is een aparte module. Ze wordt in de inventaris apart gecategoriseerd. Haar integratie in de pijplijn moet nog gevalideerd worden [H].

## Eerdere metingen van VSEC Core

Op 3 december 2026 is de native activering van DataLense VSEC v1.2 lokaal vergeleken met de scoped referentie B. Zie [NATIVE_ACTIVATION_EXPERIMENT.md](../NATIVE_ACTIVATION_EXPERIMENT.md).

- Alle 76 queries gaven het juiste resultaat.
- Per geautoriseerde treffer las VSEC 4.351 tegen 4.112 beschermde bytes.
- De piek aan plaintext in het geheugen was 8.291 tegen 4.096 bytes.
- In beide gevallen waren 32 records zichtbaar.

VSEC was hier dus niet zuiniger dan de referentie. Dit negatieve resultaat blijft bewaard en telt mee voor de stopregel van fase 1. Na de samenvoeging van de scoped-experimenten is de native kant niet opnieuw gedraaid.
