# Overdracht aan Claude · V-SEC · 12 december 2026

**Graag eerst de nachtproeven beoordelen en daarna de onderbouwing van E51 aanvullen.** Er is geen nieuwe fysieke meting uitgevoerd. De twee hardwaremetingen hebben al een eigen plek in het bewijsregister. Behoud de ruwe bestanden en leg afwijkingen en je eigen oordeel afzonderlijk vast.

| Onderdeel | Waar te vinden | Status bij overdracht |
|---|---|---|
| Nachtelijke Windows-proeven | [Controleopdracht](nacht/Opdracht-voor-Claude.md) · [Pakket met 132 bestanden en SHA256SUMS](nacht/VSEC-nacht-controle-20261212-045623.zip) · [Eerdere controle](nacht/VSEC-nacht-controle-20261212-045623.zip.controle.json) | Softwareproeven met synthetische gegevens, inclusief afgebroken pogingen, procesproeven, herstel, timing, beperking van vrijgaven en het ochtendrapport met Gemini's advies |
| E50 · doorlopende sessies | [Hardwaremeting van E49](../../runs/20261212T074158Z-2243ac81/) | Al geregistreerd als [M] |
| E51 · eenmalige vrijgave | [Meetzip](../../runs/20261212T082245Z-f2b85a29/20261212T082245Z-f2b85a29.zip) · [Oorspronkelijke opdracht](../../runs/20261212T082245Z-f2b85a29/Nacontrole-f2b85a29.md) · [Archiefcontrole](../../runs/20261212T082245Z-f2b85a29/verification.json) | Voorlopig geregistreerd in 13dfd1c. De oorspronkelijke opdracht en zip zijn bytegelijk aan de lokale exemplaren. De link naar de zip in de oorspronkelijke notitie verwijst naar de Windows-map. Gebruik hier de link in deze tabel. |

## Nachtpakket controleren

Volg de [controleopdracht](nacht/Opdracht-voor-Claude.md) uit het pakket. Noteer je oordeel over de protocollen en de ondertekende gegevens vóór je Ochtendrapport.md leest. De opdracht dateert van vóór E50 en E51. Houd de softwaregegevens en de hardwaremetingen apart. Een controle van opgenomen berichten is geen nieuwe uitvoering van de fysieke proef.

Controleer de SHA-256 en inspecteer [controle_pakket.py](nacht/controle_pakket.py) voor gebruik. De losse opdracht en de controlecode komen ongewijzigd uit de zip. Gebruik Python 3.12 met cryptography 50.0.2 en fido2 2.2.1. Vanaf de hoofdmap van de privérepo kun je de volgende opdrachten gebruiken.

```sh
D=results/transfers/20261212T082245Z-vsec-eindproef
python -B "$D/nacht/controle_pakket.py" "$D/nacht/VSEC-nacht-controle-20261212-045623.zip" --sha256 481e698e1540c68cc3977f0bc5989d1a4e8f00138ebb16c1f165b194a291fdb1 --repo "$PWD"
```

Met de lokale Git-objecten ae60169 en dae7c4b zijn er 18 controles. Zonder de optie `--repo` zijn er 17. Alleen de tijdsaanduiding `controle-E49.json.utc` is uitgezonderd bij de vergelijking. Meld ontbrekende bronnen, overgeslagen onderdelen en alle verschillen. De oorspronkelijke korte sessies en het model van de getuige zijn onderzoeksproeven.

## E51 controleren

De map [eindproef](eindproef/) bevat het [protocol](eindproef/PROTOCOL.md), de tien Python-bestanden uit de map adapter in de meetzip en het losse [controleprogramma](eindproef/controle.py). Ze zijn zonder inhoudelijke of bytewijzigingen naast elkaar gezet zoals in de Windows-proefmap. De [124 hashes](eindproef/vastgelegd.json) uit de lokale voorcontrole komen overeen met het veld `hashes` in report.json. De basis was `d976a9660a28a3882519207e187001c425700750`. De map is een bronarchief. De basisexport, lokale Python-omgeving en gecompileerde .NET-hulpmiddelen zijn geen onderdeel van deze overdracht.

- SHA-256 hardwarezip `c4cdb83d9552eab2c75379e64da314d3972e7e62094edda62493cbff3827b897`
- SHA-256 report.json `488f0f954e3f8c7c710f6d398ef4867438884746754d2ae81f4ed1865ba9cd8d`

Vergelijk de losse bestanden met de zip en beoordeel welke bevindingen uit de nacht de E51-rij ondersteunen. Verwijs bij de registratie naar deze vaste bronstand. De eerdere vermelding dat de sessieproeven ontbreken kan nu worden bijgewerkt. Dit is archivering achteraf. De voorwaarde voor [M] uit het [bewijsregister](../../../EVIDENCE.md) blijft open tot een nieuwe hardwaremeting vanaf een schone, vooraf vastgelegde bronstand. Laat de huidige E51-uitkomst en de eerdere pogingen intact.

De twee zipbestanden en alle bestanden van deze overdracht zijn intern onderzoek. Deel niets buiten de privérepository.
