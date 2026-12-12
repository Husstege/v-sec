# DataLense: versleuteld manifest met vaste lengte voor de mutable store

Vastgelegd op 9 december 2026, vóór deze wijziging en de meetcode bestaan. Wat hieronder staat, verandert na de eerste meetrun niet meer; afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Aanleiding

`VsecMutableTextStore.cs` bewaart logboeken die alleen groeien: openingen tegen het toegangsbudget, mutaties van klanten en de MicroLlem-audit. Per store één versleutelde blob en een leesbaar `vsecmedia-manifest.json`, met hetzelfde patroon als de index-packs vóór E39 en E40: de bronnaam (`<store>.mutable`), `original_bytes`, `original_sha256` van de klare tekst en `chunks[0].plain_sha256` van de opgevulde payload.

De logregels bevatten tijdstempels tot op 100 nanoseconden. Het terugrekenen van de hele inhoud met een woordenlijst, zoals in E38, is daarom niet de verwachte route. Wat een kopie wel prijsgeeft: welke store het is, de exacte lengte van het log, of het log tussen twee kopieën veranderd is en met hoeveel bytes, en bevestiging van vermoede inhoud via de hash.

## Wijziging, in twee stappen zoals E39 en E40

1. **Versleuteld manifest.** De store schrijft het manifest als `vsecmedia-manifest.blob`: dezelfde JSON, zonder BOM, versleuteld met `VsecChunkCrypto.EncryptSinglePayload` onder de context van de store, atomair via een tijdelijk bestand. Bij het schrijven wordt een oud leesbaar `vsecmedia-manifest.json` verwijderd. Lezen: eerst `.blob`, dan een oud `.json`, dan het oude `.jsonl`-bestand. `Exists` kent alle drie.
2. **Vaste lengte.** Vóór het versleutelen wordt de JSON met spaties aangevuld tot 2.048 bytes, of tot het eerstvolgende veelvoud daarvan.

De gewijzigde bestanden komen in `vsec-core-fixes/datalense-mutable-store/`: stap 1 en stap 2 als aparte bestanden, met een patch per stap en een cumulatieve patch tegen `vsec-core-snapshot/`. De snapshot blijft ongewijzigd.

## Opzet

Linux, .NET SDK 8. `DataLenseLabPacks` staat niet in de snapshot; de probe levert een vervanger met `LabRoot` en `LabHardwareContextHex` uit omgevingsvariabelen, per arm een eigen willekeurige context van 28 bytes. Drie armen, elk met de eigen versie van `VsecMutableTextStore.cs` voor schrijven én lezen:

| Arm | Versie |
|---|---|
| **ORIGINAL** | snapshot, ongewijzigd |
| **SEALED** | stap 1 |
| **PADDED** | stap 1 en 2 |

Synthetische gegevens, gelijk in alle armen: drie stores met de namen uit de code (`customer_access_budget`, `customer_mutable_layer`, `microllem_audit`), gevuld met regels in de vorm die de aanroepende code schrijft. Kopie 1 na een eerste reeks regels (per store een eigen aantal tussen 3 en 40); dan per store een tweede reeks van een eigen aantal (0 tot 25; minstens één store met 0); kopie 2. Een aanvaller krijgt alleen de twee kopieën.

## Wat er geteld wordt

- Leesbare manifesten; stores waarvan de naam uit een bestand volgt.
- Stores waarvan de exacte tekstlengte in een kopie te lezen is; stores waarvan de aangroei tussen de kopieën in bytes te lezen is; stores waarvan te zien is of ze veranderd zijn (uit manifest of bestandsgroottes, zonder tijdstempels).
- Bevestiging: de aanvaller krijgt per store de juiste tekst en een tekst met één gewijzigde regel, en meldt welke klopt, met wat leesbaar is.
- Groottes van het manifest per store.
- Of elke store in elke arm zijn tekst juist teruggeeft na schrijven en na aanvullen, en of het manifest een BOM heeft.

## Verwachtingen vooraf

- ORIGINAL: 3 leesbare manifesten per kopie; 3 namen; 3 exacte lengtes; de aangroei van alle 3 stores te lezen; voor alle 3 te zien of ze veranderd zijn; bevestiging juist voor 3 van 3; teruglezen juist.
- SEALED: 0 leesbaar, 0 namen, 0 exacte lengtes, 0 bevestigingen; teruglezen juist; geen BOM. De lengte van het versleutelde manifest kan nog verschillen per store en tussen de kopieën; dat wordt vastgelegd.
- PADDED: als SEALED, en daarnaast één grootte van het manifest voor alle stores in beide kopieën.
- In alle armen blijft de blob 262.144 bytes plus de vaste overhead zolang de tekst kleiner is dan 256 KiB, dus uit bestandsgroottes volgt de aangroei niet.

## Wat deze proef niet kan aantonen

- Tijdstempels van bestanden, de naam van de map (`vsec_mutable_<store>` blijft leesbaar in het pad) en het wisselen van de blobnaam bij elke schrijfactie; die laten zien dát een store geschreven is. Geteld wordt alleen wat uit manifesten en bestandsgroottes volgt.
- Of `LabHardwareContextHex` in de echte app geheim is: de definitie staat niet in de snapshot. Is die context een vaste waarde in de broncode, dan beschermt versleuteling niets tegen wie de code heeft.
- Logs boven 256 KiB worden niet opgevuld; hun blobgrootte verraadt de lengte.
- Het oude `.jsonl`-bestand is klare tekst en blijft dat tot de store opnieuw geschreven is; daarna wordt het niet automatisch verwijderd.

## Uitvoering en vastlegging

- `python -B -m experiments.datalense_copy.mutable_store --out <map>`; uitvoer `stdout.json` met de tellingen per arm, de bronhashes en de .NET-versie.
- Schone werkmap, commit en `git_dirty` in de uitvoer; uitvoer buiten de checkout.
