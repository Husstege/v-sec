# DataLense: versleuteld manifest als reparatie van E38

Vastgelegd op 9 december 2026, vóór de reparatie en de meetcode bestaan. Wat hieronder staat, verandert na de eerste meetrun niet meer; afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Aanleiding

E38 liet zien dat een gestolen kopie van een DataLense-opslag de waarden van velden met weinig mogelijke waarden prijsgeeft. Het leesbare manifest bevat `original_sha256`, de SHA-256 van de klare CSV, en die is met een woordenlijst terug te rekenen. Daarnaast schrijft de writer het manifest met een UTF-8 BOM die de eigen reader weigert.

De reparatie komt **niet** in `vsec-core-snapshot/`: die map is een ongewijzigde kopie van de originele VSEC Core en wordt nooit aangepast. De gerepareerde writer en een patch komen in `vsec-core-fixes/datalense-sealed-manifest/`, om in de originele VSEC Core toe te passen.

## Reparatie

1. De writer schrijft het manifest als `vsecmedia-manifest.blob`: dezelfde JSON, zonder BOM, versleuteld met de bestaande native functie `VsecChunkCrypto.EncryptSinglePayload` onder de hardwarecontext van de pack. Er komt geen leesbaar `vsecmedia-manifest.json` meer.
2. Een pack geldt als bestaand als `vsecmedia-manifest.json` (oud formaat) of `vsecmedia-manifest.blob` bestaat; dat geldt in de writer en in de existentiecontrole van `VsecInvoiceDetailMaterializer.cs`.
3. De reader verandert niet. Hij leest een versleuteld manifest al, met de context uit `VSEC_DATALENSE_HARDWARE_CONTEXT_HEX` of `<schijf>/VSEC/hardware_context.hex`.

## Opzet

Linux, .NET SDK 8. Twee armen, elk met een eigen willekeurige context van 28 bytes en dezelfde synthetische gegevens als E38: 32 facturen (427 tot 458), per factuur status, amount en iban; statussen SETTLED, PENDING, ON_HOLD en OVERDUE elk 8 keer; verschillende bedragen tussen EUR 100,00 en EUR 999,99; iban `TEST-` plus 24 willekeurige hexcijfers. Per veld één pack, 96 packs per arm.

| Arm | Writer | Reader |
|---|---|---|
| **ORIGINAL** | `vsec-core-snapshot/VSEC-DATALENCE/VsecIndexPackWriter.cs`, ongewijzigd | snapshot-reader, ongewijzigd |
| **SEALED** | gerepareerde writer | snapshot-reader, ongewijzigd |

Een aanvaller krijgt alleen de opslagmap, niet de context, de gegevens of de koppeltabel. Hij probeert per pack, met wat leesbaar is: de bronnaam, `original_sha256` en `chunks[0].plain_sha256` (de SHA-256 van de opgevulde payload) tegen een woordenlijst van 20 statussen en alle bedragen van EUR 0,00 tot EUR 9.999,99, met de CSV-vorm `field,value\n<veld>,<waarde>\n` en de vaste opvulling van de writer. Pas daarna wordt tegen de waarheid gescoord.

## Wat er geteld wordt

- Leesbare manifesten; packs waarvan de bronnaam factuur en veld noemt.
- Waarden letterlijk in een bestand of pad (68 verschillende).
- Teruggewonnen waarden per veld, apart via `original_sha256` en via `plain_sha256`.
- Paren packs met gelijke waarde die aan leesbare gegevens te koppelen zijn.
- Lengtes van de manifestbestanden per veld.
- Reader: of de ongewijzigde snapshot-reader van elke pack de juiste waarde teruggeeft (96 lookups per arm, met de context in de omgevingsvariabele); of het manifest een BOM heeft.

## Verwachtingen vooraf

- ORIGINAL: alle 96 manifesten leesbaar, 96 bronnamen; via `original_sha256` 32 van 32 statussen en 32 van 32 bedragen terug, 0 ibans; via `plain_sha256` dezelfde aantallen (een tweede route die E38 niet testte); 112 gelijke paren gekoppeld; manifest met BOM; de snapshot-reader weigert elke pack van de eigen writer (de BOM), dus 0 van 96 lookups.
- SEALED: 0 leesbare manifesten, 0 bronnamen, 0 teruggewonnen waarden via beide routes, 0 gekoppelde paren; geen BOM; de ongewijzigde snapshot-reader leest 96 van 96 packs met de juiste waarde.
- Beide armen: 0 waarden letterlijk.
- Restlek dat blijft: de lengte van het versleutelde manifest kan het veld verraden (in E38: 1.135 tegen 1.133 bytes). Dat wordt vastgelegd, niet verholpen.

## Wat deze proef niet kan aantonen

- Synthetische gegevens en een kopie van het bestandssysteem; geen schijfimage, vrije ruimte, procesgeheugen of live toegang.
- Wie de context heeft, opent alles; de reparatie beschermt alleen een kopie zonder context.
- `VsecMutableTextStore.cs` heeft hetzelfde patroon (klare hash in een leesbaar manifest) en valt buiten deze reparatie.
- De Windows-app zelf, met WPF en de echte opslagpaden, wordt niet gebouwd.

## Uitvoering en vastlegging

- `python -B -m experiments.datalense_copy.sealed_manifest --out <map>`; de .NET-probe wordt door de run gebouwd. Uitvoer `stdout.json` met de tellingen per arm, de bronhashes van writer en reader, de .NET-versie en de manifestlengtes.
- Schone werkmap, commit en `git_dirty` in de uitvoer; uitvoer buiten de checkout.
