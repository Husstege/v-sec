# DataLense: vaste lengte van het versleutelde manifest

Vastgelegd op 9 december 2026, na E39 en vóór deze wijziging en de meetcode bestaan. Wat hieronder staat, verandert na de eerste meetrun niet meer; afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Aanleiding

E39 verzegelde het manifest: de inhoudshashes zijn niet meer leesbaar. Eén gemeten onderscheid bleef: het versleutelde manifest van een IBAN-veld is 1.130 bytes, dat van status en amount 1.132 bytes. Wie een kopie van de opslag heeft, kan daarmee de IBAN-packs aanwijzen. Deze stap neemt alleen dat onderscheid weg; de eerste wijziging (E39) blijft ongewijzigd.

## Wijziging

- De writer vult de JSON van het manifest vóór het versleutelen aan met spaties tot een vaste lengte van 2.048 bytes. Is de JSON langer, dan tot het eerstvolgende veelvoud van 2.048 bytes. Spaties na het JSON-object zijn geldige JSON.
- Verder gelijk aan de gerepareerde writer van E39. De reader verandert niet.
- De gewijzigde writer komt in `vsec-core-fixes/datalense-fixed-manifest-length/`, met een patch ten opzichte van de E39-writer en een cumulatieve patch ten opzichte van `vsec-core-snapshot/`. De snapshot blijft ongewijzigd.

## Opzet

Zelfde gegevensvorm, aanvaller en meetcode als E39 (`experiments/datalense_copy/sealed_manifest.py`, ongewijzigd hergebruikt). Twee armen, elk met een eigen context, beide met de ongewijzigde snapshot-reader:

| Arm | Writer |
|---|---|
| **SEALED** | de E39-writer (`vsec-core-fixes/datalense-sealed-manifest/`) |
| **PADDED** | de writer met vaste manifestlengte |

## Wat er geteld wordt

Alles wat E39 telt, en daarnaast, alleen uit wat een kopie laat zien: per pack de vector van bestandsgroottes en het aantal bestanden. Geteld wordt het aantal verschillende vectoren, en of een vector het veld (status, amount, iban) verraadt: het aantal packs waarvan het veld uit de vector volgt omdat die vector maar bij één veldtype voorkomt.

## Verwachtingen vooraf

- SEALED: twee groottes van het manifest, waarvan één alleen bij iban; 32 packs waarvan het veld uit de grootte volgt; verder als in E39 (0 leesbaar, 0 teruggewonnen, 0 gekoppeld, geen BOM, reader 96 van 96).
- PADDED: één grootte van het manifest (2.048 bytes plus de vaste overhead van de versleuteling) voor alle 96 packs; één vector van bestandsgroottes; 0 packs waarvan het veld uit de groottes volgt; verder als SEALED, met de ongewijzigde reader 96 van 96 juist.

## Wat deze proef niet kan aantonen

- Alleen groottes en aantallen van bestanden; tijdstempels, volgorde van aanmaken, mapnamen in de tijd, schijflayout en toegangspatronen worden niet beoordeeld.
- Velden waarvan de JSON boven de 2.048 bytes komt (zeer lange bronnamen) vallen in een grotere klasse; dat komt in deze gegevens niet voor.
- `VsecMutableTextStore.cs` blijft buiten beschouwing, zoals in E39.

## Uitvoering en vastlegging

- `python -B -m experiments.datalense_copy.manifest_length --out <map>`; uitvoer `stdout.json` met de tellingen per arm en de bronhashes.
- Schone werkmap, commit en `git_dirty` in de uitvoer; uitvoer buiten de checkout.
