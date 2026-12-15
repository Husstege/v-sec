# V-SEC E60 Developer Preview 1.2.0-preview.1

[Download the Windows kit](https://github.com/Husstege/v-sec/releases/download/v1.2.0-preview.1/V-SEC-E60-1.2.0-preview.1-Windows-x64.zip) · [SHA-256](https://github.com/Husstege/v-sec/releases/download/v1.2.0-preview.1/V-SEC-E60-1.2.0-preview.1-Windows-x64.zip.sha256) · [English guide](E60/docs/en.md) · [Dutch guide](E60/docs/nl.md) · [Report](E60/REPORT.md) · [Packaging changes](E60/CHANGES.md)

E60 provides a local HTTP API and experimental Python, .NET and TypeScript clients for selective release of encrypted fields. An invoice example requests payment status alone and then adds a disallowed IBAN. The local software suite passed 28 checks. A separate simulation reproduced the sequence of 14 E59 decisions with two releases and twelve refusals. The HTTP median exceeded the direct median by 14.74 ms, missing the target below 10 ms. Both logical roles in the general service share one process and one account. Synthetic records only. No live AI model, hardware validation of this API or independent replication.

The E59 hardware evidence below belongs to the earlier v1.1 research prototype. The preview does not supersede that evidence.

---

# V-SEC Research Prototype 1.1

**V-SEC by Emil Husstege · 13 December 2026 · [E59 measured result and verification guide](https://github.com/Husstege/v-sec/tree/v1.1/results/runs/20261213T110404Z-1a2a21ba)**

V-SEC studies how to limit which encrypted fields an application can release for an approved task. In E59 a Windows source encrypted and read back 6.2 million synthetic TelNova customers in 31 million blocks. One operator used two physical FIDO2 keys and a separate Linux gateway to test 14 requests for one customer. Sales received the name and phone number. Finance received the outstanding balance and IBAN. The other 12 requests triggered no block reads and delivered no fields.

## Direct downloads

Zenodo may report too many files for its ZIP preview. Use Download on the record or choose a direct download below. The customer table is separate. You do not need the invoice history.

- [Full V-SEC v1.1 source and evidence (ZIP)](https://github.com/Husstege/v-sec/archive/refs/tags/v1.1.zip)
- [English E59 kit (ZIP)](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/downloads/V-SEC-E59-English.zip) · [SHA-256](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/downloads/V-SEC-E59-English.zip.sha256)
- [E59 hardware evidence (ZIP)](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/results/runs/20261213T110404Z-1a2a21ba/20261213T110404Z-1a2a21ba.zip) · [SHA-256](https://raw.githubusercontent.com/Husstege/v-sec/v1.1/results/runs/20261213T110404Z-1a2a21ba/20261213T110404Z-1a2a21ba.zip.sha256)
- [TelNova v0.4 customer table (Parquet, separate download)](https://github.com/Husstege/telnova/releases/download/v0.4/telnova-v0.4-customers.parquet)

The evidence ZIP intentionally contains two disposable test recipient keys. With the synthetic table and verification scripts, you can reconstruct all four delivered values without physical keys. The customer table SHA-256 is `2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7`.

## Reproduce the trial

Run `20261213T110404Z-1a2a21ba` met the 15 preregistered criteria. The [English instructions](https://github.com/Husstege/v-sec/blob/v1.1/E59/README.md) cover simulation, key registration and verification. For a hardware repeat, use [the preregistered commit](https://github.com/Husstege/v-sec/tree/04badc1f4455b3963ca10a201162c4e4352448e6/E59). Its E59 folder is byte-identical to the one in v1.1.

Version 1.1 also includes [E53 results and the English kit](https://github.com/Husstege/v-sec/tree/v1.1/E53/en), the [E55 protocol and kit](https://github.com/Husstege/v-sec/tree/v1.1/E55) and [E56 results](https://github.com/Husstege/v-sec/tree/v1.1/E56). The [v1.0 archive](https://doi.org/10.5281/zenodo.25122570) remains available.

## Limits

Both daily counters started at 199 and reached 200. One Windows account hosted the source, roles, recipients and shared ledger. Copy checks covered a directory. The trial did not test a compromised running host, a full working day or a live AI agent. Device provenance was not attested. Independent hardware replication remains open.

Software is licensed under Apache-2.0. Original documentation and results are licensed under CC BY 4.0. See LICENSING.md for third-party terms.

---

# V-SEC Research Prototype 1.0

**V-SEC (Verified Security), by Emil Husstege.** Openbare kopie van onderzoeksversie 1.0 (private tag `v1.0-research`, 12 december 2026). Wat in deze kopie ontbreekt en waarom, staat in [PUBLIC_COPY.md](PUBLIC_COPY.md).

Deze versie is bevroren: er komen geen functionele wijzigingen meer in. De meetresultaten, mislukte pogingen en beperkingen staan in [EVIDENCE.md](EVIDENCE.md), `results/runs/` en `results/failed/`; de ruwe bestanden zijn byte voor byte bewaard, op de onderdelen na die in PUBLIC_COPY.md staan.

## Wat V-SEC aantoont

V-SEC beschermt gegevens die al bestaan, zonder de toepassing ervan te herschrijven. Elke waarde staat versleuteld in een eigen pack met een eigen context. Die context bestaat alleen als twee onafhankelijke rollen elk hun deel vrijgeven. Een rol geeft haar deel alleen vrij nadat ze zelf heeft gecontroleerd:
- dat een mens met een fysieke sleutel precies deze taak heeft goedgekeurd: deze agent, dit veld, deze factuur en deze ontvanger;
- dat de andere rol hetzelfde besluit heeft ondertekend.

Gemeten (E46): bij zes waarnemingen op bestandskopieën van één proefstick ging geen van de 96 testpacks open met de onderzochte kandidaten. Aantallen, bestandsgroottes en tijden blijven wel zichtbaar.

### Gemeten resultaten ([M]) die deze versie dragen

| Rij | Wat is gemeten |
|---|---|
| E44 | **Productpatch.** Runtime en opslag gaan alleen open met een geregistreerde YubiKey (`prf`), met A en B als gelijkwaardige sleutels. Veldrechten lopen alleen via de broker. Een kopie zonder sleutel opent niets. 22 van 22 verwachtingen, op Windows met twee fysieke sleutels. |
| E45 | **Vrijgave per eenheid.** Elk pack heeft een eigen context, verdeeld over twee rollen. Voor een goedgekeurde taak opent de ontvanger precies 1 van de 96 packs; de andere 95 blijven dicht. Eén aandeel alleen opent niets. |
| E46 | **Deel A op de gepatchte versie.** Een kopie van alleen de packs, een volledige bestandskopie en de stick met zijn vingerafdruk openen 0 van 96 packs, vóór en na één vrijgave. |
| E47 | **Hardware-arm van E45.** Eén goedkeuring met fysieke sleutel A opent precies één pack; vier andere aanvragen krijgen 0 aandelen. |
| E48 | **Vault-route.** Een bestand dat in de Vault wordt gesleept, wordt opgeslagen als 96 verzegelde packs. Na één goedkeuring krijgt ontvanger A alleen de status uit dat bestand. |
| E49 | **Rolgeheimen onder een eigen sleutel**, in software. Ze worden veilig bewaard en zijn herstartbaar. Een kopie zonder de sleutels levert niets op. 11 van 11. |
| E50 | **Hardware-arm van E49.** De rolgeheimen onder twee fysieke YubiKeys. 11 van 11. |
| E51 | **Eenmalige vrijgave** met twee fysieke rolsleutels en kortlevende sleutelprocessen per aanvraag. Precies 1 vrijgave en 8 weigeringen, ook met dezelfde goedkeuring binnen haar geldigheidsduur. Herhaald vanaf de vooraf vastgelegde bron. Twee rollen op één pc onder één account, met een gesimuleerde agent. |

Daarvoor liggen E6 tot en met E43. Daarin zitten onder andere:
- **De co-signerende poort:** de VLM-poort met overeenstemming tussen de rollen (E14, E15).
- **Fouten en compromittering:** foutinjectie, compositie en compromittering met een getuige (E17 tot en met E21).
- **Post-quantum:** ML-DSA-65 in de tweede fase (E24).
- **Goedkeuringsbinding met FIDO2** (E34).
- **Vergelijkingen met bestaande systemen:** Vault en OpenTDF (E33, E35).
- **Datalense-lekken en hun reparaties:** E38 tot en met E43, met de reparaties van de externe review in E42.

### Wat niet [M] is

- **E52, de nachtserie.** Aparte rolprocessen, eenmalige sessies, volgorde bij gelijktijdige aanvragen, herstel en ontvangstbewijzen, in software. Het archief is hier gecontroleerd: alle 18 controles geven dezelfde uitkomst. De protocollen zijn echter niet aantoonbaar vóór de runs vastgelegd. E52 is de softwarebasis van E51 en blijft "Registered, not yet [M]".
- **E8 tot en met E10 en E36 tot en met E38** blijven ook geregistreerd zonder [M]; de reden staat per rij.

### Mislukte pogingen, bewaard

In `results/failed/` staan:
- de eerste poging van de DataLense-context (`20261210T210616Z-bbecc46f`);
- de eerste T1–T9-poging (`20261211T085118Z-ae4c42ba`);
- de eerste hardwarepoging van de rolsleutels (`20261212T073100Z-054d9304`): de verkeerde sleutel werd aangeraakt, omdat het script daar onduidelijk was;
- een log van de K9b-proef.

De eerste E51-run vóór de vastlegging in Git en de mislukte eerste pogingen uit de nachtserie staan bij hun rij.

## Grenzen van deze versie

- **Eén pc, één Windows-account.** Broker en rollen draaien op één machine. Een beheerder of SYSTEM kan alles lezen. Aparte besturingssysteemaccounts, aparte machines en een HSM zijn niet gemeten.
- **Synthetische gegevens en een lokale testclient** met de naam Grok, geen live model.
- **Geheugen.** Na het starten staan de rolgeheimen in het geheugen. Geheugenwissing, het wisselbestand en crashdumps zijn niet onderzocht.
- **Sleutel uittrekken stopt een draaiende sessie niet** (E49, E50, R11). Alleen een freeze of een herstart stopt hem. Per aanvraag kortlevende processen (E51) beperken dit voor nieuwe vrijgaven.
- **Staat van de rollen.** Budget, freeze en gebruikte nonces staan in E49 en E50 alleen in het geheugen; een herstart wist ze.
- **Wat de ontvanger heeft, houdt hij.** Een vrijgave kan niet worden ingetrokken.
- **Inrichten.** Tijdens het inrichten kent één proces alle contexten.
- **Het scherm van de goedkeurder** wordt vertrouwd. De taak wordt getoond op de computer, niet op de sleutel.
- **Niet openbaar.** De consumer-ui (waarop het Vault-deel van E48 is gebouwd) en de volledige app-kopieën van deel A zijn privé gebleven. De ruwe E48-run staat hier, dus de getallen zijn na te rekenen; het Vault-deel opnieuw bouwen kan alleen met die privébestanden.
- **Post-quantum.** De fysieke goedkeuringen gebruikten ES256. ML-DSA-65 en de hybride sleutelverpakking zijn in software beproefd (E24, E34); een PQC-YubiKey is een voorgenomen vervolgstap.
- **Herhaling.** De hardwareruns zijn door de eigen onderzoekers uitgevoerd en hier gecontroleerd, niet door een onafhankelijke derde herhaald.

## Reproduceerbaarheid

**Op elke machine, zonder sleutels**, vanuit de hoofdmap van een checkout van deze repository:
- `python -B -m pytest -q`: bij de bevriezing 292 geslaagd en 5 overgeslagen.
- `python tools/evidence_check.py`: controleert de in `evidence/claims.json` gekoppelde getalsclaims tegen de ruwe uitvoer, plus de afzonderlijke controles op hashes, run-ID's en commitverwijzingen. Andere getallen in het register controleert het niet.
- `python tools/run_manifest.py check`: controleert de manifesten van alle runs.
- De softwarearmen opnieuw draaien:
  - `python -B -m experiments.product_key.unit_release --out <map buiten de checkout>` (E45);
  - `python -B -m experiments.product_key.role_keys --software --out <map buiten de checkout>` (E49).

  Nodig: Python 3.12 of nieuwer, .NET 8 SDK, `cryptography` en `fido2==2.2.1`.

**Op Windows, met FIDO2-sleutels met `hmac-secret`:**
- E50 met sleutels A en B: `Start-Rolsleutels.cmd --out <map buiten de checkout>`;
- E47 met alleen sleutel A: `python -B -m experiments.product_key.unit_hardware_a --out <map buiten de checkout>`.

Elk script zegt welke sleutel erin moet. Gebruik een schone checkout.

**E44 en E51:** de metingen zijn aan de hand van de archiefbestanden te controleren. Voor een nieuwe hardwaremeting van E44 zijn ook de aangepaste Windows-applicaties en een lege teststick nodig. De vastgelegde E51-route vereist de oorspronkelijke basisexport en de bijbehorende .NET-buildbestanden. Deze aanvullingen worden niet volledig meegeleverd. Een aparte, openbaar herhaalbare E51-proef is gepland.

**Wat elke meting meeneemt:** de commit en de status van de werkboom, de hashes van de bronbestanden en een manifest. Ontvangen pakketten blijven ongewijzigd in `received/`. Wat hier is nagerekend, staat apart in `verification.json`.

Zie ook [REPRODUCIBILITY.md](REPRODUCIBILITY.md) voor de oudere metingen.

## Resterende onderzoeksvragen (versie 2)

1. **Scheiding:** broker en rollen onder aparte accounts, met eigen rechten (conceptprotocol stap 2); daarna aparte machines met een YubiKey of YubiHSM 2 per rol.
2. **Blijvende rolstaat:** budget, freeze, nonces en volgnummers die een herstart overleven, met bescherming tegen het terugzetten van een oudere staat via de andere rol of de getuige.
3. **Geheugenbescherming:** VirtualLock en DPAPI, en meten wat een geheugendump van elk proces oplevert.
4. **Sessies:** het einde van een sessie koppelen aan het verwijderen van de sleutel of aan een tijdslimiet.
5. **E52 naar [M]:** de nachtproeven opnieuw draaien met vooraf vastgelegde protocollen.
6. **Minder zichtbare structuur:** minder bestanden en grootteklassen voor DataLense, zodat een kopie niet langer verraadt hoeveel facturen en velden er zijn.
7. **Het contract gebonden aan de data:** de hash van het beleidscontract in de versleuteling van elk pack.
8. **De andere apps naar de YubiKey-route:** Screener, Notary, de vault en `vsec.blob`.
9. **Post-quantum:** goedkeuringen met ML-DSA op een PQC-YubiKey, en ML-KEM aan de kant van de ontvanger. Daarbij dezelfde taak vóór en na de overstap.
10. **Bulkproef met een gekaapt account:** hoeveel klanten komen vrij vóór budget, rollen of freeze ingrijpen?
11. **Onafhankelijke herhaling** van de hardwareruns door een derde partij.

## Openbare kopie

Deze repository is de openbare kopie van de private onderzoeksversie. De volledige geschiedenis en de privéonderdelen blijven in de private repository; commitnummers in het bewijsregister verwijzen daarnaar en staan met hun tijdstip in `evidence/private-history.txt`. Zie [PUBLIC_COPY.md](PUBLIC_COPY.md).
