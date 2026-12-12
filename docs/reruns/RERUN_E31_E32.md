# Onafhankelijke herhaling van E31 en E32

Doel: E31 (bytepariteit, native) en E32 (rollback na een herstart) zijn op Linux gemeten en nog niet onafhankelijk herhaald. Deze herhaling draait dezelfde code op Windows en vergelijkt de uitkomsten met de geregistreerde runs.

## Uitgangspunt

- Branch `research/vsec-pq`, de commit die dit bestand toevoegt of later.
- Schone werkmap (`git status` leeg) vóór elke run. Leg runuitvoer pas vast na alle runs.
- Python 3.12 of nieuwer met `cryptography` (ML-DSA-65 voor E32), en de .NET 8 SDK voor E31.
- Alles vanuit de root van de repository.

## E31: bytepariteit (native)

De native referentie staat in het E24-archief. Pak die eenmalig uit buiten de repository, bijvoorbeeld:

```
python -c "import zipfile; z=zipfile.ZipFile('results/runs/20261205T142948Z-phase2-manifest-acceptance/raw.zip'); z.extractall('<buiten-de-repo>/e24raw', [n for n in z.namelist() if n.startswith('native-reference/')])"
```

Draai daarna vier runs, alle schalen (geen `--sizes`), met de uitvoer buiten de repository of in een nieuwe map:

| Run | Commando | Geregistreerde referentie |
|---|---|---|
| E12 enkel | `python -B -m experiments.pq_acceptance.native_scale E12 --native-reference <e24raw>/native-reference --out <map>/E12-single.json --single-read` | `results/runs/20261206T090000Z-native-single-read/E12-single.json` |
| E12 dubbel | (zelfde, zonder `--single-read`, naar `E12-double.json`) | `.../E12-double.json` |
| E13 enkel | `python -B -m experiments.pq_acceptance.native_scale E13 --native-reference <e24raw>/native-reference --out <map>/E13-single.json --single-read` | `.../E13-single.json` |
| E13 dubbel | (zelfde, zonder `--single-read`, naar `E13-double.json`) | `.../E13-double.json` |

Vergelijk per run:

```
python -B tools/native_parity_check.py results/runs/20261206T090000Z-native-single-read/<naam>.json <map>/<naam>.json
```

Het native fixture wordt per run opnieuw gemaakt; bestands-ID's, offsets en routeringsidentifiers verschillen dus altijd. Het hulpmiddel vergelijkt wat daar niet van afhangt, voor alle drie de armen (VsecUnit, B2Region, B2Unit): de manifestwerklast (vrijgaven, weigeringen, tokenbewerkingen, door de manifestcontrole gelezen en ontvangen ciphertextbytes), dezelfde tellers met de sleutelaudit, de sleutelaudit zelf en de treffer-, weiger- en geforceerde-missermaten (onder meer 176 B per lezing, 148 B piek klare tekst). Ook de leesmodus en de hashes van de native bronnen en van het aangepaste programma moeten gelijk zijn. Wat niet wordt vergeleken staat met reden onder `not_compared` in de uitvoer: routeringsidentifiers, de missers (een vals-positieve Bloom-treffer leest één pagina), de afzonderlijke gevallen en de indeling. Dekking telt mee: een schaal die de referentie heeft gemeten en de herhaling niet, is een verschil (`registered_scales_not_measured_in_rerun`). Een schaal die alleen de herhaling heeft gemeten staat onder `scales_measured_only_in_rerun`; de E12-indeling is stochastisch en weigerde in E24 en E31 bij 131.072, 262.144 en 1.048.576 records. Exitcode 0 betekent: alle armen gelijk op alle schalen die in beide zijn gemeten, en geen geregistreerde schaal ontbreekt.

Verwacht per gemeten schaal: 32 vrijgaven, 0 geweigerd, 64 tokenbewerkingen. Enkel: 0 B gelezen door de manifestcontrole, 5.632 B ontvangen. Dubbel: 5.632 B gelezen, 0 B ontvangen.

## E32: rollback na een herstart

```
python -B -m experiments.pq_acceptance.rollback --out results/runs
python -B tools/rerun_check.py results/runs/20261206T084909Z-cb29a1db results/runs/<nieuwe run>
```

Vergeleken wordt de samenvatting; de tijden in `steady_state_cost` zijn machineafhankelijk en vallen erbuiten. Meld ze wel. Verwacht: rollback vrijgegeven na een herstart alleen in IN_MEMORY, na een teruggezette back-up in IN_MEMORY en PERSISTENT, nooit in WITNESSED; legitiem 3/3 in R5; R6 WITNESSED 1/2; R7 geweigerd.

## Vastleggen

- De vier native rapporten en de E32-run ongewijzigd, met één `manifest.json` met omgeving (ook `dotnet --version`), commit, de vergelijkingsuitvoer per run en SHA-256 van elk artefact.
- Elk verschil blijft staan en wordt gemeld; niets wordt aangepast om gelijk te krijgen.
- Rapporteer per run: gelijk of niet, met run-ID's, en bij E31 welke schalen gemeten of geweigerd zijn.
