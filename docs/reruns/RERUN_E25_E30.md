# Onafhankelijke herhaling van E25 tot en met E30

Doel: E25–E30 zijn op Linux gemeten en nog niet onafhankelijk herhaald. Deze herhaling draait dezelfde code op een andere machine (Windows) en vergelijkt de deterministische uitkomsten met de geregistreerde runs. E29 heeft al een onafhankelijke kant: de eigen VLM 0.1.1 rekende het corpus door (`20261205T171621Z-d36c44bf`). Hier gaat het om de repositorykant.

## Uitgangspunt

- Branch `research/vsec-pq`, minstens commit `0fb558f` plus de commit die dit bestand toevoegt.
- Schone werkmap (`git status` leeg) vóór elke run, zodat `git_dirty: false` is. Leg runuitvoer pas vast na alle runs, of draai elke run vanuit een schone stand.
- Python 3.12 of nieuwer met `cryptography` (ML-DSA-65 is nodig voor E25, E26 en E30).
- Alles vanuit de root van de repository.

## Runs en referenties

| Bewijs | Commando | Geregistreerde referentie |
|---|---|---|
| E25 | `python -B -m experiments.compromise.targeted --out results/runs` | `20261205T144546Z-0a6d6028` |
| E26 | (dezelfde run als E25) | `20261205T145339Z-5fc68ecb` |
| E27 | `python -B -m experiments.compromise.log_batching --out results/runs` | `20261205T154228Z-2eaad9ce` |
| E28 | `python -B -m experiments.deployment.k7 --out results/runs` | `20261205T154237Z-209268a4` |
| E29 | `python -B -m experiments.vlm_gate.native_json run --out results/runs` | `20261205T170710Z-47815e3d` |
| E30 (E16) | `python -B -m experiments.aggregate.run --out results/runs` | `20261205T182918Z-385a3cdb` |
| E30 (E17) | `python -B -m experiments.fault_injection.run --out results/runs` | `20261205T182918Z-11f46139` |
| E30 (E18) | `python -B -m experiments.composition.run --out results/runs` | `20261205T172550Z-471720d9` |
| E30 (E19, E21-tokenarm) | `python -B -m experiments.compromise.run --out results/runs` | `20261205T172606Z-c27d8a7f` |
| E30 (E25/E26) | (de E25-run hierboven) | `20261205T172607Z-2dd1d5a7` |

De E25-run levert drie armen en tien scenario's. De vergelijking met de E25-referentie beperkt zich tot de twee armen en acht scenario's die toen bestonden.

Daarnaast, als controle op de JSON-sleutelsturing van E30: dezelfde vijf E30-proeven met `--evaluator flow`. Hun samenvattingen moeten gelijk zijn aan die met JSON.

## Vergelijken

Per run:

```
python -B tools/rerun_check.py results/runs/<referentie> results/runs/<nieuwe run>
```

Het hulpmiddel vergelijkt de hele uitvoer, niet een gekozen sectie. Rijen worden gekoppeld op hun kenmerkende velden (arm, scenario, fout, werklast), niet op positie. Wat het overslaat staat met reden in het hulpmiddel zelf en in de uitvoer onder `ignored` en `not_compared_run_metadata`: runmetadata, willekeurige nonces en zouten, waarden die van de willekeurige tokensleutel afhangen, klokmetingen en vrije tekst. Wat alleen de herhaling heeft (later toegevoegde armen en velden) staat onder `only_in_rerun` en telt alleen met `--strict` als verschil; wat alleen de referentie heeft is een verschil. Exitcode 0 betekent gelijk. Een referentie zonder vergelijkbare waarde geeft "niet gelijk" met een foutmelding; meld dat dan als zodanig. De archieven van eerdere herhalingen bevatten de uitvoer van de toenmalige versie van het hulpmiddel, die alleen de samenvatting of enkele secties vergeleek.

Verwacht, als steekproef:

- E25/E26: lek 0 in alle scenario's; legitiem bediend na detectie GLOBAL 0/16, TARGETED en TARGETED_SIGNED 16/16 (S4: 5/16 tegen 15/16); S8 TARGETED 0/16, TARGETED_SIGNED 16/16; S9 replays 4/4 tegen 0/4; S10 0/16 in alle armen.
- E27: IMMEDIATE nauwkeurigheid 1,0 tegen basis 0,8451; alle PADDED-varianten voordeel 0,0.
- E28: openzettende enkele weglatingen B2 3/18, B2_CENTRAL 2/12, VSEC 0/28.
- E29: 14/14 controles, contracthash gelijk; 4.884 aanvragen, 270 toegestaan, 1 verschil (`edge:used_negative`).
- E30: E17 VSEC_VLM faalt alleen open bij F1.

## Vastleggen

- Elke run als `results/runs/<run_id>/stdout.json`, ongewijzigd.
- Een `manifest.json` per herhaling met omgeving, commit, de vergelijkingsuitvoer van `tools/rerun_check.py` per run, en SHA-256 van elk artefact.
- Elk verschil blijft staan en wordt gemeld; niets wordt aangepast om gelijk te krijgen.
- Rapporteer per bewijsrij: gelijk of niet, met het run-ID van de herhaling.
