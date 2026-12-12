# Onafhankelijke herhaling van E16 tot en met E21

Doel: E16–E21 zijn op Linux gemeten met de oorspronkelijke FLOW-sleutelsturing en staan in EVIDENCE.md nog als "not yet independently rerun". E30 heeft de JSON-variant van E16–E19 al op Windows herhaald en E24 draaide E14–E21 opnieuw met manifesten. Deze herhaling draait de oorspronkelijke opzet (FLOW, zonder manifest) op een andere machine (Windows) en vergelijkt de deterministische uitkomsten met de geregistreerde runs.

## Uitgangspunt

- Branch `research/vsec-pq`, de commit die dit bestand toevoegt of later.
- Schone werkmap (`git status` leeg) vóór elke run, zodat `git_dirty: false` is. Leg runuitvoer pas vast na alle runs, of draai elke run vanuit een schone stand.
- Python 3.12 of nieuwer met `cryptography`.
- Alles vanuit de root van de repository. Geen `--manifest`.

## Runs en referenties

| Bewijs | Commando | Geregistreerde referentie |
|---|---|---|
| E16 | `python -B -m experiments.aggregate.run --evaluator flow --out results/runs` | `20261205T112351Z-2f25c1ff` |
| E17 | `python -B -m experiments.fault_injection.run --evaluator flow --out results/runs` | `20261205T113048Z-88a26f6c` |
| E18 | `python -B -m experiments.composition.run --evaluator flow --out results/runs` | `20261205T115631Z-8ee7253d` |
| E19 | `python -B -m experiments.compromise.run --evaluator flow --out results/runs` | `20261205T122555Z-4d1e421d` |
| E20 | `python -B -m experiments.compromise.log_leakage --out results/runs` | `20261205T123504Z-11507964` |
| E21 (equivalentie, getuige) | `python -B -m experiments.compromise.tokens --out results/runs` | `20261205T130946Z-087b3ff3` |
| E21 (tokenarm) | (dezelfde run als E19) | `20261205T130945Z-b874fae6` |

De E19-run levert ook de tokenarm; vergelijk die ene run met beide referenties. Latere versies hebben armen en scenario's toegevoegd (onder meer C7 in E18); de vergelijking beperkt zich tot wat de referentie bevat.

## Vergelijken

Per run:

```
python -B tools/rerun_check.py results/runs/<referentie> results/runs/<nieuwe run>
```

Het hulpmiddel vergelijkt de hele uitvoer, niet een gekozen sectie. Rijen worden gekoppeld op hun kenmerkende velden (arm, scenario, fout, werklast), niet op positie. Wat het overslaat staat met reden in het hulpmiddel zelf en in de uitvoer onder `ignored` en `not_compared_run_metadata`: runmetadata, willekeurige nonces en zouten, waarden die van de willekeurige tokensleutel afhangen, klokmetingen en vrije tekst. Wat alleen de herhaling heeft (later toegevoegde armen en velden) staat onder `only_in_rerun` en telt alleen met `--strict` als verschil; wat alleen de referentie heeft is een verschil. Exitcode 0 betekent gelijk. Een referentie zonder vergelijkbare waarde geeft "niet gelijk" met een foutmelding; meld dat dan als zodanig. De archieven van eerdere herhalingen bevatten de uitvoer van de toenmalige versie van het hulpmiddel, die alleen de samenvatting of enkele secties vergeleek.

Verwacht, als steekproef:

- E17: B2_STRICT faalt alleen open bij F1.
- E18: B2 C1 en C2 lekken elk 8, legitiem 16/16.
- E19: B2 S1 lekt 8 zonder detectie, S2 lekt 1.
- E20 en E21: gelijke `formats`, `equivalence` en `witness`.

## Vastleggen

- Elke run als `results/runs/<run_id>/stdout.json`, ongewijzigd.
- Een `manifest.json` per herhaling met omgeving, commit, de vergelijkingsuitvoer van `tools/rerun_check.py` per run, en SHA-256 van elk artefact.
- Elk verschil blijft staan en wordt gemeld; niets wordt aangepast om gelijk te krijgen.
- Rapporteer per bewijsrij: gelijk of niet, met het run-ID van de herhaling.
