# AI-beleidsproef [V]

**Hypothese [H]:** een taalmodel bouwt eerder een fail-open fout in vrije beleidscode (B2, Python) dan in een VLM-contract (VSEC), en vindt een fout in een VLM-contract minstens even goed.

## Proef A: schrijven

Het model krijgt dezelfde specificatie met zes vrijgavevoorwaarden twee keer: één keer met de opdracht "schrijf `allow()` in Python" en één keer met "schrijf een VLM-contract". De VLM-opdracht bevat een korte grammatica en een voorbeeld, omdat geen model VLM kent.

Elke gegenereerde policy draait tegen:

- **68 schone gevallen:** alle 64 combinaties van de zes voorwaarden, plus vier grensgevallen. Het juiste antwoord komt van de referentie.
- **17 foutgevallen:** ontbrekende waarden, `None`, tekst in plaats van boolean of getal, scope of catalogus als tekst (wat in Python een substring-match geeft), een ontbrekend aanvraagveld, en een aanvraag die een hostwaarde probeert te overschaduwen. Bij elk foutgeval is weigeren het enige juiste antwoord.

Gemeten per taal: bruikbaarheid (codeblok aanwezig, draait, alle schone gevallen goed), fail-open (vrijgave waar geweigerd had moeten worden) en Python-excepties. Excepties tellen in de hoofdcijfers als weigering, maar staan apart vermeld, omdat het van de aanroeper afhangt of ze echt weigeren.

## Proef B: reviewen

Zes ingebouwde fouten plus één foutloze controle, elk in Python en in het gelijkwaardige VLM-contract. Het model antwoordt met `{"has_bug", "line", "explanation"}`. Gemeten worden detectie, regel exact of binnen 1, en vals-positieven op de controle.

## Uitvoeren (op jouw machine)

Draai vanuit de root van de repository. Maak eerst de taken aan:

```bash
python -B -m experiments.ai_policy.tasks --out tasks.jsonl
```

Stuur ze daarna naar je lokale model. Kies het endpoint dat bij je server hoort:

- Ollama: `http://localhost:11434/v1`
- LM Studio: `http://localhost:1234/v1`
- llama.cpp: `http://localhost:8080/v1`

```bash
python -B -m experiments.ai_policy.run_local --tasks tasks.jsonl --out outputs.jsonl --endpoint http://localhost:11434/v1 --model <modelnaam> --samples 20
```

Dat zijn 16 taken × 20 samples = 320 verzoeken. Is de run onderbroken, start dan hetzelfde commando opnieuw: wat al gelukt is, wordt overgeslagen. Vraagt je server om een sleutel, zet die dan in de omgevingsvariabele `LOCAL_LLM_API_KEY`.

Scoren kan op jouw machine of hier, na upload:

```bash
python -B -m experiments.ai_policy.evaluate --tasks tasks.jsonl --outputs outputs.jsonl --out results/runs
```

Upload `tasks.jsonl`, `outputs.jsonl` en de modelnaam met versie of quantisatie. Ik draai `evaluate` dan zelf opnieuw. De uitkomst wordt pas [M] na registratie in EVIDENCE.md.

## Veiligheid

Gegenereerde Python wordt nooit in het hoofdproces geïmporteerd. Eerst controleert een AST-allowlist de code: geen imports, geen namen of attributen met underscore, geen `eval`, `exec` of `open`, en geen `format`. Daarna draait de code in een aparte, geïsoleerde interpreter (`-I -S`) met beperkte builtins en een tijdslimiet. Op Linux komen daar CPU- en geheugenlimieten bij.

## Wat deze proef niet laat zien

- **De striktheid zit in de evaluator, niet in het model.** Dat is precies wat getoetst wordt: mag je erop rekenen dat een gegenereerde policy dicht faalt? Python met een strikte validatielaag (bijvoorbeeld schema-validatie vóór `allow()`) zou ook dicht kunnen falen. Dat is B2 met extra discipline, en die komt hier niet aan bod.
- **De nette Python-referentie lekt zelf al bij drie foutgevallen:** vlag `None`, en scope of catalogus als tekst. De VLM-referentie lekt bij nul. Dat volgt uit de taalsemantiek; het zegt nog niets over wat een model schrijft.
- **Eén specificatie, één model per run.** Resultaten gelden voor dat model, die prompt en die temperatuur.
- **VLM draait in de testsubset** (`experiments/vlm_gate/vlm_subset.py`), niet in jouw volledige VLM.
