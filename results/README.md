# Resultaten

**Emil Husstege.**

Elke run van `harness.vsecbench.run` krijgt een eigen map `runs/<run-ID>/` met `manifest.json`, `raw.jsonl` en `summary.json`.

## Regels

- **Een run is geen meting.** Een resultaat krijgt pas het label [M] als het in [EVIDENCE.md](../EVIDENCE.md) staat, met:
  - de run-ID;
  - de commit van de harness;
  - de omgeving;
  - de fixture- en workload-hashes;
  - een verwijzing naar de ruwe uitvoer in deze map.
- **Negatieve resultaten blijven bewaard.** Mislukte runs, afwijkingen van B0 en runs die een hypothese weerleggen worden nooit verwijderd. Ze worden geregistreerd met dezelfde gegevens als positieve resultaten.
- **Testruns worden niet gecommit.** Proefruns tijdens de ontwikkeling van de harness worden buiten de repository gemaakt. Ze krijgen geen run-ID in EVIDENCE.md.
- **Gesimuleerde tokens** (`token_sim.py`) leveren alleen gesimuleerde latentie op, geen hardwareresultaat.
