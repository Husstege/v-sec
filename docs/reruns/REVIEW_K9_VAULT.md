# Opdracht voor Codex · beoordeling van de Vault-inrichting in K9 (E33)

E33 vergelijkt het VSEC-prototype met HashiCorp Vault 2.2.2 op één taak: per client bepalen welke velden van synthetische factuur 427 vrijkomen, en één client intrekken. Dezelfde partij die het prototype bouwde, richtte ook Vault in en schreef de scenario's en verwachtingen. Jouw beoordeling moet uitwijzen of die vergelijking eerlijk is, of dat Vault slechter is ingericht dan een ervaren beheerder zou doen.

Je werk is beoordelen, herhalen en waar nodig een aparte, vooraf vastgelegde variant draaien. Wijzig geen geregistreerde run, geen protocol en geen EVIDENCE.md, en publiceer niets.

## Uitgangspunt

- Branch `claude/k9-vault-comparison`, de commit die dit bestand toevoegt of later. Schone werkmap (`git status` leeg).
- Python 3.12 of nieuwer met `cryptography` (ML-DSA-65 nodig).
- Vault 2.2.2 van `releases.hashicorp.com`. Controleer de zip tegen de officiële `vault_2.2.2_SHA256SUMS`. Voor Linux amd64 is dat `5700edf139113609962fe371af7d2a53de8ecb720d545dc39b43de204515d3c4`. Op Windows gebruik je `vault_2.2.2_windows_amd64.zip` en noteer je de hash zelf.
- Vault valt onder de Business Source License 1.1 (zie `LICENSE.txt` in de zip). Deze opdracht is niet-productiegebruik.

## Stap 1 · eerst zelf, zonder de conclusies

Lees in deze stap **niet** EVIDENCE.md E33, de sectie "Verwachtingen vooraf" in `docs/K9_PROTOCOL.md`, ROADMAP.md of de `summary` in de geregistreerde run. Het doel is een oordeel dat niet op het bestaande verslag leunt.

Lees wel:

- `docs/K9_PROTOCOL.md`, secties "Vraag", "Armen", "Scenario's" en "Wat deze proef niet kan aantonen".
- `experiments/k9_vault/run.py`, vooral `Vault` (r. 129–252), `App` (r. 254–297) en de scenariofuncties `s1_matrix` tot en met `s7_visibility` (r. 303–550).
- `experiments/k9_vault/vsec_direct/broker.py` en `wire.py` (ongewijzigd uit het pakket van de directe opvraagproef) en `experiments/vlm_gate/cosign.py`, klasse `Host`.
- De Vault-documentatie die je zelf relevant vindt.

Beantwoord dan, met verwijzing naar bestand en regel of naar de Vault-documentatie:

1. **Keuze van het mechanisme.** Zou een ervaren Vault-beheerder deze taak oplossen met transit-ontsleuteling per client? Of met iets anders, zoals transit-datakeys met lokale ontsleuteling, KV v2 met beleid per pad, identity entities en groepen met sjabloonbeleid, response wrapping of cert-authenticatie? Welke keuze is het eerlijkste vergelijkingspunt?
2. **Inrichting van AppRole, tokens en beleid.** Ontbreekt iets dat bij goede praktijk hoort, zoals `token_num_uses`, `secret_id_num_uses`, `token_bound_cidrs`, `secret_id_bound_cidrs`, een kortere TTL, batch tokens of TLS? Wat zou elk ervan aan de uitkomst veranderen?
3. **Per scenario (S1–S8): is de Vault-kant eerlijk gemodelleerd, en de VSEC-kant?** Let in elk geval op:
   - **S2:** tokens en API-sleutels zijn dragers; VSEC ondertekent per verzoek. Welke Vault-functies binden een verzoek of beperken herhaling?
   - **S5:** is de lijst van drie plekken om een client in te trekken volledig? Denk aan rollen, entities, leases en child tokens. Is het weglaten van paren zinvol geteld?
   - **S6a:** één van twee VSEC-rollen tegenover de Vault-server met root-token. Is dat een gelijke vergelijking, en wat zou in Vault het equivalent van een gedeelde beslissing zijn (Shamir, control groups, quorum)?
   - **S7:** klopt de manier waarop geweigerde pogingen en hun herkomst uit het auditlog worden geteld?
   - **S8:** wat verandert als de ciphertext niet door de applicatieopslag wordt uitgegeven, of als de client lokaal ontsleutelt?
4. **De VSEC-kant.** Is er iets in de broker of de scenario's dat VSEC onterecht bevoordeelt, bijvoorbeeld hoe een overgenomen rol wordt gesimuleerd of wat er niet in het auditlog komt?

Leg je antwoorden vast in een bestand met tijdstempel, vóór stap 2.

## Stap 2 · vergelijken met het protocol en de uitkomst

Lees nu `docs/K9_PROTOCOL.md` helemaal, EVIDENCE.md E33 en de geregistreerde run `results/runs/20261207T085344Z-4505d1fe`. Geef per scenario één oordeel:

- **eerlijk**
- **nadelig voor Vault**
- **nadelig voor VSEC**
- **niet te beoordelen**

Vermeld per oordeel de reden, en of een andere inrichting de uitkomst zou omdraaien. Wijs ook formuleringen in E33 aan die verder gaan dan wat gemeten is.

## Stap 3 · onafhankelijke herhaling van de ongewijzigde proef

```
python -B -m experiments.k9_vault.run --vault <pad naar vault of vault.exe> --out <map buiten de checkout>
python -B tools/rerun_check.py results/runs/20261207T085344Z-4505d1fe <map>/<run_id> --strict
VAULT_BINARY=<pad> python -B -m pytest -q -p no:cacheprovider tests/test_k9_vault.py
```

`rerun_check.py` vergelijkt de hele uitvoer. Het slaat alleen de hashes van de twee auditlogs over (verse sleutels en tijden) en, op een ander platform, de hash van de Vault-binary; de Vault-versie wordt wel vergeleken. Verwacht: gelijk. Elk verschil blijft staan en wordt gemeld.

## Stap 4 · alleen als stap 1 of 2 daar aanleiding toe geeft: een verbeterde Vault-inrichting

- Schrijf eerst een aanvulling op het protocol: wat je verandert, waarom, en wat je verwacht. Leg die vast (commit of tijdstempel) vóór de eerste run. Wijzig `docs/K9_PROTOCOL.md` zelf niet; voeg een apart bestand toe.
- Voeg de variant toe als **extra arm** (bijvoorbeeld `VAULT_HARDENED`) naast de bestaande armen, zodat de geregistreerde uitkomst vergelijkbaar blijft.
- Draai vanuit een schone werkmap en lever de run als aparte run, met manifest.

## Lever terug

- Het rapport van stap 1 (met tijdstempel) en stap 2. Per bevinding: bestand en regel, wat er staat, wat je vond, waarom het de uitkomst raakt, en ernst (fout / onnauwkeurig / onduidelijk / in orde).
- De run van stap 3: `stdout.json`, `vault-audit.log`, `vsec-audit.jsonl`, de uitvoer van `rerun_check.py`, de testuitvoer, en een `manifest.json` met omgeving, Vault-versie en hashes van zip en binary, commit en SHA-256 van elk artefact.
- Als stap 4 is uitgevoerd: de protocolaanvulling, de code, de run met manifest, en per scenario de uitkomst naast die van de oorspronkelijke armen.
- Wat je niet kon beoordelen of draaien, met reden.

Punt 8, uitvoering door een externe onderzoekspartij, blijft hiermee open. Ook Codex is geen onafhankelijke partij in die zin.
