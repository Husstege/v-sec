# Research roadmap

1. **Establish provenance.** Use the recovered evidence bundle and the locally reproduced entropy result as the starting point. Verify the v1.1 candidate, reconcile the v1.0 copies and trace each remaining historical claim to its artifact and measurement boundary. Maintain the [evidence register](EVIDENCE.md).
2. **VSEC Core.** Specify the minimum authorized operation and instrument all plaintext-producing paths. Use full-file decryption to validate instrumentation and indexed chunked authenticated encryption as the research baseline. Establish exact output agreement and zero unauthorized payloads in the declared denial matrix. Measure full-file decryption per operation, preprocessing, service startup and cumulative repeated-query exposure separately.
3. **Semantically dead indexes.** Define the observable leakage for storage and query observers. Compare protected routing with access-controlled exact routing on identical synthetic workloads. Measure at-rest and observable-query leakage, lookup latency, build/update cost and storage overhead. Publish uncertainty and scale limits.
4. **Positive Bloom.** Compare exact-only routing with Bloom plus exact lookup and the verified integrated path. Quantify filter errors and avoided work with explicit denominators. Require agreement with the authorized exact baseline, including empty results, stale filters and version changes. Evaluate provenance and freshness verification separately.
5. **Replication and writing.** Pin the fixture generator, harness and runtime revisions. Obtain a second run by an independent reviewer and document discrepancies. Update the [working paper](PAPER.md) only within the tested scope, then complete the [publication checklist](PUBLICATION_CHECKLIST.md).

## VSEC-PQ-uitbreiding (onderzoeksontwerp, december 2026)

**Emil Husstege.** **Status:** voorgesteld [V]. Niets hiervan is geïmplementeerd [G] of gemeten [M].

Deze fasering staat naast de stappen hierboven en vervangt ze niet. VSEC Core en de verzegelde Canon-documenten worden in deze fasen niet gewijzigd. Wijzigingen daaraan vereisen een apart besluit. Ontwerp en labels: zie [ARCHITECTURE_PQ.md](ARCHITECTURE_PQ.md). Aanvallersmodel: zie [THREAT_MODEL.md](THREAT_MODEL.md).

### Fase 1: VSEC Core opnieuw valideren

- **Werk:**
  - Reproduceer de bestaande architectuur op vastgepinde fixtures (stap 2–4 hierboven).
  - Voeg baselines B1 (conventionele kluis) en B2 (onafhankelijk versleutelde opslag met random access) toe aan de harness.
- **Acceptatie:**
  - Uitkomsten identiek aan B0.
  - Het voordeel van VSEC tegenover B1 **en** B2 is aangetoond in blootstellingsmetrieken: ontsleutelde bytes, gematerialiseerde sleutels, residente plaintext en lekkage van de index.
- **Stopregel.** Toont fase 1 geen voordeel tegenover B2, dan worden de claims van VSEC eerst herzien. Pas daarna gaan we door naar fase 2.
- **Voortgang (5 december 2026):**
  - [G] de harness, de baselines B0, B1 en B2, de token-simulator en de snapshot-tool; zie [harness/README.md](harness/README.md).
  - Nog open: de inventarisatie en read-only snapshot van VSEC Core op de ontwikkelmachines, en de adapter B3.
  - [M] E6 en E7 in [EVIDENCE.md](EVIDENCE.md): native activatie en DataLense-projecties, E7 onafhankelijk gereproduceerd. Tegenover B2 met granulariteit van één record toont de projectietest nog geen voordeel. Volgens de stopregel gaan de claims eerst langs die meetlat.
  - [M] E11 en E12: de blokjumper verlaagt de kosten per treffer tot 176 projectiebytes. Tegenover B2 met dezelfde indeling en sleutels per eenheid is er geen verschil. **De stopregel is daarmee van toepassing:** voordat fase 2 begint, worden de claims van VSEC herzien. Het gemeten effect komt van sleutels per eenheid en precieze adressering, niet van VSEC als zodanig.
  - [M] E16, de aggregaatproef: projecties ontsleutelen 0 records, tegen 2.048 bij aggregatie over records. Zonder rekenkundige bewaking (guard) onthullen projecties via verschilberekening evenveel kleine groepen als records. Tegenover B2 met dezelfde projecties en bewaking is er geen verschil.
  - [M] E18, de compositieproef: vijf naadfouten lekken alleen in B2 met een bevoegde lezer; B2_CAP (zelfgebouwde binding) en VSEC lekken bij geen ervan. Een foute scope en een ontbrekende versiebinding lekken in alle armen. Het verschil zit in de bouwwijze (beslissing als capability), niet in blootstelling.
  - [M] E19, de compromisproef: één overgenomen host leest niets en wordt bij de eerste poging stilgelegd. Samenspannende rolhosts en een gemanipuleerde configuratie worden alleen met VLM-herberekening gestopt, met bewijs dat een derde kan nagaan. B2 lekt in die gevallen ongezien.
  - [M] E20, de loglekkage: klare tekst, een ongezouten hash en handtekeningen over de klare beslissing lekken alle regels; alleen een gezouten toezegging met handtekeningen daarover lekt niets. Aantal, volgorde en ondertekenaars blijven zichtbaar.
  - [M] E21, VLM op PRF-tokens: dezelfde beslissing op alle 1.296 aanvragen, dezelfde detectie, en de getuige herleidt geen namen meer. Herhalingen blijven koppelbaar; de omzetting naar tokentabellen ligt bij de rolhosts. De regio blijft alleen verborgen bij een scope van meerdere regio's, zonder bewaarde tabel van een kleinere scope onder dezelfde sleutel (vervolgrun `20261206T181848Z-e27da12f`).
  - [M] E25, gerichte stillegging: alleen wat het bewijs aanwijst wordt stilgelegd (rol, log, configuratieopslag of aanvrager). Lek blijft 0 in alle acht scenario's; legitieme dienst na detectie 16/16 in plaats van 0/16 (log herschreven: 15/16 tegen 5/16). Negatief: een aanvraag op naam van een ander blokkeert het slachtoffer, zolang aanvragers niet ondertekenen.
  - [M] E26, ondertekende aanvragen: een aanvraag op naam van een ander wordt geweigerd zonder iemand te blokkeren (16/16 bediend), herhaalde aanvragen worden geweigerd (0/4 tegen 4/4), en een blokkade berust op bewijs dat een derde kan nagaan. Een gestolen aanvragerssleutel blokkeert de eigenaar tot herregistratie.
  - [M] E27, patroonlekkage in de log: bij directe publicatie is van elke aanvraag af te leiden of ze is toegekend; opgevulde vaste batches verbergen toekenning en volume, tegen vertraging tot de batchperiode en 3–16 dummyregels per echte regel.
  - [M] E28, inrichtingsproef voor K7 (structureel model): een vergeten wijziging zet in VSEC niets open (0/28, 0/42 paren), in B2 wel (3/18, 7/16 paren). VSEC vraagt meer aanpassingen (28 tegen 18) en faalt dicht. K7 blijft [H] tot een proef met echte inrichtingen.
  - [M] E29, één contractformaat: de repository leest het JSON-contractformaat v1 van de eigen VLM rechtstreeks (14/14 controles gelijk, zelfde contracthash). Het VSEC-vrijgavecontract in JSON beslist op 4.883/4.884 aanvragen als FLOW; het verschil (`used = -1`) weigert de JSON-vorm. De eigen VLM gaf zonder adapter 4.893/4.893 dezelfde uitkomst.
  - [M] E30, sleutelsturing in de proeven op het JSON-contract: E16, E17, E18, E19, E21 (tokenarm), E25 en E26 geven dezelfde uitkomsten als met FLOW. Alle sleutelsturing in de proeven loopt nu op JSON.
  - [M] E25–E30 onafhankelijk herhaald op Windows (suite `20261205T194059Z-windows-e25-e30-06a734d5`): alle tien bewijsrijen gelijk aan de geregistreerde runs; de vijf FLOW-runs van E30 ook.
  - [M] E16–E21 onafhankelijk herhaald op Windows met de oorspronkelijke FLOW-sturing (suite `20261206T092636Z-windows-e16-e21-1ec128a3`): alle zeven vergelijkingen gelijk aan de geregistreerde runs.
  - [M] E31 en E32 onafhankelijk herhaald op Windows (suite `20261206T102453Z-windows-e31-e32-daf75f6b`): alle vijf vergelijkingen gelijk; E12 enkel mat daar ook 131.072 records.
  - Controle van E16–E32 op 6 december 2026 en vervolg (suite `20261206T181845Z-audit-followup`): vier fouten in EVIDENCE.md hersteld; de vergelijkhulpmiddelen vergelijken nu de hele uitvoer; in E16 beslist het contract zelf; bewijs na een stillegging wordt nagelopen door een verificateur met alleen publiek materiaal; E21 meet wat de getuige over regio's kan afleiden; E27 toetst los van de waarnemersregel of de log van de toekenningen afhangt; E32 herhaalt de tijdmeting. `tools/evidence_check.py` legt hashes, run-ID's en 123 getallen uit EVIDENCE.md naast de ruwe uitvoer.
  - [M] Vervolgruns onafhankelijk herhaald op Windows op `03200ae` (suite `20261206T183328Z-windows-audit-followup`): alle acht gelijk aan de Linux-runs over de hele uitvoer; twee runs met dezelfde seed gelijk op alle 456 waarden, ook tussen Linux en Windows. De vier native runs van E31 zijn gelijk voor alle drie de armen op elke schaal die de referentie mat, en leggen nu zelf commit en `git_dirty` vast. Drie open tellingen opgelost: de E6-hash staat onder een oudere veldnaam, E28 telt 168 ontbrekende eenheden over 132 aanvragen, E29 verklaart 4.879 en 272.
  - Tweede implementatie van de bewijscontrole, zonder VSEC-code (`tools/evidence_verify.py`, pakket `20261206T181201Z-windows-evidence-check`): 10 van 10 bewijsgevallen op Windows, hier op Linux nagerekend. Ze toont medeondertekening en opname in de log aan, niet dat de beslissing was toegestaan. Versie 2 zegt dat ook in de uitvoer: `cosigned_log_entry`, `policy_compliance: not_evaluated` en `delivery` staan los van elkaar. Uitvoering door een externe onderzoekspartij staat nog open.
  - [M] E34, koppeling van een goedkeuring aan de vrijgave (protocol vooraf vastgelegd in `docs/APPROVAL_BINDING_PROTOCOL.md`): een FIDO2-assertion over het goedkeuringsrecord (agent, velden, factuur, ontvanger, vervaltijd) is nodig voor de aandelen; gecontroleerd met Yubico's python-fido2, door de inname én door beide rollen. Eén aanraking gaf drie vrijgaven van het goedgekeurde veld; elke wijziging na goedkeuring, intrekking, verloop, herhaling en elke gemanipuleerde assertion gaf 0 aandelen en 0 bytes. Ook met een ML-DSA-65-passkey (run `20261207T104120Z-a27e90e6`, aanvulling vooraf vastgelegd): alle 16 verwachtingen uitgekomen, handtekening 3309 bytes; een terugval naar ES256 wordt geweigerd, al moet de proef het algoritme bij registratie zelf afdwingen omdat python-fido2 dat niet doet. Software-authenticator, geen YubiKey; de sleutel heeft geen scherm, dus de goedkeuringsapp moet eerlijk tonen wat gebonden wordt. Nog niet onafhankelijk herhaald.
  - [M] E33, eerste meting voor K9 tegen een bestaand product (HashiCorp Vault 2.2.2, protocol vooraf vastgelegd in `docs/K9_PROTOCOL.md`), deels herhaald op Windows en beoordeeld door Codex (suite `20261207T092521Z-windows-k9-review`): 70 herhaalde rijen gelijk; een vooraf vastgelegde KV-variant gaf bij weigering 0 bytes, zodat het ciphertextverschil een inrichtingskeuze bleek. Wat overeind blijft: bij Vault staat de leesbare waarde in het serviceantwoord, bij VSEC opent de ontvanger het veld. De vergelijking van één overgenomen rol is ingetrokken. K9 blijft [H].
  - [M] E14 en E15 onafhankelijk gereproduceerd; E22 (eigen VLM via adapter, 1.477/1.477) en E23 (lokale AI-proef) gemeten. Zie [EVIDENCE.md](EVIDENCE.md).
  - E8–E10 (Positive Bloom, Dead Index, beleid) zijn geregistreerd maar nog geen [M]: de runner ontbreekt in de repository en er is geen onafhankelijke herhaling.
  - Claimherziening volgens de stopregel: goedgekeurd na aanscherping op 5 december 2026 ([ARCHITECTURE_PQ.md](ARCHITECTURE_PQ.md) §12). Kernclaim: VSEC bundelt maatregelen waarvan het gedrag in specifieke proeven is gemeten; bij gelijke inrichting bereikten VSEC en B2 dezelfde blootstelling. De oude claims uit §12.2 vervallen. K7 (inrichting in de praktijk) en K9 (complete producten) blijven open.

### Fase 2: VSEC-PQ, post-quantumcryptografie integreren

Start als onderzoeksprototype (besluit 5 december 2026). Voorwaarde vóór sleutelsturing door een VLM-evaluator, vervuld op 5 december 2026: de eigen VLM beantwoordt beide corpora gelijk aan de testsubset (1.477/1.477 en 19/19, via de adapter; ARCHITECTURE_PQ §12.4). Sinds E29 rekenen de eigen VLM en de repository hetzelfde JSON-contract door, zonder adapter (4.893/4.893).

- **Werk:**
  - Wrap-formaat met hybride X25519 + ML-KEM, algoritme-ID's en formaatversie.
  - Objectsleutels per fragment en per DataLense-projectie.
  - Manifest met ML-DSA, Merkle-root en verklaring over de nieuwste versie.
  - Capabilities met ML-DSA.
  - Positive Bloom als uitschakelbare module.
  - Token-simulator met de interface van de Yubico-SDK (`decapsulate(slot, ct)`).
- **Acceptatie:**
  - Uitkomsten identiek aan fase 1.
  - Dezelfde proeven voor vrijgave, weigering en blootstelling slagen met de nieuwe sleutelverpakking en manifesten (E11–E21, voor zover van toepassing). Daarmee is het behoud van K1–K6 (ARCHITECTURE_PQ §12.3) een toetsbaar resultaat.
  - Nul activeringen en nul tokenoperaties door Bloom-false-positives.
  - Een algoritmemigratie zonder herversleuteling van de data.
  - Overhead per granulariteit gemeten.
- **Onderzoek:** rollbackbestendigheid (ARCHITECTURE_PQ §6.1) en granulariteit (§6.3).
- **Voortgang (5 december 2026):**
  - [G] Hybride verpakking van sleutelaandelen (`harness/vsecbench/pq_share_wrap.py`, `2e0125c`): X25519 + ML-KEM-768 met de X-Wing-combiner, formaatversie 2 met algoritme-ID's, binding aan dataset, versie, object, context, dialect, beleidsklasse, profiel en rol. 1.222 bytes per aandeel. De object-ID-grens weigert getallen die geen geheel getal zijn en booleans vóór gebruik van de token. De tests slagen ook hier.
  - Testsubset gelijkgetrokken met de eigen VLM (commits `70e701c` en `a08fd5c`): een getal is een geheel getal; decimalen en deling zijn ongeldig; niet-gedeclareerde aanvraagvelden worden geweigerd. Typecorpus: 19/19 tegen de gecorrigeerde subset (E22, via de adapter).
  - [M] ML-DSA-manifesten met Merkle-bewijs en de acceptatieproeven E11–E21 (E24, `492993e`).
  - [M] Bytepariteit (E31, `d9a3b69`): de native lezer leest het verzegelde blok één keer en geeft het aan de manifestcontrole; 176 B per treffer in plaats van 352 B, geen tweede lezing.
  - [M] Rollback na een herstart (E32, `6bc063a`): een teller in het geheugen of in een statusbestand houdt het niet tegen na een teruggezette back-up; een versie-getuige met verse ML-DSA-65-verklaring wel. Prijs: zonder bereikbare getuige geeft de rolhost na een herstart niets vrij.

### Fase 3: Physical Trust, met één en twee fysieke YubiKeys

- **Werk:**
  - De profielen Single Physical Trust, Dual Physical Trust (A/A′, B/B′) en High Assurance: onafhankelijke handhavingshosts, optioneel C/C′.
  - Eerst op de simulator, daarna op bètahardware met firmware ≥ 6.0.0.
- **Acceptatie:**
  - Activering is onmogelijk zonder de vereiste tokens.
  - Herstel en verversing raken 0 bytes plaintext aan.
  - Reconstructietijd en latentie per token gemeten op hardware.
  - Spare-variant 1 en 2 vergeleken, als de firmware import toestaat.
- **Onderzoek:**
  - cumulatieve semantische blootstelling (§6.2);
  - historische ciphertext na rotatie (§6.4);
  - cryptografische handhaving van de queryscope, met beleidsklasse per PIV-slot (§6.5).
- **Uitbreiding: VSEC-PQ Remote Physical Trust** [V] (ARCHITECTURE_PQ §3.5). Trust Agents op gescheiden locaties, met opdrachten gebonden aan bestemming, opdracht, scope, geldigheid en eenmalige nonce.
  - Acceptatie:
    - de agent weigert ciphertexts die niet in het manifest staan;
    - replay en omleiding naar een andere bestemming leveren 0 bruikbare aandelen op;
    - de kruiscontrole tussen rollen werkt.
  - Open [H]:
    - formele analyse van het protocol;
    - Android en NFC;
    - werking op PQC-hardware.
- **Afhankelijkheid:** deelname aan het Yubico PQC-bètaprogramma. Minstens vier tokens, zes met C/C′.

### Gepland na de sleutelproef van 10 december 2026

- **DataLense: groottestappen in plaats van één vaste payload van 256 KiB.** Elke payload krijgt de kleinste van 10 vaste groottes waar hij in past (256 B tot 64 MiB, telkens ×4), deterministisch en niet willekeurig. Manifesten en indexen houden hun vaste lengte (E40, E41).
  - Hypothese: kleine velden (status, bedrag, IBAN) worden honderden keren goedkoper om te lezen en te ontsleutelen (nu 262.399 bytes per opvraging, E7 en E38), zonder nieuw onderscheid tussen veldtypen.
  - Wat lekt: alleen de klasse (hoogstens ruim 3 bits per object); logs boven 256 KiB tonen dan hun klasse in plaats van hun exacte lengte (open punt van E41).
  - Werkwijze: protocol met verwachtingen vóór de code; dezelfde 96 packs als E39 en E40, huidige writer tegenover de writer met groottestappen; per opvraging gelezen en ontsleutelde bytes en tijd, en per veldtype de klassen; reparatie in `vsec-core-fixes/`, de snapshot blijft ongewijzigd.

### Gepland na de productpatch (afgesproken op 10 december 2026)

Doel voor de hele reeks: **een volledige kopie van een stilstaande stick of server levert zonder YubiKey 0 leesbare waarden op, en ook niet het aantal records.** Elke stap krijgt, zoals steeds, eerst een protocol met verwachtingen, dan de code, dan de meting; reparaties in `vsec-core-fixes/`, de snapshot blijft ongewijzigd.

- **Ontsluiten per eenheid verder (na E45 en de hardware-arm E47).** De rolgeheimen `s_A` en `s_B` verpakt onder een YubiKey of HSM zoals `K_rt` en `C_st` in E44; daarna elke rol als eigen proces, en op eigen machines (zie de serverversie met YubiHSM 2), zodat wie de broker overneemt niet beide rolgeheimen heeft.
- **De andere apps naar de YubiKey-route.** Screener (`data.blob`, 4K-media), Notary (`note.blob`), de vault en `vsec.blob` gebruiken nog de vingerafdruk van de stick (`vsec-core-fixes/product-key/README.md`). Ze krijgen een eigen geheim, verpakt in `start\vsec-keys.json` zoals `K_rt` en `C_st`, en de 4K-media een verzegeld manifest.
- **Minder bestanden.** Nu verraadt het aantal packs de structuur (96 packs zijn 32 facturen met 3 velden). Alles gaat in een paar containers van vaste grootte met een versleutelde interne index.
  - Doel: een kopie toont alleen de grootteklasse van het geheel, niet hoeveel facturen, velden of klanten er zijn.
  - Meten: gelezen bytes en tijd per opvraging tegenover de huidige packs (vergelijk de block jumper van E11).
- **Het contract gebonden aan de data.** De hash van het vastgepinde beleidscontract komt in de versleuteling van elk pack (associated data of sleutelafleiding).
  - Doel: een pack gaat alleen open onder het contract waarmee het geschreven is; wie het beleid verruimt, moet de data opnieuw laten versleutelen, met sleutel en beide rollen.
  - Het transparantielog met getuige blijft het controleerbare spoor. Geen blockchain.
- **Serverversie van T3.** Dezelfde waarnemer als in deel A en T3, op een volledige kopie van een stilstaande server (servermap of VM-image) in plaats van een stick.
  - Grens, vooraf vastgelegd: een server die draait en open is, heeft de sleutel in het geheugen van het proces dat de data leest. Daar beperken de broker, de twee rollen (bij voorkeur op eigen machines) en een aanraking per vrijgave de schade; dat is een aparte proef.

- **Serverversie met YubiHSM 2.** Op een server die onbemand draait, past een YubiKey niet (elke `prf` vraagt een aanraking); een YubiHSM 2 blijft in de server en geeft zijn sleutels nooit af.
  - Opzet: bij het opstarten opent een beheerder de HSM met een PIN of een YubiKey-aanraking; daarna pakt de HSM per verzoek of per sessie de sleutels uit, met een maximum per minuut; de twee rollen draaien elk op een eigen machine met een eigen HSM.
  - Verwachtingen, vooraf vast te leggen: een kopie van de server (ook met alles wat erop staat) levert 0 leesbare waarden op; een aanvaller op de draaiende server kan de sleutel gebruiken maar niet meenemen, en het gebruik is begrensd en zichtbaar; een gestolen server mét HSM gaat na herstart zonder PIN niet open.
  - Verschil met een gewone USB-stick met een sleutelbestand, ook te meten: die is gewoon een extra schijf en gaat bij een gekaapte server mee.
- **Bulkproef met een gekaapt account.** Het meest voorkomende scenario bij grote datalekken: een aanvaller logt in met de gegevens van een medewerker (bijvoorbeeld de klantenservice) en probeert zo veel mogelijk klanten op te vragen.
  - Opzet: een synthetische klantenbestand van realistische omvang; één account met een normale rol en een normaal budget; de aanvaller vraagt zo veel mogelijk op, ook parallel en verspreid over tijd.
  - Meten: hoeveel klanten en velden er vrijkomen voordat budget, twee rollen of de noodstop ingrijpen, tegenover een gewone app-server die na inloggen alles laat lezen; en de tijd per opvraging bij die omvang.
  - Te bewijzen zin: een gekaapt account levert hooguit een handvol klanten op in plaats van allemaal.

### Terminologie: semantische poort, niet "semantische beveiliging"

- **Semantische poort** (de VLM-poort, `ARCHITECTURE_PQ.md` §3.6) of **besluitgebonden sleutelvrijgave:** een sleutel komt alleen vrij voor de uitkomst van een besluit over de betekenis van het verzoek (welk veld, waarvoor, voor wie, binnen welk budget), en twee rollen controleren dat besluit. Dit is het eigen idee van V-SEC; zo noemen we het in publicaties.
- **Semantic security** (semantische veiligheid) gebruiken we alleen in de cryptografische betekenis: een versleuteld object verraadt niets over de inhoud. Het manifestlek van E38 was een schending daarvan; E39 tot en met E42 herstelden die eigenschap.
- **Sleutelbewaring** (YubiKey, YubiHSM) is geen semantiek: zij zorgt dat de poort niet te omzeilen is door de sleutel mee te nemen.

### Post-quantum: wat al bestendig is en wat nog overgaat

- **Al symmetrisch, en daarmee quantumbestendig:** het openen van runtime en opslag met de YubiKey (`prf` is HMAC-SHA256), HKDF, AES-256-GCM voor packs, manifesten, `runtime.blob` en het sleutelbestand. AES-256 houdt met Grover nog 128 bits sterkte. Dit geldt ook met de gewone Security Key, zonder PQC-hardware.
- **Nog klassiek, in volgorde van overstap:**
  1. **Goedkeuring van een taak:** ES256 wordt ML-DSA op de PQC-YubiKey (bèta aangevraagd). In software werkt ML-DSA-65 al, en de terugval naar ES256 wordt geweigerd (E34).
  2. **Verpakking naar de ontvanger:** X25519 wordt hybride X25519 + ML-KEM-768, op één plek in de broker en de rollen. Acceptatie-eis: na de overstap leest ontvanger A nog steeds, en blijft B met de goedkeuring voor A geweigerd.
  3. **Ontvangerskant op hardware:** ML-KEM via PIV op de PQC-YubiKey, als aparte proef.
  4. **Verbindingen tussen onderdelen** (TLS met hybride sleuteluitwisseling), zodra broker en rollen op eigen machines draaien.
- **Werkwijze:** dezelfde agenttaak (Grok, factuur 427, status, ontvanger A) vóór en na elke overstap, met dezelfde verwachtingen; de vergelijking zelf is de meting.

### Fase 4 en 5

Nog door Emil Husstege te bepalen.
