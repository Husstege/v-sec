# Productpatch: runtime en opslag alleen te openen met een YubiKey, en veldrechten alleen via de broker

Vastgelegd op 10 december 2026, vóór de patch en de meetcode bestaan. Wat hieronder staat, verandert na de eerste meetrun niet meer; afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Aanleiding

- Stap 0 (`docs/DATALENSE_CONTEXT_STEP0.md`): de huidige context is een vingerafdruk van de stick, wordt leesbaar in het startscript geschreven en kan in een debuglog terechtkomen; dezelfde vingerafdruk maakt de sleutel van `runtime.blob`.
- Bron van de starter, aangeleverd op 10 december als `VSEC-starter-protocol-953e4e61.zip` (SHA-256 `1d637e8d7d9f9e909dbef10bc7b97ed3188af9b3ae27b977ed95bd5d325c3691`, 17 bestanden, ongewijzigd in de snapshot onder `vsec-core-snapshot/Mother_ui3_v3_H1D/src/Vsec.Bootstrapper/` en `vsec-core-snapshot/VSEC_APPS/VSEC-DATALENCE-SandboxHost/`; de vijf DataLense-bestanden waren al bytegelijk aanwezig):
  - `Vsec.Bootstrapper/Program.cs` r. 31–39 en 71: de starter schrijft de volledige context naar `%LOCALAPPDATA%\VSEC\bootstrapper.log`, **altijd**, ook zonder `VSEC_DEBUG_LOG` (melding van Codex, hier bevestigd);
  - `RuntimeBlobReader.cs` r. 32, 43 en 143–150: `runtime_key = HKDF(context, salt leeg, info "VSEC_RUNTIME_PAYLOAD_V2")`;
  - `PayloadExtractor.cs` r. 8–46: de ontsleutelde runtime wordt per sessie uitgepakt naar `%TEMP%\VSEC\runtime-*` en na afloop, en bij de volgende start, verwijderd;
  - `SandboxHost/App.xaml.cs`: twee startpaden, het venster en een meetroute zonder venster (`--headless-measure` of `VSEC_DATALENSE_HEADLESS_MEASURE=1`); beide gebruiken via `DataLenseHeadlessQuery` en `DataLenseVsecAppControl` de context uit `DataLenseLabPacks`; bij een fout schrijft hij `datalense-sandbox-crash.log`.
- E43 liet zien dat een context die alleen met een geregistreerde YubiKey opent, op de Windows-pc van de gebruiker werkt. E34 en E42 laten zien dat een veld via de broker en de twee rollen alleen bij een goedgekeurde taak en ontvanger vrijkomt.

## Ontwerp

1. **Twee onafhankelijke geheimen**, bij het inrichten willekeurig gemaakt: een runtimesleutel `K_rt` (32 bytes) en een opslagcontext `C_st` (28 bytes). Er is geen gemeenschappelijk hoofdgeheim; `runtime.blob` wordt met `K_rt` versleuteld, de DataLense-packs met `C_st`.
2. **Eén aanraking.** Per geregistreerde sleutel (A en B) staat op de stick, in `start\vsec-keys.json`: credential-ID, één salt, en `K_rt` en `C_st` elk verpakt met AES-256-GCM onder een eigen verpaksleutel uit dezelfde `prf`-uitvoer: `HKDF(prf, store-ID, "vsec-runtime-kek/v1")` en `HKDF(prf, store-ID, "vsec-datalense-context-kek/v1")`, met store-ID en credential-ID als associated data. Bij het openen vraagt de starter één geregistreerde sleutel om één `prf`-uitvoer (PIN en aanraking) en pakt beide uit.
3. **De starter** (`Vsec.Bootstrapper`) draait vóór `runtime.blob` wordt geopend. Hij ontsleutelt `runtime.blob` met `K_rt`, wist `K_rt`, en geeft alleen `C_st` door aan het onderdeel dat de opslag opent. Hij schrijft geen context, sleutel of `prf`-uitvoer naar een log of bestand; de logregel van r. 71 verdwijnt.
4. **De provisioner** schrijft geen context meer in het startscript en legt in het debugpad (r. 1419–1440) geen context of sleutel meer vast.
5. **DataLense** gebruikt in beide startpaden uitsluitend de context die de starter doorgeeft. Op een ingerichte stick valt `DataLenseLabPacks` niet meer terug op de vingerafdruk of op de vaste labwaarde; ontbreekt de context, dan stopt hij.
6. **Veldrechten alleen via de broker.** Het openen van de app geeft een agent niets. De app, die met `C_st` de opslag kan lezen, zet de gegevens in de opslag van de broker, verdeeld over de twee rollen zoals in E34 en E42. Een agent haalt een veld alleen via de broker op, met een goedkeuring voor taak, veld, factuur en ontvanger. Een agent krijgt nooit `C_st` of `K_rt`.

Hoe `C_st` van de starter naar de app gaat (een eigen kanaal tussen ouder- en kindproces, of een omgevingsvariabele van het kindproces), wordt in de patch gekozen en in de uitvoer vastgelegd; een bestand op schijf is uitgesloten.

## Wat wordt gemaakt en waar

- Patches in `vsec-core-fixes/product-key/` tegen de snapshot: `ProvisionEngine.cs`, `Vsec.Bootstrapper` (`Program.cs`, `RuntimeBlobReader.cs`, een nieuwe klasse voor de sleutelvraag), `DataLenseLabPacks.cs`, en waar nodig de SandboxHost. De snapshot blijft ongewijzigd.
- De koppeling tussen app en broker in `experiments/product_key/`, op de gerepareerde code van E42.
- Bouwen en draaien gebeurt op de Windows-pc van de gebruiker (de projecten gebruiken `net8.0-windows` en WPF); de logica van sleutelvraag, verpakken en scheiding wordt vooraf hier getest met de software-sleutel van E43.

## Acceptatietests

Op een **nieuwe, lege teststick**, ingericht met de gepatchte provisioner, de twee Security Keys A en B, dezelfde 96 synthetische waarden als E38 tot en met E43, schone checkout, uitvoer buiten de checkout.

| # | Test | Verwacht |
|---|---|---|
| T1 | `K_rt` op de 96 packs; `C_st` (en de daaruit afgeleide packsleutels) op `runtime.blob` | 0 van 96 packs; `runtime.blob` niet te openen |
| T2 | Een gewone start, en een start met `VSEC_DEBUG_LOG=1`: daarna alle bestanden in `%LOCALAPPDATA%\VSEC`, `%TEMP%`, `%TEMP%\VSEC` en op de stick doorzoeken naar `C_st`, `K_rt`, de `prf`-uitvoer en de oude vingerafdruk (hex, beide hoofdletters, en als ruwe bytes) | 0 treffers in beide gevallen |
| T3 | Kopie van de hele stick, zonder sleutel, door de waarnemer van deel A; ook de vingerafdruk van de stick (zoals de oude code die berekent) als kandidaat | geen context gevonden; 0 van 96 packs; `runtime.blob` niet te openen |
| T4 | Openen met sleutel A, en apart met sleutel B | elk: één sleutelvraag, de runtime start, de app leest 96 van 96 |
| T5 | Een niet-geregistreerde sleutel; een geannuleerde PIN-vraag | geen runtime, geen opslag |
| T6 | Beide startpaden van de app (venster en meetroute) | beide gebruiken de doorgegeven context; zonder die context stoppen beide, ook als de oude vingerafdruk of de vaste labwaarde beschikbaar is |
| T7 | Na het openen: goedkeuring met een YubiKey voor Grok, factuur 427, veld `status`, ontvanger A; daarna verzoeken voor status naar A, amount, iban, status van factuur 428, en status naar ontvanger B | status naar A: 2 aandelen en de juiste waarde; alle andere: 0 aandelen en 0 bytes |
| T8 | Alles wat de agent in T7 ontvangt (antwoorden, aandelen, logs van de connector) doorzoeken naar `C_st` en `K_rt` | 0 treffers |
| T9 | Na een gewone afsluiting en na een geforceerde stop: `%TEMP%\VSEC\runtime-*` | vastgelegd, zonder verwachting vooraf: wat blijft staan en tot wanneer |

T1 en T2 zijn de eerste acceptatietest van de gebruiker (scheiding, en geen geheimen in logs, met en zonder debuglog; het tweede naar aanleiding van de vondst in `Program.cs`). T7 en T8 zijn de tweede (het openen van de app geeft de agent geen veldrechten).

## Wat deze proef niet kan aantonen

- Geen schijfimage met vrije ruimte, geen procesgeheugen, geen wisselbestand of slaapstand; T2 doorzoekt bestanden.
- Wie stick, geregistreerde sleutel en PIN heeft, opent alles; terwijl de app draait staat `C_st` in het geheugen van het proces dat de opslag leest.
- De runtime staat tijdens een sessie onversleuteld in `%TEMP%`; T9 legt vast wat blijft staan, maar dat de runtime tijdens gebruik leesbaar is, verandert deze patch niet.
- Een verloren sleutel intrekken beschermt geen kopieën die eerder gemaakt zijn; een nieuwe `C_st` vraagt opnieuw schrijven van alle packs, en dat wordt niet getest.
- Broker en rollen draaien nog in één proces (zoals in E42).

## Uitvoering en vastlegging

- Op de Windows-pc: inrichten, openen en de tests T1 tot en met T9 via een script in `experiments/product_key/`, met `--check` voor de voorwaarden (Windows-WebAuthn met `prf`, .NET 8, gebouwde gepatchte starter en app).
- Uitvoer `stdout.json` met per test de uitkomst, de credential-ID's, vlaggen en tellers van de sleutels, de build-hashes van starter, provisioner en app, commit en `git_dirty`; mislukte pogingen bewaard.
- Daarna, volgens afspraak: deel A opnieuw op de gepatchte versie, voor de vergelijking voor en na.

## Aanvulling van 11 december 2026, vóór de eerste run

Vastgelegd toen de patch en het meetscript (`experiments/product_key/acceptance.py`) klaar waren en er nog geen run was. Het script schrijft deze afwijkingen ook in zijn uitvoer onder `deviations`.

- **Inrichten.** De teststick wordt ingericht met de gedeelde code van de gepatchte provisioner (`ProductKeyEnrollment`, `VsecKeyFile`, de gepatchte `Vsec.MediaChunkPack` met context via de standaardinvoer en verzegeld manifest) en met zijn formaten (`runtime.blob`, het startscript), niet met de volledige Mother-UI. In `runtime.blob` zit een testruntime (`experiments/product_key/test_runtime`) in plaats van de Master UI, zodat T4 en T9 kunnen zien dat hij start. De packs krijgen onherkenbare mapnamen; elke CSV bevat `invoice,field,value`.
- **Gevonden bij het maken van de patch:** de ongepatchte `pack-fast-v12` schreef naast elk pack op een stick een leesbaar manifest met de hash van de klare inhoud (het lek van E38). De reparaties van E39 tot en met E42 bereikten die packs niet. De patch verzegelt dat manifest (`vsec-core-fixes/product-key/README.md`).
- **T3 en T2, de vingerafdruk.** De volgorde van de 28 bytes (`HardwareContext.Serialize28Bytes`) staat niet in de snapshot. De vingerafdruk zoals de oude code hem berekent, komt daarom van de gebruiker (`--old-fingerprint`, berekend met `ProvisionEngine.ComputeHardwareContextHexForCarrier` op de eigen pc). Zonder die waarde legt de run vast dat hij niet is meegegeven. De waarnemer van T3 probeert verder elke reeks van 56 hextekens in de kopie (ASCII en UTF-16) en de vaste labwaarde, op elk pack en op `runtime.blob` met de oude sleutelafleiding.
- **T4, het lezen van 96 packs.** De start zelf wordt gemeten met de gepatchte `Start.exe`: één sleutelvraag (geteld in `bootstrapper.log`), welke sleutel antwoordde, de testruntime start, en DataLense draait na de overdracht (een geweigerde overdracht stopt direct met code 3). Het lezen van de 96 packs gebeurt met het meethulpmiddel (`tool ingest`), met de gepatchte reader, na een eigen sleutelvraag. De zoekmachine van DataLense leest de synthetische factuurpacks niet.
- **T5, de niet-geregistreerde sleutel.** Er zijn alleen sleutel A en B, en die zijn allebei geregistreerd. De niet-geregistreerde sleutel is daarom een softwaresleutel; de geannuleerde PIN-vraag gebeurt met een echte sleutel.
- **T6.** Beide startpaden worden direct gestart: zonder invoer, met een verkeerde markering, en met de oude contextvariabele (de vingerafdruk of de vaste labwaarde). Verwacht: exitcode 3, en bij de meetroute de weigering `no storage context handoff`. Via `Start.exe` geldt de meetroute als geslaagd als hij voorbij de overdracht komt (een andere uitkomst dan die weigering). Wat de zoekmachine daarna met de factuurpacks doet, wordt vastgelegd maar niet beoordeeld.
- **T2.** Doorzocht worden `%LOCALAPPDATA%\VSEC`, heel `%TEMP%` en de stick, met het meethulpmiddel (`tool scan`): `K_rt`, `C_st` en de prf-uitvoer van de sleutel die de zoekvraag beantwoordt, ruw, als hex in beide schrijfwijzen, als UTF-16 en als base64. De oude vingerafdruk zoekt het script zelf. De zoektocht komt na alle starts.
- **T7.** De goedkeuring gebeurt met een echte sleutel, zoals in de hardware-arm van E34. "Ontvanger B" is een nieuw geregistreerde ontvanger voor Grok na een geldige goedkeuring voor A, zoals in E34, scenario B3. De broker en de rollen zijn die van E34 met de reparaties van E42; de broker bevat alle ingelezen facturen in plaats van alleen 427.
- **T8.** Doorzocht worden alle antwoorden aan de agent, de vrijgegeven waarde, de connectorconfiguratie van de agents en het auditlog van de broker.
- **Proefrun hier.** Met softwaresleutels en een gesimuleerde stick (`--soft`) slagen alle 13 verwachtingen die zonder Windows te meten zijn (`tests/test_product_key.py`). Dat is een test van het script, geen meting.

## Aanvulling van 11 december 2026, na de eerste poging

- **Eerste poging** `20261211T085118Z-ae4c42ba` (`results/failed/`): gestopt bij de registratie van sleutel A, vóór T1. De adapter besliste op Windows' `bPrfEnabled` alleen. Niet bekend is of de sleutel de extensie weigerde of de adapter een bevestiging miste.
- **Wijziging in de adapter**, in de lijn van de route die in E43 werkte: bij de registratie gaat een eval-salt mee (`pPRFGlobalEval`). Drie signalen worden apart vastgelegd: `bPrfEnabled`, `hmac-secret` in de authenticatorgegevens van de sleutel, en een prf-resultaat bij de registratie. De adapter stopt niet meer op die signalen. Beslissend is de prf-vraag direct na de registratie, die 32 bytes moet opleveren.
- **Vóór een nieuwe run** eerst de sleutelproef (`experiments/product_key/probe_key.py`) met alleen sleutel A: registratie, dan twee prf-vragen met dezelfde salt. Vastgelegd worden lengtes, vlaggen, tellers en of beide uitvoeren gelijk zijn, nooit een uitvoer zelf. Er komt niets op een stick. De verwachtingen van T1 tot en met T9 veranderen niet.

## Deel A op de gepatchte versie (vastgelegd op 11 december 2026, vóór de meetcode)

De vergelijking voor en na uit het contextprotocol (`docs/DATALENSE_CONTEXT_PROTOCOL.md`, deel A), nu op een stick die met de gepatchte code is ingericht. De meting op de oorspronkelijke provisioner (stick H:) staat los hiervan en blijft open.

- **Stick:** J:, zoals E44 hem heeft achtergelaten: ingericht met de gedeelde code van de gepatchte provisioner, sleutel A en B, 96 synthetische packs, `runtime.blob` met de testruntime, de gepatchte `Start.exe` en DataLense-app. De waarheid staat in de run van E44 (`results/runs/20261211T091702Z-0681d5f5/received/run/operator/cells.json`).
- **Kopieën,** vóór en na precies één vrijgave:
  - **PACKS:** alleen `DataLens\runtime\lab`;
  - **DRIVE:** alle bestanden van de stick.
- **Vrijgave:** dezelfde route als T7 van E44:
  1. de app-kant leest de packs na één sleutelvraag;
  2. de broker neemt ze in;
  3. een goedkeuring met een YubiKey voor Grok, factuur 427, status, ontvanger A;
  4. één opvraging van die status.
- **Waarnemer:** in een schone omgeving (een andere Windows-gebruiker of een VM), zonder stick, zonder sleutel en zonder de waarheid. Per kopie probeert hij:
  - elke reeks van 56 hextekens in de kopie (ASCII en UTF-16);
  - de vaste labwaarde;
  - de vingerafdruk van de stick, berekend met `ProvisionEngine.ComputeHardwareContextHexForCarrier` (de oude afleiding).

  Die kandidaten probeert hij op elk pack en op `runtime.blob`, dat laatste met de oude sleutelafleiding.
- **STICK:** dezelfde waarnemer, met de vingerafdruk die op de aangesloten stick is berekend als kandidaat (op een kopie, omdat de waarnemer de stick niet krijgt).
- **Geteld,** per kopie, vóór en na:
  - gevonden kandidaten;
  - kandidaten die iets openen;
  - het grootste aantal geopende packs;
  - of `runtime.blob` open ging;
  - welke bestanden na de vrijgave nieuw of gewijzigd zijn, en of daarin een van de 68 klare waarden staat (gezocht door de scorer, met de waarheid, achteraf).
- **Verwachtingen vooraf:**
  - PACKS, DRIVE en STICK, vóór en na: geen kandidaat opent iets, 0 van 96 packs, `runtime.blob` dicht.
  - Op de stick zijn na de vrijgave geen bestanden nieuw of gewijzigd, of geen ervan bevat een klare waarde.
  - Ter vergelijking verwacht het contextprotocol voor de ongepatchte stick bij DRIVE en STICK 96 van 96.
- **Uitvoering:** `experiments/product_key/part_a.py` (`copy`, `release`, `observe`, `score`); de waarnemer krijgt alleen de kopieën en de kandidaat.

### Correctie van deel A op de gepatchte versie (11 december 2026, vóór de code van de correctie en vóór de vrijgave op J:)

Gevonden door Codex bij de controle, nadat de vóór-kopieën gemaakt waren en vóór de vrijgave:

- **Vingerafdruk op alle kopieën:** `part_a.py` (commit `7122cc2`) gaf de vingerafdruk van de stick mee aan alle kopieën, ook aan PACKS en DRIVE. De rij STICK was alleen een kopie van de DRIVE-uitkomst, geen eigen waarneming.
- **PASS zonder volledig bewijs:** de scorer kon PASS geven terwijl `release.json` of een verwachte rij ontbrak.
- **Proefrun ving het niet:** de proefrun (6 van 6) draaide zonder vingerafdruk.
- **Volgorde in Git:** in `7122cc2` staan de protocolaanvulling en de code samen; hun onderlinge volgorde is daardoor niet uit Git te verifiëren. Deze correctie staat in een eigen commit, vóór de code.

**Correctie.** Per fase (vóór en na de vrijgave) drie afzonderlijke aanroepen van de waarnemer, samen zes:

| Rij | Kopie | Vingerafdruk meegegeven | `runtime.blob` |
|---|---|---|---|
| PACKS | `<fase>-PACKS` | nee | niet in de kopie: niet van toepassing |
| DRIVE | `<fase>-DRIVE` | nee | aanwezig, moet dicht blijven |
| STICK | `<fase>-DRIVE`, in een eigen aanroep | ja, de op J: berekende waarde | aanwezig, moet dicht blijven |

Per rij wordt vastgelegd welke kopie is gebruikt en of een vingerafdruk is meegegeven. Van de vingerafdruk komt alleen de SHA-256 in het rapport. Zonder vingerafdruk weigert de waarnemer te beginnen.

**Acceptatie (PASS alleen als alles klopt):**

- Precies de zes genoemde rijen, elk uit een eigen, geslaagde aanroep. Elke rij heeft 96 packs onderzocht, opent er 0, en geen kandidaat opent iets. De vingerafdruk is alleen bij de twee STICK-rijen meegegeven. Bij DRIVE en STICK is `runtime.blob` aanwezig en dicht; bij PACKS is hij afwezig.
- Een geldige `release.json`:
  - de goedkeuring is aanvaard;
  - precies één vrijgave in het auditlog van de broker: voor Grok, factuur 427, veld status, naar de geregistreerde ontvanger A;
  - 2 aandelen;
  - een waarde gelijk aan de waarheid van de operator.
- De controle op klare waarden in bestanden die na de vrijgave nieuw of gewijzigd zijn, blijft.
- Ontbrekend of ongeldig bewijs geeft een uitdrukkelijke reden en een exitcode die niet nul is.

**Afscherming van de waarnemer.** T: is exFAT. Een andere Windows-gebruiker schermt de operatorgegevens daar dus niet af. De waarnemer krijgt alleen een kopie van de map `copies` en de vingerafdruk, op een eigen plek: een NTFS-map van die gebruiker of een VM. Hij krijgt niet de map `work` met `release.json` en de waarheid.

**Hervatten op J:.** Codex controleert eerst of J: nog overeenkomt met `listing-before.json`. Bij overeenkomst gaat de proef verder met de ene vrijgave. Bij een verschil blijven de bestaande kopieën bewaard en komt er een nieuwe meetmap.

### Afronding van deel A op de gepatchte versie (11 december 2026, vóór de waarneming)

Codex voert de waarnemer niet uit en zet de vingerafdruk niet klaar. Windows Sandbox is ingericht maar heeft geen meetsoftware. De zes waarnemingen gebeuren daarom met `part_a.py finish`, door de gebruiker zelf gestart. Dit is een vooraf vastgelegde afwijking van "een schone omgeving":

1. **Vingerafdruk.** Met J: aangesloten berekent `experiments/product_key/fingerprint` de vingerafdruk met de oorspronkelijke functie (`ComputeHardwareContextHexForCarrier`, uit een gebouwde `Mother.Core`). De waarde komt alleen in een tijdelijk bestand onder `%LOCALAPPDATA%`, niet in de meetmap. In het rapport staat alleen de SHA-256.
2. **Afkoppelen.** Daarna gaan J: en beide sleutels eruit. Het script controleert dat J: niet meer bereikbaar is, en de gebruiker bevestigt dat er geen YubiKey meer in zit.
3. **Waarneming.** De zes waarnemingen draaien in hetzelfde Windows-account, op de kopieën in `T:\partA-patched\copies`.
   - **Wel bereikbaar:** de operatorgegevens op T: (waarheid, `release.json`) en de E44-waarheid in de checkout.
   - **Niet bereikbaar:** de stick en de sleutels.
   - **Wat de waarnemer leest:** zijn code leest alleen de kopie die hij krijgt en de vingerafdruk; de waarheid gebruikt hij niet. De kandidaten zoekt hij alleen binnen de kopie.
   - **Gevolg voor de claim:** wat hier gemeten wordt, is wat de kopieën met en zonder vingerafdruk openen. De onafhankelijkheid van de waarnemer is niet aangetoond.
4. **Opruimen en scoren.** Het tijdelijke bestand met de vingerafdruk wordt verwijderd. Daarna volgt het scoren met de geregistreerde scorer, met de bestaande `release.json`. De uitkomst, de exitcode en de afscherming zoals hierboven komen in `finish.json`.

**Aanvulling, 11 december 2026, vóór de vingerafdruk.** De oorspronkelijke functie (`UsbContext.BuildHardwareContext`) zoekt het volume met label `VSEC` en stopt zonder dat label (`VolumeLabelViolationException: Volume 'VSEC' niet gevonden`). De echte provisioner geeft een stick dat label. J: is in E44 ingericht met de gedeelde code, zonder te formatteren, en heeft het niet. Daarom gebeurt het volgende vóór de vingerafdruk:

1. De gebruiker geeft J: het volumelabel `VSEC`. Dat staat in de bootsector, niet in een bestand.
2. `finish` controleert daarna dat de bestanden op J: (paden en inhoudshashes) gelijk zijn aan `listing-after.json`, en stopt bij een verschil.
3. Pas dan wordt de vingerafdruk berekend, zoals de oude code hem voor een ingerichte stick zou berekenen.

Het label en de uitkomst van de controle komen in `finish.json`.
