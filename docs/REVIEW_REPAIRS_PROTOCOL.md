# Reparaties na de externe review van 9 december 2026

Vastgelegd op 9 december 2026, vóór de reparaties en de meetcode bestaan. Aangevuld dezelfde dag na een tweede reviewronde (zie onderaan), nog steeds vóór de code. De code wordt pas aangepast **na** de hardwareproef van 10 december, die de goedkeuringscode van `9b950c1` gebruikt. Wat hieronder staat, verandert na de eerste meetrun niet meer; afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Aanleiding

De review door Gemini (`docs/review/received/2026-12-09-gemini.md`) vond zwaktes die hier zijn bevestigd, voor een deel met proefjes op de ongewijzigde code (`experiments/review_checks/`). Dit protocol repareert ze en meet de reparatie met diezelfde proefjes: op de oude code moeten ze de zwakte laten zien, op de nieuwe code moeten ze weigeren. Aanvullingen op de reparatieplannen komen uit een tweede ronde commentaar van de gebruiker en de reviewer.

## Reparaties

**A1, ontvanger bij vrijgave** (`experiments/vlm_gate/cosign.py`, `Host.release`). Een rol geeft zijn aandeel alleen vrij als `sha256(dest_pub)` gelijk is aan `destination_sha256` in de eigen, al gesloten beslissing. Alle controles gebeuren vóórdat de voorbereiding uit `prepared` wordt gehaald; alleen een geslaagde vrijgave verwijdert haar. Een mislukte poging laat de voorbereiding staan en schrijft een auditregel met de reden. Omdat de goedkeuringsrol (E34) de goedkeuring vóór die beslissing controleert, dekt dit ook de goedkeuringsroute.

**A2, budget en nonce bij voorbereiden** (`cosign.py`, `Host.prepare` en `Host.release`). Bij een toegestane voorbereiding reserveert de rol meteen één eenheid budget en de nonce. Een tweede voorbereiding met dezelfde nonce wordt geweigerd. Een voorbereiding die niet tot vrijgave leidt, kost wel budget (sluit bij twijfel); dat raakt alleen het budget van dezelfde aanvrager. Een voorbereiding vervalt na `not_after`; een verlopen voorbereiding geeft niets meer vrij.

**A3, volgnummers in bestuursberichten** (`cosign.py`, `freeze`, `unfreeze`, `update_contract`). Elke rol houdt aparte tellers bij: één voor gezamenlijke besluiten (`unfreeze`, `contract_update`, door beide rollen getekend) en één per rol voor eenzijdige `freeze`-berichten. Een bericht wordt alleen aanvaard met een nummer strikt hoger dan de bijbehorende teller. Strikt hoger in plaats van precies één hoger, omdat een freeze die maar één rol bereikt (E15) de toestand van de rollen uit elkaar laat lopen. Aparte tellers, zodat een gecompromitteerde rol met een hoog freeze-nummer de teller voor gezamenlijke besluiten niet kan opdrijven. Een `freeze` vermeldt bovendien het gezamenlijke nummer waaronder hij is uitgegeven; een rol weigert een freeze waarvan dat nummer lager is dan zijn huidige gezamenlijke teller, zodat een oude freeze die een rol nooit bereikte, na een latere gezamenlijke unfreeze niet alsnog aankomt.

**A5, staat op de rollen** (`experiments/approval_binding/run.py`, `ApprovalHost`). Elke rol bewaart zelf: de credential en het register (dat doet hij al; nu een eis), de intrekkingen, de klok, de gebruikte goedkeuringen en het goedkeuringsrecord met assertion per agent. Een goedkeuring komt bij elke rol binnen via een eigen inname op die rol, met de eenmaligheidscontrole op de rol zelf; daarna gebruikt de rol alleen zijn eigen opgeslagen record, niet wat de broker op dat moment bewaart. Intrekken wordt rechtstreeks aan elke rol gemeld en geldt voor een `approval_id` ook als die nog nooit gebruikt is.

**A6, pack aan zijn plaats binden** (DataLense; nieuwe stap in `vsec-core-fixes/`, op de writers van E40 en E41 en een aangepaste reader). Het versleutelde manifest bevat het pack-ID: de naam van de uiteindelijke packmap (`Path.GetFileName(packDir)`, niet de tijdelijke map waarin de writer eerst schrijft). `ReadManifest` vergelijkt dat met de map waaruit gelezen wordt en weigert bij een verschil. In de mutable store moet de opgeslagen `SourceFileName` gelijk zijn aan `<store>.mutable` voor de gevraagde store. De reader weigert een leesbaar `vsecmedia-manifest.json` als er een `vsecmedia-manifest.blob` naast staat, en met de instelling "versleuteld verplicht" weigert hij een leesbaar manifest altijd. Het containerformaat verandert niet; het manifest noemt al de hash van de chunk, zodat een losse chunk niet te verwisselen is. Zonder "versleuteld verplicht" (overgangsfase met oude packs) kan iemand met schrijfrechten een versleuteld manifest vervangen door een leesbaar en daarmee alsnog verwisselen; dat wordt als grens gemeld.

**A8, weergave van de goedkeuring** (`approval_binding/run.py`, `issue` en `render`). Een taak met stuurtekens (Unicode-categorie C, waaronder `\r`, `\n`, `\x1b` en bidi-overrides zoals U+202E) in `purpose` of `agent_label` wordt geweigerd bij het aanmaken. `render` toont eventuele stuurtekens als zichtbare code, ook voor een record dat buiten `issue` om is opgebouwd.

**A4** (de client controleert de associated data van een aandeel niet) wordt niet gerepareerd: de client kent de beslissing niet, en een oneerlijke broker opent zo geen veld buiten de rechten van de client. Dat wordt in E33 genoemd.

## Meting

Per zwakte een proefje, gedraaid op de code van vóór de reparatie (ORIGINAL, de commit van dit protocol) en erna (REPAIRED):

| # | Proefje | ORIGINAL | REPAIRED |
|---|---|---|---|
| A1 | beide rollen voorbereiden voor A, vrijgeven naar B; ook via de goedkeuringsrollen van E34 | 2 aandelen te openen door B | 0 aandelen vrijgegeven |
| A1b | na een geweigerde vrijgave naar B alsnog vrijgeven naar A | voorbereiding verdwenen, niets vrij | 2 aandelen vrij naar A; weigering in de audit |
| A2 | budget 16, gebruikt 15; vijf voorbereidingen vóór elke vrijgave | 5 vrijgegeven | 1 vrijgegeven |
| A2b | twee keer voorbereiden met dezelfde nonce | beide aanvaard | tweede geweigerd |
| A3 | freeze, unfreeze, freeze, herhaalde oude unfreeze; ook een herhaalde oude freeze na een unfreeze, en een herhaalde oude `contract_update` | herhaling aanvaard | herhaling geweigerd |
| A3b | freeze bereikt alleen rol A, daarna een geldige unfreeze met een hoger nummer | (nvt) | aanvaard door beide |
| A3c | gecompromitteerde rol A stuurt een freeze met een zeer hoog nummer; daarna een geldige gezamenlijke unfreeze met het volgende gezamenlijke nummer | (nvt) | unfreeze aanvaard |
| A3d | freeze van rol A bereikt rol B niet; gezamenlijke unfreeze; daarna komt de oude freeze alsnog bij B aan | (nvt) | oude freeze geweigerd |
| A5 | goedkeuring ingetrokken; de beheerder haalt de intrekking uit de broker of zet de brokerklok terug | 2 aandelen vrij | 0 aandelen |
| A5b | de beheerder legt in de broker een ander geldig getekend record voor dezelfde agent neer (andere velden of ontvanger) | het andere record geldt | het record van de eigen inname van de rollen geldt |
| A5c | goedkeuring ingetrokken vóór het eerste gebruik; daarna hetzelfde record en dezelfde assertion opnieuw aangeboden | (nvt) | geweigerd door beide rollen |
| A6 | twee statuspacks van verschillende facturen verwisseld; ook een leesbaar manifest naast een versleuteld | waarde van de andere factuur, geen fout | geweigerd |
| A6b | mutable store: de packmappen van twee stores verwisseld | inhoud van de andere store, geen fout | geweigerd |
| A6c | downgrade: versleuteld manifest vervangen door een leesbaar dat naar de chunk van een andere pack wijst | waarde van de andere pack | zonder "versleuteld verplicht" nog aanvaard (grens); met de instelling geweigerd |
| A8 | taak met stuurtekens in `purpose` | aanvaard, onbewerkt getoond | geweigerd bij aanmaken |

**Regressie.** Op REPAIRED moeten opnieuw alle verwachtingen van E15 (`experiments/vlm_gate`), E34 met ES256 en met ML-DSA-65 (`experiments/approval_binding`), E39, E40 en E41 uitkomen, en de volledige testsuite slagen. Een andere uitkomst dan in de geregistreerde runs wordt per verschil vastgelegd.

## Verwachtingen vooraf

- ORIGINAL: elk proefje laat de zwakte zien zoals in de tabel.
- REPAIRED: elk proefje gedraagt zich zoals in de tabel: weigeren waar dat staat, A1b, A3b en A3c aanvaard, A6c zonder de instelling aanvaard en met de instelling geweigerd.
- Regressie: alle verwachtingen van E15, E34 (beide algoritmen), E39, E40 en E41 opnieuw gehaald.

## Wat deze proef niet kan aantonen

- De reparaties zijn getest tegen de bekende aanvallen; dat er geen andere zijn, volgt er niet uit.
- Rollen en broker draaien nog in één proces; "rechtstreeks aan elke rol melden" wordt gesimuleerd met een aparte aanroep per rol, niet over een eigen kanaal.
- De echtheid van een intrekkingsbericht aan een rol (wie mag intrekken) valt buiten deze stap.
- Of `DataLenseLabPacks.LabHardwareContextHex` in de echte app geheim is, blijft open (E39–E41).

## Aanvulling na de tweede reviewronde (9 december 2026, vóór de code)

Op dit protocol volgde nog een review (gebruiker en Gemini). Overgenomen: A6 bindt het pack-ID aan de map in plaats van een logische sleutel die de reader niet kent, plus de downgrade naar een leesbaar manifest als proefje; A3 met aparte tellers voor gezamenlijke en eenzijdige berichten; A5 met een eigen inname op de rollen en intrekking vóór het eerste gebruik; A1 met de controles vóór het verwijderen van de voorbereiding. Toegevoegd hier: bij A3 het gezamenlijke nummer in een freeze (A3d). Proefjes A1b, A3c, A3d, A5b, A5c, A6b en A6c zijn daarvoor bijgekomen.

## Uitvoering en vastlegging

- `python -B -m experiments.review_checks.run --out <map>`; de run draait de proefjes tegen beide codeversies (ORIGINAL uit de commit van dit protocol, via een losse checkout in een tijdelijke map) en daarna de regressie.
- Schone werkmap, commit en `git_dirty` in de uitvoer; uitvoer buiten de checkout.
