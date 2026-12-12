# VSEC-PQ: post-quantum uitbreiding van VSEC

**Emil Husstege · Onafhankelijk onderzoek · Onderzoeksontwerp, december 2026**

**Status:** Goedgekeurd als onderzoeksontwerp. De post-quantumlagen van VSEC-PQ (fase 2) zijn nog niet geïmplementeerd of gemeten. De metingen van fase 1 (E6–E21) en de claimherziening die daaruit volgt staan in §12. Dit document is een uitbreiding. Het vervangt de bestaande VSEC-architectuur niet en wijzigt geen bestaande Canon-documenten.

## 0. Statuslabels

Elke bewering in dit document draagt één van de volgende labels.

| Label | Betekenis |
|---|---|
| **[G] Geïmplementeerd** | Er bestaat werkende code, met revisie en locatie. |
| **[M] Gemeten** | Er is een resultaat met run-ID, omgeving, workload en ruwe uitvoer, vastgelegd in [EVIDENCE.md](EVIDENCE.md). |
| **[V] Voorgesteld** | Een ontwerpkeuze. Die is nog niet gebouwd en ook niet gemeten. |
| **[H] Open hypothese** | Een onderzoeksvraag waarvan de uitkomst onbekend is. Om die te beantwoorden is een experiment of review nodig. |

Feiten over software van derden zijn vastgesteld door de broncode te inspecteren (§9). Dat zijn geen VSEC-eigenschappen, en ze worden niet als [G] of [M] gelabeld.

**Huidige stand:** de post-quantumlagen (hybride sleutelvestiging, fysiek vertrouwen) zijn nog niet [G] of [M]. Fase 1 heeft E6–E21 opgeleverd: E6–E7 en E11–E13 op componentniveau, E14–E21 als softwaresimulaties. Wat daaruit voor de claims volgt, staat in §12.

## 1. Uitgangspunt en afbakening

Het doel van VSEC blijft ongewijzigd: beschermde informatie operationeel bruikbaar maken zonder de onderliggende dataset volledig te reconstrueren. VSEC-PQ voegt twee lagen toe:

1. **Post-quantum sleutelvestiging.** Hybride X25519 + ML-KEM voor het inpakken van sleutelaandelen, en ML-DSA voor handtekeningen op manifesten, capabilities en audit.
2. **Fysiek vertrouwen.** YubiKeys zijn cryptografisch noodzakelijk voor contextgebonden semantische activering, per fragment of per projectie. Er bestaat geen globale data-sleutel die de YubiKeys ontgrendelen.

**Wat behouden blijft, en wat VSEC-PQ niet herdefinieert:**

- de Canon-documenten (verzegeld, ongewijzigd);
- semantische activering en selectieve activering;
- semantisch dode indexen;
- context- en dialectbinding;
- DataLense-projecties.

VSEC-PQ gebruikt de identifiers van deze mechanismen (zoals context-ID, dialect-ID en projectie-ID) als ondoorzichtige waarden. Ze worden gebonden in de associated data en in capabilities, zoals de Canon ze definieert. VSEC-PQ verandert hun betekenis niet. **[V]**

**Kernonderscheid** **[V]**:

| | Sleutelvestiging | Semantische autorisatie |
|---|---|---|
| Vraag | Wie kan het sleutelmateriaal voor fragment of projectie *x* fysiek verkrijgen? | Moet déze activering plaatsvinden, voor dit doel, deze scope, context en versie? |
| Mechanisme | Rol-aandelen, hybride ingepakt naar hardwaretokens | ML-DSA-ondertekende capability |
| Handhaving | Wiskunde plus fysiek token | Handhavingshosts, één per rol |
| Wat het **niet** doet | Bepalen of een activering terecht is | Sleutelmateriaal leveren |

Een YubiKey kan geen capability verifiëren en heeft geen display. De hardware bewijst dat een rol fysiek heeft deelgenomen, maar niet dat een activering terecht is. Semantische handhaving ligt dus altijd bij software op een handhavingshost. VSEC-PQ maakt die handhaving onafhankelijk per rol en controleerbaar achteraf. Het maakt haar niet hardwarematig.

## 2. Sleutelarchitectuur

### 2.1 Geen globale DEK **[V]**

- Elk fragment *f* en elke DataLense-projectie *p* heeft een eigen, willekeurige 256-bit sleutel.
- Projectiesleutels worden **niet** afgeleid van fragmentsleutels, en omgekeerd ook niet.
- Er bestaat geen sleutel waaruit alle fragment- of projectiesleutels af te leiden zijn.

Elke sleutel is opgebouwd uit rol-aandelen:

- Single Physical Trust: K = x_A
- Dual Physical Trust en High Assurance: K = x_A ⊕ x_B. Dit is 2-van-2 secret sharing. Eén aandeel geeft geen informatie over K.

### 2.2 Inpakken van aandelen naar tokens **[V]**

Elk aandeel wordt hybride ingepakt naar **elk token van zijn rol**: hoofdtoken en reservetoken.

```
wrap(x, token) = header ‖ ct_mlkem ‖ epk_x25519 ‖ nonce ‖ AEAD_k(x, AD)
  k      = KDF(ss_mlkem ‖ ss_x25519 ‖ ct_mlkem ‖ epk_x25519 ‖ pk_token ‖ header)
  AD     = header ‖ dataset_id ‖ versie ‖ object_id ‖ objecttype ‖ context_id ‖
           dialect_id ‖ beleidsklasse ‖ profiel
  header = formaatversie ‖ algoritme-ID's ‖ rol ‖ token-fingerprint ‖ slot
```

- **Combiner.** De KDF combineert beide gedeelde geheimen met hun ciphertexts en publieke sleutels. Een kandidaat is de X-Wing-combiner. Of die past, wordt bepaald na review. **[H]**
- **Twee slots per token.** Op het token staan ML-KEM en X25519 elk in een eigen PIV-slot.
- **Agility.** Algoritme-ID's en de formaatversie staan in elke header. Een algoritmemigratie pakt de aandelen opnieuw in, zonder de data te herversleutelen. AES-256-GCM voor de data blijft adequaat. **[V]**

### 2.3 Omvang per object (berekend, niet gemeten) **[V]**

Eén wrap met ML-KEM-768 is ongeveer 1.088 (ct) + 32 (epk) + 12 (nonce) + 32 (aandeel) + 16 (tag) + ~40 (header) ≈ **1,2 KB**.

| Profiel | Wraps per object | Overhead per object |
|---|---|---|
| Single Physical Trust | 2 (A, A′) | ≈ 2,4 KB |
| Dual Physical Trust | 4 (A, A′, B, B′) | ≈ 4,9 KB |
| High Assurance, met projecties via A/B en ruwe fragmenten via C/C′ | 4 per projectie; ruwe fragmenten zie §3.3 | ≈ 4,9 KB per projectie |

Of deze overhead aanvaardbaar is, hangt af van de granulariteit van objecten. Kleine records maken haar onevenredig groot. Granulariteit is daarom een configuratieparameter, met expliciete gevolgen voor blootstelling (§6.3). **[H]**

## 3. Drie configureerbare beveiligingsprofielen **[V]**

Het profiel ligt per datasetversie vast. Het wordt gebonden in de AD en in het ondertekende manifest. Overstappen naar een ander profiel is een ceremonie die de aandelen opnieuw inpakt. Een downgrade, bijvoorbeeld van High Assurance naar Single, is daardoor niet stil mogelijk.

### 3.1 VSEC-PQ Single Physical Trust

- **Rollen.** Eén rol, A, met hoofdtoken A en reservetoken A′. K = x_A.
- **Handhaving.** Eén handhavingshost controleert de capability en gebruikt token A.
- **Beschermt tegen:**
  - diefstal van opslag zonder token;
  - harvest-now-decrypt-later op de wraps;
  - verlies van één token, dankzij A′.
- **Beschermt niet tegen:** compromittering van de host terwijl het token is aangesloten en ontgrendeld. Zo'n aanvaller kan elk object activeren, alleen beperkt door de snelheid van tokenoperaties.
- **Bedoeld voor:** individueel gebruik, laboratorium en ontwikkeling.

### 3.2 VSEC-PQ Dual Physical Trust, met rolgescheiden reservesleutels

- **Rollen.** Rol A (A, A′) en rol B (B, B′). K = x_A ⊕ x_B.
- **Activering** vereist één token van rol A **en** één token van rol B.
- **Verlies.** Per rol kan één token verloren gaan zonder dataverlies.
- **Handhaving.** De handhaving mag op één host draaien. Dan geldt wel: compromittering van die host, terwijl beide tokens zijn aangesloten, staat gelijk aan compromittering van A én B.
- **Beschermt tegen:**
  - diefstal of verlies van één token;
  - eenzijdig handelen door één rolhouder;
  - harvest-now-decrypt-later.
- **Beschermt niet tegen:** compromittering van een gedeelde host tijdens de werking.

### 3.3 VSEC-PQ High Assurance

- **Handhavingshosts.** Dual Physical Trust, met **onafhankelijke handhavingshosts** per rol. Elke host:
  - verifieert de capability zelfstandig;
  - houdt zijn eigen budgetten en zijn eigen versieteller bij;
  - schrijft een eigen, hash-geketend auditlog.
- **Overdracht aan de runtime.** Aandelen gaan alleen naar een kortlevende runtime, ingepakt naar een runtime-sleutel die per sessie wordt gegenereerd. Waar beschikbaar is dat een geattesteerde runtime in een TEE (optioneel).
- **Optionele offline bewaring van ruwe data** (rol C/C′):
  - De operationele rollen A/B ontvangen uitsluitend aandelen voor **DataLense-projecties**.
  - Sleutels van ruwe fragmenten worden ingepakt naar C en C′, die offline worden bewaard.
  - Compromittering van het volledige operationele pad kan dan alleen projecties blootleggen, nooit de ruwe dataset.
  - Ruwe activering vereist een expliciete bewaarceremonie.
- **Beschermt tegen:**
  - compromittering van één host;
  - compromittering van de runtime: alleen wat binnen het venster wordt geactiveerd ligt bloot;
  - met C/C′: reconstructie van ruwe data via het operationele pad.
- **Beschermt niet tegen:**
  - gelijktijdige compromittering of samenspanning van A- en B-host, die binnen het projectiedomein onbeperkt kunnen activeren;
  - compromittering van C/C′ samen met de bewaarceremonie.

Ruwe fragmenten onder C/C′ kunnen ook 2-van-2 worden: C plus D, met reserves. Dat volgt hetzelfde patroon. De keuze ligt bij de beheerder. **[V]**

### 3.4 Profieloverzicht

| Eigenschap | Single | Dual | High Assurance |
|---|---|---|---|
| Tokens nodig per activering | 1 | 2 (A + B) | 2 (A + B); ruw: C (+D) |
| Reservetokens | A′ | A′, B′ | A′, B′, (C′, D′) |
| Onafhankelijke handhaving | nee | optioneel | verplicht |
| Ruwe data van operationeel pad gescheiden | nee | nee | optioneel (C/C′) |
| Onbeperkte capability ontstaat bij | host + A | host(s) + A + B | A-host + B-host, alleen voor projecties |

### 3.5 VSEC-PQ Remote Physical Trust **[V]**

**Status:** voorgesteld, 5 december 2026. De volgende punten zijn nog niet getest **[H]**:

- de beveiliging van het netwerkprotocol;
- de werking op Android, waaronder NFC;
- het gedrag van de PQC-hardware.

**Doel:** geografisch gescheiden fysieke autorisatie voor semantische activering. Het gaat niet alleen om post-quantumbeveiliging van de sleutel. Rolhouders bevinden zich op verschillende locaties. Elke activering vereist dat elke vereiste rolhouder ter plaatse fysiek goedkeurt, op zijn eigen apparaat, met zijn eigen YubiKey.

Remote Physical Trust is een uitrol-uitbreiding van Dual Physical Trust en High Assurance. Het is geen afzonderlijk sleutelmodel. Sleutels, aandelen en wraps blijven zoals in §2.

#### 3.5.1 De Trust Agent is geen YubiKey op afstand

De Trust Agent is de software bij de rolhouder die de YubiKey bedient. Hij biedt **geen** algemene interface om op afstand te decapsuleren, te ondertekenen of APDU's door te sturen. Hij accepteert uitsluitend **activeringsopdrachten**. Elke opdracht is gebonden aan:

| Binding | Inhoud | Afgedwongen door de agent |
|---|---|---|
| Bestemming | De sessie-publieke sleutel (hybride KEM) van de runtime, plus de attestatiehash als die er is | Het aandeel wordt alleen ingepakt naar precies deze sleutel. Een ander adres of een andere sleutel levert niets bruikbaars op. |
| Opdracht | Object-ID('s), de soort activering (projectie of ruw fragment), het doel | Alleen objecten die in de opdracht staan |
| Scope | De hash van de ML-DSA-capability, beleidsklasse, context-ID, dialect-ID, datasetversie en profiel | De capability wordt geverifieerd. Object, klasse, context en versie moeten volgens het ondertekende manifest binnen de scope vallen. |
| Geldigheidsduur | `not_before` / `not_after`, kort (de waarde is **[H]**) | Een verlopen opdracht wordt geweigerd |
| Eenmalige nonce | Willekeurig, 256 bit | Een replay-cache tot de vervaltijd. Hergebruik wordt geweigerd en gelogd. |

De opdracht is ondertekend met de ML-DSA-sleutel van de aanvrager. Daarnaast moeten de volgende regels gelden:

- **Geen orakel.** De agent decapsuleert alleen een ciphertext die volgens het ondertekende manifest (Merkle-bewijs) bij het opgegeven object, de opgegeven versie en de eigen rol hoort. Zonder deze regel wordt het token een ontsleutelorakel voor willekeurige ciphertexts.
- **Antwoordbinding.** Het antwoord is ingepakt naar de bestemming, met de hash van de opdracht in de associated data. Een antwoord is dus niet bruikbaar voor een andere opdracht.
- **Budget en tempo** worden per subject, doel en beleidsklasse lokaal bij de agent gehandhaafd, los van de andere rol.
- **Audit.** De agent houdt een lokaal, hash-geketend log bij van elke opdracht, of die nu goedgekeurd, geweigerd of verlopen is.

#### 3.5.2 Menselijke goedkeuring en de blinde YubiKey

**Kernbeperking:** de YubiKey begrijpt niet welke opdracht wordt goedgekeurd. Een aanraking bevestigt alleen "er is een operatie". Een besmet apparaat van de agent kan de gebruiker opdracht X tonen en het token voor opdracht Y laten werken. Dit risico blijft bestaan.

Voorgestelde beperkingen **[V]**, met hun effect als open vraag **[H]**:

1. **Leesbare weergave op de agent.** Vóór de aanraking toont de agent de opdracht in leesbare vorm: aanvrager, doel, objectklasse, bestemming en vervaltijd. Dat helpt tegen vergissingen, niet tegen een besmet apparaat.
2. **Ondertekend goedkeuringsbewijs.** Met dezelfde fysieke goedkeuring laat de agent het token de opdrachthash ondertekenen met ML-DSA. Dat vereist een ML-DSA-slot met touch ALWAYS. Een besmette agent kan nog steeds een verkeerde opdracht laten ondertekenen. Het bewijs is wel onweerlegbaar, en het is te vergelijken met de logs van de andere rol en van de beleidsautoriteit.
3. **Kruiscontrole tussen rollen.** Agent B geeft zijn aandeel alleen vrij als het goedkeuringsbewijs van A over **dezelfde opdrachthash** gaat. Beide rollen keuren dan aantoonbaar dezelfde opdracht goed. Om een activering te vervalsen moeten beide agents tegelijk besmet zijn.
4. **Een apart agent-apparaat** dat alleen deze taak heeft, met minimaal aanvalsoppervlak.
5. **Touch ALWAYS per beleidsklasse** voor gevoelige klassen (§6.5). Massale misbruik vereist dan massale fysieke handelingen.

Een token met een eigen display dat de opdracht kan tonen en binden ("what you see is what you approve") zou deze beperking structureel oplossen. Volgens de geïnspecteerde bètasoftware bestaat zo'n functie niet. Dit is een vraag aan Yubico.

#### 3.5.3 Transport

- **Geen USB- of smartcarddoorsturing.** Doorsturen via USB/IP, RDP of vergelijkbare techniek valt buiten het ontwerp. Het is een aanvalsvorm (THREAT_MODEL T18).
- **Kanaal.** Tussen runtime, beleidsautoriteit en agent loopt wederzijds geauthenticeerd transport met PQ-hybride sleutelafspraak. Dat transport is niet de beveiligingsgrens: de bindingen in §3.5.1 zijn end-to-end. Het protocol moet nog formeel worden geanalyseerd, bijvoorbeeld met Tamarin of ProVerif **[H]**.
- **Android.**
  - Een agent op een telefoon met de YubiKey via NFC of USB-C is een kandidaat.
  - Of de Android-SDK van Yubico PIV ML-KEM ondersteunt, is onbekend **[H]**.
  - Over NFC moeten ciphertexts van 1088 bytes en ML-DSA-handtekeningen via extended APDU's of chaining. De prestaties en betrouwbaarheid daarvan zijn ongetest **[H]**.
  - Een telefoon als agent vergroot het risico van §3.5.2.

### 3.6 VLM-poort voor semantische activering **[V]**

**Status:** voorgesteld, 5 december 2026. VLM is de deterministische contracttaal van Emil Husstege (FLOW, CONTEXT, REQUIRE, ROUTE, GUARD, CHECK, ARGS, DEFAULT, DENY), ontwikkeld in een eigen ontwikkellijn. Deze sectie beschrijft alleen hoe VLM als poort vóór de vrijgave van rolaandelen kan dienen. De VLM-taal zelf wordt hier niet gewijzigd of uitgebreid.

**Principe.** Een taalmodel mag een aanvraag helpen formuleren, maar beslist niet. Elke rolhost evalueert zelfstandig hetzelfde vastgepinde VLM-contract. Alleen een route waarvan alle CHECKs slagen, levert ARGS op, en ARGS bepalen exact welke eenheden (pagina of projectieblok) een aandeel krijgen. Alles wat niet past, eindigt in DEFAULT DENY en leest 0 bytes.

| VLM | Rol in VSEC |
|---|---|
| CONTEXT / REQUIRE | Velden uit de ondertekende capability en de aanvraag: subject, regio, eenheid, datasetversie, doel, nonce, geldigheid |
| GUARD / CHECK | Scope, versie gelijk aan het manifest, budget, geldigheid, replay. Vertrouwde waarden (scope, manifestversie, budgetstand) komen van de host, niet uit de aanvraag. |
| ARGS | De eenheden die een aandeel krijgen. Niets daarbuiten. |
| DEFAULT / DENY | Weigering zonder vrijgave |
| audit_ref | Hash-geketende log met de contracthash per beslissing |

**Binding aan de vrijgave, niet aan de dataleutel.** De sleutel per eenheid ligt vast bij ingest: `k_u = HKDF(PRF(s_A, u) ⊕ PRF(s_B, u), info = u)`, met `s_A` en `s_B` bij gescheiden rollen. Een rolhost geeft zijn deel `PRF(s_X, u)` alleen vrij voor eenheden in de ARGS van een geslaagde route, ingepakt naar de bestemming met `AD = H(contracthash ‖ aanvraag ‖ nonce ‖ u)`. Een eerdere formulering, waarin de contracthash in `k_u` zelf zat, was onjuist: dan zou elke nieuwe aanvraag nieuwe ciphertext vereisen.

**Wat de poort wel en niet toevoegt [H]:**

- Tegenover één sleuteldienst met een beleidslaag (gangbare B2): bij compromittering van één host blijft de buit beperkt tot wat de andere host volgens contract en budget vrijgeeft. Dat effect komt van de rolsplitsing plus onafhankelijke evaluatie, niet van VLM als taal.
- Tegenover gesplitste sleuteldiensten met een gewone beleidslaag: naar verwachting geen verschil in blootstelling. Wel bewijst elke beslissing onder welke contractversie die is genomen, en de rolhouder kan een leesbaar contract goedkeuren in plaats van een hash (§3.5.2).
- De poort is zo betrouwbaar als zijn invoer. CONTEXT mag nooit door een model worden ingevuld.

**Voorwaarden voordat VLM sleutels mag sturen:** een formele grammatica, een deterministische evaluator zonder neveneffecten, afdwinging van CHECK vóór ARGS, en fuzz-tests. De in oktober 2026 in de VLM-ontwikkellijn gevonden fouten (onvolledige controle van CHECK vóór ACT, intrekking bij activering) zijn precies het type fout dat hier tot vrijgave zou leiden.

#### 3.6.1 Beheer van het contract **[V]**

- **Contracttaal:** de eigen VLM. De rolhosts voeren voorlopig alleen een kleine, geteste subset uit. Die subset moet op een vaste differentiële corpus (`evidence/vlm/differential-corpus.jsonl`) exact dezelfde beslissing of weigering geven als de VLM-implementatie.
- **Contractwijziging:** alleen met geldige ML-DSA-handtekeningen van beide onafhankelijke rolhouders over de nieuwe contracthash. Eén handtekening wordt geweigerd.
- **Stilleggen:** één rol mag de vrijgave stilleggen.
- **Opnieuw vrijgeven of rechten verruimen:** vereist beide rollen.

#### 3.6.2 Overeenstemming vóór vrijgave **[V]**

De versleutelde envelop bindt een aandeel aan een aanvraag. Zodra de aanvrager het aandeel heeft uitgepakt, kan hij het bewaren. De envelop bewijst dus niet dat beide hosts dezelfde beslissing hebben goedgekeurd voordat ze iets afgaven. Daarom verloopt de vrijgave in twee fasen:

1. **Voorbereiden.** Elke host evalueert de aanvraag zelfstandig. Bij toestemming ondertekent hij met ML-DSA een canonieke beslissing met de aanvrager, de bestemmingssleutel, de vastgepinde contractversie, de bronversie, de exacte ARGS, de geldigheidsduur en de nonce.
2. **Vrijgeven.** Een host geeft zijn aandeel pas vrij als hij de geldige handtekening van de andere rol heeft over een byte-identieke beslissing, de beslissing niet verlopen is en er geen stillegging geldt. Het aandeel wordt ingepakt met `AD = SHA-256(beslissing)`.

**Restbeperking [H]:** twee hosts kunnen niet tegelijk vrijgeven. Een stillegging die maar één host bereikt, of een handtekening die maar één kant ontvangt, kan één los aandeel opleveren. Dat aandeel is zonder het andere aandeel nutteloos, en het betreft altijd een eenheid die beide rollen al hadden goedgekeurd. "Nul eenheden" geldt dus wel, "nul aandelen" niet in elk geval. Volledig voorkomen vraagt een atomaire vastlegging, bijvoorbeeld een derde partij of drempelversleuteling.

**Proeven:** `experiments/vlm_gate/run.py` (E14) en `experiments/vlm_gate/cosign.py` (E15) gebruiken een in deze repository geschreven testsubset van VLM, niet de VLM-implementatie zelf. `experiments/vlm_gate/differential.py` vergelijkt beide op dezelfde aanvragen. Zie EVIDENCE.md voor de registratie.

#### 3.6.3 Samenstelling: de beslissing als capability **[H]**

**Hypothese.** Bij gelijke blootstelling heeft VSEC minder integratievlakken en een kleiner auditoppervlak dan B2. Een samengestelde B2 kan hetzelfde gedrag bereiken, maar alleen door dezelfde samenhang zelf te bouwen en te onderhouden.

**Wat E18 meet.** De relevante grens ligt niet tussen B2 en VSEC als merk, maar tussen twee bouwwijzen:

- **Gate als controle vóór een bevoegde lezer.** Dit is gangbare B2 met envelopversleuteling en een servicerol. Een fout op een naad lekt. Voorbeelden: de lezer neemt zijn doel uit de aanvraag, lijm die een time-out als toestemming opvat, een verouderd manifest bij de lezer, een tweede endpoint zonder gate, of een ontbrekende AD bij een verwisselde blob.
- **Beslissing als capability.** De sleutel bestaat alleen voor de ARGS van een geslaagde beslissing. Dezelfde vijf fouten lekken dan niets. VSEC doet dit binnen het blok. B2_CAP bouwt het na met beslissingstokens en KMS-encryptiecontext.

**Grenzen.**

- Een verkeerde beleidsinvoer, zoals een foute scope, lekt in elke bouwwijze.
- Een ontbrekende binding lekt even hard binnen het VSEC-blok als in B2-lijm. Het verschil is dat de binding in VSEC op één plek zit en één keer getest wordt, en in B2 bij elke uitrol opnieuw gebouwd moet worden. Dat laatste is een bewering over uitrolpraktijk en nog niet gemeten.
- Een fout in het blok zelf treft alle data tegelijk. Onafhankelijke nabouw (de differentiële vergelijking met de eigen VLM) is daarom een voorwaarde.

#### 3.6.4 Misbruik zichtbaar, bewijsbaar en direct gestopt **[V]**

**Doel.** Een compromis van VSEC moet direct afgestraft worden: geen vrijgave zonder spoor, bewijs dat naar een rolsleutel wijst, en een stillegging zodra één eerlijke partij misbruik ziet.

**Ontwerp.**

- **Getuigeaandeel.** De eenheidssleutel vraagt drie aandelen: `k_u = HKDF(PRF(s_A,u) ⊕ PRF(s_B,u) ⊕ PRF(s_W,u))`. Rol A en rol B zijn de twee rolhosts. De getuige W geeft zijn aandeel alleen vrij voor een beslissing die in de transparantielog staat.
- **Log-gebonden vrijgave.** Elke medeondertekende beslissing komt eerst in een append-only log met Merkle-wortel en ondertekende boomkop. De publieke log bevat alleen een gezouten toezegging `H(beslissing ‖ zout)` met de rolhandtekeningen over die toezegging. De opening (beslissing en zout) blijft bij A, B en W, die de aanvraag toch al zien, en gaat alleen na een stillegging als bewijs naar een arbiter. W controleert dat de nieuwe boomkop de geschiedenis voortzet die hij al zag. Een herschreven geschiedenis levert twee ondertekende boomkoppen op die elkaar tegenspreken.
- **VLM-herberekening.** De beslissing is een vastgepind VLM-contract. W en iedere derde kunnen elke logregel opnieuw doorrekenen. De invoer daarvoor komt uit een configuratie waarvan beide rollen de hash hebben vastgepind, en het gebruik wordt uit de log zelf afgeleid. Een vrijgave die bij herberekening niet slaagt, is een ondertekend bewijsstuk tegen de rollen die tekenden.
- **Struikeldraden.** Canary-eenheden zijn eenheden die geen geldig contract ooit vrijgeeft. Elke aanvraag ervoor is per definitie misbruik.
- **Afstraffen.** Eén eerlijke partij grijpt in (§3.6.1). Wat stilgelegd wordt, hangt af van het bewijs (gerichte stillegging, E25):
  - een rol die buiten het contract tekent: die rolsleutel wordt ingetrokken, een reservehost met het reservetoken neemt over en alle aandelen worden ververst;
  - een medeondertekende beslissing die bij herberekening faalt: beide rolsleutels worden ingetrokken, reservehosts nemen over;
  - een herschreven log: de logbeheerder wordt vervangen en de log wordt herbouwd uit de geschiedenis die de getuige al aanvaardde;
  - een gemanipuleerde configuratieopslag: die gaat in quarantaine en de hosts werken door op de vastgepinde configuratie;
  - een aanvrager die een canary vraagt: alleen die aanvrager wordt geblokkeerd.

  Verversen houdt de eenheidssleutels gelijk: de nieuwe aandelen zijn de oude XOR verschuivingen die samen nul geven. Gestolen aandelen openen daarna niets meer.

**Wat VLM hier toevoegt (E19).** Zonder herberekenbaar contract ziet de getuige alleen geldige handtekeningen. Twee samenspannende rolhosts, of een gemanipuleerde configuratie, komen er dan ongezien doorheen. Met VLM worden beide bij de eerste poging gestopt, met bewijs dat een derde kan nagaan zonder de detecterende partij te vertrouwen.

B2 kan logs en alarmering toevoegen, maar heeft geen tweede partij, geen aan de toegang gebonden log en geen beleid dat een derde kan herberekenen.

**De log blijft semantisch dood (E20).** VLM zelf is semantisch levend: een contract moet betekenis uitdrukken om te kunnen beslissen. Die betekenis mag dus alleen zichtbaar zijn voor partijen die de aanvraag toch al zien. Voor de publieke log volstaat een hash niet. Bij een kleine keuzeruimte is een ongezouten hash met raadwerk te openen, en een handtekening over de klare beslissing ook: beide lekken 24 van 24 regels. Alleen een gezouten toezegging met handtekeningen over die toezegging lekt niets (0 van 24).

Zichtbaar blijven het aantal vrijgaven, hun volgorde en welke rollen tekenden. **Patroonlekkage (E27).** Omdat weigeringen niet gelogd worden, ziet een waarnemer die aanvragen ziet binnenkomen bij directe publicatie van elke aanvraag of ze is toegekend (24 uur gesimuleerd verkeer: nauwkeurigheid 1,00 tegen 0,85 bij gokken), en koppelt hij elke vrijgave aan haar logregel. Vaste batches zonder opvulling verkleinen het koppelen (0,52 / 0,17 / 0,05 bij 10 / 60 / 300 seconden) maar laten het volume per uur volledig zichtbaar. Batches die tot een vaste grootte B worden opgevuld met dummyregels (gezouten toezeggingen, door beide rollen ondertekend) laten geen toekenning en geen volume meer zien, en koppelen lukt hooguit met kans 1/B. De prijs is vertraging tot de batchperiode en 3 tot 16 dummyregels per echte regel; een kleinere B spaart dummy's maar laat pieken langer wachten. Welke periode en B aanvaardbaar zijn, hangt af van de toepassing **[H]**. **VLM op PRF-tokens (E21).** Ook de getuige hoeft de betekenis niet te zien.

- **Tokens.** De rolhosts vervangen de aanvrager en het slot (regio en eenheid samen) door HMAC-tokens. Dat gebeurt onder een sleutel die alleen de rolhosts hebben.
- **Tokentabellen.** De rolhosts zetten de leesbare, vastgepinde configuratie om in tokentabellen: de slots binnen de scope en de canary-slots. Beide rollen ondertekenen de hash daarvan.
- **Wat de getuige doet.** De getuige rekent een tokenvorm van het contract na (`slot IN scope_slots`) en leidt zijn aandeel af van het slottoken.

Uitkomst:

- Het leesbare contract en het tokencontract geven op alle 1.296 aanvragen dezelfde beslissing.
- De detectie in alle compromisscenario's is gelijk.
- De getuige herleidt met raadwerk geen enkele naam of eenheid meer (0 van 24, tegen 24 van 24 met namen). Hij kan ook niet meer zien dat twee aanvragen dezelfde regio betreffen.

Grenzen **[H]**:

- Tokens zijn deterministisch, dus herhalingen blijven koppelbaar: dezelfde aanvrager, hetzelfde slot.
- De regio blijft alleen verborgen onder drie voorwaarden (E21, vervolgrun en onafhankelijke Windows-controle van 6 december 2026): de scope omvat meerdere regio's, de getuige bezit geen tokentabel van een eerdere, kleinere scope onder dezelfde tokensleutel, en aanvragers blijven niet bij één regio. Bij een scope van één regio weet de getuige de regio van elke vrijgave. Met een bewaarde eenregiotabel onder dezelfde sleutel deelt hij een tweeregiowerklast exact in (118 van 118, 0 onterecht). Na een sleutelwissel zegt die tabel niets meer. Een scope uitbreiden vraagt dus een nieuwe tokensleutel.
- De grootte van de tabellen is zichtbaar.
- De omzetting naar tokentabellen ligt bij de rolhosts. Een derde kan het tokencontract narekenen, maar zonder de tokensleutel niet controleren of de tabellen de leesbare configuratie juist weergeven. In een geschil moet de arbiter daarom ook de tokensleutel of de omzetting kunnen inzien.

**Grenzen.**

- Een stille aanvaller die zijn aandeel alleen bewaart, is niet te zien. Zolang hij niets doet, kan hij ook niets.
- Al rechtmatig vrijgegeven gegevens zijn niet terug te halen.
- **Gerichte stillegging (E25).** Een totale stillegging stopte ook alle legitieme dienstverlening (0 van 16). Met de gerichte respons bleef het lek in alle acht scenario's op 0 en werden daarna 16 van 16 legitieme aanvragen beantwoord. Bij een herschreven log waren dat er 15 van 16, tegen 5 van 16 bij de totale stillegging. Dit is een simulatie: reservehosts en reservetokens zijn eerlijk en beschikbaar verondersteld **[H]**.
- **Valse beschuldiging en ondertekende aanvragen (E25, E26).** Zonder handtekening van de aanvrager kan een aanvaller een canary-aanvraag op naam van een ander doen; de gerichte respons blokkeert dan het slachtoffer (0 van 16). Daarom ondertekent elke aanvrager zijn aanvraag met ML-DSA-65, met een verse nonce. De rolhosts controleren de handtekening tegen een vastgepind register van aanvragers en weigeren een nonce die ze al zagen. De ondertekende aanvraag reist mee in de opening van de logregel, en ook de getuige controleert haar. Uitkomst:
  - Een vervalste aanvraag op naam van een ander wordt geweigerd zonder iemand te blokkeren (16 van 16 bediend).
  - Een opnieuw verzonden aanvraag wordt geweigerd (0 van 4 bediend, tegen 4 van 4 zonder handtekening).
  - Een geblokkeerde aanvrager is nu met bewijs geblokkeerd dat een derde kan nagaan: zijn eigen ondertekende canary-aanvraag.
  - Grens: met een gestolen sleutel van de aanvrager is de handtekening geldig en wordt de eigenaar geblokkeerd. Dat is de juiste reactie op een gecompromitteerde sleutel. Dienst voor die aanvrager keert pas terug na intrekking en herregistratie van de sleutel, wat niet gemodelleerd is **[H]**.
- Als beide rollen, de getuige en de logbeheerder samen gecompromitteerd zijn, geeft alleen bewijs achteraf via onafhankelijke monitors bescherming.
- Een getuige die een kopie van Python-beleid draait, vangt samenspanning ook, maar het bewijs is dan zo sterk als het vertrouwen in die kopie.

## 4. Verloop van een activering **[V]**

1. **Capability.** De beleidsautoriteit geeft een capability *C* uit, ondertekend met ML-DSA. Velden: subject, doel, dataset, versie, toegestane object- en projectieset of beleidsklassen, context-ID, dialect-ID, budget, vervaltijd en nonce.
2. **Indextoken.** De handhavingshost van rol A controleert *C* en berekent het indextoken t = PRF(k_idx, term). k_idx verlaat de host nooit. Optioneel gebeurt dit via een OPRF, zodat de host de term niet ziet. **[H]**
3. **Positive Bloom (modulair, uitschakelbaar).**
   - Een negatieve uitkomst geldt alleen voor de huidige, volledige filterversie. Die wordt als ondertekende, versiegebonden negatieve uitkomst teruggegeven.
   - Een positieve uitkomst geeft geen toegang.
4. **Exacte lookup.** De keyed exact index levert object-ID, versie en projectie-ID's.
   - **False positives van de Bloom-stap worden hier afgewezen**, vóór er contact is met een rol-host en vóór enige tokenoperatie of activering.
   - Acceptatiecriterium: nul activeringen en nul tokenoperaties veroorzaakt door Bloom-false-positives (§7).
5. **Aanvraag bij de rol-hosts.** De runtime stuurt elke rol-host apart: *C*, het object-ID, het manifestbewijs en zijn sessie-publieke sleutel, met attestatie als die er is.
6. **Controle per rol-host.** Elke rol-host controleert:
   - de handtekening, vervaltijd en nonce van *C* (replay-cache);
   - of de beleidsklasse en context van het object, volgens het ondertekende manifest, binnen *C* vallen;
   - het resterende budget;
   - de actualiteit van de versie;
   - het profiel.

   Daarna laat de host het token decapsuleren en stuurt hij het aandeel terug, ingepakt naar de runtime.
7. **Runtime.**
   - Combineer de aandelen tot K.
   - Ontsleutel met AEAD, met AD-controle.
   - Verifieer tegen de Merkle-root van het manifest (exacte bronverificatie).
   - Bereken het resultaat, of geef de projectie terug.
   - Zeroize alles en beëindig het proces.
8. **Audit.** Elke rol-host logt in een eigen hash-keten. Verschillen tussen A- en B-logs wijzen op omzeiling of compromittering.

Kan een query met een DataLense-projectie worden beantwoord, dan heeft die voorrang. Er komt dan nooit een sleutel van een ruw fragment in het geheugen.

## 5. Herstelprocedures **[V]**

Herstel werkt op aandelen, niet op data. Herstel van één rol vereist de andere rol niet, en raakt geen plaintext en geen K aan.

| Scenario | Procedure | Blootstelling |
|---|---|---|
| Verlies van A | A′ decapsuleert elk x_A. Elk aandeel wordt opnieuw ingepakt naar een nieuw A″. Daarna worden de wraps van A vernietigd. | Alleen aandelen van rol A, op de herstelhost |
| Diefstal van A | Als hierboven, plus een proactieve verversing: kies een willekeurige r per object, en zet x_A ← x_A⊕r en x_B ← x_B⊕r. Pak opnieuw in en vernietig de oude wraps, ook in backups. | Geen enkele rol ziet K. Let op §6.4: oude, al gekopieerde wraps blijven bruikbaar met de gestolen A. |
| Verlies van A én A′ | Rol A is weg en de data is definitief verloren. | Bewuste keuze. Escrow zou een master herintroduceren. |
| Algoritmemigratie | Pak de aandelen opnieuw in onder nieuwe algoritme-ID's. | Data blijft onaangeroerd. Let op §6.4 voor geoogste oude wraps. |
| Profielwijziging | Ceremonie: aandelen opnieuw opbouwen en inpakken. Bij een overstap van Single naar Dual wordt x_A gesplitst in nieuwe aandelen x_A′ en x_B′ met x_A = x_A′ ⊕ x_B′. | Op de ceremoniehost staat K tijdelijk in het geheugen. Dit moet gemeten worden. **[H]** |

**Ceremonie-eisen:**

- dubbele controle en vastgelegde handelingen;
- reservetokens op gescheiden locaties, apart van elkaar en van de hoofdtokens;
- periodieke hersteltest per reserve.

**Spare-strategie hangt af van het importgedrag van de firmware** (§9). Er zijn twee varianten:

- **Variant 1, standaard.** Elk token genereert zijn sleutel zelf, op het apparaat. Er komen twee wraps per rol. De herkomst is attesteerbaar en het seed heeft nooit buiten hardware bestaan.
- **Variant 2.** Eén ML-KEM-seed wordt offline gegenereerd en geïmporteerd in zowel A als A′. Er is één wrap per rol, dus de helft van de opslag. Maar het seed heeft buiten hardware bestaan, en de slotmetadata meldt "geïmporteerd". Of firmware 6 het importeren van ML-KEM accepteert, is onbekend. **[H]**

## 6. Onderzoeksvragen

### 6.1 Rollbackbestendigheid **[H]**

- **Manifest per versie.** Een ML-DSA-ondertekend manifest met een Merkle-root over de object-ciphertexts, plus een ondertekende verklaring over de nieuwste versie, met vervaltijd.
- **Bescherming van fragmenten.** Versie en object-ID zitten in de AD. Een oud fragment kan daardoor niet doorgaan voor een nieuw.
- **Versietellers op de rol-hosts.** Elke rol-host houdt een monotone teller bij van de hoogste geziene versie.
- **Open vragen:**
  - Weerstaat de teller een snapshot-restore van de host zelf?
  - Kan een PIV-dataobject op het token als teller dienen? Schrijven vereist de management key, dus de hardware dwingt geen monotonie af.
  - Hoe verhouden negatieve Bloom-uitkomsten zich tot versie-overgangen?
- **Aanval om te testen:** een aanvaller biedt een geldige, maar oude manifest- en fragmentcombinatie aan, binnen de vervaltermijn.
- **Gemeten (E32).** Zolang de rolhost draait, houdt de teller in het geheugen een oud manifest tegen. Na een herstart niet meer: een oud manifest binnen zijn geldigheid, of met een teruggezette klok, gaf weer een aandeel vrij. Een teller in een eigen statusbestand overleeft de herstart en de teruggezette klok, maar niet het terugzetten van dat bestand uit een back-up. Dat beantwoordt de eerste open vraag: nee. Een **versie-getuige** met eigen staat, die de hoogste versie bijhoudt en na elke start een vers ondertekende verklaring geeft (ML-DSA-65, met een nonce van de rolhost), hield in alle vier de gevallen de rollback tegen, ook een opnieuw aangeboden oude verklaring. De prijs: is de getuige na een herstart onbereikbaar, dan geeft de rolhost niets meer vrij, en per start kost het één verklaring. Een herstelde of overgenomen getuige valt buiten dit model **[H]**.

### 6.2 Cumulatieve semantische blootstelling **[H]**

- **Metriek.** De vereniging van unieke (object, veld of projectie) die per subject en doel binnen een tijdvenster is geactiveerd. Daarnaast wat uit projecties af te leiden is, via differencing en inferentie.
- **Budgetten.** Budgetten worden **op beide rol-hosts onafhankelijk** gehandhaafd.
  - Hypothese: de cumulatieve blootstelling is begrensd door het kleinste van beide budgetten, tenzij beide hosts gecompromitteerd zijn.
- **Meten.** Het percentage dat gereconstrueerd wordt als functie van het aantal queries, bij adversariële querystrategieën.
- **Grens.** Formele garanties voor aggregaten vereisen differential privacy, en dat valt buiten de scope. Dat moet expliciet in het paper staan.

### 6.3 Granulariteit en blootstelling per activering **[H]**

Fijne objecten geven weinig blootstelling per activering, maar veel wrap-overhead en veel tokenoperaties. Grove objecten doen het omgekeerde. Tussenliggende scope-sleutels brengen mini-masters terug. Meet blootstelling, latentie en opslag als functie van de objectgrootte.

### 6.4 Historische ciphertext na sleutelrotatie **[H]**

Dit is een belangrijke bevinding uit het ontwerp zelf. **[V]**

- **XOR-verversing laat K ongewijzigd.** Een aanvaller die vóór de verversing ciphertexts en de oude wraps van A én B heeft gekopieerd, kan die objecten later nog steeds ontsleutelen. Hij heeft dan wel de oude tokens van beide rollen nodig, of hun decapsulatie. Verversing beschermt dus niet tegen al geëxfiltreerd materiaal.
- **Harvest-now-decrypt-later.** Wraps die ooit alleen klassiek zijn gemaakt, blijven in gearchiveerde kopieën kwetsbaar. Opnieuw inpakken helpt daar niet tegen. Alleen een nieuwe sleutel voor de data zelf helpt. Daarom: hybride vanaf de eerste wrap.
- **Spanning met het VSEC-principe.** Echte bescherming van historische ciphertext vereist het herversleutelen van objecten. Elk object moet daarvoor één keer geactiveerd worden, in een kortlevend proces.
  - Meet de blootstelling van zo'n her-keying en vergelijk die met volledige ontsleuteling van het bestand.
  - Bepaal of her-keying per object, in streaming en zonder globale reconstructie, haalbaar is.
- **Backups** met oude wraps vallen onder hetzelfde risico. Vernietiging is procedureel en moet worden vastgelegd.

### 6.5 Cryptografische handhaving van de queryscope **[H]**

| Laag | Cryptografisch afgedwongen | Alleen door beleid afgedwongen |
|---|---|---|
| Objectsleutels | Een capability bereikt hooguit de objecten waarvan aandelen worden vrijgegeven. AD-binding voorkomt hergebruik in een andere context, dialect, versie of profiel. | Welke objecten bij een capability horen |
| Rolsplitsing | Eén rol alleen kan niets activeren (Dual, High Assurance) | — |
| Ruwe data versus projecties | Met C/C′ kan het operationele pad ruwe sleutels niet bereiken | — |
| Beleidsklasse → PIV-slot | Een aparte ML-KEM-sleutel per klasse in een eigen slot, met een eigen PIN- en touchbeleid. Gevoelige klassen eisen dan touch per operatie. | Welke slot een host gebruikt |

Te onderzoeken:

- Begrenst een indeling van beleidsklassen naar slots, met touch ALWAYS voor gevoelige klassen, de schade bij compromittering van een host? Massale activering van een gevoelige klasse vraagt dan fysieke handelingen per object.
- Hoeveel klassen passen er? PIV heeft 24 sleutelslots. Eén klasse kost twee slots per token (ML-KEM en X25519).

Attribute-based of functionele PQ-versleuteling valt buiten de scope. Die is niet volwassen genoeg voor deze evaluatie.

## 7. Positive Bloom als module **[V]**

- **Interface:** `screen(token, versie) → {zeker_niet, misschien}`. Het filter is per versie ondertekend en weet of het volledig is.
- **Uitschakelbaar.** Zonder Bloom loopt de pijplijn via alleen exacte lookup. Dat is ook de vergelijkingsbaseline.
- **Afwijzing van false positives** gebeurt volledig in de exacte lookup, vóór stap 5 van §4.
- **Acceptatiecriteria:**
  - nul activeringen en nul tokenoperaties door false positives;
  - uitkomsten identiek aan alleen exacte lookup, ook voor lege resultaten, verouderde filters en versiewissels.
- **Lekkage van de Bloom-stap:**
  - filtergrootte en vulling;
  - koppelbaarheid van deterministische tokens.

  De Bloom-stap blijft alleen als metingen aantonen dat ze vermeden werk oplevert dat zwaarder weegt dan haar lekkage. **[H]**

## 8. Geheugenblootstelling en aanvalsoppervlak

Zie [THREAT_MODEL.md](THREAT_MODEL.md), sectie VSEC-PQ, voor het volledige aanvallersmodel per profiel.

| Component | Wat staat er in het geheugen | Duur | Maatregel **[V]** |
|---|---|---|---|
| Runtime | Aandelen, K, plaintext van het object of de projectie, resultaat | Eén activering of sessie | Kortlevend proces, `mlock`, geen swap of core dumps, `zeroize` (Rust), geen plaintext in logs; optioneel TEE |
| Rol-host | Eigen aandeel (kort), k_idx, budgetten, versieteller, replay-cache | Doorlopend | Geen K en geen plaintext. Aandeel direct na het inpakken naar de runtime wissen. |
| Token | ML-KEM- en X25519-privésleutels | Permanent, niet exporteerbaar bij generatie op het apparaat | PIN- en touchbeleid per slot |
| Beleidsautoriteit | ML-DSA-ondertekeningssleutel | Permanent | Bij voorkeur zelf op een token (PIV ML-DSA) |
| Ingest | Volledige plaintext | Tijdens ingest en herberekening van projecties | Buiten de operationele claim, maar wel expliciet gemeten |

De claim "geen volledige ontsleuteling" geldt voor operationeel gebruik. Ingest en herberekening van projecties zien plaintext volledig. Die grens wordt in elk resultaat vermeld.

## 9. Yubico-bètainterfaces (broncode-inspectie, 4 december 2026)

**Bronnen**, geïnspecteerd zonder ze uit te voeren:

- PyPI `yubikey-manager` 6.0.0b0, een migratiepakket rond de Rust-CLI;
- PyPI `yubikit` 1.0.0b0, de Python-SDK;
- crates.io `ykman-cli` 6.0.0-beta.0;
- crates.io `yubikit` 1.0.0-beta.0.

Dit zijn vaststellingen over software van derden, geen VSEC-resultaten. De officiële releasenotes en de bètapagina van Yubico waren vanuit deze omgeving niet bereikbaar. De bevindingen hieronder komen uit de broncode zelf.

### 9.1 Wat de software biedt

| Onderwerp | Vastgesteld | Bron |
|---|---|---|
| PQ-sleuteltypen in PIV | ML-KEM-512/768/1024 (0xE5–0xE7) en ML-DSA-44/65/87 (0xE2–0xE4) | `yubikit/src/piv.rs`, `yubikit/piv.py` |
| Firmwarevereiste | Alle PQ-sleuteltypen vereisen firmware **≥ 6.0.0**. Bestaande YubiKey 5-tokens ondersteunen ze niet. | `piv.rs`, `require_version(…, Version(6,0,0), …)` |
| CLI-commando | `ykman piv keys decapsulate SLOT CIPHERTEXT OUTPUT`. Het commando schrijft het ruwe gedeelde geheim van 32 bytes naar een bestand dat nog niet mag bestaan. PIN via `-P` of prompt; touch volgens slotbeleid. | `ykman-cli/src/piv.rs`, `tests/cli_tests/piv_crypto.rs` |
| SDK, Python | `PivSession.decapsulate(slot, cipher_text) -> bytes`. Vereist PIN-verificatie. | `yubikit/piv.py` |
| SDK, Rust | `PivSession::calculate_secret(slot, KeyType::MlKem768, ct)`. Via GENERAL AUTHENTICATE met een aparte KEM-tag. | `yubikit/src/piv.rs` |
| Ciphertextlengte | 768 / 1088 / 1568 bytes. Het parametertype wordt aan de lengte herkend. | `piv_secret.rs` |
| Sleutelgeneratie | `generate_key` op het apparaat, met PIN-beleid (o.a. ALWAYS, MATCH_ALWAYS) en touchbeleid (NEVER, ALWAYS, CACHED) | `piv.rs` |
| Sleutelimport | `put_key` accepteert een ML-KEM- of ML-DSA-**seed**. Slotmetadata meldt `generated` (op het apparaat) of geïmporteerd. | `piv.rs`, `piv.py` |
| Attestatie | `attest_key(slot)` geeft een X.509-attestatiecertificaat | `piv.rs` |
| Hybride | X25519-sleutelafspraak in PIV vereist firmware ≥ 5.7.0. Voor ML-KEM plus X25519 zijn dus twee slots per token nodig. | `piv.rs` |
| ML-DSA | Ondertekenen met context (≤ 255 bytes) en *external mu*. Bruikbaar voor manifesten, capabilities en audit. | `piv.py` |
| Python-afhankelijkheid | ML-KEM in de Python-SDK vereist `cryptography` ≥ 48. ML-KEM-512 wordt daar niet ondersteund. | `piv.py` |
| Software-ML-KEM in deze omgeving | ML-KEM-768 encaps/decaps werkt met `cryptography` 50.0.1 (ciphertext 1088 B, geheim 32 B) | lokale controle, 4 december 2026 |

### 9.2 Wat zonder bètahardware kan

- Het wrap-formaat, de combiner, het manifest, de capabilities en het host-protocol.
- Encapsulatie: die is altijd software, met alleen de publieke sleutel.
- Een **token-simulator** met dezelfde interface: `decapsulate(slot, ct) → 32 bytes`, met software-ML-KEM en een instelbare latentie. Daarmee kunnen fase 2 en het grootste deel van fase 3 worden gebouwd en getest.
- Alle blootstellingsmetingen, behalve de werkelijke tokenlatentie en de doorvoer.

### 9.3 Wat fysieke hardware met firmware ≥ 6.0.0 vereist

- Latentie en doorvoer van ML-KEM-decapsulatie op het token. Die bepalen de werkelijke grens voor reconstructietijd (§6) en de bruikbaarheid van fijne granulariteit.
- Het gedrag van PIN- en touchbeleid bij ML-KEM, waaronder CACHED.
- Of de firmware het importeren van een ML-KEM-seed accepteert (spare-variant 2, §5).
- Het formaat van het attestatiecertificaat voor ML-KEM-sleutels, en wie het ondertekent.
- Het aantal bruikbare slots en hun opslagcapaciteit.
- APDU-chaining of extended APDU's voor ciphertexts van 1088 en 1568 bytes, en de prestaties daarvan.
- Beperkingen in FIPS-modus.
- Lockout- en foutgedrag, en robuustheid bij loskoppelen.
- Het gedrag bij gelijktijdig gebruik.

### 9.4 Aanvraag voor het bètaprogramma

- Vraag om minstens **vier** tokens: A, A′, B, B′. Voor High Assurance met C/C′ zijn het er zes.
- De bèta is volgens berichtgeving bedoeld voor evaluatie, niet voor productie. Resultaten gelden voor de geteste firmwareversie, en die wordt bij elk resultaat vermeld.

## 10. Benchmarkopzet **[V]**

| Code | Baseline | Wat ze toont |
|---|---|---|
| B0 | Plaintext-referentie | Alleen correctheid |
| B1 | **Conventionele versleutelde kluis**: hele bestand onder één DEK, ingepakt met KEM | Volledige ontsleuteling per gebruik |
| B2 | **Moderne, onafhankelijk versleutelde opslag met random access**. Kandidaten: Parquet Modular Encryption (sleutels per kolom en pagina), SQLCipher (versleuteling per pagina), Tink Streaming AEAD (segmenten met random access) | Geen volledige ontsleuteling, maar ook geen semantische scope, dode index of rolsplitsing |
| B3 | Bestaande VSEC zonder PQ | De VSEC-uitgangssituatie |
| B4 | VSEC-PQ per profiel (Single, Dual, High Assurance), met en zonder Bloom, met simulator en met bètatoken | De uitbreiding |

**Eerlijkheidspunt.** B2 haalt "geen volledige ontsleuteling" al voor gewone leesoperaties. Het onderscheidende resultaat van VSEC moet dus liggen in:

- semantische scope en DataLense-projecties in plaats van ruwe bytes;
- de lekkage van de index;
- de rolgescheiden fysieke noodzaak;
- begrensde blootstelling bij compromittering.

Lagere ontsleutelde bytes alleen zijn niet genoeg.

**Metrieken per baseline:**

- correctheid tegen B0, ook voor lege en geweigerde resultaten;
- ontsleutelde bytes en gematerialiseerde sleutels per query;
- residente plaintext (bytes × tijd);
- objecten blootgesteld per compromitteringsvenster;
- tijd tot volledige reconstructie bij compromittering per profiel;
- opslagoverhead;
- latentie p50/p99 en tokenoperaties per query;
- lekkage per query (zoek-, toegangs- en volumepatroon);
- hersteltijd, en de plaintext die tijdens herstel wordt aangeraakt. Doel: 0 bytes.

Workloads, fixtures en tooling worden vastgepind volgens [REPRODUCIBILITY.md](REPRODUCIBILITY.md).

## 11. Open punten voor besluitvorming

1. Spare-variant 1 of 2. Dit hangt af van het importgedrag van de firmware.
2. Wordt C/C′ standaard in High Assurance, of optioneel zoals nu?
3. De granulariteit per dataset.
4. Escrow, ja of nee. Advies: nee. Het verlies van A én A′ betekent dan dataverlies.
5. De invulling van de fasen 4 en 5 van de roadmap.
6. Remote Physical Trust (§3.5):
   - de geldigheidsduur van opdrachten;
   - Android of een apart agent-apparaat;
   - of het goedkeuringsbewijs (ML-DSA, touch) verplicht wordt.
7. VLM-poort (§3.6):
   - wordt de VLM-implementatie uit de eigen ontwikkellijn gebruikt, of een aparte minimale evaluator;
   - welke contractversie wordt vastgepind, en wie mag die wijzigen.
8. ~~Claimherziening (§12)~~: besloten op 5 december 2026, zie §12.6. Open blijft: het typeverschil bij eenheids-ID's tussen de eigen VLM en de testsubset (§12.4).

## 12. Claimherziening na fase 1 **(goedgekeurd na aanscherping, 5 december 2026)**

### 12.1 Aanleiding

De stopregel in [ROADMAP.md](ROADMAP.md) zegt: toont fase 1 geen voordeel tegenover B2, dan worden de claims van VSEC eerst herzien. Bij gelijke inrichting is er in blootstelling geen verschil tussen VSEC en B2:

- **E7:** projecties tegenover B2 met granulariteit van één record. Nog geen voordeel.
- **E12 en E13:** de blokjumper tegenover B2 met dezelfde indeling, Bloom-filter, gate en lezer. Gelijk, tot 1.048.576 records.
- **E14 en E15:** gesplitste sleuteldiensten met dezelfde medeondertekening (B2S, B2S_COSIGN). Gelijk aan VSEC_VLM.
- **E16:** aggregatie met dezelfde projecties en rekenkundige bewaking. Gelijk.

De stopregel is dus van toepassing. Deze paragraaf herziet de claims op basis van E6–E21. Ze vervangt geen Canon-document.

### 12.2 Vervallen claims

De volgende claims vervallen. Ze worden niet meer gedaan.

1. **"VSEC stelt minder bloot dan versleutelde opslag"** als algemene claim. Dit geldt alleen tegenover gangbare inrichtingen: volledige ontsleuteling, sleutels per regio, of aggregatie over records. Tegenover B2 met dezelfde indeling en sleutels per eenheid is er geen verschil (E12, E13, E16).
2. **De lage kosten per treffer als eigenschap van VSEC.** 115 indexbytes, 176 projectiebytes en een piek van 148 bytes plaintext per treffer (E11) komen van sleutels per eenheid en precieze adressering. B2 bereikt hetzelfde met dezelfde indeling.
3. **"VSEC is veiliger dan B2"** zonder voorbehoud. Elke beschermende eigenschap uit E14–E19 kan B2 nabouwen: B2_STRICT (E17), B2S_COSIGN (E15) en B2_CAP (E18). Bij die nabouw zijn VSEC en B2 gelijk.
4. **Betere cryptografie.** VSEC gebruikt dezelfde bouwstenen als B2: AES-GCM, HKDF en ML-DSA.
5. **"Minimale blootstelling" en "semantisch dood"** als bewezen eigenschappen. De proeven meten hoeveel er vrijkomt en wat een waarnemer kan herleiden. Een ondergrens of een volledige afwezigheid van betekenis stellen ze niet vast.

### 12.3 Kernclaim

> VSEC bundelt beveiligingsmaatregelen waarvan het gedrag in specifieke proeven is gemeten. Bij gelijke inrichting bereikten VSEC en B2 dezelfde blootstelling.

De deelclaims gelden alleen voor de genoemde proeven, operaties en workloads.

| # | Deelclaim | Status | Onderbouwing |
|---|---|---|---|
| K1 | Voor de geteste operaties en workloads kwam per treffer 115 indexbytes en 176 projectiebytes vrij, met een piek van 148 bytes plaintext. Projectievragen ontsleutelden 0 records, tegen 2.048 bij aggregatie over records. B2 met dezelfde indeling en sleutels per eenheid bereikte dezelfde waarden. | **[M]** | E6, E7, E11–E13, E16 |
| K2 | In de simulatie kon één gecompromitteerde host, met medewerking van de andere host, maximaal 16 eenheden binnen de scope openen. B2 met één sleuteldienst opende er 4.096. Gesplitste B2 gaf dezelfde 16. | **[M]** simulatie, onafhankelijk gereproduceerd | E14, E15 |
| K3 | In de simulatie faalden VSEC_VLM en strikte B2 bij 7 van de 8 geïnjecteerde fouten dicht. Bij een weggelaten beleidsregel faalden beide open. Lenient B2 faalde daarnaast open bij een ontbrekende vlag, een verkeerd gespelde vlagnaam en een falende bewakingsberekening. | **[M]** simulatie | E17 |
| K4 | Sleutelmateriaal wordt alleen vrijgegeven voor een ondertekende beslissing met gebonden parameters. Daardoor hielden VSEC en B2_CAP de vijf geteste integratiefouten tegen, waar B2 met een bevoegde lezer lekte. Een ontbrekende versiebinding veroorzaakte in beide systemen een lek. | **[M]** simulatie | E18 |
| K5 | In de zes geteste compromisscenario's werd misbruik bij de eerste poging gestopt, met bewijs dat een derde kan nagaan. Dit gold ook bij samenspanning van beide rolhosts en bij een gemanipuleerde configuratie, maar alleen met de combinatie van drie maatregelen: beleid herberekenen, configuratie vastpinnen en budget uit de log afleiden. Zonder herberekening lekten die twee scenario's 8 eenheden ongezien. Een herschreven log werd bij de zesde invoer ontdekt. | **[M]** simulatie | E19 |
| K6 | Een waarnemer van de publieke log, en een getuige die met tokens werkt, herleidde in de proef 0 van 24 namen of eenheden. Aantallen, volgorde en ondertekenaars bleven zichtbaar. De getuige kon herhaalde tokens aan elkaar koppelen, en de regio afleiden bij een scope van één regio of met een bewaarde tabel van een kleinere scope onder dezelfde sleutel. | **[M]** simulatie | E20, E21 |
| K7 | VSEC is in de praktijk makkelijker veilig in te richten en te wijzigen dan B2. | **[H]** | Structureel model E28: een vergeten wijziging zet in VSEC niets open (0 van 28 enkele en 0 van 42 dubbele weglatingen), in B2 wel (3 van 18 en 7 van 16). VSEC vraagt wel meer aanpassingen (28 tegen 18, waarvan 21 hashpins) en een vergeten aanpassing legt de dienst stil. Niet gemeten met echte inrichtingen of beheerders. |
| K8 | In de lokale proef (Qwen3-8B, kleine steekproef) faalden alle 4 vrije Python-policy's open bij 3 integratiefouten, en geen van de 4 VLM-contracten. Getypeerde B2 en VLM scoorden gelijk, ook op moeilijkere beleidsregels. Bij review vond het model elke ingebouwde fout in beide talen, maar meldde het ook bij elke foutloze controle een fout. Detectie onderscheidt dus niet; lokalisatie was beter bij VLM. | **[M]** | E23 |
| K9 | VSEC stelt minder bloot dan bestaande complete producten (data-privacy-vaults, veldversleuteling met beleid, policylagen). | **[H]** | Eén product gemeten (E33, HashiCorp Vault 2.2.2, protocol vooraf vastgelegd), deels herhaald en beoordeeld door Codex. Gelijk: vrijgave per client, intrekking, een recht te veel, overgenomen rechtenbeheer. Wat overeind blijft: in alle drie de geteste Vault-inrichtingen bevatte het serviceantwoord bij elke vrijgave de leesbare waarde; bij VSEC opent de ontvangende connector het veld. Ciphertext bij een weigering hangt van de inrichting af (561 bytes bij Transit direct, 0 bij KV per veld). Een afgeluisterd verzoek is in Vault te herhalen omdat het een draagbaar toegangsbewijs bevat; gebruikslimieten en clientbinding zijn niet getest. De vergelijking van één overgenomen VSEC-rol met het Vault-root-token is ingetrokken als onvergelijkbaar. Vault logt geweigerde verzoeken met de rol; het prototype logt verzoeken die vóór de beleidscontrole stranden niet. Andere producten en soorten zijn niet onderzocht. |

### 12.4 Bewijsstatus en grenzen

**Nacontrole (5 december 2026, gearchiveerd in `2e0125c`, hier gecontroleerd).**

- **E14 en E15 zijn onafhankelijk gereproduceerd** (Windows): 24/24 en 40/40 identieke meetrijen. De hashes van de broncode zijn gelijk aan die van de oorspronkelijke commits.
- **E22: de eigen VLM gaf via een begrensde adapter op 1.477/1.477 aanvragen dezelfde beslissing als de testsubset.** Twee kanttekeningen:
  - De eigen grammatica aanvaardt de corpuscontracten niet zoals ze zijn. De overeenstemming loopt via sjablonen voor zeven contracten, en dat is zwakker dan gelijkwaardige evaluatoren.
  - De eigen evaluator staat niet in deze repository.
- **Typeverschil.** Buiten het corpus weigert de eigen VLM een eenheids-ID die geen geheel getal is. De testsubset aanvaardt zo'n ID: `unit = 3.5` slaagt, en `3.0` levert andere ARGS op dan `3`. De subset was dus de afwijkende kant, en die faalde open. **Opgelost in de subset (commit `70e701c`):** een getal is nu een geheel getal, en decimalen en deling maken een contract ongeldig, zoals in de eigen VLM. Het bestaande corpus en de eerdere proeven geven daarbij dezelfde uitkomsten. In het typecorpus (19 randgevallen) kwamen de eigen VLM en de subset op 18 van de 19 overeen, opnieuw via de adapter. Het verschil: de subset liet een aanvraag met een niet-gedeclareerd veld toe, en de eigen VLM weigerde die (CONTEXT_FIELDS_ERROR). **Ook dat is in de subset opgelost (commit `a08fd5c`):** een niet-gedeclareerd aanvraagveld leidt tot weigering. **Voorwaarde voor sleutelsturing:** de gearchiveerde uitvoer van de eigen VLM komt op beide corpora volledig overeen met de huidige subset. Voor het hoofdcorpus is dat zo (1.477/1.477). Voor het typecorpus is dat sinds de archivering in `b12bada` ook zo (19/19, hier opnieuw vergeleken). De voorwaarde is daarmee vervuld, met de kanttekening dat de vergelijking via de adapter loopt. De nieuwe sleutelgrens van fase 2 (`harness/vsecbench/pq_share_wrap.py`) weigert `3.0`, `3.5` en booleans als object-ID al vóór gebruik van de token. Dat dekt de sleutelkant ook zelfstandig af.
- **Eén contractformaat (E29).** De adapter is overbodig zodra beide evaluatoren hetzelfde contract lezen. De repository leest nu het JSON-contractformaat v1 van de eigen VLM rechtstreeks: 14 van 14 controles gelijk, met hetzelfde contracthash. Het vrijgavecontract van VSEC is in dat formaat geschreven. Omdat v1 alleen `eq` en `in` kent, staan scope, versie, geldige eenheden en budget als vaste waarden in het contract, en pint het contracthash daarmee ook de configuratie. Tegen de FLOW-subset beslist de JSON-vorm op 4.883 van 4.884 aanvragen gelijk. Het ene verschil, `used = -1`, wordt door de JSON-vorm geweigerd en door FLOW toegestaan; een telling uit de log kan niet negatief zijn. De eigen VLM 0.1.1 las het JSON-contract rechtstreeks en gaf op alle 4.893 gevallen dezelfde uitkomst, zonder adapter. Voor dit contract vervalt daarmee de kanttekening over de adapter. **Sinds E30 loopt de sleutelsturing in de proeven op het JSON-contract;** de compositie-, compromis- en stilleggingsproeven gaven daarmee dezelfde uitkomsten als met FLOW. Ook de aggregaat- en foutinjectieproef (E16, E17) lopen nu op JSON, met dezelfde uitkomsten. In de foutinjectieproef faalt de JSON-vorm bij elke fout dicht behalve bij een weggelaten controle (F1), net als FLOW. Een ontbrekende configuratiewaarde levert daar geen contract op, en dus geen vrijgave.
- **E23 (K8).** Vrije Python faalde vaker open dan VLM. Getypeerde B2 en VLM waren gelijk. De review onderscheidt niet, want ook elke foutloze controle werd als fout gemeld. Of VSEC in de praktijk makkelijker veilig in te richten is, blijft de open vraag onder K7.

**Grenzen die bij elke claim horen.**

- **Een fout beleid lekt overal.** Een weggelaten regel (E17 F1), een foute scope (E18 C6) of een ontbrekende binding (E18 C7) lekt in VSEC net zo goed als in B2.
- **Een fout in het blok treft alles tegelijk.** Een fout in de evaluator of de sleutelafleiding geldt voor alle gegevens. Daarom zijn onafhankelijke nabouw en reproduceerbare builds een voorwaarde; het typeverschil hierboven laat zien waarom.
- **Dicht falen kost beschikbaarheid.** Na een fout of stillegging wordt niets meer beantwoord: 0 van 52 in E17, 0 van 16 in E18 C3 en E19.
- **E14–E21 zijn softwaresimulaties.** Ze gebruiken echte cryptografie, maar alle partijen draaien in één proces. E16–E21 zijn nog niet onafhankelijk herhaald. B2_LENIENT en B2 met eigen audit zijn gemodelleerde stijlen, geen steekproef uit echte codebases.
- **E8–E10 zijn nog geen [M].**
- **Ingest en herberekening van projecties** zien plaintext volledig (§8). Al rechtmatig vrijgegeven gegevens zijn niet terug te halen.

### 12.5 Onderzoeksvraag

> Bereikt VSEC met één gebundelde inrichting dezelfde blootstelling als de best ingerichte B2, en is die inrichting in de praktijk makkelijker veilig te houden (K7)? Hoe verhoudt VSEC zich tot bestaande complete producten (K9)?

B2 blijft de ondergrens: dit kun je zelf bouwen.

### 12.6 Besluit

**Besluit van Emil Husstege, 5 december 2026:**

- K1–K6 worden in de aangescherpte vorm van §12.3 goedgekeurd.
- De claims uit §12.2 vervallen.
- K7 en K9 blijven open; K8 is [M] (E23).
- Fase 2 start als onderzoeksprototype.

**Acceptatie-eis voor fase 2.** Dezelfde proeven voor vrijgave, weigering en blootstelling slagen ook met de nieuwe sleutelverpakking en manifesten: E11–E13, E14–E19, E20 en E21, met E16–E17 voor zover van toepassing. Zo wordt het behoud van K1–K6 een toetsbaar resultaat van fase 2.

**Nog te doen:**

- ~~Het typecorpus door de eigen VLM laten lopen~~: 19/19 (E22).
- E16–E21 onafhankelijk herhalen (E14 en E15 zijn gereproduceerd).
- De runner `e04421d0` opnemen (voor E8–E10).
