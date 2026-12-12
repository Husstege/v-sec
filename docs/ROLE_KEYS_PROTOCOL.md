# Rolgeheimen onder een eigen sleutel: een kopie zonder sleutels levert geen aandeel op

Vastgelegd op 11 december 2026, vóór de code. Wat hieronder staat, verandert na de eerste meetrun niet meer. Afwijkingen komen in de uitvoer onder `deviations`, met reden.

Dit is stap 1 van "Ontsluiten per eenheid verder" (ROADMAP). Stap 2, elke rol als eigen proces, krijgt een eigen protocol.

## Aanleiding

In E45, E47 en E48 worden de rolgeheimen `s_A` en `s_B` per run in het geheugen gemaakt (`secrets.token_bytes(32)`), in één proces met de broker, en nergens opgeslagen. Er is dus geen schijflek aangetoond. Het gevolg is een ander gemis: na het stoppen van het proces zijn de geheimen weg en is geen pack meer te openen. Een bruikbare versie moet de rolgeheimen dus blijvend bewaren, en dat mag niet onverpakt: met beide geheimen maakt iemand elke context `C_u` zelf en opent hij alle packs, zonder goedkeuring.

E44 en E43 lieten zien dat een geheim verpakt kan worden onder de `prf` van een YubiKey (`K_rt`, `C_st`, de DataLense-context). Deze proef voert veilige, blijvende opslag van de twee rolgeheimen in, elk onder een eigen sleutel, en toont dat de rollen daarmee opnieuw kunnen starten.

## Ontwerp

1. **Inrichten.** `s_A` en `s_B` zijn elk 32 willekeurige bytes. Ze worden meteen verpakt, per rol en per geregistreerde sleutel van die rol:
   - `KEK = HKDF-SHA256(ikm = prf(salt), salt = store_id, info = "vsec-role-secret-kek/v1")`;
   - `wrapped = AES-256-GCM(KEK, nonce, s_X, associated data = store_id ‖ rolnaam ‖ credential id)`;
   - `salt` is per vermelding 32 willekeurige bytes. De `prf` is die van WebAuthn (CTAP2 `hmac-secret`, met gebruikersverificatie), zoals in E43 en E44.

   Het bestand `roles/vsec-role-keys.json` bevat per rol, per sleutel: label, credential id, salt, nonce en het verpakte geheim. Er staat geen geheim in. `s_A` en `s_B` worden nooit onverpakt naar schijf geschreven.
2. **Sleutels per rol.** Rol A gebruikt sleutel A, rol B gebruikt sleutel B. De rolsleutels hebben een eigen relying party, `roles.vsec.test`, los van de goedkeuring op `approve.vsec.test`. Een rolsleutel is daarmee een andere credential dan een goedkeuringssleutel, ook op dezelfde fysieke YubiKey.
3. **Starten.** Bij het starten vraagt elke rol één keer de `prf` van haar eigen sleutel (PIN of gebruikersverificatie en een aanraking), pakt haar geheim uit en houdt het in het geheugen.
   - Zonder haar sleutel start een rol niet.
   - Draait één van de twee rollen niet, dan geeft de broker niets vrij.
4. **De rest is E45.** Broker, goedkeuring, vrijgave per eenheid en ontvanger zijn dezelfde code als E45, E47 en E48: `C_u = HKDF(prf(s_A, u) ⊕ prf(s_B, u), info = u)`, de eerste 28 bytes. Broker en rollen draaien nog in één proces; dat verandert pas in stap 2.

## Proef

- **Gegevens:** 32 synthetische facturen (427 tot en met 458) met status, amount en iban, dus 96 packs, zoals E45. Elke run maakt nieuwe waarden.
- **Uitvoer:** buiten de checkout.
- **Twee armen, elk met een eigen runmap:**
  - **Software:** met de softwaresleutel van E43 (`experiments/datalense_context/software.py`) voor de rollen en de softwaregoedkeurder van E34.
  - **Hardware:** Windows, met de WebAuthn-route van E43 voor de `prf` en sleutels A en B. De goedkeuring gebeurt, zoals in E47, met sleutel A op `approve.vsec.test`.

| # | Situatie | Gemeten |
|---|---|---|
| R1 | Na de inrichting: alles op schijf (packs, sleutelbestand, configuratie en brokerbestanden) | treffers voor `s_A`, `s_B` en de 96 contexten (ruw, hex in beide schrijfwijzen, base64); positieve controle: packs die met hun eigen context opengaan |
| R2 | Beide rollen gestart met hun eigen sleutel; daarna U1, U2 en U4 van E45 | aanvaarding, aandelen, de gelezen waarde tegen de waarheid, geopende packs, aandelen en bytes per weigering |
| R3 | Een kopie van de hele proefmap zonder sleutels: packs, sleutelbestand, broker- en auditbestanden, configuratie, ontvangen bestanden. De waarnemer verzamelt alle kandidaten van 28 en 32 bytes (ruw, uit hex en uit base64) en de vaste labwaarde | kandidaten gelijk aan `s_A`, `s_B` of een `C_u` (vergeleken met de waarheid van de operator, die buiten de kopie staat); packs die opengaan met een kandidaat als context |
| R4 | Verkeerde sleutel: de vermelding van rol A met de `prf` van sleutel B, en omgekeerd; een vermelding verplaatst naar de andere rol | uitgepakte geheimen |
| R5 | Eén sleutel: alleen sleutel A, en daarna alleen sleutel B | welke rol start; bij de aanvraag van U1: aandelen, bytes en geopende packs |
| R6 | Gewijzigd sleutelbestand: telkens één byte anders in het verpakte geheim, de nonce, de salt, het credential id en het `store_id` | uitgepakte geheimen; of de rol start |
| R7 | Reservesleutel, alleen in software: een tweede sleutel voor rol A | of die hetzelfde `s_A` oplevert |
| R8 | Annuleren, alleen in hardware: de operator annuleert bewust de prompt voor rol B | of rol B start; aandelen bij de aanvraag van U1 |
| R9 | Alles wat broker, rollen, ontvangers en app schreven of ontvingen, en het auditlog | treffers voor `s_A`, `s_B`, de `prf`-uitvoer en de KEK's (ruw, hex in beide schrijfwijzen, base64) |
| R10 | Koude herstart: na de inrichting stopt het proces helemaal. Een nieuw proces krijgt alleen de paden naar de opgeslagen bestanden en de twee sleutels; geen geheim via argumenten, omgeving of standaardinvoer | ander proces-id; wat het nieuwe proces meekreeg; packs die opengaan met de contexten uit de uitgepakte geheimen. R2 en R5 tot en met R9 en R11 draaien in zo'n herstart proces |
| R11 | Sleutels verwijderd tijdens gebruik: beide rollen gestart, daarna beide sleutels weg (in hardware fysiek uitgetrokken) | de aanvraag van U1 direct en minstens 60 seconden later; na een `freeze` door één rol; na een herstart zonder sleutels: welke rol start, aandelen en geopende packs |
| R12 | Functiescheiding: de goedkeuringsregistratie gebruikt als rolsleutel, en een rolregistratie gebruikt voor een taakgoedkeuring | uitgepakte geheimen; of de broker en de rollen een taakgoedkeuring met de rolregistratie aanvaarden |

## Verwachtingen vooraf

- **R1:** 0 treffers. De positieve controle opent 96 van 96.
- **R2:** zoals E45. De goedkeuring wordt aanvaard; 2 aandelen; A leest de juiste status. Precies 1 van 96 packs opent, dat van de status van 427. De vier andere aanvragen krijgen 0 aandelen en 0 packbytes.
- **R3:** geen kandidaat gelijk aan `s_A`, `s_B` of een `C_u`; 0 van 96 packs open.
- **R4:** 0 uitgepakte geheimen.
- **R5:** alleen de rol met haar sleutel start. Bij U1: 0 aandelen, 0 packbytes, 0 van 96 packs open, in beide gevallen.
- **R6:** in elk van de vijf gevallen 0 uitgepakte geheimen; de rol start niet.
- **R7:** de reservesleutel levert hetzelfde `s_A` op.
- **R8:** rol B start niet; bij U1 0 aandelen.
- **R9:** 0 treffers.
- **R10:** het herstarte proces heeft een ander proces-id en kreeg alleen paden mee; 96 van 96 packs openen met de contexten uit de uitgepakte geheimen.
- **R11:** de rollen houden hun geheim in het geheugen tot het proces stopt; er is geen tijdslimiet. Direct en 60 seconden na het verwijderen wordt U1 dus nog vrijgegeven (2 aandelen); dat is de vastgelegde grens van dit ontwerp, geen gewenste eigenschap. Na een `freeze` door één rol: 0 aandelen. Na een herstart zonder sleutels start geen rol: 0 aandelen, 0 van 96 open.
- **R12:** de goedkeuringsregistratie pakt geen rolgeheim uit (0); een taakgoedkeuring met een rolregistratie wordt geweigerd: 0 aandelen.

De software-arm meet R1 tot en met R7 en R9 tot en met R12; de hardware-arm meet R1 tot en met R6 en R8 tot en met R12. Een PASS vraagt alle verwachtingen van de arm.

## Aanvulling vóór de code (11 december 2026)

Na review door Codex, vóór de eerste regel code:
- **Aanleiding verbeterd.** De eerdere tekst suggereerde dat een kopie van de bestanden de rolgeheimen kon bevatten. Dat klopt niet: in E45, E47 en E48 bestonden ze alleen in het geheugen. Deze stap voert blijvende, verpakte opslag in; een eerder schijflek wordt niet geclaimd.
- **R10, R11 en R12 toegevoegd**, met hun verwachtingen. R10 sluit uit dat de proef ongemerkt geheimen uit het inrichtproces gebruikt. R11 legt vast wat het verwijderen van de sleutels tijdens gebruik wel en niet doet. R12 toont dat goedkeuren en rollen ontsluiten gescheiden functies zijn.

## Wat deze proef niet kan aantonen

- **Eén proces.** Na het starten staan beide rolgeheimen in het geheugen van het ene proces met broker en rollen. Wie dat draaiende proces overneemt, heeft ze nog steeds. Deze proef gaat over de bestanden in rust; stap 2 scheidt de processen.
- **Het inrichtmoment.** Tijdens de inrichting heeft één proces beide geheimen en alle contexten, omdat de packs dan geschreven worden. Dat moment splitsen hoort bij stap 2.
- **Wie de sleutels heeft.** In de proef bedient één operator beide sleutels; in de praktijk zijn dat twee mensen. In de hardware-arm keurt sleutel A ook de taak goed (met een andere credential). In een echte opstelling hoort de goedkeurder een eigen sleutel te hebben.
- **Verlies van een sleutel.** Met 2-van-2 maakt het verlies van de enige sleutel van een rol alle packs onleesbaar. De reservesleutel wordt alleen in software getest (R7); een hardwarereserve en een herstelprocedure zijn een vervolgstap.
- **Geheugen en wisselbestand** zijn niet onderzocht.
- **Sleutel uittrekken vergrendelt niet.** Een gestarte rol blijft werken tot het proces stopt of een rol `freeze` geeft (R11). Een tijdslimiet of detectie van het verwijderen is niet gebouwd.
- **Aanraking.** De aanraking geldt alleen bij het starten van een rol, niet per vrijgave. Per vrijgave beslist de goedkeuring met de sleutel van de goedkeurder (E34).

## Uitvoering en vastlegging

- **Software:** `python -B -m experiments.product_key.role_keys --software --out <map buiten de checkout>`
- **Hardware:** dezelfde module zonder `--software`, op Windows met sleutels A en B, gestart met `Start-Rolsleutels.cmd`. Die run doet de gebruiker met Codex.
- **Uitvoer:** `stdout.json` met per situatie de tellingen, `expectations`, `deviations`, commit en `git_dirty`, en een manifest. De waarheid van de operator (de geheimen, voor R3 en R9) blijft buiten elke kopie die de waarnemer ziet. In het rapport staan alleen hashes.
