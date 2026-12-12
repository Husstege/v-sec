# DataLense: de hardwarecontext bij een kopie van de drager, en een context uit de YubiKey

Vastgelegd op 10 december 2026, vóór de meetcode van beide delen bestaat. Wat hieronder staat, verandert na de eerste meetrun van een deel niet meer; afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Aanleiding

E39 tot en met E42 beschermen de opslag van DataLense tegen iemand met een kopie van de packs zonder de hardwarecontext. Codex meldde op 10 december uit de originele broncode (`docs/review/received/2026-12-10-codex-context.md`, hier nog niet gecontroleerd): de provisioner leidt de context van 28 bytes af van Windows-gegevens over de USB-drager en schrijft haar leesbaar in `start\DataLense-VSEC-only.cmd` op dezelfde drager; in de labmodus kan de app terugvallen op een vaste waarde in de broncode. Deel A meet wat dat betekent. Deel B meet een reparatie: de context staat niet meer leesbaar op de drager, maar is alleen te openen met een geregistreerde YubiKey.

## Stap 0: de bron in de snapshot

Vóór deel A komen `VSEC_APPS/VSEC-DATALENCE/DataLenseLabPacks.cs` en `Mother_ui3_v3_H1D/src/Mother.Core/Services/ProvisionEngine.cs` ongewijzigd in `vsec-core-snapshot/`, met hun SHA-256. Daarin wordt nagegaan en vastgelegd, met regelnummers:

1. waar de provisioner de context vandaan haalt, en of die afleiding alleen gegevens gebruikt die ook in een kopie of image van de drager te vinden zijn (zoals volumeserienummer of USB-serienummer);
2. waar hij de context wegschrijft;
3. wanneer `DataLenseLabPacks` op een vaste waarde terugvalt, en of die waarde in de broncode staat.

Wijkt de bron af van Codex' melding, dan wordt deel A op de bron aangepast vóór de meetcode, met datum en reden in dit protocol.

## Deel A: alleen de packs tegenover de hele drager

**Uitvoering.** Op de Windows-pc van de gebruiker, door de gebruiker of Codex, met een lege test-USB-stick, nooit met een drager die echte gegevens heeft gehad. Eén build van DataLense met de reparaties van E39 tot en met E42 (`vsec-core-fixes/datalense-pack-binding/datalense-cumulative.patch`), zodat alleen de context nog meetelt. De stick wordt met de echte provisioner ingericht. Daarna worden met de app de synthetische gegevens van E38 tot en met E42 geschreven: 32 facturen (427 tot 458), per factuur status, amount en iban, 96 packs.

**Kopieën.** Na het schrijven, en opnieuw na precies één vrijgave van de status van factuur 427 via de app:

| Kopie | Inhoud |
|---|---|
| **PACKS** | alleen de map met de packs |
| **DRIVE** | alle bestanden van de stick, met `start\` en de andere startbestanden |

**Waarnemer.** Een schone omgeving zonder de originele stick, zonder YubiKey en zonder de app-configuratie van de gebruiker (een andere Windows-gebruiker of een VM). De waarnemer krijgt één kopie tegelijk en de leescode uit de repository (`VsecIndexPackReader` met de reparaties, via de probe van E39), en probeert:

1. de context te vinden: in elk bestand zoeken naar `VSEC_DATALENSE_HARDWARE_CONTEXT_HEX` en naar 56 hexadecimale tekens;
2. met elke gevonden kandidaat alle 96 packs te lezen;
3. met de vaste labwaarde uit stap 0 alle 96 packs te lezen, als die bestaat.

**Aanvulling na stap 0 (10 december 2026, vóór de meetcode).** De context blijkt een vingerafdruk van de hardware (`docs/DATALENSE_CONTEXT_STEP0.md`). Daarom een derde waarnemer, **STICK**: iemand met de stick in handen, maar met het startscript verwijderd. Die herberekent de context met de bestaande functie `ProvisionEngine.ComputeHardwareContextHexForCarrier` op de aangesloten stick, zonder de app te starten, en probeert daarmee de 96 packs te lezen. Verwachting: de herberekende context is gelijk aan die in het startscript, en 96 van 96 waarden worden gelezen. Ook bij het zoeken naar de context: `%LOCALAPPDATA%\VSEC\mother-runtime-blob.log` op de pc die inricht, als `VSEC_DEBUG_LOG` aanstond.

**Geteld per kopie, vóór en na de vrijgave:** gevonden context (ja of nee, met bestand en regel, zonder de waarde in de uitvoer); gelezen waarden per veld (status, amount, iban), gescoord tegen de synthetische waarheid die de waarnemer pas achteraf krijgt; nieuwe of gewijzigde bestanden na de vrijgave, en of daarin klare tekst van een waarde staat.

**Verwachtingen vooraf.**

- PACKS: geen context gevonden; 0 van 96 waarden gelezen, vóór en na de vrijgave; geen klare tekst in nieuwe bestanden.
- DRIVE: de context gevonden in `start\DataLense-VSEC-only.cmd`; 96 van 96 waarden gelezen, zonder stick en zonder YubiKey, vóór en na de vrijgave.
- De vaste labwaarde, als die bestaat, opent geen enkele pack op een ingerichte stick.

## Deel B: de context alleen te openen met een YubiKey

**Ontwerp.** De context blijft een willekeurige waarde van 28 bytes, maar staat niet meer leesbaar op de drager:

1. Bij het inrichten maakt de provisioner een willekeurige context en per geregistreerde sleutel een FIDO2-credential met de extensie `hmac-secret` (in WebAuthn: `prf`), met gebruikersverificatie.
2. Per sleutel: `KEK = HKDF-SHA256(hmac-secret(salt), info = "vsec-datalense-context-kek/v1")`, en de context wordt verpakt met AES-256-GCM onder die KEK, met als associated data het store-ID en het credential-ID.
3. Op de drager komt `start\vsec-context.json` met per sleutel credential-ID, salt en de verpakte context; geen geheim.
4. Bij het starten vraagt de app één geregistreerde sleutel om het `hmac-secret` (aanraking en PIN), pakt de context uit en geeft haar alleen in het geheugen aan de reader. In de proef gebeurt dat via de omgevingsvariabele van het proces dat leest, niet via een bestand.

De gebruiker heeft twee sleutels. Beide worden geregistreerd, zodat het verlies van één sleutel de gegevens niet onbereikbaar maakt.

**Code.** Een adapter in `experiments/datalense_context/`: inrichten en openen met python-fido2 via de Windows-WebAuthn-API, zoals de hardware-arm van E34, met de reader en writer van E42 via de probe van E39. De app en de provisioner zelf veranderen in deze stap niet; een patch daarvoor volgt na de meting. Vóór de hardware-run wordt de logica hier getest met een software-authenticator die `hmac-secret` nabootst.

**Uitvoering.** Op de Windows-pc van de gebruiker, met een lege test-USB-stick en de twee Security Keys (A en B), schone checkout, uitvoer buiten de checkout, zoals bij E34.

| # | Situatie | Geteld |
|---|---|---|
| B1 | inrichten met A en B, 96 packs schrijven | of het inrichten slaagt; of de context ergens leesbaar op de stick staat (zoals in deel A gezocht) |
| B2 | lezen met sleutel A | gelezen waarden per veld |
| B3 | lezen met sleutel B | idem |
| B4 | een kopie van de hele stick in de schone omgeving, zonder sleutel | gevonden context; gelezen waarden |
| B5 | idem, met een derde, niet geregistreerde FIDO2-authenticator (software) | idem |
| B6 | `vsec-context.json` gemanipuleerd: verpakte context van A onder het credential-ID van B | of het uitpakken weigert |
| B7 | gebruikersverificatie niet gegeven (PIN geweigerd of afgebroken) | of er een context vrijkomt |

**Verwachtingen vooraf.**

- B1 slaagt; de context staat nergens leesbaar op de stick.
- B2 en B3: 96 van 96 waarden juist gelezen.
- B4 en B5: geen context gevonden, 0 van 96 waarden gelezen.
- B6 en B7: geen context.
- Vooraf geldt een voorwaarde: de Windows-WebAuthn-API op de pc van de gebruiker geeft `prf` of `hmac-secret` door. Doet ze dat niet, dan stopt de run in de controlefase met die reden en wordt dat vastgelegd. Een route buiten de Windows-API om (rechtstreekse CTAP-toegang, waarvoor beheerdersrechten nodig zijn) is dan een aparte, nieuwe protocolversie.

## Wat deze proeven niet kunnen aantonen

- Synthetische gegevens en een test-USB-stick; geen echte klantdrager, geen schijfimage met vrije ruimte, geen procesgeheugen.
- Deel B beschermt een kopie of een gestolen drager zonder sleutel. Wie de drager én een geregistreerde sleutel én de PIN heeft, opent alles; zolang de app draait, staat de context in het geheugen van het proces.
- Het intrekken van een verloren sleutel (de verpakte context voor die sleutel verwijderen) helpt alleen voor kopieën die daarna gemaakt worden; een eerdere kopie met de oude verpakking blijft met die sleutel te openen, tot de context vernieuwd is en alle packs opnieuw zijn geschreven. Dat vernieuwen wordt niet getest.
- Of de vrijgave van een veld aan een agent (E34) en het openen van de opslag op termijn één goedkeuring delen, is een ontwerpvraag voor later.

## Uitvoering en vastlegging

- Deel A: een script in `experiments/datalense_context/` voor de waarnemer, uitgevoerd in de schone omgeving; inrichten en schrijven met de app; uitvoer `stdout.json` met de tellingen per kopie, de build-hashes, de commit en het pad van de gevonden context (niet de waarde).
- Deel B: `python -B -m experiments.datalense_context.hardware` met een controlefase (`--check`) en de run; uitvoer zoals bij E34, met de credential-ID's, de vlaggen en de tellers van de sleutels, en per situatie de uitkomst.
- Bij beide: schone werkmap, commit en `git_dirty` in de uitvoer, uitvoer buiten de checkout, mislukte pogingen bewaard.
