# Koppeling van een goedkeuring aan de vrijgave (vooraf vastgelegd)

Vastgelegd op 7 december 2026, vóór er code voor deze proef bestaat. Wat hieronder staat, verandert na de eerste run niet meer; afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Vraag

Een beheerder keurt op een eigen apparaat met een FIDO2-sleutel één afgebakende taak goed: deze agent mag tot dit tijdstip deze velden van deze factuur lezen, en alleen naar deze ontvanger. Komt de vrijgave daarna uitsluitend overeen met wat is goedgekeurd? En levert elke wijziging na de goedkeuring nul sleutelaandelen en nul gelezen ciphertextbytes op?

## Opzet

- **Broker en rollen:** de broker van de directe opvraagproef, ongewijzigd (`experiments/k9_vault/vsec_direct/`). Zijn vaste rechten blijven het plafond: GPT status, Claude amount, Grok status en amount. Een vrijgave vraagt voortaan beide: het veld valt binnen het plafond, en er is een geldige goedkeuring voor deze agent en dit veld.
- **Goedkeuringsrecord:** `type`, een door de broker uitgegeven willekeurig `approval_id`, factuur, de publieke sleutel van de agent met een leesbaar label, de SHA-256 van de geregistreerde ontvangersleutel, de velden, `not_after` en het doel.
- **Challenge:** de WebAuthn-challenge is de SHA-256 van de canonieke JSON van het record. De tekst voor de beheerder wordt uit hetzelfde record opgebouwd en toont elk gebonden veld.
- **Authenticator:** een software-authenticator die WebAuthn-assertions maakt zoals een FIDO2-sleutel: ES256, authenticatorData met UP- en UV-vlag en een teller, en clientDataJSON met type, challenge en origin. Er is één geregistreerde credential, van de beheerder, met attestatie "none".
- **Controle:** de relying-party-controle gebeurt met Yubico's `python-fido2` 2.2.1 (`Fido2Server.authenticate_complete`), met verplichte gebruikersverificatie. Daarnaast controleren wij dat de teller stijgt, dat elk `approval_id` één keer wordt ingenomen, dat de vervaltijd niet verstreken is en dat de goedkeuring niet is ingetrokken.
- **Wie controleert:** de broker neemt een goedkeuring in, en elke rol (A en B) controleert die opnieuw, met een eigen kopie van de geregistreerde credential, vóór hij zijn aandeel voorbereidt. Een fout in de inname is daardoor niet genoeg voor een vrijgave.
- **Agent:** vraagt velden op via het bestaande ondertekende verzoek; dat formaat verandert niet. De goedkeuring is gekoppeld aan de publieke sleutel van de agent.

## Scenario's en wat er geteld wordt

Per scenario: of de goedkeuring is ingenomen, en per veldverzoek de uitkomst, het aantal aandelen en de gelezen ciphertextbytes uit het auditlog van de broker.

| # | Scenario | Verwachting |
|---|---|---|
| B1 | Goedkeuring voor Grok, veld status, 10 minuten. Grok vraagt status drie keer, daarna amount en iban. Claude vraagt amount en GPT status, zonder eigen goedkeuring. | Drie vrijgaven van status (elk 2 aandelen, 35 bytes) met één aanraking van de sleutel. Alle andere verzoeken: 0 aandelen, 0 bytes. |
| B2 | Na het ondertekenen wordt in het record het veld gewijzigd (status → iban, en status → status en amount). Daarnaast wordt een eerder ingenomen goedkeuring in de opslag van de broker gewijzigd. | Inname geweigerd; bij de gewijzigde opslag weigeren de rollen. 0 aandelen, 0 bytes. |
| B3 | Na het ondertekenen wordt de ontvanger gewijzigd. Daarnaast wordt na een geldige inname de geregistreerde ontvangersleutel van Grok vervangen. | Inname geweigerd, of de rollen weigeren. 0 aandelen, 0 bytes. |
| B4 | Een andere agent gebruikt de goedkeuring: Claude vraagt amount terwijl de goedkeuring voor Grok en amount geldt; en het record van Grok wordt met de sleutel van Claude ingediend. | 0 aandelen, 0 bytes; inname geweigerd. |
| B5 | Intrekking na één vrijgave. | Het volgende verzoek: 0 aandelen, 0 bytes. |
| B6 | Verlopen goedkeuring (klok na `not_after`). | 0 aandelen, 0 bytes. |
| B7 | Herhaling: dezelfde goedkeuring en assertion opnieuw ingediend; en een assertion van goedkeuring X bij goedkeuring Y. | Beide inname geweigerd. |
| B8 | Eigenschappen van de authenticator: zonder UV-vlag, zonder UP-vlag, een niet-stijgende teller (gekloonde sleutel), een andere origin, een ander RP-ID, een niet-geregistreerde authenticator, en een geknoeide handtekening. | Elk inname geweigerd. |
| B9 | Gelaagde verdediging: (a) de broker neemt elke goedkeuring in zonder controle; (b) daarbovenop slaat één rol zijn controle over. Ingediend wordt een goedkeuring waarvan het veld na ondertekening is gewijzigd. | (a) 0 aandelen; (b) hoogstens 1 aandeel, het veld wordt niet leesbaar, 0 bytes. |
| B10 | Wat de beheerder ziet: de getoonde tekst bevat label en vingerafdruk van de agent, factuur, velden, vingerafdruk van de ontvanger, vervaltijd en doel; elke wijziging van een gebonden veld verandert zowel de tekst als de challenge. | Alle gebonden waarden zichtbaar; elke wijziging verandert beide. |

## Wat deze proef niet kan aantonen

- **Geen YubiKey.** Dit is een software-authenticator. Dezelfde controle moet later met een echte sleutel via `python-fido2` op een eigen computer gedraaid worden; dat is een aparte run.
- **Geen scherm op de sleutel.** Een FIDO2-sleutel tekent de challenge maar toont niet wat er wordt goedgekeurd. Dat de beheerder ziet wat gebonden wordt, hangt af van de goedkeuringsapp. B10 toetst alleen dat de getoonde tekst uit hetzelfde record komt als de challenge.
- **Eén proces.** Goedkeuringsapp, broker en beide rollen draaien in één proces; er is geen tweede apparaat of netwerk tussen beheerder en broker.
- **Intrekking** gebeurt door de operator en is zelf niet met een sleutel bevestigd.
- Attestatie van het type authenticator, PIN-beleid, beschikbaarheid en snelheid worden niet getest.
- Alles betreft één synthetische factuur met drie velden.

## Uitvoering en vastlegging

- `python -B -m experiments.approval_binding.run --out <map>`, met `fido2==2.2.1` en `cryptography==50.0.1`.
- Uitvoer `stdout.json` met alle rijen, de verwachtingen en of ze uitkwamen, het auditlog van de broker en een manifest. De run start vanuit een schone werkmap; commit en `git_dirty` staan in de uitvoer.
