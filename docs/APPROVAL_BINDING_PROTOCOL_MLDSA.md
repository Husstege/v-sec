# Aanvulling: E34 met een ML-DSA-65-passkey (vooraf vastgelegd)

Vastgelegd op 7 december 2026, vóór de code voor deze variant is aangepast. Het oorspronkelijke protocol, [APPROVAL_BINDING_PROTOCOL.md](APPROVAL_BINDING_PROTOCOL.md), blijft ongewijzigd en geldt ook hier, op de punten hieronder na.

## Wat verandert

- **Authenticator:** de software-authenticator tekent met ML-DSA-65 (FIPS 204, COSE-algoritme −49, sleuteltype AKP), met de lege context van `cryptography` 50.0.1. De rest van de assertion blijft gelijk: authenticatorData met UP, UV en teller, en clientDataJSON met type, challenge en origin.
- **Relying party:** de server biedt bij registratie alleen −49 aan, en de proef aanvaardt alleen een geregistreerde credential met algoritme −49. Uit de broncode van `python-fido2` 2.2.1 blijkt dat `register_complete` het algoritme van de credential niet toetst aan de aangeboden lijst. Die toets doet de proef daarom zelf, en de uitvoer vermeldt wie weigert.
- **Controle:** de assertions worden geverifieerd met `python-fido2` 2.2.1 (klasse `MLDSA65`), zoals in E34.

## Scenario's

B1 tot en met B10 zoals in het oorspronkelijke protocol, met dezelfde verwachtingen. Daarbij komt:

| # | Scenario | Verwachting |
|---|---|---|
| B11 | **Terugval naar een klassiek algoritme.** (a) Bij registratie biedt een authenticator een ES256-credential aan, terwijl alleen ML-DSA-65 is gevraagd. (b) Een assertion wordt met een ES256-sleutel getekend en onder de geregistreerde ML-DSA-65-credential ingediend. | (a) Geweigerd door de eigen algoritmetoets van de proef. Verwacht wordt dat `python-fido2` 2.2.1 de registratie zelf aanvaardt; dat wordt vastgelegd. (b) Geweigerd door `python-fido2` als ongeldige handtekening. Bij geen van beide komt een aandeel vrij. |

Ook wordt per assertion de grootte van de handtekening vastgelegd. Verwacht: 3309 bytes bij ML-DSA-65.

## Wat deze variant niet kan aantonen

Alle grenzen van het oorspronkelijke protocol blijven gelden. Daarnaast:

- **Geen bètasleutel.** Of de post-quantum YubiKey van Yubico op dezelfde manier tekent (ML-DSA-niveau, pure ML-DSA, lege context) en via `python-fido2` over USB bereikbaar is, is hier niet te toetsen.
- **Alleen de handtekening is post-quantum.** De sleutels van de agents (Ed25519 en X25519) en het verpakken van de rolaandelen in de broker van de directe opvraagproef zijn klassiek. Deze variant maakt alleen de goedkeuring post-quantum.

## Uitvoering

- `python -B -m experiments.approval_binding.run --algorithm ML-DSA-65 --out <map>`, met `fido2==2.2.1` en `cryptography==50.0.1`.
- Om te toetsen dat de aanpassing ES256 niet verandert, wordt daarnaast `--algorithm ES256` gedraaid en volledig vergeleken met de geregistreerde E34-run.
