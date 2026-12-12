# Ontsluiten per eenheid: voor een taak gaat alleen het ene pack open

Vastgelegd op 11 december 2026, vóór de code. Wat hieronder staat, verandert na de eerste meetrun niet meer. Afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Aanleiding

In E44 opent de app de opslag met één context (`C_st`) en leest ze alle 96 packs. Daarna neemt de broker ze in. Een agent krijgt alleen het goedgekeurde veld, maar de geopende app kan alles lezen. Dat was een vooraf vastgelegde grens ("terwijl de app draait staat `C_st` in het geheugen van het proces dat de opslag leest").

Voorstel (Codex, 11 december): de geopende app hoeft voor een taak alleen de status van factuur 427 te ontsluiten, en de andere 95 waarden blijven dicht.

## Ontwerp

1. **Een eigen context per eenheid.** Er is geen gemeenschappelijke opslagcontext meer voor de factuurpacks. Elk pack (factuur, veld) krijgt een eigen context van 28 bytes. Die is gesplitst over de twee rollen van E15, E34 en E42:
   - `C_u = HKDF(prf(s_A, u) ⊕ prf(s_B, u), info = u)`, de eerste 28 bytes;
   - `s_A` en `s_B` zijn de geheimen van rol A en rol B; `u` is de eenheidsnaam (`R001/0427` is de status van 427);
   - dit is dezelfde afleiding als de eenheidssleutel waarmee de broker van E34 nu al vrijgeeft.

   De packs worden geschreven met de gepatchte `Vsec.MediaChunkPack`: context via de standaardinvoer, verzegeld manifest, onherkenbare mapnamen.
2. **Vrijgave zoals in E34.** Een goedkeuring met een YubiKey voor taak, factuur, veld en ontvanger. Beide rollen controleren haar en geven alleen dan hun aandeel `prf(s_X, u)` vrij voor die ene eenheid, verpakt voor de goedgekeurde ontvanger. De broker levert daarbij de bestanden van dat ene pack, versleuteld zoals ze op de stick staan.
3. **Alleen de ontvanger ontsluit.** De ontvanger zet uit de twee aandelen `C_u` samen en leest daarmee dat ene pack, met de gepatchte reader.
   - Wat lees- en vrijgavecode betreft, heeft de app (de kant die de stick heeft en de packs aanlevert) nooit een context of een rolgeheim.
   - De broker en de rollen draaien in deze proef nog in één proces, zoals in E34 en E42. Dat proces heeft beide rolgeheimen; dat is de 2-van-2-grens.

## Proef

In software, met dezelfde broker, rollen en goedkeuringscode als E34 met de reparaties van E42, en een softwaregoedkeurder.

- **Gegevens:** de synthetische gegevens van E38 tot en met E44 (32 facturen, 96 packs).
- **Uitvoer:** buiten de checkout.
- **Hardware-arm:** een run met een echte YubiKey voor de goedkeuring kan daarna volgen met dezelfde code, zoals bij E34.

| # | Situatie | Gemeten |
|---|---|---|
| U1 | Goedkeuring Grok, factuur 427, status, ontvanger A; één opvraging | aandelen, ontvangen packbestanden, of A het pack opent, de waarde tegen de waarheid |
| U2 | De context die A daaruit samenstelt, op alle 96 packs | aantal packs dat opent |
| U3 | Elk afzonderlijk aandeel, ook na HKDF zoals voor een context, op alle 96 packs | aantal packs dat opent |
| U4 | Opvragingen van amount 427, iban 427, status 428, en status naar een nieuw geregistreerde ontvanger B | aandelen, ciphertext- en packbytes |
| U5 | Een kopie van alle packs zonder rolgeheimen; ook de vaste labwaarde als kandidaat | gevonden kandidaten, geopende packs |
| U6 | Eén rolgeheim, voor elke eenheid zijn eigen aandeel; daarnaast beide (controle) | geopende packs |
| U7 | Alles wat de ontvangers en de app ontvingen of verstuurden, en het auditlog: doorzocht op alle 96 contexten (ruw, hex in beide schrijfwijzen, base64) | treffers |

## Verwachtingen vooraf

- **U1:** de goedkeuring wordt aanvaard; 2 aandelen; A opent het pack en leest de juiste status.
- **U2:** precies 1 van de 96 packs opent, dat van de status van 427.
- **U3:** 0 van 96, voor elk aandeel.
- **U4:** elk 0 aandelen, 0 bytes ciphertext en geen packbestanden.
- **U5:** geen kandidaat opent iets, 0 van 96.
- **U6:** met één rolgeheim 0 van 96; met beide 96 van 96 (de grens van 2-van-2, als controle).
- **U7:** 0 treffers. De ontvanger stelt de context alleen in het geheugen samen.

## Wat deze proef niet kan aantonen

- **Eén proces voor broker en rollen:** de rollen draaien in hetzelfde proces als de broker. Wie dat proces overneemt, heeft beide rolgeheimen en opent alles. Losse machines per rol zijn een vervolgstap (ROADMAP, serverversie met YubiHSM 2).
- **Rolgeheimen in rust:** de rolgeheimen komen in deze proef uit de inrichtstap, in het geheugen. Ze verpakken onder een YubiKey of HSM, zoals `K_rt` en `C_st` in E44, is niet gemeten.
- **Bestandsgrootte:** het aantal packs en hun grootte blijven zichtbaar.
- **Geheugen:** procesgeheugen en wisselbestand zijn niet onderzocht.
- **Eén taak:** de proef meet één taak (één eenheid). Meer eenheden per taak volgen hetzelfde pad, eenheid voor eenheid, binnen het budget van de rollen.

## Uitvoering en vastlegging

- `python -B -m experiments.product_key.unit_release --out <map buiten de checkout>`
- Uitvoer `stdout.json` met per situatie de tellingen, `expectations`, `deviations`, commit en `git_dirty`, en een manifest.
