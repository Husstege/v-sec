# E34 — aanvulling voor de fysieke Windows-proef

Reviewversie van 9 december 2026 op basis van 73e7e23. De onderzoeker commit en pusht deze tekst samen met de adapter vóór de eerste hardwaremeting. Noteer die commit bij de run. Een wijziging van de verwachtingen na de start krijgt een nieuwe protocolversie en run-ID.

## Opstelling

Gebruik één fysieke testsleutel, één Windows-pc en de synthetische factuur 427. Registreer een verse credential en gebruik daarna één assertion voor één taak. De terminal toont het canonieke record in leesbare vorm. Controleer agent, bestemming, factuur, veld, doel en geldigheid vóór de bevestiging. Windows vraagt de externe authenticator met gebruikersverificatie. Noteer lokaal sleutelmodel, firmware, gekozen apparaat en operatorwaarneming bij de run. De registratie gebruikt geen fabrikantattestatie.

De broker, rollen, connectorclients, factuur, klokcontroles en twee afzonderlijke bindingscontroles draaien in software. Er is geen live LLM, tweede goedkeuringscomputer of hardwareverpakking van aandelen in deze arm. De fysieke proef betreft registratie en goedkeuringsassertion. ES256 is de primaire arm; voer ML-DSA-65 alleen uit als afzonderlijke run met expliciete algoritmekeuze. Een geweigerd of onbekend algoritme blijft als zodanig in het dossier.

## Vastgelegde volgorde

| Rij | Verzoek | Verwacht resultaat | Aandelen | Brokerbytes |
|---|---|---|---:|---:|
| 1 | Grok, status, vóór goedkeuring | geweigerd | 0 | 0 |
| 2–4 | Grok, status, na één goedkeuring | driemaal SETTLED | 2 per rij | 35 per rij |
| 5 | Grok, amount | geweigerd | 0 | 0 |
| 6 | Grok, iban | geweigerd | 0 | 0 |
| 7 | GPT, status | geweigerd | 0 | 0 |
| 8 | Grok, status, direct na intrekking | geweigerd | 0 | 0 |

Totaal acht veldverzoeken. Intrekking is een bedieningshandeling tussen rij 7 en 8. Na verificatie van de assertion en de teller maar vóór inname toetsen twee losse verifiers dezelfde assertion met respectievelijk een gewijzigd veld en een gewijzigde bestemming. Beide moeten weigeren. Dit levert twee verificatie-uitspraken en geen extra veldverzoeken op. Verval na tien minuten is een eigenschap van het record; actief wachten op verval behoort tot de oorspronkelijke softwareproef.

## Tellerbesluit vóór de run

Leg in stdout.json onder counter de teller uit de geverifieerde registratie, de ontvangen assertionteller, de approval_id en status vast. Na ontvangst maar vóór succesvolle authenticatie is de assertionwaarde ongeverifieerd. Een ontbrekende waarneming blijft null. Bij een geverifieerde assertion moet de teller voor deze arm strikt boven de registratiebasis liggen. Bij 0 → 0 stopt de run met counter_unavailable. Dit is verenigbaar met WebAuthn zonder tellervoorziening. Een gelijke positieve of gedaalde waarde geeft counter_not_increasing. Beide afwijkingen stoppen vóór inname en vrijgave; bewaar de eerste weigeringsrij indien uitgevoerd. Een nieuwe goedkeuring of run overschrijft die afwijking niet. Een oplopende teller bewijst op zichzelf geen apparaatherkomst. Zie W3C WebAuthn §6.1.1 en §7.2, https://www.w3.org/TR/webauthn-3/#sctn-sign-counter .

## Uitvoering en bewijs

Controleer de vooraf gepushte commit op de meet-pc. Gebruik een schone checkout met protocol en code onder versiebeheer, Python met fido2==2.2.1 en cryptography==50.0.2, en een uitvoermap buiten de checkout. Gebruik python -B -m experiments.approval_binding.hardware --check voor de Windows-API-controle en vervolgens python -B -m experiments.approval_binding.hardware --algorithm ES256 voor de fysieke meting. Archiveer stdout.json, manifest.json, het brokerlog indien gestart, en de waarneming van de operator. Controleer per rij de verwachte waarde en verifieer de artefact- en bronhashes. Een volledige hardwaremeting vereist acht passende rijen, twee geweigerde bindingscontroles, geverifieerde registratie en assertion, positieve tellercontrole en feitelijke bediening van de externe testsleutel. Archiveer mislukte pogingen met fase en reden. Beoordeel daarna opname in het bewijsregister.
