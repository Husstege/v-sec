# Overdracht aan Claude: deel A op de gepatchte DataLense-stick

Gebruik de bestaande fysieke vrijgave en de bijbehorende vóór- en na-kopieën. Voer geen tweede vrijgave uit en richt J: niet opnieuw in.

## Herkomst

De bronstand voor deze meting is `7f70b7d1e9fe0433384b36665e2d2bc48ddf1c70`. Het tussenpakket heeft SHA-256 `0dc949cc351eaeb67366c8d5d70e76765734d86e30a81edf71ed60bf58c41717`. Verifieer de zip en daarna de interne SHA256SUMS.txt. Het pakket bevat de bestaande release.json, het brokerauditlog, de twee listings en hashes van de kopieën. De vier bestandskopieën zelf staan op de Windows-meetmachine onder T:\partA-patched\copies. De zip bevat geen waarnemingen of eindscore.

## Opdracht voor de bewijscontrole

1. Controleer het bestaande vrijgavebewijs tegen de brokergegevens en de oorspronkelijke E44-waarheid. Er moet precies één geslaagde vrijgave zijn voor Grok, status van factuur 427, ontvanger A, twee aandelen en de juiste waarde.
2. Leg voor de zes nog openstaande waarnemingen de herkomst van de resultaten vast. Vereist zijn before-PACKS, before-DRIVE, before-STICK, after-PACKS, after-DRIVE en after-STICK. Elke rij hoort bij een eigen aanroep. Controleer de kopie-identiteit tegen de listings, de geregistreerde invoer per arm en de aanwezigheid van de runtime volgens het protocol. Een rij overnemen, extrapoleren of afleiden uit gelijk gebleven bestanden is geen meting.
3. Documenteer de werkelijk gebruikte afscherming en de commit van de waarnemer. De operatorwaarheid, brokergegevens en sleutel horen buiten de waarnemersomgeving. Neem geen ruwe hardwarecontext op in de overdracht.
4. Wanneer de zes werkelijk gemeten rijen als observations.json beschikbaar zijn, laat de operator de geregistreerde scorer uitvoeren met die observaties, de bestaande release.json, de oorspronkelijke E44-waarheid en de listings. Bewaar observations.json en score.json ongewijzigd met hun SHA-256, de exitcode en de scorercommit. Rapporteer per rij de uitkomst en alle afwijkingen.
5. Registreer PASS uitsluitend als de scorer slaagt op het volledige bewijs. Zonder de bijbehorende meetuitvoer blijft de rij open. Deze overdracht is geen zelfstandige meetrun.

