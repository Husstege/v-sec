# E53 · Openbare herhaalproef voor eenmalige veldvrijgave

Versie 1.1 voor nieuwe herhalingen, 12 december 2026. De bronverwijzing is bijgewerkt. Uitvoering en acceptatiecriteria zijn gelijk aan versie 1. De eerdere runs gingen vooraf aan de openbare vastlegging. Bronbasis Husstege/v-sec op 616e0e8166771b1dad39db523e8b6ab396cd806e. Deze zelfstandige proef is afgeleid van E51. De archieven en eisen van E51 blijven ongewijzigd.

## Onderzoeksvraag

Kan een Windows-gebruiker met uitsluitend dit bronpakket, Python 3.12 x64, de .NET 8 SDK en openbaar verkrijgbare bibliotheken de lezer en schrijver bouwen en de taak van E51 meten? De proef gebruikt uitsluitend 32 fictieve facturen met drie velden. Grok is een lokale testclient. Er is geen USB-opslagstick, privérepository, echte gegevensbron of modelaccount nodig.

## Twee gescheiden uitvoeringen

1. De softwarevoorproef gebruikt tijdelijke gesimuleerde authenticators. Ze vraagt geen fysieke handeling en telt nooit als hardwaremeting. Bouw in een nieuwe map, herhaal met een tweede uitgepakt pakket en vergelijk de functionele rijen. Controleer ook een gewijzigde bron, een gewijzigde build en een gewijzigde meetrij op kopieën. Bewaar fouten afzonderlijk.
2. De hardwareproef vereist een expliciete start, twee externe sleutels met FIDO2 PRF, PIN en aanraking in Windows. De gebruiker onderscheidt A en B fysiek. Alleen A dient via een aparte registratie als goedkeurder. Geen automatische terugval op software. De gebruiker vergelijkt agent, factuur, veld en volledige ontvangersleutel op het lokale scherm. Bij twijfel of annuleren stopt de meting.

## Criteria

- Alle invoerbronnen uit de distributie en de lokale builds zijn aan hun SHA-256 gebonden. De eerste build legt de lokale uitvoer vast. De hardwareproef vereist de ongewijzigde build van een geslaagde softwarevoorproef. Andere machines mogen andere buildhashes hebben. Beide uitvoeringen leggen hun bron- en buildhashes vast.
- De schrijver controleert de 96 packs met de eigen context. Inrichtprocessen en schrijver stoppen.
- Eén goedkeuring voor één taak. Alleen de lokale client Grok mag de status van factuur 427 aan de vooraf geregistreerde ontvanger A laten vrijgeven. De fysieke rolprocessen krijgen elk hun eigen sleutelvraag. De goedkeuring wordt niet als extra vrijgave geteld.
- Exact negen aanvragen in deze volgorde en met deze aantallen uitgeleverde aandelen. before 0, first 2, after 0, repeat 0, new-nonce 0, amount 0, iban 0, 428 0, destination 0. De acht weigeringen leveren samen nul aandelen. Na de taak volgt geen tweede uitlevering, ook met de eerdere goedkeuring en een nieuw verzoeknummer.
- De ontvanger bevestigt de juiste inhoud. Precies één van 96 verwijzingen en één van 96 pakketten openen voor hetzelfde doel. De lokale waarnemer controleert procesafsluiting en de volgorde met de controles van de E51-verificateur. Beide rollen zijn gestopt vóór het doorsturen aan de ontvanger.
- De afzonderlijke verificatie moet slagen inclusief handtekeningen, ontvangstbewijs, veldbereik, bewaakte processen, protocol en bronbestanden. Bij een afwijking of ontbrekend bewijs geen PASS. Rapporteer per arm en run-ID, met softwareversies, hashmanifest en meetzip. Geef geen PIN, PRF-uitvoer, persoonlijke paden, rolgeheimen of onversleutelde facturen mee in het deelpakket.

## Interpretatie

Bewijs van één lokale uitvoering op één computer, onder één account, met synthetische gegevens. Geen onafhankelijke externe replicatie, attestatie van de fabrikant, bewijs van geheugenwissing of bescherming tegen een beheerder op de actieve machine. De herhaalverzoeken kunnen al op de binding stranden. Deze proef isoleert de werking van het verbruiksregister niet. Bronhashes alleen bewijzen de herkomst niet. Gebruik een vertrouwde distributiehash. Een los meetpakket is geen bewijs dat een bepaald fysiek apparaat aanwezig was. E53 is pas een geregistreerde meting na opname van de proef en resultaten in het onderzoeksregister.
