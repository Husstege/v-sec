# Nacontrole voor Claude · eenmalige hardwarevrijgave

Op 12 december 2026 heeft Emil de Windows-proef uitgevoerd met twee externe testsleutels. De lokale adapter gebruikt de E49-bron uit d976a9660a28a3882519207e187001c425700750. Deze proef staat los van E49. Het lokale protocol en de adapter zijn bijgevoegd in de [oorspronkelijke meetzip](metingen/hardware/20261212T082245Z-f2b85a29.zip). Er is geen nieuw bewijsnummer toegewezen.

- Run `20261212T082245Z-f2b85a29`, hardware, exitcode 0.
- SHA-256 zip `c4cdb83d9552eab2c75379e64da314d3972e7e62094edda62493cbff3827b897`
- SHA-256 report.json `488f0f954e3f8c7c710f6d398ef4867438884746754d2ae81f4ed1865ba9cd8d`

## Opdracht voor de tweede beoordelaar

Controleer de zip en het manifest. Pak uit en voer vanuit de uitgepakte map met Python 3.12, cryptography 50.0.2 en fido2 2.2.1 het commando `python -B controle.py .` uit. Vergelijk de uitvoer als JSON met controle.json. Beoordeel daarnaast de code in adapter, de taakbinding, de twee rolverklaringen en de volgorde hieronder. Laat verschillen staan. Benoem dit als archiefcontrole en vermeld dat de fysieke handelingen niet zijn herhaald. De basisexport en de twee lokale .NET-binaries zijn niet in deze zip opgenomen.

## Wat de lokale nacontrole opleverde

De hercontrole uit een apart uitgepakte zip gaf dezelfde JSON. De 124 vastgelegde hashes kwamen lokaal overeen. De 96 invoerwaarden doorliepen de positieve controle. In negen aanvragen was er één ondertekende taakgoedkeuring. Ontvanger A kreeg één keer twee verpakte aandelen voor de status van factuur 427. Het ondertekende ontvangstbewijs vermeldt de juiste waarde via de verwachte digest en één geopende verwijzing en één geopend pack op 96.

Alle acht weigeringen leverden nul aandelen. Zonder toestemming vóór en na de taak, exact hergebruik, dezelfde toestemming met nieuwe nonce, bedrag, IBAN, factuur 428 en andere bestemming. Er was aan het einde nog ruim acht minuten geldigheid over. Bij hergebruik met nieuwe processen was de taakbinding de eerste weigergrond. Beide registers bleven op één verbruikte taak staan. De eenmalige werking van het register als enige maatregel is hiermee niet geïsoleerd.

## Procesvolgorde

Tijden zijn lokale Windows-waarnemingen, weergegeven in UTC. Sleutelproces A eindigde om 08:25:46.963140 en B om 08:26:06.314895. Beide ondertekende slotopdrachten verwijzen naar de bijbehorende getekende meldingen van afsluiting. Beide controleprocessen waren om 08:26:06.412483 beëindigd. Doorsturen volgde om 08:26:06.414483 en de ontvanger bevestigde om 08:26:06.721020. Alle 18 controleprocessen en beide sleutelprocessen eindigden met exitcode 0 en open invoerkanaal.

Bij een extra tijdscontrole na afloop heb ik eerst ten onrechte twee verschillende Windows-klokken rechtstreeks vergeleken. Python 3.12 gebruikte hier QueryPerformanceCounter voor perf_counter_ns en GetTickCount64 voor monotonic_ns. De controle binnen elke klok afzonderlijk, de UTC-volgorde en de getekende koppelingen kloppen. De monotone klok gaf voor B en de bevestiging dezelfde kloktik. Uit die klok is geen positieve tijdsmarge af te leiden. De aanroepvolgorde volgt uit de code en de gekoppelde berichten. De oorspronkelijke bestanden zijn ongewijzigd.

## Grenzen

Eén pc en één account, synthetische gegevens en een lokale testclient met de naam Grok. Geen live model, extern verankerde tijd, onafhankelijke apparaattest of bewijs van fysieke geheugenwissing. De proef gaat over nieuwe vrijgaven. Een ontvanger kan eerder verkregen informatie behouden. De sleutelwissels hebben een nieuw tijdsbudget van 300 seconden per rol vanaf reservering, met maximaal vijf seconden vanaf ontvangst van beide sluitingsmeldingen tot het verzenden van de slotopdrachten. De bestaande E49-proef met een doorlopende sessie blijft afzonderlijk geregistreerd.
