# Vault-sleepmapproef op een tweede Windows-pc

Deze proef gebruikt synthetische JSON-facturen, de mapbediening uit de Consumer Vault en de lokale Grok-testclient. De uitvoer is privé testmateriaal. De inrichtgegevens en de toegestane status staan in het meetbewijs.

1. Begin in een schone checkout van de meetcommit. Gebruik Windows, de .NET 8 SDK en Python 3.12 met dezelfde Python-dependencies als E47 (waaronder fido2 2.2.1 en cryptography 50.0.2). Gebruik de Consumer UI-bronmap van de aangegeven versie of het meegeleverde private consumer-ui pakket.
2. Draai eerst de softwarevoorproef vanuit de repo. Kies een uitvoermap buiten de checkout.

```powershell
.\Start-Vault-factuur.ps1 -ConsumerUi C:\VSEC-test\consumer-ui -Out C:\VSEC-test\metingen -SoftwarePreflight
```

3. Start hetzelfde commando zonder `-SoftwarePreflight`. Desgewenst wijst `-Python` naar de python.exe van een eigen venv. Er is geen USB-opslagstick nodig.
4. Klik op **Toon voorbeeldfactuur** in het Vault-venster. Open factuur 427 desgewenst in een teksteditor en noteer de unieke status. Klik op **Open map** en kopieer `factuur-427.json` naar die map. Kies **Sync nieuwe bestanden**. De overige 31 facturen staan al in de map.
5. Pak alleen de externe testsleutel A. Druk in de console op Enter wanneer daarom gevraagd wordt en gebruik de Windows-dialoog. Vergelijk agent, factuur, veld en ontvanger met de getoonde taak. Typ `JA` wanneer deze klopt en bevestig met de sleutel.
6. Vergelijk zelf de status die A las met de inhoud van jouw factuur. Bewaar de runmap bij PASS én bij fouten. Bekijk `stdout.json`, `import.json`, `manifest.json`, de vijf antwoorden en het auditlog. Een andere run hoort andere veldwaarden, sleutels en hashes te geven.

De oorspronkelijke operatorkopie en de meetgegevens zijn leesbaar voor de tester. De scan na import kijkt naar Vault, sleepmap, het eigen tempgebied en de ontvanger. De rolgeheimen staan tijdens de proef bij de softwarematige inrichter en de rollen. Gebruik deze demo uitsluitend met de gegenereerde testfacturen.
