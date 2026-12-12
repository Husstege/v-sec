# K9-controle op Windows

De oorspronkelijke proef is gedeeltelijk herhaald op commit ec21397. Run 20261207T092521Z-partial-7f235d93 geeft 54/54 gelijke S1-rijen, 3/3 S4-rijen en 13/13 S5-rijen. Alle vier S8-tellingen per arm, afgeleid uit S1, komen overeen. Het meetprogramma roept voor S1, S4 en S5 de ongewijzigde functies uit de vastgepinde checkout aan.

| Arm | Juiste beslissingen | Vrij / geweigerd | Veldciphertext bij twaalf weigeringen | Vrijgaven met leesbare veldwaarde in de service-respons |
|---|---:|---:|---:|---:|
| VSEC | 18/18 | 6 / 12 | 0 bytes | 0/6 |
| Vault Transit direct | 18/18 | 6 / 12 | 561 bytes | 6/6 |
| Vault achter app | 18/18 | 6 / 12 | 0 bytes | 6/6 |
| Vault KV per veld, aparte run 20261207T092521Z-kv-6242058a | 18/18 | 6 / 12 | 0 bytes | 6/6 |

Bij KV bevatten alle twaalf HTTP 403-antwoorden uitsluitend een foutmelding. Het verschil tussen KV en Transit direct bij weigering volgt uit de locatie van de veldgegevens ten opzichte van de toegangscontrole. De VSEC-client ontsluit het vrijgegeven veld aan de ontvangende kant. In het prototype zitten beide rolhosts en de gegevensopbouw in één proces; deze proef meet geen procesgeheugen.

S2, S3 en S6 zijn beoordeeld op broncode en de Linux-referentie. Ze omvatten het gebruik van andermans toegangsbewijs, een opzettelijk omzeilde toegangscontrole of actieve privilege-uitbreiding tegen de dienst. S7 totaliseert mede die verzoeken en heeft hierdoor geen vergelijkbare nieuwe meetrij. De volledige strikte comparator geeft exitcode 1. De originele comparator kapt de getoonde verschillen af bij 50; beide bronbestanden en de beschikbare rijen blijven via de vastgepinde referentie en de lokale uitvoer vergelijkbaar. De aparte geselecteerde vergelijking vergelijkt alle velden van de herhaalde rijen. Eén pytest voor beleidsconfiguratie is geslaagd; twee tests zijn buiten de selectie gebleven.

Twee eerdere pogingen per arm stopten bij het opruimen van diepe Windows-paden vóór het schrijven van de meetuitvoer. Hun oorspronkelijke auditlogs zijn bewaard met een eigen status in het manifest. De geslaagde runs gebruiken Windows-ondersteuning voor lange paden bij het opruimen. De vierde arm heeft een apart vooraf vastgelegd protocol. De archieven bevatten lokale onderzoeksresultaten. Punt 8, een onafhankelijke externe partij, staat open.
