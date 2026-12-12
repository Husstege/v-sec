# Onafhankelijke controle van de Windows-voorproeven

Voor intern onderzoek. Leg eigen bevindingen apart vast. Laat oorspronkelijke bestanden en E49 ongewijzigd. Dit pakket bevat nieuwe proeven met synthetische gegevens, geen fysieke YubiKey-run.

1. Controleer het archief met de buitenste SHA-256 en de ingesloten SHA256SUMS.txt. Inspecteer de code vooraf. Gebruik voor externe code uitsluitend de eigen privérepository op dae7c4b04c793e962260b4381849bd13baa865e1. De documentatie en resultaten van E49 staan op ae60169fc70500e2c7663a5bf4d966a30276ab96.
2. Bekijk eerst de protocollen en de ondertekende berichten. Noteer je oordeel over de bewijskracht vóór je het Ochtendrapport leest. Scheid wat uit handtekeningen volgt van wat alleen door de proefleider wordt gemeld.
3. Reken de twee WebAuthn-goedkeuringen, de afwijzing en de zeven statusaanvragen in Sessie-20261212T000901Z zelf na. De eerste onvolledige run Sessie-20261212T000830Z is bewaard. De fout zat in de Base64-import van de Windows-proefleider. De oude bron is apart meegeleverd.
4. Controleer in Processen-20261212T001506Z het register, de 51 ondertekende rolantwoorden met de invoerhash, de 9 getekende beslissingen, de bestemming, de volgorde van de blokkering en de uitgegeven aandelen. Beoordeel speciaal het losse aandeel van B voor de lopende beslissing. De vraag is hoeveel nieuwe aandelen vrijkwamen. Eerder ontvangen gegevens of eenheidscontexten kunnen nog bij een ontvanger aanwezig zijn.
5. Herbereken de 12 budgetsessies uit de 726 rijen, met 126 normale voorbereidende aanvragen buiten de vergelijkingsgroep. Het archief bevat hashes en tellers voor deze serie. De handtekeningen van die serie zijn tijdens de run gecontroleerd en staan niet in het archief.
6. Controleer de twee proeven met 96 objecten. Is de koppeling tussen goedkeuring, eigenaar van de ontvangersleutel, besluit en uitgeleverd aandeel te verifiëren uit de publieke berichten? Beoordeel welke conclusies over het lezen van de bestanden alleen steunen op lokale tellingen. Controleer de 96 gemeten paren in lengths.jsonl afzonderlijk. Houd rekening met de 32 afzonderlijke invoeridentiteiten, de synthetische CSV-vorm en de opvulgrens van 128 bytes. Links-20261212T002433Z was een afgebroken eerste poging. De twee uitgevoerde proeven staan in de onderstaande commando's.
7. Beoordeel de tijdelijke rollen. Inspecteer Eenmalig-protocol.md, Dubbel-protocol.md en Dubbel-aanvulling.md vóór de uitvoer. Controleer met alleen de publieke bewijsgegevens de geldigheid en eenmaligheid van de taak, de koppeling met beide tijdelijke rolprocessen en de ontvanger, en de stand van beide registers. Maak onderscheid tussen een getekende melding van de rol en het lokale bewijs dat de proefleider op de proceshandvatten heeft gewacht. Dubbel-20261212T004349Z is de mislukte eerste poging. De herhaling gebruikt een grotere Windows-pipe bij de aanroeper.
8. Controleer de 48 sessies uit Volgorde-20261212T005445Z. Onderscheid niet-benutte reserveringen van losse aandelen. Controleer vooral of de onvolledige groep zonder verlies van budget opnieuw kon worden aangeboden.
9. Beoordeel Herstel-20261212T012342Z tegen Herstel-protocol.md. Tel per onderbrekingspunt de ontvangen aandelen en leg uit wanneer een eerdere goedkeuring werd geweigerd door de procesbinding en wanneer door het register. Controleer de aflevering vóór de herstart in H6.
10. Herbereken de 143 paren uit Actualiteit-20261212T015319Z op basis van de S6-standen. Behandel de gemeenschappelijke oude getuigenstand als grenscontrole. De handtekeningen zijn nieuw voor de modelproef en bewijzen geen feitelijke vrijgave.
11. Controleer de 12 ondertekende ontvangstbewijzen in Ontvangst-20261212T022459Z. Tel zelf aangeboden en ontvangen aandelen, volledige paren en leesacties. Controleer de getekende rolstatus bij intrekking en de tijd bij O10 en O11. De eerdere poging Ontvangst-20261212T022427Z is afgebroken.
12. Controleer in Combinatie-20261212T025457Z of alle acht sleutelprocessen vóór het laatste controlebericht eindigden, en of de 28 controleprocessen zelfstandig stopten. Vergelijk de vier ontvangstbewijzen met de twee geslaagde en twee afgebroken taken. Leg de vertrouwensgrens van de interne verpakking uit.
13. Controleer de R8-bewijsgrens in role_keys.py regels 91–107, 613–623 en 714–715. Bij een later hardwareverslag zijn zowel het effect als de afzonderlijke waarneming van de operator van belang. De aanvullende rolbewijs.py leest uitsluitend een meegegeven stdout.json. Voor R8 is er nu alleen een gesimuleerde test van retourwaarden.
14. Vergelijk bij Wachttijd-20261212T035334Z de interne afgifte door de helper met de externe uitgifte door de rol. Controleer wanneer de deadline viel, welke helpers hun geheim al geopend hadden en hoe de toestemming na een vertraagde verwerking is afgehandeld.
15. Geef een eigen oordeel per proef, technische afwijkingen en een voorstel voor verdere controle. Geen publicatie, registratie of vervanging van de oorspronkelijke run vanuit deze opdracht.

Na eigen inspectie kun je met een vertrouwde kopie van controle_pakket.py de onderstaande controles samen uitvoeren. Gebruik de afzonderlijk gecontroleerde buitenste hash van de werkelijk ontvangen zip. De controle gebruikt een nieuwe tijdelijke map. Zonder het optionele argument --repo worden 17 controles uitgevoerd. Met de lokale Git-objecten van ae60169 en dae7c4b komt de E49-controle erbij. De Git-werkmap hoeft niet op die commits te staan.

    python -B controle_pakket.py <zip> --sha256 <buitenste-hash> --repo <lokaal-pad-naar-de-priverepo>

Na eigen controle zijn de volgende programma's ter vergelijking beschikbaar. Ze lezen lokale testgegevens en schrijven een afgeleid rapport in dezelfde map, dus voer ze uit in een werkkopie.

    python -B controle_e49.py <lokaal-pad-naar-de-priverepo>
    python -B narekenen.py Sessie-20261212T000901Z Budget-20261212T001108Z.json
    python -B controle_processen.py Processen-20261212T001506Z
    python -B controle_verwijzingen.py Links-20261212T002447Z
    python -B controle_verwijzingen.py Lengte-20261212T002659Z
    python -B controle_lengte.py Links-20261212T002447Z Lengte-20261212T002659Z
    python -B controle_eenmalig.py Eenmalig-20261212T004047Z
    python -B controle_dubbel.py Dubbel-20261212T004509Z
    python -B controle_volgorde.py Volgorde-20261212T005445Z
    python -B controle_herstel.py Herstel-20261212T012342Z
    python -B zelftest_herstel.py Herstel-20261212T012342Z
    python -B controle_actualiteit.py Actualiteit-20261212T015319Z
    python -B controle_ontvangst.py Ontvangst-20261212T022459Z
    python -B zelftest_ontvangst.py Ontvangst-20261212T022459Z
    python -B controle_combinatie.py Combinatie-20261212T025457Z
    python -B zelftest_combinatie.py Combinatie-20261212T025457Z
    python -B controle_wachttijd.py Wachttijd-20261212T035334Z
    python -B zelftest_wachttijd.py Wachttijd-20261212T035334Z

De zelfstandige controle gebruikt cryptography met ML-DSA-65 en python-fido2. De meetprogramma's zelf veronderstellen de aparte lokale bronexport en .NET-build en zijn als bron meegeleverd. Gebruik uitsluitend de softwaremodus en geen sleutels. De lokale timestamps zijn niet extern verankerd.
