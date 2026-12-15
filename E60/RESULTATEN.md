# E60 · meetrapport Developer Preview 1.2
15 december 2026 · lokale ontwikkelproef op Windows x64 · synthetische gegevens

**Advies aan ontwikkelaars** — Gebruik deze versie om te onderzoeken of een toepassing met een beperkte set velden kan werken. De drie SDK's kunnen gegevens lokaal ontsleutelen en een levering controleren. De demo vertrouwt één Windows-account en bewaart beide rolgeheimen in dezelfde service. Een toepassing met toegang tot dit account kan ook bij de testconfiguratie. Er is geen aangetoonde scheiding tussen een onbetrouwbare AI en de beheerder op zo'n machine. Gebruik geen echte cliëntgegevens.

De [assistent](examples/assistant.py) kan voor factuur 427 de betaalstatus PAID ontvangen. Een gecombineerde vraag naar betaalstatus en IBAN wordt helemaal geweigerd. De assistent is een deterministisch programma. Er is geen taalmodel aangesloten. Zodra een programma de toegestane gegevens heeft, kan deze versie verder gebruik of verspreiding daarvan niet afdwingen.

## Wat is uitgevoerd?

1. [28 softwarecontroles](results/checks-1797326315107231300.json) geslaagd in de volledige lokale reeks. Dit zijn controlepunten van de implementatie, geen 28 onafhankelijke onderzoeken. De ruimere criteria uit het [protocol](E60_PROTOCOL.md) staan hieronder.
2. [Afzonderlijke referentieproef](results/control-1797326222338622200.json) met 512 records, 14 beslissingen in de verwachte volgorde, twee vrijgaven en twaalf weigeringen. Voor de vrijgaven zijn vier velden vergeleken met de generator. De twee tellers gingen elk van 199 naar 200. De veertien binnenste en veertien buitenste ontvangstbewijzen horen bij dezelfde veertien beslissingen. De lokale relay zag 114 frames en rapporteerde geen exacte treffer op de gezochte veldpatronen. Dit sluit informatie via metadata, andere coderingen of timing niet uit.
3. De [controleadapter](control.py) gebruikt de vaste E59-reeks, afzonderlijke rolprocessen, gesimuleerde authenticators en een lokale relay. De [algemene E60-dienst](core/service.py) gebruikt twee logische rollen in één proces. De algemene API biedt geen hardwaregarantie op grond van de referentieproef. De oorspronkelijke kopieproef en fysieke E59-opstelling zijn niet herhaald.
4. De lokale pakketten zijn buiten de bronmap geprobeerd. Het korte Python-voorbeeld telt acht regels inclusief de toelichting. Of een externe ontwikkelaar binnen vijftien minuten zelfstandig een eigen toepassing maakt is nog onbekend. De planner verwerkt tien fictieve deelnemers uit een profiel van 500. De losse personeels- en weekgenerator vormt geen volledig roostersysteem.

## Snelheid

[Hoofdmeting met ruwe tijden](results/bench-1797326068371039700.json) · [meetcode](bench.py). Vijf reeksen van 1.000 opeenvolgende taken per route, samen 25.000 gemeten taken. Per reeks één opwarmtaak en één aparte weigering buiten de tijdmeting. Nieuwe testbudgetten van 1.001 voor deze proef. Steeds dezelfde twee verkoopvelden van record 427, automatische toestemming, inclusief controle en ontsleuteling. Eén HTTP-taak bestaat uit aanvragen en ophalen. De directe route gebruikt een reeds vastgestelde identiteit. De HTTP-basisroute gebruikt dezelfde Python-ontsleuteling zonder de hogere SDK-functies.

| Route | Mediaan ms | p95 ms | p99 ms | Taken/s | CPU-s van meetproces |
|---|---:|---:|---:|---:|---:|
| Direct | 3,86 | 4,55 | 6,93 | 249,09 | 13,78 |
| HTTP | 18,60 | 21,39 | 25,42 | 49,70 | 34,11 |
| Python | 18,98 | 21,98 | 31,83 | 48,21 | 36,14 |
| .NET | 17,02 | 20,14 | 24,52 | 53,74 | 28,75 |
| TypeScript | 20,83 | 24,38 | 30,18 | 44,22 | 30,33 |

**HTTP-doel gemist.** Het verschil tussen de medianen is 14,74 ms bij een doel onder 10 ms. Ten opzichte van HTTP zijn de verschillen voor de SDK's +0,38, −1,57 en +2,23 ms. Alle drie liggen in deze proef onder 5 ms. De verschillende runtimes en procesgrenzen maken dit geen zuivere meting van de afzonderlijke SDK-kosten. Er waren ook andere bouwtaken op de machine. De CPU-kolom betreft alleen het Python-meetproces. De doorvoer is berekend uit de gemeten tijden. Piekbelasting, gebruikerswachttijd, een externe netwerkverbinding en kosten per organisatie zijn niet bepaald.

[Afzonderlijke observatie](results/observation-1797326593734167900.json) met twee aanvragen. Verkoop gaf 38 bytes aan waarden, 216 bytes versleutelde blokken en 4.915 bytes voor de JSON-levering. Financiën gaf respectievelijk 24, 104 en 4.872 bytes. HTTP-headers vallen hierbuiten. De gecombineerde piek van het werkgeheugen inclusief opstart bedroeg 153.124.864 bytes. Geen uitvoer op de gemeten standaardkanalen bij uitgeschakelde logging. Dit zegt weinig over uitgebreide productielogs.

## Opslag op schaal

[Opslagmetingen](results/scale-1797325723619194700.json) met de referentiecode en gegenereerde records. De volledige reeks werd teruggelezen met per omvang vijftien aanvullende steekproeven. Schijf- en geheugencaches kunnen de uitkomst beïnvloeden. De oorspronkelijke TelNova-tabel is niet gebruikt.

| Records | Opslag in bytes | Schrijven in s | Teruglezen in s |
|---:|---:|---:|---:|
| 512 | 524.288 | 0,059 | 0,020 |
| 10.000 | 10.240.000 | 0,363 | 0,310 |
| 100.000 | 102.400.000 | 1,083 | 0,511 |
| 1.000.000 | 1.024.000.000 | 7,844 | 4,898 |
| 6.200.000 | 6.348.800.000 | 53,933 | 34,660 |

De grootste stap duurde inclusief voorbereiding en controles 101,64 seconden voor 31 miljoen blokken. De lokale API-metingen gebruikten 512 records. Een snelheid voor 6,2 miljoen API-aanvragen valt hieruit niet af te leiden.

## Verantwoording van de 39 protocolcriteria

'Getest' betekent binnen het beschreven scenario. 'Deels' geeft aan waar het bewijs smaller is dan het criterium. 'Inspectie' en 'beschreven' betreffen broncode of instructies.

| ID | Oordeel | Onderbouwing en grens |
|---|---|---|
| A1 | Getest | 85 referentiebestanden komen overeen met het vastgelegde E59-register. |
| A2 | Getest | 14 beslissingen op volgorde in de aparte simulatie. |
| A3 | Getest | Verkoop ontving uitsluitend naam en telefoon. |
| A4 | Getest | Financiën ontving uitsluitend openstaand bedrag en IBAN. |
| A5 | Getest | Bij twaalf weigeringen in de referentieproef geen geregistreerde beschermde veldlezing of veldlevering. |
| A6 | Getest | 216 en 104 logische blokbytes. Geen meting van fysiek schijfverkeer. |
| A7 | Deels | Drie SDK's geven dezelfde verkoopvelden en gemengde weigering. De veertien referentiebeslissingen zijn alleen via Python doorlopen. |
| A8 | Getest | Alle drie de voorbeelden draaien via hun eigen SDK. De testomgeving verzorgt de configuratie. |
| B1 | Getest | Leeg toegangsbewijs geweigerd. |
| B2 | Getest | Een opgegeven andere eigenaar is geen geldige invoer. |
| B3 | Getest | Openstaande aanvraag levert nog geen velden. |
| B4 | Getest | Gemengde aanvraag volledig geweigerd. |
| B5 | Getest | Ander profiel kan de status niet ophalen. Afwijkende ontvangstsleutel geweigerd. |
| B6 | Getest | In de test op verlopen tijd gezet en geweigerd. Geen langdurige klokproef. |
| B7 | Getest | Herhaalde ontvangst geeft already_used, ook na heropening. |
| B8 | Getest | Na 199 reserveringen lukt nummer 200 en de volgende niet. |
| B9 | Getest | Annuleren voor goedkeuring en intrekken na goedkeuring beproefd. |
| B10 | Getest | Geen goedkeuringsroute in de HTTP-interface. Operator blijft binnen hetzelfde testaccount. |
| C1 | Deels | Controle op bekende rolgeheimen in één gedecodeerd resultaat. |
| C2 | Getest | Vast profiel bevat de eigen ontvangstsleutel en geen opslaggeheim. |
| C3 | Getest | Ontvanger en hash van de levering gecontroleerd. |
| C4 | Getest | Vier controles met één bijdrage in de verkooptest, acht in de referentieproef. Geen bewijs van onafhankelijke beheerders. |
| C5 | Getest | Afzonderlijke verificatie van ondertekende bewijzen. De publieke testsleutels komen uit het meetpakket zelf. |
| C6 | Deels | Twee monsters zonder console-uitvoer. Andere logbestanden en procesdumps niet onderzocht. |
| C7 | Getest | SDK vergelijkt de aanvraag, ondertekende beslissing en levering in de geteste route. |
| C8 | Open | Geen volledige meting van leesbare gegevens per proces of van de levensduur in geheugen. |
| D1 | Getest | Vier gelijktijdige ontvangers voor één resterende plaats, één levering en drie limietmeldingen. |
| D2 | Getest | Dienst en database heropend, boeking en bewijs behouden. |
| D3 | Deels | Ontbrekend blok leidt tot terugdraaien van de reservering. Geen stroomuitval of crash op alle overgangsmomenten nagebootst. |
| D4 | Deels | Ontbrekend veldblok stopt de levering. Andere uitvalsoorzaken niet volledig doorlopen. |
| D5 | Beschreven | Na verlies van een reeds geboekt antwoord is een nieuwe toestemming nodig. Geen herstelproef met een oude databasekopie. |
| D6 | Deels | Ongeldige eigenaar getest en invoerschema beperkt. Geen uitputtende configuratietest. |
| D7 | Inspectie | Starter stopt bij ontbrekende hardware-instellingen. Fysieke route niet uitgevoerd. |
| E1 | Vastgelegd | Bronbestanden in FILES.sha256 van de uiteindelijke uitgave. Geen externe tijdstempel vooraf per proef. |
| E2 | Vastgelegd | Versies in environment.json, requirements.lock en meegeleverde pakketten. |
| E3 | Vastgelegd | De meegeleverde metingen staan in hetzelfde hashregister. |
| E4 | Deels | Offline controle van handtekeningen, beslissingen, percentielen en opslagaantallen. Geen nieuwe ontsleuteling van de oorspronkelijke proef zonder tijdelijke sleutels. |
| E5 | Deels | Nieuwe installatie in een andere lege map op dezelfde Windows-machine. |
| E6 | Open | Nog geen onafhankelijke ontwikkelaar met alleen de documentatie en SDK. |

## Controle en afwijkingen

Voer vanuit de uitgepakte map eerst ` .\start.cmd verify ` en dan ` .\start.cmd test ` uit. Nieuwe resultaten krijgen een eigen tijd-ID. [verify.py](verify.py) importeert geen server-, referentie- of SDK-code. Een geldige handtekening toont samenhang met de bijgesloten sleutel. De identiteit van de uitvoerder en de aanwezigheid van hardware worden hiermee niet onafhankelijk vastgesteld. Controleer het ZIP-controlegetal via een vertrouwd kanaal. Het interne register alleen geeft geen bescherming tegen vervanging van het hele pakket.

De twee eerdere referentiepogingen eindigden tijdens de uitvoering met een fout door een ontbrekende import. De eerste volledige SDK-test wisselde bij gelijktijdige taken van client en verloor de lokale aanvraagcontext. De herhaling gebruikte per aanvraag dezelfde client. Die beperking blijft gelden. Het ophalen kan hoogstens eenmaal lukken. Een weggevallen antwoord na boeking kan daardoor verloren gaan. De mislukte meetbestanden zijn behouden en worden apart vermeld. Een eerste voorbereidende opslagpoging miste bestanden voor de broncontrole en leverde geen volledige meetreeks. Naast de hoofdmeting staan een korte voorproef en twee korte experimenten met andere HTTP-verwerking in results. Geen van beide experimenten haalde het tijdsdoel. Het pakket bevat de versie van de hoofdmeting.

## Eerstvolgende beslissingen

1. Laat een onafhankelijke ontwikkelaar een vierde toepassing schrijven met de verpakte SDK. Registreer tijd, fouten en onverwacht benodigde kennis.
2. Onderzoek de HTTP-tijd per stap en herhaal de volledige reeks op een rustige machine. Breid gelijktijdigheid en herstelproeven uit, inclusief verloren antwoorden en terugzetten van een kopie.
3. Isoleer operator, rolgeheimen en toepassing onder afzonderlijke beheergrenzen. Meet vervolgens per proces welke gegevens leesbaar zijn en hoe lang. Leg vóór een afzonderlijke [hardwareproef](docs/HARDWARE.md) protocol en bronversie openbaar vast na toestemming.
4. Evalueer een concrete AI-koppeling met fictieve gegevens. Controleer ook verwerking van toegestane resultaten, logging en menselijke toestemming per taak. Een werkende SDK geeft nog geen vrijgave voor een zorgpraktijk.
