# Factuur 427 en de bestemming van het statusveld

9 december 2026. Binnen elke arm bleven de testidentiteit, het statusobject en de toestemming voor A gelijk. De aanvragen waren nieuw. A en B zijn twee sleutels in één testclient. Er was geen live Grok-model of fysieke YubiKey.

| Ontvanger voor status | E34 op Windows | OpenTDF op ATF2-2 |
|---|---|---|
| A | 2 aandelen, SETTLED | SETTLED |
| B | beide rollen weigeren, 0 aandelen, 0 ciphertextbytes volgens de broker | SETTLED |
| A opnieuw | 2 aandelen, SETTLED | SETTLED |

**E34.** De bestaande broker, twee softwarematige rollen, geregistreerde connectorsleutel en ontvangersleutel, en software-WebAuthn-goedkeuring voor agent, factuur, veld en ontvanger vormen de inrichting. De client kan geen ontvanger kiezen in het verzoek. De testbeheerder wijzigde daarom de bestemming in het testregister van A naar B en terug. Het ondertekende goedkeuringsrecord bleef gelijk. Ruwe gegevens staan in `recipient-6969167f59f6/`.

**OpenTDF.** Op Ubuntu zijn PostgreSQL 16, Keycloak 26.4.0 en de officiële platformservice in de gebruikersmap ingericht. Alle diensten luisterden op loopback. Platform en CLI zijn uit commit `f7db1ccd9b45b118f72d8ab0cf2f71c478913eb8` gebouwd. De standaardontwikkelconfiguratie leverde de rollen en beheerclients. Voor deze toepassing kwamen daar één afzonderlijke Grok-serviceclient met verplicht DPoP, één namespace voor factuur 427, één attribuut met drie veldwaarden, drie afzonderlijke TDF-objecten en één leesregel voor Grok op status bij. De conditie controleerde de clientidentiteit. Bedrag en IBAN werden geweigerd (403, nul plaintextbytes bij de client).

De extra Go-test gebruikt de echte SDK en de bestaande interne optie om de RSA-sessiesleutel voor elke leesactie expliciet te kiezen. De draaiende service bleef ongewijzigd. De test ondertekende één externe operatorverklaring voor A en controleerde dezelfde handtekening voor elke rij. Deze verklaring was geen invoer voor het OpenTDF-beleid. Er werd dus gemeten of de ingestelde veldautorisatie en DPoP uit zichzelf ook de bestemming vastzetten. Hetzelfde SDK-clientobject en dezelfde DPoP-identiteit konden een nieuwe vrijgave voor B krijgen. De vijf KAS-auditregels tonen driemaal succes en tweemaal weigering met dezelfde actor. De koppeling aan A/B is in de clientuitvoer vastgelegd.

**Reikwijdte.** De systemen gebruikten functioneel dezelfde testrol en statuswaarde, met eigen cryptografische identiteiten, goedkeuringsformaten en sleutels. De proef betreft de eerste ontsleuteling bij de aangewezen ontvanger. Voor een gelijkwaardige A-beperking zou een vertrouwde controle in de OpenTDF-vrijgaveroute de goedkeuring moeten verifiëren en de goedgekeurde ontvanger met de aangevraagde sleutel moeten vergelijken. Varianten met zo’n extra controle en de benodigde ontwikkeluren zijn niet gemeten.

Het Linux-pakket bevat de testcode, het configuratiescript voor het veldbeleid, de beleidsobjecten, TDF-bestanden, clientuitvoer, KAS-audit en hashes. SHA-256 van het overgedragen archief op Linux en Windows: `eb73c343e48d99cedf01cf09aacae35701c8c703fee8dcc219308fe32376fafc`.
