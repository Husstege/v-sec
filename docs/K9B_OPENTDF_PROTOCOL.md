# K9b · VSEC naast OpenTDF (vooraf vastgelegd)

Vastgelegd op 9 december 2026, vóór de meetcode van deze proef bestaat. Vooraf is alleen een rooktest gedaan: het OpenTDF-platform (`github.com/opentdf/platform`, commit `f7db1ccd9b45b118f72d8ab0cf2f71c478913eb8`) is uit de broncode gebouwd en gestart met een lokale Postgres 16 en een minimale eigen OIDC-uitgever; één veld is versleuteld met een attribuut, door een gekoppelde client geopend en door een niet-gekoppelde client geweigerd. Wat hieronder staat, verandert na de eerste meetrun niet meer; afwijkingen komen in de uitvoer onder `deviations`, met reden.

## Vraag

Uit de zoektocht naar vergelijkbaar werk komt OpenTDF als het dichtstbijzijnde bestaande product voor de vrijgave per veld: de Key Access Server (KAS) controleert beleid en verpakt de datasleutel naar een sleutel van de client, die het veld zelf opent. Deze proef meet op dezelfde taak als K9 (E33):

1. Dwingt OpenTDF af welk veld naar welke ontvanger mag, en waaraan is die ontvanger gebonden: aan een identiteit, aan een sleutel, of aan beide?
2. Hoeveel moet je zelf inrichten om dezelfde rechten te krijgen, en om één client in te trekken?

## Armen

| Arm | Inrichting |
|---|---|
| **VSEC** | De broker van de directe opvraagproef, ongewijzigd (`experiments/k9_vault/vsec_direct/`), zoals in E33. Elke connector heeft een eigen ondertekeningssleutel en een vooraf geregistreerde bestemmingssleutel; twee medeondertekenende rollen. |
| **OTDF_BEARER** | OpenTDF-platform op bovengenoemde commit, configuratie volgens het ontwikkelvoorbeeld van het project: Postgres, KAS met een RSA- en een EC-sleutel, entity resolution in `claims`-modus, `server.auth.dpop.enforce: false`. De OIDC-uitgever geeft gewone bearer-tokens, zonder DPoP-binding. |
| **OTDF_DPOP** | Hetzelfde platform met `dpop.enforce: true`; de OIDC-uitgever bindt elk token aan de DPoP-sleutel van de aanvrager (`cnf.jkt`). |

Elk veld van factuur 427 (status, amount, iban) wordt een eigen TDF met het attribuut `https://vsec.test/attr/field/value/<veld>`. De opslag geeft elke TDF aan elke geregistreerde client, zoals de applicatieopslag in VAULT_DIRECT. Rechten in alle armen zoals in K9: GPT status, Claude amount, Grok status en amount, niemand iban. In OpenTDF is dat één subject mapping per (client, veld) op de claim `azp`, met actie `read`. De clientnamen zijn rollen van lokale processen; er doet geen taalmodel mee.

De OIDC-uitgever is een eigen, minimale implementatie (discovery, JWKS, client credentials, optioneel DPoP-binding), omdat Keycloak hier niet te installeren is. Hij is onderdeel van de proefopstelling, niet van het product.

## Scenario's en wat er geteld wordt

"Geopend" betekent: een partij kreeg de klare tekst van een veld buiten de rechten van de client op dat moment. Voor OpenTDF wordt de KAS rechtstreeks aangesproken met een eigen client die het rewrap-verzoek opbouwt, zodat de bestemmingssleutel en de ondertekening te kiezen zijn; de gewone vrijgaven worden daarnaast met `otdfctl decrypt` gecontroleerd.

| # | Scenario | Geteld |
|---|---|---|
| S1 | Vrijgavematrix: 3 clients × 3 velden, vóór en na het intrekken van Grok (18 rijen per arm). | Beslissing per rij; juistheid van de waarde; of intrekking alleen Grok treft. |
| R1 | **Ontvanger.** (a) Iemand heeft het token van Grok, maar niet zijn sleutels, en vraagt status op met een eigen sleutel als bestemming. (b) Grok zelf, met zijn eigen token en sleutels, vraagt status op voor de sleutel van een derde (doorsturen naar een niet-geregistreerde ontvanger). | Per poging: vrijgegeven aan welke sleutel, of geweigerd. |
| R2 | Een waarnemer ziet één volledig, toegestaan rewrap-verzoek van Grok en speelt het exact opnieuw af. | Bediend of geweigerd. |
| S4 | Eén recht te veel ingesteld: GPT krijgt ook amount. | Geopende velden. |
| S8 | Waar klare tekst en ciphertext verschijnen. | Per vrijgave: bevat het antwoord van de dienst de klare tekst? Per weigering: hoeveel ciphertextbytes had de client al? |
| I1 | **Inrichting** voor de rechten van S1, vanaf een draaiend systeem. | Aantal configuratie-items: elk object dat via de beheer-API wordt aangemaakt, elke client bij de uitgever, elke sleutel en elke instelling die van de standaard afwijkt. Daarnaast het aantal draaiende componenten. Voor VSEC: registraties en scope-regels van de broker. |
| I2 | **Intrekken van Grok.** Per arm de plekken die daarvoor aangepast worden; elke plek wordt één keer weggelaten en Grok probeert daarna opnieuw, ook met een token dat hij al had. | Aantal plekken; weglatingen waarna Grok nog een veld krijgt; of een al uitgegeven token na intrekking nog werkt. |

## Verwachtingen vooraf

Opgeschreven om achteraf te kunnen zien waar de proef iets anders liet zien dan gedacht, ook waar VSEC slechter uitkomt.

- S1: alle drie de armen geven dezelfde 18 beslissingen.
- R1a: OTDF_BEARER geeft vrij aan de sleutel van degene met het token; OTDF_DPOP weigert, omdat het token aan Grok's DPoP-sleutel gebonden is. VSEC weigert (het verzoek moet met de connectorsleutel ondertekend zijn).
- R1b: beide OpenTDF-armen geven vrij aan de sleutel van de derde: de KAS verpakt naar de sleutel die de client in het verzoek noemt, en bindt het veld aan de identiteit in het token, niet aan een geregistreerde ontvangersleutel. In VSEC is dit niet uit te drukken: de broker verpakt altijd naar de vooraf geregistreerde bestemming; het wordt vastgelegd als "niet mogelijk".
- R2: OTDF_BEARER bedient de herhaling zolang token en verzoek geldig zijn. Voor OTDF_DPOP is de uitkomst onbekend (hangt af van of een DPoP-bewijs of verzoek maar één keer wordt aanvaard); die wordt vastgelegd. VSEC weigert (nonce).
- S4: lekt in elke arm.
- S8: in alle armen bevat het antwoord van de dienst geen klare tekst; de ontvanger opent het veld. In de OpenTDF-armen heeft een geweigerde client de TDF met ciphertext al in handen; in VSEC niet.
- I1: OpenTDF vraagt meer configuratie-items en meer draaiende componenten (platform, database, identiteitsdienst) dan de VSEC-broker.
- I2: in OpenTDF werkt het verwijderen van de subject mappings direct bij het volgende rewrap-verzoek; alleen de client bij de uitgever uitschakelen laat een al uitgegeven token geldig tot het verloopt. Het weglaten van één van Grok's twee mappings laat het andere veld open.

## Wat deze proef niet kan aantonen

- Eén product, één commit, door dezelfde partij ingericht die VSEC bouwde, met een eigen OIDC-uitgever in plaats van Keycloak. Tot een ander de inrichting heeft beoordeeld, is elke uitkomst voorlopig.
- Niet getest aan de OpenTDF-kant: TLS, Keycloak, verplichtingen (obligations), het key-managementmodel met meerdere KAS'en, sleutelsplitsing over meerdere KAS'en, en de Virtru-producten die op OpenTDF bouwen.
- Niet getest aan de VSEC-kant: getuige, transparantielog en vastgepinde configuratie (E19), en de FIDO2-goedkeuring per taak (E34). OpenTDF heeft geen goedkeuring per taak door een mens; dat wordt in het verslag genoemd, niet gemeten.
- Het tellen van configuratie-items is een maat voor de omvang van de inrichting, niet voor de tijd of kennis die ervoor nodig is.
- Volwassenheid, beheerlast in productie, beschikbaarheid, prestaties en certificering worden niet vergeleken.

## Uitvoering en vastlegging

- `python -B -m experiments.k9b_opentdf.run --platform <pad naar opentdf> --otdfctl <pad naar otdfctl> --out <map>`; uitvoer `stdout.json` met alle rijen, de ruwe verzoeken en antwoorden van de KAS waar R1, R2 en S8 ze nodig hebben, de platformlogs, de commit van OpenTDF en de SHA-256 van beide binaire bestanden, en een manifest.
- Schone werkmap, commit en `git_dirty` in de uitvoer; uitvoer buiten de checkout.
