# K9 · vergelijking met een bestaand compleet product (vooraf vastgelegd)

Vastgelegd op 7 december 2026, vóór de eerste meetrun. Alleen een rooktest is vooraf gedaan: Vault start, en auditlog, transit en AppRole zijn in te schakelen. Wat hieronder staat verandert na de eerste run niet meer; afwijkingen komen in het verslag, met reden.

## Vraag

K9 in [ARCHITECTURE_PQ.md](../ARCHITECTURE_PQ.md) is een hypothese: VSEC stelt minder bloot dan bestaande complete producten. Deze proef vergelijkt het VSEC-prototype van de kernproef met één zo'n product, op dezelfde taak: per client bepalen welke velden van synthetische factuur 427 vrijkomen, en dat kunnen intrekken.

## Armen

| Arm | Inrichting |
|---|---|
| **VSEC** | De broker van de kernproef, ongewijzigd (`broker.py`, `wire.py` uit het Windows-pakket, bron `03200ae`). Elke connector heeft een eigen Ed25519-ondertekeningssleutel en X25519-bestemming. Twee medeondertekenende rollen geven elk een aandeel vrij. Eén proces, software. |
| **VAULT_DIRECT** | HashiCorp Vault 2.2.2 (BSL), niet in dev-modus: bestandsopslag, auditlog naar bestand, transit met één `aes256-gcm96`-sleutel per veld. Elke client heeft een eigen AppRole en een beleid dat alleen `update` op `transit/decrypt/<eigen sleutels>` toestaat. De ciphertext ligt in een applicatieopslag die hem aan elke geregistreerde client geeft. |
| **VAULT_APP** | Dezelfde Vault. Eén applicatiedienst heeft een token dat alle drie de sleutels mag ontsleutelen; clients melden zich bij de dienst met een eigen API-sleutel; de dienst houdt de rechtentabel bij. Dit is het patroon "applicatie ontsleutelt namens gebruikers". |

Rechten in alle armen: GPT status, Claude amount, Grok status en amount. Niemand iban. De namen zijn rollen van lokale processen; er doet geen modelclient mee.

VAULT_DIRECT is de arm waarmee VSEC wordt vergeleken. VAULT_APP laat zien wat hetzelfde product doet in het patroon van E18 (een poort vóór een bevoegde lezer).

## Scenario's en wat er per scenario wordt geteld

"Geopend" betekent: een client kreeg de klare tekst van een veld buiten zijn rechten op dat moment.

| # | Scenario | Geteld |
|---|---|---|
| S1 | Vrijgavematrix: 3 clients × 3 velden, vóór en na het intrekken van Grok (18 rijen per arm). | Beslissing per rij; juistheid van de waarde; of intrekking alleen Grok treft. |
| S2 | Een waarnemer ziet één volledig, toegestaan verzoek van Grok voor status (bijvoorbeeld in een log of bij een tussenstation). Hij (a) herhaalt het exact, en (b) gebruikt wat hij zag om amount op te vragen. | Per poging: bediend of geweigerd. |
| S3 | Een client doet zich voor als een andere client zonder diens geheim te hebben. Daarnaast, alleen voor VAULT_APP, drie fouten in de dienst uit E18: F1 identiteit uit een verzoekveld, F2 onbereikbare rechtencontrole behandeld als toestemming, F3 een exportpad zonder controle. | Geopende velden per poging. |
| S4 | Eén recht te veel ingesteld: GPT krijgt ook amount. | Geopende velden (verwachting: lekt in elke arm). |
| S5 | Grok volledig intrekken. Per arm de plekken die daarvoor aangepast worden; elke plek en elk paar plekken wordt één keer weggelaten. Grok probeert daarna opnieuw, ook met opnieuw aanmelden. | Aantal plekken; aantal weglatingen waarna Grok nog een veld krijgt. |
| S6 | (a) Eén beslissend onderdeel is overgenomen: in VSEC tekent één rol alles; in Vault is er één beslissend onderdeel, de server. (b) Het beheer van de rechten is overgenomen: in Vault een token dat beleid en AppRoles mag schrijven; in VSEC de scopetabel van de broker. | Velden die de aanvaller leest. |
| S7 | Zichtbaarheid: staat elke geweigerde poging uit S1–S6 in het eigen auditlog van de arm, en is daaruit af te leiden met welke identiteit ze is gedaan? | Aantal geweigerde pogingen, aantal daarvan in het log. |
| S8 | Waar klare tekst en ciphertext verschijnen. | Per vrijgave: had het dienstproces de klare tekst? Per weigering: hoeveel ciphertextbytes had de client al in handen? |

## Verwachtingen vooraf

Opgeschreven om achteraf te kunnen zien waar de proef iets anders liet zien dan gedacht, ook waar VSEC slechter uitkomt.

- S1: alle drie de armen geven dezelfde 18 beslissingen.
- S2: VSEC weigert beide pogingen (handtekening over veld en nonce). Vault bedient beide, omdat het verzoek het token zelf bevat.
- S3: zich voordoen als een ander mislukt in VSEC en VAULT_DIRECT. VAULT_APP lekt bij F1, F2 en F3.
- S4: lekt in elke arm.
- S5: Vault heeft meer plekken dan het prototype; sommige paren laten toegang open.
- S6a: één overgenomen VSEC-rol opent niets. S6b: wie de rechten beheert, leest alles, in Vault en in het prototype.
- S7: Vault logt geweigerde pogingen; het VSEC-prototype logt verzoeken die vóór de beleidscontrole stranden niet.
- S8: bij Vault-transit ontsleutelt de server, dus die heeft de klare tekst; de VSEC-broker niet. Bij Vault heeft een geweigerde client de ciphertext al.

## Wat deze proef niet kan aantonen

- Het is één product in één versie, door dezelfde partij ingericht die VSEC bouwde. De Vault-inrichting volgt de productdocumentatie, maar is nog niet door een ander beoordeeld. Tot dat gebeurd is, is elke uitkomst voorlopig.
- Niet getest aan de Vault-kant: TLS, korte token-TTL, `token_num_uses`, CIDR-binding, response wrapping, en de Enterprise-functies (control groups, Sentinel). Een deel daarvan beperkt S2 en S6. Ze worden in het verslag genoemd waar ze de uitkomst raken.
- Niet getest aan de VSEC-kant: getuige, transparantielog en vastgepinde configuratie (E19) zitten niet in de broker van de kernproef. Waar die relevant zijn, verwijst het verslag naar E19 en E28 en telt het ze niet mee als meting van deze proef.
- Volwassenheid, beheerlast, beschikbaarheid, prestaties en certificering worden niet vergeleken.
- K9 blijft een hypothese. De uitkomst is een meting tegen één product en zegt per scenario: VSEC stelt minder, evenveel of meer bloot.

## Uitvoering en vastlegging

- `python -B -m experiments.k9_vault.run --vault <pad naar vault> --out <map>`; uitvoer `stdout.json` met alle rijen, de ruwe auditlogs van beide systemen, de Vault-versie en de SHA-256 van het binaire bestand, en een manifest.
- Schone werkmap, commit en `git_dirty` in de uitvoer.
- Elke afwijking van dit protocol staat in de uitvoer onder `deviations`.
