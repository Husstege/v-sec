# DataLense — herkomst van de context in het debuglog

Broncontrole op 10 december 2026 van `Mother_ui3_v3_H1D/src/Mother.Core/Services/ProvisionEngine.cs`, SHA-256 `00248c0e17703b7f182a1abb24527bbd98bb80d316ccc662332a3448db3eae05`.

In de provisioningroute krijgen de runtimebouwer en de DataLense-bouwer dezelfde dragerroot mee (`uxRoot`, regels 133 en 145). Wanneer beide paden worden uitgevoerd, berekenen ze de context met dezelfde functie voor diezelfde root (regels 405 en 1406). Bij stabiele apparaatgegevens volgt daaruit dezelfde contextwaarde.

De DataLense-bouwer geeft de waarde door aan de packbewerkingen en de startscriptgenerator (regels 413–416). De generator schrijft de waarde als tekst (regel 1017). De runtimebouwer geeft zijn waarde door aan de logger (regel 1407). Als debuglogging is ingeschakeld, probeert die logger de waarde als hextekst op de provisioning-pc vast te leggen (regels 1419–1439).

Dit is een broncontrole. Er is geen bestaand debuglog gelezen en er is geen contextwaarde opgenomen. Er is geen fysieke deel-A-run uitgevoerd. Voor de patch hoort ook het debugpad bij de controle op onbedoeld opgeslagen contextwaarden.
