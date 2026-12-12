# Stap 0 van het contextprotocol: de bron nagelezen

10 december 2026. Bij `docs/DATALENSE_CONTEXT_PROTOCOL.md`, stap 0.

## Aangeleverde bron

Door de gebruiker aangeleverd als `DataLense-stap0-6a06cd7f.zip` (SHA-256 `94eb70ba6ee8225faeec6fbf260d08cb4739b6e85e2fe4e248dfcc4488f22147`), uit `E:\vsec5`, ongewijzigd in de snapshot gezet:

| Bestand in de snapshot | SHA-256 | Oorsprong |
|---|---|---|
| `vsec-core-snapshot/VSEC-DATALENCE/DataLenseLabPacks.cs` | `ba61fdb877ee99493d32b4f544fd7c3f30e9cd72c79d17b1e94ad67fd4f9bb89` | `VSEC_APPS/VSEC-DATALENCE/DataLenseLabPacks.cs` |
| `vsec-core-snapshot/Mother_ui3_v3_H1D/src/Mother.Core/Services/ProvisionEngine.cs` | `00248c0e17703b7f182a1abb24527bbd98bb80d316ccc662332a3448db3eae05` | `Mother_ui3_v3_H1D/src/Mother.Core/Services/ProvisionEngine.cs` |

De hashes kloppen met de opgave van de gebruiker.

Later dezelfde dag aangeleverd als `DataLense-stap0-UsbContext-551959d7.zip` (SHA-256 `db7889fa3184d9b34cccce9e0d05228c718ad3a06e74b2368d09608989092ebc`), uit `Mother_ui3_v3_H1D/src/Vsec.Runtime.Core`, het project waarnaar `Mother.Core` verwijst:

| Bestand in de snapshot | SHA-256 |
|---|---|
| `vsec-core-snapshot/Mother_ui3_v3_H1D/src/Vsec.Runtime.Core/UsbContext.cs` | `13b5dfa2dcb7e00ba811469fbeaeddf0f0da5ccb6d1241a0ebeabf31390a3e8b` |
| `vsec-core-snapshot/Mother_ui3_v3_H1D/src/Vsec.Runtime.Core/UsbContextSourceWmi.cs` | `327585855fd74d089bdac8d9354056e11cfe6ba6c919623882eb132c55a00852` |

## Bevindingen

**1. Waar de context vandaan komt.** `ProvisionEngine.ComputeHardwareContextForDisk` (r. 1570–1574) bouwt de context van 28 bytes met `UsbContext.BuildHardwareContext(new UsbContextSourceWmi(uxRoot))`. Die twee klassen staan niet in de aangeleverde bestanden; welke gegevens precies meegaan, is daarom nog niet na te gaan. In hetzelfde bestand haalt `ResolveUsbIdForDisk` (r. 2158–2176) het `PNPDeviceID` van de schijf via WMI (`Win32_DiskDrive`) en houdt daarvan het serienummerdeel over. **Beantwoord met `UsbContext.cs` en `UsbContextSourceWmi.cs`:** `UsbContext.BuildHardwareContext` (r. 20–51) maakt de context uit vier waarden: het USB-identificatienummer (de eerste 24 hextekens van het serienummerdeel van het `PNPDeviceID`, `Detect` en `NormalizeSerialCandidate`, r. 53–128), een schijfhandtekening die `UsbContextSourceWmi` bewust op 0 zet (r. 31–35), het volumeserienummer van het volume met label `VSEC` (r. 29–40), en de vaste waarde `0x56534543` ("VSEC", r. 18 en 50). De precieze volgorde in de 28 bytes (`HardwareContext.Serialize28Bytes`) staat niet in de aangeleverde bestanden, maar alle invoer is bekend: **de context is een vingerafdruk van de hardware, geen geheim.** Wie de stick in handen heeft, leest serienummer en volumeserienummer met gewone Windows-middelen en kan de context herberekenen, ook zonder het startscript. Het volumeserienummer staat ook in de bootsector, dus in een image van de stick; het USB-serienummer staat niet in een image, maar wel in het register en de logboeken van elke Windows-pc waarin de stick heeft gezeten (niet gemeten). Een bestandskopie zonder het startscript bevat geen van beide.

**2. Waar de provisioner de context wegschrijft.** `WriteDataLenseStartScript` (r. 1005–1022), aangeroepen bij het inrichten (r. 416, met de context van r. 405), schrijft `start\DataLense-VSEC-only.cmd` op de drager met de regel `set "VSEC_DATALENSE_HARDWARE_CONTEXT_HEX=<context>"` (r. 1017), als ASCII. **Bevestigt Codex' melding.** Een kopie van de hele drager bevat daarmee de context.

Daarnaast: `LogRuntimeBlobHardwareContext` (r. 1419–1440), aangeroepen op r. 1407, schrijft de hardwarecontext van de runtime-blob in klare tekst naar `%LOCALAPPDATA%\VSEC\mother-runtime-blob.log` op de pc die inricht, als `VSEC_DEBUG_LOG` op `1`, `true` of `yes` staat. **Nagegaan (broncontrole van Codex, `docs/review/received/2026-12-10-codex-debuglog.md`, hier regel voor regel bevestigd):** de runtimebouwer (r. 133) en de DataLense-bouwer (r. 145) krijgen dezelfde dragerroot en berekenen de context met dezelfde functie (r. 405 en r. 1406); bij stabiele apparaatgegevens staat in het debuglog dus dezelfde waarde als in het startscript. Daarnaast gebruikt de runtimebouwer die context voor `runtime.blob` (`BuildRuntimeBlob(hardwareContext, …)`, direct na r. 1407): ook de runtime op de drager hangt aan dezelfde vingerafdruk. Dat volgt uit de bron; wat iemand met alleen een kopie van `runtime.blob` (en de vingerafdruk) kan lezen of uitvoeren, is niet gemeten. Voor de patch: het debugpad mag de context niet meer vastleggen, en de vraag of `runtime.blob` dezelfde verpakte context moet gebruiken hoort bij de patch.

**3. Wanneer de app op een vaste waarde terugvalt.** `ResolveLabHardwareContextHex` (r. 227–241): eerst `VSEC_DATALENSE_HARDWARE_CONTEXT_HEX` uit de omgeving; anders de context van de drager, berekend vanaf `VSEC_DATALENSE_LAB_ROOT` (r. 260–275); lukt dat niet en draait de app op een expliciete drager (`IsExplicitCarrierRuntime`, r. 217–225: een labmap die niet onder `C:\vsec5\` ligt), dan stopt hij; **anders gebruikt hij `DefaultLabHardwareContextHex`, een vaste waarde van 28 bytes in de broncode (r. 11)**, waarvan de laatste vier bytes nul zijn. Dat gebeurt dus in de labopstelling onder `C:\vsec5\` of als `VSEC_DATALENSE_LAB_ROOT` niet gezet is. Packs die zo geschreven zijn, opent iedereen die de broncode heeft. **Bevestigt Codex' melding.**

## Gevolg voor het protocol

De bron wijkt niet af van Codex' melding. Deel A krijgt vóór de meetcode een aanvulling (in het protocol): naast de kopieën PACKS en DRIVE een waarnemer met de stick in handen maar zonder startscript, die de context herberekent uit de apparaatgegevens. Daarnaast wordt, binnen het zoeken naar de context, ook het logbestand op de pc die inricht bekeken, als de debuglog aanstond.
