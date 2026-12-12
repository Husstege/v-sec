# Threat model

**Status:** Proposed evaluation scope. All guarantees below are test goals.

Protect source records, routing metadata, authorization state, key material, authenticated version information and any transient plaintext. Separate the requester, policy and activation runtime, protected storage and index, source verifier, and response or logging sinks. Document the trusted components and exactly which component can read each data class.

| Boundary | Defensive question | Evidence to collect |
|---|---|---|
| Stored data and index | What can an observer of snapshots infer about membership, equality, frequency or changes? | Storage size, layout and update leakage measured for synthetic datasets and compared with a baseline. |
| Query and response | Can an authenticated requester observe another scope, or infer protected information through repeated allowed requests, timing, volume or errors? | Output agreement, denied or cross-scope release counts, response-size and latency distributions, declared query budget and residual leakage. |
| Activation and verification | Are wrong scope, stale or revoked authorization, and stale, invalid or mismatched sources handled without a release? | Expected policy outcomes, integrity and version checks, and proof that denied requests release zero protected payload. |
| Runtime and cleanup | How much plaintext exists during use, and what persists after completion, cancellation or failure? | Counters for decrypted and resident plaintext bytes, observed lifetimes and scope, and checks for unintended persistence in logs and temporary storage. |

The first evaluation assumes that the trusted runtime, policy administration and key custody operate as specified. A compromised trusted process, hostile operating system, physical extraction and availability attacks require separately scoped evaluations. Treat access-pattern, timing, size and result leakage as potential residual risks even when stored bytes appear statistically random. Define when revocation takes effect and how it interacts with caches and in-flight work.

## Initial leakage model

Define leakage as the observations available to a named observer during the workload. For the storage observer, record index and source sizes, equality or repetition visible in stored representations, update timing and which storage regions change. For the query observer, record visible request grouping, response size, hit or miss signals, access patterns, timing and linkage across repeated queries. State what each observer already knows about the fixture and what each can observe. Keep the two observation scopes distinct when comparing systems.

Membership privacy is a separate outcome. Low-cardinality identifiers make membership signals especially consequential. The [membership-signal regression](REPRODUCIBILITY.md#membership-signal-regression) compares the same permitted observations across the chunked baseline and protected routing alternatives with fixed synthetic inputs. A key-dependent representation may limit what a storage observer without the key can infer. An allowed query path can still expose a membership signal through responses or timing. Measure these observation scopes separately and report the remaining coverage gaps.

Define runtime plaintext exposure in terms of particular components, buffers and observation windows. Record what decoded values can reach application-owned logs and temporary storage. Where the operating system, decoder or allocator is outside measurement coverage, report the gap. A runtime-specific observation cannot establish an absence of residual plaintext across platforms.

Have an independent reviewer check boundary assumptions, authorized-result correctness, leakage methodology and the strength of the paper's claims. Record any counterexample and its test conditions.

## Post-quantum migration scope

Inventory the deployed primitives for key establishment, key wrapping and source verification before making any VSEC-specific post-quantum claim. The historical CSA paper names AES-GCM and HKDF-SHA-256 and does not verify how those three roles are implemented in a current release. Treat RSA and elliptic-curve dependencies in key establishment, recipient key transport and source signatures as migration candidates. Evaluate ML-KEM for key establishment, symmetric authenticated wrapping under an appropriately derived key for data keys, and ML-DSA for signatures on source or version metadata where signatures are used. Select a reviewed protocol profile for any hybrid option, including how it prevents downgrade and verifies the intended source and version. Review symmetric primitives and their parameters separately from the migration of vulnerable public-key algorithms. This is a migration plan and makes no implementation or security guarantee. [NIST transition guidance](https://csrc.nist.gov/pubs/ir/8547/final) · [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) · [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

## VSEC-PQ-uitbreiding (onderzoeksontwerp, december 2026)

**Emil Husstege.** **Status:** voorgesteld [V]. Alle uitspraken hieronder zijn testdoelen of open hypothesen [H]. Geen ervan is geïmplementeerd [G] of gemeten [M]. Deze sectie breidt het bovenstaande dreigingsmodel uit en vervangt het niet. Zie [ARCHITECTURE_PQ.md](ARCHITECTURE_PQ.md) voor het ontwerp en de labels.

### Extra te beschermen bezittingen

- rol-aandelen en hun wraps, inclusief oude wraps in backups;
- privésleutels op de tokens;
- de ML-DSA-sleutel van de beleidsautoriteit;
- capabilities en hun nonces;
- de versietellers en budgettellers op de rol-hosts;
- de indexsleutel k_idx;
- de auditketens;
- de reservetokens en hun bewaarlocaties.

### Aanvallers per profiel

Legenda: ✔ beschermd volgens ontwerp (te verifiëren); ◐ begrensd; ✘ niet beschermd.

| # | Aanvaller | Single | Dual | High Assurance |
|---|---|---|---|---|
| T1 | Waarnemer van opslagsnapshots, zonder tokens | ✔ inhoud; ◐ index-, grootte- en updatelekkage | idem | idem |
| T2 | Harvest-now-decrypt-later met een toekomstige quantumcomputer | ✔ als elke wrap hybride is vanaf de eerste versie | ✔ | ✔ |
| T3 | Geautoriseerde, nieuwsgierige gebruiker met veel queries | ◐ budget op één host | ◐ budget op één host | ◐ budget op twee onafhankelijke hosts |
| T4 | Compromittering van de runtime | ◐ alles wat binnen het venster wordt geactiveerd | ◐ idem | ◐ idem; aandelen alleen naar een (geattesteerde) sessiesleutel |
| T5 | Compromittering van de host met ontgrendeld token | ✘ alle objecten, begrensd door tokensnelheid | ✘ bij gedeelde host met beide tokens | ◐ één host levert alleen nutteloze aandelen |
| T6 | Compromittering of samenspanning van A- en B-host | n.v.t. | ✘ | ✘ binnen het projectiedomein; ✔ ruwe data met C/C′ |
| T7 | Diefstal van één token met PIN | ✘ zonder snelle rotatie | ✔ andere rol nodig | ✔ |
| T8 | Diefstal van een token plus eerder geëxfiltreerde wraps en ciphertext | ✘ | ◐ beide rollen nodig; verversing helpt niet voor oude kopieën (ARCHITECTURE_PQ §6.4) | ◐ idem |
| T9 | Compromittering van de beleidsautoriteit | ◐ host moet nog meewerken | ◐ | ◐ beide hosts moeten meewerken; capabilities lopen via de auditketen |
| T10 | Rollback van manifest, fragment of hoststaat | ◐ handtekening plus versie in AD; snapshot-restore van de host is open | ◐ | ◐ twee onafhankelijke tellers |
| T11 | Insider bij een herstelceremonie | ◐ dubbele controle | ◐ | ◐ |
| T12 | Diefstal van de bewaarlocatie van reserves | ✘ als A′ samen met de PIN wordt bewaard | ✔ als A′ en B′ gescheiden zijn | ✔ |
| T13 | Timing, grootte en toegangspatroon | ◐ restlekkage, gemeten en benoemd | ◐ | ◐ |
| T14 | Supply chain of fout in de bètafirmware | ✘ buiten de scope, wel benoemd | ✘ | ✘ |

### Remote Physical Trust: extra aanvallers (ARCHITECTURE_PQ §3.5) [V]

| # | Aanvaller | Voorgestelde maatregel | Restrisico |
|---|---|---|---|
| T15 | Besmet apparaat van de Trust Agent (toont X, laat Y goedkeuren) | Leesbare weergave, ML-DSA-goedkeuringsbewijs, kruiscontrole tussen rollen op dezelfde opdrachthash, apart agent-apparaat | ✘ per rol: de YubiKey keurt blind goed. ◐ voor Dual en High Assurance: beide agents moeten besmet zijn. |
| T16 | Token als orakel: willekeurige ciphertexts laten decapsuleren | Alleen ciphertexts die via het ondertekende manifest aan object, versie en rol gebonden zijn | ✔ volgens ontwerp; te testen |
| T17 | Netwerkaanvaller: replay, omleiding naar een andere bestemming, MITM | Eenmalige nonce met replay-cache, korte geldigheid, antwoord ingepakt naar de bestemmingssleutel met de opdrachthash in de AD | ◐ tot het protocol formeel is geanalyseerd |
| T18 | Doorgestuurde YubiKey (USB/IP, RDP) of relay | Buiten het ontwerp. De agent stuurt geen APDU's door. | ✘ als de uitrol dit toch doet |
| T19 | Android-platform: andere apps, NFC-relay, verlies van de telefoon | Apart profiel en apparaat, PIN en touch op het token | ◐ ongetest |
| T20 | Goedkeuringsmoeheid of dwang van de rolhouder | Budgetten, tempolimieten, touch per gevoelige klasse, audit | ◐ |

### Expliciete grenzen

- **Het hardwaretoken dwingt aanwezigheid af, geen intentie.** Het kan geen capability verifiëren en heeft geen display.
- **Cumulatieve reconstructie.** Een geautoriseerd subject kan via veel toegestane queries reconstrueren. Het ontwerp begrenst en registreert dat, maar voorkomt het niet. Alleen C/C′ sluit het operationele pad af voor ruwe data.
- **Ingest.** Ingest en herberekening van projecties zien de volledige plaintext.
- **Verlies van alle tokens van één rol** betekent bewust en definitief dataverlies.

### Te verzamelen bewijs (aanvullend)

- **Tokenoperaties.** Het aantal tokenoperaties en activeringen veroorzaakt door Bloom-false-positives. Doel: 0.
- **Reconstructietijd.** De tijd tot volledige reconstructie per profiel bij T5/T6, gemeten met bètahardware.
- **Rollback.** De uitkomsten van rollbackpogingen tegen T10.
- **Plaintext bij herstel.** De plaintextbytes die tijdens herstel en rotatie worden aangeraakt.
- **Her-keying.** De blootstelling bij her-keying van historische ciphertext.
- **Runtime-geheugen.** Een geheugenonderzoek van de runtime na het afronden, annuleren of crashen van een activering.
