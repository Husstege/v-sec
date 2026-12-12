# E34 op Windows met een externe FIDO2-testsleutel

Voor de geregistreerde meting geldt docs/APPROVAL_BINDING_HARDWARE_PROTOCOL.md. Commit en push de beoordeelde code en het protocol vóór de eerste hardwaremeting. Gebruik op de meet-pc een schone checkout van die commit. De launcher gebruikt bij voorkeur de geactiveerde virtuele Python-omgeving. De tellerwaarden bij registratie en bij de assertion staan in stdout.json. Bij twee nulwaarden stopt de proef met counter_unavailable.

Voor deze pc: open Start-E34.cmd in deze map. De standaard is ES256. Elke run registreert een nieuwe testcredential; de proef vraagt daarna om een afzonderlijke goedkeuring. Gebruik een sleutel met ingestelde gebruikersverificatie. Kies in Windows expliciet de externe beveiligingssleutel. De PIN hoort alleen thuis in het Windows-venster. Lees het record in de terminal en typ JA als de gegevens kloppen.

De eerste lookup vóór goedkeuring hoort te worden geweigerd. Verwacht daarna drie keer SETTLED voor de geregistreerde Grok-testconnector. Twee andere velden, GPT zonder eigen goedkeuring en een volgende statuslezing na intrekking horen elk nul aandelen en nul bytes te geven. Dit zijn lokale protocolclients voor factuur 427. De toets van een gewijzigd veld en een gewijzigde ontvanger gebruikt dezelfde assertion op een afzonderlijke verifier. De echte rollen en client verzorgen de normale vrijgave en weigeringen. Er draait geen live taalmodel mee.

Elke poging krijgt een eigen map onder ../E34-hardware-metingen met stdout.json en manifest.json, en een ondertekend brokerlog zodra de broker is gestart. Leg voor je dossier het zichtbare sleutelmodel, firmware en lokale testlabel apart vast. De native Windows-client vraagt een externe authenticator met gebruikersverificatie. Er is geen fabrikantattestatie: de gerapporteerde modus identificeert de gebruikte software-interface. Het record wordt op deze pc getoond. De proef certificeert geen tweede apparaat of onafhankelijke rolhosts.

Bij annuleren, een ontbrekende ondersteunde credential of een teller die op nul blijft stopt de route. Het dossier vermeldt de fase en de fout. Er is geen automatische software- of algoritmeterugval. De bestaande E34-eis van een oplopende teller blijft van toepassing. Kies alleen bij expliciete ondersteuning van zowel de sleutel als Windows voor Start-E34.cmd --algorithm ML-DSA-65. Het gaat dan uitsluitend om de handtekening van de beheerder.

Start-E34.cmd --check controleert Windows WebAuthn zonder registratie of ondertekening. De launcher gebruikt de lokale Codex-Python en de naast deze checkout geïnstalleerde fido2 2.2.1. Voor een zelfstandige installatie draai je vanuit de checkout met een Python-omgeving met fido2==2.2.1 en cryptography==50.0.2 het volgende commando:

    python -B -m experiments.approval_binding.hardware

De onaangepaste meetopzet van de oorspronkelijke simulatie blijft bereikbaar via experiments.approval_binding.run. De nieuwe arm gebruikt de echte klok en bestaande E34-broker. Deze nieuwe arm heeft een eigen run-ID en vervangt geen eerdere bewijsrij.
