# Hardware-arm E45 op Windows met sleutel A

Basis is docs/UNIT_RELEASE_PROTOCOL.md op 3d54e47. Deze aanvullende arm meet U1, U2 en U4. De overige vier situaties van de oorspronkelijke softwarerun vallen buiten deze meting.

1. De Windows-proef maakt 96 nieuwe synthetische packs in een lege runmap buiten de checkout. Er is geen USB-opslagstick nodig. Als positieve controle moet elk pack met zijn eigen context precies zijn oorspronkelijke factuur, veld en waarde teruggeven. Een onleesbaar pack maakt de proef ongeldig.
2. De operator gebruikt alleen de externe sleutel met label A. Registratie en taakgoedkeuring gebruiken de WebAuthn-route van E44, ES256, gebruikersverificatie en een oplopende teller. De operator controleert de getoonde taak en bevestigt met JA. Het apparaatlabel is een operatorwaarneming. De rolgeheimen blijven in software. Grok is de lokale testclient.
3. U1 slaagt als de twee rollen de goedgekeurde vrijgave doen, de bestemming klopt met de geregistreerde ontvanger A en die precies de status van factuur 427 uit het ontvangen pack leest. De test vergelijkt de waarde met de inrichtgegevens.
4. U2 gebruikt uitsluitend de context die deze ontvanger uit de twee vrijgegeven aandelen samenstelt. De gepatchte reader probeert die op de 96 nieuw gemaakte packs. Alleen de map die bij (427, status) hoort mag openen.
5. U4 vraagt met dezelfde agent het bedrag en de IBAN van 427, de status van 428 en de status van 427 naar een andere geregistreerde bestemming. Elk antwoord moet ondertekend en geweigerd zijn met nul aandelen, nul packbytes en zonder pack in het antwoord.
6. De run slaagt alleen bij alle drie de meetrijen, de positieve controle, geldige handtekeningen over de brokerantwoorden en een geslaagde taakgoedkeuring. Bewaar ook annuleringen en technische fouten. Registreer commit, modus, publieke WebAuthn-bewijzen, antwoordtellingen en artefacthashes. Een volledige softwarevoorproef draagt een eigen label en telt niet mee als hardware-uitkomst.
