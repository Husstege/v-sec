# V-SEC E60 · Developer Preview 1.2.0-preview.1

**Can an assistant check invoice 427 without seeing the bank details?** The Python example asks for payment status, then asks for status and IBAN together. The second request is refused in full.

[English guide](docs/en.md) · [Results and limits](REPORT.md) · [Python](examples/assistant.py) · [.NET](examples/administration/Program.cs) · [TypeScript](examples/planner.ts) · [OpenAPI](openapi.json) · [Licensing](LICENSING.md)

Extract the complete ZIP to a short writable path on Windows x64. With CPython 3.12 x64 and pip, run `.\start.cmd quick` in PowerShell. Use `.\start.cmd verify` for the supplied evidence. Add .NET SDK 8 and Node.js 24+ for `.\start.cmd examples` and `.\start.cmd test`. For the invoice approval exercise use the [three-terminal instructions](docs/en.md#manual-simulation). Python uses version 1.2.0a1 for this preview. The .NET and npm packages use 1.2.0-preview.1.

**Synthetic lab only.** Automatic approval in the quick demo. One account and one process hold the two logical roles. No hardware assurance, live AI model or production deployment. The E59 control is a separate simulation. Keep .runtime private.

## Nederlands

**Lokaal onderzoek met fictieve gegevens.** De Python-, .NET- en TypeScript-clients openen zelf de geselecteerde versleutelde velden. De snelle demo gebruikt automatische softwaregoedkeuring. Gebruik deze versie uitsluitend in een aparte testmap zonder echte dossiers.

## Aan de slag
1. Pak de hele ZIP uit naar een korte schrijfbare map, bijvoorbeeld `C:\Lab\E60`.
2. Gebruik Windows x64 met Python 3.12 x64 en pip. Open **START-HIER.cmd**. De eerste start installeert de meegeleverde afhankelijkheden in de lokale map `.runtime`. Er is geen beveiligingssleutel nodig.
3. Verwacht twee leveringen, 216 en 104 versleutelde bytes. Herhaling geeft `already_used`. Een gemengde aanvraag geeft `denied`.
4. Probeer daarna **launchers/3-Examples.cmd** met ook .NET 8 SDK en Node.js 24 of hoger. Voor handmatige goedkeuring zie [de ontwikkelaarshandleiding](docs/nl.md).

**[Meetrapport](RESULTATEN.md) · [Nederlands](docs/nl.md) · [English](docs/en.md) · [OpenAPI](openapi.json) · [Pakketten](packages/) · [Protocol](E60_PROTOCOL.md) · [Hardware](docs/HARDWARE.md)**

## Wat is getest?
De E60-softwareproef gebruikt één proces voor beide rollen en een vaste set taakprofielen. De aparte E59-vergelijking gebruikt de oorspronkelijke rolprocessen, gesimuleerde authenticators en een lokale relay. De hardwaremodus is voorbereid en niet uitgevoerd. Dit is geen vrijgave voor productie.

The package contains an offline Windows developer lab, a local HTTP interface, native clients and a separate verifier. Start with [English instructions](docs/en.md). Use only synthetic fixtures. No live AI provider participates.

V-SEC by Emil Husstege · [openbare bron](https://github.com/Husstege/v-sec) · [oorspronkelijke E59-kit](https://github.com/Husstege/v-sec/tree/04badc1f4455b3963ca10a201162c4e4352448e6/E59). See [provenance](LICENSING.md).
