# E60 voor ontwikkelaars
## Installeren
Windows x64, CPython 3.12 x64 met pip. Stel in PowerShell zo nodig `$env:VSEC_PY` in op het volledige pad van python.exe. De starter kiest anders de aanwezige Codex-Python en daarna py -3.12. De Python-wheel en twintig vastgelegde afhankelijkheden worden uit het pakket geïnstalleerd. Voor de overige voorbeelden zijn .NET SDK 8 en Node.js met ondersteuning voor TypeScript nodig. Getest met .NET SDK 8.0.428 en Node 26.13.0. Gebruik een korte map en installeer geen andere pakketten in deze proefomgeving.

Open PowerShell in de uitgepakte map. Gebruik steeds `.\start.cmd`, ook als je zelf met de API wilt werken.

| Opdracht | Wat er gebeurt |
|---|---|
| `.\start.cmd check` | Controle van bestanden, Python en E59 |
| `.\start.cmd quick` | Tijdelijke softwareproef met twee ontvangers |
| `.\start.cmd examples` | Python-assistent, C#-administratie en TypeScript-planning |
| `.\start.cmd test` | Controles, SDK-vergelijking en aparte E59-simulatie |
| `.\start.cmd control` | Alleen de veertien vaste E59-beslissingen |
| `.\start.cmd verify` | Controle van opgeslagen meetstukken, inclusief eerdere mislukte pogingen |
| `.\start.cmd bench` | 25.000 gemeten taken, reken op meerdere minuten |
| `.\start.cmd scale` | Grote opslagproef, reserveer 20 GB vrije tijdelijke ruimte |
| `.\start.cmd hardware` | Afzonderlijke handmatige proef, zie [hardware](HARDWARE.md) |

## Een taak met eigen goedkeuring
1. Eerste terminal, `.\start.cmd serve`. Laat het venster open. De dienst luistert op 127.0.0.1 poort 8760.
2. Tweede terminal, `.\start.cmd assistant`. De assistent vraagt de betaalstatus van de fictieve factuur 427. De aanroep wacht maximaal vijf minuten.
3. Derde terminal, `.\start.cmd operator`. Controleer taak, velden, eigenaar en bestemming. Typ APPROVE of REVOKE. De assistent krijgt na goedkeuring PAID en bij de extra aanvraag met IBAN een weigering.
4. Stop de service met Ctrl+C. Een volgende start hergebruikt de lokale testdatabase en budgetten. De automatische demo's gebruiken steeds een nieuwe tijdelijke map.

Dit is een lokale oefening met gesimuleerde goedkeuring. Processen van hetzelfde gebruikersaccount kunnen ook bij het testmateriaal. Deel nooit de map .runtime, ook niet via Git.

## Eigen toepassing
[Python](../examples/assistant.py), [C#](../examples/administration/Program.cs) en [TypeScript](../examples/planner.ts) laten de drie routes zien. Voor een zelfstandige client installeer je het betreffende bestand uit packages met pip, NuGet of npm. Voor .NET is ook BouncyCastle.Cryptography 2.6.2 in offline beschikbaar. In TypeScript vervang je de relatieve import door 'vsec-e60'. Stel VSEC_PROFILE in op het volledige pad van één testprofiel onder .runtime/operator-lab/clients, bijvoorbeeld assistant.json. VSEC_PORT is standaard 8760.

```python
from vsec import Client
client = Client()
request = client.request("invoice_status", "00000427", ["payment_status"])
answer = client.wait_and_receive(request)
print(answer["status"], answer.get("data"))
client.close()
```

Houd dezelfde client open van aanvraag tot ontvangst. Bij een onderbreking kun je de status en het getekende ontvangstbewijs opvragen. De client bewaart de oorspronkelijke taak tijdelijk in het geheugen. Een andere client kan een al uitgegeven levering niet opnieuw ophalen. Vraag na verlies van de lokale context een nieuwe goedkeuring aan. De ontvangst is maximaal eenmaal. Een netwerkstoring na boeking kan de ontvanger zonder resultaat laten.

Het rolprofiel planner kent de velden code, days, workshop en capacity. De voorbeeldtoepassing telt de benodigde capaciteit voor tien fictieve deelnemers op. De gegenereerde planning is illustratief. De aparte generator fixtures/care.py beschrijft 500 deelnemers, 25 personeelsleden, 5 functies, 3 taken, 10 werkplaatsen en 52 weken. Alleen de planningsvelden van deelnemers zijn actief gekoppeld aan de demo. De functies zijn geen geïmplementeerd personeelsbeheer.

## Nieuwe metingen
De originele bestanden zijn via FILES.sha256 vastgelegd. Nieuwe metingen komen onder results met een eigen tijd-ID. De meegeleverde verificatie beoordeelt de oorspronkelijke hashes en kan ook nieuwe meetbestanden lezen. De hash van de distributie verandert zodra je zelf code aanpast. Maak voor eigen onderzoek een afzonderlijke ontwikkelkopie en leg de afwijkingen vast.
