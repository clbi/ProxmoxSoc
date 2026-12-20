# Plan: egen SIEM och SOC för Proxmox-hemmiljön

Senast uppdaterad: 2026-12-18 (fas 1)

## Mål

Bygga en egen, lättviktig SIEM och SOC-funktion som övervakar:

1. **Proxmox-värden/-värdarna**: inloggningar i webbgränssnittet och SSH, ändringar i `/etc/pve`, nya eller borttagna VM:ar/containrar, nya användare och API-tokens, misslyckade backuper.
2. **Linux-VM:ar och LXC-containrar**: inloggningar, sudo, nya användare och SSH-nycklar, ändrade systemfiler, sårbara paket.
3. **Exponerade tjänster**: just nu Caddy-containern bakom NAT, som har högst prioritet.
4. **Nätverket** via UniFi-gatewayens loggar och IDS/IPS-larm.

Larm går till **Home Assistant**, som skickar push till mobilen.

## Ramar

| Ram | Värde |
|---|---|
| Resurser för SOC-delen | ca **1 GB RAM**, **50 GB disk** (en opriviligierad LXC) |
| Nätverk | UniFi i hela nätet med en UniFi Dream Router (UDR), inga VLAN än |
| Exponerat | Caddy, som körs direkt i en LXC bakom NAT |
| Språk | Go |
| Larmkanal | Home Assistant (webhook → push) |

Med 1 GB RAM går det inte att köra Elasticsearch/OpenSearch-baserade lösningar (Wazuh, ELK, Security Onion). Därför bygger vi en egen SIEM, se [ADR 0001](adr/0001-egen-siem.md).

## Arkitektur

```
 Proxmox-värd        VM / LXC (t.ex. Caddy)       UDR
 journald→rsyslog    journald→rsyslog            syslog (SIEM-läge)
 + socd-agent        + socd-agent
      │                   │                           │
      └─ syslog TCP+TLS (6514), agent HTTPS ─┘   UDP 5514
                          ▼                           │
                          ◄───────────────────────────┘
                          ▼
     ┌────────────── socd (en LXC, ≤ 1 GB RAM) ───────────────┐
     │ Ingest  →  Parsers  →  Lagring (SQLite + FTS5)          │
     │                 │                                       │
     │                 ▼                                       │
     │           Detektionsmotor (YAML-regler) → Larm ─────────┼──► Home Assistant
     │                                                         │     webhook → push
     │ Proxmox API-poller (tasks, users, tokens, cluster log)  │
     │ Webb-UI: sök, larm, källor                              │
     └─────────────────────────────────────────────────────────┘
```

### Komponenter

- **socd** – en enda Go-binär ([ADR 0002](adr/0002-go-och-sqlite.md)):
  - **Ingest:** syslog (RFC 5424/3164) över TCP med TLS, plus ett HTTP-API för agenten.
  - **Parsers:** gör om råa rader till normaliserade händelser (tid, värd, källa, typ, användare, käll-IP, utfall, rådata).
  - **Lagring:** SQLite i WAL-läge, FTS5 för fritextsök, partitionering per dag så att retention blir billig (radera gamla dagar).
  - **Detektionsmotor:** regler i YAML. Stöd för enkel matchning, tröskel inom ett tidsfönster ("5 misslyckade inloggningar på 2 min") och "första gången" ("root-inloggning från ny IP"). Sigma-regler kan köras direkt och importeras från SigmaHQ (se docs/rules.md).
  - **Larm:** deduplicering och undertryckning, sedan till HA-webhook. Allvarlighetsgrad styr om det blir push eller bara loggas.
  - **Proxmox-poller:** läser API:t med en token som bara har läsrättigheter.
  - **Webb-UI:** enkel sida för sök, larm (kvittera/stäng) och källöversikt.
  - **Självövervakning:** larmar om en källa slutar skicka (tystnad är också ett larm).
- **Loggskickning:** inbyggd `rsyslog` på varje maskin, inget extra att installera i början.
- **socd-agent:** liten Go-binär för Linux, macOS och Windows. Skickar journald, macOS unified log och Windows Event Log till socd över samma TLS-väg som rsyslog ([agent.md](agent.md)). Senare: filintegritet (FIM), paketlista för sårbarhetsmatchning och lyssnande portar.

### Budget

| Del | RAM (mål) |
|---|---|
| socd inkl. SQLite-cache | 150–300 MB |
| OS (Debian LXC) | ca 100 MB |
| Marginal | resten |

En hemmiljö skapar i storleksordningen 50–300 MB loggar per dygn. Med komprimering av äldre dagar räcker 50 GB till 90 dagars retention med god marginal. Vi mäter i fas 1 och justerar.

## Faser

Varje fas ska ge något som fungerar från början till slut.

### Fas 0 – Inventering och hotbild (1 kväll)
- Inventering av värdar, VM:ar, containrar, OS, syfte och exponering. Den ligger i det privata regelrepot, inte här.
- Hotbild: vad vill vi kunna upptäcka? Caddy först.

### Fas 1 – Samla in och söka (MVP) – kod klar, driftsättning återstår
- socd: syslog-ingest över TLS med klientcertifikat (6514/tcp) och UDP för UDR (5514/udp), lagring i SQLite med en fil per dygn, fritextsök med `socd search`, automatisk retention.
- rsyslog-vidarebefordran med diskbuffert från Proxmox-värden och Caddy-containern, samt UDR i SIEM-läge.
- Egen liten CA för certifikaten.
- Uppmätt: cirka 28 MB RSS, och 20 000 händelser tar cirka 5 MB disk.
- Instruktioner: [deploy.md](deploy.md).
- Klart när: en SSH-inloggning på Proxmox går att söka fram i socd inom några sekunder.

### Fas 2 – Parsers
- sshd, sudo, useradd/usermod, `pvedaemon`/`pveproxy`, Caddys JSON-accesslogg, UniFi.
- Testfall: riktiga (anonymiserade) loggrader under `testdata/`, och varje parser testas mot dem.

### Fas 3 – Detektion och larm till HA – motor klar, regler skrivs i det privata repot
- Regelmotor: enkla träffar, tröskel inom tidsfönster, "första gången", undertryckning ([rules.md](rules.md)).
- Regler läses från `/etc/socd/rules`, och miljöns regler ligger i ett **privat repo**. Det här repot är publikt och innehåller bara generiska exempel.
- `socd rules test` kör reglerna mot historiken innan de aktiveras.
- Larm sparas i `state.db` och skickas till en HA-webhook vid `high` och högre.
- Regelmotor och de första reglerna:
  - bruteforce mot SSH eller Proxmox-webben
  - lyckad root-inloggning från ny IP
  - Caddy: skanning (många 404:or), kända attacksökvägar (`/.env`, `/wp-admin`, `../`), toppar i 4xx/5xx
  - ny användare eller ny SSH-nyckel
  - UniFi IDS/IPS-larm
  - en källa har varit tyst längre än X minuter
- HA: webhook-automation som skickar push, med allvarlighetsgrad i notisen.
- Klart när: ett simulerat bruteforce-försök ger en push på mobilen.

### Fas 4 – Proxmox API-poller
- Händelser från API:t: VM/CT skapad, raderad eller migrerad, backupjobb misslyckat, ny användare, token eller ACL-ändring.
- Inventering hålls uppdaterad automatiskt från API:t.

### Fas 5 – socd-agent
- Klart: loggskickning från Linux (journald), macOS (unified log) och Windows (Event Log), installation som tjänst på alla tre ([agent.md](agent.md)).
- FIM på `/etc/pve`, `/etc`, `~/.ssh/authorized_keys`, `/etc/sudoers*` och cron.
- Paketlista matchas mot sårbarhetsdata (Debian Security Tracker / OSV).
- Lyssnande portar och nya processer som lyssnar.

### Fas 6 – Webb-UI och drift
- Webbgränssnitt klart: översikt, larm, regler med test mot historiken och tystnad, sök ([deploy.md](deploy.md)).
- Retention, komprimering, backup av databasen.
- Kopia av larm utanför värden (HA ligger redan utanför socd).
- Regelbundna tester: spela upp attackloggar och kontrollera att rätt larm kommer.

### Senare
- VLAN i UniFi: eget nät för management/SOC och ett DMZ för Caddy.
- Sigma-korrelationsregler, korrelation över flera källor, fler källor (DNS, Proxmox-brandväggen).
- Eventuellt en andra Proxmox-nod.

## Repostruktur

```
cmd/socd/          huvudprogrammet
cmd/socd-agent/    agenten för Linux, macOS och Windows
internal/agent/    agentens källor och skickare
internal/ingest/   mottagning (TLS, TCP, UDP)
internal/syslog/   syslog-format och inramning
internal/parse/    en parser per källa
internal/store/    SQLite
internal/rules/    regelmotor
internal/alert/    larmlagring, Home Assistant
internal/web/      webbgränssnittet
testdata/          exempelloggar
deploy/            LXC-uppsättning, rsyslog-konfig, systemd
docs/              plan, ADR:er, driftsättning, regelformat
```

## Öppna frågor

1. Ska socd köras på nuvarande Proxmox-nod eller på den nya?
2. Inventeringen fylls i i det privata regelrepot.
