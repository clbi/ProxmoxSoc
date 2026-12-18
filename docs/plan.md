# Plan: SOC för Proxmox-hemmiljön

Senast uppdaterad: 2026-12-18

## Mål

Kunna se, och bli larmad om, det som är säkerhetsmässigt intressant i hemmiljön:

1. **Proxmox-värden**: inloggningar i webbgränssnittet och SSH, ändringar i `/etc/pve`, nya eller borttagna VM:ar/containrar, misslyckade backuper, root-aktivitet.
2. **VM:ar och LXC-containrar (Linux)**: inloggningar, sudo, nya användare och SSH-nycklar, ändrade systemfiler, sårbara paket, misstänkta processer.
3. **Larm** till telefonen när något allvarligt händer, och en översikt att titta på när man vill.

Icke-mål till att börja med: Windows-klienter, full nätverks-IDS, 24/7-bevakning.

## Rekommenderad stack: Wazuh

Wazuh (SIEM + XDR, öppen källkod) täcker det mesta direkt: agenter för Linux, loggsamling, filintegritet (FIM), sårbarhetsskanning, CIS-kontroller (SCA), regler och larm, samt dashboard.

| Alternativ | Varför inte (nu) |
|---|---|
| Security Onion | Nätverksfokuserad och tung (16 GB+ RAM). Kan bli aktuell i fas 5. |
| Elastic / ELK | Mer bygga själv, detektionsregler kräver mer arbete. |
| Grafana Loki / Graylog | Bra för loggar, men saknar färdig detektion, FIM och sårbarhetsskanning. |

**Version:** Wazuh 5.0.0 släpptes 15 december 2026. Förslaget är att börja på den senaste 4.14.x (stabil, väldokumenterad) och uppgradera till 5.x när ett par patchreleaser kommit. Avgörs i fas 1.

## Arkitektur

```
            ┌──────────────── Proxmox VE-värd ────────────────┐
            │  wazuh-agent  (auth, pveproxy, tasks, /etc/pve)  │
            │                                                  │
            │  ┌─────────┐  ┌─────────┐  ┌──────────────────┐  │
            │  │ VM      │  │ LXC     │  │ SOC-VM (Wazuh)   │  │
            │  │ agent   │  │ agent   │  │ manager+indexer  │◄─┼── agenter (1514/1515)
            │  └─────────┘  └─────────┘  │ +dashboard       │  │
            │                            └────────┬─────────┘  │
            └─────────────────────────────────────┼────────────┘
                                                  ▼
                                   Larm: ntfy / Telegram / e-post
                                   (ev. Home Assistant)
```

- **SOC-VM:** Debian/Ubuntu, 4 vCPU, 8 GB RAM (helst mer), 100 GB disk. Wazuh all-in-one.
- **Nätverk:** SOC-VM:en på ett eget managementnät/VLAN om det finns. Dashboard bara nåbar internt (eller via VPN). Agenter pratar med 1514/tcp och 1515/tcp.
- **Känd svaghet:** SOC:en körs på samma värd som den övervakar. Om värden komprometteras kan loggarna manipuleras. Åtgärdas på sikt genom att skicka larm/loggkopia ut från värden (fas 6).

## Faser

### Fas 0 – Inventering (ca 1 kväll)
- Lista värd(ar), VM:ar och containrar: namn, OS, syfte, exponerade tjänster (`docs/inventory.md`).
- Vilka tjänster är nåbara från internet? Dessa prioriteras.
- Kontrollera lediga resurser på värden (RAM, disk) för SOC-VM:en.
- Bestäm larmkanal.

### Fas 1 – Grunden: SOC-VM med Wazuh (1–2 kvällar)
- Skapa VM, installera Wazuh all-in-one.
- Byt standardlösenord, sätt upp backup av VM:en i Proxmox.
- Lägg konfiguration (ossec.conf-utdrag, egna regler, decoders) i det här repot.

### Fas 2 – Agenter och loggsamling (1–2 kvällar)
- **Proxmox-värden:** Wazuh-agent (Debian-baserad). Samla in:
  - journald / `auth.log` (SSH, `pvedaemon`-inloggningar i webbgränssnittet)
  - `/var/log/pveproxy/access.log` (API/webbanrop)
  - `/var/log/pve/tasks/` (skapa/ta bort/starta VM, backupjobb)
  - auditd för root-kommandon (`execve`) – valfritt, kan ge mycket brus
- **VM:ar:** Wazuh-agent i varje VM.
- **LXC:** Agent i varje container (fungerar i unprivilegierade containrar). För små/kortlivade containrar räcker ibland värdens perspektiv.
- Automatisera agentinstallationen med Ansible (`ansible/`) så att nya maskiner kommer med direkt.

### Fas 3 – Detektion (löpande)
- **FIM** på `/etc/pve`, `/etc`, `/root/.ssh`, `~/.ssh/authorized_keys`, `/etc/sudoers*`, cron.
- **Egna regler** (`wazuh/rules/`) för Proxmox:
  - misslyckade inloggningar i webbgränssnittet (brute force)
  - lyckad root@pam-inloggning från ny IP
  - VM/CT skapad, raderad eller migrerad
  - backupjobb misslyckat
  - ny API-token eller användare i PVE
- **Sårbarhetsskanning** och **SCA** (CIS Debian/Ubuntu) på alla agenter.
- Justera bort brus efter en vecka i drift.

### Fas 4 – Larm och respons (1 kväll)
- Integration till vald kanal för larm med nivå ≥ 10 (ntfy, Telegram eller e-post).
- Ev. Home Assistant-notis via webhook.
- Active response: blockera IP efter upprepade misslyckade inloggningar (försiktigt, testa först).
- Enkel rutin: vad gör jag när larmet kommer? (`docs/runbooks/`)

### Fas 5 – Nätverk (valfritt, senare)
- Proxmox-brandväggens loggar in i Wazuh.
- Suricata på brandväggen (t.ex. OPNsense/pfSense) eller på en spegelport/brygga, med eve.json till Wazuh.
- DNS-loggar (Pi-hole/AdGuard) för att hitta misstänkta uppslag.

### Fas 6 – Drift och mognad
- Retention: t.ex. 30–90 dagar, ILM-policy i indexern.
- Kopia av larm/loggar utanför värden (annan maskin, NAS eller molnlagring).
- Testa detektionen regelbundet (t.ex. Atomic Red Team-tester, ett par SSH-bruteforce-försök).
- Månatlig genomgång: sårbarheter, SCA-resultat, uppdateringar.

## Repostruktur (förslag)

```
docs/            plan, inventering, runbooks
ansible/         installation av SOC-VM och agenter
wazuh/rules/     egna regler (Proxmox m.m.)
wazuh/decoders/  egna decoders (pveproxy, tasks)
wazuh/config/    utdrag ur ossec.conf / agent.conf
```

## Öppna frågor

1. Hur mycket RAM och disk finns ledigt på Proxmox-värden? En eller flera noder?
2. Finns VLAN/separat managementnät, och vilken brandvägg/router används?
3. Vilka tjänster är exponerade mot internet?
4. Vilken larmkanal föredras: ntfy, Telegram, e-post eller Home Assistant?
5. Ansible för automation, eller manuell installation i början?
