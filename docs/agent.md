# socd-agent

`socd-agent` skickar en dators egna loggar till socd. Den fungerar på Linux, macOS och Windows och är en enda fil utan beroenden. Agenten använder samma väg in som rsyslog: syslog över TLS med klientcertifikat till port 6514. socd behöver alltså inte ändras, och varje dator syns i socd med sitt eget certifikatnamn (`cn=<namn>`).

| System | Vad agenten läser | Hur |
|---|---|---|
| Linux | systemd-journalen | `journalctl -f -o json` |
| macOS | unified log, filtrerad på säkerhetsrelevanta poster | `log stream --style ndjson` |
| Windows | Event Log: Security, System, Defender, PowerShell, Schemaläggaren, Sysmon | Windows Event Log-API:t (`wevtapi.dll`) |

På Linux-servrar som redan skickar med rsyslog (se [deploy.md](deploy.md)) behövs inte agenten. Den passar för datorer där rsyslog inte finns eller är krångligt: Mac, Windows och Linux-datorer utan rsyslog.

## Hämta programmet

Färdiga program finns under **Releases**, och för varje ändring under **Actions → CI → senaste körningen på main → Artifacts → socd-agent**. En ny release görs under **Actions → CI → Run workflow** med en version som `v0.2.0`, eller genom att pusha en sådan tagg. Bygg själv med `make agent`, som ger:

| Fil | Dator |
|---|---|
| `socd-agent-linux-amd64`, `socd-agent-linux-arm64` | Linux (Intel/AMD, ARM) |
| `socd-agent-darwin-arm64` | Mac med Apple-chip (M1 och senare) |
| `socd-agent-darwin-amd64` | Mac med Intel |
| `socd-agent-windows-amd64.exe`, `socd-agent-windows-arm64.exe` | Windows |

## Installera

**1. Skapa ett klientcertifikat** på Proxmox-värden, ett per dator:

```sh
./deploy/pki/socd-pki.sh client claes-mac
```

Kopiera `ca.crt`, `client.crt` och `client.key` från `/root/socd-pki/claes-mac/` till datorn, till exempel med `scp`.

**2. Installera** på datorn. Kommandot kopierar programmet och certifikaten på plats, skriver konfigurationen, provar att ansluta till socd och startar agenten som tjänst.

macOS och Linux:

```sh
sudo ./socd-agent-darwin-arm64 install -server 192.168.1.20:6514 \
  -ca ca.crt -cert client.crt -key client.key
```

Windows (PowerShell som administratör):

```powershell
.\socd-agent-windows-amd64.exe install -server 192.168.1.20:6514 `
  -ca ca.crt -cert client.crt -key client.key
```

`-server` är socd-containerns adress. Ansluter du med ett namn som inte finns i socd:s servercertifikat, ange det namn som finns med `-server-name socd`.

**3. Kontrollera** i socd:

```sh
socd search -since 10m -host <datorns namn>
```

Agenten skickar `started version=… os=… sources=…` när den startar, `heartbeat …` var femte minut och `stopped reason=…` när den stoppas. socd larmar när en agent stoppas eller tystnar, se [Om agenten stängs av](#om-agenten-stängs-av).

| | Program | Konfiguration och certifikat | Läge | Agentens egen logg |
|---|---|---|---|---|
| Linux | `/usr/local/bin/socd-agent` | `/etc/socd-agent/` | `/var/lib/socd-agent/` | `journalctl -u socd-agent` |
| macOS | `/usr/local/bin/socd-agent` | `/etc/socd-agent/` | `/var/db/socd-agent/` | `/var/log/socd-agent.log` |
| Windows | `C:\Program Files\socd-agent\` | `C:\ProgramData\socd-agent\` | samma | `C:\ProgramData\socd-agent\agent.log` |

Katalogen med nyckeln kan bara läsas av root, eller på Windows av SYSTEM och administratörer. Tjänsten heter `socd-agent` (systemd och Windows) och `io.github.clbi.socd-agent` (launchd).

**Uppdatera** genom att köra `install` med det nya programmet, utan `-server`. Konfigurationen ligger kvar.

**Ta bort** med `socd-agent uninstall`. Konfiguration och certifikat ligger kvar tills du tar bort katalogen.

## Konfiguration

`agent.conf` består av rader med `nyckel = värde`. `install` skriver de första raderna; resten är valfria.

```ini
server = 192.168.1.20:6514
server-name = socd          # namnet i socd:s certifikat, om det inte är värden ovan
ca = ca.crt                 # relativt konfigurationsfilen
cert = client.crt
key = client.key
hostname = claes-mac        # standard: datorns namn, utan domän
heartbeat = 5m              # 0 stänger av

# Linux
journald = true
journald-arg = --unit=ssh   # extra argument till journalctl, kan upprepas

# macOS: NSPredicate för log stream
macos-predicate = process == "sudo" OR subsystem == "com.apple.xprotect"

# Windows: kanal, eventuellt bara vissa händelse-id. Kan upprepas.
windows-channel = Security: 4624,4625,4720
windows-channel = Microsoft-Windows-Sysmon/Operational
```

Starta om tjänsten efter en ändring: `sudo systemctl restart socd-agent`, `sudo launchctl kickstart -k system/io.github.clbi.socd-agent` eller `Restart-Service socd-agent`.

Prova en konfiguration i förgrunden med `socd-agent run -config agent.conf -v`, och anslutningen med `socd-agent test`.

### Vad som skickas som standard

**macOS:** unified log är mycket pratig, så agenten skickar bara `sshd`, `login`, `sudo` och `su`, skärmdelning, Gatekeeper (`com.apple.syspolicy.exec`), XProtect, ändringar av användare och grupper med `sysadminctl` och `dseditgroup`, och fel från `authd` (bland annat misslyckade inloggningar). `loginwindow` och `opendirectoryd` är utelämnade eftersom de loggar varje programstart och varje uppslag av en användare, flera gånger i sekunden.

**Windows:**

| Kanal | Händelse-id |
|---|---|
| Security | 1102 (loggen rensad), 4624/4625 (inloggning lyckad/misslyckad), 4648, 4740 (konto låst), 4688 (ny process, om granskning är påslagen), 4697 (tjänst installerad), 4698/4699/4702 (schemalagd uppgift), 4719 (granskningspolicy ändrad), 4720–4726 och 4738 (användarkonton), 4732/4733/4756 (gruppmedlemskap) |
| System | 104 (loggen rensad), 7045 (tjänst installerad), 7034 (tjänst kraschade), 7040 (starttyp ändrad), 1074, 6005, 6006 (avstängning och omstart) |
| Windows Defender | 1006, 1116–1119 (skadlig kod), 5001, 5007, 5010, 5012 (skyddet avstängt eller ändrat) |
| PowerShell | 4104 (script block logging) |
| Schemaläggaren | 106, 140, 141 |
| Sysmon | allt, om Sysmon är installerat |

Kanaler som inte finns på datorn hoppas över. Process- och PowerShell-loggning är avstängda i Windows som standard; slå på dem med grupprincip om du vill ha dem (**Audit Process Creation** och **Turn on PowerShell Script Block Logging**). [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) ger mer och bättre data än Security-loggen.

## Så ser händelserna ut i socd

| | `host` | `app` | `msgid` | `message` |
|---|---|---|---|---|
| Linux | datorns namn | `SYSLOG_IDENTIFIER`, t.ex. `sshd` | | journalens `MESSAGE` |
| macOS | datorns namn | processen, t.ex. `sudo` | subsystem, t.ex. `com.apple.xprotect` | `eventMessage` |
| Windows | datorns namn | providern, t.ex. `Microsoft-Windows-Security-Auditing` | händelse-id, t.ex. `4625` | `nyckel=värde`-par, se nedan |

Allvarlighetsgrad och facility följer källan: journalens `PRIORITY`, macOS `messageType` (Fault, Error, Default, Info) och Windows `Level`. Misslyckade granskningshändelser i Windows blir `warning`. Security-kanalen och inloggningsprogram på macOS får facility `authpriv`.

Windows-händelser blir en rad med fälten från händelsen, så att regler kan plocka ut dem med regex. Värden med mellanslag står inom citattecken.

```
EventID=4625 Channel=Security Audit=failure TargetUserName=claes Status=0xc000006d LogonType=3 WorkstationName="EVIL PC" IpAddress=203.0.113.9
```

Exempelregel för misslyckade Windows-inloggningar över nätverket:

```yaml
id: windows-logon-bruteforce
title: "Många misslyckade inloggningar på {{host}} från {{src_ip}}"
severity: high
where:
  msgid: "4625"
regex:
  message: 'LogonType=(3|10) .*IpAddress=(?P<src_ip>[0-9a-fA-F.:]+)'
threshold:
  count: 10
  window: 5m
  group_by: [host, src_ip]
```

Sigmas Windows-regler (`product: windows`) kan socd ännu inte köra direkt; skriv egna regler som ovan tills vidare.

## Om agenten stängs av

Det går inte att hindra någon med root eller administratörsrätt från att stänga av agenten. Däremot märks det i socd:

| Händelse | Larm | Allvarlighet |
|---|---|---|
| Agenten stoppas (`systemctl stop`, `Stop-Service`, `uninstall`) | `socd-agent-stopped`: "socd-agent stoppades på <dator>" | high |
| Agenten stoppas på macOS | samma | medium, eftersom macOS inte låter agenten skilja en avstängning av datorn från `launchctl bootout` |
| Datorn stängs av eller startas om (Linux, Windows) | inget | |
| Inget livstecken på 15 minuter, utan att agenten sagt att den stoppas | `socd-agent-silent`: "socd-agent på <dator> har tystnat" | high |

- Tystnadslarmet kommer en gång per tystnad. Det kommer även när en dator tappar nätet, och när en bärbar dator somnar utan att stänga av. Ändra gränsen med `socd serve -agent-silent-after 30m`, eller stäng av det med `0`.
- Larmen kvitteras och stängs på larmsidan som andra larm. De är inbyggda i socd och syns därför inte under **Regler**.
- Tjänsten startas om automatiskt om processen dödas eller kraschar (systemd `Restart=always`, launchd `KeepAlive`, Windows återstartsregler). Det ger inget larm, men syns som en ny `started`-rad.
- På Windows skickas också händelserna 7034 (tjänst kraschade) och 7040 (starttyp ändrad, till exempel inaktiverad) från System-loggen.

## Om socd inte nås

Agenten försöker igen med allt längre paus, upp till en minut. Under tiden läser den inte vidare, och varje källa sparar var den är i `state.json` varje gång en rad har skickats. När socd svarar igen fortsätter agenten därifrån, även efter en omstart:

- **Linux:** fortsätter från journalens markör (`--after-cursor`). Är posten borta ur journalen börjar agenten om från nu.
- **macOS:** läser ikapp med `log show` från tiden för den senast skickade posten, högst ett dygn bakåt, och följer sedan `log stream`.
- **Windows:** fortsätter från senaste händelsenumret i varje kanal. Rensas loggen börjar agenten om från början av den nya loggen.

Första gången agenten startar skickar den bara nya händelser, inte historiken.

## Felsökning

- **`certificate signed by unknown authority`:** `ca.crt` kommer inte från samma CA som socd:s servercertifikat.
- **`certificate is valid for socd, not …`:** ange `-server-name` med ett namn eller en IP som finns i servercertifikatet.
- **`remote error: tls: bad certificate`:** klientcertifikatet godtas inte av socd. Skapa det med `socd-pki.sh client`.
- **macOS: inget kommer fram:** kontrollera `/var/log/socd-agent.log`. Har programmet laddats ned med en webbläsare kan det vara spärrat av Gatekeeper; `install` tar bort spärren, men om du kör det själv först: `xattr -d com.apple.quarantine socd-agent-darwin-arm64`.
- **Windows:** `Get-Service socd-agent` och `C:\ProgramData\socd-agent\agent.log`. SmartScreen varnar för program som inte är signerade; välj **Mer info → Kör ändå**.
