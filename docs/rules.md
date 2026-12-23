# Regler

socd läser detektionsregler från en katalog, som standard `/etc/socd/rules`. Den läser alla `*.yml`- och `*.yaml`-filer, även i underkataloger. Reglerna ligger inte i det här repot: varje miljö håller sina egna, gärna i ett privat repo. Exemplen här och i `testdata/rules/` är generiska.

Ladda om reglerna utan omstart med `systemctl reload socd`, som skickar SIGHUP. Om en regel är ogiltig ligger de gamla reglerna kvar, och felet loggas.

## Format

```yaml
id: ssh-bruteforce                 # unikt; a-z, 0-9, . _ -
title: "SSH-bruteforce mot {{host}} från {{src_ip}}"   # {{fält}} ersätts
description: Fritext om vad regeln betyder och vad man gör.
severity: high                     # info, low, medium, high, critical
disabled: false
tags: [ssh, bruteforce]

where:                             # fältet måste vara exakt ett av värdena
  app: sshd                        # eller en lista: [useradd, adduser]
regex:                             # fältet måste matcha; namngivna grupper blir fält
  message: '^Failed password .* from (?P<src_ip>\S+)'
exclude:                           # fältet får inte matcha
  message: 'from 192\.168\.1\.10 '

# Högst ett av threshold och first_seen. Utan dem larmar varje träff.
threshold:
  count: 5                         # så många träffar ...
  window: 2m                       # ... inom det här fönstret ...
  group_by: [host, src_ip]         # ... med samma värden på de här fälten
  distinct: user                   # valfritt: räkna olika värden på fältet, inte händelser
first_seen:
  fields: [host, user, src_ip]     # larma första gången kombinationen syns

suppress: 30m                      # inget nytt larm för samma grupp inom den tiden

block:                             # valfritt: spärra adressen i WAF:en utan att fråga
  field: src_ip                    # fältet med adressen; måste finnas i group_by
  for: 1h                          # 1m till 168h
```

**Fält** som finns på varje händelse är `host`, `app`, `procid`, `msgid`, `source` (avsändarens adress, och `cn=<namn>` vid TLS), `transport`, `message`, `severity` och `facility`. Till dem kommer de namngivna grupperna från `regex`.

**Tid:** fönster och undertryckning räknas på när socd tog emot händelsen, inte på avsändarens klocka.

**Undertryckning:**
- En tröskelregel undertrycker som standard lika länge som sitt fönster.
- En enkel regel undertrycker per `host`, och bara om `suppress` är satt.
- `first_seen`-nycklar sparas i `state.db` och överlever omstarter.

## Automatisk spärr

Med `block` spärrar socd adressen i den anslutna [SelfImprovingWAF](deploy.md#waf), i alla appar, så fort regeln larmar. Det händer bara för regler som har `block`.

```yaml
threshold: {count: 10, distinct: path, window: 5m, group_by: [client_ip]}
suppress: 1h
block: {field: client_ip, for: 1h}
```

- Regeln måste ha `threshold`, så att en enda händelse aldrig räcker. `suppress` får inte vara längre än spärren, för då skulle den som fortsätter efteråt inte spärras igen.
- Räkna hellre olika värden (`distinct`) än händelser. En vanlig besökare kan fråga efter samma saknade fil många gånger.
- För IPv6 spärras hela /64-nätet, eftersom en besökare kan byta adress inom det.
- De här spärras aldrig: privata adresser, Cloudflares nät, adresserna i `-web-trusted-proxies` och `-never-block`, och adresser som någon har varit inloggad i socd från de senaste 30 dagarna.
- `-never-block` tar adresser, nät och namn, till exempel `-never-block 192.0.2.7,hemma.example.com`. Namn slås upp inför varje spärr, så ett dynamiskt DNS-namn för hemmet följer med när adressen ändras. Går namnet inte att slå upp görs ingen spärr, och larmet säger det.
- En spärr som redan finns och varar minst lika länge ändras inte.
- Larmet visar om adressen spärrades, till när, och varför om det inte gick. Ta bort spärren där eller under **WAF → Blocked addresses**. Svarar inte WAF:en försöker socd tre gånger.
- Varje försök blir en händelse med `app: socd-web`: `waf automatic block placed: …`, eller `covered`, `skipped` eller `failed`.
- Prova regeln med `socd rules test` först. Det spärrar ingenting.

En äldre socd känner inte till `block` och `distinct` och avvisar då hela regeluppsättningen. Uppgradera socd innan reglerna läggs in.

## Verktyg

```sh
socd rules check -rules /etc/socd/rules          # validera och lista
socd rules test  -rules ./rules -since 72h       # kör reglerna mot lagrade händelser
socd rules test  -rules ./rules -rule ssh-bruteforce -since 7d
socd alerts                                      # öppna larm
socd alerts -status all -min-severity high
socd alerts -ack 12                              # kvittera
```

`rules test` ändrar ingenting. Den kör reglerna mot historiken och visar vilka larm som skulle ha kommit, så att du kan se hur mycket brus en ny regel ger innan den aktiveras.

## Sigma-regler

socd kan köra [Sigma](https://sigmahq.io)-regler direkt. Sigma är det öppna standardformatet för detektionsregler, och [SigmaHQ](https://github.com/SigmaHQ/sigma) har tusentals färdiga regler. Lägg Sigma-filerna oförändrade i regelkatalogen bredvid socd:s egna regler. En fil räknas som Sigma om den har `detection` eller `logsource`.

Importera de regler som socd kan köra:

```sh
git clone --depth 1 https://github.com/SigmaHQ/sigma
socd sigma import -dry-run sigma/rules sigma/rules-emerging-threats   # se vad som går
socd sigma import -out rules/sigma -min-level medium sigma/rules sigma/rules-emerging-threats
socd rules test -rules rules -since 7d                                # hur mycket larmar de?
```

`sigma import` kopierar bara regler vars loggkälla socd tar emot och som går att tolka, och skriver en sammanfattning över vad som hoppades över och varför. De flesta SigmaHQ-regler gäller Windows eller molntjänster och hoppas över.

| Sigma `logsource` | Matchar socd-händelser med `app` |
|---|---|
| `product: linux` (utan service) och `service: syslog` | alla |
| `service: sshd` | `sshd`, `sshd-session` |
| `service: auth` | sshd, sudo, su, login, useradd, usermod, passwd m.fl. |
| `service: sudo`, `cron`, `clamav`, `vsftpd`, `guacamole` | motsvarande program |
| `service: auditd` | `auditd`, `audisp-syslog`, `audit`, `kernel` (kräver auditd på värden) |
| `category: webserver` | `caddy`, `nginx`, `apache2`, `httpd` |

Fält slås upp i den här ordningen: socd:s egna fält (`host`, `app`, `message` …), JSON i meddelandet (Caddys accesslogg, med punktnotation som `request.uri`), och sist `nyckel=värde`-par (auditd, AppArmor). Webbserverfälten i Sigma (`cs-method`, `c-uri`, `cs-uri-query`, `sc-status`, `c-ip`, `cs-user-agent` …) mappas mot Caddys JSON-fält. auditd hex-kodar argument med mellanslag, och socd avkodar dem.

Stöds: nyckelord, fältvillkor, listor, jokertecken `*` och `?`, `and`/`or`/`not`, parenteser, `1 of`/`all of` med mönster och `them`, och modifierarna `contains`, `startswith`, `endswith`, `all`, `re` (med `i`, `m`, `s`), `cased`, `cidr`, `exists`, `lt`/`lte`/`gt`/`gte`, `base64`, `base64offset` och `windash`. Jämförelser är skiftlägesokänsliga som Sigma kräver.

Stöds inte: korrelationsregler, gamla aggregeringar (`| count() > 5`, `timeframe`) och modifierare som `wide`/`utf16` och `expand`. Sådana filer ger ett tydligt fel.

Sigma-nivån `level` blir socd:s `severity` (`informational` blir `info`). Regler med status `deprecated` eller `unsupported` läses in men är avstängda. Id i socd blir filnamnet, t.ex. `lnx_sshd_susp_ssh`. Titeln får värden efter sig, och för webbserverregler även klientadressen.

En Sigma-regel larmar på varje träff, men högst en gång i timmen per värd, så att en skanning inte översvämmar Home Assistant. Vill du ändra det, eller använda tröskel och first_seen, lägg till socd:s egna attribut `socd:` i Sigma-filen. Sigma tillåter egna attribut, så filen är fortfarande giltig Sigma:

```yaml
socd:
  id: web-sqli               # annat id än filnamnet
  title: "SQL-injektion från {{c-ip}}"
  severity: high             # skriver över level
  suppress: 6h               # eller 0s via threshold/first_seen
  regex:                     # plocka ut fält för gruppering
    message: '"client_ip":"(?P<client_ip>[^"]+)"'
  threshold: {count: 5, window: 10m, group_by: [client_ip]}
  where: {host: [caddy]}     # begränsa vidare
```

SigmaHQ:s regler har licensen [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Behåll `author` och `references` i filerna när du kopierar dem.

## Larm till Home Assistant

Lägg webhook-adressen i `/etc/socd/ha-webhook` med rättigheterna `0640 root:socd`. Adressen innehåller ett hemligt id, så den ska inte ligga i git. socd skickar larm med `severity` på minst `-ha-min-severity` (standard `high`) som JSON:

```json
{"id": 1, "rule": "ssh-bruteforce", "title": "SSH-bruteforce mot pve från 203.0.113.7",
 "severity": "high", "time": "...", "host": "pve", "count": 5,
 "fields": {"src_ip": "203.0.113.7", "...": "..."}, "sample": "Failed password ..."}
```

Ett exempel på automation i Home Assistant:

```yaml
triggers:
  - trigger: webhook
    webhook_id: !secret socd_webhook_id
    allowed_methods: [POST]
    local_only: true
actions:
  - action: notify.mobile_app_din_telefon
    data:
      title: "SOC: {{ trigger.json.severity | upper }}"
      message: "{{ trigger.json.title }}"
```

Om Home Assistant inte svarar försöker socd igen upp till fem gånger. Larmet sparas alltid, oavsett om pushen går fram.
