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
first_seen:
  fields: [host, user, src_ip]     # larma första gången kombinationen syns

suppress: 30m                      # inget nytt larm för samma grupp inom den tiden
```

**Fält** som finns på varje händelse är `host`, `app`, `procid`, `msgid`, `source` (avsändarens adress, och `cn=<namn>` vid TLS), `transport`, `message`, `severity` och `facility`. Till dem kommer de namngivna grupperna från `regex`.

**Tid:** fönster och undertryckning räknas på när socd tog emot händelsen, inte på avsändarens klocka.

**Undertryckning:**
- En tröskelregel undertrycker som standard lika länge som sitt fönster.
- En enkel regel undertrycker per `host`, och bara om `suppress` är satt.
- `first_seen`-nycklar sparas i `state.db` och överlever omstarter.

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
