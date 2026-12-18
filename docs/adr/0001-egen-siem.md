# 0001: Bygga en egen SIEM i stället för Wazuh eller ELK

Datum: 2026-12-18 · Status: accepterad

## Bakgrund
Claes vill bygga en egen SIEM- och SOC-funktion för hemmiljön. SOC-delen ska rymmas i ungefär 1 GB RAM och 50 GB disk.

## Beslut
Vi bygger en egen, lättviktig SIEM (`socd`) i stället för att använda Wazuh, ELK, Graylog eller Security Onion.

## Konsekvenser
- Färdiga lösningar bygger på Elasticsearch/OpenSearch eller MongoDB och kräver 4–16 GB RAM, så de får inte plats i budgeten ändå.
- Vi får själva skriva parsers och detektionsregler. Det är också en del av poängen, eftersom vi lär oss vad som faktiskt händer i miljön.
- Vi återanvänder det som redan finns på maskinerna (journald, rsyslog) i stället för att installera tunga agenter.
