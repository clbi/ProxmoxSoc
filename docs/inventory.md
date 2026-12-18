# Inventering (fas 0)

Fyll i det du vet. Tabellerna styr vilka källor som kopplas in först och vilka regler vi skriver.

## Värdar

| Namn | Roll | Proxmox-version | RAM | Disk | IP | Skickar till socd |
|---|---|---|---|---|---|---|
| pve | Proxmox VE | 9.x | | | | nej |

## VM:ar och containrar

| ID | Namn | Typ (VM/LXC) | OS | Syfte | Lyssnar på | Exponerad mot internet | Skickar till socd |
|---|---|---|---|---|---|---|---|
| | caddy | LXC | | Reverse proxy | 80, 443 | ja, via NAT på UDR | nej |
| 210 | socd | LXC | Debian 13 | SIEM | 6514/tcp, 5514/udp | nej | – |

## Nätverk

| Enhet | Modell | IP | Skickar till socd |
|---|---|---|---|
| Gateway | UniFi Dream Router (UDR) | | nej |

- VLAN: inga ännu.
- Portforwards på UDR: 80 och 443 till Caddy. Fyll i om det finns fler.

## Vad vi vill upptäcka först

1. Angrepp mot Caddy: skanning, kända attacksökvägar, bruteforce mot tjänster bakom.
2. Inloggningar på Proxmox (SSH och webb), särskilt misslyckade och sådana från nya IP-adresser.
3. Ändringar i Proxmox: VM eller container skapad eller raderad, nya användare och API-tokens.
4. IDS/IPS-larm från UDR.
