# ProxmoxSoc

En egenbyggd, lättviktig SIEM och SOC för hemmiljön. Den övervakar Proxmox VE och de Linux-baserade VM:ar och LXC-containrar som körs där, och ska rymmas i ungefär 1 GB RAM.

Kärnan är `socd`, en Go-binär som tar emot syslog (över TLS med klientcertifikat, eller över UDP från UniFi), lagrar händelserna i SQLite och gör dem sökbara.

```sh
make test     # tester
make build    # bin/socd-linux-amd64
socd search -since 1h -app sshd Failed
```

- [Plan och faser](docs/plan.md)
- [Driftsättning](docs/deploy.md)
- [Inventering](docs/inventory.md)
- [Arkitekturbeslut](docs/adr/)
