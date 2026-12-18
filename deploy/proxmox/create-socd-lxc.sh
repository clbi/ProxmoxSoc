#!/usr/bin/env bash
# Skapar socd-containern på Proxmox-värden och installerar socd i den.
# Kör som root på värden, från repots rot, efter att du byggt binären
# (make build) och kopierat repot dit. Kör deploy/pki/socd-pki.sh init
# först om du vill att servercertifikatet skapas automatiskt.
#
# Inställningar via miljövariabler, t.ex.:
#   CTID=250 IP=192.168.1.20/24 GW=192.168.1.1 ./deploy/proxmox/create-socd-lxc.sh
set -euo pipefail

CTID="${CTID:?Ange ett ledigt container-id, t.ex. CTID=250}"
CT_HOSTNAME="${CT_HOSTNAME:-socd}"
STORAGE="${STORAGE:-local-lvm}"
TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-local}"
BRIDGE="${BRIDGE:-vmbr0}"
IP="${IP:-dhcp}"
GW="${GW:-}"
MEMORY="${MEMORY:-512}"
SWAP="${SWAP:-256}"
DISK_GB="${DISK_GB:-50}"
CORES="${CORES:-1}"
BIN="${BIN:-bin/socd-linux-amd64}"
PKI_DIR="${PKI_DIR:-/root/socd-pki}"
export PKI_DIR

[ -f "$BIN" ] || {
	echo "Hittar inte $BIN. Bygg med 'make build' först." >&2
	exit 1
}
if pct status "$CTID" >/dev/null 2>&1; then
	echo "Container $CTID finns redan. Välj ett annat CTID." >&2
	exit 1
fi

echo "==> Hämtar Debian 13-mall"
pveam update >/dev/null
TEMPLATE=$(pveam available --section system | awk '/debian-13-standard/ {print $2}' | sort -V | tail -1)
[ -n "$TEMPLATE" ] || {
	echo "Hittar ingen debian-13-standard-mall" >&2
	exit 1
}
if ! pveam list "$TEMPLATE_STORAGE" | grep -q "$TEMPLATE"; then
	pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"
fi

NET="name=eth0,bridge=$BRIDGE,ip=$IP"
if [ -n "$GW" ]; then NET="$NET,gw=$GW"; fi

echo "==> Skapar container $CTID ($CT_HOSTNAME): ${MEMORY} MB RAM, ${DISK_GB} GB disk"
pct create "$CTID" "$TEMPLATE_STORAGE:vztmpl/$TEMPLATE" \
	--hostname "$CT_HOSTNAME" \
	--memory "$MEMORY" --swap "$SWAP" --cores "$CORES" \
	--rootfs "$STORAGE:$DISK_GB" \
	--net0 "$NET" \
	--unprivileged 1 --features nesting=1 \
	--onboot 1 --ostype debian \
	--description "socd - SIEM för hemmiljön (github.com/clbi/ProxmoxSoc)"
pct start "$CTID"
sleep 5

echo "==> Kopierar socd till containern"
pct exec "$CTID" -- mkdir -p /root/socd-install /etc/socd/tls
pct push "$CTID" "$BIN" /root/socd-install/socd
for f in install.sh socd.service socd.default; do
	pct push "$CTID" "deploy/socd/$f" "/root/socd-install/$f"
done
pct exec "$CTID" -- chmod +x /root/socd-install/install.sh

if [ -f "$PKI_DIR/ca.key" ]; then
	echo "==> Skapar servercertifikat"
	CT_IP=$(pct exec "$CTID" -- hostname -I | awk '{print $1}')
	./deploy/pki/socd-pki.sh server "$CT_HOSTNAME" "$CT_IP"
	for f in ca.crt server.crt server.key; do
		pct push "$CTID" "$PKI_DIR/$CT_HOSTNAME/$f" "/etc/socd/tls/$f"
	done
else
	echo "!! Ingen CA i $PKI_DIR. Skapa certifikat enligt docs/deploy.md innan socd kan starta."
fi

echo "==> Installerar"
pct exec "$CTID" -- /root/socd-install/install.sh
echo "==> Klart. Följ docs/deploy.md för att koppla in källor."
