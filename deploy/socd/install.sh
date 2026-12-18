#!/usr/bin/env bash
# Installerar socd i den container det körs i. Körs som root, från en katalog
# som innehåller socd (binären), socd.service och socd.default.
set -euo pipefail
cd "$(dirname "$0")"

id socd >/dev/null 2>&1 || useradd --system --home-dir /var/lib/socd --shell /usr/sbin/nologin socd

install -m 0755 socd /usr/local/bin/socd
install -m 0644 socd.service /etc/systemd/system/socd.service
if [ ! -f /etc/default/socd ]; then
	install -m 0644 socd.default /etc/default/socd
fi
install -d -m 0750 -o root -g socd /etc/socd /etc/socd/tls /etc/socd/rules
for f in /etc/socd/tls/* /etc/socd/ha-webhook; do
	[ -f "$f" ] || continue
	chgrp socd "$f"
	chmod 0640 "$f"
done

systemctl daemon-reload
systemctl enable socd >/dev/null

if [ -f /etc/socd/tls/server.crt ] && [ -f /etc/socd/tls/server.key ]; then
	systemctl restart socd
	echo "socd installerad och startad: $(/usr/local/bin/socd version)"
else
	echo "socd installerad. Lägg ca.crt, server.crt och server.key i /etc/socd/tls/ och kör: systemctl start socd"
fi
