#!/bin/sh
# Hämtar månadens DB-IP Lite (stad, CC BY 4.0) till socd:s världskarta.
# Kör i socd-containern som root, t.ex. månadsvis från cron:
#   17 4 3 * * /usr/local/sbin/update-geoip.sh
# socd läser in den nya filen inom en minut, utan omstart.
set -eu
dest=${1:-/var/lib/socd/geoip.mmdb}
month=$(date -u +%Y-%m)
url="https://download.db-ip.com/free/dbip-city-lite-$month.mmdb.gz"
tmp=$(mktemp "$dest.XXXXXX")
trap 'rm -f "$tmp"' EXIT
if ! curl -fsSL "$url" | gunzip > "$tmp"; then
	# Månadens fil publiceras första dagarna; ta förra månadens så länge.
	month=$(date -u -d "$(date -u +%Y-%m-01) -1 day" +%Y-%m)
	curl -fsSL "https://download.db-ip.com/free/dbip-city-lite-$month.mmdb.gz" | gunzip > "$tmp"
fi
chown socd:socd "$tmp"
chmod 0640 "$tmp"
mv "$tmp" "$dest"
trap - EXIT
echo "geoip: $dest från DB-IP $month"
