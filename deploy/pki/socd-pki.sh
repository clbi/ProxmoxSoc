#!/usr/bin/env bash
# En liten egen CA för socd. Kör på Proxmox-värden (eller din dator) och
# låt CA-nyckeln stanna där, inte i socd-containern.
#
#   socd-pki.sh init                     skapa CA
#   socd-pki.sh server <namn> [ip ...]   servercertifikat för socd
#   socd-pki.sh client <namn>            klientcertifikat för en maskin som skickar loggar
#
# Filerna hamnar i $PKI_DIR (standard /root/socd-pki).
set -euo pipefail

PKI_DIR="${PKI_DIR:-/root/socd-pki}"
DAYS_CA=3650
DAYS_CERT=825

usage() {
	sed -n '2,10p' "$0"
	exit 2
}

init() {
	mkdir -p "$PKI_DIR"
	chmod 700 "$PKI_DIR"
	if [ -f "$PKI_DIR/ca.key" ]; then
		echo "CA finns redan i $PKI_DIR" >&2
		exit 1
	fi
	openssl ecparam -name prime256v1 -genkey -noout -out "$PKI_DIR/ca.key"
	chmod 600 "$PKI_DIR/ca.key"
	openssl req -x509 -new -key "$PKI_DIR/ca.key" -sha256 -days "$DAYS_CA" \
		-subj "/CN=socd home CA" -out "$PKI_DIR/ca.crt" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign,cRLSign"
	echo "CA skapad: $PKI_DIR/ca.crt"
}

issue() {
	local kind=$1 name=$2
	shift 2
	[ -f "$PKI_DIR/ca.key" ] || {
		echo "Kör '$0 init' först" >&2
		exit 1
	}
	local dir="$PKI_DIR/$name"
	mkdir -p "$dir"
	local san="DNS:$name" eku=clientAuth
	if [ "$kind" = server ]; then
		eku=serverAuth
		for ip in "$@"; do san="$san,IP:$ip"; done
	fi
	openssl ecparam -name prime256v1 -genkey -noout -out "$dir/$kind.key"
	chmod 600 "$dir/$kind.key"
	# A real file rather than <(...), which openssl from Git for Windows
	# cannot open.
	local ext="$dir/$kind.ext"
	printf 'subjectAltName=%s\nextendedKeyUsage=%s\nkeyUsage=critical,digitalSignature\n' "$san" "$eku" >"$ext"
	openssl req -new -key "$dir/$kind.key" -subj "/CN=$name" |
		openssl x509 -req -CA "$PKI_DIR/ca.crt" -CAkey "$PKI_DIR/ca.key" \
			-CAcreateserial -days "$DAYS_CERT" -sha256 -out "$dir/$kind.crt" \
			-extfile "$ext"
	rm -f "$ext"
	cp "$PKI_DIR/ca.crt" "$dir/ca.crt"
	echo "Certifikat skapat i $dir/"
}

case "${1:-}" in
init) init ;;
server)
	[ $# -ge 2 ] || usage
	shift
	issue server "$@"
	;;
client)
	[ $# -eq 2 ] || usage
	issue client "$2"
	;;
*) usage ;;
esac
