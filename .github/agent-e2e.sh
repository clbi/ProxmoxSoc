#!/usr/bin/env bash
# End-to-end test of socd-agent on the CI machine's own OS: start socd with
# TLS, install the agent as a real service (systemd, launchd or a Windows
# service), make the OS log something, and wait for it to arrive in socd.
set -euo pipefail

os=$(go env GOOS)
ext=
[ "$os" = windows ] && ext=.exe
sudo=sudo
[ "$os" = windows ] && sudo=

work=$(mktemp -d)
go build -o "$work/socd$ext" ./cmd/socd
go build -ldflags "-X main.version=e2e" -o "$work/socd-agent$ext" ./cmd/socd-agent

# Git Bash would turn openssl's "-subj /CN=…" into a Windows path.
export MSYS2_ARG_CONV_EXCL="/CN="
export PKI_DIR="$work/pki"
bash deploy/pki/socd-pki.sh init
bash deploy/pki/socd-pki.sh server socd 127.0.0.1
bash deploy/pki/socd-pki.sh client e2e

mkdir -p "$work/data" "$work/rules"
"$work/socd$ext" serve -data "$work/data" -rules "$work/rules" \
	-tls 127.0.0.1:16514 -tcp "" -udp "" -web "" \
	-cert "$PKI_DIR/socd/server.crt" -key "$PKI_DIR/socd/server.key" \
	-client-ca "$PKI_DIR/ca.crt" >"$work/socd.log" 2>&1 &
socd_pid=$!

cleanup() {
	$sudo "$work/socd-agent$ext" uninstall || true
	kill "$socd_pid" 2>/dev/null || true
}
trap cleanup EXIT
sleep 2

$sudo "$work/socd-agent$ext" install -server 127.0.0.1:16514 \
	-ca "$PKI_DIR/e2e/ca.crt" -cert "$PKI_DIR/e2e/client.crt" -key "$PKI_DIR/e2e/client.key"

# Make the OS log something the agent's default sources pick up.
case $os in
linux)
	want="socd-e2e-$$"
	sleep 5 # the first start only reads entries newer than itself
	logger -t soctest "$want"
	;;
darwin)
	want=" sudo "
	sleep 5 # let "log stream" start
	sudo -k
	sudo /usr/bin/true
	;;
windows)
	# The default channels filter event ids; read all of Application too,
	# and check that re-running install keeps the config and restarts.
	conf="$(cygpath "${ProgramData:-C:\\ProgramData}")/socd-agent/agent.conf"
	{
		echo "windows-channel = Application"
		echo "windows-channel = Security: 4624,4625"
	} >>"$conf"
	"$work/socd-agent$ext" install -skip-test
	sleep 5
	want="EventID=999"
	eventcreate //T WARNING //ID 999 //L APPLICATION //SO socd-e2e //D "socd e2e test"
	;;
esac

search() { "$work/socd$ext" search -data "$work/data" -since 30m -limit 1000 "$@"; }
# Fail if the default sources flood socd: more than 1000 entries in the
# few minutes this test runs is far more than a quiet machine should send.
check_volume() {
	n=$(wc -l <<<"$out")
	echo "socd received $n entries"
	if [ "$n" -ge 1000 ]; then
		echo "too many entries from the default sources; top apps:"
		awk '{print $4}' <<<"$out" | sort | uniq -c | sort -rn | head
		exit 1
	fi
}
for i in $(seq 1 60); do
	# Capture first: "grep -q" closing the pipe early would fail the
	# pipeline under pipefail.
	out=$(search)
	if grep -q -- "$want" <<<"$out"; then
		echo "Found \"$want\" in socd:"
		grep -- "$want\|socd-agent" <<<"$out"
		check_volume
		grep -q "started version=e2e" <<<"$out" || { echo "agent start message missing"; exit 1; }
		# Stopping the service must tell socd.
		$sudo "$work/socd-agent$ext" uninstall
		for j in $(seq 1 15); do
			out=$(search -app socd-agent)
			if grep -q "stopped reason=" <<<"$out"; then
				grep "stopped reason=" <<<"$out"
				exit 0
			fi
			sleep 2
		done
		echo "no stopped line after uninstall"
		exit 1
	fi
	sleep 2
done
echo "\"$want\" never reached socd. socd has:"
search | tail -50
echo "--- socd log"
cat "$work/socd.log"
case $os in
linux) sudo journalctl -u socd-agent --no-pager | tail -50 ;;
darwin) sudo tail -50 /var/log/socd-agent.log ;;
windows) tail -50 "$(cygpath "${ProgramData:-C:\\ProgramData}")/socd-agent/agent.log" ;;
esac
exit 1
