#!/usr/bin/env bash
# Measures dynamic record sizing over two Linux network namespaces connected by a veth pair with configurable delay, rate and packet loss.
# Namespace setup requires sudo, and both benchmark processes run as the calling user.
# The namespaces go when the script exits, normally or on HUP, INT or TERM.
#
#   drs-netns.sh <Tls.Benchmarks.dll> <output directory> [loss%:repetitions ...]     default: 0:30 1:100
#
# Samples append to drs.csv and reports to report.md in the output directory.
# Optional environment:
#   DRS_ARGS        optional client arguments after repetitions: [lengths] [idle seconds] [servers] [batch]
#   DRS_LABEL       optional sample label prefix
#   DRS_SERVER_ENV  NAME=value pairs for the server's environment
#   DRS_CONGESTION  TCP congestion control for both endpoints (defaults to the server namespace setting)
#   DRS_DELAY, DRS_RATE  per-direction netem delay and rate (defaults: 25 ms and 20 Mbit/s)
set -euo pipefail

dll=$(realpath "${1:?the path of Tls.Benchmarks.dll}")
out=$(realpath -m "${2:?an output directory}")
shift 2
runs=("$@")
if [[ ${#runs[@]} -eq 0 ]]; then
	runs=(0:30 1:100)
fi

srv=tlsdrs-srv
cli=tlsdrs-cli
srv_if=tlsdrs0
cli_if=tlsdrs1
srv_addr=10.123.0.1
cli_addr=10.123.0.2
port=4433
delay=${DRS_DELAY:-25ms}
rate=${DRS_RATE:-20mbit}
user=$(id -un)
dotnet=$(command -v dotnet)
pfx="$out/drs.pfx"
server_pid=

for name in "$srv" "$cli"; do
	if ip netns list | grep -qw -- "$name"; then
		echo "The namespace $name exists already; remove it first." >&2
		exit 1
	fi
done

cleanup() {
	if [[ -n $server_pid ]]; then
		kill "$server_pid" 2>/dev/null || true
		wait "$server_pid" 2>/dev/null || true
	fi

	sudo ip netns del "$srv" 2>/dev/null || true
	sudo ip netns del "$cli" 2>/dev/null || true
	rm -f -- "$pfx"
	echo "namespaces left: $(ip netns list | grep -E "^($srv|$cli)( |$)" | tr '\n' ' ')" >&2
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p -- "$out"

# The veth pair is made inside the namespaces, not in the one the system runs in.
sudo ip netns add "$srv"
sudo ip netns add "$cli"
sudo ip -n "$srv" link add "$srv_if" type veth peer name "$cli_if" netns "$cli"
sudo ip -n "$srv" addr add "$srv_addr/24" dev "$srv_if"
sudo ip -n "$cli" addr add "$cli_addr/24" dev "$cli_if"

# Limit segmentation offload so netem applies delay, rate and loss to individual segments.
sudo ip -n "$srv" link set "$srv_if" gso_max_segs 1 gso_max_size 1500
sudo ip -n "$cli" link set "$cli_if" gso_max_segs 1 gso_max_size 1500
for ns in "$srv" "$cli"; do
	sudo ip -n "$ns" link set lo up
done

sudo ip -n "$srv" link set "$srv_if" up
sudo ip -n "$cli" link set "$cli_if" up

shape() {
	sudo tc -n "$srv" qdisc replace dev "$srv_if" root netem delay "$delay" rate "$rate" loss "$1%" limit 10000
	sudo tc -n "$cli" qdisc replace dev "$cli_if" root netem delay "$delay" rate "$rate" loss "$1%" limit 10000
}

shape 0
sudo ip netns exec "$cli" ping -c 3 -q "$srv_addr" >&2

congestion=${DRS_CONGESTION:-$(sudo ip netns exec "$srv" cat /proc/sys/net/ipv4/tcp_congestion_control)}
read -r -a server_env <<<"${DRS_SERVER_ENV:-}"
sudo ip netns exec "$srv" sudo -u "$user" env HOME="$HOME" DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DRS_CONGESTION="$congestion" "${server_env[@]}" \
	"$dotnet" "$dll" drs-server "$srv_addr" "$port" "$pfx" >"$out/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 120); do
	if grep -q READY "$out/server.log"; then
		break
	fi

	if ! kill -0 "$server_pid" 2>/dev/null; then
		status=0
		wait "$server_pid" || status=$?
		server_pid=
		echo "The server exited with $status:" >&2
		cat "$out/server.log" >&2
		exit 1
	fi

	sleep 0.5
done

grep -q READY "$out/server.log"

read -r -a client_args <<<"${DRS_ARGS:-}"
for run in "${runs[@]}"; do
	loss=${run%%:*}
	repetitions=${run#*:}
	shape "$loss"
	sudo tc -n "$srv" qdisc show dev "$srv_if" >&2
	sudo ip netns exec "$cli" sudo -u "$user" env HOME="$HOME" DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 DRS_CONGESTION="$congestion" \
		"$dotnet" "$dll" drs "$srv_addr" "$port" "$pfx" "${DRS_LABEL:+$DRS_LABEL; }$congestion; loss $loss%" "$out/drs.csv" "$repetitions" "${client_args[@]}" | tee -a "$out/report.md"
done
