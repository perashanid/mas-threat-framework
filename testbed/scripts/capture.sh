#!/usr/bin/env bash
# lab-capture start <run> | stop      (on siem) full packet capture of the internal lab network
set -euo pipefail
cmd="${1:?start|stop}"; run="${2:-}"
IFACE="${LAB_IFACE:-eth1}"          # the intnet adapter; check with `ip -br addr` (10.10.0.10)
PIDFILE=/run/lab-capture.pid
case "$cmd" in
  start)
    : "${run:?usage: lab-capture start <run>}"
    out="/vagrant/exports/$run/pcap"; mkdir -p "$out"
    date -u +%Y-%m-%dT%H:%M:%SZ > "/vagrant/exports/$run/run_start_utc.txt"
    nohup tcpdump -i "$IFACE" -s 0 -w "$out/run.pcap" not port 1514 and not port 1515 >/dev/null 2>&1 &
    echo $! > "$PIDFILE"; echo "capturing on $IFACE -> $out/run.pcap" ;;
  stop)
    [ -f "$PIDFILE" ] && kill "$(cat $PIDFILE)" && rm -f "$PIDFILE" && echo "capture stopped" || echo "no capture running" ;;
esac
