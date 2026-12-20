#!/usr/bin/env bash
# lab-collect-mail <run>     (on lnx01) copy delivered lab mail (Maildir) into the run export
set -euo pipefail
run="${1:?usage: lab-collect-mail <run>}"
out="/vagrant/exports/$run/mail"; mkdir -p "$out"
for home in /home/*; do
  u="$(basename "$home")"
  [ -d "$home/Maildir" ] && mkdir -p "$out/$u" && cp -r "$home/Maildir/new" "$home/Maildir/cur" "$out/$u/" 2>/dev/null || true
done
echo "mail -> $out"
