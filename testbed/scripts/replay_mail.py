"""Replay e-mails (.eml files) into the lab mail server, re-addressed to a lab mailbox.

Used to deliver the e-mail part of a scenario: messages from the public research corpora the e-mail
model was evaluated on (test split only), or benign newsletters, into lnx01's postfix.
Only private lab addresses are accepted, so this cannot send mail outside the lab.

    python3 replay_mail.py --to alice@lab.local --dir samples/phish --n 1
"""
import argparse
import email
import email.policy
import ipaddress
import random
import smtplib
import socket
import time
from email.utils import formatdate, make_msgid
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--dir", type=Path, required=True)
ap.add_argument("--to", required=True, help="lab mailbox, e.g. alice@lab.local")
ap.add_argument("--server", default="10.10.0.31")
ap.add_argument("--n", type=int, default=1)
ap.add_argument("--gap", type=float, default=5.0, help="seconds between messages")
ap.add_argument("--seed", type=int, default=0)
a = ap.parse_args()

if not a.to.endswith("@lab.local"):
    raise SystemExit("refusing: --to must be a @lab.local mailbox")
if not ipaddress.ip_address(socket.gethostbyname(a.server)).is_private:
    raise SystemExit("refusing: --server must be a private (lab) address")

files = sorted(p for p in a.dir.rglob("*") if p.is_file())
random.Random(a.seed).shuffle(files)
with smtplib.SMTP(a.server, 25, timeout=30) as smtp:
    for p in files[: a.n]:
        msg = email.message_from_bytes(p.read_bytes(), policy=email.policy.default)
        for h in ("To", "Cc", "Bcc", "Date", "Message-ID", "Received"):
            del msg[h]
        msg["To"], msg["Date"], msg["Message-ID"] = a.to, formatdate(usegmt=True), make_msgid(domain="lab.local")
        sender = email.utils.parseaddr(str(msg.get("From", "")))[1] or "sender@example.org"
        smtp.send_message(msg, from_addr=sender, to_addrs=[a.to])
        print(f"delivered {p.name} -> {a.to}")
        time.sleep(a.gap)
