
import argparse
import time
import logging
import sys
import platform
from collections import defaultdict
from scapy.all import sniff, ARP, conf, get_if_list

# ---------- Argument parsing ----------
def parse_args():
    p = argparse.ArgumentParser(description="Simple ARP spoof detector")
    p.add_argument("--iface", required=True, help="Interface to sniff (name or index)")
    p.add_argument("--watch", nargs="*", default=[], help="IP(s) to watch more closely")
    p.add_argument("--alert-all", action="store_true", help="Alert on any IP->MAC change")
    p.add_argument("--logfile", default="arp_detector.log", help="Log file path")
    p.add_argument("--action", choices=["none","static-arp"], default="none",
                   help="Optional action to take on detection (use with caution). 'static-arp' attempts to add a permanent neighbor entry (Linux only)")
    p.add_argument("--expected-mac", help="If set with --watch, the expected MAC for the watched IP")
    return p.parse_args()

# ---------- Logging ----------
def setup_logging(path):
    log = logging.getLogger("arp_detector")
    log.setLevel(logging.INFO)
    fmt = logging.Formatter("[%(asctime)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    log.addHandler(sh)
    fh = logging.FileHandler(path)
    fh.setFormatter(fmt)
    log.addHandler(fh)
    return log

# ---------- Helpers ----------
def is_gratuitous(pkt):
    try:
        return pkt[ARP].op == 2 and pkt[ARP].psrc == pkt[ARP].pdst
    except Exception:
        return False

def add_static_arp_linux(ip, mac, iface, log):
    # Only for Linux; requires sudo. This makes a permanent (until reboot) neighbor entry.
    import subprocess
    try:
        subprocess.check_call(["ip", "neigh", "replace", ip, "lladdr", mac, "nud", "permanent", "dev", iface])
        log.info(f"Static ARP added: {ip} -> {mac} on {iface}")
    except Exception as e:
        log.error(f"Failed to add static ARP: {e}")

# ---------- Main handler ----------
known_map = {}      # ip -> mac
first_seen = {}     # ip -> timestamp
change_count = defaultdict(int)

def handle_arp(pkt, args, log):
    if ARP not in pkt:
        return
    a = pkt[ARP]
    ip = a.psrc
    mac = a.hwsrc
    op = a.op  # 1=request, 2=reply
    now = time.time()

    if ip not in first_seen:
        first_seen[ip] = now

    # Gratuitous ARP
    if is_gratuitous(pkt):
        log.warning(f"GRATUITOUS ARP: {ip} is claiming {mac}")

    prev = known_map.get(ip)
    if prev and prev.lower() != mac.lower():
        change_count[ip] += 1
        msg = f"ARP CHANGE: {ip} changed {prev} -> {mac} (count {change_count[ip]})"
        if args.watch and ip in args.watch:
            msg += " [WATCHED]"
        log.error(msg)

        # If expected MAC provided for a watched IP, check mismatch
        if args.expected_mac and ip in args.watch:
            if mac.lower() != args.expected_mac.lower():
                log.error(f"EXPECTED MAC MISMATCH for {ip}: expected {args.expected_mac}, got {mac}")

        # Optional action: add static ARP (Linux only)
        if args.action == "static-arp" and platform.system() == "Linux":
            # add static ARP for this IP using the previous "correct" mac if known, else skip
            target_mac = args.expected_mac or prev
            if target_mac:
                add_static_arp_linux(ip, target_mac, args.iface, log)
    else:
        # First time seeing IP or unchanged - log info for initial sighting (optional)
        if now - first_seen[ip] < 2.0:
            if op == 2:
                log.info(f"Seen ARP reply: {ip} -> {mac}")
            elif op == 1:
                log.info(f"Seen ARP request: who-has {a.pdst} (from {ip} / {mac})")

    known_map[ip] = mac

def main():
    args = parse_args()
    log = setup_logging(args.logfile)
    log.info(f"Starting arp_detector on iface={args.iface} watch={args.watch} alert_all={args.alert_all}")

    # Validate interface
    if args.iface not in get_if_list():
        log.warning(f"Interface '{args.iface}' not in system list: {get_if_list()}. You may use the index from 'tshark -D' or correct adapter name.")
        # we allow scapy to try to use it anyway

    # Start sniffing
    try:
        sniff(iface=args.iface, filter="arp", prn=lambda p: handle_arp(p, args, log), store=False)
    except PermissionError:
        log.error("Permission error: run as root/Administrator.")
    except Exception as e:
        log.error(f"Sniffer failed: {e}")

if __name__ == "__main__":
    main()
