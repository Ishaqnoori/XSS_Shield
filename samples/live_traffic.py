"""
Live traffic for showing Attacker Watch: replays a sample access log into a log file, line by line, the way a
web server writes it while visitors arrive. Nothing is sent to any website: it only writes a local file.

  1. In the dashboard, Attacker watch -> "Your access logs": site https://www.example-college.ac.in/ and the
     log file path this script prints, then "Follow this log".
  2. Press Enter here. Normal visitors arrive; a scanner tool scouts the site; then a visitor with a normal
     browser looks around, tries test inputs on the search box and finally sends an XSS payload.
     Watch the visitors move Normal -> Scouting -> Testing -> Attacking (the page refreshes every 3 seconds).

Run:  python samples/live_traffic.py                      (replays attack_access.log in about 2 minutes)
      python samples/live_traffic.py --speed 16           (faster: about 1 minute)
      python samples/live_traffic.py --source normal_access.log
Every run gives the visitors new addresses (documentation range), so each demo starts from "Normal".
"""
import os
import random
import re
import sys
import time
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
LINE_TIME = re.compile(r"\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}) ([+-]\d{4})\]")
TEST_VISITORS = {"198.51.100.7": "scanner tool", "198.51.100.23": "visitor with a normal browser"}


def arg(name, default):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


def main():
    source = os.path.join(HERE, arg("--source", "attack_access.log"))
    target = os.path.abspath(arg("--log", os.path.join(HERE, "live_access.log")))
    speed = float(arg("--speed", "8"))
    lines = [l.rstrip("\n") for l in open(source, encoding="utf-8") if l.strip()]
    times = [datetime.strptime(LINE_TIME.search(l).group(1), "%d/%b/%Y:%H:%M:%S") for l in lines]
    span = (times[-1] - times[0]).total_seconds()
    open(target, "w", encoding="utf-8").close()                     # start from an empty log
    print(f"Log file to follow in Attacker watch:\n  {target}\n")
    print(f"{len(lines)} requests from {source.split(os.sep)[-1]}, replayed in about {span / speed:.0f} seconds.")
    if "--no-wait" not in sys.argv:
        input("Register the log in the dashboard, then press Enter to start... ")

    rng = random.Random()
    new_ip = {}
    for ip in dict.fromkeys(l.split(" ", 1)[0] for l in lines):    # fresh addresses every run, same /24
        new_ip[ip] = f"{ip.rsplit('.', 1)[0]}.{rng.randint(1, 254)}"
    base = datetime.now() - timedelta(seconds=span)                  # the last request is "now"
    announced = set()
    with open(target, "a", encoding="utf-8", newline="\n") as log:
        for i, (l, t) in enumerate(zip(lines, times)):
            if i:
                time.sleep(min((t - times[i - 1]).total_seconds() / speed, 4))
            ip = l.split(" ", 1)[0]
            stamp = (base + (t - times[0])).strftime("%d/%b/%Y:%H:%M:%S")
            log.write(LINE_TIME.sub(lambda m: f"[{stamp} {m.group(2)}]", new_ip[ip] + l[len(ip):], count=1) + "\n")
            log.flush()
            if ip in TEST_VISITORS and ip not in announced:
                announced.add(ip)
                print(f"  {datetime.now():%H:%M:%S}  the {TEST_VISITORS[ip]} arrives ({new_ip[ip]})")
            elif ip == "198.51.100.23" and "%3Cscript" in l:
                print(f"  {datetime.now():%H:%M:%S}  ... and sends an XSS payload")
    print(f"\nDone: {len(lines)} requests written. Run again for a fresh demo.")


if __name__ == "__main__":
    main()
