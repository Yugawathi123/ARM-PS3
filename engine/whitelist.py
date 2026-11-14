import csv
from pathlib import Path
from .rules import OFFICIAL_DOMAINS, SHORTENERS, host_and_registered

SAFE_SUFFIXES = (".gov.in", ".nic.in", ".ac.in", ".edu.in")


class Whitelist:
    def __init__(self, tranco_path, top_n=10000):
        self.domains = set(OFFICIAL_DOMAINS)
        p = Path(tranco_path)
        if p.exists():
            with open(p, newline="") as f:
                for i, row in enumerate(csv.reader(f)):
                    if i >= top_n:
                        break
                    self.domains.add(row[1].strip().lower())
        else:
            print("WARNING: tranco.csv not found, whitelist = official brand domains only")
        self.domains -= SHORTENERS          # shorteners hide the real destination

    def matches(self, url):
        host, _ = host_and_registered(url)
        return bool(host) and (host in self.domains or host.endswith(SAFE_SUFFIXES))