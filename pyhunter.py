import argparse
import html
import ipaddress
import json
import math
import os
import re
import sqlite3
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

import yaml
from scapy.all import DNS, DNSQR, IP, IPv6, TCP, PcapReader


def instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def capture(path):
    with PcapReader(str(path)) as packets:
        for i, pkt in enumerate(packets, 1):
            net = pkt.getlayer(IP) or pkt.getlayer(IPv6)
            if net is None:
                continue
            base = float(pkt.time), net.src, net.dst
            if TCP in pkt and int(pkt[TCP].flags) & 18 == 2:
                yield (*base, "scan", pkt[TCP].dport, f"PCAP #{i}")
            if DNS in pkt and pkt[DNS].qr == 0 and DNSQR in pkt:
                name = pkt[DNSQR].qname.decode("ascii", "replace").lower().rstrip(".")
                yield (*base, "dns", name, f"PCAP #{i}")


def auth(path, year):
    for i, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        match = re.search(r"sshd(?:\[\d+\])?: Failed password for (?:invalid user )?(\S+) from ([\da-fA-F.:]+)", line)
        if not match:
            continue
        fields = line.split()
        if "T" in fields[0]:
            stamp, host = instant(fields[0]), fields[1]
        else:
            stamp = datetime.strptime(f"{year} {line[:15]}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
            host = fields[3]
        yield stamp, match[2], host, "ssh", match[1], f"auth.log L{i}"


def windows(xml):
    root = ET.fromstring(xml)
    if root.findtext(".//{*}EventID") != "4625":
        return
    data = {x.get("Name"): x.text for x in root.findall(".//{*}Data")}
    if data.get("LogonType") == "10" and data.get("IpAddress") not in (None, "-"):
        yield (instant(root.find(".//{*}TimeCreated").get("SystemTime")), data["IpAddress"],
               root.findtext(".//{*}Computer"), "rdp", data.get("TargetUserName"),
               "EVTX #" + root.findtext(".//{*}EventRecordID", "?"))


def detect(events, rules):
    groups = defaultdict(deque)
    for stamp, src, dst, kind, value, proof in sorted(events, key=lambda e: e[0]):
        rule = rules[kind]
        if kind == "dns":
            label = value.split(".")[0]
            if len(label) < rule["longueur"]:
                continue
            entropy = -sum((n/len(label))*math.log2(n/len(label)) for n in Counter(label).values())
            if entropy < rule["entropie"]:
                continue
        window = groups[kind, src, dst]
        while window and stamp - window[0][0] > rule["fenetre"]:
            window.popleft()
        window.append((stamp, value, proof))
        count = len({v for _, v, _ in window}) if kind == "scan" else len(window)
        if count >= rule["seuil"]:
            yield dict(heure=datetime.fromtimestamp(stamp, timezone.utc).isoformat(),
                       source=src, destination=dst, type=kind, regle=rule["id"],
                       severite=rule["severite"], technique_possible=rule["attack"],
                       nombre=count, ioc=value if kind == "dns" else src,
                       preuves=[dict(reference=p, valeur=v) for _, v, p in window])
            window.clear()


def enrich(ioc, db, online):
    hit = db.execute("select resultat from cache where ioc=?", (ioc,)).fetchone()
    if hit:
        return dict(source="cache", resultat=json.loads(hit[0]))
    if not online:
        return dict(source="hors ligne", statut="inconnu")
    try:
        ipaddress.ip_address(ioc)
        category = "ip_addresses"
    except ValueError:
        if not re.fullmatch(r"[a-z0-9.-]+", ioc):
            return dict(statut="domaine invalide")
        category = "domains"
    req = urllib.request.Request(f"https://www.virustotal.com/api/v3/{category}/{ioc}",
                                 headers={"x-apikey": os.environ["VT_API_KEY"]})
    try:
        with urllib.request.urlopen(req, timeout=8) as stream:
            stats = json.load(stream)["data"]["attributes"]["last_analysis_stats"]
    except (OSError, ValueError, KeyError) as error:
        return dict(statut="indisponible", detail=str(error))
    db.execute("insert or replace into cache values (?,?)", (ioc, json.dumps(stats)))
    db.commit()
    return dict(source="VirusTotal", resultat=stats)


def main():
    parser = argparse.ArgumentParser(description="Analyse de fichiers de laboratoire")
    for flag in ("pcap", "auth", "evtx"):
        parser.add_argument("--"+flag, type=Path)
    parser.add_argument("--year", type=int, default=datetime.now().year)
    parser.add_argument("--rules", type=Path, default=Path(__file__).with_name("rules.yaml"))
    parser.add_argument("--out", type=Path, default=Path("rapport"))
    parser.add_argument("--online", action="store_true")
    args = parser.parse_args()
    if not any((args.pcap, args.auth, args.evtx)):
        parser.error("Fournir --pcap, --auth ou --evtx")
    if args.online and not os.getenv("VT_API_KEY"):
        parser.error("Définir VT_API_KEY pour le mode en ligne")
    events = list(capture(args.pcap)) if args.pcap else []
    if args.auth:
        events.extend(auth(args.auth, args.year))
    if args.evtx and args.evtx.read_bytes()[:8] != b"ElfFile\x00":
        root = ET.parse(args.evtx).getroot()
        records = [root] if root.tag.split("}")[-1] == "Event" else root.findall("{*}Event")
        if not records:
            parser.error("Journal XML Windows sans événements")
        for record in records:
            events.extend(windows(ET.tostring(record)))
    elif args.evtx:
        from Evtx.Evtx import Evtx
        with Evtx(str(args.evtx)) as log:
            for record in log.records():
                events.extend(windows(record.xml()))
    alerts = list(detect(events, yaml.safe_load(args.rules.read_text(encoding="utf8"))))
    args.out.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(os.getenv("PYHUNTER_CACHE", str(args.out/"cache.sqlite"))) as db:
        db.execute("create table if not exists cache(ioc text primary key, resultat text)")
        results = {ioc: enrich(ioc, db, args.online) for ioc in sorted({a["ioc"] for a in alerts})}
    report = dict(evenements_analyses=len(events), alertes=alerts, enrichissement=results)
    raw = json.dumps(report, ensure_ascii=False, indent=2)
    (args.out/"rapport.json").write_text(raw, encoding="utf8")
    cards = []
    for a in alerts:
        title = html.escape(f'{a["heure"]} · {a["regle"]} · {a["type"]}')
        cards.append(f"<h2>{title}</h2><pre>{html.escape(json.dumps(a, ensure_ascii=False, indent=2))}</pre>")
    (args.out/"rapport.html").write_text('<meta charset=utf-8><title>PyHunter</title><main><h1>Rapport PyHunter</h1>'
        + f"<p>{len(events)} événements analysables · {len(alerts)} alertes</p>" + "".join(cards)
        + "<h2>Enrichissement</h2><pre>" + html.escape(json.dumps(results, ensure_ascii=False, indent=2)) + "</pre></main>", encoding="utf8")
    print(f"{len(alerts)} alertes : {args.out}")


if __name__ == "__main__":
    main()

