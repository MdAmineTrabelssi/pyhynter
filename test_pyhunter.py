from pathlib import Path
import yaml
from pyhunter import detect, capture, auth, windows

rules = yaml.safe_load(Path("rules.yaml").read_text())

def test_scenario():
    events = list(capture("demo/scenario.pcap")) + list(auth(Path("demo/auth.log"), 2026))
    alerts = list(detect(events, rules))
    assert [(a["type"], a["nombre"]) for a in alerts] == [("scan",5),("dns",1),("ssh",10)]

def test_outside_window():
    assert not list(detect([(i*61,"src","dst","ssh","alice",str(i)) for i in range(12)], rules))

def test_retransmissions():
    assert not list(detect([(i,"src","dst","scan",22,str(i)) for i in range(12)], rules))

def test_rdp():
    xml = '<Event><System><EventID>4625</EventID><Computer>lab</Computer><TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System><EventData><Data Name="LogonType">10</Data><Data Name="IpAddress">192.0.2.3</Data></EventData></Event>'
    assert list(detect(list(windows(xml))*10, rules))[0]["regle"] == "BF-002"
