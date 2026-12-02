import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

import yaml
from flask import Flask, abort, redirect, render_template, request, send_from_directory

BASE = Path(__file__).resolve().parent
DATA = BASE / "analyses"
app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=16*1024*1024, TRUSTED_HOSTS=["localhost","127.0.0.1"])
TOKEN = secrets.token_urlsafe(32)

@app.get("/")
def home():
    runs = sorted(DATA.glob("*/rapport.json"), key=lambda p:p.stat().st_mtime, reverse=True)
    active = request.args.get("id")
    path = next((p for p in runs if p.parent.name == active), None) if active else (runs[0] if runs else BASE/"rapport/rapport.json")
    if not path:
        abort(404)
    return render_template("home.html", report=json.loads(path.read_text(encoding="utf8")), active=path.parent.name, runs=runs, token=TOKEN, rules=(BASE/"rules.yaml").read_text(), configured=bool(os.getenv("VT_API_KEY")), error=request.args.get("error"))

@app.get("/exemples/<name>")
def sample(name):
    if name not in {"scenario.pcap","auth.log","normal.pcap","normal.log","rdp.xml"}:
        abort(404)
    return send_from_directory(BASE/"demo", name, as_attachment=True)

@app.post("/analyse")
def analyse():
    if request.form.get("token") != TOKEN:
        abort(403)
    key = request.form.get("key","").strip() or os.getenv("VT_API_KEY","")
    online = "online" in request.form
    if online and not key:
        return redirect("/?error=Clé+VirusTotal+requise")
    ident = uuid4().hex
    folder = DATA/ident
    folder.mkdir(parents=True)
    args = [sys.executable,str(BASE/"pyhunter.py"),"--out",str(folder)]
    try:
        raw = request.form["rules"]
        rules = yaml.safe_load(raw)
        for name in ("scan","ssh","rdp","dns"):
            rule = rules[name]
            for field in ("seuil","fenetre"):
                if type(rule[field]) != int or rule[field]<1:
                    raise ValueError()
            for field in ("id","attack","severite"):
                if not isinstance(rule[field],str):
                    raise ValueError()
        if not 0 <= rules["dns"]["entropie"] <= 8 or rules["dns"]["longueur"] < 1:
            raise ValueError()
        (folder/"rules.yaml").write_text(raw,encoding="utf8")
        args += ["--rules",str(folder/"rules.yaml")]
    except (ValueError,TypeError,KeyError,yaml.YAMLError):
        return redirect("/?error=Vérifie+les+champs+des+règles+YAML")
    if request.form.get("mode") == "demo":
        args += ["--pcap",str(BASE/"demo/scenario.pcap"),"--auth",str(BASE/"demo/auth.log")]
    else:
        for name in ("pcap","auth","evtx"):
            upload = request.files.get(name)
            if upload and upload.filename:
                upload.save(folder/name)
                args += ["--"+name,str(folder/name)]
        if "--pcap" not in args and "--auth" not in args and "--evtx" not in args:
            return redirect("/?error=Sélectionne+un+fichier+de+laboratoire")
    if online:
        args.append("--online")
    try:
        subprocess.run(args,env={**os.environ,"VT_API_KEY":key,"PYHUNTER_CACHE":str(DATA/"cache.sqlite")},capture_output=True,timeout=180,check=True)
    except (subprocess.SubprocessError,OSError):
        return redirect("/?error=Analyse+interrompue.+Vérifie+le+format+des+fichiers+et+les+dépendances.")
    return redirect("/?id="+ident)

@app.get("/export/<ident>/<fmt>")
def export(ident,fmt):
    if fmt not in ("html","json") or (ident!="rapport" and (len(ident)!=32 or any(c not in "0123456789abcdef" for c in ident))):
        abort(404)
    return send_from_directory(BASE/"rapport" if ident=="rapport" else DATA/ident,"rapport."+fmt,as_attachment=True)

if __name__ == "__main__":
    app.run(host="127.0.0.1",port=8766)
