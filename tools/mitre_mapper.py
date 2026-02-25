# tools/mitre_mapper.py
import json
from pathlib import Path
import re

MITRE_PATH = Path(__file__).resolve().parents[1] / "data" / "mitre_attack.json"

def load_mitre():
    if not MITRE_PATH.exists():
        return {}
    with open(MITRE_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

MITRE_DB = load_mitre()

def map_text_to_mitre(text: str, top_n=5):
    if not MITRE_DB:
        return {"error":"MITRE DB missing"}
    words = re.findall(r"[A-Za-z0-9]{4,}", text.lower())
    freq = {}
    for w in words:
        freq[w] = freq.get(w, 0) + 1
    keywords = sorted(freq.items(), key=lambda x:-x[1])[:50]
    keywords = [k for k,_ in keywords]
    matches = []
    for tid, obj in MITRE_DB.get("techniques", {}).items():
        name = obj.get("name","").lower()
        score = sum(1 for kw in keywords if kw in name)
        if score>0:
            matches.append({"id": tid, "name": obj.get("name"), "score": score})
    matches = sorted(matches, key=lambda x:-x["score"])[:top_n]
    return matches
