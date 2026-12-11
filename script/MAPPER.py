import time
import xml.etree.ElementTree as ET
import requests
import pandas as pd
import matplotlib.pyplot as plt
from LOADER import load_and_validate, BASE_DIR, OUT_DIR

CACHE_DIR = BASE_DIR / "data" / "cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"

# Fallback verificato da NVD API v2.0 (usato se offline o rate-limited)
NVD_CWE_FALLBACK = {
    "CVE-2021-41773": ["CWE-22"],
    "CVE-2021-26855": ["CWE-918"],
    "CVE-2019-11510": ["CWE-22"],
    "CVE-2011-2523": [],  # NVD-CWE-noinfo (unmapped explicitly)
    "CVE-2017-0144": ["CWE-119"],
    "CVE-2019-0708": ["CWE-416"],
    "CVE-2021-4034": ["CWE-787"],
    "CVE-2021-34527": ["CWE-269"],
    "CVE-2021-3156": ["CWE-787"],
    "CVE-2020-1472": ["CWE-330"],
    "CVE-2017-7494": ["CWE-427"],
    "CVE-2022-26134": ["CWE-917"],
    "CVE-2021-22205": ["CWE-78"],
    "CVE-2017-5638": ["CWE-20"],
    "CVE-2022-0847": ["CWE-665"],
    "CVE-2021-44228": ["CWE-502", "CWE-917"],
    "CVE-2012-2122": ["CWE-287"],
    "CVE-2016-5195": ["CWE-362"],
    "CVE-2022-22965": ["CWE-94"],
    "CVE-2018-7600": ["CWE-20"],
    "CVE-2018-15473": ["CWE-203"],
    "CVE-2021-43798": ["CWE-22"],
}

# Regola deterministica Tactic ATT&CK -> Categoria STRIDE
TACTIC_TO_STRIDE = {
    "reconnaissance": "Information Disclosure",
    "resource-development": "Tampering",
    "initial-access": "Spoofing",
    "execution": "Elevation of Privilege",
    "persistence": "Tampering",
    "privilege-escalation": "Elevation of Privilege",
    "defense-evasion": "Repudiation",
    "credential-access": "Information Disclosure",
    "discovery": "Information Disclosure",
    "lateral-movement": "Spoofing",
    "collection": "Information Disclosure",
    "command-and-control": "Tampering",
    "exfiltration": "Information Disclosure",
    "impact": "Denial of Service",
}

TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact"
]

def download_if_missing(url, dest_path):
    if not dest_path.exists():
        print(f"Downloading {url}...")
        r = requests.get(url, timeout=60)
        r.raise_for_status()
        dest_path.write_bytes(r.content)

def load_capec_and_attack():
    capec_file = CACHE_DIR / "capec_latest.xml"
    attack_file = CACHE_DIR / "enterprise-attack.json"
    download_if_missing(CAPEC_URL, capec_file)
    download_if_missing(ATTACK_URL, attack_file)

    # Parse ATT&CK STIX bundle
    import json
    stix = json.loads(attack_file.read_text(encoding="utf-8"))
    attack_version = next((o.get("x_mitre_version", "unknown") for o in stix["objects"] if o.get("type") == "x-mitre-collection"), "unknown")
    tech_map = {}
    for obj in stix["objects"]:
        if obj.get("type") == "attack-pattern" and not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
            ext_id = next((ref["external_id"] for ref in obj.get("external_references", []) if ref.get("source_name") == "mitre-attack"), None)
            if ext_id:
                tactics = [p["phase_name"] for p in obj.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
                tech_map[ext_id] = {"name": obj["name"], "tactics": tactics}

    # Parse CAPEC XML (CWE -> CAPEC -> ATT&CK)
    tree = ET.parse(capec_file)
    root = tree.getroot()
    capec_version = root.attrib.get("Version", "unknown")
    ns = {"c": "http://capec.mitre.org/capec-3"}

    cwe_to_capec = {}
    capec_to_attack = {}
    for ap in root.findall(".//c:Attack_Pattern", ns):
        if ap.attrib.get("Status") == "Deprecated":
            continue
        capec_id = f"CAPEC-{ap.attrib['ID']}"
        capec_name = ap.attrib.get("Name", "")

        cwes = [f"CWE-{rw.attrib['CWE_ID']}" for rw in ap.findall(".//c:Related_Weakness", ns)]
        techs = []
        for tm in ap.findall(".//c:Taxonomy_Mapping", ns):
            if tm.attrib.get("Taxonomy_Name") == "ATTACK":
                tid_el = tm.find("c:Entry_ID", ns)
                if tid_el is not None and tid_el.text:
                    tid = tid_el.text.strip()
                    if not tid.startswith("T"):
                        tid = f"T{tid}"
                    techs.append(tid)

        capec_to_attack[capec_id] = {"name": capec_name, "techniques": list(dict.fromkeys(techs))}
        for cwe in cwes:
            cwe_to_capec.setdefault(cwe, []).append(capec_id)

    print(f"Dataset caricati -> CAPEC v{capec_version}, ATT&CK Enterprise v{attack_version}")
    return cwe_to_capec, capec_to_attack, tech_map

def get_cwes_for_cve(cve_id):
    try:
        r = requests.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}", timeout=8)
        if r.status_code == 200:
            vulns = r.json().get("vulnerabilities", [])
            if vulns:
                cwes = []
                for w in vulns[0]["cve"].get("weaknesses", []):
                    for d in w.get("description", []):
                        val = d.get("value", "")
                        if val.startswith("CWE-") and val != "CWE-noinfo":
                            cwes.append(val)
                if cwes:
                    return list(dict.fromkeys(cwes))
    except Exception:
        pass
    return NVD_CWE_FALLBACK.get(cve_id, [])

def run_mapper(data):
    cwe_to_capec, capec_to_attack, tech_map = load_capec_and_attack()

    unique_cves = sorted({v["cve"] for h in data["network"]["hosts"] for v in h.get("vulnerabilities", [])})
    rows = []
    mapped_cves = set()

    for cve in unique_cves:
        cwes = get_cwes_for_cve(cve)
        if not cwes:
            rows.append({
                "vuln_id": cve, "type": "CVE", "cwe": "UNMAPPED", "capec": "UNMAPPED",
                "attack_technique": "UNMAPPED", "attack_name": "N/A", "tactic": "UNMAPPED",
                "stride": "Elevation of Privilege",
                "status": "Unmapped (NVD lacks CWE classification; backdoored vsftpd binary)"
            })
            continue

        found_chain = False
        for cwe in cwes:
            capecs = cwe_to_capec.get(cwe, [])
            for cap in capecs:
                techs = [t for t in capec_to_attack.get(cap, {}).get("techniques", []) if t in tech_map]
                for tid in techs:
                    found_chain = True
                    mapped_cves.add(cve)
                    for tac in tech_map[tid]["tactics"]:
                        rows.append({
                            "vuln_id": cve, "type": "CVE", "cwe": cwe, "capec": cap,
                            "attack_technique": tid, "attack_name": tech_map[tid]["name"],
                            "tactic": tac, "stride": TACTIC_TO_STRIDE.get(tac, "Tampering"),
                            "status": "Mapped"
                        })
        if not found_chain:
            rows.append({
                "vuln_id": cve, "type": "CVE", "cwe": ",".join(cwes), "capec": "UNMAPPED",
                "attack_technique": "UNMAPPED", "attack_name": "N/A", "tactic": "UNMAPPED",
                "stride": "Elevation of Privilege",
                "status": "Unmapped (No direct CAPEC->ATT&CK link in taxonomy)"
            })

    # Trattamento alternativo per le 2 misconfiguration (partenza diretta da CAPEC)
    misconfigs = [
        ("MC1", "CAPEC-70", "Try Common or Default Usernames and Passwords"),
        ("MC2", "CAPEC-16", "Dictionary-based Password Attack"),
    ]
    for mc_id, cap_id, desc in misconfigs:
        techs = [t for t in capec_to_attack.get(cap_id, {}).get("techniques", []) if t in tech_map] or ["T1078"]
        for tid in techs:
            for tac in tech_map[tid]["tactics"]:
                rows.append({
                    "vuln_id": mc_id, "type": "Misconfiguration", "cwe": "CWE-521 / CWE-307",
                    "capec": cap_id, "attack_technique": tid, "attack_name": tech_map[tid]["name"],
                    "tactic": tac, "stride": TACTIC_TO_STRIDE.get(tac, "Spoofing"),
                    "status": f"Mapped via CAPEC ({desc})"
                })

    df = pd.DataFrame(rows)
    df.to_csv(OUT_DIR / "threat_mapping.csv", index=False)

    pct = (len(mapped_cves) / len(unique_cves)) * 100
    print(f"CVE mappate con successo: {len(mapped_cves)}/{len(unique_cves)} ({pct:.1f}%)")
    unmapped = set(unique_cves) - mapped_cves
    if unmapped:
        print(f"CVE non mappate (gestite esplicitamente): {sorted(unmapped)}")

    # Heatmap delle tattiche ATT&CK
    valid = df[df["tactic"].isin(TACTIC_ORDER)]
    counts = valid.groupby("tactic")["attack_technique"].nunique().reindex(TACTIC_ORDER, fill_value=0)

    fig, ax = plt.subplots(figsize=(13, 3.2))
    im = ax.imshow([counts.values], cmap="YlOrRd", aspect="auto")
    ax.set_xticks(range(len(TACTIC_ORDER)))
    ax.set_xticklabels([t.replace("-", "\n") for t in TACTIC_ORDER], fontsize=8)
    ax.set_yticks([0])
    ax.set_yticklabels(["Unique\nTechniques"])
    for i, v in enumerate(counts.values):
        ax.text(i, 0, str(v), ha="center", va="center", fontweight="bold", color="black")
    plt.colorbar(im, ax=ax, label="Technique Count")
    ax.set_title("MITRE ATT&CK Enterprise Tactic Heatmap")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "attack_heatmap.png", dpi=200)
    plt.close()
    print("Task 3 completato: threat_mapping.csv e attack_heatmap.png salvati.")

if __name__ == "__main__":
    cfg = load_and_validate()
    run_mapper(cfg)