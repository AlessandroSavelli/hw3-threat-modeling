import pandas as pd
from LOADER import load_and_validate, OUT_DIR

STRIDE_PROPS = {
    "Spoofing": "Authentication",
    "Tampering": "Integrity",
    "Repudiation": "Non-repudiation",
    "Information Disclosure": "Confidentiality",
    "Denial of Service": "Availability",
    "Elevation of Privilege": "Authorization",
}

def elicit_stride(data):
    net = data["network"]
    hosts = {h["id"]: h for h in net["hosts"]}
    zone_trust = {z["id"]: z["trusted"] for z in net["zones"]}
    threats = []
    tid = 1

    def add_threat(el, el_type, cat, desc, boundary):
        nonlocal tid
        threats.append({
            "id": f"TH-{tid:03d}",
            "element": el,
            "element_type": el_type,
            "stride_category": cat,
            "violated_property": STRIDE_PROPS[cat],
            "description": desc,
            "trust_boundary_crossed": boundary
        })
        tid += 1

    # 1. External Entities
    for ext in ["ext-customer", "ext-partner", "ext-employee"]:
        add_threat(ext, "External Entity", "Spoofing",
                   f"Impersonation of external actor {ext}", "internet -> dmz")
        add_threat(ext, "External Entity", "Repudiation",
                   f"External actor {ext} denies performing submitted transactions", "internet -> dmz")

    # 2. Data Flows (filtrati per attraversamento trust boundary o protocolli in chiaro)
    for f in net["data_flows"]:
        src_zone = "internet" if f["src"].startswith("ext-") else hosts[f["src"]]["zone"]
        dst_zone = hosts[f["dst"]]["zone"]
        boundary = f"{src_zone} -> {dst_zone}" if src_zone != dst_zone else "None (intra-zone)"
        cleartext = f["protocol"] in {"HTTP", "FTP", "MySQL", "PostgreSQL"}

        if src_zone != dst_zone or cleartext:
            add_threat(f["id"], "Data Flow", "Tampering",
                       f"Modification of '{f['data']}' in transit over {f['protocol']} ({f['src']}->{f['dst']})", boundary)
            if cleartext:
                add_threat(f["id"], "Data Flow", "Information Disclosure",
                           f"Sniffing of unencrypted '{f['data']}' over {f['protocol']} ({f['src']}->{f['dst']})", boundary)
            add_threat(f["id"], "Data Flow", "Denial of Service",
                       f"Flooding or disruption of flow {f['id']} ({f['protocol']})", boundary)

    # 3. Hosts (Processes & Data Stores)
    datastore_ids = {"H14", "H18", "H20", "H21", "H22"}
    for h in net["hosts"]:
        hid = h["id"]
        el_type = "Data Store" if hid in datastore_ids else "Process"
        cats = ["Tampering", "Information Disclosure", "Denial of Service"] if el_type == "Data Store" else list(STRIDE_PROPS.keys())
        if hid == "H19":
            cats.append("Repudiation")

        for cat in dict.fromkeys(cats):
            # Esclude EoP su host completamente patchato e privo di vulnerabilità/trust in ingresso
            if cat == "Elevation of Privilege" and hid == "H22":
                continue
            add_threat(
                f"{hid} ({h['name']})",
                el_type,
                cat,
                f"{cat} affecting {h['role']} in zone {h['zone']} (assets: {', '.join(h['data_assets']) or 'none'})",
                f"Zone: {h['zone']} (trusted={zone_trust[h['zone']]})"
            )

    df = pd.DataFrame(threats)
    out_file = OUT_DIR / "stride_threats.csv"
    df.to_csv(out_file, index=False)
    print(f"Task 2 completato: {len(df)} minacce STRIDE salvate in {out_file}")
    return df

if __name__ == "__main__":
    cfg = load_and_validate()
    elicit_stride(cfg)