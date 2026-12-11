import json
from pathlib import Path
import pandas as pd
import networkx as nx
import matplotlib.pyplot as plt
import matplotlib.patches as patches

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = BASE_DIR / "data" / "network.json"
OUT_DIR = BASE_DIR / "output"
OUT_DIR.mkdir(exist_ok=True)

def load_and_validate(path=DATA_PATH):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    for k in ["network", "attacker_scenarios", "goals", "mitigations"]:
        if k not in data:
            raise ValueError(f"Schema error: missing top-level key '{k}'")

    net = data["network"]
    for k in ["zones", "hosts", "firewall_rules", "trust_relations", "data_flows"]:
        if k not in net or not isinstance(net[k], list):
            raise ValueError(f"Schema error: invalid or missing 'network.{k}'")

    zone_ids = {z["id"] for z in net["zones"]}
    host_ids = {h["id"] for h in net["hosts"]}
    if not host_ids:
        raise ValueError("Validation error: host list is empty")

    for h in net["hosts"]:
        if h.get("zone") not in zone_ids:
            raise ValueError(f"Validation error: host {h.get('id')} has unknown zone '{h.get('zone')}'")

    for r in net["firewall_rules"]:
        if r["src_zone"] not in zone_ids or r["dst_zone"] not in zone_ids:
            raise ValueError(f"Firewall rule error: invalid zone in {r}")
        if r["src_host"] != "*" and r["src_host"] not in host_ids:
            raise ValueError(f"Firewall rule error: unknown src_host '{r['src_host']}'")
        if r["dst_host"] != "*" and r["dst_host"] not in host_ids:
            raise ValueError(f"Firewall rule error: unknown dst_host '{r['dst_host']}'")

    return data

def build_reachability(data):
    net = data["network"]
    hosts = net["hosts"]
    nodes = ["internet"] + [h["id"] for h in hosts]
    matrix = pd.DataFrame(0, index=nodes, columns=nodes)

    hosts_by_zone = {}
    ports_by_host = {}
    for h in hosts:
        hosts_by_zone.setdefault(h["zone"], []).append(h["id"])
        ports_by_host[h["id"]] = {s["port"] for s in h["services"] if s["port"] > 0}

    for rule in net["firewall_rules"]:
        if rule["action"] != "allow":
            continue
        srcs = ["internet"] if rule["src_zone"] == "internet" else (
            hosts_by_zone.get(rule["src_zone"], []) if rule["src_host"] == "*" else [rule["src_host"]]
        )
        dsts = [] if rule["dst_zone"] == "internet" else (
            hosts_by_zone.get(rule["dst_zone"], []) if rule["dst_host"] == "*" else [rule["dst_host"]]
        )
        for s in srcs:
            for d in dsts:
                if s != d and (ports_by_host[d] & set(rule["ports"])):
                    matrix.loc[s, d] = 1

    matrix.to_csv(OUT_DIR / "reachability_matrix.csv")
    return matrix

def generate_dfd_level1(data):
    net = data["network"]
    G = nx.DiGraph()
    pos = {}

    # Layout per colonne (External -> DMZ -> Corp/Dev -> Server -> DB/Mgmt)
    zone_cols = {
        "external": 0,
        "dmz": 1.8,
        "corp-lan": 3.6,
        "dev-lan": 3.6,
        "server-lan": 5.6,
        "db-zone": 7.6,
        "mgmt": 7.6,
    }
    zone_y_offset = {
        "external": 6.0,
        "dmz": 8.0,
        "corp-lan": 8.5,
        "dev-lan": 2.5,
        "server-lan": 8.5,
        "db-zone": 8.0,
        "mgmt": 3.5,
    }

    exts = ["ext-customer", "ext-partner", "ext-employee"]
    for i, ext in enumerate(exts):
        G.add_node(ext, label=ext, kind="ext")
        pos[ext] = (zone_cols["external"], zone_y_offset["external"] - i * 1.5)

    counts = {z: 0 for z in zone_cols}
    datastore_ids = {"H14", "H18", "H20", "H21", "H22"}
    for h in net["hosts"]:
        z = h["zone"]
        idx = counts[z]
        counts[z] += 1
        kind = "ds" if h["id"] in datastore_ids else "proc"
        G.add_node(h["id"], label=f"{h['id']}\n{h['name']}", kind=kind)
        pos[h["id"]] = (zone_cols[z], zone_y_offset[z] - idx * 1.15)

    for f in net["data_flows"]:
        G.add_edge(f["src"], f["dst"], label=f"{f['id']}:{f['protocol']}")

    fig, ax = plt.subplots(figsize=(16, 10))
    zone_trust = {z["id"]: z["trusted"] for z in net["zones"]}

    # Disegna i Trust Boundaries (riquadri tratteggiati per zona)
    for z, x in zone_cols.items():
        if z == "external" or counts[z] == 0:
            continue
        top = zone_y_offset[z] + 0.55
        height = counts[z] * 1.15 + 0.15
        is_trusted = zone_trust.get(z, False)
        rect = patches.FancyBboxPatch(
            (x - 0.65, top - height), 1.3, height,
            boxstyle="round,pad=0.1", linewidth=1.5, linestyle="--",
            edgecolor="#2b5c8f" if is_trusted else "#c0392b",
            facecolor="#eef5fc" if is_trusted else "#fdf2f2", zorder=0
        )
        ax.add_patch(rect)
        ax.text(x, top + 0.15, f"{z}\n({'trusted' if is_trusted else 'untrusted'})",
                ha="center", va="bottom", fontsize=8, fontweight="bold",
                color="#2b5c8f" if is_trusted else "#c0392b")

    # Disegna i nodi per categoria DFD
    ext_nodes = [n for n, d in G.nodes(data=True) if d["kind"] == "ext"]
    proc_nodes = [n for n, d in G.nodes(data=True) if d["kind"] == "proc"]
    ds_nodes = [n for n, d in G.nodes(data=True) if d["kind"] == "ds"]

    nx.draw_networkx_nodes(G, pos, nodelist=ext_nodes, node_shape="s", node_size=1400, node_color="#e0e0e0", edgecolors="#333", ax=ax)
    nx.draw_networkx_nodes(G, pos, nodelist=proc_nodes, node_shape="o", node_size=1300, node_color="#ffffff", edgecolors="#2b5c8f", ax=ax)
    nx.draw_networkx_nodes(G, pos, nodelist=ds_nodes, node_shape="d", node_size=1350, node_color="#fff4cc", edgecolors="#b7791f", ax=ax)

    labels = nx.get_node_attributes(G, "label")
    nx.draw_networkx_labels(G, pos, labels=labels, font_size=7, font_weight="bold", ax=ax)

    nx.draw_networkx_edges(G, pos, edge_color="#555555", arrows=True, arrowsize=14, connectionstyle="arc3,rad=0.08", ax=ax)
    edge_labels = nx.get_edge_attributes(G, "label")
    nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels, font_size=6.5, ax=ax)

    ax.set_title("Level-1 Data Flow Diagram (DFD) with Trust Boundaries (Square=External, Circle=Process, Diamond=DataStore)", fontsize=11)
    ax.axis("off")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "dfd_level1.png", dpi=200)
    plt.close()

if __name__ == "__main__":
    cfg = load_and_validate()
    build_reachability(cfg)
    generate_dfd_level1(cfg)
    print("Task 1 completato: file salvati in", OUT_DIR)