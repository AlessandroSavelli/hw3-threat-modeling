import time
import networkx as nx
import pandas as pd
import matplotlib.pyplot as plt
from LOADER import load_and_validate, OUT_DIR

PRIV_LEVEL = {"none": 0, "user": 1, "root": 2}

# Metadati CVE: (tipo: 'remote'|'local', post_priv, cvss_base, attack_complexity: 'low'|'high')
CVE_META = {
    "CVE-2021-41773": ("remote", "user", 7.5, "low"),
    "CVE-2021-26855": ("remote", "root", 9.8, "low"),
    "CVE-2019-11510": ("remote", "root", 10.0, "low"),
    "CVE-2011-2523":  ("remote", "user", 9.8, "low"),
    "CVE-2017-0144":  ("remote", "root", 8.8, "high"),
    "CVE-2019-0708":  ("remote", "root", 9.8, "high"),
    "CVE-2021-4034":  ("local",  "root", 7.8, "low"),
    "CVE-2021-34527": ("remote", "root", 8.8, "low"),
    "CVE-2021-3156":  ("local",  "root", 7.8, "high"),
    "CVE-2020-1472":  ("remote", "root", 10.0, "low"),
    "CVE-2017-7494":  ("remote", "root", 9.8, "low"),
    "CVE-2022-26134": ("remote", "user", 9.8, "low"),
    "CVE-2021-22205": ("remote", "user", 10.0, "low"),
    "CVE-2017-5638":  ("remote", "user", 10.0, "low"),
    "CVE-2022-0847":  ("local",  "root", 7.8, "low"),
    "CVE-2021-44228": ("remote", "user", 10.0, "low"),
    "CVE-2012-2122":  ("remote", "user", 7.5, "high"),
    "CVE-2016-5195":  ("local",  "root", 7.8, "high"),
    "CVE-2022-22965": ("remote", "user", 9.8, "low"),
    "CVE-2018-7600":  ("remote", "user", 9.8, "low"),
    "CVE-2018-15473": ("remote", "user", 5.3, "low"),
    "CVE-2021-43798": ("remote", "user", 7.5, "low"),
}

def get_allowed_ports(net):
    hosts_by_zone = {}
    for h in net["hosts"]:
        hosts_by_zone.setdefault(h["zone"], []).append(h["id"])

    allowed = {}
    for r in net["firewall_rules"]:
        if r["action"] != "allow":
            continue
        srcs = ["internet"] if r["src_zone"] == "internet" else (
            hosts_by_zone.get(r["src_zone"], []) if r["src_host"] == "*" else [r["src_host"]]
        )
        dsts = [] if r["dst_zone"] == "internet" else (
            hosts_by_zone.get(r["dst_zone"], []) if r["dst_host"] == "*" else [r["dst_host"]]
        )
        for s in srcs:
            for d in dsts:
                if s != d:
                    allowed.setdefault((s, d), set()).update(r["ports"])
    return allowed

def build_attack_graph(data, time_factor=1.0):
    net = data["network"]
    hosts = {h["id"]: h for h in net["hosts"]}
    allowed = get_allowed_ports(net)
    G = nx.DiGraph()

    # Nodi stato (host, privilegio)
    G.add_node(("internet", "none"))
    for hid in hosts:
        G.add_node((hid, "user"))
        G.add_node((hid, "root"))

    # 1. Local Privilege Escalation (user -> root sullo stesso host)
    for hid, h in hosts.items():
        for v in h.get("vulnerabilities", []):
            cve = v["cve"]
            kind, post_p, cvss, comp = CVE_META[cve]
            if kind == "local" and post_p == "root":
                base_t = (2.0 if comp == "low" else 6.0) * time_factor
                prob = min(0.95, (cvss / 10.0) / (time_factor ** 0.5))
                G.add_edge((hid, "user"), (hid, "root"), label=cve, time=base_t, prob=prob, kind="lpe")

    # 2. Remote Exploits & Misconfigurations
    all_sources = [("internet", "none")] + [(hid, "user") for hid in hosts] + [(hid, "root") for hid in hosts]
    for src_h, src_p in all_sources:
        for dst_h, h in hosts.items():
            if src_h == dst_h:
                continue
            open_ports = allowed.get((src_h, dst_h), set())
            if not open_ports:
                continue
            svc_ports = {s["name"]: s["port"] for s in h["services"]}

            for v in h.get("vulnerabilities", []):
                cve = v["cve"]
                port = svc_ports.get(v["service"], 0)
                kind, post_p, cvss, comp = CVE_META[cve]
                if kind == "remote" and port in open_ports:
                    base_t = (3.0 if comp == "low" else 8.0) * time_factor
                    prob = min(0.95, (cvss / 10.0) / (time_factor ** 0.5))
                    G.add_edge((src_h, src_p), (dst_h, post_p), label=cve, time=base_t, prob=prob, kind="exploit")

            for mc in h.get("misconfigurations", []):
                port = svc_ports.get(mc["service"], 0)
                if port in open_ports:
                    base_t = 1.5 * time_factor
                    prob = min(0.95, 0.85 / (time_factor ** 0.5))
                    G.add_edge((src_h, src_p), (dst_h, mc["grants"]), label=mc["id"], time=base_t, prob=prob, kind="misconfig")

    # 3. Trust Relations
    trust_ports = {
        "ssh-key": {22},
        "backup-agent-credentials": {22},
        "ci-deploy-key": {22, 8080},
        "runner-token": {22, 443},
        "cached-domain-admin-credentials": {445, 3389},
        "domain-admin": {445, 3389, 22},
        "db-credentials-in-config": {3306, 5432},
    }
    for tr in net["trust_relations"]:
        s, d = tr["from_host"], tr["to_host"]
        req = "root" if "root" in tr.get("requires", "") else "user"
        req_level = PRIV_LEVEL[req]
        if allowed.get((s, d), set()) & trust_ports.get(tr["type"], set()):
            for p_name, p_val in [("user", 1), ("root", 2)]:
                if p_val >= req_level:
                    base_t = 1.0 * time_factor
                    prob = min(0.98, 0.90 / (time_factor ** 0.5))
                    G.add_edge((s, p_name), (d, tr["grants"]), label=tr["id"], time=base_t, prob=prob, kind="trust")

    return G

def analyze_paths_and_risk(data, G):
    t0 = time.perf_counter()
    hosts = {h["id"]: h for h in data["network"]["hosts"]}
    starts = [("S1", ("internet", "none")), ("S2", ("H10", "user"))]

    records = []
    for g in data["goals"]:
        target = (g["host"], g["privilege"])
        impact = hosts[g["host"]]["criticality"] * 2.0  # Scala 1-10
        for s_id, s_node in starts:
            if s_node not in G or target not in G:
                continue
            for path in nx.all_simple_paths(G, source=s_node, target=target, cutoff=6):
                mtao = 0.0
                likelihood = 1.0
                steps = []
                for u, v in zip(path[:-1], path[1:]):
                    ed = G.edges[u, v]
                    mtao += ed["time"]
                    likelihood *= ed["prob"]
                    steps.append(f"{u[0]}({u[1]})-[{ed['label']}]->{v[0]}({v[1]})")
                risk = likelihood * impact
                records.append({
                    "goal": g["id"],
                    "scenario": s_id,
                    "path_nodes": path,
                    "path_str": " | ".join(steps),
                    "hops": len(steps),
                    "mtao_hours": round(mtao, 2),
                    "likelihood": round(likelihood, 4),
                    "impact": impact,
                    "risk": round(risk, 4),
                })

    elapsed = time.perf_counter() - t0
    df = pd.DataFrame(records)
    if not df.empty:
        df = df.sort_values(by="risk", ascending=False).reset_index(drop=True)
    return df, elapsed

def plot_attack_graph(G, df_paths):
    # Sottografo rilevante dei nodi coinvolti nei cammini
    active_nodes = set()
    for p in df_paths["path_nodes"]:
        active_nodes.update(p)
    sub = G.subgraph(active_nodes).copy()

    top3_edges = set()
    for p in df_paths.head(3)["path_nodes"]:
        for u, v in zip(p[:-1], p[1:]):
            top3_edges.add((u, v))

    pos = nx.spring_layout(sub, k=1.4, seed=42)
    fig, ax = plt.subplots(figsize=(15, 10))

    normal_edges = [e for e in sub.edges() if e not in top3_edges]
    nx.draw_networkx_nodes(sub, pos, node_size=1100, node_color="#e8f1fa", edgecolors="#2b5c8f", ax=ax)
    nx.draw_networkx_labels(sub, pos, labels={n: f"{n[0]}\n({n[1]})" for n in sub.nodes()}, font_size=7, ax=ax)
    nx.draw_networkx_edges(sub, pos, edgelist=normal_edges, edge_color="#bbbbbb", arrows=True, arrowsize=12, ax=ax)
    nx.draw_networkx_edges(sub, pos, edgelist=list(top3_edges), edge_color="#d62728", width=2.5, arrows=True, arrowsize=16, ax=ax)

    edge_labels = {(u, v): sub.edges[u, v]["label"] for u, v in top3_edges}
    nx.draw_networkx_edge_labels(sub, pos, edge_labels=edge_labels, font_size=7, font_color="#d62728", ax=ax)

    ax.set_title("Multi-Step Attack Graph (Top 3 Highest-Risk Paths Highlighted in Red)", fontsize=11)
    ax.axis("off")
    plt.tight_layout()
    plt.savefig(OUT_DIR / "attack_graph.png", dpi=200)
    plt.close()

if __name__ == "__main__":
    cfg = load_and_validate()
    ag = build_attack_graph(cfg)
    df_paths, comp_time = analyze_paths_and_risk(cfg, ag)
    df_paths.drop(columns=["path_nodes"]).to_csv(OUT_DIR / "attack_paths.csv", index=False)
    plot_attack_graph(ag, df_paths)

    print(f"Task 4 completato in {comp_time:.3f}s | Cammini trovati: {len(df_paths)}")
    for gid in ["G1", "G2", "G3"]:
        sub = df_paths[df_paths["goal"] == gid]
        max_r = sub["risk"].max() if not sub.empty else 0.0
        print(f"  {gid}: {len(sub)} cammini | Target Risk (max) = {max_r:.4f}")