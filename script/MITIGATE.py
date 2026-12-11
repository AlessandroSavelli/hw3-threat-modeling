import pandas as pd
from LOADER import load_and_validate, OUT_DIR
from AG import build_attack_graph, analyze_paths_and_risk

def precompute_baseline(data):
    G = build_attack_graph(data, time_factor=1.0)
    df_paths, _ = analyze_paths_and_risk(data, G)

    # Mappa ogni mitigazione agli elementi (CVE, MC, Trust, oppure archi firewall) che blocca
    mit_blocks = {}
    for m in data["mitigations"]:
        mid = m["id"]
        mtype = m["type"]
        if mtype == "patch":
            mit_blocks[mid] = {("node_label", h, cve) for h, cve in m["targets"]}
        elif mtype == "fix_misconfig":
            mit_blocks[mid] = {("label_only", mc) for mc in m["targets"]}
        elif mtype == "remove_trust":
            mit_blocks[mid] = {("label_only", tr) for tr in m["trusts"]}
        elif mtype == "block_flow":
            # Identifica quali archi (u -> v) nel grafo usavano esclusivamente le porte bloccate
            blocked_edges = set()
            hosts_zone = {h["id"]: h["zone"] for h in data["network"]["hosts"]}
            hosts_zone["internet"] = "internet"
            svc_ports = {
                h["id"]: {s["name"]: s["port"] for s in h["services"]}
                for h in data["network"]["hosts"]
            }
            vuln_svc = {
                (h["id"], v["cve"]): v["service"]
                for h in data["network"]["hosts"]
                for v in h.get("vulnerabilities", [])
            }
            for u, v, ed in G.edges(data=True):
                src_h, dst_h = u[0], v[0]
                if src_h == dst_h:
                    continue
                lbl = ed["label"]
                port = None
                if (dst_h, lbl) in vuln_svc:
                    port = svc_ports[dst_h].get(vuln_svc[(dst_h, lbl)])
                elif lbl == "MC1":
                    port = 80
                elif lbl == "MC2":
                    port = 22
                elif lbl in {"T1", "T2", "T3", "T5"}:
                    port = 22
                elif lbl == "T4":
                    port = 8080
                elif lbl in {"T6", "T7", "T8"}:
                    port = 445
                elif lbl == "T9":
                    port = 3306

                for f_src, f_dst, f_port in m["flows"]:
                    s_ok = (src_h == f_src) or (hosts_zone.get(src_h) == f_src)
                    d_ok = (dst_h == f_dst) or (hosts_zone.get(dst_h) == f_dst)
                    if s_ok and d_ok and port == f_port:
                        blocked_edges.add(("edge", src_h, dst_h, lbl))
            mit_blocks[mid] = blocked_edges
        else:
            mit_blocks[mid] = set()

    # Pre-estrae i token di ciascuno dei 460 cammini
    paths_data = []
    for _, row in df_paths.iterrows():
        p = row["path_nodes"]
        tokens = set()
        for u, v in zip(p[:-1], p[1:]):
            lbl = G.edges[u, v]["label"]
            tokens.add(("label_only", lbl))
            tokens.add(("node_label", v[0], lbl))
            tokens.add(("edge", u[0], v[0], lbl))
        paths_data.append({
            "goal": row["goal"],
            "hops": row["hops"],
            "likelihood": row["likelihood"],
            "impact": row["impact"],
            "risk": row["risk"],
            "tokens": tokens,
        })

    return G, df_paths, paths_data, mit_blocks

def evaluate_subset(selected_ids, paths_data, mit_blocks):
    blocked_tokens = set()
    has_edr = False
    for mid in selected_ids:
        if mid == "M14":
            has_edr = True
        else:
            blocked_tokens |= mit_blocks[mid]

    # Se M14 (EDR) è attivo, ogni step riduce prob di sqrt(2), quindi per k hops il risk scala di (1/sqrt(2))^k
    scale_base = (1.0 / (2.0 ** 0.5)) if has_edr else 1.0

    goal_risks = {"G1": 0.0, "G2": 0.0, "G3": 0.0}
    surviving = 0
    for p in paths_data:
        if p["tokens"] & blocked_tokens:
            continue
        surviving += 1
        r = p["risk"] * (scale_base ** p["hops"])
        if r > goal_risks[p["goal"]]:
            goal_risks[p["goal"]] = r

    goal_risks = {k: round(v, 4) for k, v in goal_risks.items()}
    total_risk = round(sum(goal_risks.values()), 4)
    return goal_risks, total_risk, surviving

def solve_greedy(data, budget, paths_data, mit_blocks):
    selected = []
    spent = 0
    _, cur_risk, _ = evaluate_subset(selected, paths_data, mit_blocks)

    while True:
        best_mid = None
        best_ratio = 0.0
        for m in data["mitigations"]:
            if m["id"] in selected or spent + m["cost"] > budget:
                continue
            _, new_risk, _ = evaluate_subset(selected + [m["id"]], paths_data, mit_blocks)
            gain = cur_risk - new_risk
            ratio = gain / m["cost"]
            if ratio > best_ratio:
                best_ratio = ratio
                best_mid = m["id"]
        if best_mid is None:
            break
        selected.append(best_mid)
        spent += next(m["cost"] for m in data["mitigations"] if m["id"] == best_mid)
        _, cur_risk, _ = evaluate_subset(selected, paths_data, mit_blocks)

    return sorted(selected), spent

def solve_exact(data, budget, paths_data, mit_blocks):
    # Pruna M18 (detect_only) e mitigazioni che non hanno alcun effetto sui cammini esistenti
    _, base_risk, base_paths = evaluate_subset([], paths_data, mit_blocks)
    candidates = []
    for m in data["mitigations"]:
        if m["type"] == "detect_only":
            continue
        _, r_test, p_test = evaluate_subset([m["id"]], paths_data, mit_blocks)
        if r_test < base_risk or p_test < base_paths:
            candidates.append(m)

    best_score = (-1.0, 0, 0)
    best_subset = []
    best_spent = 0

    def backtrack(idx, current_ids, current_cost):
        nonlocal best_score, best_subset, best_spent
        if idx == len(candidates):
            _, r, paths = evaluate_subset(current_ids, paths_data, mit_blocks)
            score = (round(base_risk - r, 4), -paths, -current_cost)
            if score > best_score:
                best_score = score
                best_subset = list(current_ids)
                best_spent = current_cost
            return

        m = candidates[idx]
        if current_cost + m["cost"] <= budget:
            current_ids.append(m["id"])
            backtrack(idx + 1, current_ids, current_cost + m["cost"])
            current_ids.pop()
        backtrack(idx + 1, current_ids, current_cost)

    backtrack(0, [], 0)
    return sorted(best_subset), best_spent

if __name__ == "__main__":
    cfg = load_and_validate()
    G, df_p, paths_data, mit_blocks = precompute_baseline(cfg)

    total_cost = cfg["total_mitigation_cost"]
    b30 = int(total_cost * 0.30)  # 74,010 EUR
    b60 = int(total_cost * 0.60)  # 148,020 EUR

    g_base, r_base, p_base = evaluate_subset([], paths_data, mit_blocks)
    rows = [{
        "scenario": "Baseline (No Mitigations)", "budget": 0, "spent": 0,
        "G1_risk": g_base["G1"], "G2_risk": g_base["G2"], "G3_risk": g_base["G3"],
        "total_risk": r_base, "surviving_paths": p_base, "selected": "None"
    }]

    for label, b in [("30% Budget", b30), ("60% Budget", b60)]:
        for method, solver in [("Greedy", solve_greedy), ("Exact", solve_exact)]:
            sel, spent = solver(cfg, b, paths_data, mit_blocks)
            gr, tr, sp = evaluate_subset(sel, paths_data, mit_blocks)
            rows.append({
                "scenario": f"{label} - {method}", "budget": b, "spent": spent,
                "G1_risk": gr["G1"], "G2_risk": gr["G2"], "G3_risk": gr["G3"],
                "total_risk": tr, "surviving_paths": sp, "selected": ",".join(sel)
            })

    df_res = pd.DataFrame(rows)
    df_res.to_csv(OUT_DIR / "mitigation_comparison.csv", index=False)
    print(df_res.to_string(index=False))

    # Choke point analysis
    edge_counts = {}
    for p in df_p["path_nodes"]:
        for u, v in zip(p[:-1], p[1:]):
            lbl = f"{u[0]}->{v[0]} ({G.edges[u, v]['label']})"
            edge_counts[lbl] = edge_counts.get(lbl, 0) + 1
    print("\nTop 5 Choke Points (archi/vulnerabilita' che interrompono piu' cammini):")
    for edge, cnt in sorted(edge_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
        print(f"  {edge}: {cnt} cammini")