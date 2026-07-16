import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src" / "engine"))

from graph_builder import load_json_cache, build_graph, export_graph_snapshot
from graph_builder import GRAPH_CACHE_PATH, ARM_CACHE_PATH, OUTPUT_PATH as GRAPH_OUTPUT
from risk_scorer import RiskScorer, load_json, export_scores
from risk_scorer import WEIGHTS_CONFIG_PATH, OUTPUT_PATH as SCORES_OUTPUT
from simulator import (
    load_compiled_graph,
    compute_blast_radius,
    trace_shortest_attack_path,
    simulate_permission_revocation,
    export_report,
)
from simulator import OUTPUT_PATH as SIM_OUTPUT

PIVOT_NODE = "sp-id-08"
TARGET_NODE = "entra-id-tenant-root"


def run_pipeline():
    print("=" * 56)
    print("  Azure NHI-Visualizer -- Offline Validation Pipeline")
    print("=" * 56)

    print("\n[1/3] Compiling attack graph from mock cache...")
    graph_cache = load_json_cache(GRAPH_CACHE_PATH)
    arm_cache = load_json_cache(ARM_CACHE_PATH)
    graph = build_graph(graph_cache, arm_cache)
    export_graph_snapshot(graph)
    print(f"      Nodes: {graph.number_of_nodes()}  |  Edges: {graph.number_of_edges()}")
    print(f"      Written: {GRAPH_OUTPUT}")

    print("\n[2/3] Running risk scoring engine...")
    weights = load_json(WEIGHTS_CONFIG_PATH)
    scorer = RiskScorer(weights)
    scores = scorer.execute_scoring_pipeline(graph)
    export_scores(scores)
    ranked = sorted(scores.items(), key=lambda kv: kv[1]["score"], reverse=True)
    top_name = ranked[0][1]["display_name"]
    top_score = ranked[0][1]["score"]
    top_tier = ranked[0][1]["tier"]
    print(f"      Scored identities: {len(scores)}")
    print(f"      Top risk: {top_name}  ({top_score} {top_tier})")
    print(f"      Written: {SCORES_OUTPUT}")

    print("\n[3/3] Running blast-radius simulation...")
    live_graph = load_compiled_graph()
    blast = compute_blast_radius(live_graph, PIVOT_NODE)
    path = trace_shortest_attack_path(live_graph, PIVOT_NODE, TARGET_NODE)
    cred_control_edges = [
        (u, v) for u, v, d in live_graph.out_edges(PIVOT_NODE, data=True)
        if d.get("relationship") == "CredentialControl"
    ]
    remediation = simulate_permission_revocation(live_graph, PIVOT_NODE, cred_control_edges)
    report = {
        "blast_radius": blast,
        "shortest_attack_path": path,
        "permission_revocation_simulation": remediation,
    }
    export_report(report)
    print(f"      Pivot identity : {PIVOT_NODE}")
    print(f"      Blast radius   : {blast['total_reachable']} nodes ({blast['blast_radius_pct']}%)")
    path_str = " -> ".join(path) if path else "None"
    print(f"      Shortest path  : {path_str}")
    print(f"      After revoking CredentialControl edges:")
    print(f"        Blast radius  : {remediation['after']['total_reachable']} nodes ({remediation['after']['blast_radius_pct']}%)")
    print(f"        Nodes removed : {remediation['nodes_eliminated']}")
    print(f"      Written: {SIM_OUTPUT}")

    print("\n" + "=" * 56)
    print("  Pipeline complete.")
    print("  Run tests:  python -m pytest tests\\ -v")
    print("  Dashboard:  streamlit run src\\ui\\app.py")
    print("=" * 56)


if __name__ == "__main__":
    run_pipeline()