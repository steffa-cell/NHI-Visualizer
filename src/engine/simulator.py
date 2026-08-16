"""
src/engine/simulator.py

Phase 5: Simulation Traversal & Remediation Mechanics.

Reads the compiled attack graph (data/processed/attack_graph.json) and
provides three simulation primitives:

    1. compute_blast_radius()         -- BFS reachability + hop distances
                                          from a compromised identity.
    2. trace_shortest_attack_path()   -- shortest hop-path from a
                                          compromised identity to a
                                          specific high-value target.
    3. simulate_permission_revocation() -- in-memory "what-if": remove one
                                          or more edges (revoke a permission
                                          / role / app-role grant) and
                                          measure the blast-radius reduction
                                          WITHOUT touching the live graph or
                                          any production Azure resource.
    4. simulate_credential_revocation() -- in-memory "what-if": zero out a
                                          single identity's credentials
                                          (simulating a secret rotation) and
                                          measure the resulting hygiene
                                          penalty / risk score change.

This module performs ONLY traversal and what-if comparison. It never
mutates data/processed/attack_graph.json on disk -- every simulation
works on an in-memory graph.copy(), so remediation can be explored
safely before anything is applied in production (per the blueprint's
"Risk Mitigation Plan" -- this is precisely the mechanism that protects
the live tenant from being touched during exploration).
"""

import json
from pathlib import Path

import networkx as nx

from risk_scorer import RiskScorer, load_json, WEIGHTS_CONFIG_PATH

BASE_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = BASE_DIR / "data" / "processed"

GRAPH_SNAPSHOT_PATH = PROCESSED_DIR / "attack_graph.json"
OUTPUT_PATH = PROCESSED_DIR / "simulation_report.json"


def load_compiled_graph(path: Path = GRAPH_SNAPSHOT_PATH) -> nx.DiGraph:
    """Reconstruct the nx.DiGraph compiled in Phase 3 from its JSON snapshot."""
    with open(path, "r", encoding="utf-8-sig") as f:
        data = json.load(f)
    return nx.node_link_graph(data, directed=True)


def compute_blast_radius(graph: nx.DiGraph, source_id: str) -> dict:
    """
    BFS outward from a (hypothetically) compromised identity.

    Returns every node reachable from source_id, grouped by hop distance
    (1-hop = directly reachable, 2-hop = reachable through one
    intermediary, etc.), plus the overall blast-radius percentage of
    the total graph.
    """
    if source_id not in graph:
        raise ValueError(f"Unknown node: {source_id}")

    hop_distances = nx.single_source_shortest_path_length(graph, source_id)
    hop_distances.pop(source_id, None)  # exclude the source itself

    by_hop = {}
    for node_id, distance in hop_distances.items():
        by_hop.setdefault(distance, []).append(node_id)

    total_nodes = max(1, graph.number_of_nodes())
    reachable_count = len(hop_distances)

    return {
        "source": source_id,
        "reachable_nodes": sorted(hop_distances.keys()),
        "hops": {str(k): sorted(v) for k, v in sorted(by_hop.items())},
        "total_reachable": reachable_count,
        "blast_radius_pct": round((reachable_count / total_nodes) * 100.0, 2),
    }


def trace_shortest_attack_path(graph: nx.DiGraph, source_id: str, target_id: str):
    """
    Shortest hop-path from a compromised identity to a specific
    high-value target (e.g. the tenant root, a Key Vault). Returns the
    ordered list of node IDs, or None if no path currently exists.
    """
    try:
        return nx.shortest_path(graph, source=source_id, target=target_id)
    except nx.NetworkXNoPath:
        return None
    except nx.NodeNotFound as exc:
        raise ValueError(str(exc)) from exc


def simulate_permission_revocation(
    graph: nx.DiGraph, source_id: str, edges_to_remove: list
) -> dict:
    """
    In-memory "what-if": remove the given (u, v) edges -- representing
    revoking a role assignment, access policy, directory role, or
    credential-control grant -- and measure how much the source
    identity's blast radius shrinks. The input graph is never mutated;
    all work happens on a graph.copy().
    """
    before = compute_blast_radius(graph, source_id)

    simulated_graph = graph.copy()
    removed = []
    for u, v in edges_to_remove:
        if simulated_graph.has_edge(u, v):
            simulated_graph.remove_edge(u, v)
            removed.append([u, v])

    after = compute_blast_radius(simulated_graph, source_id)

    return {
        "source": source_id,
        "edges_removed": removed,
        "before": before,
        "after": after,
        "nodes_eliminated": before["total_reachable"] - after["total_reachable"],
        "blast_radius_reduction_pct": round(
            before["blast_radius_pct"] - after["blast_radius_pct"], 2
        ),
    }


def simulate_credential_revocation(node_data: dict, weights_config: dict) -> dict:
    """
    In-memory "what-if": simulate rotating/revoking a single identity's
    credentials (zeroing out password_credentials) and show the
    resulting change in the credential-hygiene-penalty component of its
    risk score. This does not touch graph topology at all -- it isolates
    just the hygiene term, matching the blueprint's "isolated credential
    revocation simulations" deliverable.
    """
    scorer = RiskScorer(weights_config)

    before_penalty = scorer.calculate_hygiene_penalty(node_data.get("credentials", {}))

    revoked_credentials = {"password_credentials": [], "key_credentials": []}
    after_penalty = scorer.calculate_hygiene_penalty(revoked_credentials)

    return {
        "display_name": node_data.get("display_name"),
        "hygiene_penalty_before": round(before_penalty, 2),
        "hygiene_penalty_after": round(after_penalty, 2),
        "hygiene_penalty_reduction": round(before_penalty - after_penalty, 2),
    }


def recommend_remediation(graph: nx.DiGraph, source_id: str, weights_config: dict) -> dict:
    """
    Phase 4a-1: generalized remediation recommendation for ANY identity
    (replaces the old hardcoded "if sel_id == 'sp-id-08'" special case).

    Strategy:
      1. Group the identity's outgoing edges by relationship type
         (RoleAssignment, AccessPolicy, DirectoryRole, CredentialControl).
      2. Test-revoke each group in memory via the existing
         simulate_permission_revocation() and compare
         blast_radius_reduction_pct across groups. Since every group is
         compared against the same identity's same "before" baseline on
         the same total graph size, this comparison is apples-to-apples
         without needing any extra normalization.
      3. Recommend whichever group produces the biggest reduction.
      4. If there's nothing worth revoking (no outgoing edges, or every
         group's reduction is 0), fall back to a credential-rotation
         suggestion when the identity's credentials carry a hygiene
         penalty (stale/expired password).
      5. If neither applies, report that the identity shows no
         significant lateral-movement risk today.

    Returns a dict with recommendation_type "revoke_permission",
    "rotate_credential", or "none"; a human-readable `message`; and, for
    "revoke_permission", the exact `edges` list ready to hand straight
    back into simulate_permission_revocation() for a live what-if.
    `all_options` lists every relationship-type group considered, best
    first, for transparency / debugging.
    """
    if source_id not in graph:
        raise ValueError(f"Unknown node: {source_id}")

    node_data = graph.nodes[source_id]
    display_name = node_data.get("display_name") or source_id

    # --- Step 1: group outgoing edges by relationship type ---------------
    edges_by_relationship: dict = {}
    for u, v, data in graph.out_edges(source_id, data=True):
        relationship = data.get("relationship", "Unknown")
        edges_by_relationship.setdefault(relationship, []).append((u, v))

    # --- Steps 2-3: test-revoke each group, rank by blast-radius impact --
    all_options = []
    for relationship, edges in edges_by_relationship.items():
        sim = simulate_permission_revocation(graph, source_id, edges)
        all_options.append({
            "relationship": relationship,
            "edges": edges,
            "edge_count": len(edges),
            "blast_radius_reduction_pct": sim["blast_radius_reduction_pct"],
            "nodes_eliminated": sim["nodes_eliminated"],
        })
    all_options.sort(key=lambda o: o["blast_radius_reduction_pct"], reverse=True)
    best = all_options[0] if all_options else None

    if best is not None and best["blast_radius_reduction_pct"] > 0:
        return {
            "source": source_id,
            "recommendation_type": "revoke_permission",
            "relationship": best["relationship"],
            "edges": best["edges"],
            "blast_radius_reduction_pct": best["blast_radius_reduction_pct"],
            "nodes_eliminated": best["nodes_eliminated"],
            "message": (
                f"Revoke the {best['relationship']} grant(s) held by "
                f"{display_name} to eliminate {best['nodes_eliminated']} "
                f"node(s) from its blast radius "
                f"({best['blast_radius_reduction_pct']}% reduction)."
            ),
            "all_options": all_options,
        }

    # --- Step 4: fall back to credential rotation -------------------------
    scorer = RiskScorer(weights_config)
    hygiene_penalty = scorer.calculate_hygiene_penalty(node_data.get("credentials", {}))

    if hygiene_penalty > 0:
        return {
            "source": source_id,
            "recommendation_type": "rotate_credential",
            "relationship": None,
            "edges": [],
            "blast_radius_reduction_pct": 0.0,
            "nodes_eliminated": 0,
            "message": (
                f"{display_name} has no significant lateral-movement paths "
                f"to revoke, but its password credential is stale or "
                f"expired (hygiene penalty {hygiene_penalty}). Rotate it "
                f"to reduce its risk score."
            ),
            "all_options": all_options,
        }

    # --- Step 5: nothing meaningful to recommend --------------------------
    return {
        "source": source_id,
        "recommendation_type": "none",
        "relationship": None,
        "edges": [],
        "blast_radius_reduction_pct": 0.0,
        "nodes_eliminated": 0,
        "message": (
            f"{display_name} shows no significant lateral-movement risk "
            f"today -- no impactful permissions to revoke and no "
            f"credential hygiene issues."
        ),
        "all_options": all_options,
    }


def export_report(report: dict, output_path: Path = OUTPUT_PATH) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)


def main() -> dict:
    graph = load_compiled_graph()
    weights_config = load_json(WEIGHTS_CONFIG_PATH)

    source_id = "sp-id-08"  # sp-reporting-svc: the lateral-movement pivot from Phase 3
    target_id = "entra-id-tenant-root"

    # --- 1. Blast radius of the compromised identity, today --------------
    blast_radius = compute_blast_radius(graph, source_id)
    print(f"=== Blast radius if '{source_id}' is compromised (current state) ===")
    print(f"Reachable nodes : {blast_radius['total_reachable']} "
          f"({blast_radius['blast_radius_pct']}% of the tenant graph)")
    for hop, nodes in blast_radius["hops"].items():
        print(f"  {hop}-hop: {nodes}")

    # --- 2. Shortest attack path to the tenant root -----------------------
    path = trace_shortest_attack_path(graph, source_id, target_id)
    print(f"\n=== Shortest attack path: {source_id} -> {target_id} ===")
    print(" -> ".join(path) if path else "No path exists.")

    # --- 3. What-if: revoke the Application.ReadWrite.All grant -----------
    credential_control_edges = [
        (u, v) for u, v, d in graph.out_edges(source_id, data=True)
        if d.get("relationship") == "CredentialControl"
    ]
    revocation_sim = simulate_permission_revocation(
        graph, source_id, credential_control_edges
    )
    print(f"\n=== What-if: revoke Application.ReadWrite.All on '{source_id}' ===")
    print(f"Edges removed          : {len(revocation_sim['edges_removed'])}")
    print(f"Blast radius before     : {revocation_sim['before']['total_reachable']} nodes "
          f"({revocation_sim['before']['blast_radius_pct']}%)")
    print(f"Blast radius after      : {revocation_sim['after']['total_reachable']} nodes "
          f"({revocation_sim['after']['blast_radius_pct']}%)")
    print(f"Nodes eliminated        : {revocation_sim['nodes_eliminated']}")

    # Re-check the attack path against the simulated (edge-removed) graph
    simulated_graph = graph.copy()
    for u, v in revocation_sim["edges_removed"]:
        simulated_graph.remove_edge(u, v)
    path_after = trace_shortest_attack_path(simulated_graph, source_id, target_id)
    print(f"Path to tenant root now : {' -> '.join(path_after) if path_after else 'ELIMINATED'}")

    # --- 4. What-if: rotate sp-08's stale secret ---------------------------
    node_data = graph.nodes[source_id]
    credential_sim = simulate_credential_revocation(node_data, weights_config)
    print(f"\n=== What-if: rotate credential on '{source_id}' ===")
    print(f"Hygiene penalty before  : {credential_sim['hygiene_penalty_before']}")
    print(f"Hygiene penalty after   : {credential_sim['hygiene_penalty_after']}")

    report = {
        "blast_radius": blast_radius,
        "shortest_attack_path": path,
        "permission_revocation_simulation": revocation_sim,
        "credential_revocation_simulation": credential_sim,
    }
    export_report(report)
    print(f"\nFull simulation report written to: {OUTPUT_PATH}")

    return report


if __name__ == "__main__":
    main()