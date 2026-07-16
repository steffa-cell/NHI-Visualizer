"""
src/engine/risk_scorer.py

Phase 4: Mathematical Risk Quantification & Scoring Engine.

Reads the compiled attack graph (data/processed/attack_graph.json) and the
configurable weight coefficients (config/weights_config.json), then computes
a deterministic 0.00-100.00 composite risk score for every service_principal
node using the 4-tier formula:

    RiskScore = (w1 * PrivilegeWeight)
              + (w2 * GraphCentrality)
              + (w3 * CredentialHygienePenalty)
              + (w4 * ReachabilityFactor)

This module performs ONLY scoring math. It assumes the graph topology is
already fully assembled and correct (graph_builder.py's job, Phase 3).
Keeping these decoupled means a scoring bug can never be confused with a
graph-assembly bug, and vice versa.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

import networkx as nx

BASE_DIR = Path(__file__).resolve().parents[2]
PROCESSED_DIR = BASE_DIR / "data" / "processed"
CONFIG_DIR = BASE_DIR / "config"

GRAPH_SNAPSHOT_PATH = PROCESSED_DIR / "attack_graph.json"
WEIGHTS_CONFIG_PATH = CONFIG_DIR / "weights_config.json"
OUTPUT_PATH = PROCESSED_DIR / "risk_scores.json"


def load_json(path: Path) -> dict:
    """Load a JSON file. Uses utf-8-sig so a Windows-PowerShell-written
    BOM (see Phase 3) never breaks parsing."""
    if not path.exists():
        raise FileNotFoundError(f"Required file not found: {path}")
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def load_compiled_graph(path: Path = GRAPH_SNAPSHOT_PATH) -> nx.DiGraph:
    """Reconstruct the nx.DiGraph compiled in Phase 3 from its JSON snapshot."""
    data = load_json(path)
    return nx.node_link_graph(data, directed=True)


def _parse_iso_datetime_utc(raw_value: str) -> datetime:
    """
    Parse a Graph-API-style ISO 8601 timestamp (e.g. '2026-06-05T00:00:00Z')
    into a timezone-AWARE datetime in UTC.

    This is the "timezone-safe" requirement from the blueprint: rather than
    stripping the 'Z' and producing a naive datetime (which silently assumes
    local time and breaks comparisons across machines/timezones), we convert
    'Z' into the explicit '+00:00' offset so the result always carries UTC
    tzinfo. Every comparison against "now" then uses datetime.now(timezone.utc)
    -- never the deprecated, naive datetime.utcnow().
    """
    normalized = raw_value.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized)


class RiskScorer:
    """Computes the composite 4-tier risk score for every NHI in the graph."""

    def __init__(self, weights_config: dict):
        self.w1 = weights_config.get("w1", 0.40)
        self.w2 = weights_config.get("w2", 0.20)
        self.w3 = weights_config.get("w3", 0.20)
        self.w4 = weights_config.get("w4", 0.20)

        self.privilege_weight_matrix = weights_config.get("privilegeWeightMatrix", {})
        self.unlisted_base = self.privilege_weight_matrix.get("UnlistedPermissionsBase", 1.0)

        hygiene = weights_config.get("hygienePenalties", {})
        self.penalty_age_over_90 = hygiene.get("ageOver90Days", 40.0)
        self.penalty_age_under_90 = hygiene.get("ageUnder90Days", 15.0)
        self.penalty_expired = hygiene.get("expiredStatus", 50.0)

        tiers = weights_config.get("riskTiers", {})
        self.tier_critical = tiers.get("Critical", 85.0)
        self.tier_high = tiers.get("High", 60.0)
        self.tier_medium = tiers.get("Medium", 35.0)

    def calculate_privilege_weight(self, permissions: list) -> float:
        """Highest severity tier across every permission the identity holds.
        Permissions not present in the matrix (e.g. a Graph app-role grant
        like Application.ReadWrite.All) fall back to the unlisted base
        weight rather than being ignored or crashing the lookup."""
        max_weight = self.unlisted_base
        for perm in permissions:
            weight = self.privilege_weight_matrix.get(perm)
            if weight is not None and weight > max_weight:
                max_weight = weight
        return max_weight

    def calculate_hygiene_penalty(self, credentials: dict) -> float:
        """
        Worst-case credential hygiene penalty across all password
        credentials. X.509 certificates and identities with zero
        credentials are NOT penalized here -- a documented scope
        limitation of this formula (see project report).
        """
        now = datetime.now(timezone.utc)
        penalties = []

        for secret in credentials.get("password_credentials", []):
            penalty = 0.0
            start_date = _parse_iso_datetime_utc(secret["start_datetime"])
            age_days = (now - start_date).days
            penalty += self.penalty_age_over_90 if age_days > 90 else self.penalty_age_under_90

            end_date = _parse_iso_datetime_utc(secret["end_datetime"])
            if now > end_date:
                penalty += self.penalty_expired

            penalties.append(penalty)

        return max(penalties) if penalties else 0.0

    def execute_scoring_pipeline(self, graph: nx.DiGraph) -> dict:
        """Run the full composite scoring formula across every
        service_principal node in the graph."""
        centrality = nx.betweenness_centrality(graph, normalized=True)
        total_nodes = max(1, graph.number_of_nodes())

        scores_manifest = {}
        for node_id, node_data in graph.nodes(data=True):
            if node_data.get("type") != "service_principal":
                continue

            p_weight = self.calculate_privilege_weight(node_data.get("permissions", [])) * 10.0
            g_centrality = centrality.get(node_id, 0.0) * 100.0
            h_penalty = self.calculate_hygiene_penalty(node_data.get("credentials", {}))
            reachable_nodes = len(nx.descendants(graph, node_id))
            r_factor = (reachable_nodes / total_nodes) * 100.0

            composite_score = (
                (self.w1 * p_weight)
                + (self.w2 * g_centrality)
                + (self.w3 * h_penalty)
                + (self.w4 * r_factor)
            )
            final_score = round(min(max(composite_score, 0.0), 100.0), 2)
            tier = self._classify_tier(final_score)

            scores_manifest[node_id] = {
                "display_name": node_data.get("display_name"),
                "score": final_score,
                "tier": tier,
                "components": {
                    "privilege_weight": round(p_weight, 2),
                    "graph_centrality": round(g_centrality, 2),
                    "hygiene_penalty": round(h_penalty, 2),
                    "reachability_factor": round(r_factor, 2),
                },
            }

        return scores_manifest

    def _classify_tier(self, score: float) -> str:
        if score >= self.tier_critical:
            return "Critical"
        if score >= self.tier_high:
            return "High"
        if score >= self.tier_medium:
            return "Medium"
        return "Low"


def export_scores(scores_manifest: dict, output_path: Path = OUTPUT_PATH) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(scores_manifest, f, indent=2)


def main() -> dict:
    graph = load_compiled_graph()
    weights_config = load_json(WEIGHTS_CONFIG_PATH)

    scorer = RiskScorer(weights_config)
    scores_manifest = scorer.execute_scoring_pipeline(graph)
    export_scores(scores_manifest)

    ranked = sorted(scores_manifest.items(), key=lambda kv: kv[1]["score"], reverse=True)

    print(f"{'Identity':<32}{'Score':>8}{'Tier':>10}")
    print("-" * 50)
    for node_id, result in ranked:
        name = result["display_name"] or node_id
        print(f"{name:<32}{result['score']:>8}{result['tier']:>10}")

    print(f"\nScored identities: {len(scores_manifest)}")
    print(f"Snapshot written to: {OUTPUT_PATH}")

    return scores_manifest


if __name__ == "__main__":
    main()
