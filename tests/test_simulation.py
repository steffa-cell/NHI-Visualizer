"""
tests/test_simulation.py

Phase 8: automated tests for simulator.py's blast-radius traversal and
what-if remediation logic, plus a few structural-stability checks on the
compiled graph itself (graph_builder.py's output).

Like test_scoring.py, these run against the real Phase 2 mock dataset, so
the specific numbers asserted here are regression tests against values
already independently verified earlier in this project.
"""

import pytest

from simulator import (
    compute_blast_radius,
    trace_shortest_attack_path,
    simulate_permission_revocation,
    simulate_credential_revocation,
)


# ---------------------------------------------------------------------------
# Graph structural stability (Phase 8's "graph structural stability" goal)
# ---------------------------------------------------------------------------

class TestGraphStructure:
    def test_node_and_edge_counts_match_known_baseline(self, compiled_graph):
        # 20 SPs + 2 resource groups + 1 Key Vault + 1 Storage Account
        # + 1 tenant root = 25. 40 edges, not 41 -- see the Phase 3
        # DiGraph-collapses-parallel-edges note (sp-id-16's RoleAssignment
        # and AccessPolicy edges to the Key Vault overwrite each other).
        assert compiled_graph.number_of_nodes() == 25
        assert compiled_graph.number_of_edges() == 40

    def test_graph_is_directed(self, compiled_graph):
        assert compiled_graph.is_directed()

    def test_every_node_has_a_type(self, compiled_graph):
        for node_id, data in compiled_graph.nodes(data=True):
            assert "type" in data, f"{node_id} is missing a 'type' attribute"

    def test_tenant_root_has_no_outgoing_edges(self, compiled_graph):
        # The tenant root is the "end of the line" for any attack path --
        # if it ever gained an outgoing edge, every blast-radius and
        # shortest-path calculation downstream would silently misbehave.
        assert compiled_graph.out_degree("entra-id-tenant-root") == 0

    def test_credential_control_edges_only_originate_from_app_role_holder(self, compiled_graph):
        # Only sp-id-08 holds Application.ReadWrite.All in the mock data,
        # so it must be the sole source of every CredentialControl edge.
        sources = {
            u for u, v, d in compiled_graph.edges(data=True)
            if d.get("relationship") == "CredentialControl"
        }
        assert sources == {"sp-id-08"}


# ---------------------------------------------------------------------------
# Blast radius (BFS reachability)
# ---------------------------------------------------------------------------

class TestBlastRadius:
    def test_sp_08_blast_radius_matches_known_baseline(self, compiled_graph):
        result = compute_blast_radius(compiled_graph, "sp-id-08")
        assert result["total_reachable"] == 24
        assert result["blast_radius_pct"] == 96.0

    def test_source_node_excluded_from_its_own_blast_radius(self, compiled_graph):
        result = compute_blast_radius(compiled_graph, "sp-id-08")
        assert "sp-id-08" not in result["reachable_nodes"]

    def test_isolated_orphaned_node_has_minimal_blast_radius(self, compiled_graph):
        # sp-id-20 (sp-unused-service-principal) only has a Reader role on
        # one resource group -- its blast radius should be exactly that
        # one node, nothing more.
        result = compute_blast_radius(compiled_graph, "sp-id-20")
        assert result["total_reachable"] == 1

    def test_unknown_node_raises_value_error(self, compiled_graph):
        with pytest.raises(ValueError):
            compute_blast_radius(compiled_graph, "sp-id-does-not-exist")


# ---------------------------------------------------------------------------
# Shortest attack path tracing
# ---------------------------------------------------------------------------

class TestShortestAttackPath:
    def test_sp_08_can_reach_tenant_root_in_two_hops(self, compiled_graph):
        path = trace_shortest_attack_path(compiled_graph, "sp-id-08", "entra-id-tenant-root")
        assert path is not None
        assert len(path) == 3  # source + 1 intermediary + destination
        assert path[0] == "sp-id-08"
        assert path[-1] == "entra-id-tenant-root"

    def test_no_path_returns_none_not_an_exception(self, compiled_graph):
        # sp-id-20 has no DirectoryRole or CredentialControl edges, so it
        # genuinely cannot reach the tenant root.
        path = trace_shortest_attack_path(compiled_graph, "sp-id-20", "entra-id-tenant-root")
        assert path is None


# ---------------------------------------------------------------------------
# What-if remediation simulations
# ---------------------------------------------------------------------------

class TestPermissionRevocationSimulation:
    def test_revoking_credential_control_collapses_blast_radius(self, compiled_graph):
        credential_control_edges = [
            (u, v) for u, v, d in compiled_graph.out_edges("sp-id-08", data=True)
            if d.get("relationship") == "CredentialControl"
        ]
        result = simulate_permission_revocation(compiled_graph, "sp-id-08", credential_control_edges)

        assert result["before"]["total_reachable"] == 24
        assert result["after"]["total_reachable"] == 1
        assert result["nodes_eliminated"] == 23

    def test_simulation_does_not_mutate_the_original_graph(self, compiled_graph):
        # This is the single most important safety property in the whole
        # project: a what-if simulation must NEVER alter the graph object
        # the rest of the dashboard is relying on.
        edges_before = compiled_graph.number_of_edges()
        credential_control_edges = [
            (u, v) for u, v, d in compiled_graph.out_edges("sp-id-08", data=True)
            if d.get("relationship") == "CredentialControl"
        ]
        simulate_permission_revocation(compiled_graph, "sp-id-08", credential_control_edges)

        assert compiled_graph.number_of_edges() == edges_before
        assert compiled_graph.has_edge("sp-id-08", "sp-id-01")  # spot-check one specific edge survived

    def test_revoking_nonexistent_edge_is_a_safe_no_op(self, compiled_graph):
        result = simulate_permission_revocation(compiled_graph, "sp-id-08", [("sp-id-08", "sp-id-99")])
        assert result["edges_removed"] == []
        assert result["nodes_eliminated"] == 0


class TestCredentialRevocationSimulation:
    def test_rotating_a_stale_credential_zeroes_the_hygiene_penalty(self, compiled_graph, weights_config):
        node_data = compiled_graph.nodes["sp-id-08"]
        result = simulate_credential_revocation(node_data, weights_config)

        assert result["hygiene_penalty_before"] == 40.0
        assert result["hygiene_penalty_after"] == 0.0
        assert result["hygiene_penalty_reduction"] == 40.0

    def test_node_with_no_credentials_has_nothing_to_reduce(self, compiled_graph, weights_config):
        node_data = compiled_graph.nodes["sp-id-18"]  # orphaned, no creds
        result = simulate_credential_revocation(node_data, weights_config)

        assert result["hygiene_penalty_before"] == 0.0
        assert result["hygiene_penalty_reduction"] == 0.0
