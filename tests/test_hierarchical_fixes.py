"""
tests/test_hierarchical_fixes.py

Phase 4b-4: automated tests locking in the two Hierarchical layout fixes
made in response to GRAPH_ISSUE.pdf:

  Part A (src/ui/graph_canvas.py, compute_dynamic_levels()) -- unrelated/
  disconnected service_principal nodes used to be assigned level 0, the
  SAME level as the selected identity itself. For any low-blast-radius
  identity this meant 15-19 unrelated nodes piling into the selected
  identity's own column, burying its actual attack-path chain. Fixed by
  pushing them to max_pred + 5 instead.

  Part B (src/ui/app.py, the "Show Low/Medium Risk Identities" toggle +
  expanding force_nodes to include the full blast radius, not just the
  shortest-path nodes) -- declutters the graph by hiding Low/Medium tier
  noise by default, while guaranteeing no node that's part of the
  highlighted blast radius can ever be hidden by that filtering.

This is deliberately the most important of the 4b test phases: it exists
specifically so the exact bug from GRAPH_ISSUE.pdf can never silently
come back unnoticed.

A NOTE ON PART B'S TEST DESIGN: filter_graph_for_visibility() lives
inline in app.py's page script (not extracted into an importable
module), and app.py can't simply be imported the way components.py or
simulator.py can -- it runs real Streamlit calls (e.g. st.set_page_config)
at module level the moment it's imported. So unlike Part A's tests below
(which import and call the REAL compute_dynamic_levels() from
graph_canvas.py), Part B's tests duplicate filter_graph_for_visibility()'s
logic here rather than exercising app.py's actual copy directly. That's
a real, worth-flagging trade-off: this locks in the INTENDED behavior,
but won't automatically catch a future edit to app.py's own copy
silently drifting from it. Extracting filter_graph_for_visibility() into
an importable module (e.g. simulator.py) would close that gap -- noted
here as a suggestion, not done as part of this phase.
"""

import sys
from pathlib import Path

import pytest

BASE_DIR = Path(__file__).resolve().parents[1]
UI_DIR = BASE_DIR / "src" / "ui"
if str(UI_DIR) not in sys.path:
    sys.path.insert(0, str(UI_DIR))

from graph_canvas import compute_dynamic_levels  # noqa: E402
from simulator import compute_blast_radius, trace_shortest_attack_path  # noqa: E402


# ---------------------------------------------------------------------------
# Part A: compute_dynamic_levels() -- the root-cause fix itself
# ---------------------------------------------------------------------------

def _build_filtered_graph_and_force_nodes(compiled_graph, scores_manifest, identity_id, show_low_med, show_cred=False):
    """
    Exact replica of app.py's Home-page filtering pipeline: trace the
    shortest path, force-keep the selected identity + tenant root + the
    shortest-path nodes + the FULL blast radius (Part B), then filter by
    tier, then strip CredentialControl edges (matching show_cred=False,
    the real default on both Home and Attack Graph pages -- omitting
    this step lets sp-id-08 appear as a phantom "predecessor" of
    unrelated identities via the reversed-graph BFS, which is a bug in
    THIS replica, not in the real app.py). See the module docstring for
    why this is duplicated rather than imported.
    """
    blast = compute_blast_radius(compiled_graph, identity_id)
    path = trace_shortest_attack_path(compiled_graph, identity_id, "entra-id-tenant-root")

    force_nodes = {identity_id, "entra-id-tenant-root"}
    if path:
        force_nodes.update(path)
    force_nodes.update(blast["reachable_nodes"])

    nodes_to_keep = []
    for node_id, data in compiled_graph.nodes(data=True):
        if node_id in force_nodes:
            nodes_to_keep.append(node_id)
            continue
        if data.get("type") != "service_principal":
            nodes_to_keep.append(node_id)
        else:
            tier = scores_manifest.get(node_id, {}).get("tier", "Low")
            if tier in ("Critical", "High"):
                nodes_to_keep.append(node_id)
            elif tier == "Medium" and show_low_med:
                nodes_to_keep.append(node_id)
            elif tier == "Low" and show_low_med:
                nodes_to_keep.append(node_id)

    filtered = compiled_graph.subgraph(nodes_to_keep).copy()

    if not show_cred:
        # show_cred=False (the real default on both Home and Attack Graph
        # pages): strip CredentialControl edges.
        edges_to_remove = [
            (u, v) for u, v, d in filtered.edges(data=True)
            if d.get("relationship") == "CredentialControl"
        ]
        filtered.remove_edges_from(edges_to_remove)

    return filtered, blast, force_nodes


class TestComputeDynamicLevelsPartA:
    @pytest.mark.parametrize("identity_id", ["sp-id-01", "sp-id-09", "sp-id-20"])
    def test_no_unrelated_sp_shares_selected_identity_level_low_blast_radius(
        self, compiled_graph, scores_manifest, identity_id
    ):
        filtered, _, _ = _build_filtered_graph_and_force_nodes(
            compiled_graph, scores_manifest, identity_id, show_low_med=True
        )
        levels = compute_dynamic_levels(filtered, identity_id)

        selected_level = levels[identity_id]
        colliding = [
            n for n, lvl in levels.items()
            if lvl == selected_level and n != identity_id
            and filtered.nodes[n].get("type") == "service_principal"
        ]
        assert colliding == [], (
            f"{identity_id}: unrelated SP(s) {colliding} share its own level "
            f"{selected_level} -- this is exactly the GRAPH_ISSUE.pdf bug."
        )

    def test_no_unrelated_sp_shares_selected_identity_level_high_blast_radius(
        self, compiled_graph, scores_manifest
    ):
        # sp-reporting-svc: ~96% blast radius, the case that looked fine
        # even with the bug present (almost nothing fell into the buggy
        # fallback bucket) -- still worth locking in explicitly.
        filtered, _, _ = _build_filtered_graph_and_force_nodes(
            compiled_graph, scores_manifest, "sp-id-08", show_low_med=True
        )
        levels = compute_dynamic_levels(filtered, "sp-id-08")

        selected_level = levels["sp-id-08"]
        colliding = [
            n for n, lvl in levels.items()
            if lvl == selected_level and n != "sp-id-08"
            and filtered.nodes[n].get("type") == "service_principal"
        ]
        assert colliding == []

    def test_unrelated_sps_land_exactly_five_levels_past_the_selected_node(
        self, compiled_graph, scores_manifest
    ):
        # Locks in the EXACT fix value (max_pred + 5), not just "doesn't
        # collide" -- a regression test tied to the specific line changed
        # in Part A.
        filtered, _, _ = _build_filtered_graph_and_force_nodes(
            compiled_graph, scores_manifest, "sp-id-01", show_low_med=True
        )
        levels = compute_dynamic_levels(filtered, "sp-id-01")

        selected_level = levels["sp-id-01"]  # max_pred, expected 0 here (no predecessors)
        unrelated_sp_levels = {
            lvl for n, lvl in levels.items()
            if filtered.nodes[n].get("type") == "service_principal" and n != "sp-id-01"
        }
        assert unrelated_sp_levels == {selected_level + 5}

    def test_blast_radius_nodes_get_progressively_increasing_levels(
        self, compiled_graph, scores_manifest
    ):
        # Sanity check on the hop-based leveling logic itself (unrelated
        # to the fix, but worth confirming it still works). Needs
        # show_cred=True here specifically: sp-id-08's 1-hop and 2-hop
        # reachability is almost entirely via CredentialControl edges
        # (confirmed against the real graph -- 19 of its 20 outgoing
        # edges are CredentialControl), and CredentialControl is hidden
        # by default. With the real default (show_cred=False), those
        # nodes are correctly invisible to the level algorithm too --
        # they still render (force-kept) and still glow (blast radius
        # highlighting), just positioned in the standard disconnected
        # bucket rather than a hop-based level, which is correct given
        # the edges connecting them aren't part of the rendered graph at
        # all. That's the real app's intended behavior, not a bug -- this
        # test just needs the CredentialControl-visible view to exercise
        # what it's actually checking.
        filtered, blast, _ = _build_filtered_graph_and_force_nodes(
            compiled_graph, scores_manifest, "sp-id-08", show_low_med=True, show_cred=True
        )
        levels = compute_dynamic_levels(filtered, "sp-id-08")

        one_hop = blast["hops"]["1"]
        two_hop = blast["hops"].get("2", [])
        assert one_hop, "expected sp-id-08 to have 1-hop reachable nodes"
        assert two_hop, "expected sp-id-08 to have 2-hop reachable nodes"

        max_one_hop_level = max(levels[n] for n in one_hop)
        min_two_hop_level = min(levels[n] for n in two_hop)
        assert max_one_hop_level < min_two_hop_level


# ---------------------------------------------------------------------------
# Part B: full blast radius is always force-kept, tier filtering still
# declutters everything else.
# ---------------------------------------------------------------------------

class TestForceNodesPartB:
    @pytest.mark.parametrize("identity_id", ["sp-id-01", "sp-id-09", "sp-id-08"])
    def test_full_blast_radius_is_always_present_regardless_of_toggle(
        self, compiled_graph, scores_manifest, identity_id
    ):
        for show_low_med in (False, True):
            filtered, blast, _ = _build_filtered_graph_and_force_nodes(
                compiled_graph, scores_manifest, identity_id, show_low_med
            )
            missing = set(blast["reachable_nodes"]) - set(filtered.nodes())
            assert missing == set(), (
                f"{identity_id} (toggle={show_low_med}): blast-radius node(s) "
                f"{missing} were hidden by tier filtering -- a node can never "
                f"be asked to glow as part of the blast radius while also "
                f"being absent from the render."
            )

    def test_toggle_off_excludes_unrelated_low_tier_noise(self, compiled_graph, scores_manifest):
        # The actual decluttering benefit, not just the safety guarantee:
        # a small-blast-radius identity should render far fewer than all
        # 25 nodes with the toggle off.
        filtered_off, _, _ = _build_filtered_graph_and_force_nodes(
            compiled_graph, scores_manifest, "sp-id-01", show_low_med=False
        )
        assert filtered_off.number_of_nodes() < compiled_graph.number_of_nodes()

    def test_toggle_on_restores_the_full_graph(self, compiled_graph, scores_manifest):
        filtered_on, _, _ = _build_filtered_graph_and_force_nodes(
            compiled_graph, scores_manifest, "sp-id-01", show_low_med=True
        )
        assert filtered_on.number_of_nodes() == compiled_graph.number_of_nodes()
