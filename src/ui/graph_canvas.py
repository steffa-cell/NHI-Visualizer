"""
src/ui/graph_canvas.py

Phase 6: Converts the compiled nx.DiGraph into streamlit-agraph Node/Edge
objects for interactive rendering.

Visual-polish pass: adds a `layout_mode` switch ("physics" | "hierarchical")
so the Attack Graph tab can toggle between a tamed force-directed view and
a clean top-down tree, plus dark-theme-friendly resource colors and
on-canvas zoom/pan controls (the fix for "runs here and there" / hard to
control panning). build_agraph_elements()'s signature and return shape
are unchanged.
"""

import networkx as nx
import streamlit as st
from streamlit_agraph import agraph, Node, Edge, Config

NODE_TYPE_SHAPES = {
    "service_principal": "dot",
    "resource_group": "square",
    "key_vault": "diamond",
    "storage_account": "triangle",
    "tenant_root": "star",
}

# Brightened for visibility against the dark glass background -- the
# originals were tuned for a light page and nearly vanished on dark.
NODE_TYPE_BASE_COLOR = {
    "resource_group": "#7b86c4",
    "key_vault": "#c9a4ff",
    "storage_account": "#7fe0cf",
    "tenant_root": "#ffd166",
}

RELATIONSHIP_COLORS = {
    "RoleAssignment": "#8ecae6",
    "AccessPolicy": "#48cae4",
    "DirectoryRole": "#fb8500",
    "CredentialControl": "#ff5d6c",
}


def build_agraph_elements(
    graph: nx.DiGraph,
    scores_manifest: dict,
    tier_color_fn,
    highlighted_node: str = None,
    blast_radius_nodes: set = None,
):
    """
    Translate the compiled attack graph into streamlit-agraph Node/Edge
    lists. Service principals are colored by risk tier (reusing the same
    tier_color_fn as the data table in components.py). Resource nodes use
    fixed type colors. highlighted_node / blast_radius_nodes get thicker
    borders so a selected "what-if compromise" scenario is obvious.
    """
    blast_radius_nodes = blast_radius_nodes or set()
    nodes = []

    for node_id, data in graph.nodes(data=True):
        node_type = data.get("type", "service_principal")
        label = data.get("display_name") or node_id

        if node_type == "service_principal":
            result = scores_manifest.get(node_id, {})
            tier = result.get("tier", "Low")
            score = result.get("score", 0)
            color = tier_color_fn(tier)
            size = 14 + (score / 100.0) * 20  # 14-34px, scaled by risk score
            tooltip = f"{label}\nTier: {tier}\nScore: {score}"
        else:
            color = NODE_TYPE_BASE_COLOR.get(node_type, "#888888")
            size = 26
            tooltip = f"{label}\nType: {node_type}"

        is_highlighted = node_id == highlighted_node
        in_blast_radius = node_id in blast_radius_nodes
        border_width = 5 if is_highlighted else (3 if in_blast_radius else 1)
        if is_highlighted:
            size += 8

        nodes.append(
            Node(
                id=node_id,
                label=label,
                title=tooltip,
                size=size,
                color=color,
                shape=NODE_TYPE_SHAPES.get(node_type, "dot"),
                borderWidth=border_width,
                font={"color": "#f1f0ff", "size": 13},
            )
        )

    edges = []
    for u, v, data in graph.edges(data=True):
        relationship = data.get("relationship", "RoleAssignment")
        edges.append(
            Edge(
                source=u,
                target=v,
                label=relationship,
                color=RELATIONSHIP_COLORS.get(relationship, "#999999"),
                font={"color": "#aab0cc", "size": 9, "strokeWidth": 0},
            )
        )

    return nodes, edges


# Tamed force-directed layout: keeps the organic clustering but adds
# stabilization + overlap avoidance so the graph settles instead of
# jittering indefinitely while you pan/zoom.
_PHYSICS_OPTIONS = {
    "enabled": True,
    "solver": "barnesHut",
    "barnesHut": {
        "gravitationalConstant": -2600,
        "centralGravity": 0.2,
        "springLength": 170,
        "springConstant": 0.025,
        "damping": 0.5,
        "avoidOverlap": 0.7,
    },
    "stabilization": {"enabled": True, "iterations": 300, "fit": True},
    "minVelocity": 1.0,
    "maxVelocity": 30,
}

# Clean top-down tree: every node gets a fixed slot, nothing drifts.
# direction/sortMethod/spacing are best-effort on agraph 0.0.45 -- the
# core hierarchical.enabled toggle below is the part that's guaranteed.
_HIERARCHICAL_LAYOUT = {
    "hierarchical": {
        "enabled": True,
        "direction": "LR",
        "sortMethod": "directed",
        "levelSeparation": 220,
        "nodeSpacing": 140,
        "treeSpacing": 200,
    }
}

_INTERACTION_OPTIONS = {
    "hover": True,
    "navigationButtons": True,
    "keyboard": True,
    "zoomView": True,
    "dragView": True,
    "dragNodes": True,
}


def build_agraph_config(
    layout_mode: str = "physics", height: int = 700, width: str = "100%"
) -> Config:
    """
    layout_mode="physics" -- tamed force-directed clustering (default).
    layout_mode="hierarchical" -- fixed top-down tree, physics off.
    """
    if layout_mode == "hierarchical":
        return Config(
            height=height,
            width=width,
            directed=True,
            physics=False,
            hierarchical=True,
            layout=_HIERARCHICAL_LAYOUT,
            interaction=_INTERACTION_OPTIONS,
            nodeHighlightBehavior=True,
            highlightColor="#ffd166",
            collapsible=False,
        )

    return Config(
        height=height,
        width=width,
        directed=True,
        physics=_PHYSICS_OPTIONS,
        hierarchical=False,
        interaction=_INTERACTION_OPTIONS,
        nodeHighlightBehavior=True,
        highlightColor="#ffd166",
        collapsible=False,
    )


def render_graph_canvas(
    graph: nx.DiGraph,
    scores_manifest: dict,
    tier_color_fn,
    highlighted_node: str = None,
    blast_radius_nodes: set = None,
    layout_mode: str = "physics",
):
    """
    Build and render the interactive network canvas, wrapped in a
    bordered "glass" panel. Returns the clicked node ID (or None).
    """
    nodes, edges = build_agraph_elements(
        graph, scores_manifest, tier_color_fn, highlighted_node, blast_radius_nodes
    )
    config = build_agraph_config(layout_mode=layout_mode)
    with st.container(border=True):
        return agraph(nodes=nodes, edges=edges, config=config)
