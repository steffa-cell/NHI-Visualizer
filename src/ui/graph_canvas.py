"""
src/ui/graph_canvas.py

Phase 6: Converts the compiled nx.DiGraph into streamlit-agraph Node/Edge
objects for interactive rendering.

Visual-redesign pass: aligns node shapes, sizes, colors, and borders to the
PDF specification. Sets up custom glow effects (using shadows), edge styles,
shortest path highlighting, spotlight mode (dimming unrelated elements), and 
hierarchical LR mapping.
"""

import networkx as nx
import streamlit as st
from streamlit_agraph import agraph, Node, Edge, Config

# Node Type -> Shape mapping
NODE_TYPE_SHAPES = {
    "service_principal": "circle",
    "resource_group": "square",
    "key_vault": "diamond",
    "storage_account": "triangle",
    "tenant_root": "star",
}

# Border and background colors for node types (do not use border for risk)
NODE_TYPE_BORDER_COLOR = {
    "service_principal": "#cbd5e1", # Slate-gray type indicator
    "resource_group": "#5c6bc0",     # Slate Blue
    "storage_account": "#06b6d4",    # Cyan
    "key_vault": "#a855f7",          # Purple
    "tenant_root": "#ffd700",        # Gold
}

NODE_TYPE_BG_COLOR = {
    "resource_group": "#1e1b4b",     # Dark Slate Blue
    "storage_account": "#083344",    # Dark Cyan
    "key_vault": "#3b0764",          # Dark Purple
    "tenant_root": "#451a03",        # Dark Gold
}

# Edge type colors
RELATIONSHIP_COLORS = {
    "RoleAssignment": "#3b82f6",     # Azure Blue
    "AccessPolicy": "#00ffff",       # Bright Cyan
    "DirectoryRole": "#f97316",      # Orange
    "CredentialControl": "#ef4444",  # Red
}


def build_agraph_elements(
    graph: nx.DiGraph,
    scores_manifest: dict,
    tier_color_fn,
    highlighted_node: str = None,
    blast_radius_nodes: set = None,
    shortest_path_edges: set = None,
):
    """
    Translate the compiled attack graph into streamlit-agraph Node/Edge lists.
    Adheres strictly to the PDF visuals:
      - Service Principals (Circle, fill color only by Risk Tier, size only by Risk Score).
      - Infrastructure Resources (noticeably larger, customized by type, border indicates type).
      - Glow rule: selected node (Yellow glow), Key Vault (Purple glow), Tenant Root (Gold glow),
        blast radius (Azure Blue glow). Glow never indicates risk.
      - Spotlight mode: dim unrelated nodes and edges to 15% opacity.
      - Hierarchical alignment via explicit level values.
    """
    blast_radius_nodes = blast_radius_nodes or set()
    shortest_path_edges = shortest_path_edges or set()
    nodes = []

    # 1. Determine active elements for Spotlight Mode if a node is selected
    active_nodes = set()
    if highlighted_node is not None:
        direct_neighbors = set(graph.successors(highlighted_node)) | set(graph.predecessors(highlighted_node))
        shortest_path_nodes = set()
        for u, v in shortest_path_edges:
            shortest_path_nodes.add(u)
            shortest_path_nodes.add(v)
        # Keep visible: selected node, neighbors, blast radius, shortest path, and target
        active_nodes = {highlighted_node} | direct_neighbors | blast_radius_nodes | shortest_path_nodes | {"entra-id-tenant-root"}

    total_nodes = max(1, graph.number_of_nodes())

    # 2. Compile Nodes
    for node_id, data in graph.nodes(data=True):
        node_type = data.get("type", "service_principal")
        label = data.get("display_name") or node_id

        # Determine level for hierarchical Left-to-Right layout
        if node_type == "service_principal":
            level = 0
        elif node_type in ("resource_group", "storage_account"):
            level = 1
        else: # Key Vault / Tenant Root
            level = 2

        # Check Spotlight Dimming
        is_dimmed = highlighted_node is not None and node_id not in active_nodes

        # Calculate metrics for tooltip
        reachable_count = len(nx.descendants(graph, node_id))
        blast_radius_pct = round((reachable_count / total_nodes) * 100.0, 2)

        # Style based on Node Type
        if node_type == "service_principal":
            result = scores_manifest.get(node_id, {})
            tier = result.get("tier", "Low")
            score = result.get("score", 0)
            
            fill_color = tier_color_fn(tier)
            border_color = NODE_TYPE_BORDER_COLOR["service_principal"]
            
            # Size determined ONLY by risk score
            size = 15 + (score / 100.0) * 20
            
            perms = data.get("permissions", [])
            creds = data.get("credentials", {})
            has_pw = len(creds.get("password_credentials", [])) > 0
            cred_status = "Secret Present" if has_pw else "No Credentials"

            tooltip = (
                f"Display Name: {label}\n"
                f"Identity Type: Service Principal\n"
                f"Risk Score: {score} / 100\n"
                f"Risk Tier: {tier}\n"
                f"Permission Count: {len(perms)}\n"
                f"Reachable Nodes: {reachable_count}\n"
                f"Blast Radius: {blast_radius_pct}%\n"
                f"Credential Status: {cred_status}"
            )
        else:
            border_color = NODE_TYPE_BORDER_COLOR.get(node_type, "#ffffff")
            fill_color = NODE_TYPE_BG_COLOR.get(node_type, "#1e293b")
            
            # Noticeably larger than service principals
            size = 55 if node_type == "tenant_root" else 42
            
            friendly_type = {
                "resource_group": "Resource Group",
                "key_vault": "Key Vault",
                "storage_account": "Storage Account",
                "tenant_root": "Tenant Root"
            }.get(node_type, "Infrastructure Resource")

            tooltip = (
                f"Display Name: {label}\n"
                f"Identity Type: {friendly_type}\n"
                f"Risk Score: N/A\n"
                f"Risk Tier: N/A\n"
                f"Permission Count: N/A\n"
                f"Reachable Nodes: {reachable_count}\n"
                f"Blast Radius: {blast_radius_pct}%\n"
                f"Credential Status: N/A"
            )

        # Apply Spotlight dimming effect to colors
        if is_dimmed:
            border_color = "rgba(71, 85, 105, 0.15)"
            fill_color = "rgba(15, 22, 41, 0.15)"

        color_config = {
            "background": fill_color,
            "border": border_color,
            "highlight": {"background": fill_color, "border": border_color},
            "hover": {"background": fill_color, "border": border_color}
        }

        # Glow indicators (never indicate risk)
        has_shadow = False
        shadow_color = None
        shadow_size = 15

        if not is_dimmed:
            if node_id == highlighted_node:
                has_shadow = True
                shadow_color = "#ffd700"  # Yellow glow for selected node
                shadow_size = 22
            elif node_type == "tenant_root":
                has_shadow = True
                shadow_color = "#ffd700"  # Gold glow for Tenant Root
                shadow_size = 22
            elif node_type == "key_vault":
                has_shadow = True
                shadow_color = "#a855f7"  # Purple glow for Key Vault
                shadow_size = 18
            elif node_id in blast_radius_nodes:
                has_shadow = True
                shadow_color = "#3b82f6"  # Azure Blue glow for blast radius
                shadow_size = 15

        shadow_config = {
            "enabled": True,
            "color": shadow_color,
            "size": shadow_size,
            "x": 0,
            "y": 0
        } if has_shadow else {"enabled": False}

        font_config = {
            "color": "rgba(100, 116, 139, 0.15)" if is_dimmed else "#ffffff",
            "size": 12,
            "strokeWidth": 3,
            "strokeColor": "#080c16",
            "face": "Inter, sans-serif"
        }

        nodes.append(
            Node(
                id=node_id,
                label=label,
                title=tooltip,
                size=size,
                color=color_config,
                shape=NODE_TYPE_SHAPES.get(node_type, "circle"),
                borderWidth=3,
                font=font_config,
                shadow=shadow_config,
                level=level,
            )
        )

    # 3. Compile Edges
    edges = []
    smooth_config = {"enabled": True, "type": "cubicBezier", "roundness": 0.4}

    for u, v, data in graph.edges(data=True):
        relationship = data.get("relationship", "RoleAssignment")
        
        # Check if on the shortest attack path
        is_on_shortest_path = shortest_path_edges and (
            (u, v) in shortest_path_edges or (v, u) in shortest_path_edges
        )

        # Style edges
        if is_on_shortest_path:
            edge_color = "#ffd700"   # Bright Glowing Yellow
            width = 6.0              # Thicker than normal
            dashes = False
            shadow_config = {
                "enabled": True,
                "color": "#ffd700",
                "size": 12,
                "x": 0,
                "y": 0
            }
        else:
            edge_color = RELATIONSHIP_COLORS.get(relationship, "#94a3b8")
            dashes = True if relationship == "CredentialControl" else False
            width = 5.0 if relationship == "CredentialControl" else 2.5
            shadow_config = {"enabled": False}

        # Apply Spotlight dimming effect to edges
        if highlighted_node is not None:
            # Dim edge if either end is not in the active set
            if u not in active_nodes or v not in active_nodes:
                edge_color = "#1e293b"
                width = 1.0
                dashes = True
                shadow_config = {"enabled": False}

        edge_font = {
            "color": "rgba(71, 85, 105, 0.05)" if (highlighted_node is not None and (u not in active_nodes or v not in active_nodes)) else "#cbd5e1",
            "size": 9,
            "strokeWidth": 0,
            "face": "Inter, sans-serif"
        }

        edges.append(
            Edge(
                source=u,
                target=v,
                label=relationship,
                color=edge_color,
                font=edge_font,
                width=width,
                dashes=dashes,
                smooth=smooth_config,
                arrows="to",
                shadow=shadow_config,
            )
        )

    return nodes, edges


# Tamed force-directed layout config (physics mode)
_PHYSICS_OPTIONS = {
    "enabled": True,
    "solver": "barnesHut",
    "barnesHut": {
        "gravitationalConstant": -3500,
        "centralGravity": 0.15,
        "springLength": 200,
        "springConstant": 0.02,
        "damping": 0.6,
        "avoidOverlap": 1.0,  # Maximize overlap avoidance
    },
    "stabilization": {"enabled": True, "iterations": 500, "fit": True},
    "minVelocity": 0.75,
    "maxVelocity": 30,
}

# Clean Left-to-Right tree configuration
_HIERARCHICAL_LAYOUT = {
    "hierarchical": {
        "enabled": True,
        "direction": "LR",
        "sortMethod": "directed",
        "levelSeparation": 350,  # Generous separation
        "nodeSpacing": 200,      # Prevent overlapping
        "treeSpacing": 220,
        "blockShifting": True,
        "edgeMinimization": True,
        "parentCentralization": True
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
    layout_mode="physics" -- force-directed clustering.
    layout_mode="hierarchical" -- Left-to-Right hierarchical flow.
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
    shortest_path_edges: set = None,
    layout_mode: str = "hierarchical",
):
    """
    Build and render the interactive network canvas, default to hierarchical layout.
    """
    nodes, edges = build_agraph_elements(
        graph,
        scores_manifest,
        tier_color_fn,
        highlighted_node=highlighted_node,
        blast_radius_nodes=blast_radius_nodes,
        shortest_path_edges=shortest_path_edges,
    )
    config = build_agraph_config(layout_mode=layout_mode)
    with st.container(border=True):
        return agraph(nodes=nodes, edges=edges, config=config)
