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


def _flatten(html: str) -> str:
    """Collapse a multi-line, indented HTML template into a single line
    with no blank lines and no leading whitespace.

    Streamlit's st.markdown(unsafe_allow_html=True) still runs the string
    through a CommonMark parser before injecting the HTML, and CommonMark
    ends a raw-HTML block at the first blank line. legend_html below is a
    heavily indented, multi-panel triple-quoted string, so without this
    the back panels render as literal visible text instead of HTML (this
    is the exact bug: Panel 1 rendering fine while Panels 2 and 3 show up
    as raw source text). Flattening to one line with no blank lines
    sidesteps the failure mode entirely.
    """
    lines = [ln.strip() for ln in html.splitlines()]
    return " ".join(ln for ln in lines if ln)

# Node Type -> Shape mapping (use vis.js shapes that place labels outside/below)
NODE_TYPE_SHAPES = {
    "service_principal": "dot",
    "resource_group": "square",
    "key_vault": "diamond",
    "storage_account": "triangle",
    "tenant_root": "star",
}

# Border and background colors for node types (matching reference image)
NODE_TYPE_BORDER_COLOR = {
    "service_principal": "#cbd5e1", # Slate-gray fallback
    "resource_group": "#3b82f6",     # Azure Blue
    "storage_account": "#00ffff",    # Bright Cyan
    "key_vault": "#a855f7",          # Purple
    "tenant_root": "#ffd700",        # Gold
}

NODE_TYPE_BG_COLOR = {
    "resource_group": "#081730",     # Dark Azure Blue
    "storage_account": "#092a3a",    # Dark Cyan
    "key_vault": "#1f0c30",          # Dark Purple
    "tenant_root": "#2d2008",        # Dark Gold
}

# Dark glass-style background colors for risk tiers
TIER_BG_COLORS = {
    "Critical": "#1b0c0c",  # Dark Crimson
    "High": "#1f0f08",      # Dark Orange-Brown
    "Medium": "#1b1708",    # Dark Gold-Brown
    "Low": "#09170e",       # Dark Forest Green
}

# Edge type colors
RELATIONSHIP_COLORS = {
    "RoleAssignment": "#3b82f6",     # Azure Blue
    "AccessPolicy": "#00ffff",       # Bright Cyan
    "DirectoryRole": "#f97316",      # Orange
    "CredentialControl": "#ef4444",  # Red
}


def to_rgba(hex_color: str, alpha: float = 0.15) -> str:
    """Convert hex color (#RRGGBB) to rgba string with specified opacity."""
    if hex_color.startswith("#"):
        hex_val = hex_color.lstrip("#")
        if len(hex_val) == 3:
            hex_val = "".join(c * 2 for c in hex_val)
        try:
            r = int(hex_val[0:2], 16)
            g = int(hex_val[2:4], 16)
            b = int(hex_val[4:6], 16)
            return f"rgba({r}, {g}, {b}, {alpha})"
        except ValueError:
            pass
    return hex_color


def compute_dynamic_levels(graph: nx.DiGraph, highlighted_node: str = None) -> dict:
    """
    Compute levels dynamically for a Left-to-Right hierarchical flow.
    The selected node (entry point) is aligned to the left, intermediate nodes
    in the middle, and targets on the right.
    """
    levels = {}
    # Default level mapping based on node type
    for node_id, data in graph.nodes(data=True):
        node_type = data.get("type", "service_principal")
        if node_type == "service_principal":
            levels[node_id] = 0
        elif node_type == "resource_group":
            levels[node_id] = 1
        elif node_type == "storage_account":
            levels[node_id] = 2
        elif node_type == "key_vault":
            levels[node_id] = 3
        else: # tenant_root
            levels[node_id] = 4

    if highlighted_node is not None and highlighted_node in graph:
        try:
            # 1. Predecessors of highlighted_node (nodes that can reach S)
            rev_lengths = nx.single_source_shortest_path_length(graph.reverse(), highlighted_node)
            # 2. Successors of highlighted_node (nodes reachable from S)
            lengths = nx.single_source_shortest_path_length(graph, highlighted_node)

            max_pred = max(rev_lengths.values()) if rev_lengths else 0

            # Override levels for connected nodes
            for node_id in graph.nodes():
                if node_id in rev_lengths:
                    levels[node_id] = max_pred - rev_lengths[node_id]
                elif node_id in lengths:
                    levels[node_id] = max_pred + lengths[node_id]
                else:
                    # Look for path from predecessors of S
                    assigned = False
                    for pred_id, pred_dist in sorted(rev_lengths.items(), key=lambda x: x[1]):
                        pred_level = max_pred - pred_dist
                        p_lengths = nx.single_source_shortest_path_length(graph, pred_id)
                        if node_id in p_lengths:
                            levels[node_id] = pred_level + p_lengths[node_id]
                            assigned = True
                            break
                    
                    if not assigned:
                        # Fallback for disconnected nodes: offset them
                        node_type = graph.nodes[node_id].get("type", "service_principal")
                        if node_type == "service_principal":
                            # ROOT-CAUSE FIX (graph-issue PDF): the selected
                            # node's own level is `max_pred` (see the
                            # `rev_lengths` branch above), so hardcoding 0
                            # here made every disconnected/unrelated SP land
                            # on the SAME level as the selected identity --
                            # for low-blast-radius identities that's 15-19
                            # nodes stacked in one vis.js column, burying the
                            # actually-relevant chain. Push them past the
                            # meaningful chain (deepest resource fallback is
                            # max_pred+4) instead, so they form their own
                            # separate trailing group that never collides
                            # with the selected node or its blast radius.
                            levels[node_id] = max_pred + 5
                        elif node_type == "resource_group":
                            levels[node_id] = max_pred + 1
                        elif node_type == "storage_account":
                            levels[node_id] = max_pred + 2
                        elif node_type == "key_vault":
                            levels[node_id] = max_pred + 3
                        else:
                            levels[node_id] = max_pred + 4
        except Exception:
            pass

    # Normalize to ensure all levels are >= 0
    if levels:
        min_level = min(levels.values())
        if min_level < 0:
            for k in levels:
                levels[k] -= min_level

    return levels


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
      - Service Principals (Circle/Dot, fill color by Risk Tier, border by Risk Tier, size by Risk Score).
      - Infrastructure Resources (noticeably larger, customized by type, border indicates type).
      - Glow rule: shadow colors matching the border colors of active elements, larger for selected and tenant root.
      - Spotlight mode: dim unrelated nodes and edges to 10-20% opacity.
      - Hierarchical alignment via dynamically computed levels.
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

    # Dynamic Level Calculation
    node_levels = compute_dynamic_levels(graph, highlighted_node)

    # 2. Compile Nodes
    for node_id, data in graph.nodes(data=True):
        node_type = data.get("type", "service_principal")
        display_name = data.get("display_name") or node_id
        level = node_levels.get(node_id, 0)

        # Check Spotlight Dimming
        is_dimmed = highlighted_node is not None and node_id not in active_nodes

        # Calculate metrics for tooltip
        reachable_count = len(nx.descendants(graph, node_id))
        total_nodes = max(1, graph.number_of_nodes())
        blast_radius_pct = round((reachable_count / total_nodes) * 100.0, 2)

        # Style based on Node Type
        if node_type == "service_principal":
            result = scores_manifest.get(node_id, {})
            tier = result.get("tier", "Low")
            score = result.get("score", 0)
            
            border_color = tier_color_fn(tier)
            fill_color = TIER_BG_COLORS.get(tier, "#09170e")
            
            # Size determined by risk score (ranges from 30 to 60)
            size = 30 + (score / 100.0) * 30
            
            # Multi-line label matching reference: Name / "Service Principal" / (Tier)
            label = f"{display_name}\nService Principal\n({tier})"
            
            perms = data.get("permissions", [])
            creds = data.get("credentials", {})
            has_pw = len(creds.get("password_credentials", [])) > 0
            cred_status = "Secret Present" if has_pw else "No Credentials"

            tooltip = (
                f"Display Name: {display_name}\n"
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
            
            # Crown jewels and other infrastructure are noticeably larger than service principals
            if node_type == "tenant_root":
                size = 85
                label = "Tenant Root\nFull Directory Control"
            else:
                friendly_name = {
                    "resource_group": "Resource Group",
                    "key_vault": "Key Vault",
                    "storage_account": "Storage Account"
                }.get(node_type, "Resource")
                label = f"{display_name}\n{friendly_name}"
                
                if node_type == "key_vault":
                    size = 70
                elif node_type == "storage_account":
                    size = 60
                else: # resource_group
                    size = 50
            
            friendly_type = {
                "resource_group": "Resource Group",
                "key_vault": "Key Vault",
                "storage_account": "Storage Account",
                "tenant_root": "Tenant Root"
            }.get(node_type, "Infrastructure Resource")

            tooltip = (
                f"Display Name: {display_name}\n"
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
            border_color = to_rgba(border_color, 0.15)
            fill_color = to_rgba(fill_color, 0.10)

        color_config = {
            "background": fill_color,
            "border": border_color,
            "highlight": {"background": fill_color, "border": border_color},
            "hover": {"background": fill_color, "border": border_color}
        }

        # Neon glow: every node gets a permanent baseline glow matching its
        # own border color (the reference design's "always-on neon ring"
        # look), which intensifies for the selected node, nodes on the
        # active attack path, the tenant root when a path is active, and
        # blast-radius nodes. Dimmed (spotlight-mode) nodes keep only a
        # faint glow so the highlighted path still reads as the focus.
        has_shadow = True
        shadow_color = border_color
        shadow_size = 4 if is_dimmed else 9

        if highlighted_node is not None and not is_dimmed:
            if node_id == highlighted_node:
                # Selected entry point node gets a strong glow
                shadow_color = border_color
                shadow_size = 30
            elif node_id == "entra-id-tenant-root" and shortest_path_edges:
                # Active attack path destination gets a strong gold glow
                shadow_color = "#ffd700"
                shadow_size = 30
            elif shortest_path_edges and any(node_id == u or node_id == v for u, v in shortest_path_edges):
                # Nodes on active shortest path get prominent glow
                shadow_color = border_color if node_type != "tenant_root" else "#ffd700"
                shadow_size = 25
            elif node_id in blast_radius_nodes:
                # Direct blast radius nodes get medium glow
                shadow_color = border_color
                shadow_size = 20

        shadow_config = {
            "enabled": True,
            "color": shadow_color,
            "size": shadow_size,
            "x": 0,
            "y": 0
        } if has_shadow else {"enabled": False}

        # Clear active nodes font styling
        label_size = 12
        if highlighted_node is not None:
            if node_id == highlighted_node:
                label_size = 14
            elif shortest_path_edges and any(node_id == u or node_id == v for u, v in shortest_path_edges):
                label_size = 13

        font_config = {
            "color": "rgba(148, 163, 184, 0.20)" if is_dimmed else "#ffffff",
            "size": label_size,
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
                shape=NODE_TYPE_SHAPES.get(node_type, "dot"),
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
            width = 8.0              # Thicker than normal
            dashes = False
            shadow_config = {
                "enabled": True,
                "color": "#ffd700",
                "size": 15,
                "x": 0,
                "y": 0
            }
        else:
            edge_color = RELATIONSHIP_COLORS.get(relationship, "#94a3b8")
            dashes = True if relationship == "CredentialControl" else False
            width = 3.0
            shadow_config = {"enabled": False}

        # Apply Spotlight dimming effect to edges
        if highlighted_node is not None:
            if u not in active_nodes or v not in active_nodes:
                edge_color = to_rgba(edge_color, 0.15)
                width = 1.0
                dashes = True
                shadow_config = {"enabled": False}

        # Construct Edge label
        if relationship == "RoleAssignment":
            role = data.get("role", "Contributor")
            edge_label = f"Role Assignment\n({role})"
        elif relationship == "AccessPolicy":
            perms = data.get("secrets_permissions") or []
            if perms:
                perm_str = "/".join(perms)
                edge_label = f"Access Policy\n({perm_str} Secrets)"
            else:
                edge_label = "Access Policy"
        elif relationship == "DirectoryRole":
            role = data.get("role", "User Administrator")
            edge_label = f"Directory Role\n({role})"
        elif relationship == "CredentialControl":
            edge_label = "Credential Control\n(Application.ReadWrite.All)"
        else:
            edge_label = relationship

        edge_font = {
            "color": "rgba(148, 163, 184, 0.20)" if (highlighted_node is not None and (u not in active_nodes or v not in active_nodes)) else "#cbd5e1",
            "size": 9,
            "strokeWidth": 3,
            "strokeColor": "#080c16",
            "face": "Inter, sans-serif"
        }

        edges.append(
            Edge(
                source=u,
                target=v,
                label=edge_label,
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


# Clean Left-to-Right tree configuration -- the only supported layout.
# (Force-directed / physics mode, including the FD-1/FD-1.1 tuning
# passes, was evaluated and removed: even after two rounds of retuning
# forceAtlas2Based, it still couldn't cleanly lay out this graph's
# hub-and-spoke structure in a fixed-height canvas. Hierarchical was
# already the clean, working layout throughout, so it's now the only
# one offered.)
_HIERARCHICAL_LAYOUT = {
    "hierarchical": {
        "enabled": True,
        "direction": "LR",
        "sortMethod": "directed",
        "levelSeparation": 350,  # Balanced separation for text labels
        "nodeSpacing": 280,      # Prevent overlapping
        "treeSpacing": 300,
        "blockShifting": True,
        "edgeMinimization": True,
        "parentCentralization": True
    }
}

_INTERACTION_OPTIONS = {
    "hover": True,
    "navigationButtons": False, # Hide green buttons
    "keyboard": True,
    "zoomView": True,
    "dragView": True,
    "dragNodes": True,
}


def build_agraph_config(height: int = 700, width: str = "100%") -> Config:
    """
    Left-to-Right hierarchical flow -- the only layout mode this
    dashboard renders.
    """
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
        direction="LR",
        sortMethod="directed",
        levelSeparation=350,
        nodeSpacing=280,
        treeSpacing=300,
    )


def render_legend():
    """Render a single compact legend bar (Node Types / Risk Tier /
    Relationships) directly below the graph. Each section's items are
    laid out in a dense CSS grid (row-major) instead of a tall stacked
    list, so the whole bar reads as 2-3 short rows rather than a block
    of individually-boxed panels."""
    legend_html = """
    <div class="legend-container" style="display: flex; align-items: flex-start; gap: 0; margin-top: 14px; width: 100%; background: #0b1120; border: 1px solid rgba(255,255,255,0.08); border-radius: 8px; padding: 12px 20px; color: #e2e8f0; box-shadow: 0 4px 12px rgba(0,0,0,0.25); flex-wrap: wrap;">
        <!-- Group 1: Node Types -->
        <div class="legend-group" style="flex: 1.15; min-width: 240px; padding-right: 18px;">
            <div class="legend-title" style="font-size: 0.66rem; font-weight: 700; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 8px;">NODE TYPES (Shapes)</div>
            <div style="display: grid; grid-template-columns: repeat(3, auto); column-gap: 14px; row-gap: 6px;">
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="12" height="12" viewBox="0 0 14 14" style="vertical-align: middle; flex-shrink: 0;"><circle cx="7" cy="7" r="5" fill="#09170e" stroke="#cbd5e1" stroke-width="2"/></svg>
                    <span>Service Principal</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="12" height="12" viewBox="0 0 14 14" style="vertical-align: middle; flex-shrink: 0;"><rect x="2" y="2" width="10" height="10" fill="#081730" stroke="#3b82f6" stroke-width="2" rx="1"/></svg>
                    <span>Resource Group</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="12" height="12" viewBox="0 0 14 14" style="vertical-align: middle; flex-shrink: 0;"><path d="M7 1 L13 7 L7 13 L1 7 Z" fill="#1f0c30" stroke="#a855f7" stroke-width="2"/></svg>
                    <span>Key Vault</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="12" height="12" viewBox="0 0 14 14" style="vertical-align: middle; flex-shrink: 0;"><polygon points="7,2 13,12 1,12" fill="#092a3a" stroke="#00ffff" stroke-width="2"/></svg>
                    <span>Storage Account</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="12" height="12" viewBox="0 0 14 14" style="vertical-align: middle; flex-shrink: 0;"><polygon points="7,1 9,5 13,5 10,8 11,12 7,10 3,12 4,8 1,5 5,5" fill="#2d2008" stroke="#ffd700" stroke-width="2"/></svg>
                    <span>Tenant Root</span>
                </div>
            </div>
        </div>

        <div class="legend-divider" style="width: 1px; align-self: stretch; background: rgba(255,255,255,0.08); margin: 0 18px;"></div>

        <!-- Group 2: Risk Tier -->
        <div class="legend-group" style="flex: 0.85; min-width: 200px; padding-right: 18px;">
            <div class="legend-title" style="font-size: 0.66rem; font-weight: 700; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 8px;">RISK TIER (Node Color)</div>
            <div style="display: grid; grid-template-columns: repeat(2, auto); column-gap: 14px; row-gap: 6px;">
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="10" height="10" viewBox="0 0 12 12" style="vertical-align: middle; flex-shrink: 0;"><circle cx="6" cy="6" r="5" fill="#1b0c0c" stroke="#ef4444" stroke-width="2"/></svg>
                    <span>Critical (85–100)</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="10" height="10" viewBox="0 0 12 12" style="vertical-align: middle; flex-shrink: 0;"><circle cx="6" cy="6" r="5" fill="#1f0f08" stroke="#f97316" stroke-width="2"/></svg>
                    <span>High (60–84)</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="10" height="10" viewBox="0 0 12 12" style="vertical-align: middle; flex-shrink: 0;"><circle cx="6" cy="6" r="5" fill="#1b1708" stroke="#eab308" stroke-width="2"/></svg>
                    <span>Medium (35–59)</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="10" height="10" viewBox="0 0 12 12" style="vertical-align: middle; flex-shrink: 0;"><circle cx="6" cy="6" r="5" fill="#09170e" stroke="#22c55e" stroke-width="2"/></svg>
                    <span>Low (0–34)</span>
                </div>
            </div>
        </div>

        <div class="legend-divider" style="width: 1px; align-self: stretch; background: rgba(255,255,255,0.08); margin: 0 18px;"></div>

        <!-- Group 3: Relationships -->
        <div class="legend-group" style="flex: 1; min-width: 230px;">
            <div class="legend-title" style="font-size: 0.66rem; font-weight: 700; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 8px;">RELATIONSHIPS (Edge Color / Style)</div>
            <div style="display: grid; grid-template-columns: repeat(2, auto); column-gap: 18px; row-gap: 6px;">
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="24" height="6" viewBox="0 0 30 6" style="vertical-align: middle; flex-shrink: 0;"><line x1="0" y1="3" x2="30" y2="3" stroke="#3b82f6" stroke-width="2"/></svg>
                    <span>Role Assignment</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="24" height="6" viewBox="0 0 30 6" style="vertical-align: middle; flex-shrink: 0;"><line x1="0" y1="3" x2="30" y2="3" stroke="#ef4444" stroke-width="2" stroke-dasharray="3,3"/></svg>
                    <span>Credential Control</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="24" height="6" viewBox="0 0 30 6" style="vertical-align: middle; flex-shrink: 0;"><line x1="0" y1="3" x2="30" y2="3" stroke="#00ffff" stroke-width="2"/></svg>
                    <span>Access Policy</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="24" height="8" viewBox="0 0 30 8" style="vertical-align: middle; flex-shrink: 0; filter: drop-shadow(0 0 3px #ffd700);"><line x1="0" y1="4" x2="30" y2="4" stroke="#ffd700" stroke-width="4"/></svg>
                    <span style="font-weight: 700; color: #ffd700;">Active Attack Path</span>
                </div>
                <div class="legend-item" style="display: flex; align-items: center; gap: 6px; font-size: 0.74rem; white-space: nowrap;">
                    <svg width="24" height="6" viewBox="0 0 30 6" style="vertical-align: middle; flex-shrink: 0;"><line x1="0" y1="3" x2="30" y2="3" stroke="#f97316" stroke-width="2"/></svg>
                    <span>Directory Role</span>
                </div>
            </div>
        </div>
    </div>
    """
    st.markdown(_flatten(legend_html), unsafe_allow_html=True)



def render_graph_canvas(
    graph: nx.DiGraph,
    scores_manifest: dict,
    tier_color_fn,
    highlighted_node: str = None,
    blast_radius_nodes: set = None,
    shortest_path_edges: set = None,
):
    """
    Build and render the interactive network canvas (Hierarchical
    Left-to-Right layout -- the only layout mode this dashboard renders).
    """
    nodes, edges = build_agraph_elements(
        graph,
        scores_manifest,
        tier_color_fn,
        highlighted_node=highlighted_node,
        blast_radius_nodes=blast_radius_nodes,
        shortest_path_edges=shortest_path_edges,
    )
    config = build_agraph_config()
    
    # Inject styling to align with premium SOC visual specifications
    st.markdown(
        """
        <style>
        .soc-graph-wrapper {
            background-color: #0b1120 !important;
            border: 1px solid rgba(255, 255, 255, 0.08) !important;
            border-radius: 12px !important;
            padding: 12px !important;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4) !important;
            margin-bottom: 10px !important;
        }
        .vis-network {
            background-color: #0b1120 !important;
        }
        /* Style override for dropdown selectors to match dark theme */
        div[data-testid="stSelectbox"] > div {
            background-color: #0b1120 !important;
            border: 1px solid rgba(255, 255, 255, 0.12) !important;
            border-radius: 6px !important;
        }
        div[data-testid="stSelectbox"] label {
            font-size: 0.72rem !important;
            font-weight: 700 !important;
            color: #94a3b8 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.05em !important;
        }
        </style>
        """,
        unsafe_allow_html=True
    )
    
    st.markdown('<div class="soc-graph-wrapper">', unsafe_allow_html=True)
    res = agraph(nodes=nodes, edges=edges, config=config)
    st.markdown('</div>', unsafe_allow_html=True)
    
    # Render three visually separated legend panels directly below the graph
    render_legend()
    
    return res