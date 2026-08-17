# Azure NHI-Visualizer: Current Graph Audit & Trace Report

> **Resolution status (update):** all three gaps identified in this audit (§4) have since been resolved — node click selection (Phase 1), edge/relationship inspection (Phase 2), and a visual graph on the Simulation/What-If page (Phase 3). §4 and §5 below have been updated in place to reflect this; the rest of the document (§1–§3) is unchanged and still accurately describes the ingestion, graph-building, and scoring pipeline. Additional work beyond this audit's original scope is summarized in §6.

This report provides a detailed static analysis of the existing graph construction, backend analysis, risk scoring, and front-end visualization code. It traces the data lifecycle from raw mocks to user interface presentation and identifies gaps relative to the project specifications.

---

## 1. Raw Data & Ingestion Trace

The application operates in two modes: **Offline** (using local JSON caches) and **Online** (using live Azure CLI discovery).

1. **Source Mocks**:
   - **Microsoft Graph Cache** ([raw_graph_discover.json](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/data/cache/raw_graph_discover.json)): Contains 20 service principal records (`sp-id-01` through `sp-id-20`), including credentials, template directory role assignments, and application role assignments.
   - **Azure Resource Manager Cache** ([raw_arm_discover.json](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/data/cache/raw_arm_discover.json)): Contains details on 2 resource groups, a Key Vault, a Storage Account, access policies, and role assignments.
2. **Ingestion & Normalization** ([graph_builder.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/graph_builder.py)):
   - Loads mock files from `data/cache/`.
   - Normalizes camelCase credential fields (`passwordCredentials`, `keyCredentials`) to snake_case.
   - Resolves ARM scopes: Maps scopes like resource IDs to their corresponding resource or resource group node.

---

## 2. Graph Builder & Topology compilation

The graph builder ([graph_builder.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/graph_builder.py)) constructs a single unified directed graph:

1. **Graph Library**: Uses **NetworkX** (`nx.DiGraph`), confirming the graph is directed.
2. **Nodes (25 nodes total)**:
   - **Service Principals (20)**: Mapped with type `service_principal`. Retains metadata for identity (`id`), display name (`displayName`), application ID, permissions, and normalized credentials.
   - **Resource Groups (2)**: Mapped with type `resource_group`.
   - **Key Vault (1)**: Mapped with type `key_vault`.
   - **Storage Account (1)**: Mapped with type `storage_account`.
   - **Tenant Root (1)**: Mapped with ID `entra-id-tenant-root` and type `tenant_root`, representing directory-wide admin control.
3. **Edges (40 edges total)**:
   - **RoleAssignment**: Mapped from `service_principal` to the resolved resource/group target. Retains the `role` definition (e.g., Contributor, Owner).
   - **AccessPolicy**: Mapped from `service_principal` to `key_vault`. Retains the `secrets_permissions` array (e.g., `["Get", "List", "Set"]`).
   - **DirectoryRole**: Mapped from `service_principal` to the `entra-id-tenant-root` node. Retains the directory role name.
   - **CredentialControl**: Mapped from any service principal possessing the `Application.ReadWrite.All` application role to all other service principals (excluding itself).
4. **Serialization**: Exports the compiled graph topology to [attack_graph.json](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/data/processed/attack_graph.json).

---

## 3. Risk Scoring & Analysis Engine

### Risk Scoring ([risk_scorer.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/risk_scorer.py))
Risk scores (0–100) are calculated deterministically for service principals based on a 4-tier formula:
$$\text{RiskScore} = (w_1 \times \text{PrivilegeWeight}) + (w_2 \times \text{GraphCentrality}) + (w_3 \times \text{CredentialHygienePenalty}) + (w_4 \times \text{ReachabilityFactor})$$

- **Privilege Weight ($w_1 = 0.4$)**: Based on the highest privilege found in a lookup matrix (`weights_config.json`).
- **Graph Centrality ($w_2 = 0.2$)**: Betweenness centrality calculated via NetworkX (`nx.betweenness_centrality`).
- **Hygiene Penalty ($w_3 = 0.2$)**: Penalizes stale passwords (under 90 days = 15, over 90 days = 40) and expired passwords (+50). Certs and zero-cred nodes receive a 0 penalty.
- **Reachability Factor ($w_4 = 0.2$)**: Counts descendants (`nx.descendants`) relative to total nodes.

### Simulator Primitives ([simulator.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/simulator.py))
- **Blast Radius**: BFS reachability and hop counts via `nx.single_source_shortest_path_length`.
- **Shortest Path**: Traces hop paths from source to target via `nx.shortest_path`.
- **What-If Revocations**: Simulates edge removal in-memory on a `graph.copy()`. Recalculates metrics safely without modifying persistent snapshots or live infrastructure.

---

## 4. UI Presentation & Interaction Analysis

### Correct Capabilities (What Works)
1. **Interactive Rendering**: `streamlit-agraph` compiles and renders the network canvas dynamically in `app.py` and `graph.py` page.
2. **Visual Semantics**:
   - Node shapes represent categories: SP = dot, RG = square, Key Vault = diamond, Storage Account = triangle, Tenant Root = star.
   - Node sizes scale with risk scores for SPs (ranging 30–60) and are noticeably larger for infrastructure assets (Tenant Root = 85, Key Vault = 70).
   - Node border/glow colors match risk tiers (Vivid Red for Critical, Vivid Orange for High, Yellow for Medium, Green for Low).
   - Edge colors match relationship types (RoleAssignment = blue, AccessPolicy = cyan, DirectoryRole = orange, CredentialControl = red).
   - Shortest attack path is highlighted in bright glowing yellow (`#ffd700`) with increased line width.
   - Spotlight mode dims unrelated nodes and edges (15% opacity).
   - A clean legend bar mapping shapes, risk tiers, and edges is rendered under the canvas.
3. **Layout Configurations**: Left-to-Right hierarchical tree layout. *(Update: force-directed/physics layout was evaluated, tuned across two passes, and ultimately removed after visual testing showed it couldn't cleanly render this graph's hub-and-spoke structure at any canvas size — see §6. Hierarchical is now the only layout mode.)*

### Originally Identified Gaps — Now Resolved
1. ✅ **Graph Node Click Selection** *(originally: ignored)*:
   - Fixed in Phase 1. Clicking a `service_principal` node on the canvas now sets it as the selected identity, exactly as choosing it from the dropdown would — synced across the Home, Attack Graph, and Simulation pages.
2. ✅ **Edge Inspection / "Why Can The Attacker Move?"** *(originally: missing entirely)*:
   - Fixed in Phase 2. `streamlit-agraph` 0.0.45 doesn't forward edge clicks to Python (confirmed against the installed version), so this is implemented as a "Select a relationship to inspect" dropdown under the canvas rather than a literal click — pre-sorted so the current shortest-attack-path edges appear first. Selecting one shows source, target, relationship type, the specific permission/role/policy granted, and a plain-English attack-implication sentence.
3. ✅ **Visual Graph for "What-If" Simulation** *(originally: text/metrics only, no graph)*:
   - Fixed in Phase 3. The Simulation page now shows a "Current Attack Graph (Before)" canvas (always visible) and an "Attack Graph After Revocation (After)" canvas (appears once a revocation is run), rendering the actual post-revocation graph with edges physically removed, plus a status line confirming whether the path to the target survived or was eliminated.

---

## 5. Summary of Analyst Understanding

An analyst looking at the current visualizer can answer some questions but is blocked on others:

| Question | Current Status | Notes |
| :--- | :--- | :--- |
| **1. Where does the attack start?** | **Yes** | Selecting an identity highlights it as the entry point. |
| **2. Where can the attacker move?** | **Yes** | Shows outgoing edges and highlights blast-radius nodes. |
| **3. Why can the attacker move there?** | **Yes** | Relationship Inspector panel (Phase 2) shows the specific grant and a plain-English attack implication for any selected edge. |
| **4. What permissions enable movement?** | **Yes** | Relationship Inspector panel shows the exact role / secrets permissions / directory role / app role behind each edge. |
| **5. What intermediate resources are reached?** | **Yes** | Visible in the hierarchical layout flow. |
| **6. Which critical assets are reached?** | **Yes** | Highlighted on the path (Key Vault, Storage, Tenant Root). |
| **7. How many hops are required?** | **Yes** | Path hop count is calculated and displayed. |
| **8. What is the blast radius?** | **Yes** | Displayed in metric cards as node count and percentage. |
| **9. What attack path is most important?** | **Yes** | The shortest attack path is computed and highlighted. |
| **10. What permission could be removed?** | **Yes** | Outgoing edges are listable in a multiselect. |
| **11. What happens if removed?** | **Yes** | Metric values recalculate AND the post-revocation graph is visually rendered (Phase 3), with a status line confirming whether the attack path survived or was eliminated. |

---

## 6. Work Beyond This Audit's Original Scope

Two issues surfaced during and after implementing the fixes above that weren't part of this audit's original findings, but were significant enough to warrant their own resolution:

1. **Force-directed layout removed.** Physics/force-directed layout existed alongside Hierarchical at the time of this audit (§4, "Layout Configurations"). It was retuned across two passes (switching solvers, adjusting repulsion/spacing) in response to visual testing, but even after tuning it couldn't cleanly lay out this graph's hub-and-spoke structure (a few resource nodes acting as magnets for most of the 20 identities) within a reasonably-sized canvas — high-blast-radius identities in particular still showed crowding and label overlap. It was removed entirely rather than continuing to tune it; Hierarchical is now the only layout mode.

2. **Hierarchical level-collision bug found and fixed.** Once Force-directed was removed, a real bug in Hierarchical's own level-assignment logic (`compute_dynamic_levels()`) surfaced: unrelated/disconnected identities were being assigned the same layout level as the selected identity itself, so for any identity with a small blast radius, 15–19 unrelated nodes piled into the same column as the one being investigated — visually burying its actual attack path. This was root-caused, fixed (unrelated nodes now land in their own separate group instead of colliding), and paired with a decluttering pass (a "Show Low/Medium Risk Identities" toggle, off by default) that hides tier-irrelevant noise while guaranteeing no node that's part of a highlighted blast radius can ever be hidden by that filtering.

3. **Remediation recommendations generalized.** Beyond this audit's scope, the Simulation page's "Recommended Remediation" message was found to be hardcoded to one specific identity (`sp-reporting-svc`) rather than computed generically. It now analyzes any selected identity's outgoing permissions, test-revokes each relationship-type group in memory, and recommends whichever produces the largest blast-radius reduction — falling back to a credential-rotation suggestion, or a "no significant risk" message, when no permission revocation would meaningfully help.

A full phase-by-phase account of all of the above, including test coverage and verification steps, is in the accompanying project status report.
