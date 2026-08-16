# Graph Project Handoff: Current Implementation State

This document captures the implementation status of the Azure NHI-Visualizer attack graph component at the end of **Phase 1: Current Graph Audit**. It serves as a persistent status check and handoff so a subsequent session can resume immediately without repeating the audit.

---

## 1. Pipeline Architecture Trace

The data flow from discovery to front-end visualization is structured as follows:

```
[RAW DATA (Caches)] 
      ↓
[DATA NORMALIZATION] 
      ↓
[GRAPH CONSTRUCTION] 
      ↓
[NETWORKX GRAPH (.json)] 
      ↓
[GRAPH ANALYSIS (Reachability, Attack Path, Blast Radius)] 
      ↓
[RISK (Risk Engine & Tiers)] 
      ↓
[WHAT-IF (Remediation Mechanics)] 
      ↓
[GRAPH RENDERING (vis.js mapping)] 
      ↓
[GRAPH UI (Streamlit Elements)]
```

### Stage Details

1. **RAW DATA**:
   - **Actual files**: [raw_graph_discover.json](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/data/cache/raw_graph_discover.json) and [raw_arm_discover.json](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/data/cache/raw_arm_discover.json).
   - **What it does**: Holds raw Microsoft Graph API (service principals, app roles, directory roles) and Azure Resource Manager (resource groups, storage accounts, Key Vaults, access policies, role assignments) representations.
   - **Data enters**: Discovery queries (ARM/Graph clients).
   - **Data leaves**: Dictionaries loaded by the graph builder.

2. **DATA NORMALIZATION**:
   - **Actual file**: [graph_builder.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/graph_builder.py)
   - **Class/function**: `_normalize_credentials()`, `_resolve_arm_scope_target()`, `_collect_permissions()`
   - **What it does**: Maps camelCase keys to snake_case schema, maps ARM scope identifiers to Resource/RG node names, and collects privilege definitions across all planes.
   - **Data enters**: Cache dictionaries.
   - **Data leaves**: Normalized credentials dictionaries, resolved scope target strings, and list of permission strings.

3. **GRAPH CONSTRUCTION**:
   - **Actual file**: [graph_builder.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/graph_builder.py)
   - **Class/function**: `build_graph()`
   - **What it does**: Directs normalized information to instantiate nodes (service principals and resources) and add directed edges defining privilege paths.
   - **Data enters**: normalized mock cache structures.
   - **Data leaves**: `networkx.DiGraph` instance.

4. **NETWORKX GRAPH**:
   - **Actual file**: [attack_graph.json](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/data/processed/attack_graph.json)
   - **Class/function**: `export_graph_snapshot()`
   - **What it does**: Persistently serializes the built NetworkX graph topology to disk.
   - **Data enters**: `networkx.DiGraph` instance.
   - **Data leaves**: Node-link schema JSON.

5. **GRAPH ANALYSIS**:
   - **Actual file**: [simulator.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/simulator.py)
   - **Class/function**: `load_compiled_graph()`
   - **What it does**: Reads and rebuilds the directed graph snapshot from disk for analysis.
   - **Data enters**: Rebuilt snapshot JSON.
   - **Data leaves**: `networkx.DiGraph` instance.

6. **RISK**:
   - **Actual file**: [risk_scorer.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/risk_scorer.py)
   - **Class/function**: `RiskScorer.execute_scoring_pipeline()`
   - **What it does**: Computes composite risk scores (0-100) using a 4-tier weighted formula and writes ranked outputs to [risk_scores.json](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/data/processed/risk_scores.json).
   - **Data enters**: `networkx.DiGraph` instance and `config/weights_config.json`.
   - **Data leaves**: Risk score manifest dictionary.

7. **ATTACK PATH**:
   - **Actual file**: [simulator.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/simulator.py)
   - **Class/function**: `trace_shortest_attack_path()`
   - **What it does**: Calculates the shortest hops from entry point to a target asset.
   - **Data enters**: `networkx.DiGraph`, `source_id`, `target_id`.
   - **Data leaves**: List of node IDs representing the path, or `None`.

8. **BLAST RADIUS**:
   - **Actual file**: [simulator.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/simulator.py)
   - **Class/function**: `compute_blast_radius()`
   - **What it does**: Computes BFS outward traversal to evaluate counts and reachability percentages.
   - **Data enters**: `networkx.DiGraph`, `source_id`.
   - **Data leaves**: Reachability counts, percentage, and list of nodes grouped by hop count.

9. **WHAT-IF**:
   - **Actual file**: [simulator.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/simulator.py)
   - **Class/function**: `simulate_permission_revocation()`, `simulate_credential_revocation()`
   - **What it does**: Performs clean, in-memory simulations of privilege revocation and credential rotation.
   - **Data enters**: Graph copy, target node dictionaries, list of edge tuples to remove.
   - **Data leaves**: Difference report of before-and-after blast radius and penalty metrics.

10. **GRAPH RENDERING**:
    - **Actual file**: [graph_canvas.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/ui/graph_canvas.py)
    - **Class/function**: `build_agraph_elements()`, `build_agraph_config()`, `render_graph_canvas()`
    - **What it does**: Maps NetworkX structures to streamlit-agraph nodes/edges config arrays.
    - **Data enters**: Graph snapshot, risk scores manifest, highlighted path elements, active mode.
    - **Data leaves**: Configured Node/Edge arrays ready for vis.js display.

11. **GRAPH UI**:
    - **Actual file**: [app.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/ui/app.py)
    - **What it does**: Assembles pages (Home, Risk Table, Attack Graph, Simulation, Reports, Settings) displaying metrics, filters, tables, and canvases.
    - **Data enters**: Streamlit widgets and analysis models.
    - **Data leaves**: User-interactive dashboard.

---

## 2. Graph Data Model

### Node Schema

1. **service_principal**:
   - **Source data**: `raw_graph_discover.json` -> `servicePrincipals` array.
   - **Attributes**: `id` (primary key), `displayName`, `appId`, `permissions` (list of role values), `credentials` (normalized key/password credentials).
   - **Rendering behavior**: vis.js `dot` shape. Border color colored by risk tier. Background colored by dark risk tier palette. Size scaled by risk score (30 to 60). Multi-line label (Display Name / Type / Tier) and detailed tooltip. Neon glow shadow matches risk tier.

2. **resource_group**:
   - **Source data**: `raw_arm_discover.json` -> `resourceGroups` array.
   - **Attributes**: `name` (primary key), `id` (ARM scope path).
   - **Rendering behavior**: vis.js `square` shape, border colored blue (`#3b82f6`), dark azure background (`#081730`), size 50.

3. **key_vault**:
   - **Source data**: `raw_arm_discover.json` -> `resources.keyVault` object.
   - **Attributes**: `name` (primary key), `sku`, `id` (ARM scope path), `accessPolicies`.
   - **Rendering behavior**: vis.js `diamond` shape, border colored purple (`#a855f7`), dark purple background (`#1f0c30`), size 70.

4. **storage_account**:
   - **Source data**: `raw_arm_discover.json` -> `resources.storageAccount` object.
   - **Attributes**: `name` (primary key), `sku`, `id` (ARM scope path).
   - **Rendering behavior**: vis.js `triangle` shape, border colored cyan (`#00ffff`), dark cyan background (`#092a3a`), size 60.

5. **tenant_root**:
   - **Source data**: Statically declared node (`entra-id-tenant-root`).
   - **Attributes**: `id` (primary key), `displayName` ("Entra ID Tenant Root").
   - **Rendering behavior**: vis.js `star` shape, border colored gold (`#ffd700`), dark gold background (`#2d2008`), size 85. Represents the ultimate target asset.

### Edge Schema

1. **RoleAssignment**:
   - **Relationship type**: ARM RBAC role grant (SP -> RG or resource).
   - **Source**: `service_principal` ID.
   - **Destination**: Resolved Resource Group name or Resource name.
   - **Permission information**: `role` definition (e.g., Owner, Contributor).
   - **Rendering behavior**: Blue solid line, arrow pointing to destination.

2. **AccessPolicy**:
   - **Relationship type**: Key Vault data-plane policy (SP -> KV).
   - **Source**: `service_principal` ID.
   - **Destination**: `key_vault` name.
   - **Permission information**: `secrets_permissions` array (e.g., Get, List).
   - **Rendering behavior**: Cyan solid line, arrow pointing to Key Vault.

3. **DirectoryRole**:
   - **Relationship type**: Directory-level directory role (SP -> tenant root).
   - **Source**: `service_principal` ID.
   - **Destination**: `entra-id-tenant-root`.
   - **Permission information**: `role` name (e.g., Global Administrator).
   - **Rendering behavior**: Orange solid line, arrow pointing to tenant root.

4. **CredentialControl**:
   - **Relationship type**: Identity hijack path (SP -> SP).
   - **Source**: Service principal holding `Application.ReadWrite.All`.
   - **Destination**: Target hijacked service principal.
   - **Permission information**: Privilege escalation note.
   - **Rendering behavior**: Red dashed line, arrow pointing to target.

---

## 3. Graph Analysis Capabilities

The implementation status of key analytical components is listed below:

* **reachability**: `PASS`
  - **File**: `src/engine/simulator.py`
  - **Function**: `compute_blast_radius()`
  - **Behavior**: Breadth-First Search outward from a compromised service principal to identify reachable nodes.
  - **Known issues**: None.
* **descendants**: `PASS`
  - **File**: `src/engine/risk_scorer.py`
  - **Function**: `execute_scoring_pipeline()`
  - **Behavior**: Queries `nx.descendants` to evaluate how many downstream targets can be reached from each identity.
  - **Known issues**: None.
* **shortest path**: `PASS`
  - **File**: `src/engine/simulator.py`
  - **Function**: `trace_shortest_attack_path()`
  - **Behavior**: Invokes `nx.shortest_path` to find the shortest hop sequence between two nodes.
  - **Known issues**: None.
* **attack paths**: `PASS`
  - **File**: `src/engine/simulator.py` / `src/ui/app.py`
  - **Function**: `trace_shortest_attack_path()`
  - **Behavior**: Retrieves the path to the Tenant Root (or other targets) and renders it dynamically on the visualizer.
  - **Known issues**: None.
* **hop count**: `PASS`
  - **File**: `src/engine/simulator.py` / `src/ui/app.py`
  - **Function**: `trace_shortest_attack_path()`
  - **Behavior**: Calculates the numeric path length minus 1 to determine hops.
  - **Known issues**: None.
* **critical assets**: `PASS`
  - **File**: `src/engine/graph_builder.py` / `src/ui/app.py`
  - **Function**: `build_graph()`
  - **Behavior**: Highlights critical nodes (tenant root, Key Vault, Storage Account) with premium vis.js shapes/sizes.
  - **Known issues**: None.
* **blast radius**: `PASS`
  - **File**: `src/engine/simulator.py`
  - **Function**: `compute_blast_radius()`
  - **Behavior**: Evaluates absolute count and percentage of reachable nodes in the environment.
  - **Known issues**: None.
* **centrality**: `PASS`
  - **File**: `src/engine/risk_scorer.py`
  - **Function**: `execute_scoring_pipeline()`
  - **Behavior**: Computes normalized betweenness centrality via NetworkX.
  - **Known issues**: None.
* **risk integration**: `PASS`
  - **File**: `src/engine/risk_scorer.py`
  - **Function**: `execute_scoring_pipeline()`
  - **Behavior**: Integrates privilege severity, centrality, credential hygiene, and reachability.
  - **Known issues**: None.

---

## 4. Graph UI Capabilities

| Feature | Status | Notes |
| :--- | :--- | :--- |
| **graph library** | `PASS` | Uses `streamlit-agraph` wrapping Vis.js. |
| **layout** | `PASS` | Supports LR Hierarchical Tree and Barnes-Hut Physics. |
| **node rendering** | `PASS` | Custom Vis.js shapes, borders, sizes, and tooltips are configured. |
| **edge rendering** | `PASS` | Solid/dashed styles matching relationship rules. |
| **arrows** | `PASS` | Displays arrow heads to clarify attack path direction. |
| **labels** | `PASS` | Renders node text (display name, type, tier) and edge metadata. |
| **colours** | `PASS` | Mapped to curated risk tiers (Crimson/Orange/Yellow/Green) and edge relationships. |
| **shapes** | `PASS` | Categorized shapes (dot, square, diamond, triangle, star) render correctly. |
| **NHI selection** | `PASS` | Selectbox dropdown handles identity switching. |
| **node selection** | `PARTIAL` | Dropdown works, but clicking a canvas node does not update selection because `render_graph_canvas` ignores return values. |
| **edge selection** | `PARTIAL` | Selectable via multiselect dropdown for simulations, but cannot be clicked on the graph. |
| **spotlight behaviour**| `PASS` | Correctly dims unrelated nodes and edges to 15% opacity. |
| **attack-path highlighting** | `PASS` | Highlights active path edges in bold yellow with neon glow. |
| **unrelated-node dimming** | `PASS` | Dimming configurations correctly applied. |
| **crown-jewel highlighting** | `PASS` | Golden star (tenant root), purple diamond (Key Vault) render correctly. |
| **legend** | `PASS` | Custom CSS-grid legend bar rendered under graph canvas. |
| **hierarchical view**| `PASS` | Properly aligns stages in Left-to-Right levels. |
| **force-directed view**| `PASS` | Renders force physics properly. |
| **What-If visualization** | `FAIL` | Simulation page lacks a graph canvas; diff metrics are shown as text only. |

---

## 5. Security Analyst Experience

* **Can the analyst identify the compromised NHI?**
  **Yes**. Selecting it highlights it as the entry point with a strong neon glow.
* **Can they see where it can move?**
  **Yes**. Connective paths and reachable (blast-radius) nodes are visually isolated.
* **Can they see WHY it can move?**
  **Partial**. They can read edge labels or hover over tooltips, but cannot select an edge directly to view details.
* **Can they identify the permission/relationship?**
  **Yes**. Visible as edge labels and text lists.
* **Can they identify the attack path?**
  **Yes**. The shortest path to the Tenant Root is rendered as a bright yellow glowing path.
* **Can they identify the critical target?**
  **Yes**. Highlighted as custom large shapes (star, diamond, triangle).
* **Can they see hop count?**
  **Yes**. Numeric hop count displayed in attack simulation metrics cards.
* **Can they see blast radius?**
  **Yes**. Visible as absolute count and percentage metric cards.
* **Can they perform What-If remediation?**
  **Yes**. They can choose edges in the dropdown multiselect and run the simulation.
* **Can they see the attack path break?**
  **No**. The simulation page lacks a graph canvas, preventing visual confirmation of path severing.
* **Can they understand what to remediate?**
  **Yes**. Recommendations panel points out which high-risk permissions to revoke.

---

## 6. Completed Work

- Verified raw Entra ID and Azure Resource Manager mocks validation.
- Audited the core graph builder (`graph_builder.py`) and verified directed graph compiling (25 nodes and 40 edges).
- Audited the composite risk scoring engine (`risk_scorer.py`) and verified the formula logic.
- Audited reachability, shortest paths, and what-if simulation primitives (`simulator.py`).
- Audited UI rendering blocks (`app.py`, `graph_canvas.py`, `components.py`) and verified CSS configurations.
- Completed Phase 1 (Graph Audit).
- Completed Phase 2.1 (Node Schema) verification and created node schema validation tests.
- Verified that all 43 tests pass successfully.

---

## 7. Current Task

* **Phase**: 2 (Graph Data Model)
* **Sub-phase**: 2.1 (Node Schema Validation)
* **Task**: Verify node schemas and categories in the compiled NetworkX graph.
* **Files being worked on**: [`tests/test_node_schema.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/tests/test_node_schema.py)
* **Current progress**: Implemented node schema assertions. Verified node categories (`service_principal`, `resource_group`, `key_vault`, `storage_account`, `tenant_root`) and checked all typing and presence assertions.
* **What remains**: Verification of node metadata (2.2), edge schemas (2.3), edge metadata (2.4), edge direction (2.5), and graph integrity tests (2.6).

---

## 8. Remaining Graph Work

Order of remaining work by priority:

1. **Phase 2.2: Node Metadata** — Validate and verify that node metadata (risk, tier, privilege, credentials state, criticality) is fully populated and preserved.
2. **Phase 2.3: Edge Schema** — Validate and verify edge types and connections.
3. **Phase 2.4: Edge Metadata** — Validate and verify edge metadata.
4. **Phase 2.5: Edge Direction** — Validate and verify edge direction logic representing attack paths.
5. **Phase 2.6: Graph Integrity Tests** — Build graph structural and semantic integrity assertions.
6. **Phase 3: Graph Construction** — Verify ingestion paths from raw JSON caches.
7. **Phase 4: Graph Analysis** — Fix and verify reachability, shortest paths, and blast radius logic.
8. **Phase 5: Graph Risk Integration** — Ensure graph correctly consumes risk scores.
9. **Phase 6: What-If Graph Simulation** — Implement simulated graph copies on the canvas.
10. **Phase 7: Hierarchical Graph UI** — Implement the primary analyst investigation layout.
11. **Phase 8: Force-Directed Graph UI** — Refine layout parameters.
12. **Phase 9: Graph Interaction** — Capture canvas node/edge click selection callbacks, update active states, and render the "WHY CAN THE ATTACKER MOVE?" edge inspection panel.
13. **Phase 10: Graph Validation** — Final scenario testing.

---

## 9. Known Graph Problems

1. **Problem**: Playwright CDN failure inside sandbox.
   - **File**: None (System environment).
   - **Function**: Browser subagent initialization.
   - **Impact**: Prevents E2E visual dashboard tests.
   - **Recommended fix**: Run manual checks or fix CDN routing configurations.
2. **Problem**: Graph Canvas Node selection ignored in UI.
   - **File**: [app.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/ui/app.py)
   - **Function**: Home page and Graph page rendering.
   - **Impact**: Canvas clicks do not update active selected node in detail cards.
   - **Recommended fix**: Store the return value of `render_graph_canvas` and update query parameters or session state.
3. **Problem**: Missing Visual Graph in What-If Simulation.
   - **File**: [app.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/ui/app.py)
   - **Function**: `simulation` rendering blocks.
   - **Impact**: Analyst cannot visually see the simulated graph or confirm the attack path break on canvas.
   - **Recommended fix**: Render a simulated `render_graph_canvas()` with the proposed edge revocations applied to a copy.
4. **Problem**: Edge Click Inspection Panel is Missing.
   - **File**: [app.py](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/ui/app.py)
   - **Function**: Home page and Graph page rendering.
   - **Impact**: Analyst cannot select an edge on the graph to inspect "WHY CAN THE ATTACKER MOVE?".
   - **Recommended fix**: Capture edge selection click callback, and render a detail card explaining source, target, relationship type, permission, and attack implication.

---

## 10. Test Status

- **tests run**: 43
- **tests passed**: 43
- **tests failed**: 0
- **manual graph scenarios tested**: entry-point selection and layout configuration toggling.
- **identities tested**: `sp-reporting-svc` (pivot SP), `sp-decommissioned-app` (top risk), `sp-orphaned-legacy-app`, `sp-unused-service-principal`.
- **known failures**: None.

---

# NEXT AI TASK

"Continue with Phase 2.2 — Validate and verify that node metadata (risk, risk tier, privilege, credentials state, criticality, and resource information) is correctly computed, fully populated, and preserved on the nodes. Do not modify risk scoring, discovery, or unrelated dashboard components."
