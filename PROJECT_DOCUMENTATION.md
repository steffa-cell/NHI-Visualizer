# Azure NHI-Visualizer: Comprehensive Project Documentation

The **Azure NHI-Visualizer** is an enterprise-grade cybersecurity analysis tool and interactive dashboard designed to secure, visualize, and analyze **Non-Human Identities (NHIs)** (such as Service Principals, App Registrations, and Managed Identities) across an Azure tenant and Microsoft Entra ID.

---

## 1. Project Purpose & Core Mission

### The Security Challenge of NHIs
In modern cloud environments, Non-Human Identities outnumber human users, often by a factor of 5:1 or more. Unlike human accounts, NHIs:
- Are rarely subject to Multi-Factor Authentication (MFA).
- Regularly possess highly privileged administrative roles or API permissions.
- Often utilize long-lived secret keys or certificates that are rarely rotated.
- Form complex credential-control links, making lateral movement hard to detect.

If an attacker compromises a single low-impact service principal, they can use its relationships (e.g., directory role permissions, key vault access, or App-Role grants like `Application.ReadWrite.All`) to hijack other service principals, escalate privileges, and ultimately reach critical assets like database storage or the **Entra ID Tenant Root**.

### The Solution: NHI-Visualizer
This dashboard acts as an analyst's **cybersecurity command center** to:
1. **Discover**: Build a unified, directed graph mapping exactly how service principals connect to resource groups, storage accounts, Key Vaults, and Entra ID.
2. **Quantify**: Assess and assign a **0–100 risk score** to every identity using a multi-factor mathematical formula.
3. **Visualize**: Render lateral-movement paths in a premium hierarchical (Left-to-Right) canvas.
4. **Simulate**: Provide an in-memory **"What-If" sandbox** where analysts can test credential rotations or permission revocations to see how they shrink the blast radius *before* touching anything in production.
5. **Remediate**: Automatically recommend optimal security fixes based on graph algorithms.

---

## 2. Architecture & Data Pipeline Flow

The project is structured as a decoupled, stage-by-stage security pipeline:

```mermaid
graph TD
    %% Discovery / Input Cache Stage
    subgraph Discovery
        A1[Live Microsoft Graph API] -->|az cli / graph_client.py| B1[raw_graph_discover.json]
        A2[Live Azure Resource Manager] -->|az cli / arm_client.py| B2[raw_arm_discover.json]
        B1 -.->|Offline Mode Backup| C1[Mock Caches]
        B2 -.->|Offline Mode Backup| C2[Mock Caches]
    end

    %% Engine Compilation & Math Stage
    subgraph Core Engine
        C1 & C2 -->|graph_builder.py| D[nx.DiGraph Assembly]
        D -->|export_graph_snapshot| E[attack_graph.json]
        E -->|risk_scorer.py| F[risk_scores.json]
        E -->|simulator.py| G[simulation_report.json]
    end

    %% Frontend Rendering
    subgraph Web Presentation (Streamlit)
        F & G -->|app.py / components.py| H[UI Layout / Dashboard Panels]
        E & F -->|graph_canvas.py| I[vis.js interactive Graph Canvas]
        H & I --> J[Analyst Dashboard]
    end
    
    %% Style configuration
    classDef engine fill:#1e1b4b,stroke:#818cf8,stroke-width:2px,color:#fff;
    classDef discovery fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#fff;
    classDef presentation fill:#172554,stroke:#60a5fa,stroke-width:2px,color:#fff;
    class D,E,F,G engine;
    class A1,A2,B1,B2,C1,C2 discovery;
    class H,I,J presentation;
```

### Decoupled Core Modules
- **Discovery clients** ([`arm_client.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/discovery/arm_client.py) / [`graph_client.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/discovery/graph_client.py)) handle raw queries.
- **Graph Builder** ([`graph_builder.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/graph_builder.py)) translates raw APIs into graph topologies. It contains no risk math.
- **Scoring Engine** ([`risk_scorer.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/risk_scorer.py)) processes the graph structure and writes deterministic scores. It has no UI dependencies.
- **Simulator Sandbox** ([`simulator.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/simulator.py)) runs traversal math on in-memory graph copies.
- **Dashboard Frontend** ([`app.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/ui/app.py) / [`components.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/ui/components.py) / [`graph_canvas.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/ui/graph_canvas.py)) manages UI configuration, styling rules, and layout logic.

---

## 3. Data Model & Schema Details

### Node Schema (Identity & Assets)
The attack graph consists of five distinct node categories:

| Node Type (`type`) | Description | Visualization Representation (vis.js) |
| :--- | :--- | :--- |
| **`service_principal`** | Represents an Entra ID application registration or managed identity. | Shape: `dot`. Glows by risk tier. Size dynamically scaled by risk score (30px to 60px). |
| **`resource_group`** | Azure ARM logical container containing resource assets. | Shape: `square`. Border: `#3b82f6` (Blue). Background: `#081730`. Size: 50px. |
| **`key_vault`** | Secrets, keys, and certificate storage. High-value target. | Shape: `diamond`. Border: `#a855f7` (Purple). Background: `#1f0c30`. Size: 70px. |
| **`storage_account`** | Azure Storage Account. High-value data target. | Shape: `triangle`. Border: `#00ffff` (Cyan). Background: `#092a3a`. Size: 60px. |
| **`tenant_root`** | Abstract node representing complete Control Plane dominion. | Shape: `star`. Border: `#ffd700` (Gold). Background: `#2d2008`. Size: 85px. |

### Edge Schema (Relationship & Attack Hops)
Edges connect nodes to represent attack vectors and permission paths:

| Relationship Type (`relationship`) | Description | Visual Representation |
| :--- | :--- | :--- |
| **`RoleAssignment`** | Azure RBAC assignment (e.g., *Owner*, *Contributor*, *User Access Administrator*) pointing to a Resource Group or resource. | Solid line, **Blue**. Arrow points to target. |
| **`AccessPolicy`** | Key Vault data-plane permissions (e.g., secrets `Get`, `List`). | Solid line, **Cyan**. Arrow points to Key Vault. |
| **`DirectoryRole`** | Entra ID administrative role (e.g., *Global Administrator*, *User Administrator*) pointing to the Tenant Root. | Solid line, **Orange**. Arrow points to Tenant Root. |
| **`CredentialControl`** | Privilege escalation. If SP `A` holds `Application.ReadWrite.All` over SP `B`, it can mint a credential on `B` and hijack its identity. | Dashed line, **Red**. Arrow points to hijacked SP. |

---

## 4. How the Risk Quantification Engine Works

The risk scoring logic in [`risk_scorer.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/risk_scorer.py) computes a 0.00-100.00 score using four weighted components specified in [`weights_config.json`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/config/weights_config.json):

$$\text{RiskScore} = (w_1 \times \text{PrivilegeWeight}) + (w_2 \times \text{GraphCentrality}) + (w_3 \times \text{CredentialHygiene}) + (w_4 \times \text{ReachabilityFactor})$$

1. **Privilege Weight ($w_1 = 40\%$ default)**:
   - Scans the identity's permissions (RBAC roles, directory roles, and app roles) and returns the highest severity weight from the privilege matrix. Unlisted permissions fallback to `UnlistedPermissionsBase` (default: `1.0`). Values are scaled up to `100.0`.
2. **Graph Centrality ($w_2 = 20\%$ default)**:
   - Computes **Betweenness Centrality** via NetworkX to measure how often the identity lies on shortest paths across the topology. Identifies high-traffic lateral movement transit nodes.
3. **Credential Hygiene Penalty ($w_3 = 20\%$ default)**:
   - Evaluates password credentials. Accumulates penalties for stale credentials (e.g., age $>90$ days: `40.0` points; age $<90$ days: `15.0` points) and adds an additional penalty if the secret is expired (e.g., `50.0` points), capped at `100.0`.
4. **Reachability Factor ($w_4 = 20\%$ default)**:
   - Measures downstream reachability. Queries `nx.descendants` to find what percentage of the total graph nodes can be compromised starting from this node.

### Risk Tier Classification
Scores map to standard SOC risk tiers:
- **Critical**: $\ge 85.00$ (Color: `#ef4444` / Crimson Red)
- **High**: $\ge 60.00$ (Color: `#f97316` / Orange)
- **Medium**: $\ge 35.00$ (Color: `#eab308` / Yellow)
- **Low**: $< 35.00$ (Color: `#22c55e` / Green)

---

## 5. Traversal, What-If Simulation, and Remediation Mechanics

The traversal and simulation layer is implemented in [`simulator.py`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/simulator.py):

### Blast Radius Computation
Using Breadth-First Search (`nx.single_source_shortest_path_length`), the engine groups all reachable nodes by hop count (e.g., 1-hop, 2-hop) and calculates the percentage of the network vulnerable to compromise starting from the selected node.

### Shortest Attack Path Tracing
Uses Dijkstra/Breadth-First routing to trace the exact chain of hops to highly critical targets (like the Entra ID Tenant Root). The path is highlighted on the frontend canvas in bold yellow with a neon trail.

### Safe In-Memory "What-If" Simulation
- **Permission Revocation**: An analyst selects one or more edges to "revoke." The simulator duplicates the active graph in-memory, deletes the target edges, computes the new blast radius, and tells the analyst exactly how many nodes were removed and whether the path to the Tenant Root has been successfully severed.
- **Credential Rotation**: Simulates rotating stale secrets, zeroing out hygiene penalties to calculate the projected score reduction.

### Automated Remediation Recommender
The [`recommend_remediation`](file:///d:/cyber%20security/Final%20Year%20second%20sem/Azure-NHI-Visualizer/src/engine/simulator.py#L157) function:
1. Groups all outgoing edges of a selected service principal by relationship type.
2. Simulates revoking each group in-memory.
3. Ranks the options and recommends the action that yields the largest blast-radius reduction.
4. Falls back to recommending a credential rotation if no lateral paths exist, or reports that no risk is present.

---

## 6. Development, Running, and Testing

### Setup & Installation
Activate your virtual environment and install standard dependencies:
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### Running the Dashboard
Start the Streamlit application:
```bash
streamlit run src/ui/app.py
```
*By default, the dashboard starts in **Offline Mode** utilizing the backup files in `data/cache/` so you can test all features without requiring Azure CLI credentials.*

### Running the Offline Pipeline
To rebuild graph databases, score metrics, and export simulation reports on the CLI:
```bash
python run.py
```

### Running the Test Suite
The codebase is validated by a rigorous Pytest suite mapping schemas, traversal, math scoring, and UI callbacks:
```bash
.venv\Scripts\pytest tests/ -v
```

All 73 unit tests in the suite are verified and passing:
- `test_node_schema.py`: Verifies node schemas and constraints.
- `test_scoring.py`: Regresses risk components and tier boundary calculations.
- `test_simulation.py`: Validates blast radius, paths, and simulated revocation logic.
- `test_recommendations.py`: Tests automated remediation advisory logic.
- `test_edge_inspector.py`: Verifies relationship detail mappings.
- `test_hierarchical_fixes.py`: Asserts left-to-right level rendering layout constraints.
- `test_dashboard.py`: Simulates UI pages and state preservation.
