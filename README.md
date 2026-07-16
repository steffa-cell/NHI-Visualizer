# Azure NHI-Visualizer

**Quantifying Lateral Movement Risks: An Attack Graph Simulation Framework for Azure Non-Human Identities**

Final Year Project — Cyber Security | Wrexham University

---

## What This Tool Does

Azure NHI-Visualizer discovers Non-Human Identities (service principals, managed identities) in a Microsoft Azure tenant, maps their permissions into a directed attack graph, computes a quantified 0–100 risk score for every identity, simulates lateral-movement blast radius, and lets a user explore "what-if" remediations — all without touching a live tenant during normal operation.

---

## Project Structure
---

## Quick Start

```powershell
# 1. Activate the virtual environment
.\.venv\Scripts\Activate.ps1

# 2. Build the attack graph from the mock cache
python src\engine\graph_builder.py

# 3. Score all identities
python src\engine\risk_scorer.py

# 4. Run the blast-radius simulation
python src\engine\simulator.py

# 5. Launch the dashboard
streamlit run src\ui\app.py
```

---

## Running the Test Suite

```powershell
python -m pytest tests\ -v
```

Expected: **38 passed** across scoring, simulation, graph structure, and dashboard interaction tests.

---

## Live Azure Integration (Phase 7 — optional, requires `az login`)

```powershell
# Back up the mock cache first
Copy-Item data\cache\raw_graph_discover.json data\cache\raw_graph_discover_mock_backup.json
Copy-Item data\cache\raw_arm_discover.json   data\cache\raw_arm_discover_mock_backup.json

# Refresh from live tenant
python src\discovery\graph_client.py
python src\discovery\arm_client.py <resource-group> <key-vault-name> <storage-account-name>

# Restore mock cache when done
Copy-Item data\cache\raw_graph_discover_mock_backup.json data\cache\raw_graph_discover.json
Copy-Item data\cache\raw_arm_discover_mock_backup.json   data\cache\raw_arm_discover.json
```

---

## Key Findings (Mock Dataset)

| Identity | Score | Tier | Key Driver |
|---|---|---|---|
| sp-decommissioned-app | 46.81 | Medium | Expired credential (+90 days stale) |
| sp-reporting-svc | 35.20 | Medium | Application.ReadWrite.All → 96% blast radius |
| sp-orphaned-legacy-app | 40.82 | Medium | Global Administrator, no credentials |

**Remediating one permission** (revoking Application.ReadWrite.All from sp-reporting-svc) collapses blast radius from **96% → 4%** and drops its projected risk score from **35.2 → 16.8**.

---

## Azure Student Subscription Constraints Encountered

- Allowed deployment regions restricted to `austriaeast` (policy `sys.regionrestriction`)
- `Microsoft.KeyVault` and `Microsoft.Storage` providers required manual registration
- Entra ID application registration blocked for student accounts — resolved using Azure Managed Identities
- Key Vault created with `enableRbacAuthorization: true` by default — access policies inapplicable

---

## Dependencies

See `requirements.txt`. Core: `networkx`, `streamlit`, `streamlit-agraph`, `azure-identity`, `azure-mgmt-*`, `pytest`.
