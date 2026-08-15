"""
src/engine/graph_builder.py

Phase 3: Core NetworkX Graph Builder & Compilation Module.

Reads the offline mock caches (raw_graph_discover.json, raw_arm_discover.json)
and compiles them into a single unified directed attack graph (nx.DiGraph).

This module performs ONLY graph assembly. No risk math happens here -- that
is risk_scorer.py's job in Phase 4. Keeping these decoupled means a bug in
graph topology can never silently corrupt a risk score, and vice versa.
"""

import json
from pathlib import Path

import networkx as nx

BASE_DIR = Path(__file__).resolve().parents[2]
CACHE_DIR = BASE_DIR / "data" / "cache"
PROCESSED_DIR = BASE_DIR / "data" / "processed"

GRAPH_CACHE_PATH = CACHE_DIR / "raw_graph_discover.json"
ARM_CACHE_PATH = CACHE_DIR / "raw_arm_discover.json"
OUTPUT_PATH = PROCESSED_DIR / "attack_graph.json"

TENANT_ROOT_NODE_ID = "entra-id-tenant-root"


def load_json_cache(path: Path) -> dict:
    """Load and parse a JSON cache file from disk."""
    if not path.exists():
        raise FileNotFoundError(f"Required cache file not found: {path}")
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def _normalize_credentials(sp_record: dict) -> dict:
    """
    Translate raw Graph API camelCase credential fields into the
    snake_case schema risk_scorer.py expects.
    """
    password_credentials = []
    for cred in sp_record.get("passwordCredentials", []):
        password_credentials.append(
            {
                "key_id": cred.get("keyId"),
                "display_name": cred.get("displayName"),
                "start_datetime": cred.get("startDateTime"),
                "end_datetime": cred.get("endDateTime"),
            }
        )

    key_credentials = []
    for cred in sp_record.get("keyCredentials", []):
        key_credentials.append(
            {
                "key_id": cred.get("keyId"),
                "display_name": cred.get("displayName"),
                "type": cred.get("type"),
                "start_datetime": cred.get("startDateTime"),
                "end_datetime": cred.get("endDateTime"),
            }
        )

    return {
        "password_credentials": password_credentials,
        "key_credentials": key_credentials,
    }


def _collect_permissions(sp_id: str, graph_cache: dict, arm_cache: dict) -> list:
    """
    Gather every role/permission string assigned to a given service
    principal across both control planes (Entra ID directory roles,
    Microsoft Graph app role grants, and Azure RBAC role assignments).
    """
    permissions = []

    for assignment in graph_cache.get("directoryRoleAssignments", []):
        if assignment.get("principalId") == sp_id:
            permissions.append(assignment.get("roleDisplayName"))

    for assignment in graph_cache.get("appRoleAssignments", []):
        if assignment.get("principalId") == sp_id:
            permissions.append(assignment.get("appRoleValue"))

    for assignment in arm_cache.get("roleAssignments", []):
        if assignment.get("principalId") == sp_id:
            permissions.append(assignment.get("roleDefinitionName"))

    return permissions


def _resolve_arm_scope_target(scope: str, arm_cache: dict) -> str:
    """
    Map an ARM role assignment scope string to the node ID it should
    point at: a specific resource (Key Vault / Storage Account) if the
    scope path matches one, otherwise the owning resource group.
    """
    key_vault = arm_cache["resources"]["keyVault"]
    storage_account = arm_cache["resources"]["storageAccount"]

    if scope == key_vault["id"]:
        return key_vault["name"]
    if scope == storage_account["id"]:
        return storage_account["name"]

    for rg in arm_cache.get("resourceGroups", []):
        if scope == rg["id"]:
            return rg["name"]

    # Fallback: scope didn't match a known resource exactly (e.g. it was
    # a resource-level scope under a known resource group) -- attach to
    # the resource group it lives under.
    for rg in arm_cache.get("resourceGroups", []):
        if rg["id"] in scope:
            return rg["name"]

    raise ValueError(f"Unrecognized ARM scope, cannot map to a node: {scope}")


def build_graph(graph_cache: dict, arm_cache: dict) -> nx.DiGraph:
    """
    Compile the unified directed attack graph from the two raw caches.

    Node types:
        service_principal  -- Entra ID app registrations / NHIs
        resource_group      -- Azure resource group containers
        key_vault            -- the single live Key Vault asset
        storage_account      -- the single live Storage Account asset
        tenant_root          -- abstract node representing full directory
                                  control (reached via Global/User Admin)

    Edge relationship types:
        RoleAssignment      -- ARM RBAC grant (SP -> resource/RG)
        AccessPolicy        -- Key Vault data-plane access policy (SP -> vault)
        DirectoryRole       -- Entra ID directory role (SP -> tenant_root)
        CredentialControl   -- SP holding Application.ReadWrite.All can
                                  mint credentials for any other app
                                  registration (SP -> SP)
    """
    graph = nx.DiGraph()

    # --- Resource nodes -------------------------------------------------
    for rg in arm_cache.get("resourceGroups", []):
        graph.add_node(rg["name"], type="resource_group", display_name=rg["name"])

    key_vault = arm_cache["resources"]["keyVault"]
    graph.add_node(key_vault["name"], type="key_vault", display_name=key_vault["name"])

    storage_account = arm_cache["resources"]["storageAccount"]
    graph.add_node(
        storage_account["name"], type="storage_account", display_name=storage_account["name"]
    )

    graph.add_node(
        TENANT_ROOT_NODE_ID, type="tenant_root", display_name="Entra ID Tenant Root"
    )

    # --- Service principal nodes ----------------------------------------
    service_principals = graph_cache.get("servicePrincipals", [])
    for sp in service_principals:
        sp_id = sp["id"]
        graph.add_node(
            sp_id,
            type="service_principal",
            display_name=sp.get("displayName"),
            app_id=sp.get("appId"),
            permissions=_collect_permissions(sp_id, graph_cache, arm_cache),
            credentials=_normalize_credentials(sp),
        )

    # --- RBAC role assignment edges --------------------------------------
    for assignment in arm_cache.get("roleAssignments", []):
        sp_id = assignment["principalId"]
        if sp_id not in graph:
            continue  # ignore assignments to principals outside our SP set
        target = _resolve_arm_scope_target(assignment["scope"], arm_cache)
        graph.add_edge(
            sp_id,
            target,
            relationship="RoleAssignment",
            role=assignment["roleDefinitionName"],
        )

    # --- Key Vault data-plane access policy edges ------------------------
    for policy in key_vault.get("accessPolicies", []):
        sp_id = policy["objectId"]
        if sp_id not in graph:
            continue
        graph.add_edge(
            sp_id,
            key_vault["name"],
            relationship="AccessPolicy",
            secrets_permissions=policy.get("permissions", {}).get("secrets", []),
        )

    # --- Directory role edges (-> tenant root) ---------------------------
    for assignment in graph_cache.get("directoryRoleAssignments", []):
        sp_id = assignment["principalId"]
        if sp_id not in graph:
            continue
        graph.add_edge(
            sp_id,
            TENANT_ROOT_NODE_ID,
            relationship="DirectoryRole",
            role=assignment["roleDisplayName"],
        )

    # --- Credential-control edges (app-role privilege escalation) -------
    privileged_app_role_holders = [
        a["principalId"]
        for a in graph_cache.get("appRoleAssignments", [])
        if a.get("appRoleValue") == "Application.ReadWrite.All"
    ]
    for holder_id in privileged_app_role_holders:
        if holder_id not in graph:
            continue
        for sp in service_principals:
            target_id = sp["id"]
            if target_id == holder_id:
                continue
            graph.add_edge(
                holder_id,
                target_id,
                relationship="CredentialControl",
                note="Holder can add a password credential to this app "
                "registration via Application.ReadWrite.All, "
                "effectively hijacking its identity.",
            )

    return graph


def export_graph_snapshot(graph: nx.DiGraph, output_path: Path = OUTPUT_PATH) -> None:
    """Serialize the compiled graph to a NetworkX-compatible JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    data = nx.node_link_data(graph)
    with open(output_path, "w", encoding="utf-8-sig") as f:
        json.dump(data, f, indent=2)


def main() -> nx.DiGraph:
    graph_cache = load_json_cache(GRAPH_CACHE_PATH)
    arm_cache = load_json_cache(ARM_CACHE_PATH)

    graph = build_graph(graph_cache, arm_cache)
    export_graph_snapshot(graph)

    print(f"Nodes compiled: {graph.number_of_nodes()}")
    print(f"Edges compiled: {graph.number_of_edges()}")
    print(f"Snapshot written to: {OUTPUT_PATH}")

    return graph


def _add_or_merge_edge(graph, u, v, relationship, **kwargs):
    """
    Utility function used by test suite to add an edge or merge attributes
    with an existing edge in a NetworkX DiGraph.
    """
    if not graph.has_edge(u, v):
        graph.add_edge(u, v, relationship=relationship, **kwargs)
    else:
        edge_data = graph[u][v]
        # Merge relationship strings
        existing_rel = edge_data.get("relationship", "")
        if relationship not in existing_rel.split(" & "):
            if existing_rel:
                edge_data["relationship"] = f"{existing_rel} & {relationship}"
            else:
                edge_data["relationship"] = relationship

        # Merge additional kwargs
        for key, val in kwargs.items():
            if key in edge_data:
                existing_val = edge_data[key]
                if isinstance(existing_val, str) and isinstance(val, str):
                    existing_parts = [p.strip() for p in existing_val.split(",")]
                    if val not in existing_parts:
                        edge_data[key] = f"{existing_val}, {val}"
                elif isinstance(existing_val, list) and isinstance(val, list):
                    # uniquely append list items
                    for item in val:
                        if item not in existing_val:
                            existing_val.append(item)
                else:
                    edge_data[key] = val
            else:
                edge_data[key] = val


if __name__ == "__main__":
    main()


