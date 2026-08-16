"""
tests/test_node_schema.py

Sub-phase 2.1: Automated validation of node schemas in the compiled attack graph.
Verifies that all nodes have valid categories (types) and retain all required attributes
with correct data types (identity, display name, type, and resource/credential details).
"""

import pytest

VALID_NODE_TYPES = {
    "service_principal",
    "resource_group",
    "key_vault",
    "storage_account",
    "tenant_root",
}


def test_every_node_has_valid_type(compiled_graph):
    """Verify that every node in the graph maps to a valid categories/type."""
    for node_id, data in compiled_graph.nodes(data=True):
        assert "type" in data, f"Node {node_id} is missing a 'type' attribute"
        assert data["type"] in VALID_NODE_TYPES, f"Node {node_id} has invalid type: {data['type']}"


def test_service_principal_schema_rules(compiled_graph):
    """Verify that every service_principal node complies with schema requirements."""
    sp_nodes = [
        (node_id, data)
        for node_id, data in compiled_graph.nodes(data=True)
        if data.get("type") == "service_principal"
    ]
    
    assert len(sp_nodes) > 0, "No service_principal nodes found in the graph"
    
    for node_id, data in sp_nodes:
        # Identity and basic metadata
        assert isinstance(node_id, str) and node_id != "", f"SP Node {node_id} must have a non-empty string ID"
        assert "display_name" in data, f"SP Node {node_id} is missing 'display_name'"
        assert data["display_name"] is None or isinstance(data["display_name"], str)
        
        assert "app_id" in data, f"SP Node {node_id} is missing 'app_id'"
        assert isinstance(data["app_id"], str) and data["app_id"] != ""
        
        # Permissions list
        assert "permissions" in data, f"SP Node {node_id} is missing 'permissions'"
        assert isinstance(data["permissions"], list)
        for perm in data["permissions"]:
            assert isinstance(perm, str)
            
        # Normalized credentials
        assert "credentials" in data, f"SP Node {node_id} is missing 'credentials'"
        creds = data["credentials"]
        assert isinstance(creds, dict)
        assert "password_credentials" in creds
        assert "key_credentials" in creds
        
        assert isinstance(creds["password_credentials"], list)
        for pc in creds["password_credentials"]:
            assert isinstance(pc, dict)
            assert "key_id" in pc
            assert "display_name" in pc
            assert "start_datetime" in pc
            assert "end_datetime" in pc
            
        assert isinstance(creds["key_credentials"], list)
        for kc in creds["key_credentials"]:
            assert isinstance(kc, dict)
            assert "key_id" in kc
            assert "display_name" in kc
            assert "start_datetime" in kc
            assert "end_datetime" in kc


def test_resource_nodes_schema_rules(compiled_graph):
    """Verify that all resource/infrastructure nodes comply with schema requirements."""
    resource_nodes = [
        (node_id, data)
        for node_id, data in compiled_graph.nodes(data=True)
        if data.get("type") in {"resource_group", "key_vault", "storage_account", "tenant_root"}
    ]
    
    assert len(resource_nodes) > 0, "No resource nodes found in the graph"
    
    for node_id, data in resource_nodes:
        assert isinstance(node_id, str) and node_id != ""
        assert "display_name" in data, f"Resource Node {node_id} is missing 'display_name'"
        assert isinstance(data["display_name"], str) and data["display_name"] != ""
