import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_root_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    assert "Agent4Vul API is running" in response.json()["message"]

def test_analyze_contract_endpoint():
    contract_code = """
    pragma solidity ^0.8.0;
    
    contract SimpleContract {
        address public owner;
        
        constructor() {
            owner = msg.sender;
        }
        
        function transferOwnership(address newOwner) public {
            owner = newOwner;
        }
    }
    """
    
    response = client.post(
        "/api/contracts/analyze",
        json={"code": contract_code, "name": "SimpleContract"}
    )
    
    assert response.status_code == 202
    assert "analysis_id" in response.json()
    
def test_get_analysis_status():
    # First create an analysis
    contract_code = "pragma solidity ^0.8.0; contract Test {}"
    response = client.post(
        "/api/contracts/analyze",
        json={"code": contract_code, "name": "Test"}
    )
    
    analysis_id = response.json()["analysis_id"]
    
    # Then check its status
    status_response = client.get(f"/api/analysis/{analysis_id}/status")
    assert status_response.status_code == 200
    assert "status" in status_response.json()

def test_invalid_contract_analysis():
    # Test with invalid Solidity code
    invalid_code = "This is not valid Solidity code"
    
    response = client.post(
        "/api/contracts/analyze",
        json={"code": invalid_code, "name": "InvalidContract"}
    )
    
    # Should still accept the request but analysis will fail later
    assert response.status_code == 202
    
def test_feedback_submission():
    # First create an analysis
    contract_code = "pragma solidity ^0.8.0; contract Test {}"
    response = client.post(
        "/api/contracts/analyze",
        json={"code": contract_code, "name": "Test"}
    )
    
    analysis_id = response.json()["analysis_id"]
    
    # Submit feedback
    feedback_response = client.post(
        f"/api/analysis/{analysis_id}/feedback",
        json={"accurate": True, "comments": "Great analysis!"}
    )
    
    assert feedback_response.status_code == 200
    assert "success" in feedback_response.json()