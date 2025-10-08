// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract VulnerableContract {
    address public owner;
    mapping(address => uint256) public balances;
    mapping(bytes => bool) public usedSignatures;
    uint256 public lastActionTime;
    
    constructor() {
        owner = msg.sender;
        lastActionTime = block.timestamp;
    }
    
    // Vulnerability 1: Improper Access Control
    function transferOwnership(address newOwner) public {
        // Missing owner check
        // Should have: require(msg.sender == owner, "Not authorized");
        owner = newOwner;
    }
    
    // Vulnerability 2: Signature Replay Attack
    function withdrawWithSignature(uint256 amount, bytes memory signature) public {
        // Missing signature replay protection
        // Should check if signature was used before
        require(balances[msg.sender] >= amount, "Insufficient balance");
        balances[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
    
    // Vulnerability 3: Transaction Ordering Dependency
    function depositAndWithdraw(uint256 depositAmount) public payable {
        require(msg.value == depositAmount, "Incorrect deposit amount");
        balances[msg.sender] += depositAmount;
        
        // Vulnerable to front-running
        if (balances[msg.sender] > 0) {
            uint256 amount = balances[msg.sender];
            balances[msg.sender] = 0;
            payable(msg.sender).transfer(amount);
        }
    }
    
    // Vulnerability 4: Timestamp Dependency
    function executeTimeSensitiveAction() public {
        require(block.timestamp > lastActionTime + 1 days, "Action not ready");
        lastActionTime = block.timestamp;
        // Action logic that relies on precise timing
        // Vulnerable to miner manipulation
    }
    
    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }
}