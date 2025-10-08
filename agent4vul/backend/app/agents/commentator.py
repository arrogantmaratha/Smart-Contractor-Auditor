from app.agents.base import Agent
from typing import Dict, Any, List
import re

class CommentatorAgent(Agent):
    """
    Agent that analyzes smart contract code by generating and analyzing comments.
    Implements 5 FPSL (Function, Parameter, State, Logic) strategies.
    """
    
    def __init__(self, config=None):
        super().__init__(config)
        self.strategies = [
            self._analyze_function_signatures,
            self._analyze_parameter_validation,
            self._analyze_state_transitions,
            self._analyze_logic_conditions,
            self._analyze_security_patterns
        ]
    
    async def analyze(self, contract_code: str, **kwargs) -> Dict[str, Any]:
        """Analyze the smart contract using all FPSL strategies."""
        results = {
            "agent_type": "commentator",
            "vulnerabilities": [],
            "comments": [],
            "confidence_scores": {}
        }
        
        # Apply each strategy
        for strategy in self.strategies:
            strategy_results = strategy(contract_code)
            results["comments"].extend(strategy_results.get("comments", []))
            results["vulnerabilities"].extend(strategy_results.get("vulnerabilities", []))
            
            # Store confidence for each vulnerability type
            for vuln in strategy_results.get("vulnerabilities", []):
                vuln_type = vuln.get("type")
                if vuln_type:
                    results["confidence_scores"][vuln_type] = vuln.get("confidence", 0.5)
        
        return results
    
    def get_confidence(self, results: Dict[str, Any]) -> float:
        """Calculate overall confidence based on individual vulnerability confidences."""
        if not results.get("confidence_scores"):
            return 0.5
        
        # Average confidence across all detected vulnerabilities
        confidences = list(results.get("confidence_scores", {}).values())
        return sum(confidences) / len(confidences) if confidences else 0.5
    
    def _analyze_function_signatures(self, contract_code: str) -> Dict[str, Any]:
        """Strategy 1: Analyze function signatures for vulnerabilities."""
        results = {"comments": [], "vulnerabilities": []}
        
        # Check for signature replay vulnerability
        if "ecrecover" in contract_code and not re.search(r"nonce", contract_code, re.IGNORECASE):
            results["vulnerabilities"].append({
                "type": "signature_replay",
                "description": "Signature verification without nonce tracking",
                "confidence": 0.85,
                "line_numbers": self._find_line_numbers(contract_code, "ecrecover")
            })
            results["comments"].append("Function uses ecrecover without nonce tracking, vulnerable to signature replay")
        
        return results
    
    def _analyze_parameter_validation(self, contract_code: str) -> Dict[str, Any]:
        """Strategy 2: Analyze parameter validation in functions."""
        results = {"comments": [], "vulnerabilities": []}
        
        # Check for improper access control
        if "onlyOwner" not in contract_code and "require(msg.sender" not in contract_code:
            results["vulnerabilities"].append({
                "type": "improper_access_control",
                "description": "Missing access control checks in critical functions",
                "confidence": 0.75,
                "line_numbers": []  # Would need more sophisticated parsing to identify exact lines
            })
            results["comments"].append("Contract may lack proper access control mechanisms")
        
        return results
    
    def _analyze_state_transitions(self, contract_code: str) -> Dict[str, Any]:
        """Strategy 3: Analyze state transitions and storage patterns."""
        results = {"comments": [], "vulnerabilities": []}
        
        # Check for transaction ordering dependency
        if "balances" in contract_code and "transfer" in contract_code:
            results["vulnerabilities"].append({
                "type": "transaction_ordering",
                "description": "Potential transaction ordering dependency in balance transfers",
                "confidence": 0.70,
                "line_numbers": self._find_line_numbers(contract_code, "transfer")
            })
            results["comments"].append("Contract state changes may be vulnerable to transaction ordering manipulation")
        
        return results
    
    def _analyze_logic_conditions(self, contract_code: str) -> Dict[str, Any]:
        """Strategy 4: Analyze logical conditions and control flow."""
        results = {"comments": [], "vulnerabilities": []}
        
        # Check for timestamp dependency
        if "block.timestamp" in contract_code or "now" in contract_code:
            results["vulnerabilities"].append({
                "type": "timestamp_dependency",
                "description": "Contract logic depends on block timestamp",
                "confidence": 0.80,
                "line_numbers": self._find_line_numbers(contract_code, ["block.timestamp", "now"])
            })
            results["comments"].append("Contract uses block.timestamp which can be manipulated by miners")
        
        return results
    
    def _analyze_security_patterns(self, contract_code: str) -> Dict[str, Any]:
        """Strategy 5: Analyze for known security patterns and anti-patterns."""
        results = {"comments": [], "vulnerabilities": []}
        
        # Additional checks for various security patterns
        # This would be expanded with more sophisticated pattern matching
        
        return results
    
    def _find_line_numbers(self, code: str, patterns) -> List[int]:
        """Helper method to find line numbers containing specific patterns."""
        if isinstance(patterns, str):
            patterns = [patterns]
            
        lines = code.split('\n')
        line_numbers = []
        
        for i, line in enumerate(lines):
            for pattern in patterns:
                if pattern in line:
                    line_numbers.append(i + 1)  # 1-indexed line numbers
                    break
                    
        return line_numbers