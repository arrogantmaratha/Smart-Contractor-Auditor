from app.agents.base import Agent
from typing import Dict, Any, List
import networkx as nx
import re

class CFGExtractorAgent(Agent):
    """
    Agent that extracts and analyzes Control Flow Graphs from smart contracts.
    """
    
    def __init__(self, config=None):
        super().__init__(config)
    
    async def analyze(self, contract_code: str, **kwargs) -> Dict[str, Any]:
        """Analyze the smart contract using control flow graph analysis."""
        results = {
            "agent_type": "cfg_extractor",
            "vulnerabilities": [],
            "cfg_data": {},
            "confidence_scores": {}
        }
        
        # Extract functions from contract
        functions = self._extract_functions(contract_code)
        
        # Build CFG for each function
        for func_name, func_code in functions.items():
            cfg = self._build_cfg(func_code)
            results["cfg_data"][func_name] = self._serialize_cfg(cfg)
            
            # Analyze CFG for vulnerabilities
            vuln_results = self._analyze_cfg(cfg, func_code, func_name)
            results["vulnerabilities"].extend(vuln_results)
            
            # Store confidence for each vulnerability type
            for vuln in vuln_results:
                vuln_type = vuln.get("type")
                if vuln_type:
                    results["confidence_scores"][vuln_type] = vuln.get("confidence", 0.5)
        
        return results
    
    def get_confidence(self, results: Dict[str, Any]) -> float:
        """Calculate overall confidence based on CFG analysis results."""
        if not results.get("confidence_scores"):
            return 0.5
        
        # Average confidence across all detected vulnerabilities
        confidences = list(results.get("confidence_scores", {}).values())
        return sum(confidences) / len(confidences) if confidences else 0.5
    
    def _extract_functions(self, contract_code: str) -> Dict[str, str]:
        """Extract function definitions from contract code."""
        functions = {}
        # Simple regex-based function extraction
        # In a real implementation, this would use a proper Solidity parser
        function_pattern = r"function\s+(\w+)\s*\([^)]*\)\s*(?:public|private|internal|external)?\s*(?:view|pure|payable)?\s*(?:returns\s*\([^)]*\))?\s*{([^}]*)}"
        matches = re.finditer(function_pattern, contract_code, re.DOTALL)
        
        for match in matches:
            func_name = match.group(1)
            func_body = match.group(2)
            functions[func_name] = func_body
            
        return functions
    
    def _build_cfg(self, func_code: str) -> nx.DiGraph:
        """
        Build a control flow graph for a function.
        Simplified implementation - a real one would parse the AST properly.
        """
        cfg = nx.DiGraph()
        
        # Split code into statements (simplified)
        statements = [s.strip() for s in func_code.split(';')]
        statements = [s for s in statements if s]
        
        # Add nodes for each statement
        for i, stmt in enumerate(statements):
            cfg.add_node(i, code=stmt)
            
            # If not the last statement, add edge to next statement
            if i < len(statements) - 1:
                cfg.add_edge(i, i+1)
            
            # Handle if statements (very simplified)
            if "if" in stmt:
                # Add a branch edge
                if i+1 < len(statements):
                    cfg.add_edge(i, i+1, type="branch_true")
                    
                # Find potential else block or end of if block
                for j in range(i+1, len(statements)):
                    if "else" in statements[j]:
                        cfg.add_edge(i, j, type="branch_false")
                        break
        
        return cfg
    
    def _serialize_cfg(self, cfg: nx.DiGraph) -> Dict[str, Any]:
        """Convert networkx graph to serializable dictionary."""
        return {
            "nodes": [{"id": n, "code": cfg.nodes[n].get("code", "")} for n in cfg.nodes],
            "edges": [{"source": u, "target": v, "type": cfg.edges[u, v].get("type", "normal")} 
                     for u, v in cfg.edges]
        }
    
    def _analyze_cfg(self, cfg: nx.DiGraph, func_code: str, func_name: str) -> List[Dict[str, Any]]:
        """Analyze CFG for vulnerability patterns."""
        vulnerabilities = []
        
        # Check for signature replay vulnerability
        if "ecrecover" in func_code and self._has_path_without_check(cfg, "ecrecover", "nonce"):
            vulnerabilities.append({
                "type": "signature_replay",
                "description": f"Function {func_name} uses signature verification without proper nonce checking",
                "confidence": 0.85,
                "line_numbers": []  # Would need more sophisticated parsing for exact lines
            })
        
        # Check for transaction ordering vulnerability
        if ("balance" in func_code or "transfer" in func_code) and self._has_external_calls(cfg):
            vulnerabilities.append({
                "type": "transaction_ordering",
                "description": f"Function {func_name} may be vulnerable to transaction ordering manipulation",
                "confidence": 0.75,
                "line_numbers": []
            })
        
        # Check for improper access control
        if not self._has_access_control(cfg, func_code) and self._is_critical_function(func_name, func_code):
            vulnerabilities.append({
                "type": "improper_access_control",
                "description": f"Critical function {func_name} lacks proper access control",
                "confidence": 0.80,
                "line_numbers": []
            })
        
        # Check for timestamp dependency
        if "block.timestamp" in func_code or "now" in func_code:
            vulnerabilities.append({
                "type": "timestamp_dependency",
                "description": f"Function {func_name} depends on block timestamp which can be manipulated",
                "confidence": 0.85,
                "line_numbers": []
            })
        
        return vulnerabilities
    
    def _has_path_without_check(self, cfg: nx.DiGraph, target: str, check: str) -> bool:
        """Check if there's a path to target without going through check."""
        # Simplified implementation
        return target in str(cfg.nodes) and check not in str(cfg.nodes)
    
    def _has_external_calls(self, cfg: nx.DiGraph) -> bool:
        """Check if the function makes external calls."""
        # Simplified implementation
        for node in cfg.nodes:
            code = cfg.nodes[node].get("code", "")
            if ".call(" in code or ".transfer(" in code or ".send(" in code:
                return True
        return False
    
    def _has_access_control(self, cfg: nx.DiGraph, func_code: str) -> bool:
        """Check if the function has access control checks."""
        return "require(msg.sender" in func_code or "onlyOwner" in func_code
    
    def _is_critical_function(self, func_name: str, func_code: str) -> bool:
        """Determine if a function is security-critical."""
        critical_keywords = ["transfer", "send", "call", "selfdestruct", "delegatecall", "owner", 
                           "withdraw", "deposit", "balance"]
        
        for keyword in critical_keywords:
            if keyword in func_name.lower() or keyword in func_code:
                return True
                
        return False