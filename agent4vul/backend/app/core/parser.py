import re
import json
from typing import Dict, List, Any, Optional, Set

class SolidityParser:
    """
    Parser for Solidity smart contracts to extract relevant information
    for vulnerability analysis.
    """
    
    def __init__(self):
        # Regular expressions for parsing
        self.function_pattern = r'function\s+(\w+)\s*\(([^)]*)\)\s*(public|private|internal|external)?\s*(view|pure|payable)?\s*(\{|returns)'
        self.modifier_pattern = r'modifier\s+(\w+)\s*\(([^)]*)\)'
        self.state_var_pattern = r'(uint|int|bool|address|string|bytes\d*)\s+(public|private|internal)?\s+(\w+)\s*;'
        self.event_pattern = r'event\s+(\w+)\s*\(([^)]*)\)'
        self.timestamp_pattern = r'block\.timestamp'
        self.signature_pattern = r'ecrecover\s*\('
        self.access_control_pattern = r'require\s*\(\s*(msg\.sender|tx\.origin)\s*=='
        
    def parse(self, contract_code: str) -> Dict[str, Any]:
        """
        Parse a Solidity smart contract and extract relevant information.
        
        Args:
            contract_code: String containing the Solidity code
            
        Returns:
            Dictionary containing parsed information
        """
        result = {
            "functions": self._extract_functions(contract_code),
            "modifiers": self._extract_modifiers(contract_code),
            "state_variables": self._extract_state_variables(contract_code),
            "events": self._extract_events(contract_code),
            "potential_vulnerabilities": self._identify_potential_vulnerabilities(contract_code)
        }
        
        return result
    
    def _extract_functions(self, contract_code: str) -> List[Dict[str, Any]]:
        """Extract function definitions from the contract."""
        functions = []
        
        for match in re.finditer(self.function_pattern, contract_code):
            name = match.group(1)
            params_str = match.group(2)
            visibility = match.group(3) or "internal"  # Default visibility
            mutability = match.group(4) or ""
            
            # Extract function body
            start_idx = match.end()
            body = self._extract_body(contract_code, start_idx)
            
            # Parse parameters
            params = self._parse_parameters(params_str)
            
            functions.append({
                "name": name,
                "params": params,
                "visibility": visibility,
                "mutability": mutability,
                "body": body,
                "line_number": self._get_line_number(contract_code, match.start())
            })
        
        return functions
    
    def _extract_modifiers(self, contract_code: str) -> List[Dict[str, Any]]:
        """Extract modifier definitions from the contract."""
        modifiers = []
        
        for match in re.finditer(self.modifier_pattern, contract_code):
            name = match.group(1)
            params_str = match.group(2)
            
            # Extract modifier body
            start_idx = match.end()
            body = self._extract_body(contract_code, start_idx)
            
            # Parse parameters
            params = self._parse_parameters(params_str)
            
            modifiers.append({
                "name": name,
                "params": params,
                "body": body,
                "line_number": self._get_line_number(contract_code, match.start())
            })
        
        return modifiers
    
    def _extract_state_variables(self, contract_code: str) -> List[Dict[str, Any]]:
        """Extract state variables from the contract."""
        variables = []
        
        for match in re.finditer(self.state_var_pattern, contract_code):
            var_type = match.group(1)
            visibility = match.group(2) or "internal"  # Default visibility
            name = match.group(3)
            
            variables.append({
                "name": name,
                "type": var_type,
                "visibility": visibility,
                "line_number": self._get_line_number(contract_code, match.start())
            })
        
        return variables
    
    def _extract_events(self, contract_code: str) -> List[Dict[str, Any]]:
        """Extract event definitions from the contract."""
        events = []
        
        for match in re.finditer(self.event_pattern, contract_code):
            name = match.group(1)
            params_str = match.group(2)
            
            # Parse parameters
            params = self._parse_parameters(params_str)
            
            events.append({
                "name": name,
                "params": params,
                "line_number": self._get_line_number(contract_code, match.start())
            })
        
        return events
    
    def _identify_potential_vulnerabilities(self, contract_code: str) -> Dict[str, List[Dict[str, Any]]]:
        """
        Identify potential vulnerabilities in the contract code.
        This is a simple pattern-based detection and should be enhanced with more sophisticated analysis.
        """
        vulnerabilities = {
            "signature_replay": [],
            "transaction_ordering": [],
            "improper_access_control": [],
            "timestamp_dependency": []
        }
        
        # Check for signature replay vulnerabilities
        for match in re.finditer(self.signature_pattern, contract_code):
            line_number = self._get_line_number(contract_code, match.start())
            context = self._get_context(contract_code, match.start(), 3)
            
            # Check if there's no nonce validation
            if "nonce" not in context:
                vulnerabilities["signature_replay"].append({
                    "line_number": line_number,
                    "context": context,
                    "description": "Potential signature replay vulnerability: ecrecover used without nonce validation"
                })
        
        # Check for timestamp dependency
        for match in re.finditer(self.timestamp_pattern, contract_code):
            line_number = self._get_line_number(contract_code, match.start())
            context = self._get_context(contract_code, match.start(), 3)
            
            vulnerabilities["timestamp_dependency"].append({
                "line_number": line_number,
                "context": context,
                "description": "Potential timestamp dependency: block.timestamp used in critical logic"
            })
        
        # Check for improper access control
        for match in re.finditer(self.access_control_pattern, contract_code):
            line_number = self._get_line_number(contract_code, match.start())
            context = self._get_context(contract_code, match.start(), 3)
            
            # Simple heuristic: if there's only one check, it might be insufficient
            if context.count("require") == 1:
                vulnerabilities["improper_access_control"].append({
                    "line_number": line_number,
                    "context": context,
                    "description": "Potential improper access control: simple address check without role-based permissions"
                })
        
        # Check for transaction ordering dependencies
        # This is more complex and requires deeper analysis
        # For now, we'll use a simple heuristic: functions that update state and have external calls
        for function in self._extract_functions(contract_code):
            body = function.get("body", "")
            
            # Check if function updates state and has external calls
            updates_state = not function.get("mutability") in ["view", "pure"]
            has_external_calls = ".call" in body or ".transfer" in body or ".send" in body
            
            if updates_state and has_external_calls:
                vulnerabilities["transaction_ordering"].append({
                    "line_number": function.get("line_number"),
                    "context": function.get("name"),
                    "description": f"Potential transaction ordering dependency in function {function.get('name')}: updates state and makes external calls"
                })
        
        return vulnerabilities
    
    def _extract_body(self, contract_code: str, start_idx: int) -> str:
        """Extract a function or modifier body starting from the given index."""
        # Find the opening brace
        brace_idx = contract_code.find("{", start_idx)
        if brace_idx == -1:
            return ""
        
        # Track brace nesting to find the matching closing brace
        nesting = 1
        for i in range(brace_idx + 1, len(contract_code)):
            if contract_code[i] == "{":
                nesting += 1
            elif contract_code[i] == "}":
                nesting -= 1
                if nesting == 0:
                    return contract_code[brace_idx:i+1]
        
        return contract_code[brace_idx:]  # In case of unbalanced braces
    
    def _parse_parameters(self, params_str: str) -> List[Dict[str, str]]:
        """Parse a parameter string into a list of parameter dictionaries."""
        if not params_str.strip():
            return []
        
        params = []
        for param in params_str.split(","):
            param = param.strip()
            if not param:
                continue
            
            # Handle complex types with spaces
            parts = param.split()
            if len(parts) >= 2:
                param_type = " ".join(parts[:-1])
                param_name = parts[-1]
                params.append({"type": param_type, "name": param_name})
            else:
                # Fallback for unusual formatting
                params.append({"type": "unknown", "name": param})
        
        return params
    
    def _get_line_number(self, text: str, position: int) -> int:
        """Get the line number for a position in the text."""
        return text[:position].count('\n') + 1
    
    def _get_context(self, text: str, position: int, lines: int) -> str:
        """Get surrounding context for a position in the text."""
        # Find the start of the line
        line_start = text.rfind('\n', 0, position) + 1
        
        # Find the end of the line
        line_end = text.find('\n', position)
        if line_end == -1:
            line_end = len(text)
        
        # Expand to include surrounding lines
        for _ in range(lines - 1):
            prev_start = text.rfind('\n', 0, line_start - 1)
            if prev_start != -1:
                line_start = prev_start + 1
            
            next_end = text.find('\n', line_end + 1)
            if next_end != -1:
                line_end = next_end
            else:
                line_end = len(text)
        
        return text[line_start:line_end]


class VulnerabilityDetector:
    """
    Detector for common smart contract vulnerabilities.
    Uses the SolidityParser to analyze contracts and identify vulnerabilities.
    """
    
    def __init__(self):
        self.parser = SolidityParser()
    
    def detect_vulnerabilities(self, contract_code: str) -> Dict[str, List[Dict[str, Any]]]:
        """
        Detect vulnerabilities in a smart contract.
        
        Args:
            contract_code: String containing the Solidity code
            
        Returns:
            Dictionary mapping vulnerability types to lists of detected issues
        """
        # Parse the contract
        parsed_contract = self.parser.parse(contract_code)
        
        # Get potential vulnerabilities from the parser
        vulnerabilities = parsed_contract["potential_vulnerabilities"]
        
        # Enhance detection with more sophisticated analysis
        self._enhance_signature_replay_detection(parsed_contract, vulnerabilities)
        self._enhance_transaction_ordering_detection(parsed_contract, vulnerabilities)
        self._enhance_access_control_detection(parsed_contract, vulnerabilities)
        self._enhance_timestamp_dependency_detection(parsed_contract, vulnerabilities)
        
        return vulnerabilities
    
    def _enhance_signature_replay_detection(self, parsed_contract: Dict[str, Any], 
                                           vulnerabilities: Dict[str, List[Dict[str, Any]]]):
        """Enhance signature replay vulnerability detection."""
        # Check if there's a nonce mapping or similar structure
        has_nonce_tracking = False
        
        for var in parsed_contract["state_variables"]:
            var_name = var.get("name", "").lower()
            var_type = var.get("type", "").lower()
            
            if "nonce" in var_name and ("mapping" in var_type or "uint" in var_type):
                has_nonce_tracking = True
                break
        
        # If ecrecover is used but no nonce tracking found, it's likely vulnerable
        if not has_nonce_tracking:
            for function in parsed_contract["functions"]:
                body = function.get("body", "")
                if "ecrecover" in body and not any(v["line_number"] == function["line_number"] 
                                                for v in vulnerabilities["signature_replay"]):
                    vulnerabilities["signature_replay"].append({
                        "line_number": function["line_number"],
                        "context": function["name"],
                        "description": f"Potential signature replay vulnerability in function {function['name']}: uses ecrecover without nonce tracking"
                    })
    
    def _enhance_transaction_ordering_detection(self, parsed_contract: Dict[str, Any], 
                                               vulnerabilities: Dict[str, List[Dict[str, Any]]]):
        """Enhance transaction ordering vulnerability detection."""
        # Check for price calculations or token transfers without protection
        for function in parsed_contract["functions"]:
            body = function.get("body", "").lower()
            name = function.get("name", "").lower()
            
            # Check for price-related functions
            is_price_related = any(term in name for term in ["price", "swap", "exchange", "trade", "buy", "sell"])
            
            # Check for token transfers
            has_transfers = "transfer" in body or "send" in body
            
            # Check for front-running protection
            has_protection = "commit" in body or "reveal" in body or "deadline" in body
            
            if (is_price_related or has_transfers) and not has_protection:
                if not any(v["line_number"] == function["line_number"] 
                          for v in vulnerabilities["transaction_ordering"]):
                    vulnerabilities["transaction_ordering"].append({
                        "line_number": function["line_number"],
                        "context": function["name"],
                        "description": f"Potential transaction ordering vulnerability in function {function['name']}: price-sensitive operations without front-running protection"
                    })
    
    def _enhance_access_control_detection(self, parsed_contract: Dict[str, Any], 
                                         vulnerabilities: Dict[str, List[Dict[str, Any]]]):
        """Enhance access control vulnerability detection."""
        # Check for functions that should have access control
        sensitive_functions = set()
        
        for function in parsed_contract["functions"]:
            name = function.get("name", "").lower()
            body = function.get("body", "").lower()
            visibility = function.get("visibility", "")
            
            # Check if function name suggests it should be protected
            is_sensitive_name = any(term in name for term in ["admin", "owner", "set", "update", "change", 
                                                             "withdraw", "transfer", "remove", "delete"])
            
            # Check if function modifies state variables
            modifies_state = not function.get("mutability") in ["view", "pure"]
            
            # Check if function is externally callable
            is_external = visibility in ["public", "external"]
            
            if is_external and modifies_state and is_sensitive_name:
                sensitive_functions.add(function["name"])
                
                # Check if function has access control
                has_access_control = "require" in body and ("sender" in body or "owner" in body)
                
                if not has_access_control:
                    if not any(v["line_number"] == function["line_number"] 
                              for v in vulnerabilities["improper_access_control"]):
                        vulnerabilities["improper_access_control"].append({
                            "line_number": function["line_number"],
                            "context": function["name"],
                            "description": f"Potential improper access control in function {function['name']}: sensitive operation without access restrictions"
                        })
    
    def _enhance_timestamp_dependency_detection(self, parsed_contract: Dict[str, Any], 
                                              vulnerabilities: Dict[str, List[Dict[str, Any]]]):
        """Enhance timestamp dependency vulnerability detection."""
        # Check for critical operations that depend on block.timestamp
        for function in parsed_contract["functions"]:
            body = function.get("body", "").lower()
            
            if "block.timestamp" in body:
                # Check if timestamp is used in critical operations
                critical_usage = any(term in body for term in ["if", "require", "assert"]) and "block.timestamp" in body
                
                if critical_usage:
                    if not any(v["line_number"] == function["line_number"] 
                              for v in vulnerabilities["timestamp_dependency"]):
                        vulnerabilities["timestamp_dependency"].append({
                            "line_number": function["line_number"],
                            "context": function["name"],
                            "description": f"Potential timestamp dependency in function {function['name']}: critical decision based on block.timestamp"
                        })