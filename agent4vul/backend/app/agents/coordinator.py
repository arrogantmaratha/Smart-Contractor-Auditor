from app.agents.commentator import CommentatorAgent
from app.agents.vectorizer import VectorizerAgent
from app.agents.cfg_extractor import CFGExtractorAgent
from app.models.vulnerability import VulnerabilityType, Vulnerability, AnalysisSummary, VulnerabilityReport
from app.ml.integration import ml_integration
from typing import Dict, Any, List, Optional
import asyncio
import os

class EnsembleCoordinator:
    """
    Coordinates multiple agents and combines their results using ensemble techniques.
    Implements weighted voting, stacking, and adaptive selection strategies.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.agents = self._initialize_agents()
        self.ensemble_strategy = self.config.get("ensemble_strategy", "weighted_voting")
        
        # Default weights for weighted voting
        self.agent_weights = {
            "commentator": 0.3,
            "vectorizer": 0.3,
            "cfg_extractor": 0.4
        }
        
        # Confidence thresholds
        self.detection_threshold = self.config.get("detection_threshold", 0.6)
    
    def _initialize_agents(self) -> Dict[str, Any]:
        """Initialize all agent instances."""
        return {
            "commentator": CommentatorAgent(self.config.get("commentator_config")),
            "vectorizer": VectorizerAgent(self.config.get("vectorizer_config")),
            "cfg_extractor": CFGExtractorAgent(self.config.get("cfg_extractor_config"))
        }
    
    async def analyze_contract(self, file_path: str, analysis_id: str, ml_enabled: bool = False) -> VulnerabilityReport:
        """
        Analyze a smart contract using all agents and ensemble their results.
        
        Args:
            file_path: Path to the smart contract file
            analysis_id: Unique ID for this analysis
            
        Returns:
            VulnerabilityReport containing the combined analysis results
        """
        # Read contract code
        with open(file_path, 'r', encoding='utf-8') as f:
            contract_code = f.read()
            
        # Use ML integration if enabled
        ml_vulnerabilities = []
        if ml_enabled:
            try:
                ml_vulnerabilities = ml_integration.analyze_contract(contract_code)
            except Exception as e:
                print(f"ML analysis error: {str(e)}")
                # Continue with traditional analysis if ML fails
        
        # Get contract name from file path
        contract_name = os.path.basename(file_path)
        
        # Run all agents in parallel
        agent_tasks = []
        for agent_name, agent in self.agents.items():
            agent_tasks.append(agent.analyze(contract_code))
        
        # Wait for all agents to complete
        agent_results = await asyncio.gather(*agent_tasks)
        
        # Map results to agents
        results_by_agent = {
            agent_name: result for agent_name, result in zip(self.agents.keys(), agent_results)
        }
        
        # Combine results using the selected ensemble strategy
        if self.ensemble_strategy == "weighted_voting":
            combined_results = self._weighted_voting(results_by_agent)
        elif self.ensemble_strategy == "stacking":
            combined_results = self._stacking(results_by_agent)
        elif self.ensemble_strategy == "adaptive":
            combined_results = self._adaptive_selection(results_by_agent)
        else:
            combined_results = self._consensus_based(results_by_agent)
        
        # Create vulnerability report
        vulnerabilities = self._format_vulnerabilities(combined_results)
        
        # Add ML-detected vulnerabilities if available
        if ml_enabled and ml_vulnerabilities:
            for ml_vuln in ml_vulnerabilities:
                vulnerabilities.append(
                    Vulnerability(
                        type=ml_vuln.get("type"),
                        severity=ml_vuln.get("severity", "medium"),
                        confidence=ml_vuln.get("confidence", 0.8),
                        description=ml_vuln.get("description", f"ML-detected {ml_vuln.get('type')} vulnerability"),
                        line_numbers=ml_vuln.get("line_numbers", [1]),
                        recommendation=self._get_recommendation(ml_vuln.get("type"))
                    )
                )
        
        # Calculate summary statistics
        summary = self._calculate_summary(vulnerabilities)
        
        # Extract agent explanations
        agent_explanations = self._extract_explanations(results_by_agent)
        
        # Create and return the final report
        return VulnerabilityReport(
            analysis_id=analysis_id,
            contract_name=contract_name,
            vulnerabilities=vulnerabilities,
            analysis_summary=summary,
            agent_explanations=agent_explanations
        )
    
    def _weighted_voting(self, results_by_agent: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        """
        Combine results using weighted voting from all agents.
        
        Args:
            results_by_agent: Dictionary mapping agent names to their results
            
        Returns:
            Combined results dictionary
        """
        combined_results = {
            "vulnerabilities_by_type": {},
            "confidence_by_type": {}
        }
        
        # For each vulnerability type, calculate weighted confidence
        for vuln_type in VulnerabilityType:
            weighted_confidence = 0.0
            total_weight = 0.0
            
            # Collect vulnerabilities of this type from all agents
            vulnerabilities = []
            
            for agent_name, results in results_by_agent.items():
                # Find vulnerabilities of this type from this agent
                agent_vulns = [v for v in results.get("vulnerabilities", []) 
                              if v.get("type") == vuln_type]
                
                if agent_vulns:
                    # Use highest confidence if multiple vulnerabilities of same type
                    confidence = max(v.get("confidence", 0.0) for v in agent_vulns)
                    weight = self.agent_weights.get(agent_name, 0.33)
                    
                    weighted_confidence += confidence * weight
                    total_weight += weight
                    
                    # Add vulnerabilities to the collection
                    vulnerabilities.extend(agent_vulns)
            
            # Only include vulnerability type if weighted confidence exceeds threshold
            if total_weight > 0 and (weighted_confidence / total_weight) >= self.detection_threshold:
                combined_results["vulnerabilities_by_type"][vuln_type] = vulnerabilities
                combined_results["confidence_by_type"][vuln_type] = weighted_confidence / total_weight
        
        return combined_results
    
    def _stacking(self, results_by_agent: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        """
        Combine results using a stacking approach (simplified).
        In a real implementation, this would use a trained meta-model.
        
        Args:
            results_by_agent: Dictionary mapping agent names to their results
            
        Returns:
            Combined results dictionary
        """
        # For simplicity, we'll use a rule-based stacking approach
        # In a real implementation, this would use a trained meta-classifier
        
        combined_results = {
            "vulnerabilities_by_type": {},
            "confidence_by_type": {}
        }
        
        # For each vulnerability type
        for vuln_type in VulnerabilityType:
            # Count how many agents detected this vulnerability
            detection_count = sum(
                1 for results in results_by_agent.values() 
                if any(v.get("type") == vuln_type for v in results.get("vulnerabilities", []))
            )
            
            # If at least 2 agents detected it, include it
            if detection_count >= 2:
                # Collect all vulnerabilities of this type
                vulnerabilities = []
                confidences = []
                
                for results in results_by_agent.values():
                    agent_vulns = [v for v in results.get("vulnerabilities", []) 
                                  if v.get("type") == vuln_type]
                    
                    if agent_vulns:
                        vulnerabilities.extend(agent_vulns)
                        confidences.extend(v.get("confidence", 0.0) for v in agent_vulns)
                
                # Calculate meta-confidence (in a real system, this would use a trained model)
                meta_confidence = sum(confidences) / len(confidences) if confidences else 0.0
                
                # Only include if meta-confidence exceeds threshold
                if meta_confidence >= self.detection_threshold:
                    combined_results["vulnerabilities_by_type"][vuln_type] = vulnerabilities
                    combined_results["confidence_by_type"][vuln_type] = meta_confidence
        
        return combined_results
    
    def _adaptive_selection(self, results_by_agent: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        """
        Adaptively select the best agent for each vulnerability type.
        
        Args:
            results_by_agent: Dictionary mapping agent names to their results
            
        Returns:
            Combined results dictionary
        """
        combined_results = {
            "vulnerabilities_by_type": {},
            "confidence_by_type": {}
        }
        
        # For each vulnerability type
        for vuln_type in VulnerabilityType:
            best_agent = None
            best_confidence = 0.0
            best_vulns = []
            
            # Find the agent with highest confidence for this vulnerability type
            for agent_name, results in results_by_agent.items():
                agent_vulns = [v for v in results.get("vulnerabilities", []) 
                              if v.get("type") == vuln_type]
                
                if agent_vulns:
                    # Use highest confidence if multiple vulnerabilities of same type
                    confidence = max(v.get("confidence", 0.0) for v in agent_vulns)
                    
                    if confidence > best_confidence:
                        best_confidence = confidence
                        best_agent = agent_name
                        best_vulns = agent_vulns
            
            # Only include if best confidence exceeds threshold
            if best_confidence >= self.detection_threshold:
                combined_results["vulnerabilities_by_type"][vuln_type] = best_vulns
                combined_results["confidence_by_type"][vuln_type] = best_confidence
        
        return combined_results
    
    def _consensus_based(self, results_by_agent: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        """
        Use consensus-based coordination to combine results.
        
        Args:
            results_by_agent: Dictionary mapping agent names to their results
            
        Returns:
            Combined results dictionary
        """
        combined_results = {
            "vulnerabilities_by_type": {},
            "confidence_by_type": {}
        }
        
        # For each vulnerability type
        for vuln_type in VulnerabilityType:
            # Collect all vulnerabilities and confidences for this type
            all_vulns = []
            all_confidences = []
            
            for agent_name, results in results_by_agent.items():
                agent_vulns = [v for v in results.get("vulnerabilities", []) 
                              if v.get("type") == vuln_type]
                
                if agent_vulns:
                    all_vulns.extend(agent_vulns)
                    all_confidences.extend(v.get("confidence", 0.0) for v in agent_vulns)
            
            # Only include if we have vulnerabilities from at least 2 agents
            if len(all_confidences) >= 2:
                # Use consensus confidence (average of all confidences)
                consensus_confidence = sum(all_confidences) / len(all_confidences)
                
                # Only include if consensus confidence exceeds threshold
                if consensus_confidence >= self.detection_threshold:
                    combined_results["vulnerabilities_by_type"][vuln_type] = all_vulns
                    combined_results["confidence_by_type"][vuln_type] = consensus_confidence
        
        return combined_results
    
    def _format_vulnerabilities(self, combined_results: Dict[str, Any]) -> List[Vulnerability]:
        """
        Format the combined results into a list of Vulnerability objects.
        
        Args:
            combined_results: Combined results from ensemble methods
            
        Returns:
            List of Vulnerability objects
        """
        vulnerabilities = []
        
        for vuln_type, vulns in combined_results.get("vulnerabilities_by_type", {}).items():
            if not vulns:
                continue
                
            # Get the most detailed vulnerability of this type
            best_vuln = max(vulns, key=lambda v: len(v.get("description", "")))
            
            # Collect all line numbers
            line_numbers = []
            for v in vulns:
                line_numbers.extend(v.get("line_numbers", []))
            
            # Remove duplicates and sort
            line_numbers = sorted(list(set(line_numbers)))
            
            # Get confidence from combined results
            confidence = combined_results.get("confidence_by_type", {}).get(vuln_type, 0.0)
            
            # Determine severity based on confidence
            severity = "high" if confidence > 0.8 else "medium" if confidence > 0.6 else "low"
            
            # Create vulnerability object
            vulnerability = Vulnerability(
                type=vuln_type,
                severity=severity,
                line_numbers=line_numbers,
                description=best_vuln.get("description", f"{vuln_type} vulnerability detected"),
                recommendation=self._get_recommendation(vuln_type),
                confidence=confidence
            )
            
            vulnerabilities.append(vulnerability)
        
        return vulnerabilities
    
    def _calculate_summary(self, vulnerabilities: List[Vulnerability]) -> AnalysisSummary:
        """
        Calculate summary statistics from vulnerabilities.
        
        Args:
            vulnerabilities: List of detected vulnerabilities
            
        Returns:
            AnalysisSummary object
        """
        high_count = sum(1 for v in vulnerabilities if v.severity == "high")
        medium_count = sum(1 for v in vulnerabilities if v.severity == "medium")
        low_count = sum(1 for v in vulnerabilities if v.severity == "low")
        
        return AnalysisSummary(
            total_vulnerabilities=len(vulnerabilities),
            high_severity=high_count,
            medium_severity=medium_count,
            low_severity=low_count
        )
    
    def _extract_explanations(self, results_by_agent: Dict[str, Dict[str, Any]]) -> Dict[str, str]:
        """
        Extract explanations from each agent.
        
        Args:
            results_by_agent: Dictionary mapping agent names to their results
            
        Returns:
            Dictionary mapping agent names to their explanations
        """
        explanations = {}
        
        for agent_name, results in results_by_agent.items():
            # For commentator, use the first comment
            if agent_name == "commentator" and results.get("comments"):
                explanations[agent_name] = results["comments"][0]
            # For other agents, create a summary based on detected vulnerabilities
            elif results.get("vulnerabilities"):
                vuln_types = set(v.get("type") for v in results.get("vulnerabilities", []))
                explanations[agent_name] = f"Detected {', '.join(vuln_types)} vulnerabilities"
            else:
                explanations[agent_name] = "No vulnerabilities detected"
        
        return explanations
    
    def _get_recommendation(self, vuln_type: str) -> str:
        """
        Get recommendation for fixing a specific vulnerability type.
        
        Args:
            vuln_type: Type of vulnerability
            
        Returns:
            Recommendation string
        """
        recommendations = {
            "signature_replay": "Implement nonce tracking for each signer and validate each signature is used only once",
            "transaction_ordering": "Use commit-reveal patterns or add protection against front-running",
            "improper_access_control": "Implement proper access control using modifiers like onlyOwner or role-based permissions",
            "timestamp_dependency": "Avoid relying on block.timestamp for critical logic; use block numbers or oracles instead"
        }
        
        return recommendations.get(vuln_type, "Review and fix the identified vulnerability")