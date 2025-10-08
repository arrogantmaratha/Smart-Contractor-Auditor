from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional

class Agent(ABC):
    """Base class for all agents in the Agent4Vul framework."""
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.name = self.__class__.__name__
    
    @abstractmethod
    async def analyze(self, contract_code: str, **kwargs) -> Dict[str, Any]:
        """
        Analyze the smart contract code and return results.
        
        Args:
            contract_code: The source code of the smart contract
            **kwargs: Additional parameters specific to each agent
            
        Returns:
            Dict containing analysis results
        """
        pass
    
    @abstractmethod
    def get_confidence(self, results: Dict[str, Any]) -> float:
        """
        Return the confidence score for the agent's results.
        
        Args:
            results: The analysis results from this agent
            
        Returns:
            Confidence score between 0.0 and 1.0
        """
        pass