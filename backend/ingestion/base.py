from abc import ABC, abstractmethod
from typing import List, Dict, Any

class Ingestor(ABC):
    """Base interface for blockchain data ingestion"""
    
    @abstractmethod
    def fetch_transactions(self, address: str, limit: int = 20) -> int:
        """
        Fetch transactions for a given address and store them in the graph database.
        
        Args:
            address: The blockchain address to investigate
            limit: Maximum number of transactions to fetch
            
        Returns:
            Number of transactions fetched
        """
        pass
    
    @abstractmethod
    def validate_address(self, address: str) -> bool:
        """
        Validate if an address format matches this chain's format.
        
        Args:
            address: The address to validate
            
        Returns:
            True if address format is valid for this chain
        """
        pass
    
    @abstractmethod
    def get_chain_name(self) -> str:
        """Return the name of the blockchain (e.g., 'Ethereum', 'Solana', 'ICP')"""
        pass

