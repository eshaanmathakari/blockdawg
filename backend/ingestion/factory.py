from typing import Optional
from .base import Ingestor
from .evm import EVMIngestor
from .solana import SolanaIngestor
from .icp import ICPIngestor

class IngestionFactory:
    """Factory to select the appropriate ingestor based on address format"""
    
    @staticmethod
    def get_ingestor(address: str) -> Optional[Ingestor]:
        """
        Determine which ingestor to use based on address format.
        
        Args:
            address: The blockchain address to investigate
            
        Returns:
            An Ingestor instance appropriate for the address format, or None if format is unrecognized
        """
        # Try EVM first (most common - starts with 0x)
        evm_ingestor = EVMIngestor()
        if evm_ingestor.validate_address(address):
            return evm_ingestor
        
        # Try Solana (Base58, 32-44 chars)
        solana_ingestor = SolanaIngestor()
        if solana_ingestor.validate_address(address):
            return solana_ingestor
        
        # Try ICP (Base32-like format)
        icp_ingestor = ICPIngestor()
        if icp_ingestor.validate_address(address):
            return icp_ingestor
        
        # Unknown format
        return None
    
    @staticmethod
    def get_chain_name(address: str) -> str:
        """Get the chain name for a given address without creating an ingestor"""
        ingestor = IngestionFactory.get_ingestor(address)
        if ingestor:
            return ingestor.get_chain_name()
        return "Unknown"

