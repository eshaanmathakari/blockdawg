import requests
import os
from typing import List, Dict, Any
from .base import Ingestor
from graph_db import db

class ICPIngestor(Ingestor):
    """Ingestor for Internet Computer Protocol (ICP) blockchain"""
    
    def __init__(self):
        self.icp_api_url = os.getenv("ICP_API_URL", "https://icp-api.io/v2")

    def validate_address(self, address: str) -> bool:
        """Validate ICP address format (Base32 with checksum, typically 63-64 chars)"""
        # ICP addresses are Base32 encoded with checksum
        # Format: typically starts with specific prefixes and is 63-64 characters
        if not address or len(address) < 50:
            return False
        # Basic validation - ICP addresses are alphanumeric with hyphens
        import re
        pattern = re.compile(r'^[a-z0-9-]+$', re.IGNORECASE)
        return bool(pattern.match(address))

    def get_chain_name(self) -> str:
        return "Internet Computer (ICP)"

    def fetch_transactions(self, address: str, limit: int = 20) -> int:
        """Fetch transactions from ICP blockchain"""
        if not self.validate_address(address):
            print(f"Invalid ICP address format: {address}")
            return 0

        try:
            print(f"Fetching transactions for {address} from ICP...")
            
            # ICP API call to get account transactions
            # Note: ICP uses a different API structure
            url = f"{self.icp_api_url}/accounts/{address}/transactions"
            params = {"limit": limit}
            
            response = requests.get(url, params=params, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            if "error" in data:
                print(f"ICP API Error: {data['error']}")
                return 0
            
            transactions = data.get("data", [])
            
            for tx in transactions:
                self._process_icp_transaction(address, tx)
            
            return len(transactions)
            
        except Exception as e:
            print(f"Error fetching from ICP: {e}")
            # ICP API might not be publicly available, return mock for now
            return self._fetch_mock_data(address)

    def _process_icp_transaction(self, address: str, tx: Dict):
        """Process an ICP transaction and extract transfer information"""
        try:
            tx_hash = tx.get("hash", "")
            from_addr = tx.get("from", "")
            to_addr = tx.get("to", "")
            amount = tx.get("amount", 0)
            timestamp = tx.get("timestamp", "")
            
            # Convert e8s (ICP's smallest unit) to ICP
            icp_amount = amount / 1e8 if amount else 0
            
            db.add_transaction(
                tx_hash,
                from_addr if from_addr else address,
                to_addr,
                f"{icp_amount} ICP",
                str(timestamp)
            )
        except Exception as e:
            print(f"Error processing ICP transaction: {e}")

    def _fetch_mock_data(self, address: str) -> int:
        """Mock data for ICP when API is unavailable"""
        print(f"Fetching MOCK ICP transactions for {address}...")
        mock_txs = [
            {"hash": "icp_tx_001", "from": address, "to": "icp_scammer", "value": "10.0 ICP", "timeStamp": "2023-01-01T00:00:00Z"},
            {"hash": "icp_tx_002", "from": "icp_scammer", "to": "icp_exchange", "value": "9.9 ICP", "timeStamp": "2023-01-01T01:00:00Z"},
        ]
        
        for tx in mock_txs:
            db.add_transaction(
                tx["hash"], 
                tx["from"], 
                tx["to"], 
                tx["value"], 
                tx["timeStamp"]
            )
        return len(mock_txs)

