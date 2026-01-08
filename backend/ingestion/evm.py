import requests
import os
from typing import List, Dict, Any
from .base import Ingestor
from graph_db import db

class EVMIngestor(Ingestor):
    """Ingestor for EVM-compatible chains (Ethereum, Base, Polygon, etc.)"""
    
    def __init__(self):
        self.api_key = os.getenv("ALCHEMY_API_KEY")
        self.etherscan_key = os.getenv("ETHERSCAN_API_KEY")
        # Support multiple chains - prioritize Ethereum and Base
        self.chains = [
            {"name": "Ethereum", "id": 1, "url": f"https://eth-mainnet.g.alchemy.com/v2/{self.api_key}" if self.api_key else None},
            {"name": "Base", "id": 8453, "url": f"https://base-mainnet.g.alchemy.com/v2/{self.api_key}" if self.api_key else None},
        ]
        try:
            self.chain_id = int(os.getenv("CHAIN_ID", "1"))  # Default to Ethereum mainnet
        except ValueError:
            self.chain_id = 1  # Fallback to Ethereum mainnet

    def validate_address(self, address: str) -> bool:
        """Validate Ethereum address format (0x followed by 40 hex chars)"""
        import re
        pattern = re.compile(r'^0x[a-fA-F0-9]{40}$')
        return bool(pattern.match(address))

    def get_chain_name(self) -> str:
        chain_names = {
            1: "Ethereum",
            8453: "Base",
            137: "Polygon",
            42161: "Arbitrum",
            10: "Optimism"
        }
        return chain_names.get(self.chain_id, f"EVM Chain {self.chain_id}")

    def fetch_transactions_metadata(self, address: str, limit: int = 100, include_incoming: bool = False) -> List[Dict]:
        """
        Fetch transactions with full metadata without storing them.
        Returns list of transaction dictionaries with all details.
        
        Args:
            address: The address to fetch transactions for
            limit: Maximum number of transactions to return
            include_incoming: If True, also fetch incoming transactions (where address is recipient)
        """
        transactions = []
        
        if not self.api_key and not self.etherscan_key:
            return []
        
        # Query both Ethereum and Base mainnets for outgoing transactions
        if self.api_key:
            for chain in self.chains:
                if chain["url"]:
                    try:
                        # Fetch outgoing transactions (fromAddress)
                        outgoing_txs = self._fetch_metadata_from_alchemy(address, limit, chain["url"], chain["name"], incoming=False)
                        transactions.extend(outgoing_txs)
                        
                        # Fetch incoming transactions if requested
                        if include_incoming:
                            incoming_txs = self._fetch_metadata_from_alchemy(address, limit, chain["url"], chain["name"], incoming=True)
                            transactions.extend(incoming_txs)
                    except Exception as e:
                        print(f"[EVMIngestor] Error fetching metadata from {chain['name']}: {e}")
                        continue
        
        # Fallback to Etherscan
        if not transactions and self.etherscan_key:
            try:
                outgoing_txs = self._fetch_metadata_from_etherscan(address, limit, incoming=False)
                transactions.extend(outgoing_txs)
                
                if include_incoming:
                    incoming_txs = self._fetch_metadata_from_etherscan(address, limit, incoming=True)
                    transactions.extend(incoming_txs)
            except Exception as e:
                print(f"[EVMIngestor] Error fetching metadata from Etherscan: {e}")
        
        # Sort by timestamp (newest first) and remove duplicates by hash
        seen_hashes = set()
        unique_txs = []
        for tx in sorted(transactions, key=lambda x: x.get("timestamp", ""), reverse=True):
            if tx.get("hash") and tx["hash"] not in seen_hashes:
                seen_hashes.add(tx["hash"])
                unique_txs.append(tx)
        
        return unique_txs[:limit]
    
    def fetch_incoming_transactions_metadata(self, address: str, limit: int = 100) -> List[Dict]:
        """
        Fetch incoming transactions where address is the recipient.
        Returns list of transaction dictionaries with all details.
        """
        transactions = []
        
        if not self.api_key and not self.etherscan_key:
            return []
        
        # Query both Ethereum and Base mainnets
        if self.api_key:
            for chain in self.chains:
                if chain["url"]:
                    try:
                        chain_txs = self._fetch_metadata_from_alchemy(address, limit, chain["url"], chain["name"], incoming=True)
                        transactions.extend(chain_txs)
                    except Exception as e:
                        print(f"[EVMIngestor] Error fetching incoming metadata from {chain['name']}: {e}")
                        continue
        
        # Fallback to Etherscan
        if not transactions and self.etherscan_key:
            try:
                etherscan_txs = self._fetch_metadata_from_etherscan(address, limit, incoming=True)
                transactions.extend(etherscan_txs)
            except Exception as e:
                print(f"[EVMIngestor] Error fetching incoming metadata from Etherscan: {e}")
        
        # Sort by timestamp (newest first) and remove duplicates by hash
        seen_hashes = set()
        unique_txs = []
        for tx in sorted(transactions, key=lambda x: x.get("timestamp", ""), reverse=True):
            if tx.get("hash") and tx["hash"] not in seen_hashes:
                seen_hashes.add(tx["hash"])
                unique_txs.append(tx)
        
        return unique_txs[:limit]
    
    def is_contract_address(self, address: str, chain_url: str = None) -> bool:
        """
        Check if an address is a contract by calling eth_getCode.
        Returns True if address has code (is a contract), False if EOA.
        """
        try:
            url = chain_url or self.base_url
            if not url:
                return False
            
            payload = {
                "id": 1,
                "jsonrpc": "2.0",
                "method": "eth_getCode",
                "params": [address, "latest"]
            }
            
            response = requests.post(url, json=payload, timeout=10)
            response.raise_for_status()
            data = response.json()
            
            code = data.get("result", "0x")
            # If code is not "0x" or "0x0", it's a contract
            return code and code != "0x" and code != "0x0"
        except Exception as e:
            print(f"[EVMIngestor] Error checking contract status for {address}: {e}")
            return False

    def _fetch_metadata_from_alchemy(self, address: str, limit: int, base_url: str, chain_name: str, incoming: bool = False) -> List[Dict]:
        """Fetch transaction metadata from Alchemy without storing"""
        try:
            params = {
                "fromBlock": "0x0",
                "toBlock": "latest",
                "category": ["external", "internal", "erc20"],
                "withMetadata": True,
                "excludeZeroValue": True,
                "maxCount": hex(limit)
            }
            
            # Set direction based on incoming flag
            if incoming:
                params["toAddress"] = address
            else:
                params["fromAddress"] = address
            
            payload = {
                "id": 1,
                "jsonrpc": "2.0",
                "method": "alchemy_getAssetTransfers",
                "params": [params]
            }
            
            response = requests.post(base_url, json=payload, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            if "error" in data:
                return []
            
            transfers = data.get("result", {}).get("transfers", [])
            transactions = []
            
            for tx in transfers:
                value = str(tx.get("value", 0))
                asset = tx.get("asset", "ETH")
                tx_hash = tx.get("hash", "")
                from_addr = tx.get("from", "")
                to_addr = tx.get("to", "")
                timestamp = tx.get("metadata", {}).get("blockTimestamp", "")
                block_num = tx.get("metadata", {}).get("blockNum", "")
                
                if tx_hash and from_addr and to_addr:
                    # Check if 'to' address is a contract
                    is_contract = self.is_contract_address(to_addr, base_url)
                    
                    transactions.append({
                        "hash": tx_hash,
                        "from": from_addr,
                        "to": to_addr,
                        "value": value,
                        "asset": asset,
                        "timestamp": timestamp,
                        "blockNumber": block_num,
                        "chain": chain_name,
                        "is_contract": is_contract,
                        "direction": "incoming" if incoming else "outgoing"
                    })
            
            return transactions
            
        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 403:
                return []
            return []
        except Exception as e:
            print(f"[EVMIngestor] Error in _fetch_metadata_from_alchemy: {e}")
            return []
    
    def _fetch_metadata_from_etherscan(self, address: str, limit: int, incoming: bool = False) -> List[Dict]:
        """Fetch transaction metadata from Etherscan without storing"""
        try:
            url = "https://api.etherscan.io/api"
            # Use different actions for incoming vs outgoing
            action = "txlistinternal" if incoming else "txlist"
            
            params = {
                "module": "account",
                "action": action,
                "address": address,
                "startblock": 0,
                "endblock": 99999999,
                "page": 1,
                "offset": limit,
                "sort": "desc",
                "apikey": self.etherscan_key
            }
            
            response = requests.get(url, params=params, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            if data.get("status") != "1":
                return []
            
            txs = data.get("result", [])
            transactions = []
            
            for tx in txs:
                value_wei = int(tx.get("value", 0))
                value_eth = value_wei / 1e18
                tx_hash = tx.get("hash", "")
                from_addr = tx.get("from", "")
                to_addr = tx.get("to", "")
                
                if tx_hash and from_addr and to_addr:
                    transactions.append({
                        "hash": tx_hash,
                        "from": from_addr,
                        "to": to_addr,
                        "value": str(value_eth),
                        "asset": "ETH",
                        "timestamp": tx.get("timeStamp", ""),
                        "blockNumber": tx.get("blockNumber", ""),
                        "chain": "Ethereum",
                        "is_contract": tx.get("to") and len(tx.get("to", "")) == 42,  # Basic check
                        "direction": "incoming" if incoming else "outgoing"
                    })
            
            return transactions
            
        except Exception as e:
            print(f"[EVMIngestor] Error in _fetch_metadata_from_etherscan: {e}")
            return []

    def fetch_transactions(self, address: str, limit: int = 20) -> int:
        """
        Fetch transactions using Alchemy API (primary) or Etherscan (fallback).
        Queries both Ethereum and Base mainnets for comprehensive coverage.
        """
        if not self.api_key and not self.etherscan_key:
            print("Warning: No API keys found. Using mock data.")
            return self._fetch_mock_data(address)

        total_count = 0
        
        # Query both Ethereum and Base mainnets (priority chains)
        if self.api_key:
            for chain in self.chains:
                if chain["url"]:
                    print(f"[EVMIngestor] Querying {chain['name']} mainnet for {address}...")
                    count = self._fetch_from_alchemy(address, limit, chain["url"], chain["name"])
                    total_count += count
                    if count > 0:
                        print(f"[EVMIngestor] Found {count} transactions on {chain['name']}")
            
            if total_count > 0:
                return total_count

        # Fallback to Etherscan if Alchemy fails (Ethereum only)
        if self.etherscan_key:
            print(f"[EVMIngestor] Falling back to Etherscan for {address}...")
            count = self._fetch_from_etherscan(address, limit)
            if count > 0:
                return count

        return total_count

    def _fetch_from_alchemy(self, address: str, limit: int, base_url: str = None, chain_name: str = "Ethereum") -> int:
        """Fetch transactions from Alchemy API for a specific chain"""
        try:
            url = base_url or self.base_url
            if not url:
                print(f"[EVMIngestor] No Alchemy URL configured for {chain_name}")
                return 0
            
            print(f"[EVMIngestor] Fetching transactions for {address} from Alchemy ({chain_name})...")
            
            payload = {
                "id": 1,
                "jsonrpc": "2.0",
                "method": "alchemy_getAssetTransfers",
                "params": [
                    {
                        "fromBlock": "0x0",
                        "toBlock": "latest",
                        "fromAddress": address,
                        "category": ["external", "internal", "erc20"],
                        "withMetadata": True,
                        "excludeZeroValue": True,
                        "maxCount": hex(limit)
                    }
                ]
            }
            
            response = requests.post(url, json=payload, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            if "error" in data:
                error_msg = data.get("error", {})
                if isinstance(error_msg, dict):
                    error_msg = error_msg.get("message", str(error_msg))
                print(f"[EVMIngestor] Alchemy Error on {chain_name}: {error_msg}")
                return 0
                
            transfers = data.get("result", {}).get("transfers", [])
            print(f"[EVMIngestor] Retrieved {len(transfers)} transfers from {chain_name}")
            
            added_count = 0
            for tx in transfers:
                try:
                    value = str(tx.get("value", 0))
                    asset = tx.get("asset", "ETH")
                    tx_hash = tx.get("hash", "")
                    from_addr = tx.get("from", "")
                    to_addr = tx.get("to", "")
                    timestamp = tx.get("metadata", {}).get("blockTimestamp", "")
                    
                    if not tx_hash or not from_addr or not to_addr:
                        print(f"[EVMIngestor] Skipping incomplete transaction: {tx}")
                        continue
                    
                    # Check if to_addr is a contract
                    is_contract = self.is_contract_address(to_addr, url)
                    
                    db.add_transaction(
                        tx_hash, 
                        from_addr, 
                        to_addr, 
                        f"{value} {asset}", 
                        timestamp,
                        is_contract=is_contract
                    )
                    added_count += 1
                except Exception as e:
                    print(f"[EVMIngestor] Error processing transaction: {e}")
                    continue
            
            print(f"[EVMIngestor] Successfully added {added_count} transactions from {chain_name} to graph database")
            return added_count
            
        except requests.exceptions.HTTPError as e:
            if e.response.status_code == 403:
                print(f"[EVMIngestor] 403 Forbidden: API key may not have access to {chain_name} mainnet. Skipping...")
                return 0
            else:
                print(f"[EVMIngestor] HTTP error fetching from Alchemy ({chain_name}): {e}")
                return 0
        except requests.exceptions.RequestException as e:
            print(f"[EVMIngestor] Network error fetching from Alchemy ({chain_name}): {e}")
            return 0
        except Exception as e:
            print(f"[EVMIngestor] Error fetching from Alchemy ({chain_name}): {e}")
            import traceback
            traceback.print_exc()
            return 0

    def _fetch_from_etherscan(self, address: str, limit: int) -> int:
        """Fallback: Fetch transactions from Etherscan API (Ethereum only)"""
        try:
            print(f"[EVMIngestor] Fetching transactions for {address} from Etherscan (Ethereum)...")
            
            url = "https://api.etherscan.io/api"
            params = {
                "module": "account",
                "action": "txlist",
                "address": address,
                "startblock": 0,
                "endblock": 99999999,
                "page": 1,
                "offset": limit,
                "sort": "desc",
                "apikey": self.etherscan_key
            }
            
            response = requests.get(url, params=params, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            if data.get("status") != "1":
                print(f"Etherscan Error: {data.get('message', 'Unknown error')}")
                return 0
            
            transactions = data.get("result", [])
            print(f"[EVMIngestor] Retrieved {len(transactions)} transactions from Etherscan")
            
            added_count = 0
            for tx in transactions:
                try:
                    value_wei = int(tx.get("value", 0))
                    value_eth = value_wei / 1e18
                    tx_hash = tx.get("hash", "")
                    from_addr = tx.get("from", "")
                    to_addr = tx.get("to", "")
                    
                    if not tx_hash or not from_addr or not to_addr:
                        continue
                    
                    db.add_transaction(
                        tx_hash,
                        from_addr,
                        to_addr,
                        f"{value_eth} ETH",
                        tx.get("timeStamp", "")
                    )
                    added_count += 1
                except Exception as e:
                    print(f"[EVMIngestor] Error processing Etherscan transaction: {e}")
                    continue
            
            print(f"[EVMIngestor] Successfully added {added_count} transactions from Etherscan to graph database")
            return added_count
            
        except Exception as e:
            print(f"[EVMIngestor] Error fetching from Etherscan: {e}")
            import traceback
            traceback.print_exc()
            return 0

    def _fetch_mock_data(self, address: str) -> int:
        """Mock data for testing when no API keys are available"""
        print(f"Fetching MOCK transactions for {address}...")
        mock_txs = [
            {"hash": "0x123", "from": address, "to": "0xBadGuy", "value": "5.0 ETH", "timeStamp": "2023-01-01T00:00:00Z"},
            {"hash": "0x124", "from": "0xBadGuy", "to": "0xMixer", "value": "4.9 ETH", "timeStamp": "2023-01-01T01:00:00Z"},
            {"hash": "0x125", "from": "0xMixer", "to": "0xExchange", "value": "4.8 ETH", "timeStamp": "2023-01-01T02:00:00Z"}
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

