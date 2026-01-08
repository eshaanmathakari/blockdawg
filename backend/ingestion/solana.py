import requests
import os
from typing import List, Dict, Any
from .base import Ingestor
from graph_db import db

class SolanaIngestor(Ingestor):
    """Ingestor for Solana blockchain"""
    
    def __init__(self):
        self.rpc_url = os.getenv("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
        self.api_key = os.getenv("SOLANA_API_KEY")  # Optional for rate-limited RPCs

    def validate_address(self, address: str) -> bool:
        """Validate Solana address format (Base58, 32-44 chars)"""
        try:
            import base58
            decoded = base58.b58decode(address)
            return len(decoded) == 32  # Solana addresses are 32 bytes
        except ImportError:
            # If base58 is not installed, do basic format check
            # Solana addresses are typically 32-44 Base58 characters
            if not address or len(address) < 32 or len(address) > 44:
                return False
            # Basic Base58 character check (no 0, O, I, l)
            invalid_chars = set('0OIl')
            return not any(c in invalid_chars for c in address) and address.isalnum()
        except Exception:
            return False

    def get_chain_name(self) -> str:
        return "Solana"

    def fetch_transactions(self, address: str, limit: int = 20) -> int:
        """Fetch transactions from Solana RPC"""
        if not self.validate_address(address):
            print(f"Invalid Solana address format: {address}")
            return 0

        try:
            print(f"Fetching transactions for {address} from Solana...")
            
            # Solana RPC call to get signatures for address
            payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "getSignaturesForAddress",
                "params": [
                    address,
                    {"limit": limit}
                ]
            }
            
            headers = {}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            
            response = requests.post(self.rpc_url, json=payload, headers=headers, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            if "error" in data:
                print(f"Solana RPC Error: {data['error']}")
                return 0
            
            signatures = data.get("result", [])
            
            # For each signature, get transaction details
            for sig_info in signatures[:limit]:
                sig = sig_info.get("signature")
                if not sig:
                    continue
                
                # Get transaction details
                tx_payload = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getTransaction",
                    "params": [
                        sig,
                        {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}
                    ]
                }
                
                tx_response = requests.post(self.rpc_url, json=tx_payload, headers=headers, timeout=30)
                if tx_response.status_code == 200:
                    tx_data = tx_response.json().get("result", {})
                    if tx_data:
                        self._process_solana_transaction(sig, address, tx_data)
            
            return len(signatures)
            
        except Exception as e:
            print(f"Error fetching from Solana: {e}")
            return 0

    def _process_solana_transaction(self, signature: str, address: str, tx_data: Dict):
        """Process a Solana transaction and extract transfer information"""
        try:
            # Extract account keys and pre/post balances
            meta = tx_data.get("meta", {})
            account_keys = tx_data.get("transaction", {}).get("message", {}).get("accountKeys", [])
            
            # Find the account index for our address
            from_idx = None
            to_idx = None
            
            for i, acc in enumerate(account_keys):
                acc_addr = acc.get("pubkey") if isinstance(acc, dict) else str(acc)
                if acc_addr == address:
                    from_idx = i
                elif from_idx is not None:
                    to_idx = i
                    break
            
            if from_idx is not None:
                pre_balances = meta.get("preBalances", [])
                post_balances = meta.get("postBalances", [])
                
                if from_idx < len(pre_balances) and from_idx < len(post_balances):
                    lamports_sent = pre_balances[from_idx] - post_balances[from_idx]
                    sol_amount = lamports_sent / 1e9  # Convert lamports to SOL
                    
                    to_address = account_keys[to_idx].get("pubkey") if to_idx and to_idx < len(account_keys) else "Unknown"
                    
                    db.add_transaction(
                        signature,
                        address,
                        to_address if to_address else "Unknown",
                        f"{sol_amount} SOL",
                        str(tx_data.get("blockTime", ""))
                    )
        except Exception as e:
            print(f"Error processing Solana transaction: {e}")

