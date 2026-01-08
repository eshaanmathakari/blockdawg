from web3 import Web3
import os
import json
from dotenv import load_dotenv

load_dotenv()


class BlockchainVerifier:
    def __init__(self, contract_address=None):
        # Determine network from environment
        network = os.getenv("VERIFIER_NETWORK", "baseSepolia").lower()
        
        # Network configuration
        network_configs = {
            "basesepolia": {
                "rpc": "https://sepolia.base.org",
                "chain_id": 84532,
                "explorer": "https://sepolia.basescan.org"
            },
            "base": {
                "rpc": os.getenv("BASE_RPC_URL", "https://mainnet.base.org"),
                "chain_id": 8453,
                "explorer": "https://basescan.org"
            },
            "mainnet": {
                "rpc": os.getenv("ETHEREUM_RPC_URL", f"https://eth-mainnet.g.alchemy.com/v2/{os.getenv('ALCHEMY_API_KEY', '')}"),
                "chain_id": 1,
                "explorer": "https://etherscan.io"
            }
        }
        
        config = network_configs.get(network, network_configs["basesepolia"])
        self.w3 = Web3(Web3.HTTPProvider(config["rpc"]))
        self.chain_id = config["chain_id"]
        self.explorer = config["explorer"]
        
        # Use provided address or get from env
        self.contract_address = contract_address or os.getenv("CASE_REGISTRY_ADDRESS")
        if not self.contract_address:
            raise ValueError("Contract address must be provided via parameter or CASE_REGISTRY_ADDRESS env var")
        
        self.private_key = os.getenv("PRIVATE_KEY")
        if not self.private_key:
            print("Warning: PRIVATE_KEY not found. Verification will be disabled.")
            self.account = None
        else:
            self.account = self.w3.eth.account.from_key(self.private_key)
        
        # Minimal ABI for fileCase
        self.abi = [
            {
                "inputs": [
                    {"internalType": "string", "name": "_suspectAddress", "type": "string"},
                    {"internalType": "string", "name": "_reportHash", "type": "string"}
                ],
                "name": "fileCase",
                "outputs": [],
                "stateMutability": "nonpayable",
                "type": "function"
            }
        ]
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)

    def file_case(self, suspect_address, report_hash):
        if not self.account:
            print("Cannot file case: PRIVATE_KEY not configured")
            return None
            
        try:
            nonce = self.w3.eth.get_transaction_count(self.account.address)
            tx = self.contract.functions.fileCase(suspect_address, report_hash).build_transaction({
                'chainId': self.chain_id,
                'gas': 200000,
                'gasPrice': self.w3.eth.gas_price,
                'nonce': nonce,
            })
            signed_tx = self.w3.eth.account.sign_transaction(tx, self.private_key)
            # web3.py uses camelCase for rawTransaction
            tx_hash = self.w3.eth.send_raw_transaction(signed_tx.rawTransaction)
            return self.w3.to_hex(tx_hash)
        except Exception as e:
            print(f"Error filing case: {e}")
            return None

# Initialize verifier - will use env vars or default to Base Sepolia testnet
try:
    verifier = BlockchainVerifier()
except Exception as e:
    print(f"Warning: Verifier initialization failed: {e}")
    verifier = None
