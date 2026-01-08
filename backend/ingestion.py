import requests
import os
from graph_db import db

class IngestionService:
    def __init__(self):
        self.api_key = os.getenv("ALCHEMY_API_KEY")
        self.base_url = f"https://eth-mainnet.g.alchemy.com/v2/{self.api_key}"

    def fetch_transactions(self, address, start_block=0):
        if not self.api_key:
            print("Warning: ALCHEMY_API_KEY not found. Using mock data.")
            return self._fetch_mock_data(address)

        print(f"Fetching transactions for {address} from Alchemy...")
        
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
                    "maxCount": "0x14" # Limit to 20 for prototype speed
                }
            ]
        }
        
        try:
            response = requests.post(self.base_url, json=payload)
            data = response.json()
            
            if "error" in data:
                print(f"Alchemy Error: {data['error']}")
                return 0
                
            transfers = data.get("result", {}).get("transfers", [])
            
            for tx in transfers:
                # Alchemy returns hex values, need to convert if doing math, but string is fine for graph
                value = str(tx.get("value", 0))
                asset = tx.get("asset", "ETH")
                
                db.add_transaction(
                    tx["hash"], 
                    tx["from"], 
                    tx["to"], 
                    f"{value} {asset}", 
                    tx["metadata"]["blockTimestamp"]
                )
            return len(transfers)
            
        except Exception as e:
            print(f"Error fetching from Alchemy: {e}")
            return 0

    def _fetch_mock_data(self, address):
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

ingestor = IngestionService()
