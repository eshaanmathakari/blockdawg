from neo4j import GraphDatabase
import os
import time
from neo4j.exceptions import ServiceUnavailable

class GraphDB:
    def __init__(self):
        uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
        user = os.getenv("NEO4J_USER", "neo4j")
        password = os.getenv("NEO4J_PASSWORD", "password")
        self.driver = GraphDatabase.driver(uri, auth=(user, password))
        self._verify_connection()
    
    def _verify_connection(self, max_retries=5, retry_delay=2):
        """Verify Neo4j connection with retries and helpful error messages"""
        for attempt in range(max_retries):
            try:
                with self.driver.session() as session:
                    session.run("RETURN 1")
                print(f"[GraphDB] ✓ Successfully connected to Neo4j at {os.getenv('NEO4J_URI', 'bolt://localhost:7687')}")
                return True
            except (ServiceUnavailable, OSError) as e:
                if attempt < max_retries - 1:
                    print(f"[GraphDB] ⚠ Connection attempt {attempt + 1}/{max_retries} failed. Retrying in {retry_delay}s...")
                    time.sleep(retry_delay)
                else:
                    error_msg = str(e)
                    print(f"[GraphDB] ✗ ERROR: Could not connect to Neo4j after {max_retries} attempts")
                    print(f"[GraphDB] Error details: {error_msg}")
                    print(f"[GraphDB] Please ensure Neo4j is running:")
                    print(f"[GraphDB]   1. Run: docker-compose up -d")
                    print(f"[GraphDB]   2. Check: docker ps | grep neo4j")
                    print(f"[GraphDB]   3. Verify Neo4j is accessible at: {os.getenv('NEO4J_URI', 'bolt://localhost:7687')}")
                    # Don't raise here - let methods handle it gracefully
                    return False
            except Exception as e:
                print(f"[GraphDB] ✗ Unexpected error connecting to Neo4j: {e}")
                return False
        return False

    def close(self):
        if self.driver:
            self.driver.close()

    def verify_transactions_exist(self, address):
        """Verify that transactions exist for an address"""
        try:
            with self.driver.session() as session:
                result = session.execute_read(self._count_transactions, address)
                return result
        except (ServiceUnavailable, OSError) as e:
            print(f"[GraphDB] ✗ Connection error verifying transactions for {address}: {e}")
            print(f"[GraphDB] Please ensure Neo4j is running: docker-compose up -d")
            return 0
        except Exception as e:
            print(f"[GraphDB] Error verifying transactions for {address}: {e}")
            return 0
    
    @staticmethod
    def _count_transactions(tx, address):
        """Count transactions for an address (both incoming and outgoing)"""
        query = (
            "MATCH (a:Address {address: $address})-[r:TRANSFERRED]->() "
            "RETURN count(r) as count"
        )
        result = tx.run(query, address=address)
        record = result.single()
        outgoing_count = record["count"] if record else 0
        
        # Also count incoming
        incoming_query = (
            "MATCH ()-[r:TRANSFERRED]->(a:Address {address: $address}) "
            "RETURN count(r) as count"
        )
        incoming_result = tx.run(incoming_query, address=address)
        incoming_record = incoming_result.single()
        incoming_count = incoming_record["count"] if incoming_record else 0
        
        return outgoing_count + incoming_count
    
    def get_incoming_transactions(self, address, limit=50):
        """Get incoming transactions where address is the recipient"""
        try:
            with self.driver.session() as session:
                result = session.execute_read(self._fetch_incoming_transactions, address, limit)
                return result
        except Exception as e:
            print(f"[GraphDB] Error getting incoming transactions for {address}: {e}")
            return []
    
    @staticmethod
    def _fetch_incoming_transactions(tx, address, limit):
        """Fetch incoming transactions where address is recipient"""
        query = (
            "MATCH (a:Address)-[r:TRANSFERRED]->(b:Address {address: $address}) "
            "RETURN a.address as from_addr, b.address as to_addr, r.hash as tx_hash, "
            "r.value as value, r.timestamp as timestamp, r.direction as direction "
            "ORDER BY r.timestamp DESC "
            "LIMIT $limit"
        )
        result = tx.run(query, address=address, limit=limit)
        
        transactions = []
        for record in result:
            transactions.append({
                "from": record["from_addr"],
                "to": record["to_addr"],
                "hash": record["tx_hash"],
                "value": record["value"],
                "timestamp": record["timestamp"],
                "direction": record.get("direction", "incoming")
            })
        
        return transactions

    def add_transaction(self, tx_hash, from_addr, to_addr, value, timestamp, is_contract=False, direction="outgoing"):
        """Add a transaction to the graph database with direction metadata"""
        try:
            with self.driver.session() as session:
                result = session.execute_write(self._create_and_link_nodes, tx_hash, from_addr, to_addr, value, timestamp, is_contract, direction)
                return True
        except (ServiceUnavailable, OSError) as e:
            print(f"[GraphDB] ✗ Connection error adding transaction {tx_hash}: {e}")
            print(f"[GraphDB] Please ensure Neo4j is running: docker-compose up -d")
            return False
        except Exception as e:
            print(f"[GraphDB] Error adding transaction {tx_hash}: {e}")
            return False
    
    @staticmethod
    def _create_and_link_nodes(tx, tx_hash, from_addr, to_addr, value, timestamp, is_contract=False, direction="outgoing"):
        # Create relationship type based on whether it's a contract interaction
        rel_type = "INTERACTS_WITH" if is_contract else "TRANSFERRED"
        
        query = (
            f"MERGE (a:Address {{address: $from_addr}}) "
            f"MERGE (b:Address {{address: $to_addr}}) "
            f"SET b.is_contract = $is_contract "
            f"MERGE (a)-[r:{rel_type} {{hash: $tx_hash, value: $value, timestamp: $timestamp, direction: $direction}}]->(b)"
        )
        tx.run(query, from_addr=from_addr, to_addr=to_addr, tx_hash=tx_hash, value=value, timestamp=timestamp, is_contract=is_contract, direction=direction)

    def get_graph_data(self, center_address, hops=2):
        """Get graph data for a center address with validation"""
        try:
            # First verify transactions exist
            tx_count = self.verify_transactions_exist(center_address)
            if tx_count == 0:
                print(f"[GraphDB] No transactions found for address {center_address}")
                return []
            
            print(f"[GraphDB] Found {tx_count} transactions for {center_address}, fetching graph...")
            with self.driver.session() as session:
                result = session.execute_read(self._fetch_subgraph, center_address, hops)
                if not result or (isinstance(result, dict) and not result.get("transactions")):
                    print(f"[GraphDB] Warning: Graph data is empty after fetch for {center_address}")
                return result
        except (ServiceUnavailable, OSError) as e:
            print(f"[GraphDB] ✗ Connection error getting graph data for {center_address}: {e}")
            print(f"[GraphDB] Please ensure Neo4j is running: docker-compose up -d")
            import traceback
            traceback.print_exc()
            return []
        except Exception as e:
            print(f"[GraphDB] Error getting graph data for {center_address}: {e}")
            import traceback
            traceback.print_exc()
            return []

    @staticmethod
    def _fetch_subgraph(tx, center_address, hops):
        """Fetch subgraph data and return structured format for AI analysis (bidirectional)"""
        transactions = []
        nodes_seen = set()
        
        # Get outgoing transactions from the center address
        outgoing_query = (
            "MATCH (a:Address {address: $center_address})-[r:TRANSFERRED]->(b:Address) "
            "RETURN a.address as from_addr, b.address as to_addr, r.hash as tx_hash, "
            "r.value as value, r.timestamp as timestamp, r.direction as direction "
            "ORDER BY r.timestamp DESC "
            "LIMIT 50"
        )
        outgoing_result = tx.run(outgoing_query, center_address=center_address)
        
        for record in outgoing_result:
            from_addr = record["from_addr"]
            to_addr = record["to_addr"]
            tx_hash = record["tx_hash"]
            value = record["value"]
            timestamp = record["timestamp"]
            direction = record.get("direction", "outgoing")
            
            nodes_seen.add(from_addr)
            nodes_seen.add(to_addr)
            
            transactions.append({
                "from": from_addr,
                "to": to_addr,
                "hash": tx_hash,
                "value": value,
                "timestamp": timestamp,
                "direction": direction
            })
        
        # Get incoming transactions to the center address
        incoming_query = (
            "MATCH (a:Address)-[r:TRANSFERRED]->(b:Address {address: $center_address}) "
            "RETURN a.address as from_addr, b.address as to_addr, r.hash as tx_hash, "
            "r.value as value, r.timestamp as timestamp, r.direction as direction "
            "ORDER BY r.timestamp DESC "
            "LIMIT 50"
        )
        incoming_result = tx.run(incoming_query, center_address=center_address)
        
        for record in incoming_result:
            from_addr = record["from_addr"]
            to_addr = record["to_addr"]
            tx_hash = record["tx_hash"]
            value = record["value"]
            timestamp = record["timestamp"]
            direction = record.get("direction", "incoming")
            
            nodes_seen.add(from_addr)
            nodes_seen.add(to_addr)
            
            transactions.append({
                "from": from_addr,
                "to": to_addr,
                "hash": tx_hash,
                "value": value,
                "timestamp": timestamp,
                "direction": direction
            })
        
        # If we have transactions, also get the next hop (where funds went from recipients)
        if transactions and hops > 1:
            recipient_addresses = [tx["to"] for tx in transactions[:20] if tx.get("direction") == "outgoing"]  # Limit to top 20 recipients
            sender_addresses = [tx["from"] for tx in transactions[:20] if tx.get("direction") == "incoming"]  # Limit to top 20 senders
            
            # Trace forward from recipients
            for recipient in recipient_addresses:
                next_hop_query = (
                    "MATCH (a:Address {address: $recipient})-[r:TRANSFERRED]->(b:Address) "
                    "RETURN a.address as from_addr, b.address as to_addr, r.hash as tx_hash, "
                    "r.value as value, r.timestamp as timestamp, r.direction as direction "
                    "ORDER BY r.timestamp DESC "
                    "LIMIT 5"
                )
                next_result = tx.run(next_hop_query, recipient=recipient)
                
                for record in next_result:
                    from_addr = record["from_addr"]
                    to_addr = record["to_addr"]
                    tx_hash = record["tx_hash"]
                    value = record["value"]
                    timestamp = record["timestamp"]
                    direction = record.get("direction", "outgoing")
                    
                    if from_addr not in nodes_seen or to_addr not in nodes_seen:
                        nodes_seen.add(from_addr)
                        nodes_seen.add(to_addr)
                        
                        transactions.append({
                            "from": from_addr,
                            "to": to_addr,
                            "hash": tx_hash,
                            "value": value,
                            "timestamp": timestamp,
                            "direction": direction
                        })
            
            # Trace backward from senders
            for sender in sender_addresses:
                prev_hop_query = (
                    "MATCH (a:Address)-[r:TRANSFERRED]->(b:Address {address: $sender}) "
                    "RETURN a.address as from_addr, b.address as to_addr, r.hash as tx_hash, "
                    "r.value as value, r.timestamp as timestamp, r.direction as direction "
                    "ORDER BY r.timestamp DESC "
                    "LIMIT 5"
                )
                prev_result = tx.run(prev_hop_query, sender=sender)
                
                for record in prev_result:
                    from_addr = record["from_addr"]
                    to_addr = record["to_addr"]
                    tx_hash = record["tx_hash"]
                    value = record["value"]
                    timestamp = record["timestamp"]
                    direction = record.get("direction", "incoming")
                    
                    if from_addr not in nodes_seen or to_addr not in nodes_seen:
                        nodes_seen.add(from_addr)
                        nodes_seen.add(to_addr)
                        
                        transactions.append({
                            "from": from_addr,
                            "to": to_addr,
                            "hash": tx_hash,
                            "value": value,
                            "timestamp": timestamp,
                            "direction": direction
                        })
        
        # Format for AI consumption
        if not transactions:
            return []
        
        # Create a human-readable summary
        graph_summary = {
            "center_address": center_address,
            "total_transactions": len(transactions),
            "unique_addresses": len(nodes_seen),
            "transactions": transactions[:100],  # Limit to 100 for AI processing
            "incoming_count": len([t for t in transactions if t.get("direction") == "incoming"]),
            "outgoing_count": len([t for t in transactions if t.get("direction") == "outgoing"])
        }
        
        return graph_summary

db = GraphDB()
