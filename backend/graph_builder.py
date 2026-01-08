"""
DAG Graph Builder for Blockchain Forensics
Builds directed acyclic graphs from transaction data with backtracing capabilities.
"""
from typing import List, Dict, Set, Optional, Tuple
from graph_db import db
import requests
import os

class DAGBuilder:
    """Builds and manages transaction DAG graphs"""
    
    def __init__(self):
        self.api_key = os.getenv("ALCHEMY_API_KEY")
        self.max_nodes = 500  # Performance limit
        self.max_hops = 5  # Maximum depth for backtracing
    
    def build_graph_from_selected(self, center_address: str, selected_hashes: List[str]) -> Dict:
        """
        Build DAG graph from selected transactions with bidirectional tracing.
        Traces both forward (where funds went) and backward (where funds came from).
        
        Args:
            center_address: The address to investigate
            selected_hashes: List of transaction hashes to include
            
        Returns:
            Dictionary with graph structure: nodes, edges, paths
        """
        print(f"[DAGBuilder] Building bidirectional graph for {center_address} with {len(selected_hashes)} selected transactions")
        
        # Get initial transactions from graph DB
        nodes: Set[str] = {center_address}
        edges: List[Dict] = []
        paths: List[List[str]] = []
        
        # Fetch selected transactions from DB (both incoming and outgoing)
        selected_txs = self._get_selected_transactions(center_address, selected_hashes)
        
        # Also get incoming transactions to center address
        incoming_txs = db.get_incoming_transactions(center_address, limit=50)
        selected_txs.extend(incoming_txs)
        
        # Build initial graph from selected transactions
        for tx in selected_txs:
            from_addr = tx.get("from")
            to_addr = tx.get("to")
            
            if from_addr and to_addr:
                nodes.add(from_addr)
                nodes.add(to_addr)
                edges.append({
                    "from": from_addr,
                    "to": to_addr,
                    "hash": tx.get("hash"),
                    "value": tx.get("value"),
                    "timestamp": tx.get("timestamp"),
                    "direction": tx.get("direction", "outgoing"),
                    "is_selected": True
                })
        
        # Trace forward: Follow funds forward from recipient addresses
        print(f"[DAGBuilder] Starting forward trace from {len(nodes)} initial nodes...")
        recipient_addresses = list(set([tx.get("to") for tx in selected_txs if tx.get("to") != center_address and tx.get("direction") != "incoming"]))
        
        # Also include center address if it has outgoing transactions
        if center_address not in recipient_addresses:
            recipient_addresses.insert(0, center_address)
        
        for recipient in recipient_addresses[:30]:  # Increased limit for better expansion
            if len(nodes) >= self.max_nodes:
                print(f"[DAGBuilder] Reached node limit ({self.max_nodes}), stopping forward expansion")
                break
            
            # Follow funds forward (where did the money go?)
            forward_path = self._trace_forward(recipient, depth=0, max_depth=self.max_hops, visited=set())
            
            for edge in forward_path["edges"]:
                edge_key = f"{edge['from']}-{edge['to']}"
                existing_keys = {f"{e['from']}-{e['to']}" for e in edges}
                
                if edge_key not in existing_keys:
                    nodes.add(edge["from"])
                    nodes.add(edge["to"])
                    edges.append(edge)
            
            if forward_path["path"]:
                paths.append(forward_path["path"])
        
        # Trace backward: Follow funds backward from sender addresses
        print(f"[DAGBuilder] Starting backward trace...")
        sender_addresses = list(set([tx.get("from") for tx in selected_txs if tx.get("from") != center_address and tx.get("direction") == "incoming"]))
        
        # Also trace backward from center address to find victims
        if center_address not in sender_addresses and any(tx.get("direction") == "incoming" for tx in selected_txs):
            sender_addresses.insert(0, center_address)
        
        for sender in sender_addresses[:30]:  # Increased limit for better expansion
            if len(nodes) >= self.max_nodes:
                print(f"[DAGBuilder] Reached node limit ({self.max_nodes}), stopping backward expansion")
                break
            
            # Follow funds backward (where did the money come from?)
            backward_path = self._trace_backward(sender, depth=0, max_depth=self.max_hops, visited=set())
            
            for edge in backward_path["edges"]:
                edge_key = f"{edge['from']}-{edge['to']}"
                existing_keys = {f"{e['from']}-{e['to']}" for e in edges}
                
                if edge_key not in existing_keys:
                    nodes.add(edge["from"])
                    nodes.add(edge["to"])
                    edges.append(edge)
            
            if backward_path["path"]:
                paths.append(backward_path["path"])
        
        # Identify key addresses (mixers, exchanges, high-value recipients, victims, scammers)
        key_addresses = self._identify_key_addresses(nodes, edges)
        scammer_addresses = self._identify_scammer_addresses(nodes, edges, key_addresses)
        
        # Aggressively trace forward from identified scammer addresses
        if scammer_addresses:
            print(f"[DAGBuilder] Found {len(scammer_addresses)} scammer addresses, tracing forward...")
            scammer_trace_result = self._trace_from_scammer_addresses(scammer_addresses, nodes, edges)
            
            # Add new nodes and edges from scammer tracing
            for edge in scammer_trace_result["edges"]:
                edge_key = f"{edge['from']}-{edge['to']}"
                existing_keys = {f"{e['from']}-{e['to']}" for e in edges}
                
                if edge_key not in existing_keys:
                    nodes.add(edge["from"])
                    nodes.add(edge["to"])
                    edges.append(edge)
            
            if scammer_trace_result["paths"]:
                paths.extend(scammer_trace_result["paths"])
        
        return {
            "center_address": center_address,
            "nodes": list(nodes),
            "edges": edges,
            "paths": paths,
            "key_addresses": key_addresses,
            "scammer_addresses": scammer_addresses,  # Store separately for easy access
            "node_count": len(nodes),
            "edge_count": len(edges)
        }
    
    def _get_selected_transactions(self, center_address: str, selected_hashes: List[str]) -> List[Dict]:
        """Get selected transactions from graph DB (both incoming and outgoing, and any transaction with matching hash)"""
        # Query Neo4j for selected transactions
        try:
            transactions = []
            with db.driver.session() as session:
                # Get all transactions with matching hashes (regardless of center_address connection)
                # This ensures we get all transactions even if they're not directly connected to center_address
                all_tx_query = (
                    "MATCH (a:Address)-[r:TRANSFERRED]->(b:Address) "
                    "WHERE r.hash IN $hashes "
                    "RETURN a.address as from_addr, b.address as to_addr, r.hash as tx_hash, "
                    "r.value as value, r.timestamp as timestamp, r.direction as direction"
                )
                all_result = session.run(all_tx_query, hashes=selected_hashes)
                
                for record in all_result:
                    from_addr = record["from_addr"]
                    to_addr = record["to_addr"]
                    # Determine direction based on center_address
                    if from_addr == center_address:
                        direction = "outgoing"
                    elif to_addr == center_address:
                        direction = "incoming"
                    else:
                        # Transaction not directly involving center_address (part of expanded graph)
                        direction = record.get("direction", "outgoing")
                    
                    transactions.append({
                        "from": from_addr,
                        "to": to_addr,
                        "hash": record["tx_hash"],
                        "value": record["value"],
                        "timestamp": record["timestamp"],
                        "direction": direction
                    })
                
                print(f"[DAGBuilder] Retrieved {len(transactions)} transactions from DB for {len(selected_hashes)} selected hashes")
            
            return transactions
        except Exception as e:
            print(f"[DAGBuilder] Error getting selected transactions: {e}")
            import traceback
            traceback.print_exc()
            return []
    
    def _trace_forward(self, address: str, depth: int, max_depth: int, visited: Set[str]) -> Dict:
        """
        Trace funds forward from an address (where did the money go?).
        This is the forward tracing mechanism.
        """
        if depth >= max_depth:
            return {"edges": [], "path": []}
        
        # Use a local visited set per path to allow multiple paths through same node
        if address in visited and depth > 0:
            return {"edges": [], "path": []}
        
        local_visited = visited.copy()
        local_visited.add(address)
        edges = []
        path = [address]
        
        try:
            # Get outgoing transactions from this address
            with db.driver.session() as session:
                query = (
                    "MATCH (a:Address {address: $address})-[r:TRANSFERRED]->(b:Address) "
                    "RETURN b.address as to_addr, r.hash as tx_hash, r.value as value, "
                    "r.timestamp as timestamp, r.direction as direction "
                    "ORDER BY r.timestamp DESC "
                    "LIMIT 20"  # Increased limit for better graph expansion
                )
                result = session.run(query, address=address)
                
                for record in result:
                    to_addr = record["to_addr"]
                    if to_addr not in local_visited:
                        edges.append({
                            "from": address,
                            "to": to_addr,
                            "hash": record["tx_hash"],
                            "value": record["value"],
                            "timestamp": record["timestamp"],
                            "direction": record.get("direction", "outgoing"),
                            "is_selected": False,
                            "depth": depth + 1
                        })
                        
                        # Recursively trace forward (only if we haven't seen this node before in this path)
                        if depth + 1 < max_depth and to_addr not in local_visited:
                            sub_trace = self._trace_forward(to_addr, depth + 1, max_depth, local_visited)
                            edges.extend(sub_trace["edges"])
                            if sub_trace["path"]:
                                path.extend(sub_trace["path"])
                
                return {"edges": edges, "path": path}
        except Exception as e:
            print(f"[DAGBuilder] Error tracing forward from {address}: {e}")
            return {"edges": [], "path": []}
    
    def _trace_backward(self, address: str, depth: int, max_depth: int, visited: Set[str]) -> Dict:
        """
        Trace funds backward from an address (where did the money come from?).
        This helps identify victim wallets and fund sources.
        """
        if depth >= max_depth:
            return {"edges": [], "path": []}
        
        # Use a local visited set per path to allow multiple paths through same node
        if address in visited and depth > 0:
            return {"edges": [], "path": []}
        
        local_visited = visited.copy()
        local_visited.add(address)
        edges = []
        path = [address]
        
        try:
            # Get incoming transactions to this address
            with db.driver.session() as session:
                query = (
                    "MATCH (a:Address)-[r:TRANSFERRED]->(b:Address {address: $address}) "
                    "RETURN a.address as from_addr, r.hash as tx_hash, r.value as value, "
                    "r.timestamp as timestamp, r.direction as direction "
                    "ORDER BY r.timestamp DESC "
                    "LIMIT 20"  # Increased limit for better graph expansion
                )
                result = session.run(query, address=address)
                
                for record in result:
                    from_addr = record["from_addr"]
                    if from_addr not in local_visited:
                        edges.append({
                            "from": from_addr,
                            "to": address,
                            "hash": record["tx_hash"],
                            "value": record["value"],
                            "timestamp": record["timestamp"],
                            "direction": record.get("direction", "incoming"),
                            "is_selected": False,
                            "depth": depth + 1
                        })
                        
                        # Recursively trace backward (only if we haven't seen this node before in this path)
                        if depth + 1 < max_depth and from_addr not in local_visited:
                            sub_trace = self._trace_backward(from_addr, depth + 1, max_depth, local_visited)
                            edges.extend(sub_trace["edges"])
                            if sub_trace["path"]:
                                path.extend(sub_trace["path"])
                
                return {"edges": edges, "path": path}
        except Exception as e:
            print(f"[DAGBuilder] Error tracing backward from {address}: {e}")
            return {"edges": [], "path": []}
    
    def _trace_from_scammer_addresses(self, scammer_addresses: List[str], existing_nodes: Set[str], existing_edges: List[Dict]) -> Dict:
        """
        Aggressively trace forward from identified scammer addresses to find cash-out points.
        Uses higher depth (7 hops) to trace funds to mixers, exchanges, or other destinations.
        
        Args:
            scammer_addresses: List of addresses identified as scammers
            existing_nodes: Set of nodes already in graph
            existing_edges: List of edges already in graph
            
        Returns:
            Dict with new edges and paths found from scammer tracing
        """
        all_edges = []
        all_paths = []
        max_scammer_depth = 7  # Higher depth for scammer tracing
        
        print(f"[DAGBuilder] Tracing forward from {len(scammer_addresses)} scammer addresses (max depth: {max_scammer_depth})...")
        
        for scammer_addr in scammer_addresses[:20]:  # Limit to top 20 scammers
            if len(existing_nodes) >= self.max_nodes:
                print(f"[DAGBuilder] Reached node limit, stopping scammer tracing")
                break
            
            # Trace forward with higher depth from scammer
            forward_trace = self._trace_forward(scammer_addr, depth=0, max_depth=max_scammer_depth, visited=set())
            
            # Filter out edges that already exist
            existing_edge_keys = {f"{e['from']}-{e['to']}" for e in existing_edges}
            new_edges = [e for e in forward_trace["edges"] 
                        if f"{e['from']}-{e['to']}" not in existing_edge_keys]
            
            all_edges.extend(new_edges)
            
            # Mark edges as from scammer for later analysis
            for edge in new_edges:
                edge["from_scammer"] = True
                edge["scammer_source"] = scammer_addr
            
            if forward_trace["path"]:
                all_paths.append({
                    "type": "scammer_to_cashout",
                    "start": scammer_addr,
                    "path": forward_trace["path"],
                    "edges": new_edges
                })
        
        print(f"[DAGBuilder] Scammer tracing found {len(all_edges)} new edges and {len(all_paths)} paths")
        
        return {
            "edges": all_edges,
            "paths": all_paths
        }
    
    def _identify_victim_patterns(self, address: str, edges: List[Dict]) -> Dict:
        """
        Analyze transaction patterns to identify if an address is a victim wallet.
        Victim patterns:
        - Receives funds from multiple sources
        - Immediately sends funds to known scammer addresses
        - Short time gap between receipt and transfer
        - Funds are swept (all balance moved)
        """
        # Get incoming and outgoing transactions for this address
        incoming = [e for e in edges if e.get("to") == address]
        outgoing = [e for e in edges if e.get("from") == address]
        
        if not incoming or not outgoing:
            return {"is_victim": False, "confidence": 0.0, "indicators": []}
        
        indicators = []
        confidence = 0.0
        
        # Check 1: Receives from multiple sources
        unique_senders = len(set(e.get("from") for e in incoming))
        if unique_senders > 1:
            indicators.append(f"Receives from {unique_senders} different sources")
            confidence += 0.2
        
        # Check 2: Rapid transfer pattern (funds received then immediately sent)
        # Sort by timestamp
        incoming_sorted = sorted(incoming, key=lambda x: self._parse_timestamp(x.get("timestamp", "")))
        outgoing_sorted = sorted(outgoing, key=lambda x: self._parse_timestamp(x.get("timestamp", "")))
        
        rapid_transfers = 0
        for inc_tx in incoming_sorted:
            inc_time = self._parse_timestamp(inc_tx.get("timestamp", ""))
            if inc_time:
                # Check if there's an outgoing transaction within 1 hour
                for out_tx in outgoing_sorted:
                    out_time = self._parse_timestamp(out_tx.get("timestamp", ""))
                    if out_time and out_time > inc_time:
                        time_diff = out_time - inc_time
                        if time_diff < 3600:  # Within 1 hour
                            rapid_transfers += 1
                            break
        
        if rapid_transfers > 0:
            indicators.append(f"{rapid_transfers} rapid transfer(s) (funds moved within 1 hour of receipt)")
            confidence += 0.3
        
        # Check 3: Sends to addresses that receive from multiple victims (scammer pattern)
        recipient_addresses = [e.get("to") for e in outgoing]
        scammer_indicators = 0
        for recipient in recipient_addresses:
            # Count how many different addresses send to this recipient
            senders_to_recipient = len(set(e.get("from") for e in edges if e.get("to") == recipient))
            if senders_to_recipient > 2:
                scammer_indicators += 1
                indicators.append(f"Sends to address that receives from {senders_to_recipient} sources (potential scammer)")
                confidence += 0.3
                break
        
        # Check 4: Value matching (received amount matches sent amount - sweep pattern)
        total_received = sum(self._parse_value(e.get("value", "0")) for e in incoming)
        total_sent = sum(self._parse_value(e.get("value", "0")) for e in outgoing)
        
        if total_received > 0 and total_sent > 0:
            ratio = total_sent / total_received
            if ratio > 0.9:  # Sent 90%+ of what was received
                indicators.append(f"Fund sweep pattern: sent {ratio*100:.1f}% of received funds")
                confidence += 0.2
        
        is_victim = confidence >= 0.5
        
        return {
            "is_victim": is_victim,
            "confidence": min(confidence, 1.0),
            "indicators": indicators,
            "incoming_count": len(incoming),
            "outgoing_count": len(outgoing)
        }
    
    def _parse_timestamp(self, timestamp: str) -> Optional[int]:
        """Parse timestamp string to integer (Unix timestamp)"""
        try:
            if isinstance(timestamp, int):
                return timestamp
            if isinstance(timestamp, str):
                # Try ISO format first
                from datetime import datetime
                try:
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    return int(dt.timestamp())
                except:
                    # Try Unix timestamp string
                    return int(float(timestamp))
            return None
        except:
            return None
    
    def _parse_value(self, value_str: str) -> float:
        """Parse value string to float"""
        try:
            if isinstance(value_str, (int, float)):
                return float(value_str)
            if isinstance(value_str, str):
                # Handle "X ETH" format
                if "ETH" in value_str.upper():
                    return float(value_str.replace("ETH", "").replace(" ", "").strip())
                return float(value_str)
            return 0.0
        except:
            return 0.0
    
    def _identify_key_addresses(self, nodes: Set[str], edges: List[Dict]) -> Dict[str, str]:
        """
        Identify key addresses in the graph:
        - Victim wallets (funds stolen from)
        - Scammer wallets (actively stealing)
        - High-value recipients (potential cash-out points)
        - Addresses with many connections (potential mixers/exchanges)
        - Contract addresses
        
        Returns dict mapping address -> label
        """
        key_addresses = {}
        victim_addresses = set()
        scammer_addresses = set()
        
        # First, identify victim wallets
        for node in nodes:
            victim_analysis = self._identify_victim_patterns(node, edges)
            if victim_analysis["is_victim"]:
                confidence = victim_analysis["confidence"]
                key_addresses[node] = f"Victim Wallet (confidence: {confidence:.1%})"
                victim_addresses.add(node)
        
        # Count connections per address and track senders
        connection_count = {}
        total_received = {}
        total_sent = {}
        unique_senders = {}  # Track unique senders per address
        sender_addresses = {}  # Track which addresses send to each recipient
        
        for edge in edges:
            from_addr = edge["from"]
            to_addr = edge["to"]
            
            connection_count[to_addr] = connection_count.get(to_addr, 0) + 1
            
            # Track unique senders
            if to_addr not in unique_senders:
                unique_senders[to_addr] = set()
                sender_addresses[to_addr] = []
            unique_senders[to_addr].add(from_addr)
            sender_addresses[to_addr].append(from_addr)
            
            # Parse value (handle "X ETH" format)
            value = self._parse_value(edge.get("value", "0"))
            total_received[to_addr] = total_received.get(to_addr, 0) + value
            total_sent[from_addr] = total_sent.get(from_addr, 0) + value
        
        # Identify scammer wallets with enhanced pattern detection
        for node in nodes:
            if node in key_addresses:
                continue  # Already identified as victim
            
            incoming_count = len([e for e in edges if e.get("to") == node])
            outgoing_count = len([e for e in edges if e.get("from") == node])
            unique_sender_count = len(unique_senders.get(node, set()))
            
            # Pattern 1: Receives from multiple unique sources (3+), consolidation behavior
            # This indicates funds from multiple victims being consolidated
            if unique_sender_count >= 3 and outgoing_count <= incoming_count // 2:
                # Check if senders include victims
                senders_are_victims = sum(1 for sender in unique_senders.get(node, set()) if sender in victim_addresses)
                if senders_are_victims > 0 or unique_sender_count >= 5:
                    key_addresses[node] = f"Scammer Wallet ({unique_sender_count} unique senders, {outgoing_count} outgoing)"
                    scammer_addresses.add(node)
                    continue
            
            # Pattern 2: High value consolidation (receives significant amounts from multiple sources)
            if unique_sender_count >= 2 and total_received.get(node, 0) > 1.0:  # More than 1 ETH
                if outgoing_count < incoming_count:  # Consolidation pattern
                    key_addresses[node] = f"Potential Scammer Wallet (consolidating {total_received.get(node, 0):.4f} ETH from {unique_sender_count} sources)"
                    scammer_addresses.add(node)
                    continue
            
            # Pattern 3: Receives from victims and sends to fewer addresses (classic scammer pattern)
            if node in sender_addresses:
                victim_sender_count = sum(1 for sender in sender_addresses[node] if sender in victim_addresses)
                if victim_sender_count >= 2 and outgoing_count <= victim_sender_count:
                    key_addresses[node] = f"Scammer Wallet (receives from {victim_sender_count} victims, sends to {outgoing_count} addresses)"
                    scammer_addresses.add(node)
                    continue
        
        # Identify high-value recipients (potential cash-out points)
        sorted_by_value = sorted(total_received.items(), key=lambda x: x[1], reverse=True)
        for addr, value in sorted_by_value[:10]:  # Top 10
            if value > 0.1 and addr not in key_addresses:  # Threshold
                key_addresses[addr] = f"High-value recipient ({value:.4f} ETH)"
        
        # Identify addresses with many connections (potential mixers)
        sorted_by_connections = sorted(connection_count.items(), key=lambda x: x[1], reverse=True)
        for addr, count in sorted_by_connections[:10]:  # Top 10
            if count >= 3 and addr not in key_addresses:
                key_addresses[addr] = f"High connectivity ({count} connections) - Potential Mixer/Exchange"
        
        # Store scammer addresses in the return dict for metadata (using special key)
        # This will be extracted separately in build_graph_from_selected
        return key_addresses
    
    def _identify_scammer_addresses(self, nodes: Set[str], edges: List[Dict], key_addresses: Dict[str, str]) -> List[str]:
        """
        Extract scammer addresses from key_addresses based on labels.
        Returns list of addresses identified as scammers.
        """
        scammer_addresses = []
        for addr, label in key_addresses.items():
            label_lower = label.lower()
            if "scammer" in label_lower and "potential" not in label_lower:
                scammer_addresses.append(addr)
            elif "scammer" in label_lower:
                # Potential scammers are also included but with lower priority
                scammer_addresses.append(addr)
        return scammer_addresses
    
    def build_flow_graph(self, graph_data: Dict, node_analyses: Dict[str, Dict] = None) -> Dict:
        """
        Build flow graph structure: Victim → Scammer → Cash-out.
        Categorizes addresses and identifies fund flow paths.
        """
        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])
        center_address = graph_data.get("center_address", "")
        
        # Categorize addresses
        address_categories = self._categorize_addresses(nodes, edges, node_analyses)
        
        # Identify flow paths
        flow_paths = self._identify_flow_paths(nodes, edges, address_categories, center_address)
        
        # Build structured flow graph
        flow_graph = {
            "center_address": center_address,
            "nodes": nodes,
            "edges": edges,
            "address_categories": address_categories,
            "flow_paths": flow_paths,
            "victim_addresses": [addr for addr, cat in address_categories.items() if cat.get("role") == "victim"],
            "scammer_addresses": [addr for addr, cat in address_categories.items() if cat.get("role") == "scammer"],
            "cashout_addresses": [addr for addr, cat in address_categories.items() if cat.get("role") == "cashout"]
        }
        
        return flow_graph
    
    def _categorize_addresses(self, nodes: List[str], edges: List[Dict], node_analyses: Dict[str, Dict] = None) -> Dict[str, Dict]:
        """
        Categorize addresses into roles:
        - Source/Victim addresses
        - Intermediate/Scammer addresses
        - Destination/Cash-out addresses
        """
        categories = {}
        
        for node in nodes:
            # Get incoming and outgoing edges
            incoming = [e for e in edges if e.get("to") == node]
            outgoing = [e for e in edges if e.get("from") == node]
            
            # Check node analysis if available
            node_analysis = node_analyses.get(node, {}) if node_analyses else {}
            label = node_analysis.get("label", "Unknown")
            
            # Determine role based on patterns
            role = "unknown"
            confidence = 0.5
            
            # Victim pattern: receives funds, sends to scammer
            if "victim" in label.lower():
                role = "victim"
                confidence = node_analysis.get("confidence", 0.7)
            # Scammer pattern: receives from multiple sources, sends to mixers
            elif "scammer" in label.lower() or (len(incoming) >= 3 and len(outgoing) <= len(incoming) // 2):
                role = "scammer"
                confidence = node_analysis.get("confidence", 0.7) if node_analysis else 0.6
            # Cash-out pattern: high-value recipient, mixer, or exchange
            elif "mixer" in label.lower() or "exchange" in label.lower() or "cash" in label.lower():
                role = "cashout"
                confidence = node_analysis.get("confidence", 0.7) if node_analysis else 0.6
            # High connectivity suggests mixer/exchange
            elif len(incoming) >= 5:
                role = "cashout"
                confidence = 0.5
            
            categories[node] = {
                "role": role,
                "confidence": confidence,
                "label": label,
                "incoming_count": len(incoming),
                "outgoing_count": len(outgoing),
                "risk_level": node_analysis.get("risk_level", "Medium") if node_analysis else "Medium"
            }
        
        return categories
    
    def _identify_flow_paths(self, nodes: List[str], edges: List[Dict], 
                            address_categories: Dict[str, Dict], center_address: str) -> List[Dict]:
        """
        Identify flow paths: Victim → Scammer → Cash-out
        """
        flow_paths = []
        
        # Find victim addresses
        victim_addresses = [addr for addr, cat in address_categories.items() if cat.get("role") == "victim"]
        
        # For each victim, trace path to cash-out
        for victim in victim_addresses[:10]:  # Limit to 10 victims
            path = self._trace_path_from_victim(victim, edges, address_categories, center_address)
            if path:
                flow_paths.append(path)
        
        # Also trace from center address if it's a scammer
        center_category = address_categories.get(center_address, {})
        if center_category.get("role") == "scammer":
            path = self._trace_path_from_scammer(center_address, edges, address_categories)
            if path:
                flow_paths.append(path)
        
        return flow_paths
    
    def _trace_path_from_victim(self, victim_addr: str, edges: List[Dict], 
                               address_categories: Dict[str, Dict], center_address: str) -> Dict:
        """Trace path from victim wallet to cash-out"""
        path_nodes = [victim_addr]
        path_edges = []
        current = victim_addr
        
        # Follow outgoing edges to find scammer
        max_steps = 5
        for step in range(max_steps):
            outgoing = [e for e in edges if e.get("from") == current]
            if not outgoing:
                break
            
            # Find next hop (prefer scammer, then cash-out)
            next_addr = None
            for edge in outgoing:
                to_addr = edge.get("to")
                cat = address_categories.get(to_addr, {})
                role = cat.get("role", "unknown")
                
                if role == "scammer" or to_addr == center_address:
                    next_addr = to_addr
                    path_edges.append(edge)
                    break
                elif role == "cashout" and not next_addr:
                    next_addr = to_addr
                    path_edges.append(edge)
            
            if not next_addr:
                # Take first outgoing edge
                next_addr = outgoing[0].get("to")
                path_edges.append(outgoing[0])
            
            if next_addr in path_nodes:
                break  # Cycle detected
            
            path_nodes.append(next_addr)
            current = next_addr
            
            # Stop if we reached cash-out
            cat = address_categories.get(next_addr, {})
            if cat.get("role") == "cashout":
                break
        
        if len(path_nodes) > 1:
            return {
                "type": "victim_to_cashout",
                "nodes": path_nodes,
                "edges": path_edges,
                "start": victim_addr,
                "end": path_nodes[-1]
            }
        
        return None
    
    def _trace_path_from_scammer(self, scammer_addr: str, edges: List[Dict], 
                                 address_categories: Dict[str, Dict]) -> Dict:
        """Trace path from scammer wallet to cash-out"""
        path_nodes = [scammer_addr]
        path_edges = []
        current = scammer_addr
        
        # Follow outgoing edges to find cash-out
        max_steps = 3
        for step in range(max_steps):
            outgoing = [e for e in edges if e.get("from") == current]
            if not outgoing:
                break
            
            # Find cash-out address
            next_addr = None
            for edge in outgoing:
                to_addr = edge.get("to")
                cat = address_categories.get(to_addr, {})
                if cat.get("role") == "cashout":
                    next_addr = to_addr
                    path_edges.append(edge)
                    break
            
            if not next_addr:
                # Take highest value outgoing edge
                outgoing.sort(key=lambda e: self._parse_value(e.get("value", "0")), reverse=True)
                next_addr = outgoing[0].get("to")
                path_edges.append(outgoing[0])
            
            if next_addr in path_nodes:
                break  # Cycle detected
            
            path_nodes.append(next_addr)
            current = next_addr
            
            # Stop if we reached cash-out
            cat = address_categories.get(next_addr, {})
            if cat.get("role") == "cashout":
                break
        
        if len(path_nodes) > 1:
            return {
                "type": "scammer_to_cashout",
                "nodes": path_nodes,
                "edges": path_edges,
                "start": scammer_addr,
                "end": path_nodes[-1]
            }
        
        return None
    
    def store_enhanced_graph(self, graph: Dict, center_address: str):
        """
        Store enhanced graph in Neo4j with labels and metadata.
        """
        try:
            with db.driver.session() as session:
                # Add labels to key addresses
                for addr, label in graph.get("key_addresses", {}).items():
                    query = (
                        "MATCH (a:Address {address: $address}) "
                        "SET a.label = $label, a.is_key = true"
                    )
                    session.run(query, address=addr, label=label)
                
                print(f"[DAGBuilder] Enhanced graph stored with {len(graph.get('key_addresses', {}))} key addresses labeled")
        except Exception as e:
            print(f"[DAGBuilder] Error storing enhanced graph: {e}")

dag_builder = DAGBuilder()

