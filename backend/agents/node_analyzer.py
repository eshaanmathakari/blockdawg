"""
Node Analyzer Agent - Uses small LLM to analyze individual addresses/nodes
"""
from .base_agent import BaseAgent
from typing import Dict, List, Optional
import asyncio

class NodeAnalyzer(BaseAgent):
    """Analyzes individual addresses/nodes in the transaction graph"""
    
    def __init__(self):
        # Use lightweight model for node analysis
        super().__init__()
        # Override to use flash/mini models
        self._ensure_initialized()
    
    def analyze_node(self, address: str, transaction_history: List[Dict] = None, 
                    incoming_history: List[Dict] = None, outgoing_history: List[Dict] = None,
                    graph_context: Dict = None, is_suspected_scammer: bool = False) -> Dict:
        """
        Analyze a single address/node to determine:
        - Wallet type (EOA/contract)
        - Risk level
        - Known labels (victim, scammer, mixer, exchange, etc.)
        - Whether funds are moving and where
        - Timing patterns (rapid transfers, sweep patterns)
        
        Args:
            is_suspected_scammer: If True, focus analysis on outgoing transactions to trace fund flow
        """
        try:
            # If suspected scammer, use specialized analysis
            if is_suspected_scammer:
                return self.analyze_scammer_outflows(address, transaction_history, incoming_history, outgoing_history, graph_context)
            
            # Separate incoming and outgoing if not provided
            if incoming_history is None or outgoing_history is None:
                if transaction_history:
                    incoming_history = [tx for tx in transaction_history if tx.get("direction") == "incoming" or 
                                       (tx.get("to") == address and tx.get("from") != address)]
                    outgoing_history = [tx for tx in transaction_history if tx.get("direction") == "outgoing" or 
                                       (tx.get("from") == address and tx.get("to") != address)]
                else:
                    incoming_history = []
                    outgoing_history = []
            
            # Analyze timing patterns
            timing_analysis = self._analyze_timing_patterns(incoming_history, outgoing_history)
            
            # Format transaction history for prompt
            incoming_summary = self._format_tx_history(incoming_history[:10], "Incoming")
            outgoing_summary = self._format_tx_history(outgoing_history[:10], "Outgoing")
            
            prompt = f"""
            Analyze this blockchain address and determine its characteristics, with special attention to distinguishing between VICTIM wallets and SCAMMER wallets.
            
            Address: {address}
            
            INCOMING Transactions (funds received):
            {incoming_summary}
            
            OUTGOING Transactions (funds sent):
            {outgoing_summary}
            
            Timing Analysis:
            - Incoming count: {len(incoming_history)}
            - Outgoing count: {len(outgoing_history)}
            - Rapid transfers: {timing_analysis.get('rapid_transfers', 0)}
            - Time gaps: {timing_analysis.get('avg_time_gap', 'N/A')}
            - Fund sweep pattern: {timing_analysis.get('sweep_pattern', False)}
            
            CRITICAL: Distinguish between:
            - VICTIM WALLET: Receives funds from legitimate sources, then immediately sends to scammer addresses (funds are being stolen/swept)
            - SCAMMER WALLET: Receives funds from multiple victims, then sends to mixers/exchanges (actively stealing)
            
            Based on the transaction patterns, provide:
            1. Wallet Type: EOA (Externally Owned Account) or Contract
            2. Risk Level: Low, Medium, High, or Critical
            3. Likely Label: Victim Wallet, Scammer Wallet, Personal Wallet, Exchange, Mixer/Tumbler, Bot, or Unknown
            4. Fund Movement: Describe the flow - where do funds come from and where do they go?
            5. Pattern Indicators: List any suspicious patterns (rapid transfers, sweep, etc.)
            6. Confidence: 0.0 to 1.0
            
            Format your response as:
            Wallet Type: [type]
            Risk Level: [level]
            Label: [label]
            Fund Movement: [description]
            Pattern Indicators: [list]
            Confidence: [0.0-1.0]
            """
            
            response = self._generate_content(prompt)
            
            # Parse response
            result = self._parse_analysis_response(response, address)
            result["timing_analysis"] = timing_analysis
            result["incoming_count"] = len(incoming_history)
            result["outgoing_count"] = len(outgoing_history)
            
            return result
            
        except Exception as e:
            print(f"[NodeAnalyzer] Error analyzing node {address}: {e}")
            return {
                "address": address,
                "wallet_type": "Unknown",
                "risk_level": "Medium",
                "label": "Unknown",
                "fund_movement": "Analysis failed",
                "confidence": 0.0,
                "error": str(e)
            }
    
    def analyze_scammer_outflows(self, address: str, transaction_history: List[Dict] = None,
                                 incoming_history: List[Dict] = None, outgoing_history: List[Dict] = None,
                                 graph_context: Dict = None) -> Dict:
        """
        Deep analysis of scammer address focusing on outgoing transactions.
        Traces where funds are being sent (mixers, exchanges, other wallets).
        """
        try:
            # Separate incoming and outgoing if not provided
            if incoming_history is None or outgoing_history is None:
                if transaction_history:
                    incoming_history = [tx for tx in transaction_history if tx.get("direction") == "incoming" or 
                                       (tx.get("to") == address and tx.get("from") != address)]
                    outgoing_history = [tx for tx in transaction_history if tx.get("direction") == "outgoing" or 
                                       (tx.get("from") == address and tx.get("to") != address)]
                else:
                    incoming_history = []
                    outgoing_history = []
            
            # Focus on outgoing transactions - where are funds going?
            outgoing_summary = self._format_tx_history(outgoing_history[:30], "Outgoing")  # More outgoing txs for scammers
            
            # Analyze destination patterns
            destinations = {}
            total_outgoing_value = 0
            for tx in outgoing_history:
                to_addr = tx.get("to", "Unknown")
                value = self._parse_value(tx.get("value", "0"))
                if to_addr not in destinations:
                    destinations[to_addr] = {"count": 0, "total_value": 0}
                destinations[to_addr]["count"] += 1
                destinations[to_addr]["total_value"] += value
                total_outgoing_value += value
            
            # Sort destinations by value
            top_destinations = sorted(destinations.items(), key=lambda x: x[1]["total_value"], reverse=True)[:10]
            
            prompt = f"""
            CRITICAL ANALYSIS: This address has been identified as a SCAMMER WALLET.
            Focus on tracing where the stolen funds are being sent.
            
            Address: {address}
            
            OUTGOING Transactions (where funds are being sent - THIS IS THE KEY):
            {outgoing_summary}
            
            Top Destinations (by value):
            {chr(10).join([f"- {addr[:20]}...: {data['count']} txs, {data['total_value']:.4f} ETH" for addr, data in top_destinations])}
            
            Total Outgoing Value: {total_outgoing_value:.4f} ETH
            Number of Unique Destinations: {len(destinations)}
            
            Analyze:
            1. Wallet Type: EOA or Contract
            2. Risk Level: Critical (this is a scammer)
            3. Label: Scammer Wallet
            4. Fund Movement: DETAILED description of where funds are going:
               - List each destination address and amount
               - Identify if any are mixers, exchanges, or other scammer wallets
               - Note timing patterns (how quickly funds move)
            5. Pattern Indicators: 
               - Rapid fund movement
               - Multiple destinations
               - Mixer/exchange patterns
               - Layering techniques
            6. Confidence: 0.8-1.0 (high confidence for identified scammers)
            
            Format your response as:
            Wallet Type: [type]
            Risk Level: Critical
            Label: Scammer Wallet
            Fund Movement: [detailed description with REAL addresses only]
            Pattern Indicators: [list]
            Confidence: [0.8-1.0]
            """
            
            response = self._generate_content(prompt)
            
            # Parse response
            result = self._parse_analysis_response(response, address)
            result["timing_analysis"] = self._analyze_timing_patterns(incoming_history, outgoing_history)
            result["incoming_count"] = len(incoming_history)
            result["outgoing_count"] = len(outgoing_history)
            result["destination_count"] = len(destinations)
            result["top_destinations"] = [{"address": addr, "count": data["count"], "total_value": data["total_value"]} 
                                         for addr, data in top_destinations]
            result["total_outgoing_value"] = total_outgoing_value
            result["is_scammer"] = True
            
            return result
            
        except Exception as e:
            print(f"[NodeAnalyzer] Error analyzing scammer outflows for {address}: {e}")
            return {
                "address": address,
                "wallet_type": "Unknown",
                "risk_level": "Critical",
                "label": "Scammer Wallet",
                "fund_movement": "Analysis failed",
                "confidence": 0.5,
                "error": str(e),
                "is_scammer": True
            }
    
    def _analyze_timing_patterns(self, incoming: List[Dict], outgoing: List[Dict]) -> Dict:
        """Analyze timing patterns to detect victim vs scammer behavior"""
        rapid_transfers = 0
        time_gaps = []
        sweep_pattern = False
        
        if not incoming or not outgoing:
            return {
                "rapid_transfers": 0,
                "avg_time_gap": "N/A",
                "sweep_pattern": False
            }
        
        # Sort by timestamp
        incoming_sorted = sorted(incoming, key=lambda x: self._parse_timestamp(x.get("timestamp", "")) or 0)
        outgoing_sorted = sorted(outgoing, key=lambda x: self._parse_timestamp(x.get("timestamp", "")) or 0)
        
        # Check for rapid transfers (funds received then sent within 1 hour)
        for inc_tx in incoming_sorted:
            inc_time = self._parse_timestamp(inc_tx.get("timestamp", ""))
            if inc_time:
                for out_tx in outgoing_sorted:
                    out_time = self._parse_timestamp(out_tx.get("timestamp", ""))
                    if out_time and out_time > inc_time:
                        time_diff = out_time - inc_time
                        time_gaps.append(time_diff)
                        if time_diff < 3600:  # Within 1 hour
                            rapid_transfers += 1
                        break
        
        # Check for sweep pattern (sent amount matches received amount)
        total_received = sum(self._parse_value(tx.get("value", "0")) for tx in incoming)
        total_sent = sum(self._parse_value(tx.get("value", "0")) for tx in outgoing)
        
        if total_received > 0 and total_sent > 0:
            ratio = total_sent / total_received
            sweep_pattern = ratio > 0.9  # Sent 90%+ of received
        
        avg_gap = sum(time_gaps) / len(time_gaps) if time_gaps else None
        
        return {
            "rapid_transfers": rapid_transfers,
            "avg_time_gap": f"{avg_gap/3600:.2f} hours" if avg_gap else "N/A",
            "sweep_pattern": sweep_pattern,
            "total_received": total_received,
            "total_sent": total_sent
        }
    
    def _parse_timestamp(self, timestamp: str) -> Optional[int]:
        """Parse timestamp to integer"""
        try:
            if isinstance(timestamp, int):
                return timestamp
            if isinstance(timestamp, str):
                from datetime import datetime
                try:
                    dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    return int(dt.timestamp())
                except:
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
                if "ETH" in value_str.upper():
                    return float(value_str.replace("ETH", "").replace(" ", "").strip())
                return float(value_str)
            return 0.0
        except:
            return 0.0
    
    def analyze_nodes_parallel(self, nodes: List[str], graph_data: Dict) -> Dict[str, Dict]:
        """
        Analyze multiple nodes in parallel for efficiency.
        Returns dictionary mapping address -> analysis result
        """
        results = {}
        
        # Get transaction history for each node from graph (separate incoming/outgoing)
        node_incoming = {}
        node_outgoing = {}
        
        for edge in graph_data.get("edges", []):
            from_addr = edge.get("from")
            to_addr = edge.get("to")
            direction = edge.get("direction", "outgoing")
            
            # Outgoing transactions
            if from_addr not in node_outgoing:
                node_outgoing[from_addr] = []
            node_outgoing[from_addr].append(edge)
            
            # Incoming transactions
            if to_addr not in node_incoming:
                node_incoming[to_addr] = []
            node_incoming[to_addr].append(edge)
        
        # Identify scammer addresses from graph data
        scammer_addresses = set()
        if "scammer_addresses" in graph_data:
            scammer_addresses.update(graph_data["scammer_addresses"])
        key_addresses = graph_data.get("key_addresses", {})
        for addr, label in key_addresses.items():
            if "scammer" in label.lower():
                scammer_addresses.add(addr)
        
        # Analyze each node (in parallel would be ideal, but for now sequential)
        for node in nodes[:50]:  # Limit to 50 nodes for performance
            try:
                incoming = node_incoming.get(node, [])
                outgoing = node_outgoing.get(node, [])
                
                # Combine for backward compatibility
                all_txs = incoming + outgoing
                
                # Check if this is a suspected scammer
                is_suspected_scammer = node in scammer_addresses
                
                analysis = self.analyze_node(
                    node, 
                    transaction_history=all_txs,
                    incoming_history=incoming,
                    outgoing_history=outgoing,
                    graph_context=graph_data,
                    is_suspected_scammer=is_suspected_scammer
                )
                results[node] = analysis
            except Exception as e:
                print(f"[NodeAnalyzer] Error analyzing node {node}: {e}")
                results[node] = {
                    "address": node,
                    "wallet_type": "Unknown",
                    "risk_level": "Medium",
                    "label": "Unknown",
                    "fund_movement": "Analysis failed",
                    "confidence": 0.0
                }
        
        return results
    
    def _format_tx_history(self, transactions: List[Dict], label: str = "") -> str:
        """Format transaction history for prompt"""
        if not transactions:
            return f"No {label.lower()} transactions found" if label else "No transactions found"
        
        lines = []
        if label:
            lines.append(f"{label} Transactions:")
        for i, tx in enumerate(transactions[:20], 1):
            from_addr = tx.get("from", "Unknown")[:10] + "..."
            to_addr = tx.get("to", "Unknown")[:10] + "..."
            value = tx.get("value", "0")
            timestamp = tx.get("timestamp", "Unknown")
            direction = tx.get("direction", "")
            
            lines.append(f"{i}. {from_addr} -> {to_addr} | {value} | {timestamp} | {direction}")
        
        return "\n".join(lines)
    
    def _parse_analysis_response(self, response: str, address: str) -> Dict:
        """Parse LLM response into structured format"""
        result = {
            "address": address,
            "wallet_type": "Unknown",
            "risk_level": "Medium",
            "label": "Unknown",
            "fund_movement": "Unknown",
            "pattern_indicators": [],
            "confidence": 0.5
        }
        
        try:
            lines = response.split("\n")
            for line in lines:
                line = line.strip()
                if "Wallet Type:" in line:
                    result["wallet_type"] = line.split(":", 1)[1].strip()
                elif "Risk Level:" in line:
                    result["risk_level"] = line.split(":", 1)[1].strip()
                elif "Label:" in line:
                    label = line.split(":", 1)[1].strip()
                    # Prioritize "Victim Wallet" label if detected
                    if "victim" in label.lower() and "scammer" not in label.lower():
                        result["label"] = "Victim Wallet"
                    else:
                        result["label"] = label
                elif "Fund Movement:" in line:
                    result["fund_movement"] = line.split(":", 1)[1].strip()
                elif "Pattern Indicators:" in line:
                    indicators = line.split(":", 1)[1].strip()
                    result["pattern_indicators"] = [i.strip() for i in indicators.split(",") if i.strip()]
                elif "Confidence:" in line:
                    try:
                        conf_str = line.split(":", 1)[1].strip()
                        result["confidence"] = float(conf_str)
                    except:
                        pass
        except Exception as e:
            print(f"[NodeAnalyzer] Error parsing response: {e}")
        
        return result
    
    def process(self, *args, **kwargs):
        """Alias for analyze_node for base class compatibility"""
        if args and isinstance(args[0], str):
            # If first arg is a string, treat as address
            return self.analyze_node(args[0], args[1] if len(args) > 1 else [], args[2] if len(args) > 2 else None)
        return self.analyze_node("", [], {})

node_analyzer = NodeAnalyzer()

