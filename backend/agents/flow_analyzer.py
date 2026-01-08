"""
Flow Analyzer Agent - Uses small LLM to analyze transaction paths
"""
from .base_agent import BaseAgent
from typing import Dict, List

class FlowAnalyzer(BaseAgent):
    """Analyzes transaction flow paths for suspicious patterns"""
    
    def __init__(self):
        super().__init__()
        self._ensure_initialized()
    
    def analyze_path(self, path: List[Dict], center_address: str, is_from_scammer: bool = False) -> Dict:
        """
        Analyze a transaction path to identify suspicious patterns.
        If is_from_scammer is True, focuses on tracing funds forward to cash-out points.
        
        Args:
            path: List of transaction edges or addresses in the path
            center_address: The center address being investigated
            is_from_scammer: If True, this path starts from a scammer address
        """
        try:
            # Format path for analysis
            path_text = self._format_path(path)
            
            # Extract real addresses from path
            real_addresses = []
            for item in path:
                if isinstance(item, dict):
                    if item.get("from"):
                        real_addresses.append(item["from"])
                    if item.get("to"):
                        real_addresses.append(item["to"])
                elif isinstance(item, str):
                    real_addresses.append(item)
            
            focus_instruction = ""
            if is_from_scammer:
                focus_instruction = """
            CRITICAL: This path starts from a SCAMMER ADDRESS.
            Focus on tracing where the stolen funds are going:
            - Identify each destination address (use REAL addresses from path only)
            - Determine if funds are going to mixers, exchanges, or other wallets
            - Trace the complete path to the final cash-out point
            - DO NOT use placeholder addresses - only use addresses that exist in the path
            """
            
            prompt = f"""
            Analyze this transaction path for suspicious fund movement patterns:
            {focus_instruction}
            
            Center Address: {center_address}
            
            Transaction Path (REAL addresses only):
            {path_text}
            
            Real Addresses in Path: {', '.join([addr[:20] + '...' for addr in set(real_addresses)[:10]])}
            
            Identify:
            1. Pattern Type: Rapid Transfer, Mixer Usage, Exchange Deposit, Layering, Scammer-to-Cashout, Normal, or Unknown
            2. Risk Level: Low, Medium, High, or Critical
            3. Suspicious Indicators: List any red flags
            4. Likely Destination: Where are funds likely going? (use REAL addresses from path)
            5. Confidence: 0.0 to 1.0
            
            CRITICAL: Only mention addresses that exist in the path above. DO NOT create placeholder addresses.
            
            Format:
            Pattern Type: [type]
            Risk Level: [level]
            Suspicious Indicators: [list]
            Likely Destination: [description with REAL addresses only]
            Confidence: [0.0-1.0]
            """
            
            response = self._generate_content(prompt)
            result = self._parse_flow_response(response, path)
            result["is_from_scammer"] = is_from_scammer
            result["real_addresses"] = list(set(real_addresses))
            return result
            
        except Exception as e:
            print(f"[FlowAnalyzer] Error analyzing path: {e}")
            return {
                "pattern_type": "Unknown",
                "risk_level": "Medium",
                "suspicious_indicators": [],
                "likely_destination": "Analysis failed",
                "confidence": 0.0,
                "error": str(e),
                "is_from_scammer": is_from_scammer
            }
    
    def analyze_all_paths(self, graph_data: Dict, center_address: str) -> List[Dict]:
        """Analyze all paths in the graph, prioritizing paths from scammer addresses"""
        # Identify scammer addresses
        scammer_addresses = set()
        if "scammer_addresses" in graph_data:
            scammer_addresses.update(graph_data["scammer_addresses"])
        key_addresses = graph_data.get("key_addresses", {})
        for addr, label in key_addresses.items():
            if "scammer" in label.lower():
                scammer_addresses.add(addr)
        
        paths = graph_data.get("paths", [])
        if not paths:
            # Extract paths from edges, prioritizing scammer paths
            paths = self._extract_paths_from_edges(graph_data.get("edges", []), center_address, scammer_addresses)
        
        # Separate scammer paths from other paths
        scammer_paths = []
        other_paths = []
        
        for path in paths:
            # Check if path starts from a scammer address
            starts_from_scammer = False
            if path and isinstance(path, list) and len(path) > 0:
                first_item = path[0]
                if isinstance(first_item, dict):
                    first_addr = first_item.get("from")
                elif isinstance(first_item, str):
                    first_addr = first_item
                else:
                    first_addr = None
                
                if first_addr and first_addr in scammer_addresses:
                    starts_from_scammer = True
            
            if starts_from_scammer:
                scammer_paths.append(path)
            else:
                other_paths.append(path)
        
        # Analyze scammer paths first (priority)
        analyses = []
        for path in scammer_paths[:15]:  # Analyze up to 15 scammer paths
            try:
                analysis = self.analyze_path(path, center_address, is_from_scammer=True)
                analysis["path"] = path
                analysis["from_scammer"] = True
                analyses.append(analysis)
            except Exception as e:
                print(f"[FlowAnalyzer] Error analyzing scammer path: {e}")
        
        # Then analyze other paths
        for path in other_paths[:10]:  # Analyze up to 10 other paths
            try:
                analysis = self.analyze_path(path, center_address, is_from_scammer=False)
                analysis["path"] = path
                analysis["from_scammer"] = False
                analyses.append(analysis)
            except Exception as e:
                print(f"[FlowAnalyzer] Error analyzing path: {e}")
        
        return analyses
    
    def _format_path(self, path: List[Dict]) -> str:
        """Format transaction path for prompt"""
        if not path:
            return "Empty path"
        
        lines = []
        for i, step in enumerate(path, 1):
            if isinstance(step, dict):
                from_addr = step.get("from", "Unknown")[:10] + "..."
                to_addr = step.get("to", "Unknown")[:10] + "..."
                value = step.get("value", "0")
                timestamp = step.get("timestamp", "Unknown")
                lines.append(f"{i}. {from_addr} -> {to_addr} | {value} | {timestamp}")
            else:
                lines.append(f"{i}. {str(step)[:50]}")
        
        return "\n".join(lines)
    
    def _extract_paths_from_edges(self, edges: List[Dict], center_address: str, scammer_addresses: set = None) -> List[List[Dict]]:
        """Extract paths from edge list, prioritizing paths from scammer addresses"""
        if scammer_addresses is None:
            scammer_addresses = set()
        
        paths = []
        visited = set()
        
        def build_path(current: str, path: List[Dict], depth: int, max_depth: int = 5):
            if depth > max_depth or current in visited:
                if len(path) > 1:
                    paths.append(path.copy())
                return
            
            visited.add(current)
            for edge in edges:
                if edge.get("from") == current:
                    new_path = path + [edge]
                    build_path(edge.get("to"), new_path, depth + 1, max_depth)
        
        # First, build paths from scammer addresses (higher priority, deeper tracing)
        for scammer_addr in list(scammer_addresses)[:10]:  # Limit to top 10 scammers
            build_path(scammer_addr, [], 0, max_depth=7)  # Deeper tracing for scammers
        
        # Then build paths from center address
        if center_address not in scammer_addresses:
            build_path(center_address, [], 0, max_depth=5)
        
        return paths[:30]  # Return more paths since we're prioritizing scammer paths
    
    def _parse_flow_response(self, response: str, path: List[Dict]) -> Dict:
        """Parse flow analysis response"""
        result = {
            "pattern_type": "Unknown",
            "risk_level": "Medium",
            "suspicious_indicators": [],
            "likely_destination": "Unknown",
            "confidence": 0.5
        }
        
        try:
            lines = response.split("\n")
            for line in lines:
                line = line.strip()
                if "Pattern Type:" in line:
                    result["pattern_type"] = line.split(":", 1)[1].strip()
                elif "Risk Level:" in line:
                    result["risk_level"] = line.split(":", 1)[1].strip()
                elif "Suspicious Indicators:" in line:
                    indicators = line.split(":", 1)[1].strip()
                    result["suspicious_indicators"] = [i.strip() for i in indicators.split(",")]
                elif "Likely Destination:" in line:
                    result["likely_destination"] = line.split(":", 1)[1].strip()
                elif "Confidence:" in line:
                    try:
                        conf_str = line.split(":", 1)[1].strip()
                        result["confidence"] = float(conf_str)
                    except:
                        pass
        except Exception as e:
            print(f"[FlowAnalyzer] Error parsing response: {e}")
        
        return result
    
    def process(self, *args, **kwargs):
        """Alias for analyze_path for base class compatibility"""
        if args and isinstance(args[0], list):
            # If first arg is a list, treat as path
            return self.analyze_path(args[0], args[1] if len(args) > 1 else "")
        return self.analyze_path([], "")

flow_analyzer = FlowAnalyzer()

