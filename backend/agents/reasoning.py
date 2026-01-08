from .base_agent import BaseAgent
from typing import Dict, List
import os

class ReasoningAgent(BaseAgent):
    """
    Enhanced Reasoning Agent - Orchestrates multi-LLM analysis.
    Uses larger model (Gemini 2.5 Pro) to synthesize findings from node and flow analyzers.
    """
    
    def __init__(self):
        # Initialize base without calling super's _initialize_model
        self.model = None
        self.model_name = None
        self.provider = None
        self._initialized = False
        # Override model selection to prefer pro models
        self._prefer_pro_model()
        if not self._initialized:
            # Fallback to base initialization
            super().__init__()
    
    def _prefer_pro_model(self):
        """Prefer pro models for reasoning tasks"""
        try:
            import google.generativeai as genai
            api_key = os.getenv("GEMINI_API_KEY")
            if api_key:
                genai.configure(api_key=api_key)
                # Try pro models first
                for model_name in ['gemini-2.5-pro', 'gemini-3-pro', 'gemini-pro']:
                    try:
                        self.model = genai.GenerativeModel(model_name)
                        self.model_name = model_name
                        self.provider = 'gemini'
                        self._initialized = True
                        print(f"[ReasoningAgent] Using {model_name} for reasoning")
                        return
                    except:
                        continue
        except Exception as e:
            print(f"[ReasoningAgent] Error in _prefer_pro_model: {e}")
            pass
    
    def orchestrate_analysis(self, graph_data: Dict, node_analyses: Dict[str, Dict], flow_analyses: List[Dict]) -> Dict:
        """
        Orchestrate comprehensive analysis from multiple LLM outputs.
        First identifies scammer addresses, then guides analysis to focus on forward tracing.
        
        Args:
            graph_data: Full DAG graph structure
            node_analyses: Dictionary of node address -> analysis results
            flow_analyses: List of flow/path analysis results
            
        Returns:
            Comprehensive analysis with fund paths, risk assessment, recommendations
        """
        try:
            # Step 1: Identify scammer addresses from graph data and node analyses
            scammer_addresses = self.identify_scammer_addresses(graph_data, node_analyses)
            print(f"[ReasoningAgent] Identified {len(scammer_addresses)} scammer addresses: {scammer_addresses[:5]}")
            
            # Step 2: Extract real addresses from graph data (no placeholders)
            real_addresses = self._extract_real_addresses(graph_data)
            
            # Step 3: Format inputs with scammer focus
            graph_summary = self._format_graph_summary(graph_data, scammer_addresses)
            node_summary = self._format_node_analyses(node_analyses, scammer_addresses)
            flow_summary = self._format_flow_analyses(flow_analyses, scammer_addresses)
            
            # Step 4: Create prompt with explicit guidance about scammer addresses
            scammer_context = ""
            if scammer_addresses:
                scammer_list = ", ".join([addr[:20] + "..." for addr in scammer_addresses[:10]])
                scammer_context = f"""
                
            CRITICAL FOCUS: The following addresses have been identified as SCAMMER WALLETS:
            {scammer_list}
            
            Your analysis MUST focus on tracing funds FORWARD from these scammer addresses to identify:
            - Where the stolen funds are being sent
            - Cash-out points (mixers, exchanges)
            - Final destinations
            
            Use ONLY real addresses from the graph data provided below. DO NOT create placeholder addresses like "0xBadGuy" or similar.
            All addresses in your report MUST exist in the actual transaction graph.
            """
            
            prompt = f"""
            You are a senior blockchain forensic investigator. Synthesize the following multi-agent analysis to create a comprehensive investigation report.
            {scammer_context}
            
            Transaction Graph Overview:
            {graph_summary}
            
            Node-Level Analysis (from specialized analyzers):
            {node_summary}
            
            Flow Pattern Analysis (from path analyzers):
            {flow_summary}
            
            Based on this comprehensive analysis, provide:
            
            1. EXECUTIVE SUMMARY: Brief overview of the investigation findings, focusing on fund flow FROM scammer addresses
            
            2. FUND FLOW PATHS: Identify the most likely paths stolen funds took FROM SCAMMER ADDRESSES:
               - Primary path (most probable): Scammer → [intermediate addresses] → Cash-out
               - Secondary paths (alternative routes)
               - For each path, list REAL addresses in sequence with amounts (use addresses from graph data only)
               - DO NOT use placeholder addresses - only use addresses that exist in the transaction graph
            
            3. KEY ADDRESSES IDENTIFIED (use REAL addresses from graph):
               - Scammer wallets: {', '.join([addr[:20] + '...' for addr in scammer_addresses[:5]]) if scammer_addresses else 'None identified'}
               - Mixers/Tumblers (if identified in graph)
               - Exchange deposits (if identified in graph)
               - Contract interactions (if identified in graph)
               - High-risk addresses
            
            4. RISK ASSESSMENT:
               - Overall risk level
               - Risk factors identified
               - Likelihood of fund recovery
            
            5. RECOMMENDATIONS:
               - Immediate actions
               - Monitoring suggestions
               - Law enforcement considerations
               - Exchange reporting
            
            CRITICAL: All addresses mentioned in your report MUST be real addresses from the graph data provided above.
            DO NOT invent or use placeholder addresses. If an address is not in the graph, do not mention it.
            
            Format as structured sections with clear headings.
            """
            
            comprehensive_analysis = self._generate_content(prompt)
            
            return {
                "comprehensive_analysis": comprehensive_analysis,
                "graph_summary": graph_summary,
                "node_count": len(node_analyses),
                "flow_count": len(flow_analyses),
                "scammer_addresses": scammer_addresses,  # Include for report generation
                "real_addresses": real_addresses,  # Include for validation
                "high_risk_addresses": self._extract_high_risk_addresses(node_analyses),
                "suspicious_paths": self._extract_suspicious_paths(flow_analyses)
            }
            
        except Exception as e:
            print(f"[ReasoningAgent] Error in orchestrate_analysis: {e}")
            return {
                "comprehensive_analysis": f"Analysis failed: {str(e)}",
                "error": str(e)
            }
    
    def identify_scammer_addresses(self, graph_data: Dict, node_analyses: Dict[str, Dict]) -> List[str]:
        """
        Identify scammer addresses from graph data and node analyses.
        Returns list of addresses identified as scammers.
        """
        scammer_addresses = []
        
        # First, check if graph_data has scammer_addresses from graph builder
        if "scammer_addresses" in graph_data:
            scammer_addresses.extend(graph_data["scammer_addresses"])
        
        # Also check key_addresses for scammer labels
        key_addresses = graph_data.get("key_addresses", {})
        for addr, label in key_addresses.items():
            if "scammer" in label.lower() and addr not in scammer_addresses:
                scammer_addresses.append(addr)
        
        # Check node analyses for scammer labels
        for addr, analysis in node_analyses.items():
            label = analysis.get("label", "").lower()
            if "scammer" in label and addr not in scammer_addresses:
                scammer_addresses.append(addr)
        
        return scammer_addresses
    
    def _extract_real_addresses(self, graph_data: Dict) -> List[str]:
        """
        Extract all real addresses from graph data (nodes and edges).
        Returns list of actual addresses that exist in the graph.
        """
        real_addresses = set()
        
        # Extract from nodes
        nodes = graph_data.get("nodes", [])
        for node in nodes:
            if isinstance(node, str) and len(node) >= 20:  # Valid address format
                real_addresses.add(node)
        
        # Extract from edges
        edges = graph_data.get("edges", [])
        for edge in edges:
            from_addr = edge.get("from")
            to_addr = edge.get("to")
            if isinstance(from_addr, str) and len(from_addr) >= 20:
                real_addresses.add(from_addr)
            if isinstance(to_addr, str) and len(to_addr) >= 20:
                real_addresses.add(to_addr)
        
        return list(real_addresses)
    
    def trace_funds(self, graph_data):
        """Legacy method for backward compatibility"""
        try:
            prompt = f"""
            You are a blockchain forensic investigator. Analyze the following transaction graph data to trace the flow of stolen funds.
            Identify the most likely path the funds took to a cash-out point or a mixer.
            
            Graph Data:
            {graph_data}
            
            Provide a step-by-step reasoning of the path.
            """
            return self._generate_content(prompt)
        except Exception as e:
            error_msg = f"Error in trace_funds: {str(e)}"
            print(error_msg)
            return f"Unable to trace funds: {str(e)[:200]}"
    
    def _format_graph_summary(self, graph_data: Dict, scammer_addresses: List[str] = None) -> str:
        """Format graph data for reasoning prompt, highlighting scammer addresses"""
        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])
        key_addresses = graph_data.get("key_addresses", {})
        
        summary = f"""
        Graph Statistics:
        - Total Nodes: {len(nodes)}
        - Total Edges: {len(edges)}
        - Center Address: {graph_data.get('center_address', 'Unknown')}
        
        Key Addresses (REAL addresses from graph):
        """
        for addr, label in list(key_addresses.items())[:15]:
            is_scammer = scammer_addresses and addr in scammer_addresses
            marker = " [SCAMMER - TRACE FORWARD FROM HERE]" if is_scammer else ""
            summary += f"\n- {addr}: {label}{marker}"
        
        # Include sample edges showing fund flow
        if edges:
            summary += "\n\nSample Transaction Flow (REAL addresses only):"
            for edge in edges[:10]:
                from_addr = edge.get("from", "Unknown")
                to_addr = edge.get("to", "Unknown")
                value = edge.get("value", "0")
                summary += f"\n- {from_addr[:20]}... → {to_addr[:20]}... ({value})"
        
        return summary
    
    def _format_node_analyses(self, node_analyses: Dict[str, Dict], scammer_addresses: List[str] = None) -> str:
        """Format node analyses for reasoning prompt, highlighting scammer addresses"""
        if not node_analyses:
            return "No node analyses available"
        
        summary = "Node Analysis Results (REAL addresses only):\n"
        for addr, analysis in list(node_analyses.items())[:25]:  # Limit to 25
            is_scammer = scammer_addresses and addr in scammer_addresses
            focus_note = " [FOCUS: Trace funds FORWARD from this address]" if is_scammer else ""
            summary += f"""
        Address: {addr}
        - Type: {analysis.get('wallet_type', 'Unknown')}
        - Risk: {analysis.get('risk_level', 'Unknown')}
        - Label: {analysis.get('label', 'Unknown')}
        - Fund Movement: {analysis.get('fund_movement', 'Unknown')}{focus_note}
        """
        
        return summary
    
    def _format_flow_analyses(self, flow_analyses: List[Dict], scammer_addresses: List[str] = None) -> str:
        """Format flow analyses for reasoning prompt, prioritizing scammer paths"""
        if not flow_analyses:
            return "No flow analyses available"
        
        # Prioritize paths from scammer addresses
        scammer_paths = []
        other_paths = []
        
        for analysis in flow_analyses:
            path = analysis.get("path", [])
            starts_from_scammer = False
            if path and isinstance(path, list) and len(path) > 0:
                first_node = path[0] if isinstance(path[0], str) else (path[0].get("from") if isinstance(path[0], dict) else None)
                if first_node and scammer_addresses and first_node in scammer_addresses:
                    starts_from_scammer = True
            
            if starts_from_scammer:
                scammer_paths.append(analysis)
            else:
                other_paths.append(analysis)
        
        # Format scammer paths first
        summary = "Flow Pattern Analysis (REAL addresses only):\n"
        if scammer_paths:
            summary += "\n[PRIORITY] Paths from SCAMMER addresses:\n"
            for i, analysis in enumerate(scammer_paths[:10], 1):
                summary += f"""
        Scammer Path {i}:
        - Pattern: {analysis.get('pattern_type', 'Unknown')}
        - Risk: {analysis.get('risk_level', 'Unknown')}
        - Indicators: {', '.join(analysis.get('suspicious_indicators', []))}
        - Destination: {analysis.get('likely_destination', 'Unknown')}
        """
        
        if other_paths:
            summary += "\nOther paths:\n"
            for i, analysis in enumerate(other_paths[:5], 1):
                summary += f"""
        Path {i}:
        - Pattern: {analysis.get('pattern_type', 'Unknown')}
        - Risk: {analysis.get('risk_level', 'Unknown')}
        - Destination: {analysis.get('likely_destination', 'Unknown')}
        """
        
        return summary
    
    def _extract_high_risk_addresses(self, node_analyses: Dict[str, Dict]) -> List[str]:
        """Extract addresses with high or critical risk"""
        high_risk = []
        for addr, analysis in node_analyses.items():
            risk = analysis.get("risk_level", "").lower()
            if risk in ["high", "critical"]:
                high_risk.append(addr)
        return high_risk
    
    def _extract_suspicious_paths(self, flow_analyses: List[Dict]) -> List[Dict]:
        """Extract paths flagged as suspicious"""
        suspicious = []
        for analysis in flow_analyses:
            risk = analysis.get("risk_level", "").lower()
            pattern = analysis.get("pattern_type", "").lower()
            if risk in ["high", "critical"] or "mixer" in pattern or "suspicious" in pattern:
                suspicious.append(analysis)
        return suspicious
    
    def process(self, *args, **kwargs):
        """Alias for trace_funds for base class compatibility"""
        return self.trace_funds(*args, **kwargs)

# Lazy initialization - will initialize when first used
reasoning_agent = ReasoningAgent()
