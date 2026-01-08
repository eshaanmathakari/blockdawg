"""
Report Generator Service
Generates structured investigation reports from analysis results
"""
from typing import Dict, List, Any
from datetime import datetime
import json

class ReportGenerator:
    """Generates structured investigation reports"""
    
    def generate_report(self, 
                       address: str,
                       graph_data: Dict,
                       comprehensive_analysis: Dict,
                       node_analyses: Dict[str, Dict],
                       flow_analyses: List[Dict]) -> Dict:
        """
        Generate comprehensive investigation report.
        
        Returns structured JSON with all sections.
        """
        # Extract real addresses from graph for validation
        real_addresses = self._extract_real_addresses_from_graph(graph_data)
        
        # Generate report sections
        fund_paths = self._extract_fund_paths(comprehensive_analysis, graph_data, real_addresses)
        key_addresses = self._format_key_addresses(node_analyses, graph_data, real_addresses)
        
        # Validate and clean comprehensive analysis text
        validated_analysis_text = self._validate_addresses_in_text(
            comprehensive_analysis.get("comprehensive_analysis", ""),
            real_addresses
        )
        
        report = {
            "metadata": {
                "investigation_date": datetime.now().isoformat(),
                "target_address": address,
                "report_version": "2.0"
            },
            "executive_summary": self._extract_executive_summary(comprehensive_analysis),
            "fund_flow_paths": fund_paths,
            "key_addresses": key_addresses,
            "risk_assessment": self._generate_risk_assessment(comprehensive_analysis, node_analyses, flow_analyses),
            "recommendations": self._extract_recommendations(comprehensive_analysis),
            "detailed_analysis": validated_analysis_text,
            "graph_statistics": self._generate_graph_statistics(graph_data, comprehensive_analysis)
        }
        
        return report
    
    def _generate_graph_statistics(self, graph_data: Dict, comprehensive_analysis: Dict) -> Dict:
        """Generate graph statistics using actual graph data counts"""
        # Get actual counts from graph_data
        node_count = graph_data.get("node_count", 0)
        edge_count = graph_data.get("edge_count", 0)
        
        # If counts are 0 but nodes/edges exist, count them
        if node_count == 0:
            nodes = graph_data.get("nodes", [])
            node_count = len(nodes) if nodes else 0
        
        if edge_count == 0:
            edges = graph_data.get("edges", [])
            edge_count = len(edges) if edges else 0
        
        return {
            "total_nodes": node_count,
            "total_edges": edge_count,
            "high_risk_addresses": len(comprehensive_analysis.get("high_risk_addresses", [])),
            "suspicious_paths_count": len(comprehensive_analysis.get("suspicious_paths", [])),
            "scammer_addresses_count": len(graph_data.get("scammer_addresses", []))
        }
    
    def _extract_real_addresses_from_graph(self, graph_data: Dict) -> set:
        """Extract all real addresses from graph data"""
        real_addresses = set()
        
        # From nodes
        nodes = graph_data.get("nodes", [])
        for node in nodes:
            if isinstance(node, str) and len(node) >= 20:  # Valid address format
                real_addresses.add(node.lower())
        
        # From edges
        edges = graph_data.get("edges", [])
        for edge in edges:
            from_addr = edge.get("from")
            to_addr = edge.get("to")
            if isinstance(from_addr, str) and len(from_addr) >= 20:
                real_addresses.add(from_addr.lower())
            if isinstance(to_addr, str) and len(to_addr) >= 20:
                real_addresses.add(to_addr.lower())
        
        return real_addresses
    
    def _validate_addresses_in_text(self, text: str, real_addresses: set) -> str:
        """Replace placeholder addresses in text with 'Unknown Address' or actual addresses"""
        if not text:
            return text
        
        # Common placeholder patterns to detect
        placeholder_patterns = [
            r'0xBadGuy[^a-fA-F0-9]',
            r'0x[A-Fa-f0-9]{0,10}BadGuy',
            r'0x[A-Fa-f0-9]{0,10}Mixer',
            r'0x[A-Fa-f0-9]{0,10}Scammer',
        ]
        
        import re
        validated_text = text
        
        # Replace placeholder patterns
        for pattern in placeholder_patterns:
            validated_text = re.sub(pattern, 'Unknown Address', validated_text, flags=re.IGNORECASE)
        
        return validated_text
    
    def generate_human_readable(self, report: Dict) -> str:
        """Generate human-readable markdown report"""
        lines = []
        lines.append("# Blockchain Forensic Investigation Report")
        lines.append("")
        lines.append(f"**Date:** {report['metadata']['investigation_date']}")
        lines.append(f"**Target Address:** `{report['metadata']['target_address']}`")
        lines.append("")
        
        # Executive Summary
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(report.get("executive_summary", "No summary available"))
        lines.append("")
        
        # Fund Flow Paths
        lines.append("## Fund Flow Paths")
        lines.append("")
        paths = report.get("fund_flow_paths", [])
        if paths:
            for i, path in enumerate(paths, 1):
                lines.append(f"### Path {i}: {path.get('description', 'Unknown')}")
                lines.append("")
                for step in path.get("steps", []):
                    lines.append(f"- {step}")
                lines.append("")
        else:
            lines.append("No clear fund flow paths identified.")
        lines.append("")
        
        # Key Addresses
        lines.append("## Key Addresses Identified")
        lines.append("")
        key_addrs = report.get("key_addresses", [])
        for addr_info in key_addrs:
            lines.append(f"- **{addr_info.get('address', 'Unknown')}**: {addr_info.get('label', 'Unknown')} (Risk: {addr_info.get('risk', 'Unknown')})")
        lines.append("")
        
        # Risk Assessment
        lines.append("## Risk Assessment")
        lines.append("")
        risk = report.get("risk_assessment", {})
        lines.append(f"**Overall Risk Level:** {risk.get('overall_risk', 'Unknown')}")
        lines.append("")
        lines.append("**Risk Factors:**")
        for factor in risk.get("risk_factors", []):
            lines.append(f"- {factor}")
        lines.append("")
        lines.append(f"**Recovery Likelihood:** {risk.get('recovery_likelihood', 'Unknown')}")
        lines.append("")
        
        # Recommendations
        lines.append("## Recommendations")
        lines.append("")
        recommendations = report.get("recommendations", [])
        for i, rec in enumerate(recommendations, 1):
            lines.append(f"{i}. {rec}")
        lines.append("")
        
        # Detailed Analysis
        lines.append("## Detailed Analysis")
        lines.append("")
        lines.append(report.get("detailed_analysis", "No detailed analysis available"))
        
        return "\n".join(lines)
    
    def _extract_executive_summary(self, analysis: Dict) -> str:
        """Extract executive summary from comprehensive analysis"""
        text = analysis.get("comprehensive_analysis", "")
        if "EXECUTIVE SUMMARY" in text:
            # Extract section
            start = text.find("EXECUTIVE SUMMARY")
            end = text.find("FUND FLOW PATHS", start)
            if end == -1:
                end = text.find("2.", start)
            if end > start:
                return text[start:end].replace("EXECUTIVE SUMMARY", "").strip()
        return "Investigation completed. See detailed analysis below."
    
    def _extract_fund_paths(self, analysis: Dict, graph_data: Dict, real_addresses: set) -> List[Dict]:
        """Extract fund flow paths from graph edges (not LLM text)"""
        paths = []
        
        # Priority 1: Extract from flow_analyses (which contain real paths)
        flow_analyses = analysis.get("suspicious_paths", [])
        for path_data in flow_analyses[:10]:  # Top 10
            path_edges = path_data.get("path", [])
            if path_edges:
                steps = []
                for edge in path_edges:
                    if isinstance(edge, dict):
                        from_addr = edge.get("from", "")
                        to_addr = edge.get("to", "")
                        value = edge.get("value", "0")
                        # Validate addresses are real
                        if from_addr.lower() in real_addresses and to_addr.lower() in real_addresses:
                            steps.append(f"{from_addr} -> {to_addr} ({value})")
                
                if steps:
                    paths.append({
                        "description": f"{path_data.get('pattern_type', 'Transaction')} pattern",
                        "risk": path_data.get("risk_level", "Unknown"),
                        "steps": steps,
                        "from_scammer": path_data.get("from_scammer", False)
                    })
        
        # Priority 2: Extract from graph_data paths (scammer paths first)
        graph_paths = graph_data.get("paths", [])
        scammer_addresses = set(graph_data.get("scammer_addresses", []))
        
        scammer_paths = []
        other_paths = []
        
        for path in graph_paths:
            if isinstance(path, dict):
                # Path is a dict with nodes/edges
                path_nodes = path.get("nodes", [])
                path_edges = path.get("edges", [])
                
                if path_nodes and path_nodes[0] in scammer_addresses:
                    scammer_paths.append(path)
                else:
                    other_paths.append(path)
            elif isinstance(path, list):
                # Path is a list of edges
                if path and isinstance(path[0], dict):
                    first_from = path[0].get("from")
                    if first_from in scammer_addresses:
                        scammer_paths.append(path)
                    else:
                        other_paths.append(path)
        
        # Process scammer paths first
        for i, path in enumerate(scammer_paths[:5], 1):
            steps = self._extract_steps_from_path(path, real_addresses)
            if steps:
                paths.append({
                    "description": f"Scammer Path {i}",
                    "risk": "Critical",
                    "steps": steps,
                    "from_scammer": True
                })
        
        # Process other paths
        for i, path in enumerate(other_paths[:3], 1):
            steps = self._extract_steps_from_path(path, real_addresses)
            if steps:
                paths.append({
                    "description": f"Path {i}",
                    "risk": "Medium",
                    "steps": steps,
                    "from_scammer": False
                })
        
        # Priority 3: Build paths from edges (scammer -> destinations)
        if not paths:
            edges = graph_data.get("edges", [])
            scammer_edges = [e for e in edges if e.get("from") in scammer_addresses]
            
            for edge in scammer_edges[:5]:
                from_addr = edge.get("from", "")
                to_addr = edge.get("to", "")
                value = edge.get("value", "0")
                
                if from_addr.lower() in real_addresses and to_addr.lower() in real_addresses:
                    paths.append({
                        "description": "Scammer to Destination",
                        "risk": "Critical",
                        "steps": [f"{from_addr} -> {to_addr} ({value})"],
                        "from_scammer": True
                    })
        
        return paths
    
    def _extract_steps_from_path(self, path: Any, real_addresses: set) -> List[str]:
        """Extract steps from a path structure"""
        steps = []
        
        if isinstance(path, dict):
            # Path has nodes and edges
            path_edges = path.get("edges", [])
            for edge in path_edges:
                if isinstance(edge, dict):
                    from_addr = edge.get("from", "")
                    to_addr = edge.get("to", "")
                    value = edge.get("value", "0")
                    if from_addr.lower() in real_addresses and to_addr.lower() in real_addresses:
                        steps.append(f"{from_addr} -> {to_addr} ({value})")
        elif isinstance(path, list):
            # Path is a list of edges
            for edge in path:
                if isinstance(edge, dict):
                    from_addr = edge.get("from", "")
                    to_addr = edge.get("to", "")
                    value = edge.get("value", "0")
                    if from_addr.lower() in real_addresses and to_addr.lower() in real_addresses:
                        steps.append(f"{from_addr} -> {to_addr} ({value})")
        
        return steps
    
    def _format_key_addresses(self, node_analyses: Dict[str, Dict], graph_data: Dict, real_addresses: set) -> List[Dict]:
        """Format key addresses with labels and risk, validating addresses are real"""
        key_addresses = []
        
        # From node analyses (validate addresses)
        for addr, analysis in list(node_analyses.items())[:20]:
            if addr.lower() in real_addresses:
                key_addresses.append({
                    "address": addr,
                    "label": analysis.get("label", "Unknown"),
                    "risk": analysis.get("risk_level", "Medium"),
                    "wallet_type": analysis.get("wallet_type", "Unknown"),
                    "fund_movement": analysis.get("fund_movement", "Unknown")
                })
        
        # From graph key addresses (validate addresses)
        for addr, label in graph_data.get("key_addresses", {}).items():
            if addr.lower() in real_addresses and not any(ka["address"].lower() == addr.lower() for ka in key_addresses):
                key_addresses.append({
                    "address": addr,
                    "label": label,
                    "risk": "High",
                    "wallet_type": "Unknown"
                })
        
        return key_addresses
    
    def _generate_risk_assessment(self, analysis: Dict, node_analyses: Dict, flow_analyses: List[Dict]) -> Dict:
        """Generate comprehensive risk assessment"""
        # Count risk levels
        risk_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        
        for node_analysis in node_analyses.values():
            risk = node_analysis.get("risk_level", "Medium")
            if risk in risk_counts:
                risk_counts[risk] += 1
        
        for flow_analysis in flow_analyses:
            risk = flow_analysis.get("risk_level", "Medium")
            if risk in risk_counts:
                risk_counts[risk] += 1
        
        # Determine overall risk
        if risk_counts["Critical"] > 0:
            overall_risk = "Critical"
        elif risk_counts["High"] > 2:
            overall_risk = "High"
        elif risk_counts["High"] > 0:
            overall_risk = "Medium-High"
        else:
            overall_risk = "Medium"
        
        # Extract risk factors
        risk_factors = []
        if risk_counts["Critical"] > 0:
            risk_factors.append("Critical risk addresses identified")
        if risk_counts["High"] > 0:
            risk_factors.append(f"{risk_counts['High']} high-risk addresses detected")
        
        suspicious_paths = analysis.get("suspicious_paths", [])
        if suspicious_paths:
            risk_factors.append(f"{len(suspicious_paths)} suspicious transaction paths identified")
        
        # Recovery likelihood
        if overall_risk == "Critical":
            recovery_likelihood = "Very Low - Funds likely in mixer or cashed out"
        elif overall_risk == "High":
            recovery_likelihood = "Low - Requires immediate action"
        elif overall_risk == "Medium-High":
            recovery_likelihood = "Moderate - Some recovery potential"
        else:
            recovery_likelihood = "Moderate to High - Funds may still be traceable"
        
        return {
            "overall_risk": overall_risk,
            "risk_breakdown": risk_counts,
            "risk_factors": risk_factors,
            "recovery_likelihood": recovery_likelihood
        }
    
    def _extract_recommendations(self, analysis: Dict) -> List[str]:
        """Extract recommendations from analysis"""
        recommendations = []
        text = analysis.get("comprehensive_analysis", "")
        
        if "RECOMMENDATIONS" in text:
            # Extract recommendations section
            start = text.find("RECOMMENDATIONS")
            if start != -1:
                rec_text = text[start:].replace("RECOMMENDATIONS", "").strip()
                # Simple extraction - split by numbered items
                lines = rec_text.split("\n")
                for line in lines:
                    line = line.strip()
                    if line and (line[0].isdigit() or line.startswith("-") or line.startswith("*")):
                        rec = line.lstrip("0123456789.-* ").strip()
                        if rec:
                            recommendations.append(rec)
        
        # Default recommendations if none extracted
        if not recommendations:
            recommendations = [
                "Continue monitoring identified high-risk addresses",
                "Report findings to relevant exchanges if funds detected",
                "Consider law enforcement involvement for critical cases",
                "Document all findings for potential legal proceedings"
            ]
        
        return recommendations[:10]  # Limit to 10

report_generator = ReportGenerator()

