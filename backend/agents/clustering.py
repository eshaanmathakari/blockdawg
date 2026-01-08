from .base_agent import BaseAgent

class ClusteringAgent(BaseAgent):
    """Agent for clustering and labeling blockchain addresses"""
    
    def analyze_address(self, address, tx_history):
        try:
            prompt = f"""
            Analyze this blockchain address and its transaction history to identify its likely role (e.g., Exchange, Personal Wallet, Mixer, Bot, Scammer Wallet).
            
            Address: {address}
            Transactions: {tx_history}
            
            Return just the label and a confidence score (0-1).
            Format: "Label (confidence: 0.X)"
            """
            return self._generate_content(prompt)
        except Exception as e:
            error_msg = f"Error in analyze_address: {str(e)}"
            print(error_msg)
            # Return a fallback message instead of crashing
            return f"Unknown (Analysis failed: {str(e)[:100]})"
    
    def process(self, *args, **kwargs):
        """Alias for analyze_address for base class compatibility"""
        return self.analyze_address(*args, **kwargs)

# Lazy initialization - will initialize when first used
clustering_agent = ClusteringAgent()
