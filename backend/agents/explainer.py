from .base_agent import BaseAgent

class ExplainerAgent(BaseAgent):
    """Agent for generating human-readable investigation reports"""
    
    def generate_report(self, investigation_findings):
        try:
            prompt = f"""
            Generate a clear, human-readable report based on the following forensic investigation findings.
            Explain the scam pattern and the flow of funds in simple terms.
            
            Findings:
            {investigation_findings}
            
            Provide a comprehensive report that includes:
            1. Summary of the investigation
            2. Identified patterns (if any)
            3. Flow of funds
            4. Risk assessment
            5. Recommendations
            """
            return self._generate_content(prompt)
        except Exception as e:
            error_msg = f"Error in generate_report: {str(e)}"
            print(error_msg)
            # Return a fallback message instead of crashing
            return f"Report generation failed: {str(e)[:200]}"
    
    def process(self, *args, **kwargs):
        """Alias for generate_report for base class compatibility"""
        return self.generate_report(*args, **kwargs)

# Lazy initialization - will initialize when first used
explainer_agent = ExplainerAgent()
