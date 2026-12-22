"""Base agent class with support for multiple LLM providers"""
import os
from abc import ABC, abstractmethod
from typing import Optional

class BaseAgent(ABC):
    """Base class for AI agents with multi-provider support"""
    
    def __init__(self):
        self.model = None
        self.model_name = None
        self.provider = None
        self._initialized = False
    
    def _ensure_initialized(self, *, require_model: bool = False):
        """Lazy initialization - only initialize SDK clients when a call is actually made."""
        if require_model and not self._initialized:
            self._initialize_model()
            self._initialized = True
    
    def _initialize_model(self):
        """Initialize the model with fallback support"""
        # Try Gemini first if API key is available
        gemini_key = os.getenv("GEMINI_API_KEY")
        openai_key = os.getenv("OPENAI_API_KEY")
        
        if gemini_key:
            if self._try_gemini():
                return
        
        # Fallback to OpenAI if available
        if openai_key:
            if self._try_openai():
                return
        
        # If neither works, raise an error
        raise RuntimeError(
            "No LLM provider available. Please set either GEMINI_API_KEY or OPENAI_API_KEY"
        )
    
    def _try_gemini(self) -> bool:
        """Try to initialize Gemini model"""
        try:
            import google.generativeai as genai
            
            api_key = os.getenv("GEMINI_API_KEY")
            genai.configure(api_key=api_key)
            
            configured_model = os.getenv("BLOCKDAWG_GEMINI_MODEL")
            if configured_model:
                model_names = [configured_model]
            else:
                model_names = [
                    'gemini-2.5-flash',
                    'gemini-2.5-pro',
                ]
            
            for model_name in model_names:
                try:
                    self.model = genai.GenerativeModel(model_name)
                    self.model_name = model_name
                    self.provider = 'gemini'
                    print(f"Initialized Gemini model: {model_name}")
                    return True
                except Exception as e:
                    print(f"Failed to initialize {model_name}: {e}")
                    continue
            
            return False
        except ImportError:
            print("google-generativeai not installed")
            return False
        except Exception as e:
            print(f"Error initializing Gemini: {e}")
            return False
    
    def _try_openai(self) -> bool:
        """Try to initialize OpenAI model"""
        try:
            from openai import OpenAI
            
            api_key = os.getenv("OPENAI_API_KEY")
            self.model = OpenAI(api_key=api_key)
            self.model_name = os.getenv("BLOCKDAWG_OPENAI_MODEL", "gpt-4o-mini")
            self.provider = 'openai'
            print(f"Initialized OpenAI model: {self.model_name}")
            return True
        except ImportError:
            print("openai package not installed")
            return False
        except Exception as e:
            print(f"Error initializing OpenAI: {e}")
            return False
    
    def _generate_content(self, prompt: str) -> str:
        """Generate content using the configured provider"""
        self._ensure_initialized(require_model=True)
        
        if self.provider == 'gemini':
            response = self.model.generate_content(prompt)
            return response.text
        elif self.provider == 'openai':
            response = self.model.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": "You are a helpful AI assistant specialized in blockchain forensics."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.7
            )
            return response.choices[0].message.content
        else:
            raise RuntimeError(f"Unknown provider: {self.provider}")
    
    @abstractmethod
    def process(self, *args, **kwargs):
        """Process method to be implemented by subclasses"""
        pass

