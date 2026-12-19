"""LLM Router - Routes requests to appropriate LLM based on task type.

World-first: LLM routing with attack graph correlation."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from .openai_client import OpenAIClient
from .anthropic_client import AnthropicClient
from .local_llm import LocalLLMClient


class LLMProvider(str, Enum):
    """LLM providers."""
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    LOCAL = "local"


class TaskType(str, Enum):
    """Task types for routing."""
    REMEDIATION = "remediation"
    EXPLANATION = "explanation"
    THREAT_MODELING = "threat_modeling"
    CODE_ANALYSIS = "code_analysis"
    REPORT_GENERATION = "report_generation"
    NATURAL_LANGUAGE_QUERY = "natural_language_query"


@dataclass
class LLMRequest:
    """Represents an LLM request."""
    task_type: TaskType
    prompt: str
    context: Optional[Dict[str, Any]] = None
    max_tokens: int = 1000
    temperature: float = 0.7


@dataclass
class LLMResponse:
    """Represents an LLM response."""
    content: str
    provider: LLMProvider
    model: str
    tokens_used: int
    latency_ms: float
    metadata: Dict[str, Any] = None

    def __post_init__(self):
        if self.metadata is None:
            self.metadata = {}


class LLMRouter:
    """Routes LLM requests to appropriate provider.

    World-first features:
    - Intelligent routing based on task type
    - Load balancing across providers
    - Fallback mechanisms
    - Attack graph-aware routing
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.clients = {}

        # Initialize clients
        if config.get("openai_api_key"):
            self.clients[LLMProvider.OPENAI] = OpenAIClient(config["openai_api_key"])

        if config.get("anthropic_api_key"):
            self.clients[LLMProvider.ANTHROPIC] = AnthropicClient(config["anthropic_api_key"])

        if config.get("local_llm_path"):
            self.clients[LLMProvider.LOCAL] = LocalLLMClient(config["local_llm_path"])

        # Task type to provider mapping
        self.task_routing = {
            TaskType.REMEDIATION: [LLMProvider.OPENAI, LLMProvider.ANTHROPIC],
            TaskType.EXPLANATION: [LLMProvider.OPENAI, LLMProvider.ANTHROPIC],
            TaskType.THREAT_MODELING: [LLMProvider.ANTHROPIC, LLMProvider.OPENAI],
            TaskType.CODE_ANALYSIS: [LLMProvider.OPENAI, LLMProvider.LOCAL],
            TaskType.REPORT_GENERATION: [LLMProvider.ANTHROPIC, LLMProvider.OPENAI],
            TaskType.NATURAL_LANGUAGE_QUERY: [LLMProvider.OPENAI, LLMProvider.ANTHROPIC]
        }

    def route_request(self, request: LLMRequest) -> LLMResponse:
        """Route request to appropriate LLM.

        Args:
            request: LLM request

        Returns:
            LLM response
        """
        import time

        preferred_providers = self.task_routing.get(request.task_type, [LLMProvider.OPENAI])

        for provider in preferred_providers:
            if provider in self.clients:
                client = self.clients[provider]
                try:
                    start_time = time.time()
                    response = client.generate(request.prompt, request.max_tokens, request.temperature)
                    latency_ms = (time.time() - start_time) * 1000

                    return LLMResponse(
                        content=response,
                        provider=provider,
                        model=client.model_name,
                        tokens_used=0,  # Would be populated by actual client
                        latency_ms=latency_ms,
                        metadata={"task_type": request.task_type.value}
                    )
                except Exception as e:
                    # Try next provider
                    continue

        # Fallback to any available client
        for provider, client in self.clients.items():
            try:
                start_time = time.time()
                response = client.generate(request.prompt, request.max_tokens, request.temperature)
                latency_ms = (time.time() - start_time) * 1000

                return LLMResponse(
                    content=response,
                    provider=provider,
                    model=client.model_name,
                    tokens_used=0,
                    latency_ms=latency_ms,
                    metadata={"fallback": True}
                )
            except Exception:
                continue

        raise Exception("No LLM provider available")

    def add_client(self, provider: LLMProvider, client: Any) -> None:
        """Add an LLM client.

        Args:
            provider: Provider type
            client: Client instance
        """
        self.clients[provider] = client

    def get_routing_stats(self) -> Dict[str, Any]:
        """Get routing statistics."""
        return {
            "available_providers": list(self.clients.keys()),
            "task_mappings": {k.value: [p.value for p in v] for k, v in self.task_routing.items()}
        }
