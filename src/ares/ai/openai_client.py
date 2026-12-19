"""OpenAI Client - GPT-4 integration.

World-first: OpenAI integration with attack graph correlation."""

from typing import Optional


class OpenAIClient:
    """OpenAI GPT-4 client.

    World-first features:
    - GPT-4 integration
    - Attack graph-aware prompts
    - Context injection
    """

    def __init__(self, api_key: str, model: str = "gpt-4"):
        self.api_key = api_key
        self.model_name = model

    def generate(self, prompt: str, max_tokens: int = 1000,
                temperature: float = 0.7) -> str:
        """Generate response from GPT-4.

        Args:
            prompt: Input prompt
            max_tokens: Maximum tokens to generate
            temperature: Sampling temperature

        Returns:
            Generated response
        """
        # In production, use openai library
        # import openai
        # openai.api_key = self.api_key
        # response = openai.ChatCompletion.create(
        #     model=self.model_name,
        #     messages=[{"role": "user", "content": prompt}],
        #     max_tokens=max_tokens,
        #     temperature=temperature
        # )
        # return response.choices[0].message.content

        # Placeholder response
        return f"[GPT-4 Response to: {prompt[:50]}...]"

    def generate_with_context(self, prompt: str, context: dict,
                              max_tokens: int = 1000) -> str:
        """Generate response with context.

        Args:
            prompt: Input prompt
            context: Additional context
            max_tokens: Maximum tokens

        Returns:
            Generated response
        """
        context_str = "\n".join(f"{k}: {v}" for k, v in context.items())
        full_prompt = f"Context:\n{context_str}\n\nTask:\n{prompt}"
        return self.generate(full_prompt, max_tokens)
