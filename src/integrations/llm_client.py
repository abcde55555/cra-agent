"""LLM client — abstraction layer for LLM providers.

Supports multiple LLM providers:
- OpenAI (GPT-4, GPT-3.5)
- Anthropic (Claude)

Provides unified interface for:
- Text generation
- JSON structured output
- Chat completions
"""

from __future__ import annotations

import json
import ssl
from typing import Any, Literal
from uuid import uuid4

import httpx

from src.utils.logger import get_logger

logger = get_logger(__name__)

# Some OpenAI-compatible gateways route and cache per conversation, and reject
# requests that arrive without a session identifier. OpenCode Go is one: it
# answers 400 MissingSessionID until the header is present, which otherwise
# looks like a broken model or a bad API key.
SESSION_HEADER = "x-opencode-session"
GATEWAYS_REQUIRING_SESSION = ("opencode.ai",)


def _sdk_retryable_errors() -> tuple[type[BaseException], ...]:
    """Collect the provider SDKs' transient-failure types.

    Both SDKs ship with their langchain integration, and are imported
    defensively so a deployment with only one provider still loads.
    """
    found: list[type[BaseException]] = []
    for module_name in ("openai", "anthropic"):
        try:
            module = __import__(module_name)
        except ImportError:
            continue
        for name in ("APIConnectionError", "APITimeoutError", "InternalServerError", "RateLimitError"):
            exc = getattr(module, name, None)
            if isinstance(exc, type) and issubclass(exc, BaseException):
                found.append(exc)
    return tuple(found)


# Failures worth retrying: the connection broke, not the request. Provider
# errors such as a 400 or an invalid payload are deliberately absent — repeating
# those just wastes time.
#
# The SDK types are needed as well as the raw ones. A dropped connection does
# not arrive as `httpx.TransportError`: both SDKs wrap transport failures in
# their own classes first (langchain raises `OpenAIConnectionError`, a subclass
# of `openai.APIConnectionError`), so matching only the raw classes meant this
# loop never retried anything. What did retry was the SDK's own built-in
# retries, which `max_retries` does not control — so the parameter documented as
# "attempts per request" was inert, and the retry policy lived in two places
# neither of which was this one. The SDK retries are now switched off in
# `_get_openai_client` / `_get_anthropic_client`, leaving this as the only place
# that decides.
RETRYABLE_ERRORS: tuple[type[BaseException], ...] = (
    httpx.TransportError,
    ssl.SSLError,
    ConnectionError,
    TimeoutError,
    *_sdk_retryable_errors(),
)


class LLMClient:
    """Unified LLM client supporting multiple providers.

    Abstracts away provider-specific APIs to provide a consistent
    interface for text generation and structured output.
    """

    def __init__(
        self,
        provider: Literal["openai", "anthropic"] = "openai",
        model: str = "gpt-4o",
        api_key: str = "",
        base_url: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 4096,
        session_id: str = "",
        extra_headers: dict[str, str] | None = None,
        max_retries: int = 3,
        timeout_seconds: float = 120.0,
    ) -> None:
        """Initialize the LLM client.

        Args:
            provider: LLM provider (openai or anthropic).
            model: Model name/identifier.
            api_key: API key for authentication.
            base_url: Custom API base URL (optional).
            temperature: Sampling temperature.
            max_tokens: Maximum tokens to generate.
            session_id: Stable identifier for this conversation, sent to
                gateways that require one. Generated when empty.
            extra_headers: Additional HTTP headers for every request.
            max_retries: Attempts per request before giving up, for transient
                transport failures only.
            timeout_seconds: Ceiling on a single attempt. Without one a stalled
                gateway holds the request open until the SDK's own default,
                which is ten minutes — measured here as 306s spent waiting for
                an `SSL_read` that ended in eof. A timed-out attempt raises
                `APITimeoutError`, which `RETRYABLE_ERRORS` covers, so it
                becomes a retry rather than a lost assessment.
        """
        self.provider = provider
        self.model = model
        self.api_key = api_key
        self.base_url = base_url
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.max_retries = max_retries
        self.timeout_seconds = timeout_seconds

        # A session id only has to stay stable for the life of one conversation
        # so the gateway can route and cache consistently — one id per client
        # instance is exactly that scope.
        self.session_id = session_id or f"cra-agent-{uuid4().hex}"
        self.extra_headers = self._build_headers(extra_headers)

        self._client: Any = None

        logger.info("LLM client initialized", provider=provider, model=model)

    def _build_headers(self, extra_headers: dict[str, str] | None) -> dict[str, str]:
        """Assemble the headers sent with every request.

        Adds the conversation session id when the configured base URL is a
        gateway that requires one, unless the caller already supplied it.

        Args:
            extra_headers: Caller-provided headers, which always win.

        Returns:
            Headers to pass to the provider client.
        """
        headers = dict(extra_headers or {})

        requires_session = bool(self.base_url) and any(
            gateway in self.base_url for gateway in GATEWAYS_REQUIRING_SESSION
        )
        if requires_session and SESSION_HEADER not in headers:
            headers[SESSION_HEADER] = self.session_id
            logger.info(
                "Sending conversation session id",
                header=SESSION_HEADER,
                session_id=self.session_id,
            )

        return headers

    def _get_openai_client(self) -> Any:
        """Get or create OpenAI client."""
        if self._client is None:
            try:
                from langchain_openai import ChatOpenAI

                self._client = ChatOpenAI(
                    model=self.model,
                    api_key=self.api_key,
                    base_url=self.base_url,
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                    default_headers=self.extra_headers or None,
                    # Retries are `_invoke_with_retry`'s job. langchain defaults
                    # this to 2, which multiplied against our loop for failures
                    # both layers match and left `max_retries` unable to say how
                    # many attempts a request actually gets.
                    max_retries=0,
                    timeout=self.timeout_seconds,
                )
            except ImportError:
                logger.error("langchain_openai not installed")
                raise
        return self._client

    def _get_anthropic_client(self) -> Any:
        """Get or create Anthropic client."""
        if self._client is None:
            try:
                from langchain_anthropic import ChatAnthropic

                self._client = ChatAnthropic(
                    model=self.model,
                    api_key=self.api_key,
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                    # See the note on the OpenAI client: retries belong to
                    # `_invoke_with_retry`, not to the SDK.
                    max_retries=0,
                    timeout=self.timeout_seconds,
                )
            except ImportError:
                logger.error("langchain_anthropic not installed")
                raise
        return self._client

    def _get_client(self) -> Any:
        """Get the appropriate client based on provider."""
        if self.provider == "openai":
            return self._get_openai_client()
        elif self.provider == "anthropic":
            return self._get_anthropic_client()
        else:
            raise ValueError(f"Unsupported provider: {self.provider}")

    async def _invoke_with_retry(self, messages: list[Any]) -> Any:
        """Invoke the provider, retrying transient transport failures.

        Gateways drop connections mid-request often enough that a single
        attempt loses a whole finding's assessment. Only network-level
        failures are retried — a rejected request or an invalid response is
        returned to the caller immediately, since repeating it cannot help.

        Args:
            messages: LangChain messages to send.

        Returns:
            The provider response.

        Raises:
            Exception: The last failure, if every attempt fails.
        """
        from tenacity import AsyncRetrying, retry_if_exception_type, stop_after_attempt, wait_exponential

        client = self._get_client()

        async for attempt in AsyncRetrying(
            stop=stop_after_attempt(self.max_retries),
            wait=wait_exponential(multiplier=1, min=2, max=30),
            retry=retry_if_exception_type(RETRYABLE_ERRORS),
            reraise=True,
            before_sleep=lambda info: logger.warning(
                "Retrying LLM request",
                attempt=info.attempt_number,
                error=str(info.outcome.exception()) if info.outcome else "",
            ),
        ):
            with attempt:
                return await client.ainvoke(messages)

        raise RuntimeError("unreachable: AsyncRetrying either returns or raises")

    async def generate(self, prompt: str, system_prompt: str | None = None) -> str:
        """Generate text from a prompt.

        Args:
            prompt: User prompt.
            system_prompt: Optional system prompt.

        Returns:
            Generated text.
        """
        try:
            from langchain_core.messages import HumanMessage, SystemMessage

            messages: list[Any] = []
            if system_prompt:
                messages.append(SystemMessage(content=system_prompt))
            messages.append(HumanMessage(content=prompt))

            response = await self._invoke_with_retry(messages)
            return response.content

        except Exception as e:
            logger.error("LLM generation failed", error=str(e))
            raise

    async def generate_json(self, prompt: str, system_prompt: str | None = None) -> dict[str, Any]:
        """Generate structured JSON output.

        A response that carries no usable JSON is retried: reasoning models
        occasionally spend the whole token budget before emitting content and
        return nothing, and that costs the caller an assessment for no reason.
        Only the empty case is retried — a response that parses as JSON but
        says the wrong thing is an answer, not a failure.

        Args:
            prompt: User prompt requesting JSON.
            system_prompt: Optional system prompt.

        Returns:
            Parsed JSON dict.

        Raises:
            json.JSONDecodeError: When every attempt returns unusable output.
        """
        # Add JSON instruction to prompt
        json_prompt = f"{prompt}\n\nRespond ONLY with valid JSON, no additional text."

        last_error: json.JSONDecodeError | None = None

        for attempt in range(1, self.max_retries + 1):
            response_text = ""
            try:
                response_text = await self.generate(json_prompt, system_prompt)
                return json.loads(self._extract_json(response_text))
            except json.JSONDecodeError as e:
                last_error = e
                logger.warning(
                    "LLM returned unusable JSON, retrying"
                    if attempt < self.max_retries
                    else "LLM returned unusable JSON, giving up",
                    attempt=attempt,
                    max_attempts=self.max_retries,
                    response_length=len(response_text),
                    error=str(e),
                )
            except Exception as e:
                logger.error("LLM JSON generation failed", error=str(e))
                raise

        logger.error(
            "LLM produced no usable JSON after every attempt",
            attempts=self.max_retries,
            error=str(last_error),
        )
        raise last_error if last_error else RuntimeError("no usable JSON")

    async def chat(
        self,
        messages: list[dict[str, str]],
        temperature: float | None = None,
    ) -> str:
        """Chat completion with message history.

        Args:
            messages: List of message dicts with 'role' and 'content'.
            temperature: Override temperature for this request.

        Returns:
            Assistant response text.
        """
        try:
            from langchain_core.messages import (
                AIMessage,
                HumanMessage,
                SystemMessage,
            )

            client = self._get_client()

            # Convert to LangChain messages
            lc_messages = []
            for msg in messages:
                role = msg.get("role", "user")
                content = msg.get("content", "")

                if role == "system":
                    lc_messages.append(SystemMessage(content=content))
                elif role == "assistant":
                    lc_messages.append(AIMessage(content=content))
                else:
                    lc_messages.append(HumanMessage(content=content))

            response = await client.ainvoke(lc_messages)
            return response.content

        except Exception as e:
            logger.error("LLM chat failed", error=str(e))
            raise

    def _extract_json(self, text: str) -> str:
        """Extract JSON from LLM response text.

        Handles cases where LLM wraps JSON in markdown code blocks.

        Args:
            text: Raw LLM response text.

        Returns:
            Extracted JSON string.
        """
        # Try to find JSON in code blocks
        if "```json" in text:
            start = text.find("```json") + 7
            end = text.find("```", start)
            if end > start:
                return text[start:end].strip()

        if "```" in text:
            start = text.find("```") + 3
            end = text.find("```", start)
            if end > start:
                return text[start:end].strip()

        # Try to find JSON object directly
        start = text.find("{")
        end = text.rfind("}") + 1
        if start >= 0 and end > start:
            return text[start:end]

        # Return as-is and let json.loads handle errors
        return text.strip()

    async def close(self) -> None:
        """Close the LLM client."""
        self._client = None
