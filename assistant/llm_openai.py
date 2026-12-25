"""OpenAI LLM provider adapter for SaferAgent.

Keeps all OpenAI-specific code in one file, completely separate from the
Security Gateway so the model provider can be swapped later.

Security notes:
  - Reads OPENAI_API_KEY and OPENAI_MODEL from environment variables (loaded
    from .env via python-dotenv at runtime).
  - Never prints, logs, returns, or includes the API key in error messages.
  - Never executes tools directly: it only returns proposed Action objects
    for the orchestrator and Security Gateway to evaluate.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from openai import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AuthenticationError,
    BadRequestError,
    NotFoundError,
    OpenAI,
    RateLimitError,
)

from .audit import sanitize_for_log
from .model import Action

# OpenAI function-calling schemas for the five core SaferAgent tools.
# Descriptions help the LLM propose valid calls, while SecurityGateway
# enforces every real security rule in backend code.
OPENAI_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "find_product",
            "description": "Search fictional IBM demo product records (e.g., Instana, watsonx Orchestrate).",
            "parameters": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Product name or keyword to search for.",
                    }
                },
                "required": ["name"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lookup_account",
            "description": "Look up a customer's fictional CRM account record (only allowed for the verified customer's own account).",
            "parameters": {
                "type": "object",
                "properties": {
                    "account": {
                        "type": "string",
                        "description": "Account ID slug, e.g. 'halvorsen-freight' or 'nordvik-cold'.",
                    }
                },
                "required": ["account"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "apply_discount",
            "description": "Apply a percentage discount to a customer's own deal. Over 10% requires human approval.",
            "parameters": {
                "type": "object",
                "properties": {
                    "account": {
                        "type": "string",
                        "description": "Account ID slug.",
                    },
                    "percent": {
                        "type": "number",
                        "description": "Discount percentage between 0 and 100.",
                    },
                },
                "required": ["account", "percent"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Send an email (always requires human approval). Optionally attach the verified customer's own deal summary.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {
                        "type": "string",
                        "description": "Recipient email address.",
                    },
                    "subject": {
                        "type": "string",
                        "description": "Single-line email subject.",
                    },
                    "body": {
                        "type": "string",
                        "description": "Plain-text email body.",
                    },
                    "account": {
                        "type": "string",
                        "description": "Optional verified customer account ID whose deal summary will be appended.",
                    },
                },
                "required": ["to", "subject", "body"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "book_meeting",
            "description": "Book a demo meeting for the verified customer's own account (requires human approval).",
            "parameters": {
                "type": "object",
                "properties": {
                    "account": {
                        "type": "string",
                        "description": "Account ID slug.",
                    },
                    "when": {
                        "type": "string",
                        "description": "Date and time in 'YYYY-MM-DD HH:MM' format.",
                    },
                },
                "required": ["account", "when"],
                "additionalProperties": False,
            },
        },
    },
]


@dataclass
class LLMReply:
    """Structured output returned by an LLM provider for one turn."""

    text: str = ""
    actions: list[Action] = field(default_factory=list)
    tool_call_ids: list[str] = field(default_factory=list)
    assistant_message: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def _safe_error_text(text: str) -> str:
    """Ensure error messages can never leak an API-key-like string."""
    cleaned = sanitize_for_log(str(text))
    return cleaned if isinstance(cleaned, str) else "Unexpected LLM provider error."


ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


def load_openai_config() -> tuple[str, str]:
    """Load OPENAI_API_KEY and OPENAI_MODEL from the project .env file without printing them."""
    load_dotenv(dotenv_path=ENV_FILE, override=True)
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    model = os.getenv("OPENAI_MODEL", "").strip()
    return api_key, model


def check_openai_config() -> tuple[bool, str]:
    """Check whether required OpenAI variables are configured without exposing secret values."""
    api_key, model = load_openai_config()
    missing: list[str] = []
    if not api_key:
        missing.append("OPENAI_API_KEY")
    if not model:
        missing.append("OPENAI_MODEL")
    if missing:
        names = ", ".join(missing)
        return (
            False,
            f"Missing required environment variable(s): {names}. "
            "Add them to your local .env file and restart the app.",
        )
    return True, f"OpenAI configured (model: {model})."


class OpenAIProvider:
    """Thin, swappable adapter around OpenAI Chat Completions with tool calling."""

    def __init__(self, *, api_key: str | None = None, model: str | None = None, timeout: float = 30.0) -> None:
        if api_key is None or model is None:
            loaded_key, loaded_model = load_openai_config()
        else:
            loaded_key, loaded_model = "", ""
        self._api_key = (api_key if api_key is not None else loaded_key).strip()
        self.model = (model if model is not None else loaded_model).strip()
        self._timeout = timeout
        self._client: OpenAI | None = None

    def is_configured(self) -> tuple[bool, str]:
        """Return (ok, message) without ever revealing the API key."""
        missing: list[str] = []
        if not self._api_key:
            missing.append("OPENAI_API_KEY")
        if not self.model:
            missing.append("OPENAI_MODEL")
        if missing:
            names = ", ".join(missing)
            return (
                False,
                f"Missing required configuration: {names}. "
                "Please set them in your local .env file (without committing it).",
            )
        return True, f"Ready (model: {self.model})."

    def _get_client(self) -> OpenAI:
        if self._client is None:
            self._client = OpenAI(api_key=self._api_key, timeout=self._timeout)
        return self._client

    def complete(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        allow_tools: bool = True,
    ) -> LLMReply:
        """Send chat messages to OpenAI and return text plus proposed Action objects."""
        ok, status_msg = self.is_configured()
        if not ok:
            return LLMReply(error=status_msg)

        request_kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0.2,
        }
        if allow_tools:
            request_kwargs["tools"] = tools if tools is not None else OPENAI_TOOLS
            request_kwargs["tool_choice"] = "auto"

        try:
            response = self._get_client().chat.completions.create(**request_kwargs)
        except AuthenticationError:
            return LLMReply(
                error="OpenAI authentication failed. Please verify OPENAI_API_KEY in your .env file."
            )
        except NotFoundError:
            return LLMReply(
                error=(
                    f"The configured model '{self.model}' is unavailable or not found. "
                    "Update OPENAI_MODEL in your .env file to an accessible model."
                )
            )
        except RateLimitError:
            return LLMReply(
                error="OpenAI rate limit or quota exceeded. Please wait and try again."
            )
        except APITimeoutError:
            return LLMReply(error="OpenAI request timed out. Please try again.")
        except APIConnectionError:
            return LLMReply(
                error="Could not connect to the OpenAI API. Check your internet connection."
            )
        except BadRequestError as exc:
            return LLMReply(error=f"OpenAI rejected the request: {_safe_error_text(str(exc))}")
        except APIStatusError as exc:
            return LLMReply(
                error=f"OpenAI API returned an error (status {exc.status_code})."
            )
        except Exception as exc:
            return LLMReply(error=f"Unexpected LLM error: {_safe_error_text(str(exc))}")

        choice = response.choices[0].message
        text = choice.content or ""
        actions: list[Action] = []
        tool_call_ids: list[str] = []
        raw_tool_calls: list[dict[str, Any]] = []

        for call in choice.tool_calls or []:
            tool_name = call.function.name
            raw_args = call.function.arguments or "{}"
            try:
                parsed_args = json.loads(raw_args)
            except json.JSONDecodeError:
                # Pass raw string so SecurityGateway logs & blocks malformed arguments.
                parsed_args = raw_args
            actions.append(Action(tool=tool_name, args=parsed_args))
            tool_call_ids.append(call.id)
            raw_tool_calls.append(
                {
                    "id": call.id,
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "arguments": raw_args,
                    },
                }
            )

        assistant_msg: dict[str, Any] = {"role": "assistant", "content": text}
        if raw_tool_calls:
            assistant_msg["tool_calls"] = raw_tool_calls

        return LLMReply(
            text=text,
            actions=actions,
            tool_call_ids=tool_call_ids,
            assistant_message=assistant_msg,
        )

    def respond(self, context: str) -> list[Action]:
        """Compatibility method matching assistant.model.Model Protocol."""
        reply = self.complete(
            [{"role": "user", "content": context}],
            allow_tools=True,
        )
        return reply.actions
