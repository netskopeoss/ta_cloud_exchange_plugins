"""
BSD 3-Clause License

Copyright (c) 2021, Netskope OSS
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Constants for the OpenAI LLM provider plugin.
"""

from dataclasses import dataclass
from typing import Optional, Tuple

MODULE_NAME = "LLM-PROVIDER"
PLUGIN_NAME = "OpenAI"
PLATFORM_NAME = "OpenAI"
# Keep in sync with manifest.json "version" (also sent in the User-Agent).
PLUGIN_VERSION = "1.0.0"

# Effort levels offered in the config UI, mapped to the Responses API
# reasoning.effort. Same three levels as the Anthropic plugin: they are the only
# levels Core's analytics recognise (AI_EFFORT_MAPPING in analytics_mappings.py),
# and every supported model accepts them. "none"/"minimal" are not offered: OpenAI's
# web search needs an effort above "minimal", and GPT-6.2 Sol rejects "none".
# Ref: https://developers.openai.com/api/docs/guides/reasoning
FULL_EFFORT = ("low", "medium", "high")
DEFAULT_EFFORT = "medium"

# Output-token ceiling of every supported model. max_output_tokens covers the
# reasoning tokens AND the visible answer, so it is a per-response hard cap.
MAX_OUTPUT_128K = 128000


@dataclass(frozen=True)
class ModelSpec:
    """Capabilities of a single supported OpenAI model.

    ``max_tokens`` is the per-model default output budget (reasoning + answer).
    OpenAI recommends reserving at least 25,000 tokens for reasoning and output
    when starting with reasoning models, so the default is above the Anthropic
    plugin's 16,384. ``max_tokens_ceiling`` is the model's hard per-response cap;
    the AI_COPILOT_MAX_TOKENS override is clamped to it.
    """

    display_name: str
    effort_levels: Tuple[str, ...] = FULL_EFFORT
    web_search: bool = True
    max_tokens: int = 32768
    max_tokens_ceiling: int = MAX_OUTPUT_128K
    # $ per 1M tokens, Standard processing, prompts up to 272K input tokens.
    input_price: Optional[float] = None
    output_price: Optional[float] = None


# Model line-up (see docs/openai/02_model_selection_and_pricing.md):
# - Shown: the latest Sol (Sonnet-class: "go-to model ... powering agents at
#   scale") and Terra (fast, efficient) models, plus the previous Sol version, GPT-6.1
#   Sol: every plugin offers at least three models without adding a lower tier
#   (decided 2026-12-23). All Active with no announced shutdown.
# - Not shown: the Astra tier (priced like Claude Fable/Mythos: $8/$40 and up), the
#   Luna tier (priced like Claude Haiku 5.5: $0.10/$0.50), Pro/Cyber/Healthcare
#   variants, GPT-6 Sol (superseded twice at the same price) and the GPT-5 family.
# Ref: https://developers.openai.com/api/docs/models
# Ref: https://developers.openai.com/api/docs/pricing (checked 2026-12-22)
# Ref: https://developers.openai.com/api/docs/deprecations (none of these listed)
SUPPORTED_MODELS: dict = {
    "gpt-6.2-sol": ModelSpec("GPT-6.2 Sol", input_price=2.0, output_price=10.0),
    "gpt-6.1-terra": ModelSpec("GPT-6.1 Terra", input_price=1.0, output_price=5.0),
    "gpt-6.1-sol": ModelSpec("GPT-6.1 Sol", input_price=2.0, output_price=10.0),
}
DEFAULT_MODEL = "gpt-6.2-sol"

# Regional processing (data residency) endpoints. A regional endpoint needs a key
# from a project created with that region (or a Global project with per-request
# residency enabled). Regional processing costs 10% more for models released on or
# after 2026-03-05, which covers every supported model.
# Ref: https://developers.openai.com/api/docs/guides/data-residency
API_REGION_FIELD_KEY = "api_region"
DEFAULT_API_REGION = "global"
API_BASE_URLS = {
    "global": "https://api.openai.com/v1",
    "us": "https://us.api.openai.com/v1",
    "eu": "https://eu.api.openai.com/v1",
}
API_REGION_LABELS = {
    "global": "Global",
    "us": "United States",
    "eu": "European Union",
}
REGIONAL_PRICE_UPLIFT = 1.10

ORGANIZATION_FIELD_KEY = "organization_id"
PROJECT_FIELD_KEY = "project_id"
ORGANIZATION_HEADER = "OpenAI-Organization"
PROJECT_HEADER = "OpenAI-Project"

# Web search (Responses API "web_search" tool), restricted to Netskope docs. The
# domain filter also covers subdomains. Never use "web_search_preview": it ignores
# filters. MAX_WEB_SEARCH_CALLS mirrors the Anthropic plugin's max_uses=5 through
# the request-level max_tool_calls, which counts built-in tool calls only.
# Ref: https://developers.openai.com/api/docs/guides/tools-web-search
ALLOWED_DOMAINS = ("docs.netskope.com",)
WEB_SEARCH_TOOL_TYPE = "web_search"
WEB_SEARCH_CONTEXT_SIZE = "medium"
MAX_WEB_SEARCH_CALLS = 5

# Data handling: store=False keeps OpenAI from storing CE content as a retrievable
# response. Reasoning items are then replayed from their encrypted content, which
# multi-turn tool loops need when nothing is stored server-side.
# Ref: https://developers.openai.com/api/docs/guides/your-data
ENCRYPTED_REASONING_INCLUDE = "reasoning.encrypted_content"

# LangChain picks create_agent's structured-output strategy from the model profile.
# The GPT-6 models are neither in langchain-openai 1.4.3's profile data nor in
# langchain 1.3.14's FALLBACK_MODELS_WITH_STRUCTURED_OUTPUT (it stops at gpt-5.2), so
# without a profile Core's Log Analysis and Posture Assessment agents fall back to
# ToolStrategy: a forced function call (tool_choice "required") that the built-in
# web_search call already satisfies, after which the model ends with the JSON as plain
# text and Core reports "LLM response could not be parsed" (seen live 2026-12-22 on
# GPT-6.2 Sol). With this profile LangChain uses the Responses API json_schema output,
# as it does for GPT-5.x. The Copilot passes ToolStrategy explicitly and is unaffected.
# Values from the GPT-6 model pages: 1,050,000-token context (922,000 max input),
# 128,000 max output, structured outputs and function calling on every model.
# Ref: https://developers.openai.com/api/docs/models
GPT6_MODEL_PROFILE = {
    "max_input_tokens": 922000,
    "max_output_tokens": 128000,
    "text_inputs": True,
    "image_inputs": True,
    "text_outputs": True,
    "reasoning_output": True,
    "tool_calling": True,
    "structured_output": True,
}

# Deployment-level output-budget override (same contract as the Anthropic plugin):
# AI_COPILOT_MAX_TOKENS wins over the per-turn runtime_config value and the
# per-model default, and is clamped to the model's ceiling.
MAX_TOKENS_ENV_VAR = "AI_COPILOT_MAX_TOKENS"
# Seconds per runtime request. Reasoning turns at "high" effort with a large
# context can run past two minutes without streaming (the SDK default is 600).
TIMEOUT = 300
# Seconds per validation request.
VALIDATION_TIMEOUT = 60
# SDK-level retries (openai SDK default). Core's ModelRetryMiddleware retries
# again on top of these (4 on gateway v1, 3 on v2), so keep this low.
DEFAULT_MAX_RETRIES = 2

# Model-dependent effort field: same key and label as the Anthropic plugin
# (Core's analytics read this key). Delivered through get_dynamic_fields()
# because its choices depend on the selected model.
EFFORT_FIELD_KEY = "agentic_effort_calibration"
EFFORT_FIELD_LABEL = "Agentic Effort Calibration"
EFFORT_FIELD_DESCRIPTION = (
    "Effort to apply for the Cloud Exchange Agentic workflows like multi-audit "
    "logs analysis. Maps to the OpenAI reasoning effort. The available levels "
    "depend on the selected model."
)
EFFORT_LABELS = {
    "low": "Low",
    "medium": "Medium",
    "high": "High",
}

# Statuses the openai SDK retries on its own (openai/_base_client.py
# _should_retry): 408, 409, 429 and any 5xx. Drives only a debug log.
RETRYABLE_STATUSES = frozenset({408, 409, 429, 500, 502, 503, 504})

# OpenAI stop signals -> neutral StopReasonKind values. Plain strings (not the
# StopReasonKind enum) so the plugin also loads on a Core that predates the enum.
# Responses API: status "incomplete" + incomplete_details.reason, or a refusal
# content part. Chat Completions: finish_reason. Anything else maps to None.
# Ref: https://developers.openai.com/api/reference/resources/responses
STOP_REASON_MAP = {
    "max_output_tokens": "truncated",
    "length": "truncated",
    "content_filter": "refusal",
    "refusal": "refusal",
}

# 429 codes (error.code) and type (error.type) that mean credits, a spend limit or
# the usage limit is exhausted. OpenAI: "Retrying billing, spend, or quota errors
# won't restore API access."
# Ref: https://developers.openai.com/api/docs/guides/error-codes
QUOTA_ERROR_CODES = frozenset(
    {
        "insufficient_quota",
        "credit_balance_exhausted",
        "organization_spend_limit_exceeded",
        "project_spend_limit_exceeded",
        "api_key_spend_limit_exceeded",
        "organization_usage_limit_exceeded",
    }
)
# 403 code for a request stopped by OpenAI's misalignment monitoring. OpenAI: "do
# not automatically retry". Ref: https://developers.openai.com/api/docs/guides/
# safety-checks/misalignment-monitoring
POLICY_STOP_ERROR_CODES = frozenset({"misalignment_policy_violation"})
# The key's project is not enabled for the regional endpoint used (API Region). Seen
# live 2026-12-22 on eu.api.openai.com with a Global-project key: 401 code
# "incorrect_hostname" ("... incorrect regional hostname. Please make your request to
# api.openai.com"), and a 401 without a code: "This endpoint is only accessible by
# projects with geography restrictions enabled."
# Ref: https://developers.openai.com/api/docs/guides/data-residency
REGION_MISMATCH_ERROR_CODES = frozenset({"incorrect_hostname"})
REGION_MISMATCH_MARKERS = ("incorrect regional hostname", "geography restrictions")
# The Organization ID or Project ID does not belong to the API key. Seen live
# 2026-12-22: 401 code "mismatched_organization" ("OpenAI-Organization header should
# match organization for API key") and 401 code "mismatched_project" ("OpenAI-Project
# header should match project for API key").
ORG_MISMATCH_ERROR_CODES = frozenset({"mismatched_organization"})
PROJECT_MISMATCH_ERROR_CODES = frozenset({"mismatched_project"})
# A proxy that rejects the configured proxy credentials answers CONNECT with a 407.
PROXY_AUTH_FAILED_MARKER = "407"
# Lower-cased fragments of 400 messages/codes.
CONTEXT_ERROR_MARKERS = (
    "context_length_exceeded",
    "context window",
    "maximum context length",
    "too many tokens",
)
SCHEMA_ERROR_MARKERS = (
    "invalid_json_schema",
    "invalid schema",
    "grammar",
    "schema is too",
)
MODEL_ERROR_MARKERS = (
    "model_not_found",
    "does not exist",
    "do not have access to it",
)

# Validation probes (validate() only; runtime calls go through the openai SDK).
MODEL_DETAIL_ENDPOINT = "{base_url}/models/{model}"
RESPONSES_ENDPOINT = "{base_url}/responses"
RESPONSES_PROBE_INPUT = "Reply with OK."
# The Responses API minimum for max_output_tokens.
RESPONSES_PROBE_MAX_OUTPUT_TOKENS = 16
# Longest provider error text copied into a log message or UI message.
MAX_ERROR_TEXT_LENGTH = 300

VALIDATION_SUCCESS_MESSAGE = "Validation successful for LLM provider plugin."
VALIDATION_UNEXPECTED_ERROR_MESSAGE = (
    "Unexpected error occurred while validating the configuration parameters. "
    "Check logs for more details."
)
