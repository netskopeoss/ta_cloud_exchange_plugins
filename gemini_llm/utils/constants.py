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

Constants for the Google Gemini LLM provider plugin.
"""

from dataclasses import dataclass
from typing import Optional, Tuple

MODULE_NAME = "LLM-PROVIDER"
PLUGIN_NAME = "Google Gemini"
PLATFORM_NAME = "Google Gemini"
# Keep in sync with manifest.json "version" (also sent in the User-Agent).
PLUGIN_VERSION = "1.0.0"

# Effort levels offered in the config UI, mapped to the Gemini thinkingLevel
# (required for Gemini 4). Same three levels as the Anthropic plugin: they are the
# only levels Core's analytics recognise (AI_EFFORT_MAPPING), and every supported
# model accepts them. "minimal" is rejected by Gemini 4 Neon and Gemini 4 Hydrogen;
# "xhigh" is rejected by the vendored wrapper.
# Ref: https://aistudio.google.com/docs/thinking?generate-content=true
FULL_EFFORT = ("low", "medium", "high")
# Low is pre-selected for Gemini (decided 2026-12-22): in the CE end-to-end test,
# Gemini 4 Neon at Low gave the same answers as Medium and was up to 40% faster, which
# offsets the extra time the docs.netskope.com web search adds. Medium and High stay
# available in the dropdown.
DEFAULT_EFFORT = "low"


@dataclass(frozen=True)
class ModelSpec:
    """Capabilities of a single supported Gemini model.

    ``max_tokens`` is the per-model default output budget. Gemini counts thinking
    tokens inside max_output_tokens, so the default leaves room for thinking plus a
    full structured answer. ``max_tokens_ceiling`` is the per-request cap of a
    non-streaming call (the plugin never streams); the AI_COPILOT_MAX_TOKENS
    override is clamped to it.
    """

    display_name: str
    effort_levels: Tuple[str, ...] = FULL_EFFORT
    max_tokens: int = 32768
    max_tokens_ceiling: int = 65536
    # $ per 1M tokens, paid tier, Standard service tier. Output includes thinking.
    input_price: Optional[float] = None
    output_price: Optional[float] = None
    # True when Google also offers the model on the free tier, where prompts and
    # responses may be used to improve Google's products. validate() then also
    # probes PAID_TIER_CHECK_MODEL, so only paid-tier keys are accepted.
    free_tier: bool = False


# Model line-up (see docs/gemini/02_model_selection_and_pricing.md):
# - Shown: Gemini 4 Neon (the "Moderate" tier, priced between Claude Sonnet and
#   Opus), Gemini Helium (Google's "default general-purpose" model, GA 2026-12-18,
#   priced below Claude Sonnet 5.5) and Gemini 4 Hydrogen (the previous version of
#   Helium, same price). Every plugin offers at least three models without a lower
#   tier (decided 2026-12-23). All three are stable with no announced shutdown.
#   Neon is paid-tier only; Helium and Hydrogen are also on the free tier (prompts
#   may be used to improve Google's products), so validate() accepts them only when
#   the same key can also use Neon (paid tier).
# - Not shown: Gemini 4 Carbon (removed 2026-12-24: Google rolls it out in phases to
#   verified enterprise customers in select regions, so most API keys get a 403),
#   the Flash-Lite models (lowest tier), preview models (2-week deprecation notice),
#   the -latest aliases (hot-swapped) and rerouted names (4 Argon, which new projects
#   cannot call, 3.7 Flash, 2.5). gemini-4-helium is listed by the API but not
#   documented; the documented stable code is gemini-helium.
# Ref: https://aistudio.google.com/docs/models
# Ref: https://aistudio.google.com/docs/pricing (checked 2026-12-20)
# Ref: https://aistudio.google.com/docs/deprecations (checked 2026-12-24)
SUPPORTED_MODELS: dict = {
    "gemini-4-neon": ModelSpec(
        "Gemini 4 Neon",
        max_tokens=32768,
        max_tokens_ceiling=65536,
        input_price=3.0,
        output_price=15.0,
    ),
    "gemini-helium": ModelSpec(
        "Gemini Helium",
        max_tokens=32768,
        max_tokens_ceiling=65536,
        input_price=1.5,
        output_price=7.5,
        free_tier=True,
    ),
    "gemini-4-hydrogen": ModelSpec(
        "Gemini 4 Hydrogen",
        max_tokens=32768,
        max_tokens_ceiling=65536,
        input_price=1.5,
        output_price=7.5,
        free_tier=True,
    ),
}
DEFAULT_MODEL = "gemini-4-neon"
# Paid-tier-only model probed when the selected model is also on the free tier.
PAID_TIER_CHECK_MODEL = "gemini-4-neon"

# Gemini Developer API. Set explicitly so the wrapper never auto-routes to another
# endpoint (it honours a LANGSMITH_GATEWAY environment variable otherwise).
API_BASE_URL = "https://generativelanguage.googleapis.com"
# The stable API version, used by validation and by every SDK call. Never v1beta or
# v1alpha: early-access versions may change without notice. google-genai 2.8.0 would
# default to v1beta, so the version must stay set here.
API_VERSION = "v1"
API_KEY_HEADER = "x-goog-api-key"

# Deployment-level output-budget override (same contract as the Anthropic plugin).
MAX_TOKENS_ENV_VAR = "AI_COPILOT_MAX_TOKENS"
# Seconds per runtime request. Gemini 4 thinking turns can run for minutes;
# Google recommends long client timeouts for Gemini 4.
TIMEOUT = 300
# Seconds per validation request.
VALIDATION_TIMEOUT = 60
# SDK attempts per request, INCLUDING the first (google-genai semantics; 1 means
# no retry). Core's ModelRetryMiddleware retries again on top of these.
DEFAULT_MAX_RETRIES = 3
# Statuses the SDK retries. 429 is left out on purpose: a 429 can be a per-minute
# limit (worth retrying) or exhausted quota (never succeeds), which only
# classify_error() can tell apart, so Core's retry middleware decides.
SDK_RETRY_STATUS_CODES = (408, 500, 502, 503, 504)

# Data handling: projects created on the paid tier after 2026-10-26 log
# generateContent requests by default for 55 days. store=false opts each request
# out. Ref: https://aistudio.google.com/docs/logs-policy
REQUEST_EXTRA_BODY = {"store": False}

# Model-dependent effort field: same key and label as the Anthropic plugin.
EFFORT_FIELD_KEY = "agentic_effort_calibration"
EFFORT_FIELD_LABEL = "Agentic Effort Calibration"
EFFORT_FIELD_DESCRIPTION = (
    "Effort to apply for the Cloud Exchange Agentic workflows like multi-audit "
    "logs analysis. Maps to the Gemini thinking level. The available levels "
    "depend on the selected model."
)
EFFORT_LABELS = {
    "low": "Low",
    "medium": "Medium",
    "high": "High",
}

# Gemini finishReason values (and the synthetic PROMPT_BLOCKED for a prompt that
# was blocked before generation) -> neutral StopReasonKind values. Plain strings so
# the plugin also loads on a Core that predates the StopReasonKind enum. Anything
# not listed (STOP, OTHER, MALFORMED_FUNCTION_CALL, TOO_MANY_TOOL_CALLS, ...) maps
# to None: the gateway treats the turn as ordinary.
# Ref: https://aistudio.google.com/api-reference/generate-content
STOP_REASON_MAP = {
    "MAX_TOKENS": "truncated",
    "CONTINUATION": "truncated",
    "SAFETY": "refusal",
    "RECITATION": "refusal",
    "LANGUAGE": "refusal",
    "BLOCKLIST": "refusal",
    "PROHIBITED_CONTENT": "refusal",
    "SPII": "refusal",
    "IMAGE_SAFETY": "refusal",
    "IMAGE_PROHIBITED_CONTENT": "refusal",
    "IMAGE_RECITATION": "refusal",
    "ESCALATION": "refusal",
    "PUP_LIMITED_DISABLED": "refusal",
    "PROMPT_BLOCKED": "refusal",
}
PROMPT_BLOCKED_REASON = "PROMPT_BLOCKED"

# Lower-cased fragments used by classify_error() and the validation messages.
# Ref: https://aistudio.google.com/docs/api-errors?generate-content=true
# Ref: https://aistudio.google.com/docs/troubleshooting
INVALID_KEY_MARKERS = ("api_key_invalid", "api key not valid", "api key expired")
CONTEXT_ERROR_MARKERS = (
    "exceeds the maximum number of tokens",
    "token limit",
    "input context is too long",
    "context is too long",
)
SCHEMA_ERROR_MARKERS = (
    "too many states",
    "schema is too",
    "nesting depth",
    "schema exceeds",
)
# A 429 that retrying cannot fix: the model has no quota on this project's tier
# (for example a free-tier key calling a paid-only model) or a daily quota is spent.
HARD_QUOTA_MARKERS = ("limit: 0", "free_tier", "free tier", "per day", "perday")
# A 403 PERMISSION_DENIED that Google returns when a project is not allowed to use a
# model, while other models work with the same key. Seen live 2026-12-22 for
# gemini-4-carbon: "Request rejected in accordance with our terms of use and
# policies." Google Cloud Support confirmed (2026-12-23) that this is the phased
# rollout of frontier models to verified enterprise customers in select regions, not
# a policy flag; only the Google Cloud account team can request access. A related
# wording names the billing account: "Access requires an eligible paid billing
# account in a supported region".
MODEL_ACCESS_DENIED_MARKERS = (
    "in accordance with our terms of use",
    "eligible paid billing account",
)
# A proxy that rejects the configured proxy credentials answers CONNECT with a 407.
PROXY_AUTH_FAILED_MARKER = "407"

# Validation probes (validate() only; runtime calls go through google-genai).
MODEL_DETAIL_ENDPOINT = "{base_url}/{version}/models/{model}"
GENERATE_CONTENT_ENDPOINT = "{base_url}/{version}/models/{model}:generateContent"
PROBE_PROMPT = "Reply with OK."
PROBE_MAX_OUTPUT_TOKENS = 64
# Longest provider error text copied into a log message or UI message.
MAX_ERROR_TEXT_LENGTH = 300

VALIDATION_SUCCESS_MESSAGE = "Validation successful for LLM provider plugin."
VALIDATION_UNEXPECTED_ERROR_MESSAGE = (
    "Unexpected error occurred while validating the configuration parameters. "
    "Check logs for more details."
)

# Web search: a search of the Netskope documentation run by the plugin, limited to
# docs.netskope.com. Gemini's own google_search tool cannot do this: it has no domain
# allow-list on the Developer API (Vertex has only an exclude list), its terms need
# Google's Search Suggestions shown next to grounded answers, grounded prompts are
# kept 30 days, and the vendored langchain-google-genai cannot mix it with Core's
# function tools. Gemini calls this tool like any other CE tool.
# Two backends, queried in parallel and merged (they rank differently, so together
# they find the right page more often):
#   - the Algolia index behind the docs.netskope.com search box: page excerpts;
#   - the site's WordPress REST search: titles and URLs (the page's meta description
#     becomes the excerpt). It is on docs.netskope.com itself.
# If one is unreachable the other is used; if both are, the tool says so and the
# model answers without search, as before. A backend that fails at the network or
# auth level is skipped for DOCS_BACKEND_COOLDOWN seconds so a blocked host does not
# slow every search.
# Ref: https://aistudio.google.com/docs/google-search (no domain restriction fields)
DOCS_HOST = "docs.netskope.com"
DOCS_SEARCH_TOOL_NAME = "web_search"  # the name Core's prompts and progress labels use
# Not secrets, so marked for the secret scanner: the Algolia App ID is part of the
# public host name, and the key is the public one that the docs.netskope.com search
# box sends from every browser. It is not issued to CE; if the docs team changes it,
# the WordPress search still returns cited pages.
DOCS_ALGOLIA_HOST = "PURSR3Z1O7-dsn.algolia.net"  # legit:ignore-secrets
DOCS_ALGOLIA_URL = (
    f"https://{DOCS_ALGOLIA_HOST}/1/indexes/docprod_searchable_posts/query"
)
DOCS_ALGOLIA_APP_ID = "PURSR3Z1O7"  # legit:ignore-secrets
DOCS_ALGOLIA_SEARCH_KEY = "ed8143f74ae481db487c98c65de79fea"  # legit:ignore-secrets
DOCS_WP_SEARCH_URL = f"https://{DOCS_HOST}/wp-json/wp/v2/search"
DOCS_SEARCH_MAX_CALLS = 5  # per answer, like the Anthropic/OpenAI max_uses of 5
DOCS_SEARCH_RESULTS = 5  # pages taken from each backend per search
DOCS_SEARCH_TIMEOUT = 10  # seconds per backend request (normally 1-3 s)
DOCS_CONNECT_TIMEOUT = 5  # seconds to open a connection (a dropped host fails fast)
DOCS_BACKEND_COOLDOWN = 300  # seconds a failed backend is skipped
DOCS_SNIPPET_WORDS = 60
DOCS_QUERY_MAX_CHARS = 200
# The WordPress search requires every word to match, so the long queries models write
# often return unrelated pages (live: "Cloud Exchange proxy settings configure" missed
# the Cloud Exchange Proxy page). The site search therefore also runs a short "core"
# query: the first DOCS_CORE_QUERY_WORDS words that are not generic.
DOCS_CORE_QUERY_WORDS = 3
DOCS_GENERIC_QUERY_WORDS = frozenset({
    "a", "an", "and", "config", "configuration", "configure", "docs", "documentation",
    "enable", "for", "general", "guide", "how", "in", "is", "netskope", "of", "on",
    "or", "page", "set", "setting", "settings", "setup", "step", "steps", "the", "to",
    "use", "using", "what", "with",
})
