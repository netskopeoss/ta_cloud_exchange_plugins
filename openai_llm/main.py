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

OpenAI LLM provider plugin.

Gives Core a LangChain ChatOpenAI runnable on the OpenAI Responses API, plus the
provider-vocabulary hooks (effort field, pricing, web search, error and stop-reason
classification). Mirrors the anthropic_llm plugin; provider specifics stay here so
Core and the UI need no change.
"""

import os
import sys
import traceback
from typing import Dict, List, Optional, Tuple

from netskope.common.utils.llm_provider_plugin_base import (
    LLMErrorType,
    PluginBase,
)
from netskope.common.utils.provider_plugin_base import ValidationResult

from .utils.constants import (
    ALLOWED_DOMAINS,
    API_BASE_URLS,
    API_REGION_FIELD_KEY,
    API_REGION_LABELS,
    CONTEXT_ERROR_MARKERS,
    DEFAULT_API_REGION,
    DEFAULT_MAX_RETRIES,
    EFFORT_FIELD_DESCRIPTION,
    EFFORT_FIELD_KEY,
    EFFORT_FIELD_LABEL,
    ENCRYPTED_REASONING_INCLUDE,
    GPT6_MODEL_PROFILE,
    MAX_WEB_SEARCH_CALLS,
    MODEL_DETAIL_ENDPOINT,
    MODEL_ERROR_MARKERS,
    MODULE_NAME,
    ORGANIZATION_FIELD_KEY,
    ORGANIZATION_HEADER,
    PLATFORM_NAME,
    PLUGIN_NAME,
    PLUGIN_VERSION,
    POLICY_STOP_ERROR_CODES,
    PROJECT_FIELD_KEY,
    PROJECT_HEADER,
    QUOTA_ERROR_CODES,
    REGIONAL_PRICE_UPLIFT,
    RESPONSES_ENDPOINT,
    RESPONSES_PROBE_INPUT,
    RESPONSES_PROBE_MAX_OUTPUT_TOKENS,
    RETRYABLE_STATUSES,
    SCHEMA_ERROR_MARKERS,
    STOP_REASON_MAP,
    SUPPORTED_MODELS,
    TIMEOUT,
    VALIDATION_SUCCESS_MESSAGE,
    VALIDATION_TIMEOUT,
    VALIDATION_UNEXPECTED_ERROR_MESSAGE,
    WEB_SEARCH_CONTEXT_SIZE,
    WEB_SEARCH_TOOL_TYPE,
)
from .utils.helper import (
    OpenAIPluginException,
    OpenAIPluginHelper,
    annotate_stop_reason,
    default_effort_for,
    effort_label,
    positive_int,
    resolve_max_tokens,
    strip_citation_markers,
)

# Prefer the bundled packages in lib/ over whatever is in site-packages.
#
# VERSION LOCK (do not upgrade independently): the vendored langchain-openai must
# work with the langchain-core that Core ships (1.5.3 in
# netskope-cloud-threat-exchange/requirements.txt); Core's already-imported
# langchain-core wins regardless of this lib/ prepend. langchain-openai 1.4.3 is
# the newest release that accepts langchain-core 1.5.3; openai 2.54.0 is the last
# 2.x (3.x needs httpx2). Vendor only packages Core does not ship (never
# langchain-core, langchain, pydantic, httpx, anyio, requests, certifi), and keep
# the shared modules jiter and distro byte-identical to anthropic_llm/lib, because
# every plugin's lib/ shares one sys.path. From this directory:
#
#   pip install --no-deps --only-binary=:all: --python-version 3.12 \
#       --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 \
#       --platform manylinux_2_28_x86_64 --implementation cp --target ./lib \
#       "langchain-openai==1.4.3" "openai==2.54.0" "tiktoken==0.14.0" \
#       "regex==2026.11.30"
#   cp -r ../anthropic_llm/lib/jiter ../anthropic_llm/lib/distro ./lib/
#   rm -rf ./lib/bin ./lib/*.dist-info ./lib/regex/tests
# (lib/ keeps only the packages' code, the same layout as anthropic_llm/lib.)
_lib_path = os.path.join(os.path.dirname(__file__), "lib")
if os.path.isdir(_lib_path) and _lib_path not in sys.path:
    sys.path.insert(0, _lib_path)


try:
    import openai as _openai_sdk
    from langchain_openai import ChatOpenAI
except Exception as exp:
    raise ValueError(
        "langchain-openai and openai dependencies are required for the OpenAI "
        "provider."
    ) from exp


def _supported_model_names() -> str:
    """Return the display names of the supported models, comma separated."""
    return ", ".join(spec.display_name for spec in SUPPORTED_MODELS.values())


class OpenAIChatModel(ChatOpenAI):
    """ChatOpenAI adapted to the contract Core's gateway assumes.

    Behaves like ChatOpenAI except for two provider-neutral expectations:

    - After each (non-streaming) generation it adds response_metadata["stop_reason"]
      (see helper.annotate_stop_reason), the only key Core reads.
    - ``with_structured_output()`` called WITHOUT a method uses "function_calling"
      (one forced tool call), the default Core's structured-repair step is written
      for. ChatOpenAI's own default is "json_schema", which on the Responses API
      becomes a strict Structured Outputs request. An explicit method, such as
      the single-shot path's method="json_schema", is passed through unchanged.
    """

    def with_structured_output(self, schema=None, *, method=None, **kwargs):
        """Return a structured-output runnable; default method is function_calling."""
        return super().with_structured_output(
            schema, method=method or "function_calling", **kwargs
        )

    def _generate(self, *args, **kwargs):
        """Generate, then annotate the stop reason and drop citation markers."""
        result = super()._generate(*args, **kwargs)
        annotate_stop_reason(result)
        strip_citation_markers(result)
        return result

    async def _agenerate(self, *args, **kwargs):
        """Generate asynchronously, then annotate the stop reason and drop markers."""
        result = await super()._agenerate(*args, **kwargs)
        annotate_stop_reason(result)
        strip_citation_markers(result)
        return result


class OpenAILLMProviderPlugin(PluginBase):
    """Plugin for configuring and exposing an OpenAI LangChain runnable."""

    def __init__(self, name, *args, **kwargs) -> None:
        """Initialize the OpenAI provider plugin.

        Args:
            name (str): Name of the plugin configuration.
        """
        super().__init__(name, *args, **kwargs)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{MODULE_NAME} {self.plugin_name}"
        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"
        self.openai_helper = OpenAIPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
        )

    def _get_plugin_info(self) -> tuple:
        """Get plugin name and version from manifest metadata."""
        try:
            manifest_json = OpenAILLMProviderPlugin.metadata
            plugin_name = manifest_json.get("name", PLUGIN_NAME)
            plugin_version = manifest_json.get("version", PLUGIN_VERSION)
            return (plugin_name, plugin_version)
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{MODULE_NAME} {PLUGIN_NAME}: Error occurred while getting "
                    f"plugin details. Error: {exp}"
                ),
                details=traceback.format_exc(),
                resolution="Ensure that the plugin manifest.json is valid.",
            )
        return (PLUGIN_NAME, PLUGIN_VERSION)

    @staticmethod
    def _get_config_params(configuration: Optional[dict]) -> Dict[str, str]:
        """Return the configuration parameters with string values stripped."""
        configuration = configuration or {}

        def _clean(key: str, default: str = ""):
            value = configuration.get(key, default)
            if value is None:
                return default
            return value.strip() if isinstance(value, str) else value

        return {
            "api_key": _clean("api_key"),
            "model": _clean("model"),
            "effort": _clean(EFFORT_FIELD_KEY),
            "api_region": _clean(API_REGION_FIELD_KEY, DEFAULT_API_REGION)
            or DEFAULT_API_REGION,
            "organization_id": _clean(ORGANIZATION_FIELD_KEY),
            "project_id": _clean(PROJECT_FIELD_KEY),
        }

    def _validation_error(self, err_msg: str, resolution: str) -> ValidationResult:
        """Log a configuration validation error and return the failed result."""
        self.logger.error(
            message=(
                f"{self.log_prefix}: Validation error occurred. {err_msg}"
            ),
            resolution=resolution,
        )
        return ValidationResult(success=False, message=err_msg, checkpoint=None)

    def _validate_parameters(
        self, params: Dict[str, str]
    ) -> Optional[ValidationResult]:
        """Validate configuration values locally; return a failure result or None.

        Order follows the CE guideline: presence, type, allowed values. The live
        connectivity checks run afterwards in validate().
        """
        api_key = params["api_key"]
        if not api_key:
            return self._validation_error(
                "API Key is a required configuration parameter.",
                "Ensure that a valid OpenAI API key is provided in the configuration "
                "parameters.",
            )
        if not isinstance(api_key, str):
            return self._validation_error(
                "Invalid value provided for API Key. It must be a string.",
                "Ensure that a valid OpenAI API key is provided in the configuration "
                "parameters.",
            )
        model = params["model"]
        if not model:
            return self._validation_error(
                "Model is a required configuration parameter.",
                "Ensure that a model is selected in the configuration parameters.",
            )
        if not isinstance(model, str) or model not in SUPPORTED_MODELS:
            return self._validation_error(
                f"Unsupported model '{model}'. This model is not supported by this "
                f"plugin version. Allowed values are: {_supported_model_names()}.",
                "Select a supported OpenAI model from the Model dropdown in the "
                "configuration parameters.",
            )
        levels = SUPPORTED_MODELS[model].effort_levels
        if levels:
            effort = params["effort"]
            if not effort:
                return self._validation_error(
                    f"{EFFORT_FIELD_LABEL} is a required configuration parameter.",
                    f"Ensure that the {EFFORT_FIELD_LABEL} field is configured.",
                )
            if effort not in levels:
                return self._validation_error(
                    f"Invalid value provided for {EFFORT_FIELD_LABEL} for model "
                    f"'{model}'. Allowed values are: "
                    f"{', '.join(effort_label(level) for level in levels)}.",
                    f"Ensure that a supported {EFFORT_FIELD_LABEL} value is selected "
                    "for the chosen model.",
                )
        if params["api_region"] not in API_BASE_URLS:
            return self._validation_error(
                "Invalid value provided for API Region. Allowed values are: "
                f"{', '.join(API_REGION_LABELS.values())}.",
                "Ensure that a supported API Region is selected in the configuration "
                "parameters.",
            )
        for key, label in (
            ("organization_id", "Organization ID"),
            ("project_id", "Project ID"),
        ):
            if params[key] and not isinstance(params[key], str):
                return self._validation_error(
                    f"Invalid value provided for {label}. It must be a string.",
                    f"Ensure that a valid {label} is provided, or leave it empty.",
                )
        return None

    def _get_request_headers(self, params: Dict[str, str]) -> Dict[str, str]:
        """Return the headers of the validation requests."""
        headers = {
            "Authorization": f"Bearer {params['api_key']}",
            "Content-Type": "application/json",
        }
        if params["organization_id"]:
            headers[ORGANIZATION_HEADER] = params["organization_id"]
        if params["project_id"]:
            headers[PROJECT_HEADER] = params["project_id"]
        return headers

    def _get_proxy_url(self) -> Optional[str]:
        """Return the CE proxy URL for the runtime httpx clients, or None."""
        return self.openai_helper.get_proxy_url(self.proxy, self.use_proxy)

    def get_dynamic_fields(self) -> List[dict]:
        """Return config fields whose options depend on the selected model.

        The manifest "model" field is has_api_call with payload_fields=["model"], so
        changing the model posts the selection here. Returns the
        agentic_effort_calibration choice field with only the levels that model
        supports (labels included, so the UI hardcodes no provider vocabulary), or
        [] when the model supports none.
        """
        model = (self.configuration or {}).get("model")
        spec = SUPPORTED_MODELS.get(model)
        levels = list(spec.effort_levels) if spec else []
        if not levels:
            return []
        return [
            {
                "label": EFFORT_FIELD_LABEL,
                "key": EFFORT_FIELD_KEY,
                "type": "choice",
                "choices": [
                    {"key": effort_label(level), "value": level} for level in levels
                ],
                "default": default_effort_for(levels),
                "mandatory": True,
                "description": EFFORT_FIELD_DESCRIPTION,
            }
        ]

    def validate(self, configuration: dict) -> ValidationResult:
        """Validate the plugin configuration.

        1. Local checks: API key, model, effort, region, organization/project IDs.
        2. GET /models/{model} (free): proves the key and that the model is visible
           to it. Logs an info notice when OpenAI has scheduled the model to shut down.
        3. POST /responses with a 16-token, store=false request: proves the key may
           call the Responses API with this model (a restricted key can read models
           without the Responses permission) and that credits/limits allow calls.
        """
        self.logger.debug(f"{self.log_prefix}: Validating LLM provider parameters.")
        params = self._get_config_params(configuration)
        result = self._validate_parameters(params)
        if result:
            return result

        model = params["model"]
        base_url = API_BASE_URLS[params["api_region"]]
        headers = self._get_request_headers(params)
        try:
            model_details = self.openai_helper.api_helper(
                logger_msg=f"validating the API key and model '{model}'",
                url=MODEL_DETAIL_ENDPOINT.format(base_url=base_url, model=model),
                method="GET",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy if self.use_proxy else None,
                timeout=VALIDATION_TIMEOUT,
                model=model,
                secret=params["api_key"],
            )
            self.logger.debug(
                f"{self.log_prefix}: Successfully fetched the model details of "
                f"'{model}' from {PLATFORM_NAME}."
            )
            shutdown_date = model_details.get("shutdown_date")
            if shutdown_date:
                self.logger.info(
                    f"{self.log_prefix}: {PLATFORM_NAME} has scheduled model "
                    f"'{model}' to shut down on {shutdown_date}.",
                    resolution=(
                        "Select a newer model in the LLM provider configuration "
                        "before the shutdown date."
                    ),
                )
            probe = {
                "model": model,
                "input": RESPONSES_PROBE_INPUT,
                "max_output_tokens": RESPONSES_PROBE_MAX_OUTPUT_TOKENS,
                "store": False,
            }
            levels = SUPPORTED_MODELS[model].effort_levels
            if levels:
                # The lowest supported effort keeps the probe to a few tokens. An
                # "incomplete" status (token cap reached) still proves access.
                probe["reasoning"] = {"effort": levels[0]}
            self.openai_helper.api_helper(
                logger_msg=f"validating access to the {PLATFORM_NAME} Responses API",
                url=RESPONSES_ENDPOINT.format(base_url=base_url),
                method="POST",
                headers=headers,
                json=probe,
                verify=self.ssl_validation,
                proxies=self.proxy if self.use_proxy else None,
                timeout=VALIDATION_TIMEOUT,
                model=model,
                secret=params["api_key"],
            )
        except OpenAIPluginException as exp:
            # Already logged by the helper with details and resolution.
            return ValidationResult(success=False, message=str(exp), checkpoint=None)
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while validating "
                    "the configuration parameters. Error: "
                    f"{self.openai_helper.redact(exp, params['api_key'])}"
                ),
                details=self.openai_helper.redact(
                    traceback.format_exc(), params["api_key"], limit=None
                ),
                error_code="CE_1300",
                resolution=(
                    f"Ensure that the API key and model are correct and the "
                    f"{PLATFORM_NAME} API is reachable via the configured "
                    "network/proxy settings."
                ),
            )
            return ValidationResult(
                success=False,
                message=VALIDATION_UNEXPECTED_ERROR_MESSAGE,
                checkpoint=None,
            )

        self.logger.info(f"{self.log_prefix}: Successfully validated the LLM provider.")
        return ValidationResult(
            success=True, message=VALIDATION_SUCCESS_MESSAGE, checkpoint=None
        )

    def _build_http_clients(self, max_retries: int) -> Tuple:
        """Build the (sync, async) httpx clients of a runnable.

        Applies CE's SSL validation and proxy settings explicitly (without them the
        SDK would only honour HTTP(S)_PROXY environment variables) and logs, at
        debug level, every response status the SDK will retry. Built per runnable,
        like the anthropic_llm plugin: Core creates a plugin instance per request.
        """
        log_prefix = self.log_prefix
        logger = self.logger

        def _log_retryable(response) -> None:
            if response.status_code in RETRYABLE_STATUSES:
                logger.debug(
                    f"{log_prefix}: {PLATFORM_NAME} API returned "
                    f"{response.status_code} (x-request-id="
                    f"{response.headers.get('x-request-id', '?')}); the SDK will "
                    f"retry (max_retries={max_retries})."
                )

        def _on_sync_response(response) -> None:
            _log_retryable(response)

        async def _on_async_response(response) -> None:
            _log_retryable(response)

        kwargs = {"verify": self.ssl_validation}
        proxy_url = self._get_proxy_url()
        if proxy_url:
            kwargs["proxy"] = proxy_url
        return (
            _openai_sdk.DefaultHttpxClient(
                event_hooks={"response": [_on_sync_response]}, **kwargs
            ),
            _openai_sdk.DefaultAsyncHttpxClient(
                event_hooks={"response": [_on_async_response]}, **kwargs
            ),
        )

    def get_runnable(self, runtime_config: Optional[dict] = None):
        """Return the LangChain chat model (Responses API) for this configuration.

        runtime_config overrides: model, max_tokens, timeout and max_retries are
        validated here; any other key passes through to ChatOpenAI, but the
        plugin-controlled settings (store, include, reasoning, headers, clients)
        always win.
        """
        runtime_config = runtime_config or {}
        params = self._get_config_params(self.configuration)
        api_key = params["api_key"]
        if not api_key:
            err_msg = "API key is not configured."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while initializing the "
                    f"{PLATFORM_NAME} LLM runnable. {err_msg}"
                ),
                resolution=(
                    "Ensure that a valid OpenAI API key is provided in the "
                    "configuration parameters."
                ),
            )
            raise ValueError(err_msg)
        model = runtime_config.get("model") or params["model"]
        spec = SUPPORTED_MODELS.get(model)
        if spec is None:
            # A model removed in a newer plugin version can still be saved in an
            # existing configuration: reject it instead of running on a guess.
            err_msg = (
                f"Unsupported model '{model}'. This model is not supported by this "
                f"plugin version. Select one of: {', '.join(SUPPORTED_MODELS)}."
            )
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while initializing the "
                    f"{PLATFORM_NAME} LLM runnable. {err_msg}"
                ),
                resolution=(
                    "Edit the LLM provider configuration, select a supported OpenAI "
                    "model from the Model dropdown, then save."
                ),
            )
            raise ValueError(err_msg)

        max_tokens = resolve_max_tokens(
            spec, runtime_config.get("max_tokens"), self.log_prefix, self.logger
        )
        timeout = positive_int(
            runtime_config.get("timeout", TIMEOUT), "timeout", TIMEOUT
        )
        max_retries = positive_int(
            runtime_config.get("max_retries", DEFAULT_MAX_RETRIES),
            "max_retries",
            DEFAULT_MAX_RETRIES,
            allow_zero=True,
        )

        # The effort is saved against the configured model, but `model` can come
        # from a per-call override. Sending an effort the model does not support is
        # a 400, so fall back to that model's default effort instead.
        effort = params["effort"]
        if not effort:
            self.logger.debug(
                f"{self.log_prefix}: No {EFFORT_FIELD_LABEL} configured; using the "
                f"default effort of model '{model}'."
            )
        if effort and effort not in spec.effort_levels:
            fallback = default_effort_for(spec.effort_levels)
            self.logger.info(
                message=(
                    f"{self.log_prefix}: Effort '{effort}' is not supported by model "
                    f"'{model}'; using '{fallback}' instead."
                ),
                resolution=(
                    f"Select an {EFFORT_FIELD_LABEL} value supported by the model "
                    f"({', '.join(spec.effort_levels)})."
                ),
            )
            effort = fallback
        if not effort:
            effort = default_effort_for(spec.effort_levels)

        headers = self.openai_helper.add_user_agent()
        if params["project_id"]:
            headers[PROJECT_HEADER] = params["project_id"]
        base_url = API_BASE_URLS.get(params["api_region"]) or API_BASE_URLS[
            DEFAULT_API_REGION
        ]

        kwargs = {
            "model": model,
            "api_key": api_key,
            "base_url": base_url,
            "max_tokens": max_tokens,
            "timeout": timeout,
            "max_retries": max_retries,
            # Responses API only: GPT-6 tool calling and the domain-filtered
            # web_search tool exist only there.
            "use_responses_api": True,
            # Do not let OpenAI store CE content as a retrievable response.
            "store": False,
            # With store=False, reasoning items are replayed from their encrypted
            # content on the next tool round instead of being looked up server-side.
            "include": [ENCRYPTED_REASONING_INCLUDE],
            # Atomic, non-streaming turns (same as anthropic_llm): stop reason and
            # usage ride on the final message under Core's astream_events.
            "disable_streaming": True,
            # Pin the AIMessage format the hooks parse; the LC_OUTPUT_VERSION
            # environment variable would otherwise change it silently.
            "output_version": "responses/v1",
            "default_headers": headers,
            # Request-level cap on built-in (web search) calls per response; the
            # equivalent of the Anthropic web_search tool's max_uses.
            "model_kwargs": {"max_tool_calls": MAX_WEB_SEARCH_CALLS},
        }
        if effort:
            kwargs["reasoning"] = {"effort": effort}
        if params["organization_id"]:
            kwargs["organization"] = params["organization_id"]

        self.logger.debug(
            f"{self.log_prefix}: Building LLM runnable for model={model}, "
            f"effort={effort}, max_tokens={max_tokens}, timeout={timeout}, "
            f"max_retries={max_retries}, region={params['api_region']}, "
            f"proxy={'yes' if self._get_proxy_url() else 'no'}, "
            f"ssl_validation={self.ssl_validation}."
        )
        try:
            kwargs["http_client"], kwargs["http_async_client"] = (
                self._build_http_clients(max_retries)
            )
            # Pass other runtime_config keys through, but never let them override
            # a plugin-controlled setting (store, include, reasoning, clients...).
            _handled = {"model", "max_tokens", "timeout", "max_retries"}
            extra = {
                k: v
                for k, v in runtime_config.items()
                if k not in _handled and k not in kwargs
            }
            # Native structured output for Core's AutoStrategy agents (see
            # GPT6_MODEL_PROFILE); a caller-supplied profile still wins.
            extra.setdefault("profile", dict(GPT6_MODEL_PROFILE))
            ignored = sorted(
                k for k in runtime_config if k not in _handled and k in kwargs
            )
            if ignored:
                self.logger.debug(
                    f"{self.log_prefix}: Ignoring runtime_config keys controlled by "
                    f"the plugin: {', '.join(ignored)}."
                )
            return OpenAIChatModel(**extra, **kwargs)
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while initializing the "
                    f"{PLATFORM_NAME} LLM runnable. Error: "
                    f"{self.openai_helper.redact(exp, api_key)}"
                ),
                details=self.openai_helper.redact(
                    traceback.format_exc(), api_key, limit=None
                ),
                resolution=(
                    "Ensure that the API key, model, and proxy/SSL configuration of "
                    "the plugin are correct."
                ),
            )
            raise

    def get_web_search_tool(self):
        """Return the Responses API web_search tool restricted to docs.netskope.com.

        Core appends it to create_agent's tool list (a tool pre-bound in
        get_runnable would be discarded by create_agent's rebind). Sources come
        back as url_citation annotations, which Core's default extract_citations
        reads. Returns None for a model without web search.
        """
        spec = SUPPORTED_MODELS.get((self.configuration or {}).get("model"))
        if not spec or not spec.web_search:
            return None
        return {
            "type": WEB_SEARCH_TOOL_TYPE,
            "filters": {"allowed_domains": list(ALLOWED_DOMAINS)},
            "search_context_size": WEB_SEARCH_CONTEXT_SIZE,
        }

    def get_model_pricing(self, model: Optional[str]) -> Optional[Tuple[float, float]]:
        """Return (input_price, output_price) in $ per 1M tokens, or None.

        Standard-tier list prices for prompts up to 272K input tokens. A regional
        (data residency) endpoint adds 10% for every supported model.
        """
        spec = SUPPORTED_MODELS.get(model)
        if not spec or spec.input_price is None or spec.output_price is None:
            return None
        region = self._get_config_params(self.configuration)["api_region"]
        if region != DEFAULT_API_REGION:
            return (
                round(spec.input_price * REGIONAL_PRICE_UPLIFT, 6),
                round(spec.output_price * REGIONAL_PRICE_UPLIFT, 6),
            )
        return (spec.input_price, spec.output_price)

    def extract_token_usage(self, message) -> dict:
        """Extract input, output and reasoning token counts from a response message.

        Reads LangChain's canonical usage_metadata (reasoning under
        output_token_details.reasoning) and falls back to the raw Responses/Chat
        Completions usage block in response_metadata. output_tokens already
        includes the reasoning tokens, which OpenAI bills as output.
        """
        um = getattr(message, "usage_metadata", None) or {}
        meta = getattr(message, "response_metadata", None) or {}
        raw = (
            (meta.get("token_usage") or meta.get("usage"))
            if isinstance(meta, dict)
            else None
        ) or {}
        thinking = (
            (um.get("output_token_details") or {}).get("reasoning")
            or (raw.get("output_tokens_details") or {}).get("reasoning_tokens")
            or (raw.get("completion_tokens_details") or {}).get("reasoning_tokens")
            or 0
        )
        usage = {
            "input_tokens": um.get("input_tokens")
            or raw.get("input_tokens")
            or raw.get("prompt_tokens")
            or 0,
            "output_tokens": um.get("output_tokens")
            or raw.get("output_tokens")
            or raw.get("completion_tokens")
            or 0,
            "thinking_tokens": thinking,
        }
        self.logger.debug(
            f"{self.log_prefix}: Extracted token usage from the model response.",
            details=f"{usage}",
        )
        return usage

    def classify_error(self, exc: Exception) -> LLMErrorType:
        """Map openai SDK and langchain-openai exceptions to LLMErrorType.

        Only OpenAI-specific exceptions are classified here; everything else goes
        to super().classify_error() (Core's contract), which also handles
        OutputParserException and CE's own redaction failure.
        """
        refusal_error = getattr(
            sys.modules.get("langchain_openai.chat_models.base"),
            "OpenAIRefusalError",
            None,
        )
        if refusal_error is not None and isinstance(exc, refusal_error):
            # The model refused to produce the structured output: deterministic.
            return LLMErrorType.PARSE_ERROR
        if isinstance(
            exc,
            (
                _openai_sdk.LengthFinishReasonError,
                _openai_sdk.ContentFilterFinishReasonError,
            ),
        ):
            # Structured output cut off / filtered: the same request fails again.
            return LLMErrorType.PARSE_ERROR
        if isinstance(exc, _openai_sdk.APITimeoutError):
            return LLMErrorType.TIMEOUT
        if isinstance(exc, _openai_sdk.APIStatusError):
            status_code = getattr(exc, "status_code", None)
            error_code = str(getattr(exc, "code", "") or "")
            error_type = str(getattr(exc, "type", "") or "")
            text = f"{error_code} {exc}".lower()
            if status_code == 429 and (
                error_code in QUOTA_ERROR_CODES or error_type in QUOTA_ERROR_CODES
            ):
                # Credits/spend/usage limit exhausted is not transient. Core has no
                # quota type, so use the closest non-retryable account-level type.
                return LLMErrorType.AUTH_ERROR
            if status_code == 403 and error_code in POLICY_STOP_ERROR_CODES:
                # OpenAI: do not automatically retry a policy-stopped request.
                return LLMErrorType.AUTH_ERROR
            if status_code in (401, 403):
                return LLMErrorType.AUTH_ERROR
            if status_code == 429:
                return LLMErrorType.RATE_LIMIT
            if status_code == 404:
                if any(marker in text for marker in MODEL_ERROR_MARKERS) or (
                    "model" in text
                ):
                    return LLMErrorType.DEPRECATED_MODEL
                # Any other 404 (for example an item id that cannot be resolved)
                # is a bad request, not a retired model.
                return LLMErrorType.CONTEXT_LIMIT_EXCEEDED
            if status_code in (400, 413, 422):
                if any(marker in text for marker in CONTEXT_ERROR_MARKERS):
                    return LLMErrorType.CONTEXT_LIMIT_EXCEEDED
                if any(marker in text for marker in SCHEMA_ERROR_MARKERS):
                    # Older Cores predate this member; fall through there.
                    schema_compilation = getattr(
                        LLMErrorType, "SCHEMA_COMPILATION", None
                    )
                    if schema_compilation is not None:
                        return schema_compilation
                if any(marker in text for marker in MODEL_ERROR_MARKERS):
                    return LLMErrorType.DEPRECATED_MODEL
            if isinstance(exc, _openai_sdk.InternalServerError):
                # Includes 503 server_is_overloaded.
                return LLMErrorType.SERVER_ERROR
        return super().classify_error(exc)

    def classify_stop_reason(self, stop_reason: Optional[str]):
        """Map an OpenAI stop signal to 'truncated' / 'refusal', else None.

        Returns the neutral STRING (not the StopReasonKind enum) so the plugin also
        loads on a Core that predates the enum; StopReasonKind extends str, so the
        gateway's comparisons match either form.
        """
        if not stop_reason:
            return None
        return STOP_REASON_MAP.get(str(stop_reason).lower())

    def cleanup(self, configuration: Optional[dict] = None) -> None:
        """Cleanup before deleting the configuration (nothing to release)."""
        return None
