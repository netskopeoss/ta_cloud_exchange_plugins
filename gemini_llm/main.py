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

Google Gemini LLM provider plugin.

Gives Core a LangChain ChatGoogleGenerativeAI runnable on the Gemini Developer API,
plus the provider-vocabulary hooks (effort field, pricing, error and stop-reason
classification). Mirrors the anthropic_llm plugin; provider specifics stay here so
Core and the UI need no change.
"""

import os
import sys
import traceback
from typing import Dict, List, Optional, Tuple

import httpx

from netskope.common.utils.llm_provider_plugin_base import (
    LLMErrorType,
    PluginBase,
)
from netskope.common.utils.provider_plugin_base import ValidationResult

from .utils.constants import (
    API_BASE_URL,
    API_KEY_HEADER,
    API_VERSION,
    CONTEXT_ERROR_MARKERS,
    DEFAULT_MAX_RETRIES,
    EFFORT_FIELD_DESCRIPTION,
    EFFORT_FIELD_KEY,
    EFFORT_FIELD_LABEL,
    GENERATE_CONTENT_ENDPOINT,
    MODEL_DETAIL_ENDPOINT,
    MODULE_NAME,
    PAID_TIER_CHECK_MODEL,
    PLATFORM_NAME,
    PLUGIN_NAME,
    PLUGIN_VERSION,
    PROBE_MAX_OUTPUT_TOKENS,
    PROBE_PROMPT,
    REQUEST_EXTRA_BODY,
    SCHEMA_ERROR_MARKERS,
    SDK_RETRY_STATUS_CODES,
    STOP_REASON_MAP,
    SUPPORTED_MODELS,
    TIMEOUT,
    VALIDATION_SUCCESS_MESSAGE,
    VALIDATION_TIMEOUT,
    VALIDATION_UNEXPECTED_ERROR_MESSAGE,
)
from .utils.helper import (
    GeminiPluginException,
    GeminiPluginHelper,
    annotate_stop_reason,
    build_docs_search_tool,
    build_no_verify_ssl_context,
    default_effort_for,
    effort_label,
    error_reasons,
    find_api_error,
    is_hard_quota,
    is_invalid_key,
    positive_int,
    resolve_max_tokens,
)

# Prefer the bundled packages in lib/ over whatever is in site-packages.
#
# VERSION LOCK (do not upgrade independently): the vendored langchain-google-genai
# must work with the langchain-core that Core ships (1.5.3 in
# netskope-cloud-threat-exchange/requirements.txt); Core's already-imported
# langchain-core wins regardless of this lib/ prepend. langchain-google-genai 4.3.3
# is the newest release that accepts langchain-core 1.5.3. google-genai 2.8.0 is
# the newest release that works with Core's pydantic 2.11.3 (2.9+ needs 2.12.5;
# 3.x needs httpx2). Its metadata asks for google-auth>=2.48.1 and tenacity<9.2.0
# while Core ships google-auth 2.39.0 and tenacity 9.2.1; the code paths used here
# (API-key auth, HttpRetryOptions) work with both (see tests). Vendor only packages
# Core does not ship (never langchain-core, pydantic, httpx, google-auth, tenacity,
# websockets). From this directory:
#
#   pip install --no-deps --only-binary=:all: --python-version 3.12 \
#       --platform manylinux2014_x86_64 --implementation cp --target ./lib \
#       "langchain-google-genai==4.3.3" "google-genai==2.8.0" "filetype==1.2.0"
#   rm -rf ./lib/bin ./lib/*.dist-info ./lib/google/genai/tests
# (lib/ keeps only the packages' code, the same layout as anthropic_llm/lib.)
_lib_path = os.path.join(os.path.dirname(__file__), "lib")
if os.path.isdir(_lib_path) and _lib_path not in sys.path:
    sys.path.insert(0, _lib_path)


try:
    from google.genai import errors as _genai_errors
    from google.genai import types as _genai_types
    from langchain_google_genai import ChatGoogleGenerativeAI
except Exception as exp:
    raise ValueError(
        "langchain-google-genai and google-genai dependencies are required for the "
        "Google Gemini provider."
    ) from exp


def _supported_model_names() -> str:
    """Return the display names of the supported models, comma separated."""
    return ", ".join(spec.display_name for spec in SUPPORTED_MODELS.values())


class GeminiChatModel(ChatGoogleGenerativeAI):
    """ChatGoogleGenerativeAI adapted to Gemini 4 and to Core's gateway contract.

    The vendored wrapper predates Gemini 4 (it recognises "Gemini 3+" by the text
    "gemini-3" in the model name), and Core's gateway assumes Anthropic-style
    behaviour in a few places. This subclass only:

    - drops candidate_count=1 and the sampling parameters from every request
      (Gemini 4 ignores sampling parameters and Google asks callers to remove
      candidate_count);
    - sends store=false on every request (no request logging in AI Studio) and
      lets the SDK retry only 408/5xx (Core decides about 429s, see
      constants.SDK_RETRY_STATUS_CODES);
    - adds response_metadata["stop_reason"], the only key Core reads;
    - maps ``runnable.max_tokens = N`` (CRE Auto-Mapper) to max_output_tokens;
    - uses "function_calling" when with_structured_output() is called without a
      method, the default Core's structured-repair step is written for. An
      explicit method (the single-shot path's "json_schema") is kept.
    """

    @property
    def max_tokens(self) -> Optional[int]:
        """Alias of max_output_tokens (Core assigns runnable.max_tokens)."""
        return self.max_output_tokens

    @max_tokens.setter
    def max_tokens(self, value: Optional[int]) -> None:
        self.max_output_tokens = value

    def with_structured_output(self, schema, method=None, **kwargs):
        """Return a structured-output runnable; default method is function_calling."""
        return super().with_structured_output(
            schema, method=method or "function_calling", **kwargs
        )

    def _build_base_generation_config(self, stop, **kwargs):
        """Build the generation config without parameters Gemini 4 rejects."""
        config = super()._build_base_generation_config(stop, **kwargs)
        if config.get("candidate_count") == 1:
            config.pop("candidate_count")
        for name in ("temperature", "top_p", "top_k"):
            config.pop(name, None)
        return config

    def _with_request_options(self, kwargs: dict) -> dict:
        """Add the per-request HTTP options (store=false, SDK retry policy)."""
        if kwargs.get("http_options") is not None:
            return kwargs
        options = _genai_types.HttpOptions(
            extra_body=dict(REQUEST_EXTRA_BODY),
            retry_options=_genai_types.HttpRetryOptions(
                attempts=self.max_retries,
                http_status_codes=list(SDK_RETRY_STATUS_CODES),
            ),
        )
        return {**kwargs, "http_options": options}

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        """Generate, then annotate the stop reason."""
        result = super()._generate(
            messages,
            stop=stop,
            run_manager=run_manager,
            **self._with_request_options(kwargs),
        )
        annotate_stop_reason(result)
        return result

    async def _agenerate(self, messages, stop=None, run_manager=None, **kwargs):
        """Generate asynchronously, then annotate the stop reason."""
        result = await super()._agenerate(
            messages,
            stop=stop,
            run_manager=run_manager,
            **self._with_request_options(kwargs),
        )
        annotate_stop_reason(result)
        return result


class GeminiLLMProviderPlugin(PluginBase):
    """Plugin for configuring and exposing a Google Gemini LangChain runnable."""

    def __init__(self, name, *args, **kwargs) -> None:
        """Initialize the Google Gemini provider plugin.

        Args:
            name (str): Name of the plugin configuration.
        """
        super().__init__(name, *args, **kwargs)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{MODULE_NAME} {self.plugin_name}"
        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"
        self.gemini_helper = GeminiPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
        )

    def _get_plugin_info(self) -> tuple:
        """Get plugin name and version from manifest metadata."""
        try:
            manifest_json = GeminiLLMProviderPlugin.metadata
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
        }

    def _validation_error(self, err_msg: str, resolution: str) -> ValidationResult:
        """Log a configuration validation error and return the failed result."""
        self.logger.error(
            message=f"{self.log_prefix}: Validation error occurred. {err_msg}",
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
                "Ensure that a valid Gemini API key is provided in the configuration "
                "parameters.",
            )
        if not isinstance(api_key, str):
            return self._validation_error(
                "Invalid value provided for API Key. It must be a string.",
                "Ensure that a valid Gemini API key is provided in the configuration "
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
                "Select a supported Gemini model from the Model dropdown in the "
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
        return None

    def _get_proxy_url(self) -> Optional[str]:
        """Return the CE proxy URL for the runtime httpx clients, or None."""
        return self.gemini_helper.get_proxy_url(self.proxy, self.use_proxy)

    def get_dynamic_fields(self) -> List[dict]:
        """Return config fields whose options depend on the selected model.

        The manifest "model" field is has_api_call with payload_fields=["model"], so
        changing the model posts the selection here. Returns the
        agentic_effort_calibration choice field with only the levels that model
        supports (labels included), or [] when the model supports none.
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

        1. Local checks: API key, model and effort.
        2. GET /models/{model} (free): proves the key exists and the model is
           visible and supports generateContent. Google notes this alone does not
           prove billing or generation access.
        3. POST /models/{model}:generateContent with a tiny, store=false request:
           proves generation works for this key and model. Neon is paid-tier
           only, so a free-tier key fails here.
        4. For a model that is also on the free tier (Helium, Hydrogen), the same probe
           against PAID_TIER_CHECK_MODEL: a free-tier key fails it, so the plugin
           never runs on a project whose prompts Google may use for its products.
        """
        self.logger.debug(f"{self.log_prefix}: Validating LLM provider parameters.")
        params = self._get_config_params(configuration)
        result = self._validate_parameters(params)
        if result:
            return result

        model = params["model"]
        headers = {
            API_KEY_HEADER: params["api_key"],
            "Content-Type": "application/json",
        }
        proxies = self.proxy if self.use_proxy else None
        try:
            model_details = self.gemini_helper.api_helper(
                logger_msg=f"validating the API key and model '{model}'",
                url=MODEL_DETAIL_ENDPOINT.format(
                    base_url=API_BASE_URL, version=API_VERSION, model=model
                ),
                method="GET",
                headers=headers,
                verify=self.ssl_validation,
                proxies=proxies,
                timeout=VALIDATION_TIMEOUT,
                model=model,
                secret=params["api_key"],
            )
            methods = model_details.get("supportedGenerationMethods") or []
            if methods and "generateContent" not in methods:
                return self._validation_error(
                    f"The selected model '{model}' does not support content "
                    "generation for this API key.",
                    "Select another supported Gemini model.",
                )
            self.logger.debug(
                f"{self.log_prefix}: Successfully fetched the model details of "
                f"'{model}' from {PLATFORM_NAME}."
            )
            probe_response = self.gemini_helper.api_helper(
                logger_msg=f"validating content generation with model '{model}'",
                url=GENERATE_CONTENT_ENDPOINT.format(
                    base_url=API_BASE_URL, version=API_VERSION, model=model
                ),
                method="POST",
                headers=headers,
                json=self._probe_body(model),
                verify=self.ssl_validation,
                proxies=proxies,
                timeout=VALIDATION_TIMEOUT,
                model=model,
                secret=params["api_key"],
            )
            self._log_model_status(model, probe_response)
            if SUPPORTED_MODELS[model].free_tier:
                try:
                    self.gemini_helper.api_helper(
                        logger_msg=(
                            "confirming that the API key belongs to a paid-tier "
                            f"project (probe of the paid-only model "
                            f"'{PAID_TIER_CHECK_MODEL}')"
                        ),
                        url=GENERATE_CONTENT_ENDPOINT.format(
                            base_url=API_BASE_URL,
                            version=API_VERSION,
                            model=PAID_TIER_CHECK_MODEL,
                        ),
                        method="POST",
                        headers=headers,
                        json=self._probe_body(PAID_TIER_CHECK_MODEL),
                        verify=self.ssl_validation,
                        proxies=proxies,
                        timeout=VALIDATION_TIMEOUT,
                        model=PAID_TIER_CHECK_MODEL,
                        secret=params["api_key"],
                    )
                except GeminiPluginException as exp:
                    if exp.status_code is None:
                        raise  # a network failure, reported as such below
                    # Already logged by the helper with details and resolution.
                    display = SUPPORTED_MODELS[model].display_name
                    paid = SUPPORTED_MODELS[PAID_TIER_CHECK_MODEL].display_name
                    return ValidationResult(
                        success=False,
                        message=(
                            f"{display} is also offered on the Gemini free tier, "
                            "where Google may use prompts and responses to improve "
                            "its products, so this plugin accepts only API keys of "
                            "paid-tier projects. This key could not use the "
                            f"paid-tier model {paid}: {exp} Use an API key from a "
                            "Google Cloud project with an active billing account."
                        ),
                        checkpoint=None,
                    )
        except GeminiPluginException as exp:
            # Already logged by the helper with details and resolution.
            return ValidationResult(success=False, message=str(exp), checkpoint=None)
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while validating "
                    "the configuration parameters. Error: "
                    f"{self.gemini_helper.redact(exp, params['api_key'])}"
                ),
                details=self.gemini_helper.redact(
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

    @staticmethod
    def _probe_body(model: str) -> dict:
        """Return the tiny store=false generateContent request used by validate()."""
        levels = SUPPORTED_MODELS[model].effort_levels
        generation_config = {"maxOutputTokens": PROBE_MAX_OUTPUT_TOKENS}
        if levels:
            # The lowest supported thinking level keeps the probe cheap. A
            # MAX_TOKENS finish still proves generation access.
            generation_config["thinkingConfig"] = {"thinkingLevel": levels[0].upper()}
        return {
            "contents": [{"role": "user", "parts": [{"text": PROBE_PROMPT}]}],
            "generationConfig": generation_config,
            **REQUEST_EXTRA_BODY,
        }

    def _log_model_status(self, model: str, response: dict) -> None:
        """Log a notice when Google reports the model as legacy or retiring."""
        status = (response or {}).get("modelStatus") or {}
        stage = str(status.get("modelStage") or "")
        retirement = status.get("retirementTime")
        if stage in ("LEGACY", "RETIRED") or retirement:
            self.logger.info(
                f"{self.log_prefix}: {PLATFORM_NAME} reports model '{model}' as "
                f"{stage or 'scheduled for retirement'}"
                f"{f' (retirement: {retirement})' if retirement else ''}.",
                resolution=(
                    "Select a newer model in the LLM provider configuration before "
                    "the retirement date."
                ),
            )

    def get_runnable(self, runtime_config: Optional[dict] = None):
        """Return the LangChain chat model for this configuration.

        runtime_config overrides: model, max_tokens, timeout and max_retries (SDK
        attempts, including the first) are validated here; any other key passes
        through to ChatGoogleGenerativeAI, but the plugin-controlled settings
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
                    "Ensure that a valid Gemini API key is provided in the "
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
                    "Edit the LLM provider configuration, select a supported Gemini "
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
        )

        # The effort is saved against the configured model, but `model` can come
        # from a per-call override. Gemini 4 requires a thinking level, so fall back
        # to the model's default level when none (or an unsupported one) is set.
        effort = params["effort"]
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
            self.logger.debug(
                f"{self.log_prefix}: No {EFFORT_FIELD_LABEL} configured; using "
                f"'{effort}' for model '{model}'."
            )

        client_args = {}
        proxy_url = self._get_proxy_url()
        if proxy_url:
            client_args["proxy"] = proxy_url
        if not self.ssl_validation:
            client_args["verify"] = build_no_verify_ssl_context()
        user_agent = self.gemini_helper.add_user_agent()["User-Agent"]

        kwargs = {
            "model": model,
            "google_api_key": api_key,
            # Explicit endpoint and version: no environment-driven re-routing.
            "base_url": API_BASE_URL,
            "api_version": API_VERSION,
            "thinking_level": effort,
            "max_output_tokens": max_tokens,
            # Gemini 4 ignores sampling parameters (future models may reject them);
            # the wrapper would otherwise send temperature=0.7 for Gemini 4 names.
            "temperature": None,
            "timeout": timeout,
            "max_retries": max_retries,
            # Lower-case key replaces the LangChain User-Agent.
            "additional_headers": {"user-agent": user_agent},
            "client_args": client_args or None,
            # Atomic, non-streaming turns (same as anthropic_llm): finish reason and
            # usage ride on the final message under Core's astream_events.
            "disable_streaming": True,
        }

        self.logger.debug(
            f"{self.log_prefix}: Building LLM runnable for model={model}, "
            f"thinking_level={effort}, max_output_tokens={max_tokens}, "
            f"timeout={timeout}, sdk_attempts={max_retries}, "
            f"proxy={'yes' if proxy_url else 'no'}, "
            f"ssl_validation={self.ssl_validation}."
        )
        try:
            # Pass other runtime_config keys through, but never let them override
            # a plugin-controlled setting.
            _handled = {"model", "max_tokens", "timeout", "max_retries"}
            extra = {
                k: v
                for k, v in runtime_config.items()
                if k not in _handled and k not in kwargs
            }
            ignored = sorted(
                k for k in runtime_config if k not in _handled and k in kwargs
            )
            if ignored:
                self.logger.debug(
                    f"{self.log_prefix}: Ignoring runtime_config keys controlled by "
                    f"the plugin: {', '.join(ignored)}."
                )
            return GeminiChatModel(**extra, **kwargs)
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while initializing the "
                    f"{PLATFORM_NAME} LLM runnable. Error: "
                    f"{self.gemini_helper.redact(exp, api_key)}"
                ),
                details=self.gemini_helper.redact(
                    traceback.format_exc(), api_key, limit=None
                ),
                resolution=(
                    "Ensure that the API key, model, and proxy/SSL configuration of "
                    "the plugin are correct."
                ),
            )
            raise

    def get_web_search_tool(self):
        """Return a ``web_search`` tool that searches docs.netskope.com only.

        Not Google Search grounding: that has no domain allow-list on the Gemini
        Developer API, needs Google's Search Suggestions shown next to the answer,
        keeps grounded prompts for 30 days, and cannot be mixed with Core's function
        tools on the vendored langchain-google-genai. The plugin searches the
        Netskope documentation itself, through CE's proxy and SSL settings, and
        Gemini calls the tool like any CE tool (see the web search section of
        utils/helper.py). Core calls
        this once per AI feature run, which resets the 5-search budget.
        """
        return build_docs_search_tool(
            self._get_proxy_url(),
            True if self.ssl_validation else build_no_verify_ssl_context(),
            self.logger,
            self.log_prefix,
            self.gemini_helper.add_user_agent().get("User-Agent", "netskope-ce"),
        )

    def get_model_pricing(self, model: Optional[str]) -> Optional[Tuple[float, float]]:
        """Return (input_price, output_price) in $ per 1M tokens, or None.

        Paid-tier Standard prices. Output includes thinking tokens, which is what
        extract_token_usage() reports as output.
        """
        spec = SUPPORTED_MODELS.get(model)
        if not spec or spec.input_price is None or spec.output_price is None:
            return None
        return (spec.input_price, spec.output_price)

    def extract_token_usage(self, message) -> dict:
        """Extract input, output and thinking token counts from a response message.

        langchain-google-genai puts candidates + thoughts tokens in output_tokens
        (Google bills thinking as output) and the thoughts count in
        output_token_details.reasoning.
        """
        um = getattr(message, "usage_metadata", None) or {}
        usage = {
            "input_tokens": um.get("input_tokens") or 0,
            "output_tokens": um.get("output_tokens") or 0,
            "thinking_tokens": (um.get("output_token_details") or {}).get("reasoning")
            or 0,
        }
        self.logger.debug(
            f"{self.log_prefix}: Extracted token usage from the model response.",
            details=f"{usage}",
        )
        return usage

    def classify_error(self, exc: Exception) -> LLMErrorType:
        """Map google-genai (and its httpx transport) errors to LLMErrorType.

        langchain-google-genai re-raises most 4xx errors as
        ChatGoogleGenerativeAIError without a status code; the SDK error with the
        status is on the exception chain, so it is unwrapped first. Everything
        else goes to super().classify_error() (Core's contract).
        """
        api_error = find_api_error(exc, _genai_errors.APIError)
        if api_error is not None:
            code = getattr(api_error, "code", None)
            status = str(getattr(api_error, "status", "") or "")
            message = str(getattr(api_error, "message", "") or "")
            reasons = error_reasons(getattr(api_error, "details", None))
            text = f"{status} {message} {api_error}".lower()
            if is_invalid_key(message, reasons) or code in (401, 403):
                return LLMErrorType.AUTH_ERROR
            if code == 402:
                # Prepaid credits depleted: never succeeds until credits are added.
                return LLMErrorType.AUTH_ERROR
            if code == 400 and status == "FAILED_PRECONDITION":
                # Billing / free tier unavailable in this location.
                return LLMErrorType.AUTH_ERROR
            if code == 404:
                return LLMErrorType.DEPRECATED_MODEL
            if code == 429:
                if is_hard_quota(text):
                    # No quota on this tier, or a daily quota is spent. Core has no
                    # quota type; use the closest non-retryable type.
                    return LLMErrorType.AUTH_ERROR
                return LLMErrorType.RATE_LIMIT
            if any(marker in text for marker in CONTEXT_ERROR_MARKERS):
                return LLMErrorType.CONTEXT_LIMIT_EXCEEDED
            if code == 400 and any(marker in text for marker in SCHEMA_ERROR_MARKERS):
                # Older Cores predate this member; fall through there.
                schema_compilation = getattr(LLMErrorType, "SCHEMA_COMPILATION", None)
                if schema_compilation is not None:
                    return schema_compilation
            if code == 504:
                return LLMErrorType.TIMEOUT
            if isinstance(api_error, _genai_errors.ServerError):
                return LLMErrorType.SERVER_ERROR
            return super().classify_error(api_error)
        if isinstance(exc, httpx.TimeoutException):
            return LLMErrorType.TIMEOUT
        if isinstance(exc, httpx.TransportError):
            # Connection, proxy or TLS failure before any HTTP response: transient
            # network class, retried like a timeout.
            return LLMErrorType.TIMEOUT
        return super().classify_error(exc)

    def classify_stop_reason(self, stop_reason: Optional[str]):
        """Map a Gemini finishReason to 'truncated' / 'refusal', else None.

        Returns the neutral STRING (not the StopReasonKind enum) so the plugin also
        loads on a Core that predates the enum.
        """
        if not stop_reason:
            return None
        return STOP_REASON_MAP.get(str(stop_reason).upper())

    def cleanup(self, configuration: Optional[dict] = None) -> None:
        """Cleanup before deleting the configuration (nothing to release)."""
        return None
