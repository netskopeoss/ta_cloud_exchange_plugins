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

Helper module for the OpenAI LLM provider plugin.

Holds the plugin exception, the requests-based API helper used by validate(), and
the SDK-independent helpers main.py shares (effort, output budget, stop reason).
Runtime chat turns do not go through the API helper: the openai SDK inside
langchain_openai.ChatOpenAI sends them, retries them on its own, and Core's agent
middleware retries again. Validation requests are therefore single attempts that
fail fast with a status-specific message.
"""

import os
import re
import traceback
from typing import Dict, Optional, Sequence, Tuple, Union

import requests

from netskope.common.utils import add_user_agent

from .constants import (
    DEFAULT_EFFORT,
    EFFORT_LABELS,
    MAX_ERROR_TEXT_LENGTH,
    MAX_TOKENS_ENV_VAR,
    MODULE_NAME,
    ORG_MISMATCH_ERROR_CODES,
    PLATFORM_NAME,
    POLICY_STOP_ERROR_CODES,
    PROJECT_MISMATCH_ERROR_CODES,
    PROXY_AUTH_FAILED_MARKER,
    QUOTA_ERROR_CODES,
    REGION_MISMATCH_ERROR_CODES,
    REGION_MISMATCH_MARKERS,
    VALIDATION_TIMEOUT,
)

# Anything that looks like an OpenAI secret key. OpenAI echoes a partly masked key
# in some 401 messages; mask whatever remains so no key fragment reaches a log or
# the UI.
_OPENAI_KEY_PATTERN = re.compile(r"sk-[A-Za-z0-9_\-*]{4,}")


class OpenAIPluginException(Exception):
    """OpenAI LLM provider plugin exception.

    Carries the HTTP status (when a response was received) and the provider error
    code, so callers can react to the actual failure.
    """

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        error_code: Optional[str] = None,
    ):
        """Initialize the exception.

        Args:
            message (str): User-facing error message.
            status_code (int, optional): HTTP status code, if any.
            error_code (str, optional): Provider error code, if any.
        """
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


def effort_label(level: str) -> str:
    """Return the display label for an effort level token."""
    if level in EFFORT_LABELS:
        return EFFORT_LABELS[level]
    return level.capitalize() if level else level


def default_effort_for(levels: Sequence[str]) -> Optional[str]:
    """Return the effort to pre-select: DEFAULT_EFFORT, else the highest level."""
    if not levels:
        return None
    if DEFAULT_EFFORT in levels:
        return DEFAULT_EFFORT
    return levels[-1]


def positive_int(value, name: str, default: int, *, allow_zero: bool = False) -> int:
    """Validate a numeric runtime_config value and raise ValueError on a bad one.

    Returns ``default`` unchanged when the value IS the default (the common
    no-override path). Otherwise coerces to int and enforces > 0 (>= 0 when
    ``allow_zero``), so junk never reaches the SDK as an opaque error.
    """
    if value is default:
        return default
    try:
        coerced = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"'{name}' must be an integer, got {value!r}.")
    if coerced < 0 or (coerced == 0 and not allow_zero):
        raise ValueError(
            f"'{name}' must be a {'non-negative' if allow_zero else 'positive'} "
            f"integer, got {coerced}."
        )
    return coerced


def resolve_max_tokens(spec, runtime_value, log_prefix: str, logger) -> int:
    """Resolve a turn's output budget: env > runtime_config > per-model default.

    Every source is clamped to the model's ``max_tokens_ceiling``:
      1. AI_COPILOT_MAX_TOKENS: the deployment-wide override. Wins when it is a
         positive integer. A malformed value is logged and ignored.
      2. runtime_config["max_tokens"]: the per-call override.
      3. spec.max_tokens: the per-model default.
    """
    ceiling = spec.max_tokens_ceiling
    env_raw = os.getenv(MAX_TOKENS_ENV_VAR)
    if env_raw not in (None, ""):
        try:
            env_val = int(env_raw)
            if env_val <= 0:
                raise ValueError("must be positive")
        except (TypeError, ValueError):
            logger.info(
                f"{log_prefix}: Ignoring invalid {MAX_TOKENS_ENV_VAR}={env_raw!r} "
                "(expected a positive integer); using the per-turn/model value "
                "instead."
            )
        else:
            if env_val > ceiling:
                logger.info(
                    f"{log_prefix}: {MAX_TOKENS_ENV_VAR}={env_val} exceeds the "
                    f"model's {ceiling}-token ceiling; capping at {ceiling}."
                )
            return min(env_val, ceiling)
    if runtime_value is not None:
        return min(positive_int(runtime_value, "max_tokens", spec.max_tokens), ceiling)
    return min(spec.max_tokens, ceiling)


def _has_refusal(message) -> bool:
    """Return True when a response message carries a refusal content part."""
    additional = getattr(message, "additional_kwargs", None) or {}
    if isinstance(additional, dict) and additional.get("refusal"):
        return True
    content = getattr(message, "content", None)
    if isinstance(content, list):
        return any(
            isinstance(block, dict) and block.get("type") == "refusal"
            for block in content
        )
    return False


def derive_stop_reason(
    message, generation_info: Optional[dict] = None
) -> Optional[str]:
    """Return the raw OpenAI stop signal of a response message, or None.

    Responses API: status "incomplete" carries incomplete_details.reason
    (max_output_tokens / content_filter); a refusal arrives as a refusal content
    part on a "completed" response. Chat Completions: finish_reason.
    """
    meta = getattr(message, "response_metadata", None) or {}
    if not isinstance(meta, dict):
        return None
    status = meta.get("status")
    if status == "incomplete":
        details = meta.get("incomplete_details") or {}
        reason = details.get("reason") if isinstance(details, dict) else None
        return reason or "incomplete"
    if _has_refusal(message):
        return "refusal"
    finish_reason = meta.get("finish_reason") or (generation_info or {}).get(
        "finish_reason"
    )
    return finish_reason or status or None


def annotate_stop_reason(result) -> None:
    """Copy each generation's stop signal into response_metadata["stop_reason"].

    Core's gateway reads the stop reason only from response_metadata["stop_reason"]
    (Anthropic's key) before calling classify_stop_reason(). OpenAI reports it as
    status/incomplete_details or finish_reason, so without this Core never learns
    that a turn was truncated or refused. Never raises: diagnostics must not break
    a turn.
    """
    try:
        for generation in getattr(result, "generations", None) or []:
            message = getattr(generation, "message", None)
            meta = getattr(message, "response_metadata", None)
            if not isinstance(meta, dict) or meta.get("stop_reason"):
                continue
            reason = derive_stop_reason(
                message, getattr(generation, "generation_info", None)
            )
            if reason:
                meta["stop_reason"] = reason
    except Exception:  # noqa: S110 - diagnostics only
        pass


# The model's own citation tokens, wrapped in private-use characters, for example
# "\ue200cite\ue202turn314704search1\ue201". They are meant for OpenAI's own renderer;
# the API sources arrive separately as url_citation annotations. Seen live
# 2026-12-22 in 2 of 32 GPT-6.1 Terra Copilot answers, shown to the admin as raw text.
_CITATION_MARKER_PATTERN = re.compile(" ?\ue200[^\ue200\ue201]*\ue201")
_PRIVATE_USE_MARKER_PATTERN = re.compile("[\ue200-\ue2ff]")
_MARKER_CHARS = ("\ue200", "\ue201", "\ue202")


def _strip_markers(value):
    """Return value with OpenAI citation markers removed from every string in it."""
    if isinstance(value, str):
        if not any(char in value for char in _MARKER_CHARS):
            return value
        return _PRIVATE_USE_MARKER_PATTERN.sub(
            "", _CITATION_MARKER_PATTERN.sub("", value)
        )
    if isinstance(value, list):
        return [_strip_markers(item) for item in value]
    if isinstance(value, dict):
        return {key: _strip_markers(item) for key, item in value.items()}
    return value


def strip_citation_markers(result) -> None:
    """Remove OpenAI citation markers from each generated message, in place.

    Cleans the text content, function-call arguments and the parsed tool calls, so
    neither the Copilot answer (a tool call) nor a json_schema answer (text) carries
    them. Never raises: a cosmetic clean-up must not break a turn.
    """
    try:
        for generation in getattr(result, "generations", None) or []:
            message = getattr(generation, "message", None)
            if message is None:
                continue
            message.content = _strip_markers(message.content)
            for call in getattr(message, "tool_calls", None) or []:
                call["args"] = _strip_markers(call.get("args"))
    except Exception:  # noqa: S110 - cosmetic only
        pass


class OpenAIPluginHelper(object):
    """OpenAI LLM provider plugin helper class."""

    def __init__(self, logger, log_prefix: str, plugin_name: str, plugin_version: str):
        """Initialize the helper.

        Args:
            logger (logger object): CE logger of the plugin instance.
            log_prefix (str): Log prefix.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
        """
        self.logger = logger
        self.log_prefix = log_prefix
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version

    def add_user_agent(self, headers: Union[Dict, None] = None) -> Dict:
        """Add the CE User-Agent to the headers of a third-party request.

        Args:
            headers (Dict): Headers of the request.

        Returns:
            Dict: Headers with the User-Agent added.
        """
        if headers and "User-Agent" in headers:
            return headers
        headers = add_user_agent(header=headers)
        ce_added_agent = headers.get("User-Agent", "netskope-ce")
        user_agent = "{}-{}-{}-v{}".format(
            ce_added_agent,
            MODULE_NAME.lower(),
            self.plugin_name.lower().replace(" ", "-"),
            self.plugin_version,
        )
        headers.update({"User-Agent": user_agent})
        return headers

    @staticmethod
    def get_proxy_url(proxy: Optional[Dict], use_proxy: bool = True) -> Optional[str]:
        """Return the CE proxy URL for HTTPS calls, or None.

        ``proxy`` is the requests-style dict CE builds from its proxy setting
        ({"http": url_or_empty, "https": url_or_empty}). The httpx clients need one
        URL, so prefer "https" (the OpenAI API is HTTPS) and fall back to "http".

        Args:
            proxy (Dict): CE proxy dictionary.
            use_proxy (bool): Whether the proxy is enabled for this plugin.

        Returns:
            str: Proxy URL, or None when no proxy applies.
        """
        if not use_proxy or not isinstance(proxy, dict):
            return None
        return (proxy.get("https") or proxy.get("http") or "").strip() or None

    @staticmethod
    def redact(
        text, secret: Optional[str] = None, limit: Optional[int] = MAX_ERROR_TEXT_LENGTH
    ) -> str:
        """Mask secrets in provider text before it is logged or shown.

        Args:
            text: Text to sanitize.
            secret (str, optional): The configured API key.
            limit (int, optional): Maximum length; None keeps the full text.

        Returns:
            str: Sanitized (and optionally length-limited) text.
        """
        text = "" if text is None else str(text)
        if secret:
            text = text.replace(secret, "********")
        text = _OPENAI_KEY_PATTERN.sub("sk-********", text)
        if limit and len(text) > limit:
            text = text[:limit] + "..."
        return text

    @staticmethod
    def parse_error(response: requests.Response) -> Tuple[str, str, str]:
        """Extract (code, type, message) from an OpenAI error response.

        OpenAI errors look like {"error": {"message", "type", "param", "code"}}.

        Args:
            response (requests.Response): Error response.

        Returns:
            Tuple[str, str, str]: Error code, error type and message ("" if absent).
        """
        try:
            body = response.json()
        except ValueError:
            return "", "", response.text or ""
        error = body.get("error") if isinstance(body, dict) else None
        if not isinstance(error, dict):
            return "", "", response.text or ""
        return (
            str(error.get("code") or ""),
            str(error.get("type") or ""),
            str(error.get("message") or ""),
        )

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        method: str = "GET",
        headers: Optional[Dict] = None,
        json: Optional[Dict] = None,
        params: Optional[Dict] = None,
        verify: bool = True,
        proxies: Optional[Dict] = None,
        timeout: int = VALIDATION_TIMEOUT,
        model: Optional[str] = None,
        secret: Optional[str] = None,
    ) -> Dict:
        """Send one validation request to OpenAI and return the response JSON.

        Makes a single attempt and raises OpenAIPluginException with a
        status-specific, actionable message on failure (already logged here).

        Args:
            logger_msg (str): What the request is for (used in log messages).
            url (str): Request URL.
            method (str): HTTP method.
            headers (Dict): Request headers (User-Agent is added here).
            json (Dict): JSON body.
            params (Dict): Query parameters.
            verify (bool): SSL certificate verification flag.
            proxies (Dict): CE proxy dictionary.
            timeout (int): Request timeout in seconds.
            model (str): Model being validated, for the 404 message.
            secret (str): API key, masked out of any logged provider text.

        Returns:
            Dict: Response JSON (empty dict when the body is not a JSON object).
        """
        headers = self.add_user_agent(dict(headers or {}))
        self.logger.debug(
            f"{self.log_prefix}: API request for {logger_msg}. Endpoint: {method} {url}"
        )
        try:
            response = requests.request(
                method=method,
                url=url,
                headers=headers,
                json=json,
                params=params,
                verify=verify,
                proxies=proxies,
                timeout=timeout,
            )
        except requests.exceptions.ProxyError as error:
            if PROXY_AUTH_FAILED_MARKER in str(error):
                err_msg = (
                    "Proxy authentication failed (HTTP 407). Verify the proxy "
                    "username and password."
                )
                resolution = (
                    "Ensure that the proxy username and password configured in "
                    "Settings > General > Proxy are correct."
                )
            else:
                err_msg = (
                    "Proxy error occurred. Verify the proxy configuration provided."
                )
                resolution = (
                    "Ensure that the proxy configuration is correct and the proxy "
                    "server is reachable."
                )
            self._log_request_error(err_msg, error, resolution, secret)
            raise OpenAIPluginException(err_msg) from error
        except requests.exceptions.SSLError as error:
            err_msg = (
                "SSL certificate verification failed while connecting to "
                f"{PLATFORM_NAME}."
            )
            self._log_request_error(
                err_msg,
                error,
                "Ensure that the CA certificate of any TLS-inspecting proxy is "
                "trusted by Cloud Exchange, or disable SSL validation for this "
                "LLM provider if that is acceptable for your environment.",
                secret,
            )
            raise OpenAIPluginException(err_msg) from error
        except requests.exceptions.Timeout as error:
            # Before ConnectionError: ConnectTimeout subclasses both.
            err_msg = f"Request to {PLATFORM_NAME} timed out after {timeout} seconds."
            self._log_request_error(
                err_msg,
                error,
                f"Ensure that the {PLATFORM_NAME} API is reachable and retry the "
                "validation.",
                secret,
            )
            raise OpenAIPluginException(err_msg) from error
        except requests.exceptions.ConnectionError as error:
            err_msg = (
                f"Unable to establish connection with {PLATFORM_NAME} platform. "
                f"Proxy server or {PLATFORM_NAME} server is not reachable."
            )
            self._log_request_error(
                err_msg,
                error,
                f"Ensure that the {PLATFORM_NAME} API is reachable from Cloud "
                "Exchange and the proxy configuration is correct.",
                secret,
            )
            raise OpenAIPluginException(err_msg) from error
        except requests.exceptions.RequestException as error:
            err_msg = (
                "Unexpected error occurred while performing an API call to "
                f"{PLATFORM_NAME}."
            )
            self._log_request_error(
                err_msg,
                error,
                "Ensure that the configuration parameters are correct.",
                secret,
            )
            raise OpenAIPluginException(err_msg) from error

        self.logger.debug(
            f"{self.log_prefix}: Received API response for {logger_msg}. "
            f"Status code={response.status_code}, "
            f"x-request-id={response.headers.get('x-request-id', 'N/A')}."
        )
        return self.handle_error(response, logger_msg, model=model, secret=secret)

    def handle_error(
        self,
        response: requests.Response,
        logger_msg: str,
        model: Optional[str] = None,
        secret: Optional[str] = None,
    ) -> Dict:
        """Return the response JSON on success, else log and raise a clear error.

        Args:
            response (requests.Response): API response.
            logger_msg (str): What the request was for.
            model (str): Model being validated, for the 404 message.
            secret (str): API key, masked out of any logged provider text.

        Returns:
            Dict: Response JSON (empty dict when the body is not a JSON object).
        """
        status_code = response.status_code
        if 200 <= status_code < 300:
            try:
                body = response.json()
            except ValueError:
                return {}
            return body if isinstance(body, dict) else {}

        error_code, error_type, api_message = self.parse_error(response)
        api_message = self.redact(api_message, secret)
        err_msg, resolution = self._describe_error(
            status_code, error_code, error_type, api_message, model
        )
        details = (
            f"Error code: {error_code or 'N/A'}, type: {error_type or 'N/A'}, "
            f"x-request-id: {response.headers.get('x-request-id', 'N/A')}."
        )
        if api_message:
            details = f"{details} API response: {api_message}"
        self.logger.error(
            message=(
                f"{self.log_prefix}: Validation error occurred while {logger_msg}. "
                f"{err_msg}"
            ),
            details=details,
            resolution=resolution,
        )
        raise OpenAIPluginException(
            err_msg, status_code=status_code, error_code=error_code or None
        )

    @staticmethod
    def _describe_error(
        status_code: int,
        error_code: str,
        error_type: str,
        api_message: str,
        model: Optional[str],
    ) -> Tuple[str, str]:
        """Map an OpenAI error response to a (message, resolution) pair."""
        lowered = api_message.lower()
        if error_code in REGION_MISMATCH_ERROR_CODES or any(
            marker in lowered for marker in REGION_MISMATCH_MARKERS
        ):
            return (
                f"Received exit code {status_code}, The OpenAI project of this API key "
                "is not enabled for the selected API Region.",
                "Select Global as the API Region, or use an API key from an OpenAI "
                "project with data residency in the selected region (see the "
                "project's data residency settings in the OpenAI dashboard).",
            )
        if status_code == 401:
            if error_code in ORG_MISMATCH_ERROR_CODES:
                return (
                    "Received exit code 401, The Organization ID does not match the "
                    "organization of this API key.",
                    "Enter the Organization ID of the organization that owns the API "
                    "key (see the organization settings in the OpenAI dashboard), or "
                    "leave Organization ID empty.",
                )
            if error_code in PROJECT_MISMATCH_ERROR_CODES:
                return (
                    "Received exit code 401, The Project ID does not match the "
                    "project of this API key.",
                    "Enter the Project ID of the project that owns the API key (see "
                    "the project settings in the OpenAI dashboard), or leave Project "
                    "ID empty.",
                )
            if "ip not authorized" in lowered:
                return (
                    "Received exit code 401, The Cloud Exchange IP address is not "
                    "allowed for this OpenAI project or organization.",
                    "Add the Cloud Exchange egress IP address to the IP allowlist of "
                    "the OpenAI project or organization.",
                )
            return (
                "Received exit code 401, Invalid API key provided.",
                "Ensure that a valid OpenAI API key is provided in the configuration "
                "parameters.",
            )
        if status_code == 403:
            if error_code == "unsupported_country_region_territory":
                return (
                    "Received exit code 403, The OpenAI API is not available from "
                    "this country, region or territory.",
                    "Ensure that Cloud Exchange connects to OpenAI from a supported "
                    "location.",
                )
            if error_code in POLICY_STOP_ERROR_CODES:
                return (
                    "Received exit code 403, OpenAI stopped the request under its "
                    "usage policies.",
                    "Review the OpenAI usage policies for the configured project.",
                )
            if "scope" in lowered or "insufficient permissions" in lowered:
                return (
                    "Received exit code 403, The API key does not have the required "
                    "permissions.",
                    "Ensure that the API key has the 'List models: Read' and "
                    "'Responses API: Write' permissions.",
                )
            return (
                "Received exit code 403, Access denied.",
                "Ensure that the API key, Organization ID, Project ID and API Region "
                "belong to the same OpenAI organization and project.",
            )
        if status_code == 404:
            model_text = f"'{model}' " if model else ""
            return (
                f"Received exit code 404, The selected model {model_text}is not "
                "available for this API key.",
                "Ensure that the selected model is enabled for the OpenAI project of "
                "the API key and that the API Region is correct.",
            )
        if status_code == 429:
            if error_code in QUOTA_ERROR_CODES or error_type in QUOTA_ERROR_CODES:
                return (
                    "Received exit code 429, OpenAI credits, spend limit or usage "
                    f"limit exhausted (code: {error_code or error_type}).",
                    "Ensure that the OpenAI organization has credits and that the "
                    "organization, project and API key spend limits are not exhausted.",
                )
            return (
                "Received exit code 429, API rate limit exceeded.",
                "Wait for some time before retrying the validation, or check the "
                "rate limits of the OpenAI project.",
            )
        if status_code == 400:
            detail = f": {api_message}" if api_message else "."
            return (
                f"Received exit code 400, Bad request{detail}",
                "Ensure that the configuration parameters provided are correct.",
            )
        if 500 <= status_code < 600:
            return (
                f"Received exit code {status_code}, {PLATFORM_NAME} server error.",
                f"Ensure that the {PLATFORM_NAME} service is not experiencing an "
                "outage and retry the validation after some time.",
            )
        return (
            f"Received exit code {status_code}, HTTP error.",
            "Ensure that the configuration parameters provided are correct.",
        )

    def _log_request_error(
        self,
        err_msg: str,
        error: Exception,
        resolution: str,
        secret: Optional[str] = None,
    ) -> None:
        """Log a request-level failure (no HTTP response was received)."""
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg} Error: {self.redact(error, secret)}",
            details=self.redact(traceback.format_exc(), secret, limit=None),
            resolution=resolution,
        )
