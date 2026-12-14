"""
BSD 3-Clause License.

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

CTO Freshservice Plugin helper module.
"""
import html
import json
import time
import traceback
from base64 import b64encode
from typing import Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse

import requests
from netskope.common.utils import add_user_agent

from . import constants as CONST
from .exceptions import FreshserviceITSMPluginException


# ---------------------------------------------------------------------------
# Pure helper functions (no I/O)
# ---------------------------------------------------------------------------
def normalize_url(value: str) -> Tuple[Optional[str], Optional[str]]:
    """Normalize the user provided Freshservice URL into a base URL.

    Accepts an ``https://`` URL (``https://acme.freshservice.com``), a host
    name (``acme.freshservice.com``) or a bare sub-domain (``acme``).
    Freshservice only accepts HTTPS, so ``http://`` is rejected. Any path
    after the host name is ignored.

    Args:
        value (str): Value entered by the user.

    Returns:
        Tuple[Optional[str], Optional[str]]: (base_url, error_message).
            Exactly one of them is None.
    """
    raw = (value or "").strip() if isinstance(value, str) else ""
    if not raw:
        return None, f"{CONST.URL_LABEL} is a required parameter."
    if raw.lower().startswith("http://"):
        return None, (
            f"Only HTTPS is supported by {CONST.PLATFORM_NAME}. Provide the "
            f"{CONST.URL_LABEL} with 'https://' "
            "(e.g. https://acme.freshservice.com)."
        )
    if "://" not in raw:
        raw = f"https://{raw}"
    try:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return None, f"Invalid {CONST.URL_LABEL} provided."
    if (
        parsed.scheme != CONST.HTTPS_SCHEME
        or not host
        or not CONST.HOSTNAME_REGEX.match(host)
    ):
        return None, f"Invalid {CONST.URL_LABEL} provided."
    if "." not in host:
        host = f"{host}{CONST.FRESHSERVICE_DOMAIN_SUFFIX}"
    return f"{CONST.HTTPS_SCHEME}://{host}", None


def is_valid_email(value: str) -> bool:
    """Check whether the value looks like an email address."""
    return bool(
        isinstance(value, str) and CONST.EMAIL_REGEX.match(value.strip())
    )


def to_html(text: Union[str, int, float, None]) -> str:
    """Convert plain text into safe HTML for Freshservice HTML fields.

    Alert content is attacker influenced (file names, URLs, user agents),
    so it is HTML-escaped before being placed in ``description`` / note
    ``body``. New lines are preserved as ``<br>``.

    Args:
        text: Raw text.

    Returns:
        str: Escaped HTML string.
    """
    if text is None:
        return ""
    escaped = html.escape(str(text), quote=False)
    return escaped.replace("\r\n", "\n").replace("\n", "<br>")


def parse_list_value(value) -> List[str]:
    """Convert a mapped value to a list of non-empty strings.

    Accepts a list, a JSON array string or a comma separated string.
    """
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        text = str(value).strip()
        if not text:
            return []
        items = None
        if text.startswith("["):
            try:
                loaded = json.loads(text)
                if isinstance(loaded, list):
                    items = loaded
            except json.JSONDecodeError:
                items = None
        if items is None:
            items = text.split(",")
    result = []
    for item in items:
        item = str(item).strip()
        if item and item not in result:
            result.append(item)
    return result


def coerce_custom_value(value):
    """Best-effort conversion of a mapped string to a JSON value.

    Only booleans (``true``/``false``), JSON arrays and JSON objects are
    decoded. Everything else (including numbers) is sent as a string.
    """
    if not isinstance(value, str):
        return value
    text = value.strip()
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    if text[:1] in ("[", "{"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return value
    return value


def get_mapped_values(mapping_config, event_field: str) -> List[str]:
    """Return the Freshservice values of a mapping section (e.g. Status).

    Reads the section of the Mapping Configuration ("mapping_config") whose
    event_field is ``event_field``. Cloud Exchange core reverses these
    values in plugin_to_ce_task_map (netskope/integrations/itsm/utils/
    custom_mapping_utils.py) to turn a synced value into a CE value.

    Args:
        mapping_config: "mapping_config" of the configuration.
        event_field (str): event_field of the section, e.g. "status".

    Returns:
        List[str]: Non-empty Freshservice values, in mapping order. Empty
            when the section is missing.
    """
    if not isinstance(mapping_config, dict):
        return []
    values = []
    for section in mapping_config.values():
        if not isinstance(section, dict):
            continue
        if section.get("event_field") != event_field:
            continue
        for item in section.get("mappings") or []:
            if not isinstance(item, dict):
                continue
            for value in item.values():
                if value and value not in values:
                    values.append(value)
    return values


def resolve_enum(
    value,
    id_to_name: Dict[int, str],
    aliases: Optional[Dict[str, int]] = None,
    allow_unknown_ids: bool = False,
) -> Optional[int]:
    """Resolve an enum value given as an id or a (case-insensitive) name.

    Args:
        value: Numeric id (int/str) or the name.
        id_to_name (Dict[int, str]): Known id -> name pairs.
        aliases (Optional[Dict[str, int]]): Extra lower-case name -> id.
        allow_unknown_ids (bool): Accept numeric ids missing from the map
            (used for account specific values such as custom statuses).

    Returns:
        Optional[int]: Resolved id or None when it can not be resolved.
    """
    text = str(value).strip() if value is not None else ""
    if not text:
        return None
    if text.isdigit():
        number = int(text)
        if number in id_to_name or allow_unknown_ids:
            return number
        return None
    lowered = text.lower()
    for key, name in id_to_name.items():
        if str(name).strip().lower() == lowered:
            return key
    if aliases and lowered in aliases:
        return aliases[lowered]
    return None


# ---------------------------------------------------------------------------
# API helper
# ---------------------------------------------------------------------------
class FreshserviceITSMPluginHelper(object):
    """FreshserviceITSMPluginHelper class."""

    def __init__(
        self, logger, log_prefix: str, plugin_name: str, plugin_version: str
    ):
        """Freshservice plugin helper initializer.

        Args:
            logger (logger object): Logger object.
            log_prefix (str): Log prefix.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
        """
        self.log_prefix = log_prefix
        self.logger = logger
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version

    def _add_user_agent(self, headers: Union[Dict, None] = None) -> Dict:
        """Add User-Agent in the headers for Freshservice requests.

        Args:
            headers (Dict): Dictionary containing headers for any request.

        Returns:
            Dict: Dictionary after adding User-Agent.
        """
        if headers and "User-Agent" in headers:
            return headers
        headers = add_user_agent(headers)
        ce_added_agent = headers.get("User-Agent", "netskope-ce")
        user_agent = "{}-{}-{}-v{}".format(
            ce_added_agent,
            CONST.MODULE_NAME.lower(),
            self.plugin_name.lower().replace(" ", "-"),
            self.plugin_version,
        )
        headers.update({"User-Agent": user_agent})
        return headers

    def get_auth_params(self, configuration: Dict) -> Tuple[str, str]:
        """Get the base URL and API key from the configuration.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Tuple[str, str]: (base_url, api_key).

        Raises:
            FreshserviceITSMPluginException: If the URL is invalid.
        """
        auth_params = configuration.get(CONST.AUTH_STEP, {}) or {}
        base_url, error = normalize_url(auth_params.get(CONST.URL_KEY, ""))
        if error:
            raise FreshserviceITSMPluginException(error)
        # The API key is a secret: it is used as provided (not stripped).
        return base_url, auth_params.get(CONST.API_KEY_KEY) or ""

    def basic_auth(self, api_key: str) -> Dict:
        """Generate the Basic Auth header.

        Freshservice uses the API key as the username and any character
        (``X``) as the password.

        Args:
            api_key (str): Freshservice API key.

        Returns:
            Dict: Header dictionary containing Authorization.
        """
        credentials = f"{api_key}:{CONST.BASIC_AUTH_PASSWORD}"
        token = b64encode(credentials.encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {token}"}

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        method: str = "GET",
        params: Optional[Dict] = None,
        data=None,
        files=None,
        headers: Optional[Dict] = None,
        json=None,
        verify=True,
        proxies=None,
        is_handle_error_required=True,
        is_validation=False,
        retry_server_errors: Optional[bool] = None,
        retry: bool = True,
    ):
        """Perform an API request and capture all the possible errors.

        Retry policy:
            * HTTP 429 is retried (honouring ``Retry-After``) for every
              method, since the request was rejected and not processed.
            * HTTP 5xx is retried only for GET/PUT. POST is never retried
              on 5xx to avoid creating duplicate tickets or notes.
              ``retry_server_errors=False`` disables it for optional
              lookups that must not stall the caller.
            * ``retry=False`` disables every retry. It is used for calls
              made from the CE UI (validation, queues, mapping fields), so
              that the UI never waits on a retry.

        Args:
            logger_msg (str): Logger message.
            url (str): API endpoint.
            method (str): HTTP method.
            params (Dict, optional): Query parameters.
            data (Any, optional): Raw request body.
            files (Any, optional): Files to upload.
            headers (Dict, optional): Request headers.
            json (optional): JSON payload.
            verify (bool, optional): Verify SSL. Defaults to True.
            proxies (Dict, optional): Proxies.
            is_handle_error_required (bool, optional): Whether the status
                code should be handled here. Defaults to True.
            is_validation (bool, optional): Whether the request is part of
                configuration validation (no retries, shorter errors).
            retry_server_errors (bool, optional): Override the 5xx retry
                default. It can only switch retries off; POST is never
                retried on 5xx.
            retry (bool, optional): False to never retry (calls made from
                the CE UI). Defaults to True.

        Returns:
            dict | requests.Response: Parsed JSON when error handling is
                enabled, otherwise the raw response.
        """
        method = method.upper()
        try:
            headers = self._add_user_agent(headers or {})
            debug_log_msg = (
                f"{self.log_prefix}: API Request for {logger_msg}. "
                f"Endpoint: {method} {url}"
            )
            if params:
                debug_log_msg += f", params: {params}."
            self.logger.debug(debug_log_msg)

            retry_server_errors = (
                method in CONST.RETRYABLE_SERVER_ERROR_METHODS
                and retry_server_errors is not False
            )
            for retry_counter in range(CONST.MAX_API_CALLS):
                response = requests.request(
                    url=url,
                    method=method,
                    params=params,
                    data=data,
                    headers=headers,
                    verify=verify,
                    proxies=proxies,
                    json=json,
                    files=files,
                    timeout=CONST.REQUEST_TIMEOUT,
                )
                status_code = response.status_code
                self.logger.debug(
                    f"{self.log_prefix}: Received API Response for "
                    f"{logger_msg}. Status Code={status_code}."
                )
                is_rate_limited = status_code == 429
                is_server_error = (
                    500 <= status_code <= 599 and retry_server_errors
                )
                if (
                    not (is_rate_limited or is_server_error)
                    or is_validation
                    or not retry
                ):
                    return (
                        self.handle_error(response, logger_msg, is_validation)
                        if is_handle_error_required
                        else response
                    )

                api_err_msg = self.truncate_response(response.text)
                reason = (
                    "API rate limit exceeded"
                    if is_rate_limited
                    else "HTTP server error occurred"
                )
                resolution = (
                    CONST.RESOLUTION_RATE_LIMIT
                    if is_rate_limited
                    else CONST.RESOLUTION_SERVER_ERROR
                )
                base_msg = (
                    f"Error occurred while {logger_msg}. Received exit "
                    f"code {status_code}, {reason}."
                )
                if retry_counter == CONST.MAX_API_CALLS - 1:
                    err_msg = f"{base_msg} Maximum retries exceeded."
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        details=api_err_msg,
                        resolution=resolution,
                    )
                    raise FreshserviceITSMPluginException(
                        err_msg, status_code=status_code
                    )
                if is_rate_limited:
                    wait_time = self._get_retry_after(response)
                    if wait_time > CONST.MAX_RETRY_AFTER:
                        err_msg = (
                            f"{base_msg} The Retry-After value of "
                            f"{wait_time} second(s) is greater than the "
                            "maximum wait time of "
                            f"{CONST.MAX_RETRY_AFTER} second(s)."
                        )
                        self.logger.error(
                            message=f"{self.log_prefix}: {err_msg}",
                            details=api_err_msg,
                            resolution=resolution,
                        )
                        raise FreshserviceITSMPluginException(
                            err_msg, status_code=status_code
                        )
                else:
                    wait_time = CONST.SERVER_ERROR_WAIT_TIME * (
                        retry_counter + 1
                    )
                retries_left = CONST.MAX_API_CALLS - 1 - retry_counter
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: {base_msg} Retrying after "
                        f"{wait_time} second(s). {retries_left} retries "
                        "remaining."
                    ),
                    details=api_err_msg,
                    resolution=resolution,
                )
                time.sleep(wait_time)
        except FreshserviceITSMPluginException:
            raise
        except requests.exceptions.ReadTimeout as error:
            self._raise_request_error(
                f"Error occurred while {logger_msg}. Read timeout error "
                "occurred.",
                error,
                CONST.RESOLUTION_READ_TIMEOUT,
                CONST.VALIDATION_TIMEOUT_MESSAGE if is_validation else None,
            )
        except requests.exceptions.ProxyError as error:
            self._raise_request_error(
                f"Error occurred while {logger_msg}. Proxy error occurred.",
                error,
                CONST.RESOLUTION_PROXY,
                CONST.VALIDATION_PROXY_MESSAGE if is_validation else None,
            )
        except requests.exceptions.ConnectionError as error:
            self._raise_request_error(
                f"Error occurred while {logger_msg}. Unable to establish "
                f"connection with {CONST.PLATFORM_NAME}.",
                error,
                CONST.RESOLUTION_CONNECTION,
                (
                    CONST.VALIDATION_CONNECTION_MESSAGE
                    if is_validation
                    else None
                ),
            )
        except requests.HTTPError as error:
            self._raise_request_error(
                f"Error occurred while {logger_msg}. HTTP error occurred.",
                error,
                CONST.RESOLUTION_UNEXPECTED,
                CONST.VALIDATION_UNEXPECTED_MESSAGE if is_validation else None,
            )
        except Exception as error:
            self._raise_request_error(
                f"Error occurred while {logger_msg}.",
                error,
                CONST.RESOLUTION_UNEXPECTED,
                CONST.VALIDATION_UNEXPECTED_MESSAGE if is_validation else None,
            )

    def _raise_request_error(
        self,
        err_msg: str,
        error: Exception,
        resolution: str,
        validation_msg: str = None,
    ):
        """Log a failed request and raise the plugin exception.

        Args:
            err_msg (str): Log message, starting with "Error occurred while".
            error (Exception): Exception raised by the request.
            resolution (str): Resolution shown with the log.
            validation_msg (str): Message raised instead of ``err_msg`` on
                validation, shown on the configuration screen.

        Raises:
            FreshserviceITSMPluginException: Always.
        """
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg} Error: {error}",
            details=traceback.format_exc(),
            resolution=resolution,
        )
        raise FreshserviceITSMPluginException(validation_msg or err_msg)

    @staticmethod
    def truncate_response(text) -> str:
        """Return an API response cut to the size kept in error details.

        Response bodies can be large (HTML error pages) and can echo
        ticket content, so only the beginning is logged.
        """
        text = str(text or "")
        if len(text) > CONST.MAX_LOG_RESPONSE_CHARS:
            return f"{text[:CONST.MAX_LOG_RESPONSE_CHARS]}... (truncated)"
        return text

    @staticmethod
    def _get_retry_after(response: requests.models.Response) -> int:
        """Read the Retry-After header (seconds) with a safe default."""
        try:
            value = int(float(response.headers.get("Retry-After", "")))
            return max(value, 1)
        except (TypeError, ValueError):
            return CONST.DEFAULT_WAIT_TIME

    def parse_response(
        self,
        response: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
    ):
        """Return the JSON body of a response.

        Args:
            response (Response): Response object.
            logger_msg (str): Logger message.
            is_validation (bool): Whether this is a validation request.

        Returns:
            Any: Response JSON.
        """
        try:
            return response.json()
        except json.JSONDecodeError as error:
            error_text = str(error)
            err_msg = (
                f"Error occurred while {logger_msg}. Invalid JSON response "
                f"received from {CONST.PLATFORM_NAME}."
            )
        except Exception as error:
            error_text = str(error)
            err_msg = (
                f"Error occurred while {logger_msg}. Unable to parse the "
                f"response received from {CONST.PLATFORM_NAME}."
            )
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg} Error: {error_text}",
            details=(
                f"API response: {self.truncate_response(response.text)}"
            ),
            resolution=CONST.RESOLUTION_INVALID_RESPONSE,
        )
        raise FreshserviceITSMPluginException(
            CONST.VALIDATION_INVALID_RESPONSE_MESSAGE
            if is_validation
            else err_msg
        )

    @staticmethod
    def extract_error_details(response: requests.models.Response) -> str:
        """Extract a short, human readable reason from an error response.

        The Freshservice error body is expected to carry a ``description``
        and an ``errors`` list of ``{field, message, code}`` objects. The
        format is parsed defensively; an empty string is returned when the
        body does not look like that.
        """
        try:
            body = response.json()
        except Exception:
            return ""
        if not isinstance(body, dict):
            return ""
        parts = []
        errors = body.get("errors")
        if isinstance(errors, list):
            for error in errors:
                if isinstance(error, dict):
                    field = error.get("field")
                    message = error.get("message") or error.get("code")
                    if field and message:
                        parts.append(f"{field}: {message}")
                    elif message:
                        parts.append(str(message))
                elif error:
                    parts.append(str(error))
        description = body.get("description") or body.get("message")
        if description and isinstance(description, str):
            parts.insert(0, description)
        return "; ".join(parts)

    @staticmethod
    def get_error_fields(response: requests.models.Response) -> List[str]:
        """Return the field names listed in a validation error response.

        Freshservice answers a failed validation with
        ``{"errors": [{"field": "...", "message": "...", "code": "..."}]}``.
        """
        try:
            errors = response.json().get("errors")
        except Exception:
            return []
        if not isinstance(errors, list):
            return []
        return [
            str(error.get("field"))
            for error in errors
            if isinstance(error, dict) and error.get("field")
        ]

    def handle_error(
        self,
        resp: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
    ):
        """Handle the different HTTP response codes.

        Args:
            resp (Response): Response returned from the API call.
            logger_msg (str): Logger message.
            is_validation (bool): Whether the call is from validation.

        Returns:
            dict: Response JSON for 2xx responses (``{}`` for 204).

        Raises:
            FreshserviceITSMPluginException: For any non-2xx response.
        """
        status_code = resp.status_code
        if status_code == 204:
            return {}
        if 200 <= status_code < 300:
            return self.parse_response(
                response=resp,
                logger_msg=logger_msg,
                is_validation=is_validation,
            )

        is_server_error = 500 <= status_code <= 599
        reason = (
            "HTTP server error occurred"
            if is_server_error
            else CONST.HTTP_ERROR_REASONS.get(status_code, "HTTP error")
        )
        err_msg = (
            f"Error occurred while {logger_msg}. Received exit code "
            f"{status_code}, {reason}."
        )
        if is_server_error:
            resolution = CONST.RESOLUTION_SERVER_ERROR
        elif is_validation:
            resolution = CONST.VALIDATION_STATUS_RESOLUTIONS.get(
                status_code, CONST.RESOLUTION_URL
            )
        else:
            resolution = CONST.STATUS_RESOLUTIONS.get(
                status_code, CONST.RESOLUTION_UNEXPECTED
            )

        if is_validation:
            # The raised message is shown on the configuration screen.
            raise_msg = CONST.VALIDATION_ERROR_MESSAGES.get(
                status_code,
                f"Received exit code {status_code}, {reason}.",
            )
            err_msg = f"Error occurred while {logger_msg}. {raise_msg}"
        else:
            details = self.extract_error_details(resp)
            if details:
                err_msg = f"{err_msg} Reason: {details}."
            raise_msg = err_msg
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=f"API response: {self.truncate_response(resp.text)}",
            resolution=resolution,
        )
        raise FreshserviceITSMPluginException(
            raise_msg, status_code=status_code
        )
