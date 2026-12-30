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

CTE Palo Alto Networks Cortex XDR plugin helper module.
"""

import hashlib
import json
import secrets
import string
import time
import traceback
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple, Union

import requests
from netskope.common.utils import add_user_agent

from .constants import (
    DEFAULT_WAIT_TIME,
    MAX_API_CALLS,
    MAX_WAIT_TIME,
    MODULE_NAME,
    NON_RETRYABLE_STATUS_CODES,
    PLATFORM_NAME,
    REQUEST_TIMEOUT,
    RETRACTION,
)


class PaloAltoNetworksCortexXDRPluginException(Exception):
    """Palo Alto Networks Cortex XDR plugin custom exception class."""

    def __init__(self, message: str = "", status_code: int = None):
        """Initialize the exception.

        Args:
            message (str): Error message.
            status_code (int): HTTP status code, when the error came
                from an API response.
        """
        super().__init__(message)
        self.status_code = status_code


class PaloAltoNetworksCortexXDRPluginHelper(object):
    """Helper class for Cortex XDR API calls and authentication."""

    def __init__(
        self, logger, log_prefix: str, plugin_name: str, plugin_version: str
    ):
        """Initialize the helper.

        Args:
            logger (logger object): Logger object.
            log_prefix (str): Log prefix.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
        """
        self.logger = logger
        self.log_prefix = log_prefix
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version

    def _add_user_agent(self, headers: Union[Dict, None] = None) -> Dict:
        """Add the plugin User-Agent to the request headers.

        Args:
            headers (Dict): Request headers.

        Returns:
            Dict: Headers with the User-Agent added.
        """
        if headers and "User-Agent" in headers:
            return headers
        headers = add_user_agent(headers)
        ce_added_agent = headers.get("User-Agent", "netskope-ce")
        user_agent = "{}-{}-{}-v{}".format(
            ce_added_agent,
            MODULE_NAME.lower(),
            self.plugin_name.lower().replace(" ", "-"),
            self.plugin_version,
        )
        headers.update({"User-Agent": user_agent})
        return headers

    def get_config_params(self, configuration: Dict) -> Tuple:
        """Read the connection parameters from the configuration.

        Text values are stripped. The API key is a secret and is
        returned as it is.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Tuple: Base URL, API key ID, API key and auth method.
        """
        return (
            (configuration.get("base_url") or "").strip().rstrip("/"),
            (configuration.get("api_key_id") or "").strip(),
            configuration.get("api_key"),
            (configuration.get("auth_method") or "").strip(),
        )

    def build_url(self, endpoint: str, configuration: Dict) -> str:
        """Build the full API URL.

        Args:
            endpoint (str): API endpoint path.
            configuration (Dict): Plugin configuration.

        Returns:
            str: Full URL.
        """
        base_url, *_ = self.get_config_params(configuration)
        return f"{base_url}{endpoint}"

    def get_auth_headers(self, configuration: Dict) -> Dict:
        """Build the Cortex XDR API key headers.

        Cortex has one API key method with two signing modes. The
        Advanced mode signs a fresh nonce and timestamp, so it must be
        built again for every request attempt.

        Args:
            configuration (Dict): Plugin configuration.

        Raises:
            PaloAltoNetworksCortexXDRPluginException: For an unknown
                authentication method.

        Returns:
            Dict: Request headers.
        """
        _, api_key_id, api_key, auth_method = self.get_config_params(
            configuration
        )
        headers = {"Content-Type": "application/json"}
        if auth_method == "standard":
            headers.update(
                {"x-xdr-auth-id": str(api_key_id), "Authorization": api_key}
            )
            return headers
        if auth_method == "advanced":
            nonce = "".join(
                secrets.choice(string.ascii_letters + string.digits)
                for _ in range(64)
            )
            timestamp = int(datetime.now(timezone.utc).timestamp()) * 1000
            auth_key = f"{api_key}{nonce}{timestamp}".encode("utf-8")
            headers.update(
                {
                    "x-xdr-timestamp": str(timestamp),
                    "x-xdr-nonce": nonce,
                    "x-xdr-auth-id": str(api_key_id),
                    "Authorization": hashlib.sha256(auth_key).hexdigest(),
                }
            )
            return headers
        err_msg = "Invalid Authentication Method found in the configuration."
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            resolution="Select Standard or Advanced as Authentication Method.",
        )
        raise PaloAltoNetworksCortexXDRPluginException(err_msg)

    def _get_retry_after(self, headers) -> Optional[int]:
        """Read the Retry-After header in seconds.

        Args:
            headers: Response headers.

        Returns:
            Optional[int]: Seconds to wait (max 300), or None when the
                header is missing or not a number.
        """
        retry_after = (headers or {}).get("Retry-After")
        try:
            return min(max(int(retry_after), 0), MAX_WAIT_TIME)
        except (TypeError, ValueError):
            return None

    def _get_wait_time(self, response) -> int:
        """Get how long to wait before the next attempt.

        Uses Retry-After when present (capped at MAX_WAIT_TIME), else
        DEFAULT_WAIT_TIME.

        Args:
            response: Response object.

        Returns:
            int: Seconds to wait.
        """
        retry_after = self._get_retry_after(response.headers)
        if retry_after is not None:
            return retry_after
        return DEFAULT_WAIT_TIME

    @staticmethod
    def _is_retryable(status_code: int) -> bool:
        """Check if a status code should be retried.

        Args:
            status_code (int): HTTP status code.

        Returns:
            bool: True for 429 and 5xx, except Cortex's 599.
        """
        if status_code in NON_RETRYABLE_STATUS_CODES:
            return False
        return status_code == 429 or 500 <= status_code < 600

    def _raise_retries_exhausted(self, response, logger_msg: str):
        """Log and raise when no retries are left.

        Args:
            response: Last response object.
            logger_msg (str): Operation text.

        Raises:
            PaloAltoNetworksCortexXDRPluginException: Always.
        """
        err_msg = (
            f"Received status code {response.status_code} while "
            f"{logger_msg}. No retries left."
        )
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=f"API response: {response.text}",
            resolution=(
                f"Try again later. If it keeps failing, check that the "
                f"{PLATFORM_NAME} tenant is working."
            ),
        )
        raise PaloAltoNetworksCortexXDRPluginException(
            err_msg, status_code=response.status_code
        )

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        method: str = "GET",
        configuration: Dict = None,
        params: Dict = None,
        json: Union[Dict, list] = None,
        verify: bool = True,
        proxies: Dict = None,
        is_handle_error_required: bool = True,
        is_validation: bool = False,
        is_retraction: bool = False,
    ):
        """Call the Cortex XDR API with retry and error handling.

        Args:
            logger_msg (str): Operation text, e.g. "fetching cases".
            url (str): Full API URL.
            method (str): HTTP method.
            configuration (Dict): Plugin configuration, for auth headers.
            params (Dict): Query parameters.
            json (Union[Dict, list]): JSON body.
            verify (bool): SSL validation flag.
            proxies (Dict): Proxy settings.
            is_handle_error_required (bool): Parse and check the
                response when True, else return the raw response.
            is_validation (bool): True when called from validate().
                Retries are skipped and messages focus on settings.
            is_retraction (bool): True when called from a retraction
                path.

        Raises:
            PaloAltoNetworksCortexXDRPluginException: On any failure.

        Returns:
            Union[Dict, requests.Response]: Parsed JSON or raw response.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = f"{self.log_prefix} [{RETRACTION}]"
        try:
            self.logger.debug(
                f"{self.log_prefix}: API request for {logger_msg}. "
                f"Endpoint: {method} {url}"
            )
            for retry_count in range(MAX_API_CALLS):
                headers = self._add_user_agent(
                    self.get_auth_headers(configuration or {})
                )
                response = requests.request(
                    url=url,
                    method=method,
                    params=params,
                    json=json,
                    headers=headers,
                    verify=verify,
                    proxies=proxies,
                    timeout=REQUEST_TIMEOUT,
                )
                status_code = response.status_code
                self.logger.debug(
                    f"{self.log_prefix}: Received API response for "
                    f"{logger_msg}. Status code: {status_code}."
                )
                if not is_validation and self._is_retryable(status_code):
                    if retry_count == MAX_API_CALLS - 1:
                        self._raise_retries_exhausted(response, logger_msg)
                    wait_time = self._get_wait_time(response)
                    self.logger.info(
                        f"{self.log_prefix}: Received status code "
                        f"{status_code} while {logger_msg}. Retrying in "
                        f"{wait_time} second(s). "
                        f"{MAX_API_CALLS - 1 - retry_count} retry(s) left."
                    )
                    time.sleep(wait_time)
                    continue
                if is_handle_error_required:
                    return self.handle_error(
                        response, logger_msg, is_validation
                    )
                return response
        except PaloAltoNetworksCortexXDRPluginException:
            raise
        except requests.exceptions.ReadTimeout as error:
            err_msg = f"Request timed out while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                resolution=(
                    f"Check that the {PLATFORM_NAME} server is reachable "
                    "and try again."
                ),
            )
            raise PaloAltoNetworksCortexXDRPluginException(err_msg)
        except requests.exceptions.ProxyError as error:
            err_msg = f"Proxy error occurred while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                resolution=(
                    "Check the proxy settings and that the proxy server "
                    "is reachable."
                ),
            )
            raise PaloAltoNetworksCortexXDRPluginException(err_msg)
        except requests.exceptions.ConnectionError as error:
            err_msg = (
                f"Unable to connect to {PLATFORM_NAME} while {logger_msg}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                resolution=(
                    "Check the Base URL and that the server is reachable "
                    "from Cloud Exchange."
                ),
            )
            raise PaloAltoNetworksCortexXDRPluginException(err_msg)
        except requests.HTTPError as error:
            err_msg = f"HTTP error occurred while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                resolution="Check the configuration parameters.",
            )
            raise PaloAltoNetworksCortexXDRPluginException(err_msg)
        except Exception as error:
            err_msg = f"Unexpected error occurred while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
            )
            raise PaloAltoNetworksCortexXDRPluginException(err_msg)

    def parse_response(
        self,
        response: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
    ):
        """Return the JSON body of a response.

        Args:
            response (requests.models.Response): Response object.
            logger_msg (str): Operation text.
            is_validation (bool): True when called from validate().

        Raises:
            PaloAltoNetworksCortexXDRPluginException: When the body is
                not valid JSON.

        Returns:
            Any: Parsed JSON.
        """
        try:
            return response.json()
        except json.JSONDecodeError as error:
            err_msg = f"Invalid JSON response received while {logger_msg}."
            if is_validation:
                err_msg = (
                    "Invalid JSON response received. Check the Base URL."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=f"API response: {response.text}",
                resolution=(
                    f"Check that the Base URL points to the {PLATFORM_NAME} "
                    "API."
                ),
            )
            raise PaloAltoNetworksCortexXDRPluginException(err_msg)
        except Exception as error:
            err_msg = (
                f"Unexpected error occurred while reading the response "
                f"for {logger_msg}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
            )
            raise PaloAltoNetworksCortexXDRPluginException(err_msg)

    def handle_error(
        self,
        resp: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
    ):
        """Check the status code and return the parsed response.

        Args:
            resp (requests.models.Response): Response object.
            logger_msg (str): Operation text.
            is_validation (bool): True when called from validate().

        Raises:
            PaloAltoNetworksCortexXDRPluginException: For any status code
                other than 2xx.

        Returns:
            Dict: Parsed JSON for 200/201/202, empty dict for 204.
        """
        status_code = resp.status_code
        if status_code in (200, 201, 202):
            return self.parse_response(resp, logger_msg, is_validation)
        if status_code == 204:
            return {}
        error_dict = {
            400: "Bad request",
            401: "Unauthorized access",
            403: "Access forbidden",
            404: "Resource not found",
            599: f"{PLATFORM_NAME} rejected the request",
        }
        if is_validation:
            error_dict.update(
                {
                    400: "Bad request. Check the Base URL",
                    401: (
                        "Unauthorized access. Check the API Key, API Key ID "
                        "and Authentication Method"
                    ),
                    403: (
                        "Access forbidden. Check the permissions of the "
                        "API Key"
                    ),
                    404: "Resource not found. Check the Base URL",
                }
            )
        resolution_dict = {
            400: "Check the Base URL and the configuration parameters.",
            401: (
                "Check the API Key, API Key ID and Authentication Method."
            ),
            403: (
                "Give the API Key a role that can read cases and edit IOC "
                "rules."
            ),
            404: "Check the Base URL.",
            599: "Check the filters sent in the request.",
        }
        if status_code in error_dict:
            err_msg = f"Received status code {status_code}. "
            err_msg += f"{error_dict[status_code]}."
            resolution = resolution_dict[status_code]
        elif 400 <= status_code < 500:
            err_msg = f"Received status code {status_code}. HTTP client error."
            resolution = "Check the configuration parameters."
        elif 500 <= status_code < 600:
            err_msg = f"Received status code {status_code}. HTTP server error."
            resolution = f"Check that the {PLATFORM_NAME} tenant is working."
        else:
            err_msg = f"Received status code {status_code}. HTTP error."
            resolution = "Check the configuration parameters."
        if not is_validation:
            err_msg = f"{err_msg[:-1]} while {logger_msg}."
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=f"API response: {resp.text}",
            resolution=resolution,
        )
        raise PaloAltoNetworksCortexXDRPluginException(
            err_msg, status_code=status_code
        )


def get_model_fields(model) -> set:
    """Get the field names of a pydantic model.

    Works with pydantic v2 (model_fields) and v1 (__fields__), so the
    same check runs on every supported CE version.

    Args:
        model: Pydantic model class.

    Returns:
        set: Field names.
    """
    fields = getattr(model, "model_fields", None)
    if fields is None:
        fields = getattr(model, "__fields__", None) or {}
    return set(fields)
