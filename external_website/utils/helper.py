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

CTE Web Page IOC Scraper Plugin helper module.
"""

import traceback
import time
from typing import Dict, Union
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import requests
from netskope.common.utils import add_user_agent

from .constants import (
    DEFAULT_WAIT_TIME,
    ENABLE_TAGGING_YES,
    MASKED_VALUE,
    MAX_API_CALLS,
    MODULE_NAME,
    PARSING_METHOD_IOC_RECORDS,
    PLATFORM_NAME,
    SENSITIVE_QUERY_PARAMS,
    SOURCE_TYPE_PUBLIC,
    USE_PROXY_RESOLUTION,
    USE_PROXY_YES,
)

PRIVATE_SOURCE_REDIRECT_RESOLUTION = (
    "Ensure that the URL points directly to the raw file. For Gitea, use "
    "http(s)://<host>/<owner>/<repository>/raw/branch/<branch>/<file path>. "
    "For GitHub, use https://api.github.com/repos/<owner>/<repository>/"
    "contents/<file path>?ref=<branch>. If the server redirects HTTP to "
    "HTTPS, use the HTTPS URL."
)


def mask_url(url) -> str:
    """Mask credential query parameter values in a URL for logging.

    Args:
        url (str): URL to mask.

    Returns:
        str: URL with sensitive query parameter values masked.
    """
    if not isinstance(url, str) or "?" not in url:
        return url
    try:
        parsed = urlparse(url)
        query_params = parse_qsl(parsed.query, keep_blank_values=True)
        if not any(
            key.lower() in SENSITIVE_QUERY_PARAMS for key, _ in query_params
        ):
            return url
        masked_query = urlencode(
            [
                (
                    key,
                    MASKED_VALUE
                    if key.lower() in SENSITIVE_QUERY_PARAMS
                    else value,
                )
                for key, value in query_params
            ],
            safe="*",
        )
        return urlunparse(parsed._replace(query=masked_query))
    except Exception:
        return url.split("?", 1)[0]


class WebPageIOCScraperPluginException(Exception):
    """WebPageIOCScraper plugin custom exception class."""

    pass


class WebPageIOCScraperPluginHelper(object):
    """WebPageIOCScraperPluginHelper class.

    Args:
        object (object): Object class.
    """

    def __init__(
        self, logger, log_prefix: str, plugin_name: str, plugin_version: str
    ):
        """Web Page IOC Scraper Plugin Helper initializer.

        Args:
            logger (logger object): Logger object.
            log_prefix (str): log prefix.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
        """
        self.log_prefix = log_prefix
        self.logger = logger
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version

    def _add_user_agent(self, headers: Union[Dict, None] = None) -> Dict:
        """Add User-Agent in the headers for third-party requests.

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
            MODULE_NAME.lower(),
            self.plugin_name.replace(" ", "-").lower(),
            self.plugin_version,
        )
        headers.update({"User-Agent": user_agent})
        return headers

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        method: str = "GET",
        params: Dict = {},
        data=None,
        files=None,
        headers: Dict = {},
        verify=True,
        proxies=None,
        json=None,
        is_handle_error_required=True,
        is_validation=False,
        allow_redirects=True,
        timeout=None,
        is_private_source=False,
    ):
        """API Helper to perform API request on ThirdParty platform \
        and captures all the possible errors for requests.

        Args:
            logger_msg (str): Logger message.
            url (str): API Endpoint.
            method (str): Method for the endpoint.
            params (Dict, optional): Request parameters dictionary.
            Defaults to None.
            data (Any,optional): Data to be sent to API. Defaults to None.
            headers (Dict, optional): Headers for the request. Defaults to {}.
            json (optional): Json payload for request. Defaults to None.
            is_handle_error_required (bool, optional): Does the API helper
            should handle the status codes. Defaults to True.
            is_validation (bool, optional): Does this request coming from
            validate method?. Defaults to False.
            allow_redirects (bool, optional): Whether to follow redirects.
            Defaults to True (requests default).
            timeout (optional): Request timeout in seconds. Defaults to None
            (requests default, no timeout).
            is_private_source (bool, optional): Whether the request targets
            a private repository source. Used for error messages and
            redirect handling. Defaults to False.


        Returns:
            Response|Response JSON: Returns response json if
            is_handle_error_required is True otherwise returns Response object.
        """
        try:
            # Copy so the caller's headers (which may hold the Authorization
            # header) are never mutated by the User-Agent update.
            headers = self._add_user_agent(dict(headers or {}))

            debug_log_msg = (
                f"{self.log_prefix}: API Request for {logger_msg}."
                f" Endpoint: {method} {mask_url(url)}"
            )
            if params:
                debug_log_msg += f", params: {params}."

            self.logger.debug(debug_log_msg)
            for retry_counter in range(MAX_API_CALLS):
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
                    allow_redirects=allow_redirects,
                    timeout=timeout,
                )
                status_code = response.status_code
                self.logger.debug(
                    f"{self.log_prefix}: Received API Response for "
                    f"{logger_msg}. Status Code={status_code}."
                )
                if status_code == 429 and not is_validation:
                    if retry_counter == MAX_API_CALLS - 1:
                        err_msg = (
                            f"Received exit code {status_code}, API rate "
                            f"limit exceeded while {logger_msg}. Max "
                            "retries for rate limit handler exceeded "
                            "hence returning status code 429."
                        )
                        self.logger.error(
                            message=f"{self.log_prefix}: {err_msg}",
                            details=err_msg,
                            resolution=(
                                "Ensure that the configured URL does not "
                                "have strict rate limits or reduce the "
                                "polling frequency."
                            ),
                        )
                        raise WebPageIOCScraperPluginException(err_msg)
                    retry_after = int(response.headers.get("Retry-After", 60))
                    if retry_after > 300:
                        err_msg = (
                            "'Retry-After' value received from "
                            f"response headers while {logger_msg} is greater "
                            f"than 5 minutes hence "
                            f"returning status code {status_code}."
                        )
                        self.logger.error(
                            message=f"{self.log_prefix}: {err_msg}",
                            resolution=(
                                "Ensure that the configured URL's rate limit "
                                "cooldown is within 5 minutes or increase "
                                "the polling interval."
                            ),
                        )
                        raise WebPageIOCScraperPluginException(err_msg)
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Received exit code 429, "
                            f"API rate limit exceeded while {logger_msg}. "
                            f"Retrying after {retry_after} seconds. "
                            f"{MAX_API_CALLS - 1 - retry_counter} "
                            "retries remaining."
                        ),
                        resolution=(
                            "Ensure that the configured URL does not "
                            "have strict rate limits or reduce the "
                            "polling frequency."
                        ),
                    )
                    time.sleep(retry_after)
                elif (500 <= status_code <= 600) and not is_validation:
                    if retry_counter == MAX_API_CALLS - 1:
                        err_msg = (
                            f"Received exit code {status_code}, while "
                            f"{logger_msg}. Max retries for rate limit "
                            "handler exceeded hence returning status"
                            f" code {status_code}."
                        )
                        self.logger.error(
                            message=f"{self.log_prefix}: {err_msg}",
                            details=err_msg,
                            resolution=(
                                "Ensure that the configured URL is accessible "
                                "and the server is running correctly."
                            ),
                        )
                        raise WebPageIOCScraperPluginException(err_msg)

                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Received exit code "
                            f"{status_code}, HTTP server error occurred while "
                            f"{logger_msg}. Retrying after {DEFAULT_WAIT_TIME}"
                            f" seconds. {MAX_API_CALLS - 1 - retry_counter}"
                            " retries remaining."
                        ),
                        resolution=(
                            "Ensure that the configured URL is accessible "
                            "and the server is running correctly."
                        ),
                    )
                    time.sleep(DEFAULT_WAIT_TIME)

                else:
                    return (
                        self.handle_error(
                            response,
                            logger_msg,
                            is_validation,
                            is_private_source=is_private_source,
                        )
                        if is_handle_error_required
                        else response
                    )
        except WebPageIOCScraperPluginException:
            raise
        except requests.exceptions.ProxyError as error:
            err_msg = (
                f"Proxy error occurred while {logger_msg}. Verify the"
                " proxy configuration provided."
            )
            if is_validation:
                err_msg = (
                    "Proxy error occurred. Verify "
                    "the proxy configuration provided."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
                resolution=(
                    "Ensure that the proxy configuration provided is "
                    "correct and the proxy server is reachable."
                    + USE_PROXY_RESOLUTION
                ),
            )
            raise WebPageIOCScraperPluginException(err_msg)
        except requests.exceptions.ConnectionError as error:
            err_msg = (
                f"Unable to establish connection with {PLATFORM_NAME} "
                f"platform while {logger_msg}. Proxy server or "
                f"{PLATFORM_NAME} server is not reachable."
            )
            if is_validation:
                err_msg = (
                    f"Unable to establish connection with {PLATFORM_NAME} "
                    f"platform. Proxy server or {PLATFORM_NAME}"
                    " server is not reachable."
                )
            if is_private_source:
                err_msg = (
                    "Unable to establish connection with the repository "
                    "server"
                    + ("" if is_validation else f" while {logger_msg}")
                    + ". Proxy server or repository server is not reachable."
                )
            resolution = (
                "Ensure that the URL is reachable and the "
                "proxy server configuration is correct."
                + USE_PROXY_RESOLUTION
            )
            if is_private_source:
                resolution += (
                    " If the server uses a self-signed or internal CA"
                    " certificate, verify the SSL Validation setting of"
                    " this configuration."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
                resolution=resolution,
            )
            raise WebPageIOCScraperPluginException(err_msg)
        except requests.exceptions.ReadTimeout as error:
            err_msg = f"Read timeout error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "Read timeout error occurred. Verify the "
                    "URL provided in the configuration parameters."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
                resolution=(
                    "Ensure that the configured URL is reachable and "
                    "the network connection is stable."
                ),
            )
            raise WebPageIOCScraperPluginException(err_msg)
        except requests.HTTPError as err:
            err_msg = f"HTTP error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "HTTP error occurred. Verify"
                    " configuration parameters provided."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {err}",
                details=traceback.format_exc(),
                resolution=(
                    "Ensure that the configuration parameters provided "
                    "are correct and the API endpoint is valid."
                ),
            )
            raise WebPageIOCScraperPluginException(err_msg)
        except Exception as exp:
            err_msg = f"Unexpected error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "Unexpected error while performing "
                    f"API call to {PLATFORM_NAME}."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                    details=traceback.format_exc(),
                    resolution=(
                        "Ensure that the configuration parameters provided "
                        "are correct."
                    ),
                )
                raise WebPageIOCScraperPluginException(
                    f"{err_msg} Check logs for more details."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
                resolution=(
                    "Ensure that the configuration parameters provided "
                    "are correct."
                ),
            )
            raise WebPageIOCScraperPluginException(err_msg)

    @staticmethod
    def get_config_params(configurations: dict, params_to_get: list = None):
        """Return sanitized configuration parameters from a config dict.

        Configurations saved before "source_type" existed resolve to the
        Public source type. Parameters that do not apply to the selected
        source type may still be present (the CE UI keeps values of hidden
        fields), so callers must decide relevance based on "source_type".
        """
        configurations = configurations or {}

        threat_types = configurations.get("type", [])
        if isinstance(threat_types, str):
            threat_types = (
                [threat_types.strip()] if threat_types.strip() else []
            )
        elif not isinstance(threat_types, list):
            threat_types = []

        extract_domains = configurations.get("extract_domains")
        if isinstance(extract_domains, str):
            extract_domains = extract_domains.strip().lower()

        file_type = configurations.get("file_type")
        if isinstance(file_type, str):
            file_type = file_type.strip()

        url = configurations.get("url", "")
        url = url.strip().strip("/") if isinstance(url, str) else ""

        source_type = configurations.get("source_type")
        if isinstance(source_type, str):
            source_type = source_type.strip() or SOURCE_TYPE_PUBLIC
        elif source_type is None:
            source_type = SOURCE_TYPE_PUBLIC

        # Password field: used exactly as entered, never stripped.
        access_token = configurations.get("access_token", "")
        if not isinstance(access_token, str):
            access_token = ""

        gitea_parsing_method = configurations.get("gitea_parsing_method")
        if isinstance(gitea_parsing_method, str):
            gitea_parsing_method = (
                gitea_parsing_method.strip() or PARSING_METHOD_IOC_RECORDS
            )
        elif gitea_parsing_method is None:
            gitea_parsing_method = PARSING_METHOD_IOC_RECORDS

        # Configurations saved before "Use CE Proxy" existed keep using the
        # CE proxy.
        use_proxy = configurations.get("use_proxy")
        if isinstance(use_proxy, str):
            use_proxy = use_proxy.strip().lower() or USE_PROXY_YES
        elif use_proxy is None:
            use_proxy = USE_PROXY_YES

        # Configurations saved before "Enable Tagging" existed keep applying
        # the "tags" field of IOC records.
        enable_tagging = configurations.get("enable_tagging")
        if isinstance(enable_tagging, str):
            enable_tagging = (
                enable_tagging.strip().lower() or ENABLE_TAGGING_YES
            )
        elif enable_tagging is None:
            enable_tagging = ENABLE_TAGGING_YES

        ordered_keys = [
            "url",
            "threat_types",
            "extract_domains",
            "file_type",
            "source_type",
            "access_token",
            "gitea_parsing_method",
            "use_proxy",
            "enable_tagging",
        ]
        sanitized_params = {
            "url": url,
            "threat_types": threat_types,
            "extract_domains": extract_domains,
            "file_type": file_type,
            "source_type": source_type,
            "access_token": access_token,
            "gitea_parsing_method": gitea_parsing_method,
            "use_proxy": use_proxy,
            "enable_tagging": enable_tagging,
        }

        if not params_to_get:
            return tuple(sanitized_params[key] for key in ordered_keys)

        result = [sanitized_params.get(param) for param in params_to_get]
        return result[0] if len(result) == 1 else tuple(result)

    def handle_error(
        self,
        resp: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
        is_private_source: bool = False,
    ):
        """Handle the different HTTP response code.

        Args:
            resp (requests.models.Response): Response object
            returned from API call.
            logger_msg: logger message.
            is_validation : API call from validation method or not
            is_private_source (bool): Whether the request targets a private
            repository source. Redirects are not followed for private
            sources, so a 3xx response is reported as an error.
        Returns:
            dict: Returns the dictionary of response JSON
            when the response code is 200.
        Raises:
            HTTPError: When the response code is not 200.
        """
        status_code = resp.status_code
        validation_msg = "Validation error occurred, "
        config_hint = (
            "URL and Access Token" if is_private_source else "URL"
        )
        error_dict = {
            400: "Received exit code 400, HTTP client error",
            401: "Received exit code 401, Unauthorized",
            403: "Received exit code 403, Forbidden",
            404: "Received exit code 404, Resource not found",
            407: "Received exit code 407, Proxy Authentication Required",
            429: "Received exit code 429, API rate limit exceeded",
        }
        resolution_dict = {
            400: (
                "Ensure that the URL provided in the "
                "configuration parameters is valid."
            ),
            401: (
                "Ensure that the URL is accessible and "
                "does not require authentication."
            ),
            403: (
                "Ensure that the URL is accessible and "
                "does not require authentication."
            ),
            404: (
                "Ensure that the URL provided in the "
                "configuration parameters is valid and accessible."
            ),
            # 407 comes from the CE proxy, not from the configured server.
            407: (
                "Ensure that the proxy credentials in Settings > General > "
                "Proxy are correct and that the proxy allows requests to "
                "the configured URL." + USE_PROXY_RESOLUTION
            ),
            429: (
                "Ensure that the configured URL does not have strict "
                "rate limits or reduce the polling frequency."
            ),
        }
        if is_private_source:
            resolution_dict.update(
                {
                    401: (
                        "Ensure that the Access Token is valid, has not "
                        "expired or been revoked, and was entered without "
                        "extra characters."
                    ),
                    403: (
                        "Ensure that the Access Token has read access to the "
                        "repository (Gitea: 'read:repository' scope; GitHub: "
                        "'Contents' read-only permission or 'repo' scope). "
                        "For GitHub organizations that enforce SAML SSO, "
                        "authorize the token for the organization. GitHub "
                        "also returns 403 when the API rate limit is "
                        "exceeded."
                    ),
                    404: (
                        "Ensure that the URL points to an existing raw file "
                        "(owner, repository, branch and file path) and that "
                        "the Access Token has read access to the repository. "
                        "GitHub and Gitea return 404 when the token cannot "
                        "access a private repository."
                    ),
                }
            )
        if is_validation:
            error_dict = {
                400: (
                    "Received exit code 400, Bad Request, Verify the "
                    f"{config_hint} provided in the configuration parameters."
                ),
                401: (
                    "Received exit code 401, Unauthorized, Verify the "
                    f"{config_hint} provided in the configuration parameters."
                ),
                403: (
                    "Received exit code 403, Forbidden, Verify the"
                    f" {config_hint} provided in the configuration parameters."
                ),
                404: (
                    "Received exit code 404, Resource not found, Verify "
                    f"{config_hint} provided in the configuration parameters."
                ),
                407: (
                    "Received exit code 407, Proxy Authentication Required. "
                    "The proxy configured in CE rejected the request. Verify "
                    "the proxy settings or the Use CE Proxy configuration "
                    "parameter."
                ),
                429: (
                    "Received exit code 429, API rate limit exceeded. "
                    f"Verify the {config_hint} provided in the "
                    "configuration parameters."
                ),
            }

        if status_code in [200, 201]:
            return resp.text
        elif status_code == 204:
            return {}
        elif is_private_source and 300 <= status_code < 400:
            location = mask_url(resp.headers.get("Location", "")) or "unknown"
            if is_validation:
                err_msg = (
                    f"Received exit code {status_code}, the URL redirects to"
                    f" '{location}'. Redirects are not followed for private "
                    "repository sources. Verify the URL provided in the "
                    "configuration parameters."
                )
                log_err_msg = validation_msg + err_msg
            else:
                err_msg = (
                    f"Received exit code {status_code}, redirect to "
                    f"'{location}' is not followed for private repository "
                    f"sources while {logger_msg}."
                )
                log_err_msg = err_msg
            self.logger.error(
                message=f"{self.log_prefix}: {log_err_msg}",
                details=f"Redirect location: {location}",
                resolution=PRIVATE_SOURCE_REDIRECT_RESOLUTION,
            )
            raise WebPageIOCScraperPluginException(err_msg)
        elif status_code in error_dict:
            err_msg = error_dict[status_code]
            resolution_msg = resolution_dict.get(status_code)
            if is_validation:
                log_err_msg = validation_msg + err_msg
                self.logger.error(
                    message=f"{self.log_prefix}: {log_err_msg}",
                    details=f"API response: {resp.text}",
                    resolution=resolution_msg,
                )
                raise WebPageIOCScraperPluginException(err_msg)
            else:
                err_msg = err_msg + " while " + logger_msg + "."
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    details=f"API response: {resp.text}",
                    resolution=resolution_msg,
                )
                raise WebPageIOCScraperPluginException(err_msg)
        else:
            err_msg = (
                "HTTP Server Error"
                if (status_code >= 500 and status_code <= 600)
                else "HTTP Error"
            )
            log_err_msg = (
                validation_msg + err_msg if is_validation else err_msg
            )
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Received exit code {status_code}, "
                    f"{log_err_msg} while {logger_msg}."
                ),
                details=f"API response: {resp.text}",
                resolution=(
                    "Ensure that the configured URL is accessible "
                    "and the server is running correctly."
                ),
            )
            raise WebPageIOCScraperPluginException(err_msg)
