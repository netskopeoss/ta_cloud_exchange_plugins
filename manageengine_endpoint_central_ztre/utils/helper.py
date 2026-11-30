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

CRE ManageEngine Endpoint Central Plugin helper module.
"""

import hashlib
import time
import traceback
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from netskope.common.utils import add_user_agent
from netskope.integrations.crev2.plugin_base import ValidationResult
from requests.models import Response

from .constants import (
    ACCEPT_JSON,
    ADD_CUSTOM_COLUMN_ENDPOINT,
    BACKOFF_FACTOR,
    CLIENT_ERROR_MSG,
    CLIENT_ERROR_RESOLUTION,
    COMPUTERS_BY_SOFTWARE_ENDPOINT,
    COMPUTERS_BY_SOFTWARE_TOOL_ID,
    CONFIG_ADDITIONAL_DETAILS,
    CONFIG_AUTH_CODE,
    CONFIG_CLIENT_ID,
    CONFIG_CLIENT_SECRET,
    CONFIG_CUSTOM_ACCOUNTS_URL,
    CONFIG_CUSTOM_BASE_URL,
    CONFIG_REGION,
    CONFIG_LIVE_ONLY,
    CONFIG_CONFIGURE_PAGINATION_LIMITS,
    CONFIG_DEVICE_PULL_PAGE_SIZE,
    CONFIG_EDR_PULL_PAGE_SIZE,
    CONFIG_MDM_PULL_PAGE_SIZE,
    CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE,
    CONFIG_PATCH_COMPLIANCE_PULL_PAGE_SIZE,
    CONFIG_PROHIBITED_SOFTWARE_PULL_PAGE_SIZE,
    CONFIG_VULNERABILITY_PULL_PAGE_SIZE,
    CONTENT_TYPE_ADD_CUSTOM_COLUMN,
    CONTENT_TYPE_FORM,
    CONTENT_TYPE_JSON,
    CUSTOM_FIELD_RESOURCE_NAME,
    CUSTOM_FIELD_TABLE_NAME,
    CUSTOM_FIELDS_ENDPOINT,
    DEFAULT_ACCEPT_HEADER,
    DEFAULT_WAIT_TIME,
    GRANT_TYPE_AUTH_CODE,
    GRANT_TYPE_REFRESH_TOKEN,
    EDR_BULK_ISOLATION_ENDPOINT,
    EDR_DEVICES_ENDPOINT,
    EMPTY_ERROR_MESSAGE,
    ENDPOINT_ACCEPT_RULES,
    ERROR_CODE_INVALID_SCOPE,
    ERROR_CODE_RESOURCE_GONE,
    ERROR_MESSAGE_MAP,
    FIREWALL_ENDPOINT,
    GENERIC_ERROR_MSG,
    HOST_MISCONFIGURATIONS_ENDPOINT,
    HOST_VULNERABILITIES_ENDPOINT,
    INVALID_VALUE_ERROR_MESSAGE,
    LIVE_STATUS_FILTER_LIVE,
    MAX_PAGES,
    MAX_API_CALLS,
    MAX_PAGE_SIZE,
    MAX_RETRY_AFTER,
    MIN_PAGE_SIZE,
    MDM_DEVICES_ENDPOINT,
    MDM_GROUP_MEMBER_ENDPOINT,
    MDM_GROUP_MEMBERS_ENDPOINT,
    MDM_GROUPS_ENDPOINT,
    MDM_PAGE_SIZE,
    MDM_SERVICE_PARAM,
    MISCONFIGURATION_CATALOG_ENDPOINT,
    MODIFY_CUSTOM_COLUMN_VALUE_ENDPOINT,
    MODULE_NAME,
    NO_MORE_RETRIES_ERROR_MSG,
    PAGE_SIZE_CONFIG_MAP,
    PLATFORM_NAME,
    PROHIBITED_SOFTWARE_ENDPOINT,
    PROHIBITED_SOFTWARE_TOOL_ID,
    RESOLUTION_MESSAGE_MAP,
    RESOURCE_GONE_MESSAGE,
    RETRY_ERROR_MSG,
    SCOPE_ERROR_MESSAGE,
    SCOPE_ERROR_RESOLUTION,
    SERVER_ERROR_MSG,
    SERVER_ERROR_RESOLUTION,
    SOM_COMPUTERS_ENDPOINT,
    SYSTEM_COMPLIANCE_ENDPOINT,
    THREAT_MAX_PAGE_SIZE,
    TOGGLE_NO,
    TOGGLE_YES,
    REFRESH_TOKEN_MISSING_MESSAGE,
    REFRESH_TOKEN_MISSING_RESOLUTION,
    REGION_ACCOUNTS_URLS,
    REGION_BASE_URLS,
    STORAGE_ACCESS_TOKEN,
    STORAGE_REFRESH_TOKEN,
    STORAGE_TOKEN_ISSUED_AT,
    TOKEN_ENDPOINT,
    TOKEN_OPERATION_GENERATE,
    TOKEN_OPERATION_REGENERATE,
    TOKEN_ERROR_MESSAGE,
    TOKEN_ERROR_RESOLUTION,
    TYPE_ERROR_MESSAGE,
    VALIDATION_ERROR_MESSAGE,
)
from .exceptions import (
    ManageEngineEndpointCentralAuthenticationException,
    ManageEngineEndpointCentralPluginException,
    ManageEngineEndpointCentralRateLimitException,
    ManageEngineEndpointCentralResourceGoneException,
)
from .parser import ManageEngineEndpointCentralParser

# Keys the MDM device listing may use for its row list. The envelope
# is not documented, only the fields inside each row, so the rows are
# read from the first key that is present.
MDM_DEVICE_LIST_KEYS = ("devices", "messageResponse", "mdm_devices")
MDM_GROUP_LIST_KEYS = ("groups", "messageResponse")


class ManageEngineEndpointCentralPluginHelper(object):
    """Talks to the Endpoint Central API.

    Owns authentication, the per endpoint Accept header, retries, the
    four pagination styles, and one method per API operation the
    plugin performs.
    """

    def __init__(
        self,
        logger,
        log_prefix: str,
        plugin_name: str,
        plugin_version: str,
        parser: ManageEngineEndpointCentralParser,
    ):
        """Initialize the helper.

        SSL validation and the proxy are not stored here. The
        platform can change either between calls, so they are read
        fresh from the plugin and passed in through the request
        context on every call.

        Args:
            logger: Logger object.
            log_prefix (str): Log prefix used on every log message.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
            parser (ManageEngineEndpointCentralParser): Parser object.
        """
        self.logger = logger
        self.log_prefix = log_prefix
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version
        self.parser = parser

    # ------------------------------------------------------------------
    # Headers and configuration
    # ------------------------------------------------------------------

    def _add_user_agent(self, headers: Optional[Dict] = None) -> Dict:
        """Add the User-Agent header to a request.

        Args:
            headers (Dict): Existing request headers.

        Returns:
            Dict: Headers with the User-Agent set.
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

    def get_accept_header(self, url: str) -> str:
        """Pick the Accept media type this endpoint needs.

        Every /dcapi/ endpoint has its own versioned media type, and
        plain application/json answers 406 on the patch report and
        inventory endpoints, which would silently break exactly the
        enrichment pulls. The media type is therefore resolved per
        request instead of being hardcoded once.

        Args:
            url (str): Request URL.

        Returns:
            str: Accept media type for this endpoint.
        """
        path = urlparse(url).path or ""
        for fragment, media_type in ENDPOINT_ACCEPT_RULES:
            if fragment in path:
                return media_type
        return DEFAULT_ACCEPT_HEADER

    def get_auth_headers(self, access_token: str) -> Dict:
        """Build the authorization header.

        Args:
            access_token (str): Zoho OAuth access token.

        Returns:
            Dict: Authorization header.
        """
        return {"Authorization": f"Zoho-oauthtoken {access_token}"}

    def get_config_params(self, configuration: Dict) -> Tuple:
        """Extract the plugin configuration parameters.

        The Client Secret and the Auth Code are password fields
        and are returned exactly as provided, never stripped.

        The two server URLs come back already resolved from the
        region, or from the two free text parameters when the
        region is Custom, so no caller has to know that the
        region parameter exists.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Tuple: accounts_url, base_url, client_id, client_secret,
                auth_code, additional_details, live_only.
        """
        configuration = configuration or {}
        additional_details = (
            configuration.get(CONFIG_ADDITIONAL_DETAILS) or []
        )
        if isinstance(additional_details, str):
            additional_details = [additional_details]
        return (
            self.resolve_accounts_url(configuration),
            self.resolve_base_url(configuration),
            self._strip(configuration.get(CONFIG_CLIENT_ID, "")),
            configuration.get(CONFIG_CLIENT_SECRET, ""),
            configuration.get(CONFIG_AUTH_CODE, ""),
            additional_details,
            self._strip(configuration.get(CONFIG_LIVE_ONLY, TOGGLE_NO)),
        )

    def get_page_size(self, configuration: Dict, config_key: str) -> int:
        """Resolve the page size for one paginated API family.

        Falls back to that family's built-in default (see
        PAGE_SIZE_CONFIG_MAP) whenever 'Configure Pagination Limits' is
        not 'Yes', or the override is missing, not an integer, or
        outside MIN_PAGE_SIZE..MAX_PAGE_SIZE — the same bounds
        validate() enforces, kept here too since storage/config can be
        edited outside the UI. Vulnerability Pull Page Size and
        Misconfiguration Pull Page Size are capped at
        THREAT_MAX_PAGE_SIZE instead, since each drives an endpoint
        that rejects anything above 500.

        Args:
            configuration (Dict): Plugin configuration.
            config_key (str): One of the keys in PAGE_SIZE_CONFIG_MAP.

        Returns:
            int: Page size to use.
        """
        default = dict(PAGE_SIZE_CONFIG_MAP)[config_key]
        max_page_size = (
            THREAT_MAX_PAGE_SIZE
            if config_key
            in (
                CONFIG_VULNERABILITY_PULL_PAGE_SIZE,
                CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE,
            )
            else MAX_PAGE_SIZE
        )
        configuration = configuration or {}
        pagination_toggle = configuration.get(
            CONFIG_CONFIGURE_PAGINATION_LIMITS, TOGGLE_NO
        )
        if self._strip(pagination_toggle) != TOGGLE_YES:
            return default
        value = self.parser.to_int(configuration.get(config_key))
        if value is None or not (MIN_PAGE_SIZE <= value <= max_page_size):
            return default
        return value

    def get_url_params(self, configuration: Dict) -> Tuple:
        """Read the region and the two custom URLs as configured.

        These are the raw values, so the region reads back as its
        own value rather than as the URLs it stands for. Only
        validation needs them; everything else wants
        get_config_params.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Tuple: Region, Custom Endpoint Central URL and Custom
                Accounts Server URL. The URLs are trimmed and
                carry no trailing slash.
        """
        configuration = configuration or {}
        return (
            self._strip(configuration.get(CONFIG_REGION, "")),
            self._clean_url(
                configuration.get(CONFIG_CUSTOM_BASE_URL, "")
            ),
            self._clean_url(
                configuration.get(CONFIG_CUSTOM_ACCOUNTS_URL, "")
            ),
        )

    def resolve_accounts_url(self, configuration: Dict) -> Any:
        """Find the Zoho accounts server to request tokens from.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Any: Accounts server URL without a trailing slash.
        """
        return self._resolve_url(
            configuration,
            REGION_ACCOUNTS_URLS,
            CONFIG_CUSTOM_ACCOUNTS_URL,
        )

    def resolve_base_url(self, configuration: Dict) -> Any:
        """Find the Endpoint Central tenant URL to call.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Any: Tenant URL without a trailing slash.
        """
        return self._resolve_url(
            configuration, REGION_BASE_URLS, CONFIG_CUSTOM_BASE_URL
        )

    def _resolve_url(
        self, configuration: Dict, region_urls: Dict, custom_key: str
    ) -> Any:
        """Read one of the two URLs the region stands for.

        A region that is not one of the listed data centres is the
        Custom one, and then the URL comes from the free text
        parameter the region reveals.

        Args:
            configuration (Dict): Plugin configuration.
            region_urls (Dict): Region value to URL.
            custom_key (str): Key of the free text parameter.

        Returns:
            Any: Resolved URL without a trailing slash.
        """
        configuration = configuration or {}
        region = self._strip(configuration.get(CONFIG_REGION, ""))
        if region in region_urls:
            return region_urls[region]
        return self._clean_url(configuration.get(custom_key, ""))

    def _strip(self, value: Any) -> Any:
        """Trim a text value, leaving other types untouched.

        Args:
            value (Any): Raw value.

        Returns:
            Any: Trimmed value.
        """
        return value.strip() if isinstance(value, str) else value

    def _clean_url(self, value: Any) -> Any:
        """Trim a URL and drop any trailing slash.

        Args:
            value (Any): Raw URL.

        Returns:
            Any: Cleaned URL.
        """
        if not isinstance(value, str):
            return value
        return value.strip().rstrip("/")

    def is_valid_url(self, value: str) -> bool:
        """Check that a value is an http(s) URL with a host.

        Args:
            value (str): URL to check.

        Returns:
            bool: True when the URL is usable.
        """
        try:
            parsed = urlparse(value)
        except ValueError:
            return False
        return parsed.scheme in ("https", "http") and bool(parsed.netloc)

    def hash_string(self, value: str) -> str:
        """Hash a string, used to key the cached access token.

        Args:
            value (str): Value to hash.

        Returns:
            str: Hex digest.
        """
        return hashlib.sha256(value.encode()).hexdigest()

    def build_context(
        self,
        configuration: Dict,
        access_token: str,
        ssl_validation: Any,
        proxy: Any,
        storage: Optional[Dict] = None,
    ) -> Dict:
        """Bundle everything an API call needs into one dictionary.

        Args:
            configuration (Dict): Plugin configuration.
            access_token (str): Zoho OAuth access token.
            ssl_validation (Any): SSL verification flag.
            proxy (Any): Proxy configuration.
            storage (Dict): Plugin storage, holding the token cache.

        Returns:
            Dict: Request context used by every API method.
        """
        _, base_url, _, _, _, _, _ = self.get_config_params(configuration)
        return {
            "base_url": base_url,
            "headers": self.get_auth_headers(access_token),
            "verify": ssl_validation,
            "proxies": proxy,
            "configuration": configuration,
            "storage": storage if storage is not None else {},
        }

    # ------------------------------------------------------------------
    # Validation helpers
    # ------------------------------------------------------------------

    def validate_entity(self, entity: str, supported: List) -> None:
        """Check that the requested entity is supported.

        Args:
            entity (str): Entity name requested by the platform.
            supported (List): Entity names this plugin supports.

        Raises:
            ManageEngineEndpointCentralPluginException: When the
                entity is not supported.
        """
        if entity not in supported:
            err_msg = (
                f"Invalid entity '{entity}' found. This plugin only"
                f" supports the {', '.join(supported)} entity."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution=(
                    "Select one of the supported entities in the entity"
                    " mappings of the plugin configuration."
                ),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)

    def validate_parameters(
        self,
        field_name: str,
        field_value: Any,
        field_type: type,
        parameter_type: str,
        allowed_values: Optional[List] = None,
        custom_validation_func: Optional[Callable] = None,
        is_required: bool = True,
        check_dollar: bool = False,
    ) -> Optional[ValidationResult]:
        """Validate one configuration or action parameter.

        Args:
            field_name (str): Parameter label used in messages.
            field_value (Any): Parameter value.
            field_type (type): Expected Python type.
            parameter_type (str): 'configuration' or 'action'.
            allowed_values (List): Values the parameter may hold.
            custom_validation_func (Callable): Extra check. Returns
                True when valid, or False or an error message.
            is_required (bool): Whether the parameter is mandatory.
            check_dollar (bool): When True, a Source Field value is
                left for execution time.

        Returns:
            ValidationResult: On failure, else None.
        """
        if field_type is str and isinstance(field_value, str):
            field_value = field_value.strip()
        invalid_resolution = (
            f"Provide a valid value for the '{field_name}'"
            f" {parameter_type} parameter."
        )
        if (
            check_dollar
            and isinstance(field_value, str)
            and field_value.startswith("$")
        ):
            self.logger.debug(
                f"{self.log_prefix}: '{field_name}' contains the Source"
                " Field, hence validation for this field will be"
                " performed while executing the action."
            )
            return None
        is_empty = (
            field_value is None
            or field_value == ""
            or (isinstance(field_value, (list, dict)) and not field_value)
        )
        if isinstance(field_value, (int, float)) and not isinstance(
            field_value, bool
        ):
            is_empty = False
        if is_empty:
            if not is_required:
                return None
            return self._validation_failure(
                EMPTY_ERROR_MESSAGE.format(
                    field_name=field_name,
                    parameter_type=parameter_type,
                ),
                resolution=(
                    f"Provide a value for the '{field_name}'"
                    f" {parameter_type} parameter."
                ),
            )
        if not isinstance(field_value, field_type) or isinstance(
            field_value, bool
        ) != (field_type is bool):
            return self._validation_failure(
                TYPE_ERROR_MESSAGE.format(
                    field_name=field_name,
                    parameter_type=parameter_type,
                ),
                resolution=invalid_resolution,
            )
        if custom_validation_func:
            outcome = custom_validation_func(field_value)
            if outcome is not True:
                err_msg = (
                    outcome
                    if isinstance(outcome, str)
                    else TYPE_ERROR_MESSAGE.format(
                        field_name=field_name,
                        parameter_type=parameter_type,
                    )
                )
                return self._validation_failure(
                    err_msg, resolution=invalid_resolution
                )
        if allowed_values:
            values = (
                field_value
                if isinstance(field_value, list)
                else [field_value]
            )
            invalid = [
                value for value in values if value not in allowed_values
            ]
            if invalid:
                return self._validation_failure(
                    INVALID_VALUE_ERROR_MESSAGE.format(
                        invalid_values=invalid,
                        field_name=field_name,
                        parameter_type=parameter_type,
                        allowed_values=allowed_values,
                    ),
                    resolution=(
                        "Select a value from the allowed values for the"
                        f" '{field_name}' {parameter_type} parameter."
                    ),
                )
        return None

    def _validation_failure(
        self, err_msg: str, resolution: str
    ) -> ValidationResult:
        """Log a validation failure and build its result.

        Args:
            err_msg (str): Error message shown to the user.
            resolution (str): Corrective action for the user.

        Returns:
            ValidationResult: Failure result carrying err_msg.
        """
        self.logger.error(
            message=(
                f"{self.log_prefix}: {VALIDATION_ERROR_MESSAGE} {err_msg}"
            ),
            resolution=resolution,
        )
        return ValidationResult(success=False, message=err_msg)

    # ------------------------------------------------------------------
    # Transport
    # ------------------------------------------------------------------

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        ssl_validation: Any,
        proxy: Any,
        method: str = "GET",
        params: Optional[Dict] = None,
        headers: Optional[Dict] = None,
        data: Optional[Dict] = None,
        json_data: Optional[Any] = None,
        configuration: Optional[Dict] = None,
        storage: Optional[Dict] = None,
        is_validation: bool = False,
        is_handle_error_required: bool = True,
        regenerate_access_token: bool = True,
    ):
        """Send a request to Endpoint Central and handle failures.

        Retries on HTTP 429 and 5xx with exponential back off, since
        Endpoint Central returns no rate limit header of any kind. A
        Retry-After header is honoured only when one is present.

        Args:
            logger_msg (str): What the call is doing, used in logs.
            url (str): Request URL.
            ssl_validation (Any): SSL verification flag.
            proxy (Any): Proxy configuration.
            method (str): HTTP method.
            params (Dict): Query parameters.
            headers (Dict): Request headers.
            data (Dict): Form body.
            json_data (Any): JSON body.
            configuration (Dict): Plugin configuration, needed to
                regenerate the access token on a 401.
            storage (Dict): Plugin storage, holding the token cache.
            is_validation (bool): Called from validate().
            is_handle_error_required (bool): Pass the response through
                handle_error() before returning it.
            regenerate_access_token (bool): Allow one token refresh on
                a 401. Set to False on the retry to stop recursion.

        Returns:
            Dict or Response: Parsed body, or the raw response when
                is_handle_error_required is False.

        Raises:
            ManageEngineEndpointCentralPluginException: On any
                request failure.
        """
        headers = self._add_user_agent(headers)
        headers.setdefault("Accept", self.get_accept_header(url))
        debug_msg = (
            f"{self.log_prefix}: API Request for {logger_msg}."
            f" Endpoint: {method} {url}"
        )
        if params:
            debug_msg += f", params: {params}"
        self.logger.debug(debug_msg)
        try:
            for retry_count in range(MAX_API_CALLS):
                response = requests.request(
                    url=url,
                    method=method,
                    params=params,
                    data=data,
                    json=json_data,
                    headers=headers,
                    verify=ssl_validation,
                    proxies=proxy,
                )
                status_code = response.status_code
                self.logger.debug(
                    f"{self.log_prefix}: Received API Response for"
                    f" {logger_msg}. Status Code={status_code}."
                )
                if (
                    status_code == 401
                    and regenerate_access_token
                    and configuration
                    and not self._is_scope_error(response)
                ):
                    return self._retry_with_new_token(
                        logger_msg=logger_msg,
                        url=url,
                        ssl_validation=ssl_validation,
                        proxy=proxy,
                        method=method,
                        params=params,
                        headers=headers,
                        data=data,
                        json_data=json_data,
                        configuration=configuration,
                        storage=storage,
                        is_validation=is_validation,
                        is_handle_error_required=(
                            is_handle_error_required
                        ),
                    )
                if self._is_resource_gone(response):
                    # A deleted host answers 500, not 404. Retrying it
                    # only wastes the back off window on a host that is
                    # never coming back during this run.
                    raise ManageEngineEndpointCentralResourceGoneException(
                        self._resource_gone_message(url)
                    )
                if not is_validation and (
                    status_code == 429 or 500 <= status_code < 600
                ):
                    if retry_count == MAX_API_CALLS - 1:
                        err_msg = NO_MORE_RETRIES_ERROR_MSG.format(
                            status_code=status_code,
                            logger_msg=logger_msg,
                        )
                        self.logger.error(
                            message=f"{self.log_prefix}: {err_msg}",
                            details=f"API response: {response.text}",
                            resolution=SERVER_ERROR_RESOLUTION,
                        )
                        raise self._retry_exhausted_error(
                            status_code, err_msg
                        )
                    wait_time = self._get_retry_after(
                        response.headers, retry_count
                    )
                    error_reason = (
                        "API rate limit exceeded"
                        if status_code == 429
                        else "HTTP server error occurred"
                    )
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: "
                            + RETRY_ERROR_MSG.format(
                                status_code=status_code,
                                error_reason=error_reason,
                                logger_msg=logger_msg,
                                wait_time=wait_time,
                                retry_remaining=(
                                    MAX_API_CALLS - 1 - retry_count
                                ),
                            )
                        ),
                        details=f"API response: {response.text}",
                        resolution=SERVER_ERROR_RESOLUTION,
                    )
                    time.sleep(wait_time)
                else:
                    return (
                        self.handle_error(
                            response=response,
                            logger_msg=logger_msg,
                            is_validation=is_validation,
                        )
                        if is_handle_error_required
                        else response
                    )
        except ManageEngineEndpointCentralPluginException:
            raise
        except requests.exceptions.ReadTimeout as error:
            err_msg = f"Read timeout error occurred while {logger_msg}."
            if is_validation:
                err_msg = "Read timeout error occurred."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
                resolution=(
                    f"Verify that the {PLATFORM_NAME} server is"
                    " reachable."
                ),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)
        except requests.exceptions.ProxyError as error:
            err_msg = (
                f"Proxy error occurred while {logger_msg}. Verify the"
                " proxy configuration provided."
            )
            if is_validation:
                err_msg = (
                    "Proxy error occurred. Verify the proxy"
                    " configuration provided."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
                resolution=(
                    "Verify that the proxy configuration provided is"
                    " correct and the proxy server is reachable."
                ),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)
        except requests.exceptions.ConnectionError as error:
            err_msg = (
                f"Unable to connect while {logger_msg}. The proxy"
                f" server or the {PLATFORM_NAME} server is not"
                " reachable."
            )
            if is_validation:
                err_msg = (
                    "Unable to connect. The proxy server or the"
                    f" {PLATFORM_NAME} server is not reachable."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
                resolution=(
                    "Verify the Endpoint Central URL provided in the"
                    " configuration parameters."
                ),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)
        except requests.HTTPError as error:
            err_msg = f"HTTP error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "HTTP error occurred. Verify the configuration"
                    " parameters provided."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
                resolution=CLIENT_ERROR_RESOLUTION,
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)
        except Exception as error:
            err_msg = f"Unexpected error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "Unexpected error occurred while connecting to"
                    f" {PLATFORM_NAME}."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)

    def _retry_with_new_token(self, **kwargs):
        """Renew the access token once and repeat the request.

        The Auth Code is single use, so the renewal always goes
        through the refresh token kept in the plugin storage,
        never back to the Auth Code.

        Args:
            **kwargs: The arguments of the call that answered 401.

        Returns:
            Dict or Response: Result of the repeated call.
        """
        configuration = kwargs.get("configuration")
        storage = kwargs.get("storage")
        if storage is None:
            storage = {}
        access_token = (
            self._regenerate_access_token_and_update_storage(
                configuration=configuration,
                storage=storage,
                ssl_validation=kwargs.get("ssl_validation"),
                proxy=kwargs.get("proxy"),
                is_validation=kwargs.get("is_validation", False),
            )
        )
        headers = kwargs.get("headers") or {}
        headers.update(self.get_auth_headers(access_token))
        kwargs["headers"] = headers
        kwargs["storage"] = storage
        kwargs["regenerate_access_token"] = False
        return self.api_helper(**kwargs)

    def _retry_exhausted_error(
        self, status_code: int, err_msg: str
    ) -> Exception:
        """Pick the exception raised when the retries are used up.

        Args:
            status_code (int): Status code of the last attempt.
            err_msg (str): Error message to carry.

        Returns:
            Exception: Exception to raise.
        """
        if status_code == 429:
            return ManageEngineEndpointCentralRateLimitException(err_msg)
        return ManageEngineEndpointCentralPluginException(err_msg)

    def _get_retry_after(self, headers: Any, retry_count: int) -> int:
        """Work out how long to wait before the next retry.

        Endpoint Central returns no rate limit header on any endpoint
        family, so exponential back off is the primary strategy and a
        Retry-After header is used only when one is present.

        Args:
            headers (Any): Response headers.
            retry_count (int): Number of retries already made.

        Returns:
            int: Wait time in seconds, capped at MAX_RETRY_AFTER.
        """
        wait_time = None
        value = headers.get("Retry-After") or headers.get("retry-after")
        if value:
            wait_time = self.parser.to_int(value)
        if wait_time is None or wait_time <= 0:
            wait_time = DEFAULT_WAIT_TIME * (BACKOFF_FACTOR ** retry_count)
        return min(int(wait_time), MAX_RETRY_AFTER)

    def _response_body(self, response: Response) -> Dict:
        """Read a response body without raising.

        Used by the error checks, which must look at the body before
        the normal parsing path runs.

        Args:
            response (Response): Response object.

        Returns:
            Dict: Parsed body, or an empty dictionary.
        """
        try:
            body = response.json()
        except Exception:
            return {}
        return body if isinstance(body, dict) else {}

    def _is_scope_error(self, response: Response) -> bool:
        """Check whether a 401 is a missing OAuth scope.

        A missing scope and an expired token both answer 401, but
        refreshing the token cannot fix a missing scope, so the two
        must be told apart before a retry is attempted.

        Args:
            response (Response): Response object.

        Returns:
            bool: True when the body reports an invalid scope.
        """
        return ERROR_CODE_INVALID_SCOPE in str(response.text or "")

    def _is_resource_gone(self, response: Response) -> bool:
        """Check whether the host in the URL no longer exists.

        Args:
            response (Response): Response object.

        Returns:
            bool: True for the 500 that means the host is gone.
        """
        if response.status_code < 500:
            return False
        body = self._response_body(response)
        return str(body.get("errorCode", "")) == ERROR_CODE_RESOURCE_GONE

    def _resource_gone_message(self, url: str) -> str:
        """Build the message naming the host that is gone.

        Args:
            url (str): Request URL the host ID came from.

        Returns:
            str: Readable message.
        """
        segments = [
            segment
            for segment in (urlparse(url).path or "").split("/")
            if segment.isdigit()
        ]
        resource_id = segments[-1] if segments else "unknown"
        return RESOURCE_GONE_MESSAGE.format(resource_id=resource_id)

    def parse_response(
        self,
        response: Response,
        logger_msg: str,
        is_validation: bool = False,
    ) -> Dict:
        """Parse the JSON body of a response.

        Args:
            response (Response): Response object.
            logger_msg (str): What the call was doing, used in logs.
            is_validation (bool): Called from validate().

        Returns:
            Dict: Parsed JSON body.

        Raises:
            ManageEngineEndpointCentralPluginException: When the body
                is not valid JSON.
        """
        return self.parser.parse_response(
            response=response,
            logger_msg=logger_msg,
            is_validation=is_validation,
        )

    def handle_error(
        self,
        response: Response,
        logger_msg: str,
        is_validation: bool = False,
    ) -> Dict:
        """Check the HTTP status code and parse the body.

        Args:
            response (Response): Response object.
            logger_msg (str): What the call was doing, used in logs.
            is_validation (bool): Called from validate().

        Returns:
            Dict: Parsed body for 200, 201 and 202, or {} for 204.

        Raises:
            ManageEngineEndpointCentralPluginException: For any other
                status code.
        """
        status_code = response.status_code
        if status_code in (200, 201, 202):
            return self.parse_response(
                response=response,
                logger_msg=logger_msg,
                is_validation=is_validation,
            )
        if status_code == 204:
            return {}
        if status_code == 401 and self._is_scope_error(response):
            err_msg = SCOPE_ERROR_MESSAGE.format(logger_msg=logger_msg)
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                details=f"API response: {response.text}",
                resolution=SCOPE_ERROR_RESOLUTION,
            )
            raise ManageEngineEndpointCentralAuthenticationException(
                err_msg
            )
        if status_code in ERROR_MESSAGE_MAP:
            err_msg = ERROR_MESSAGE_MAP[status_code]
            resolution = RESOLUTION_MESSAGE_MAP.get(
                status_code, CLIENT_ERROR_RESOLUTION
            )
        elif 400 <= status_code < 500:
            err_msg = CLIENT_ERROR_MSG.format(status_code=status_code)
            resolution = CLIENT_ERROR_RESOLUTION
        elif 500 <= status_code < 600:
            err_msg = SERVER_ERROR_MSG.format(status_code=status_code)
            resolution = SERVER_ERROR_RESOLUTION
        else:
            err_msg = GENERIC_ERROR_MSG.format(status_code=status_code)
            resolution = CLIENT_ERROR_RESOLUTION
        log_msg = (
            f"{VALIDATION_ERROR_MESSAGE} {err_msg}"
            if is_validation
            else f"{err_msg} Error occurred while {logger_msg}."
        )
        self.logger.error(
            message=f"{self.log_prefix}: {log_msg}",
            details=f"API response: {response.text}",
            resolution=resolution,
        )
        if status_code in (401, 403):
            raise ManageEngineEndpointCentralAuthenticationException(
                err_msg
            )
        raise ManageEngineEndpointCentralPluginException(err_msg)

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def access_token_operation(
        self,
        configuration: Dict,
        ssl_validation: Any,
        proxy: Any,
        is_validation: bool = False,
        operation: str = TOKEN_OPERATION_GENERATE,
        refresh_token: Optional[str] = None,
    ) -> Tuple[str, Optional[str]]:
        """Call the Zoho token endpoint.

        "generate" trades the Auth Code for an access token and a
        refresh token, and is made once per set of credentials.
        "regenerate" trades the stored refresh token for a fresh
        access token, and is made every time one expires.

        Args:
            configuration (Dict): Plugin configuration.
            ssl_validation (Any): SSL verification flag.
            proxy (Any): Proxy configuration.
            is_validation (bool): Called from validate().
            operation (str): TOKEN_OPERATION_GENERATE or
                TOKEN_OPERATION_REGENERATE.
            refresh_token (str): Stored refresh token, needed by
                the regenerate operation.

        Returns:
            Tuple[str, Optional[str]]: Access token, and the
                refresh token when the grant returned one.

        Raises:
            ManageEngineEndpointCentralAuthenticationException: When
                the credentials are rejected.
        """
        (
            accounts_url,
            _,
            client_id,
            client_secret,
            auth_code,
            _,
            _,
        ) = self.get_config_params(configuration)
        if operation == TOKEN_OPERATION_GENERATE:
            logger_msg = "generating access token"
            data = {
                "grant_type": GRANT_TYPE_AUTH_CODE,
                "client_id": client_id,
                "client_secret": client_secret,
                "code": auth_code,
            }
        else:
            logger_msg = "regenerating access token"
            data = {
                "grant_type": GRANT_TYPE_REFRESH_TOKEN,
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": refresh_token,
            }
        response = self.api_helper(
            logger_msg=logger_msg,
            url=TOKEN_ENDPOINT.format(accounts_url=accounts_url),
            ssl_validation=ssl_validation,
            proxy=proxy,
            method="POST",
            headers={
                "Content-Type": CONTENT_TYPE_FORM,
                "Accept": ACCEPT_JSON,
            },
            data=data,
            is_validation=is_validation,
            is_handle_error_required=False,
            regenerate_access_token=False,
        )
        body = self._response_body(response)
        access_token = body.get("access_token")
        if response.status_code in (200, 201) and access_token:
            return access_token, body.get("refresh_token")
        self.logger.error(
            message=f"{self.log_prefix}: {TOKEN_ERROR_MESSAGE}",
            details=f"API response: {response.text}",
            resolution=TOKEN_ERROR_RESOLUTION,
        )
        raise ManageEngineEndpointCentralAuthenticationException(
            TOKEN_ERROR_MESSAGE
        )

    def _regenerate_access_token_and_update_storage(
        self,
        configuration: Dict,
        storage: Dict,
        ssl_validation: Any,
        proxy: Any,
        is_validation: bool = False,
    ) -> str:
        """Renew the access token from the stored refresh token.

        Args:
            configuration (Dict): Plugin configuration.
            storage (Dict): Plugin storage holding the refresh
                token. It is updated with the new access token.
            ssl_validation (Any): SSL verification flag.
            proxy (Any): Proxy configuration.
            is_validation (bool): Called from validate().

        Returns:
            str: Fresh access token.

        Raises:
            ManageEngineEndpointCentralAuthenticationException: When
                no refresh token is held, or it is rejected.
        """
        storage = storage if storage is not None else {}
        refresh_token = storage.get(STORAGE_REFRESH_TOKEN)
        if not refresh_token:
            self.logger.error(
                message=(
                    f"{self.log_prefix}:"
                    f" {REFRESH_TOKEN_MISSING_MESSAGE}"
                ),
                resolution=REFRESH_TOKEN_MISSING_RESOLUTION,
            )
            raise ManageEngineEndpointCentralAuthenticationException(
                REFRESH_TOKEN_MISSING_MESSAGE
            )
        access_token, _ = self.access_token_operation(
            configuration=configuration,
            ssl_validation=ssl_validation,
            proxy=proxy,
            is_validation=is_validation,
            operation=TOKEN_OPERATION_REGENERATE,
            refresh_token=refresh_token,
        )
        storage.update({
            STORAGE_ACCESS_TOKEN: access_token,
            STORAGE_TOKEN_ISSUED_AT: time.time(),
        })
        return access_token

    def get_token_expiry(self, body: Dict) -> int:
        """Work out when a freshly issued token stops working.

        Args:
            body (Dict): Token response body.

        Returns:
            int: Lifetime in seconds, less a one minute safety margin.
        """
        expires_in = self.parser.to_int(body.get("expires_in")) or 3600
        return max(expires_in - 60, 60)

    # ------------------------------------------------------------------
    # Pagination
    # ------------------------------------------------------------------

    def context_headers(
        self, context: Dict, extra: Optional[Dict] = None
    ) -> Dict:
        """Build request headers carrying the current token.

        A token renewed part way through a run is written to the
        plugin storage, while the context was built with the
        token that was current when the run started. Reading the
        token back from storage keeps every later call on the
        renewed one; without it they all re-send the stale token
        and each pays for its own renewal.

        Args:
            context (Dict): Request context.
            extra (Dict): Headers added on top, such as the
                Content-Type of a write call.

        Returns:
            Dict: Headers for the request.
        """
        headers = dict(context.get("headers") or {})
        storage = context.get("storage")
        if isinstance(storage, dict) and storage.get(
            STORAGE_ACCESS_TOKEN
        ):
            headers.update(
                self.get_auth_headers(
                    storage[STORAGE_ACCESS_TOKEN]
                )
            )
        if extra:
            headers.update(extra)
        return headers

    def _call(
        self,
        context: Dict,
        logger_msg: str,
        url: str,
        headers_extra: Optional[Dict] = None,
        **kwargs,
    ):
        """Make one API call using a request context.

        Args:
            context (Dict): Request context from build_context().
            logger_msg (str): What the call is doing, used in logs.
            url (str): Request URL.
            headers_extra (Dict): Headers added on top of the context
                headers, such as the Content-Type of a write call.
            **kwargs: Extra arguments passed to api_helper().

        Returns:
            Dict or Response: Result of the call.
        """
        headers = self.context_headers(context, headers_extra)
        return self.api_helper(
            logger_msg=logger_msg,
            url=url,
            ssl_validation=context.get("verify"),
            proxy=context.get("proxies"),
            headers=headers,
            configuration=context.get("configuration"),
            storage=context.get("storage"),
            **kwargs,
        )

    def paginate_legacy(
        self,
        context: Dict,
        logger_msg: str,
        url: str,
        message_key: str,
        page_size: int,
        params: Optional[Dict] = None,
    ) -> Iterator[Tuple[List, int]]:
        """Page through an /api/1.4 endpoint.

        Args:
            context (Dict): Request context.
            logger_msg (str): What the pull is doing, used in logs.
            url (str): Request URL.
            message_key (str): Key of the row list in the response.
            page_size (int): Rows per page.
            params (Dict): Extra query parameters.

        Yields:
            Tuple[List, int]: Rows of a page and the page number.
        """
        query = dict(params or {})
        page = 1
        fetched = 0
        while page <= MAX_PAGES:
            query.update({"page": page, "pagelimit": page_size})
            response = self._call(
                context,
                f"{logger_msg} for page {page}",
                url,
                params=query,
            )
            body = (response or {}).get("message_response") or {}
            rows = body.get(message_key) or []
            yield rows, page
            fetched += len(rows)
            total = self.parser.to_int(body.get("total"))
            if not rows or (total is not None and fetched >= total):
                break
            page += 1

    def paginate_threats(
        self,
        context: Dict,
        logger_msg: str,
        url: str,
        message_key: str,
        page_size: int = THREAT_MAX_PAGE_SIZE,
        params: Optional[Dict] = None,
    ) -> Iterator[Tuple[List, int]]:
        """Page through a /dcapi/threats endpoint.

        The page size parameter is camel cased here and lower cased on
        the /api/1.4 endpoints; sending the wrong one answers IAM0028.

        Args:
            context (Dict): Request context.
            logger_msg (str): What the pull is doing, used in logs.
            url (str): Request URL.
            message_key (str): Key of the row list in the response.
            page_size (int): Rows per page.
            params (Dict): Extra query parameters.

        Yields:
            Tuple[List, int]: Rows of a page and the page number.
        """
        query = dict(params or {})
        page = 1
        while page <= MAX_PAGES:
            query.update({"page": page, "pageLimit": page_size})
            response = self._call(
                context,
                f"{logger_msg} for page {page}",
                url,
                params=query,
            )
            body = (response or {}).get("message_response") or {}
            rows = body.get(message_key) or []
            yield rows, page
            metadata = (response or {}).get("metadata") or {}
            links = metadata.get("links") or {}
            if not rows or not links.get("next"):
                break
            page += 1

    def paginate_reports(
        self,
        context: Dict,
        logger_msg: str,
        url: str,
        page_size: int,
        params: Optional[Dict] = None,
    ) -> Iterator[Tuple[List, int]]:
        """Page through a report or inventory grid endpoint.

        Covers /dcapi/patch/reports, /dcapi/inventory/viewData and the
        EDR device view, which share one response shape: the rows sit
        under messageResponse and the end is reported either as
        totalPages or as totalRecords.

        The page size parameter is "pageLimit". Verified live on
        2026-11-18: every endpoint in this family answers 400
        IAM0028 "Unsupported parameter limit detected" to "limit"
        and "pagelimit", and 200 to "pageLimit".

        Args:
            context (Dict): Request context.
            logger_msg (str): What the pull is doing, used in logs.
            url (str): Request URL.
            page_size (int): Rows per page.
            params (Dict): Extra query parameters.

        Yields:
            Tuple[List, int]: Rows of a page and the page number.
        """
        query = dict(params or {})
        page = 1
        fetched = 0
        while page <= MAX_PAGES:
            query.update({"page": page, "pageLimit": page_size})
            response = self._call(
                context,
                f"{logger_msg} for page {page}",
                url,
                params=query,
            )
            body = response or {}
            rows = body.get("messageResponse") or []
            yield rows, page
            fetched += len(rows)
            total_pages = self.parser.to_int(body.get("totalPages"))
            total_records = self.parser.to_int(body.get("totalRecords"))
            if not rows:
                break
            if total_pages is not None and page >= total_pages:
                break
            if total_records is not None and fetched >= total_records:
                break
            page += 1

    def paginate_mdm(
        self,
        context: Dict,
        logger_msg: str,
        url: str,
        list_keys: Tuple,
        page_size: int = MDM_PAGE_SIZE,
        params: Optional[Dict] = None,
    ) -> Iterator[Tuple[List, int]]:
        """Page through an MDM endpoint.

        MDM pages by "limit" and "offset" and rejects both "page"
        and "pageLimit" outright with 400 IAM0028 "Unsupported
        parameter ... detected" (verified live 2026-11-18), so it
        cannot share the page numbered helpers above.

        The listing envelope is not documented, only the fields
        inside each row, so the rows are read from the first candidate
        key that is present, paging stops as soon as a page comes back
        short, and a page that adds nothing new ends the loop. That
        last guard matters because an API that ignored the paging
        parameters would otherwise return the same full page over and
        over.

        Args:
            context (Dict): Request context.
            logger_msg (str): What the pull is doing, used in logs.
            url (str): Request URL.
            list_keys (Tuple): Candidate keys of the row list.
            page_size (int): Rows per page.
            params (Dict): Extra query parameters.

        Yields:
            Tuple[List, int]: Rows of a page and the page number.
        """
        query = dict(params or {})
        query.update(MDM_SERVICE_PARAM)
        page = 1
        fetched = 0
        seen = set()
        while page <= MAX_PAGES:
            query.update(
                {"limit": page_size, "offset": fetched}
            )
            response = self._call(
                context,
                f"{logger_msg} for page {page}",
                url,
                params=query,
            )
            rows = self._extract_rows(response, list_keys)
            new_rows = self._unseen_rows(rows, seen)
            yield new_rows, page
            fetched += len(rows)
            metadata = (response or {}).get("metadata") or {}
            total = self.parser.to_int(
                metadata.get("total_record_count")
            )
            if not rows or len(rows) < page_size:
                break
            if not new_rows:
                self.logger.info(
                    f"{self.log_prefix}: Stopped {logger_msg} at page"
                    f" {page} because the page repeated the previous"
                    " one."
                )
                break
            if total is not None and fetched >= total:
                break
            page += 1

    def _unseen_rows(self, rows: List, seen: set) -> List:
        """Drop the rows a previous page already returned.

        Args:
            rows (List): Rows of the current page.
            seen (set): Identifiers returned so far, updated here.

        Returns:
            List: The rows of this page that are new.
        """
        unseen = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            identifier = (
                self.parser.clean_text(row.get("device_id"))
                or self.parser.clean_text(row.get("group_id"))
                or self.parser.clean_text(row.get("serial_number"))
            )
            if identifier is None:
                unseen.append(row)
                continue
            if identifier in seen:
                continue
            seen.add(identifier)
            unseen.append(row)
        return unseen

    def _extract_rows(self, response: Any, list_keys: Tuple) -> List:
        """Read a row list from the first candidate key present.

        Args:
            response (Any): Parsed response body.
            list_keys (Tuple): Candidate keys, in order of preference.

        Returns:
            List: Rows, empty when no candidate key holds a list.
        """
        body = response if isinstance(response, dict) else {}
        for key in list_keys:
            rows = body.get(key)
            if isinstance(rows, list):
                return rows
        return []

    # ------------------------------------------------------------------
    # Pull operations
    # ------------------------------------------------------------------

    def fetch_computers(
        self, context: Dict, live_only: str = TOGGLE_NO
    ) -> Iterator[Tuple[List, int]]:
        """Pull the managed computer list.

        Args:
            context (Dict): Request context.
            live_only (str): 'Yes' to pull only live computers.

        Yields:
            Tuple[List, int]: Computer rows and the page number.
        """
        params = {}
        if live_only == TOGGLE_YES:
            params["liveStatusfilter"] = LIVE_STATUS_FILTER_LIVE
        return self.paginate_legacy(
            context=context,
            logger_msg=f"fetching device records from {PLATFORM_NAME}",
            url=SOM_COMPUTERS_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            message_key="computers",
            page_size=self.get_page_size(
                context["configuration"], CONFIG_DEVICE_PULL_PAGE_SIZE
            ),
            params=params,
        )

    def fetch_system_compliance(
        self, context: Dict
    ) -> Iterator[Tuple[List, int]]:
        """Pull the patch compliance report.

        Yields:
            Tuple[List, int]: Report rows and the page number.
        """
        return self.paginate_reports(
            context=context,
            logger_msg="fetching the patch compliance report",
            url=SYSTEM_COMPLIANCE_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            page_size=self.get_page_size(
                context["configuration"],
                CONFIG_PATCH_COMPLIANCE_PULL_PAGE_SIZE,
            ),
        )

    def fetch_host_vulnerabilities(
        self, context: Dict
    ) -> Iterator[Tuple[List, int]]:
        """Pull the vulnerabilities of every computer.

        Yields:
            Tuple[List, int]: Per host rows and the page number.
        """
        return self.paginate_threats(
            context=context,
            logger_msg="fetching device vulnerabilities",
            url=HOST_VULNERABILITIES_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            message_key="systemreport",
            page_size=self.get_page_size(
                context["configuration"],
                CONFIG_VULNERABILITY_PULL_PAGE_SIZE,
            ),
        )

    def fetch_host_misconfigurations(
        self, context: Dict
    ) -> Iterator[Tuple[List, int]]:
        """Pull the misconfigurations of every computer.

        Yields:
            Tuple[List, int]: Per host rows and the page number.
        """
        return self.paginate_threats(
            context=context,
            logger_msg="fetching device misconfigurations",
            url=HOST_MISCONFIGURATIONS_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            message_key="systemreport",
            page_size=self.get_page_size(
                context["configuration"],
                CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE,
            ),
        )

    def fetch_misconfiguration_catalog(
        self, context: Dict
    ) -> Iterator[Tuple[List, int]]:
        """Pull the misconfiguration catalog.

        Yields:
            Tuple[List, int]: Catalog rows and the page number.
        """
        return self.paginate_threats(
            context=context,
            logger_msg="fetching the misconfiguration catalog",
            url=MISCONFIGURATION_CATALOG_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            message_key="systemmisconfigurations",
            page_size=self.get_page_size(
                context["configuration"],
                CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE,
            ),
        )

    def fetch_host_custom_fields(
        self, context: Dict, resource_id: str
    ) -> List:
        """Pull the custom fields of one computer.

        Args:
            context (Dict): Request context.
            resource_id (str): Resource ID of the computer.

        Returns:
            List: Custom field rows of the computer.
        """
        response = self._call(
            context,
            (
                "fetching the custom fields of device"
                f" '{resource_id}'"
            ),
            CUSTOM_FIELDS_ENDPOINT.format(
                base_url=context["base_url"], resource_id=resource_id
            ),
        )
        return response if isinstance(response, list) else []

    def fetch_host_firewall(
        self, context: Dict, resource_id: str
    ) -> List:
        """Pull the Windows firewall status of one computer.

        Args:
            context (Dict): Request context.
            resource_id (str): Resource ID of the computer.

        Returns:
            List: windowsFirewallDetails rows of the computer.
        """
        response = self._call(
            context,
            f"fetching the firewall status of device '{resource_id}'",
            FIREWALL_ENDPOINT.format(
                base_url=context["base_url"], resource_id=resource_id
            ),
        )
        body = response if isinstance(response, dict) else {}
        rows = body.get("windowsFirewallDetails")
        return rows if isinstance(rows, list) else []

    def fetch_prohibited_software(
        self, context: Dict
    ) -> Iterator[Tuple[List, int]]:
        """Pull the tenant's prohibited software list.

        Yields:
            Tuple[List, int]: Software rows and the page number.
        """
        return self.paginate_reports(
            context=context,
            logger_msg="fetching the prohibited software list",
            url=PROHIBITED_SOFTWARE_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            page_size=self.get_page_size(
                context["configuration"],
                CONFIG_PROHIBITED_SOFTWARE_PULL_PAGE_SIZE,
            ),
            params={"toolID": PROHIBITED_SOFTWARE_TOOL_ID},
        )

    def fetch_computers_by_software(
        self, context: Dict, software_id: str, software_name: str
    ) -> Iterator[Tuple[List, int]]:
        """Pull the computers that have one prohibited application.

        Args:
            context (Dict): Request context.
            software_id (str): Prohibited software ID.
            software_name (str): Name used in log messages.

        Yields:
            Tuple[List, int]: Computer rows and the page number.
        """
        return self.paginate_reports(
            context=context,
            logger_msg=(
                "fetching the devices that have the prohibited"
                f" software '{software_name}'"
            ),
            url=COMPUTERS_BY_SOFTWARE_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            page_size=self.get_page_size(
                context["configuration"],
                CONFIG_PROHIBITED_SOFTWARE_PULL_PAGE_SIZE,
            ),
            params={
                "toolID": COMPUTERS_BY_SOFTWARE_TOOL_ID,
                "prohibitedswid": software_id,
            },
        )

    def fetch_mdm_devices(
        self, context: Dict
    ) -> Iterator[Tuple[List, int]]:
        """Pull the MDM device list.

        Yields:
            Tuple[List, int]: MDM device rows and the page number.
        """
        return self.paginate_mdm(
            context=context,
            logger_msg="fetching MDM device details",
            url=MDM_DEVICES_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            list_keys=MDM_DEVICE_LIST_KEYS,
            page_size=self.get_page_size(
                context["configuration"], CONFIG_MDM_PULL_PAGE_SIZE
            ),
        )

    def fetch_edr_devices(
        self, context: Dict
    ) -> Iterator[Tuple[List, int]]:
        """Pull the EDR device view.

        Yields:
            Tuple[List, int]: EDR device rows and the page number.
        """
        return self.paginate_reports(
            context=context,
            logger_msg="fetching EDR device details",
            url=EDR_DEVICES_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            page_size=self.get_page_size(
                context["configuration"], CONFIG_EDR_PULL_PAGE_SIZE
            ),
        )

    # ------------------------------------------------------------------
    # Action operations
    # ------------------------------------------------------------------

    def fetch_mdm_groups(self, context: Dict) -> List:
        """Pull every MDM group.

        Args:
            context (Dict): Request context.

        Returns:
            List: Group rows.
        """
        groups = []
        for rows, _ in self.paginate_mdm(
            context=context,
            logger_msg="fetching MDM groups",
            url=MDM_GROUPS_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            list_keys=MDM_GROUP_LIST_KEYS,
            page_size=self.get_page_size(
                context["configuration"], CONFIG_MDM_PULL_PAGE_SIZE
            ),
        ):
            groups.extend(rows)
        return groups

    def fetch_group_members(
        self, context: Dict, group_id: str, group_name: str
    ) -> List[str]:
        """Read the current members of one MDM group.

        Args:
            context (Dict): Request context.
            group_id (str): MDM group ID.
            group_name (str): Group name used in log messages.

        Returns:
            List[str]: Member IDs.
        """
        response = self._call(
            context,
            f"reading the members of group '{group_name}'",
            MDM_GROUP_MEMBERS_ENDPOINT.format(
                base_url=context["base_url"], group_id=group_id
            ),
            params=dict(MDM_SERVICE_PARAM),
        )
        return self.parser.parse_group_member_ids(response)

    def add_group_members(
        self,
        context: Dict,
        group_id: str,
        group_name: str,
        member_ids: List,
    ) -> Dict:
        """Add members to one MDM group.

        Args:
            context (Dict): Request context.
            group_id (str): MDM group ID.
            group_name (str): Group name used in log messages.
            member_ids (List): Member IDs to add.

        Returns:
            Dict: Parsed response body.
        """
        return self._call(
            context,
            (
                f"adding {len(member_ids)} member(s) to group"
                f" '{group_name}'"
            ),
            MDM_GROUP_MEMBERS_ENDPOINT.format(
                base_url=context["base_url"], group_id=group_id
            ),
            method="POST",
            params=dict(MDM_SERVICE_PARAM),
            json_data={"member_ids": [str(m) for m in member_ids]},
        )

    def remove_group_member(
        self,
        context: Dict,
        group_id: str,
        group_name: str,
        member_id: str,
    ) -> Dict:
        """Remove one member from one MDM group.

        Args:
            context (Dict): Request context.
            group_id (str): MDM group ID.
            group_name (str): Group name used in log messages.
            member_id (str): Member ID to remove.

        Returns:
            Dict: Parsed response body.
        """
        return self._call(
            context,
            (
                f"removing member '{member_id}' from group"
                f" '{group_name}'"
            ),
            MDM_GROUP_MEMBER_ENDPOINT.format(
                base_url=context["base_url"],
                group_id=group_id,
                member_id=member_id,
            ),
            method="DELETE",
            params=dict(MDM_SERVICE_PARAM),
        )

    def create_mdm_group(
        self,
        context: Dict,
        name: str,
        group_type: str,
        description: str = "",
    ) -> Dict:
        """Create one MDM group.

        Args:
            context (Dict): Request context.
            name (str): Group name, unique per customer.
            group_type (str): 6 for a device group, 7 for a user one.
            description (str): Optional description.

        Returns:
            Dict: Created group.
        """
        body = {
            "name": name,
            "group_type": self.parser.to_int(group_type),
        }
        if description:
            body["description"] = description
        return self._call(
            context,
            f"creating the MDM group '{name}'",
            MDM_GROUPS_ENDPOINT.format(base_url=context["base_url"]),
            method="POST",
            params=dict(MDM_SERVICE_PARAM),
            headers_extra={"Content-Type": CONTENT_TYPE_JSON},
            json_data=body,
        )

    def isolate_devices(
        self,
        context: Dict,
        component_ids: List,
        is_isolation: bool,
        remarks: str = "",
    ) -> Dict:
        """Isolate or de-isolate devices through the EDR add-on.

        Args:
            context (Dict): Request context.
            component_ids (List): EDR component IDs, not Resource IDs.
            is_isolation (bool): True to isolate, False to release.
            remarks (str): Free text reason.

        Returns:
            Dict: Parsed response body.
        """
        operation = "isolating" if is_isolation else "de-isolating"
        body = {
            "componentIds": [
                self.parser.to_int(component_id)
                if str(component_id).isdigit()
                else component_id
                for component_id in component_ids
            ],
            "isIsolation": is_isolation,
            "confirmed": True,
        }
        if remarks:
            body["remarks"] = remarks
        return self._call(
            context,
            f"{operation} {len(component_ids)} device(s)",
            EDR_BULK_ISOLATION_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            method="POST",
            headers_extra={"Content-Type": CONTENT_TYPE_JSON},
            json_data=body,
        )

    def create_custom_field(
        self,
        context: Dict,
        field_name: str,
        data_type: str,
        size: Any,
        is_pii: bool,
    ) -> Dict:
        """Create one custom field.

        Args:
            context (Dict): Request context.
            field_name (str): Display name of the field.
            data_type (str): CHAR, INTEGER or BOOLEAN.
            size (Any): Maximum number of characters.
            is_pii (bool): Whether the field holds personal data.

        Returns:
            Dict: Parsed response body.
        """
        return self._call(
            context,
            f"creating the custom field '{field_name}'",
            ADD_CUSTOM_COLUMN_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            method="POST",
            headers_extra={
                "Content-Type": CONTENT_TYPE_ADD_CUSTOM_COLUMN
            },
            json_data={
                "tableName": CUSTOM_FIELD_TABLE_NAME,
                "columnName": field_name,
                "dataType": data_type,
                "size": str(size),
                "description": "Created by Netskope Cloud Exchange",
                "isPII": bool(is_pii),
            },
        )

    def write_custom_field_value(
        self,
        context: Dict,
        column_name: str,
        field_name: str,
        value: str,
        resource_ids: List,
    ) -> Dict:
        """Write one custom field value onto several computers.

        Every value in the body is a string, resourceName is the
        literal constant RESOURCE_ID rather than a computer name, and
        selectedResources is a comma separated string rather than a
        JSON array. Sending any of the three the obvious way answers
        401 USER0005.

        Args:
            context (Dict): Request context.
            column_name (str): Internal column name, e.g. INTEGER2.
            field_name (str): Display name, used in log messages.
            value (str): Value to write.
            resource_ids (List): Resource IDs to write it onto.

        Returns:
            Dict: Parsed response body.
        """
        return self._call(
            context,
            (
                f"writing the custom field '{field_name}' on"
                f" {len(resource_ids)} device(s)"
            ),
            MODIFY_CUSTOM_COLUMN_VALUE_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            method="PUT",
            headers_extra={"Content-Type": CONTENT_TYPE_JSON},
            json_data={
                "actualColumnName": column_name,
                "customColumnValue": str(value),
                "resourceName": CUSTOM_FIELD_RESOURCE_NAME,
                "selectedResources": ",".join(
                    str(resource_id) for resource_id in resource_ids
                ),
                "tableName": CUSTOM_FIELD_TABLE_NAME,
            },
        )

    def fetch_sample_resource_id(self, context: Dict) -> Optional[str]:
        """Read the Resource ID of any one managed computer.

        Endpoint Central has no tenant level listing of custom field
        definitions; the only listing is per computer, and the
        definitions are tenant wide, so any one managed computer
        serves as the source.

        Args:
            context (Dict): Request context.

        Returns:
            str: A Resource ID, or None when the tenant has no
                managed computer.
        """
        for rows, _ in self.paginate_legacy(
            context=context,
            logger_msg="fetching one device to list the custom fields",
            url=SOM_COMPUTERS_ENDPOINT.format(
                base_url=context["base_url"]
            ),
            message_key="computers",
            page_size=1,
        ):
            for row in rows:
                resource_id = self.parser.clean_text(
                    row.get("resource_id")
                )
                if resource_id:
                    return resource_id
            break
        return None

    def fetch_custom_field_definitions(self, context: Dict) -> List:
        """Read the tenant's custom field definitions.

        Args:
            context (Dict): Request context.

        Returns:
            List: Custom field definitions, empty when none exist.
        """
        resource_id = self.fetch_sample_resource_id(context)
        if not resource_id:
            return []
        return self.fetch_host_custom_fields(context, resource_id)
