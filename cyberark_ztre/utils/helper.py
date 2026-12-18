"""CRE Palo Alto Networks IDIRA plugin helper.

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
"""

import copy
import hashlib
import json
import math
import re
import time
import traceback
from contextlib import contextmanager
from datetime import date, datetime, timezone
from typing import (
    Any,
    Callable,
    Dict,
    Generator,
    Iterable,
    Iterator,
    List,
    NamedTuple,
    Optional,
    Set,
    Tuple,
    Union,
)

import requests

from netskope.common.utils import add_user_agent
from netskope.integrations.crev2.plugin_base import ValidationResult

from . import constants as CONST
from .exceptions import (
    PaloAltoNetworksIDIRAAPIException,
    PaloAltoNetworksIDIRAAuthenticationException,
    PaloAltoNetworksIDIRAPluginException,
    PaloAltoNetworksIDIRAValidationException,
)


class IDIRAConfiguration(NamedTuple):
    """Credentials of the plugin, cleaned for use."""

    tenant_url: str
    username: str
    password: str


class PaloAltoNetworksIDIRAPluginHelper:
    """IDIRA API calls, token cache, record building and value checks."""

    def __init__(
        self,
        logger,
        log_prefix: str,
        plugin_name: str,
        plugin_version: str,
        ssl_validation: bool = True,
        proxy: Optional[Dict] = None,
    ):
        """Initialize the helper.

        Args:
            logger: Cloud Exchange logger.
            log_prefix (str): Prefix of every log message.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
            ssl_validation (bool): Verify the TLS certificate of IDIRA.
            proxy (Optional[Dict]): Proxy settings of Cloud Exchange.
        """
        self.logger = logger
        self.log_prefix = log_prefix
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version
        self.ssl_validation = ssl_validation
        self.proxy = proxy
        # True while a UI-driven call runs (see single_attempt()); every
        # request is then sent once, without retry or wait.
        self._single_attempt = False
        self._conversions = {
            CONST.FIELD_TYPE_STRING: self._to_string,
            CONST.FIELD_TYPE_NUMBER: self._to_number,
            CONST.FIELD_TYPE_BOOLEAN: self._to_boolean,
            CONST.FIELD_TYPE_DATETIME: self.parse_idira_date,
        }
        self._value_coercions = {
            CONST.ATTRIBUTE_TYPE_INTEGER: self._coerce_integer,
            CONST.ATTRIBUTE_TYPE_DOUBLE: self._coerce_double,
            CONST.ATTRIBUTE_TYPE_BOOL: self._coerce_boolean,
            CONST.ATTRIBUTE_TYPE_DATETIME: self._coerce_datetime,
        }

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------
    def log_error(
        self,
        message: str,
        details: Optional[str] = None,
        resolution: Optional[str] = None,
    ):
        """Log an error, with a resolution only when there is one.

        Args:
            message (str): Message, without the log prefix.
            details (Optional[str]): Details of the log.
            resolution (Optional[str]): Resolution for the user.
        """
        if resolution:
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=details,
                resolution=resolution,
            )
        else:
            self.logger.error(
                message=f"{self.log_prefix}: {message}", details=details
            )

    def sanitize_text(self, text: Any) -> str:
        """Remove tokens and secrets from a text and truncate it.

        Args:
            text (Any): Response text, error or value to log.

        Returns:
            str: Text without tokens, at most MAX_RESPONSE_TEXT_LENGTH
                characters long.
        """
        text = "" if text is None else str(text)
        text = re.sub(
            CONST.ACCESS_TOKEN_REDACTION_PATTERN,
            CONST.ACCESS_TOKEN_REDACTION_REPLACEMENT,
            text,
        )
        text = re.sub(
            CONST.CLIENT_SECRET_REDACTION_PATTERN,
            CONST.CLIENT_SECRET_REDACTION_REPLACEMENT,
            text,
        )
        text = re.sub(CONST.JWT_REDACTION_PATTERN, CONST.REDACTED, text)
        text = re.sub(CONST.BEARER_REDACTION_PATTERN, CONST.REDACTED, text)
        return text[: CONST.MAX_RESPONSE_TEXT_LENGTH]

    def format_value(self, value: Any) -> str:
        """Format a value for a log message.

        Args:
            value (Any): Value provided by the user or a record.

        Returns:
            str: Cleaned text, at most MAX_LOGGED_VALUE_LENGTH characters.
        """
        return self.sanitize_text(value)[: CONST.MAX_LOGGED_VALUE_LENGTH]

    def format_api_message(self, text: Any) -> str:
        """Clean the Message of an IDIRA answer for a log message.

        Args:
            text (Any): IDIRA Message.

        Returns:
            str: One-line text without tokens and without a final
                period; DEFAULT_API_MESSAGE when it is empty.
        """
        if not isinstance(text, str) or not text.strip():
            return CONST.DEFAULT_API_MESSAGE
        text = self.sanitize_text(CONST.WORD_SEPARATOR.join(text.split()))
        text = text[: CONST.MAX_API_MESSAGE_LENGTH]
        return text.rstrip(CONST.MESSAGE_END_CHARACTER) or (
            CONST.DEFAULT_API_MESSAGE
        )

    # ------------------------------------------------------------------
    # HTTP
    # ------------------------------------------------------------------
    def _add_user_agent(self, headers: Optional[Dict] = None) -> Dict:
        """Add the plugin User-Agent to the request headers.

        Args:
            headers (Optional[Dict]): Request headers.

        Returns:
            Dict: Headers with the User-Agent.
        """
        if headers and CONST.HEADER_USER_AGENT in headers:
            return headers
        headers = add_user_agent(header=headers)
        ce_added_agent = headers.get(
            CONST.HEADER_USER_AGENT, CONST.DEFAULT_CE_USER_AGENT
        )
        headers[CONST.HEADER_USER_AGENT] = CONST.USER_AGENT_FORMAT.format(
            ce_agent=ce_added_agent,
            module=CONST.MODULE_NAME.lower(),
            plugin=self.plugin_name.lower().replace(
                CONST.USER_AGENT_SPACE, CONST.USER_AGENT_SPACE_REPLACEMENT
            ),
            version=self.plugin_version,
        )
        return headers

    def api_helper(
        self,
        logger_msg: str,
        endpoint: str,
        configuration: Optional[Dict],
        storage: Optional[Dict] = None,
        json_body: Any = None,
        form_body: Optional[Dict] = None,
        is_token_call: bool = False,
        is_validation: bool = False,
        regenerate_auth_token: bool = True,
        handled_message_ids: Union[str, Iterable[str]] = (),
        access_token: Optional[str] = None,
    ) -> Any:
        """Call the IDIRA API with retries and error handling.

        Every IDIRA endpoint is called with POST.

        Args:
            logger_msg (str): Operation, used in the log messages.
            endpoint (str): Endpoint path.
            configuration (Optional[Dict]): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            json_body (Any): JSON body of a data call.
            form_body (Optional[Dict]): Form body of the token call.
            is_token_call (bool): The request generates the token.
            is_validation (bool): The request is made by validate(); no
                retry and no wait.
            regenerate_auth_token (bool): Renew the token once on 401.
            handled_message_ids (Union[str, Iterable[str]]): MessageIDs
                of "success": false answers that the caller logs itself,
                or HANDLE_ALL_MESSAGE_IDS for all of them.
            access_token (Optional[str]): Token to send instead of the
                cached one (validate() only); a 401 is then not renewed.

        Returns:
            Any: Parsed JSON response.

        Raises:
            PaloAltoNetworksIDIRAPluginException: The call failed or
                IDIRA answered "success": false.
        """
        url = self._build_url(configuration, endpoint)
        headers = self._build_headers(
            configuration, storage, is_token_call, is_validation, access_token
        )
        if is_token_call:
            data = form_body
        else:
            data = None if json_body is None else json.dumps(json_body)
        debug_msg = CONST.DEBUG_API_REQUEST.format(
            logger_msg=logger_msg, method=CONST.METHOD_POST, url=url
        )
        self.logger.debug(message=f"{self.log_prefix}: {debug_msg}")
        try:
            response = self._send_with_retry(
                logger_msg, url, headers, data, is_validation
            )
        except PaloAltoNetworksIDIRAPluginException:
            raise
        except requests.exceptions.ReadTimeout as error:
            self._raise_request_error(error, logger_msg, is_token_call)
        except requests.exceptions.ProxyError as error:
            self._raise_request_error(error, logger_msg, is_token_call)
        except requests.exceptions.ConnectionError as error:
            self._raise_request_error(error, logger_msg, is_token_call)
        except requests.HTTPError as error:
            self._raise_request_error(error, logger_msg, is_token_call)
        except requests.exceptions.RequestException as error:
            # Includes an invalid Tenant URL (no scheme, unsupported
            # scheme or invalid host); the error is logged as returned.
            self._raise_request_error(error, logger_msg, is_token_call)
        except Exception as error:
            self._raise_unexpected_error(error, logger_msg)

        if (
            response.status_code == CONST.UNAUTHORIZED_STATUS
            and not is_token_call
            and access_token is None
        ):
            self._check_token_renewal(
                response, logger_msg, regenerate_auth_token
            )
            self.get_access_token(
                configuration,
                storage,
                force_refresh=True,
                is_validation=is_validation,
            )
            return self.api_helper(
                logger_msg=logger_msg,
                endpoint=endpoint,
                configuration=configuration,
                storage=storage,
                json_body=json_body,
                is_validation=is_validation,
                regenerate_auth_token=False,
                handled_message_ids=handled_message_ids,
            )
        if response.status_code in CONST.RETRY_STATUS_CODES:
            self._raise_retry_exhausted(response, logger_msg, is_validation)
        body = self.handle_error(
            response, logger_msg, is_validation, is_token_call
        )
        if not is_token_call:
            self._check_success(body, logger_msg, handled_message_ids)
        return body

    def _build_url(self, configuration: Optional[Dict], endpoint: str) -> str:
        """Build the URL of an endpoint.

        Args:
            configuration (Optional[Dict]): Configuration parameters.
            endpoint (str): Endpoint path.

        Returns:
            str: Tenant URL followed by the endpoint path.
        """
        return CONST.URL_FORMAT.format(
            base_url=self.get_config_params(configuration).tenant_url,
            endpoint=endpoint,
        )

    def _build_headers(
        self,
        configuration: Optional[Dict],
        storage: Optional[Dict],
        is_token_call: bool,
        is_validation: bool,
        access_token: Optional[str],
    ) -> Dict:
        """Build the request headers.

        Args:
            configuration (Optional[Dict]): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            is_token_call (bool): The request generates the token.
            is_validation (bool): The request is made by validate().
            access_token (Optional[str]): Token to send, when given.

        Returns:
            Dict: Request headers.
        """
        headers = {CONST.HEADER_ACCEPT: CONST.MIME_JSON}
        if is_token_call:
            headers[CONST.HEADER_CONTENT_TYPE] = CONST.MIME_FORM
        else:
            headers[CONST.HEADER_CONTENT_TYPE] = CONST.MIME_JSON
            token = access_token or self.get_access_token(
                configuration, storage, is_validation=is_validation
            )
            headers[CONST.HEADER_AUTHORIZATION] = CONST.BEARER_FORMAT.format(
                token=token
            )
        return self._add_user_agent(headers)

    @contextmanager
    def single_attempt(self) -> Generator[None, None, None]:
        """Send every request once, without retry or wait.

        Used by the UI-driven calls (validate, entities,
        action parameters and action validation), so that the UI never
        waits on retries. Pull and action execution keep their retries.

        Yields:
            None: While the block runs.
        """
        previous = self._single_attempt
        self._single_attempt = True
        try:
            yield
        finally:
            self._single_attempt = previous

    def _is_single_attempt(self, is_validation: bool) -> bool:
        """Check whether a request must be sent once only.

        Args:
            is_validation (bool): The request is made by validate().

        Returns:
            bool: True for validation and UI-driven calls.
        """
        return is_validation or self._single_attempt

    def _send_with_retry(
        self,
        logger_msg: str,
        url: str,
        headers: Dict,
        data: Any,
        is_validation: bool,
    ) -> requests.models.Response:
        """Send a request, retrying 429, 5xx, timeouts and lost connections.

        Proxy and TLS errors are not retried.

        Args:
            logger_msg (str): Operation, used in the log messages.
            url (str): Endpoint URL.
            headers (Dict): Request headers.
            data (Any): Request body (JSON text or form fields).
            is_validation (bool): Send once, without retry.

        Returns:
            requests.models.Response: Last response received.
        """
        for retry_counter in range(CONST.MAX_API_CALLS):
            is_last_attempt = (
                self._is_single_attempt(is_validation)
                or retry_counter == CONST.MAX_API_CALLS - 1
            )
            try:
                response = requests.request(
                    method=CONST.METHOD_POST,
                    url=url,
                    headers=headers,
                    data=data,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    timeout=CONST.REQUEST_TIMEOUT,
                )
            except (
                requests.exceptions.ProxyError,
                requests.exceptions.SSLError,
            ):
                raise
            except (
                requests.exceptions.Timeout,
                requests.exceptions.ConnectionError,
            ) as error:
                if is_last_attempt:
                    raise
                self._wait_before_retry(
                    type(error).__name__, logger_msg, {}, retry_counter
                )
                continue
            debug_msg = CONST.DEBUG_API_RESPONSE.format(
                logger_msg=logger_msg, status_code=response.status_code
            )
            self.logger.debug(message=f"{self.log_prefix}: {debug_msg}")
            if (
                response.status_code not in CONST.RETRY_STATUS_CODES
                or is_last_attempt
            ):
                return response
            self._wait_before_retry(
                response.status_code,
                logger_msg,
                response.headers,
                retry_counter,
            )

    def _wait_before_retry(
        self,
        reason: Any,
        logger_msg: str,
        headers: Dict,
        retry_counter: int,
    ):
        """Log the retry and wait before the next attempt.

        Args:
            reason (Any): Status code or error name that is retried.
            logger_msg (str): Operation, used in the log message.
            headers (Dict): Response headers.
            retry_counter (int): Index of the failed attempt.
        """
        wait_time = self._get_retry_wait(headers, retry_counter)
        message = CONST.MSG_RETRY.format(
            reason=reason,
            logger_msg=logger_msg,
            wait=wait_time,
            remaining=CONST.MAX_API_CALLS - 1 - retry_counter,
        )
        self.logger.info(message=f"{self.log_prefix}: {message}")
        time.sleep(wait_time)

    def _get_retry_wait(self, headers: Dict, retry_counter: int) -> float:
        """Get the wait before a retry.

        A numeric Retry-After header is used as is; otherwise the wait
        is DEFAULT_WAIT_TIME doubled for each retry. Both are capped at
        MAX_WAIT_TIME.

        Args:
            headers (Dict): Response headers.
            retry_counter (int): Index of the failed attempt.

        Returns:
            float: Seconds to wait.
        """
        wait_time = None
        retry_after = (headers or {}).get(CONST.HEADER_RETRY_AFTER)
        if retry_after is not None:
            try:
                wait_time = float(retry_after)
            except (TypeError, ValueError):
                wait_time = None
        if wait_time is None or not math.isfinite(wait_time) or (
            wait_time < 0
        ):
            wait_time = CONST.DEFAULT_WAIT_TIME * (
                CONST.BACKOFF_FACTOR ** retry_counter
            )
        return min(wait_time, CONST.MAX_WAIT_TIME)

    def _check_token_renewal(
        self,
        response: requests.models.Response,
        logger_msg: str,
        regenerate_auth_token: bool,
    ):
        """Allow one token renewal after a 401 response.

        Args:
            response (requests.models.Response): The 401 response.
            logger_msg (str): Operation, used in the log messages.
            regenerate_auth_token (bool): A renewal is still allowed.

        Raises:
            PaloAltoNetworksIDIRAAuthenticationException: The renewed
                token was rejected.
        """
        if not regenerate_auth_token:
            message = CONST.ERR_AUTH_05.format(logger_msg=logger_msg)
            self.log_error(
                message,
                details=self.sanitize_text(response.text),
                resolution=CONST.RES_AUTH_05,
            )
            raise PaloAltoNetworksIDIRAAuthenticationException(
                message,
                resolution=CONST.RES_AUTH_05,
                status_code=response.status_code,
            )
        message = CONST.MSG_TOKEN_REJECTED.format(logger_msg=logger_msg)
        self.logger.info(message=f"{self.log_prefix}: {message}")

    def _raise_retry_exhausted(
        self,
        response: requests.models.Response,
        logger_msg: str,
        is_validation: bool,
    ):
        """Raise for a 429 or 5xx response left after the retries.

        Args:
            response (requests.models.Response): Last response.
            logger_msg (str): Operation, used in the log message.
            is_validation (bool): The request was sent once only.

        Raises:
            PaloAltoNetworksIDIRAAPIException: Always.
        """
        status_code = response.status_code
        if status_code == CONST.TOO_MANY_REQUESTS_STATUS:
            retries = (
                0 if self._is_single_attempt(is_validation)
                else CONST.MAX_API_CALLS - 1
            )
            message = CONST.ERR_API_01.format(
                logger_msg=logger_msg, retries=retries
            )
        else:
            message = CONST.ERR_API_02.format(
                logger_msg=logger_msg, status_code=status_code
            )
        details = self.sanitize_text(response.text)
        self.log_error(message, details=details)
        raise PaloAltoNetworksIDIRAAPIException(
            message,
            status_code=status_code,
            details=details,
            is_transport_error=True,
        )

    def _raise_request_error(
        self, error: Exception, logger_msg: str, is_token_call: bool
    ):
        """Raise for a request that failed without a response.

        Args:
            error (Exception): Timeout, proxy, TLS, connection, HTTP or
                invalid URL error.
            logger_msg (str): Operation, used in the log message.
            is_token_call (bool): The request generates the token.

        Raises:
            PaloAltoNetworksIDIRAPluginException: Always.
        """
        details = self.sanitize_text(error)
        if is_token_call:
            message = CONST.ERR_AUTH_03.format(logger_msg=logger_msg)
            resolution = CONST.RES_AUTH_03
            exception_class = PaloAltoNetworksIDIRAAuthenticationException
        else:
            message = CONST.ERR_API_03.format(logger_msg=logger_msg)
            resolution = CONST.RES_API_03
            exception_class = PaloAltoNetworksIDIRAAPIException
        self.log_error(message, details=details, resolution=resolution)
        raise exception_class(
            message,
            resolution=resolution,
            details=details,
            is_transport_error=True,
        )

    def _raise_unexpected_error(self, error: Exception, logger_msg: str):
        """Raise for an unexpected error of a request.

        Args:
            error (Exception): Unexpected error.
            logger_msg (str): Operation, used in the log message.

        Raises:
            PaloAltoNetworksIDIRAAPIException: Always.
        """
        message = CONST.ERR_GEN_UNEXPECTED.format(
            logger_msg=logger_msg, error=self.sanitize_text(error)
        )
        self.log_error(message, details=traceback.format_exc())
        raise PaloAltoNetworksIDIRAAPIException(message)

    def handle_error(
        self,
        response: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
        is_token_call: bool = False,
    ) -> Any:
        """Return the JSON of a successful response, else raise.

        Args:
            response (requests.models.Response): API response.
            logger_msg (str): Operation, used in the log message.
            is_validation (bool): The request is made by validate().
            is_token_call (bool): The request generates the token.

        Returns:
            Any: Parsed JSON, or {} for 204.

        Raises:
            PaloAltoNetworksIDIRAPluginException: For any other status.
        """
        status_code = response.status_code
        if status_code in CONST.SUCCESS_STATUS_CODES:
            return self.parse_response(
                response, logger_msg, is_validation, is_token_call
            )
        if status_code == CONST.NO_CONTENT_STATUS:
            return {}
        exception_class = PaloAltoNetworksIDIRAAPIException
        if is_token_call and status_code in CONST.TOKEN_ERROR_STATUS_CODES:
            message = CONST.ERR_AUTH_01.format(logger_msg=logger_msg)
            resolution = CONST.RES_AUTH_01
            exception_class = PaloAltoNetworksIDIRAAuthenticationException
        elif status_code in CONST.API_ERRORS:
            message_format, resolution = CONST.API_ERRORS[status_code]
            message = message_format.format(logger_msg=logger_msg)
        else:
            message = CONST.ERR_API_07.format(
                logger_msg=logger_msg, status_code=status_code
            )
            resolution = None
        details = self.sanitize_text(response.text)
        self.log_error(message, details=details, resolution=resolution)
        raise exception_class(
            message,
            resolution=resolution,
            status_code=status_code,
            details=details,
        )

    def parse_response(
        self,
        response: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
        is_token_call: bool = False,
    ) -> Any:
        """Parse the JSON body of a response.

        Args:
            response (requests.models.Response): API response.
            logger_msg (str): Operation, used in the log message.
            is_validation (bool): The request is made by validate().
            is_token_call (bool): The request generates the token.

        Returns:
            Any: Parsed JSON.

        Raises:
            PaloAltoNetworksIDIRAPluginException: The body is not JSON.
        """
        try:
            return response.json()
        except ValueError:
            if is_token_call:
                message = CONST.ERR_AUTH_02.format(logger_msg=logger_msg)
                resolution = CONST.RES_AUTH_02
                exception_class = PaloAltoNetworksIDIRAAuthenticationException
            else:
                message = CONST.ERR_API_08.format(logger_msg=logger_msg)
                resolution = CONST.RES_API_08
                exception_class = PaloAltoNetworksIDIRAAPIException
            details = self.sanitize_text(response.text)
            self.log_error(message, details=details, resolution=resolution)
            raise exception_class(
                message,
                resolution=resolution,
                status_code=response.status_code,
                details=details,
            )

    def _check_success(
        self,
        body: Any,
        logger_msg: str,
        handled_message_ids: Union[str, Iterable[str]],
    ):
        """Raise when IDIRA answered HTTP 200 with "success": false.

        The error is logged here (E-API-09) unless the caller handles
        its MessageID.

        Args:
            body (Any): Parsed JSON response.
            logger_msg (str): Operation, used in the log message.
            handled_message_ids (Union[str, Iterable[str]]): MessageIDs
                that the caller logs itself, or HANDLE_ALL_MESSAGE_IDS.

        Raises:
            PaloAltoNetworksIDIRAAPIException: "success" is false.
        """
        if not isinstance(body, dict) or (
            body.get(CONST.RESPONSE_SUCCESS_KEY) is not False
        ):
            return
        message_id = body.get(CONST.RESPONSE_MESSAGE_ID_KEY)
        api_message = self.format_api_message(
            body.get(CONST.RESPONSE_MESSAGE_KEY)
        )
        details = self.sanitize_text(
            CONST.DETAILS_API_ERROR_FORMAT.format(
                message_id=message_id,
                error_id=body.get(CONST.RESPONSE_ERROR_ID_KEY),
                response=json.dumps(body, default=str),
            )
        )
        message = CONST.ERR_API_09.format(
            logger_msg=logger_msg, api_message=api_message
        )
        is_handled = handled_message_ids == CONST.HANDLE_ALL_MESSAGE_IDS or (
            message_id in handled_message_ids
        )
        if not is_handled:
            self.log_error(message, details=details)
        raise PaloAltoNetworksIDIRAAPIException(
            message,
            message_id=message_id,
            api_message=api_message,
            details=details,
        )

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------
    def get_config_params(
        self, configuration: Optional[Dict]
    ) -> IDIRAConfiguration:
        """Get the credentials from the configuration.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            IDIRAConfiguration: Tenant URL without whitespace and final
                '/', trimmed Username, and the Password as entered.
        """
        configuration = configuration or {}
        tenant_url = configuration.get(CONST.CONFIG_TENANT_URL)
        username = configuration.get(CONST.CONFIG_USERNAME)
        password = configuration.get(CONST.CONFIG_PASSWORD)
        return IDIRAConfiguration(
            tenant_url=(
                tenant_url.strip().rstrip(CONST.URL_PATH_SEPARATOR)
                if isinstance(tenant_url, str)
                else ""
            ),
            username=username.strip() if isinstance(username, str) else "",
            password=password if isinstance(password, str) else "",
        )

    def has_credentials(self, configuration: Optional[Dict]) -> bool:
        """Check that the Tenant URL, Username and Password are provided.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            bool: True when all three are provided.
        """
        config = self.get_config_params(configuration)
        return bool(config.tenant_url and config.username and config.password)

    def is_pull_attributes_enabled(
        self, configuration: Optional[Dict]
    ) -> bool:
        """Check whether Pull Additional Attributes is 'Yes'.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            bool: True when it is 'Yes'.
        """
        value = (configuration or {}).get(
            CONST.CONFIG_PULL_ADDITIONAL_ATTRIBUTES
        )
        return isinstance(value, str) and value.strip() == CONST.PULL_YES

    # ------------------------------------------------------------------
    # Common validation method
    # ------------------------------------------------------------------
    def validate_parameter(
        self,
        label: str,
        value: Any,
        context: str,
        expected_type: Union[type, Tuple[type, ...]] = str,
        is_required: bool = True,
        allowed_values: Optional[Iterable] = None,
        check: Optional[Callable[[Any], bool]] = None,
        source_field: str = CONST.SOURCE_FIELD_ALLOWED,
        resolution: Optional[str] = None,
        message: Optional[str] = None,
        strip: bool = True,
    ) -> Optional[ValidationResult]:
        """Validate one configuration or action parameter.

        Checks, in order: required and empty (text is trimmed first,
        unless strip is False), Source Field rule (action parameters
        only), type, allowed values, then check(value).

        Args:
            label (str): Parameter label.
            value (Any): Parameter value.
            context (str): CONTEXT_CONFIGURATION or CONTEXT_ACTION.
            expected_type (Union[type, Tuple[type, ...]]): Accepted type.
            is_required (bool): An empty value is an error.
            allowed_values (Optional[Iterable]): Accepted values.
            check (Optional[Callable[[Any], bool]]): Rule the value must
                pass.
            source_field (str): SOURCE_FIELD_ALLOWED (a Source Field value
                is checked when the action runs), SOURCE_FIELD_FORBIDDEN
                or SOURCE_FIELD_REQUIRED.
            resolution (Optional[str]): Resolution of a failure; by
                default 'Ensure that a valid <label> is provided.'.
            message (Optional[str]): Message used for every failure of
                this parameter instead of the standard ones, for errors
                that have their own catalogue entry.
            strip (bool): Trim text before the checks (False for the
                Password).

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        default_resolution = resolution or CONST.RES_VAL_02.format(
            label=label
        )
        if strip and isinstance(value, str):
            value = value.strip()
        if value is None or (isinstance(value, (str, list)) and not value):
            if not is_required:
                return None
            if message:
                required_resolution = resolution
            elif context == CONST.CONTEXT_CONFIGURATION:
                required_resolution = CONST.RES_VAL_01.format(label=label)
            else:
                required_resolution = default_resolution
            return self._validation_failure(
                context,
                CONST.VAL_FRAGMENT_REQUIRED.format(
                    label=label, context=context
                ),
                required_resolution,
                message,
            )
        if context == CONST.CONTEXT_ACTION:
            is_source = self.is_source_value(value)
            if source_field == CONST.SOURCE_FIELD_FORBIDDEN and is_source:
                return self._validation_failure(
                    context,
                    CONST.VAL_FRAGMENT_SOURCE_FORBIDDEN.format(label=label),
                    resolution if message else (
                        CONST.RES_ACT_02_STATIC.format(label=label)
                    ),
                    message,
                )
            if source_field == CONST.SOURCE_FIELD_REQUIRED and not is_source:
                return self._validation_failure(
                    context,
                    CONST.VAL_FRAGMENT_SOURCE_REQUIRED.format(label=label),
                    resolution if message else (
                        CONST.RES_ACT_02_SOURCE.format(label=label)
                    ),
                    message,
                )
            if is_source:
                if source_field == CONST.SOURCE_FIELD_ALLOWED:
                    info_msg = CONST.MSG_SOURCE_FIELD_DEFERRED.format(
                        label=label
                    )
                    self.logger.info(message=f"{self.log_prefix}: {info_msg}")
                return None
        invalid_text = CONST.VAL_FRAGMENT_INVALID.format(label=label)
        if not self._is_expected_type(value, expected_type):
            return self._validation_failure(
                context, invalid_text, default_resolution, message
            )
        if allowed_values is not None and value not in allowed_values:
            return self._validation_failure(
                context, invalid_text, default_resolution, message
            )
        if check is not None and not check(value):
            return self._validation_failure(
                context, invalid_text, default_resolution, message
            )
        return None

    def _is_expected_type(
        self, value: Any, expected_type: Union[type, Tuple[type, ...]]
    ) -> bool:
        """Check the type of a value; a bool is not a number or a text.

        Args:
            value (Any): Value.
            expected_type (Union[type, Tuple[type, ...]]): Accepted type.

        Returns:
            bool: True when the value has the accepted type.
        """
        types = (
            expected_type
            if isinstance(expected_type, tuple)
            else (expected_type,)
        )
        if isinstance(value, bool) and bool not in types and (
            object not in types
        ):
            return False
        return isinstance(value, types)

    def _validation_failure(
        self,
        context: str,
        text: str,
        resolution: Optional[str],
        message: Optional[str] = None,
    ) -> ValidationResult:
        """Log a validation error and build the failed result.

        Args:
            context (str): CONTEXT_CONFIGURATION or CONTEXT_ACTION.
            text (str): Failure text, after the context prefix.
            resolution (Optional[str]): Resolution for the user.
            message (Optional[str]): Full message used instead of the
                context prefix and the text.

        Returns:
            ValidationResult: Failed result with the message.
        """
        if not message:
            message = CONST.VALIDATION_MESSAGE_FORMAT.format(
                prefix=CONST.VALIDATION_PREFIXES[context], text=text
            )
        self.log_error(message, resolution=resolution)
        return ValidationResult(success=False, message=message)

    def is_source_value(self, value: Any) -> bool:
        """Check whether a parameter value is a Source Field.

        Args:
            value (Any): Parameter value.

        Returns:
            bool: True when it is a text that starts with '$'.
        """
        return isinstance(value, str) and value.strip().startswith(
            CONST.SOURCE_FIELD_MARKER
        )

    def is_valid_uuid(self, value: Any) -> bool:
        """Check that a value is an IDIRA user ID (a UUID).

        Args:
            value (Any): Value.

        Returns:
            bool: True for a UUID text.
        """
        return isinstance(value, str) and bool(
            re.match(CONST.UUID_PATTERN, value.strip())
        )

    def is_valid_role_name(self, value: Any) -> bool:
        """Check the length of a New Role Name.

        Args:
            value (Any): New Role Name.

        Returns:
            bool: True for a text of at most MAX_ROLE_NAME_LENGTH
                characters.
        """
        return isinstance(value, str) and (
            len(value.strip()) <= CONST.MAX_ROLE_NAME_LENGTH
        )

    # ------------------------------------------------------------------
    # Access token
    # ------------------------------------------------------------------
    def get_credentials_hash(self, configuration: Optional[Dict]) -> str:
        """Hash the parameters that identify the access token.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            str: SHA-256 hex digest of Tenant URL, Username and Password.
        """
        config = self.get_config_params(configuration)
        parts = [config.tenant_url, config.username, config.password]
        return hashlib.sha256(
            CONST.HASH_SEPARATOR.join(parts).encode(CONST.TEXT_ENCODING)
        ).hexdigest()

    def get_access_token(
        self,
        configuration: Optional[Dict],
        storage: Optional[Dict],
        force_refresh: bool = False,
        is_validation: bool = False,
    ) -> str:
        """Get a valid access token, from the cache or from IDIRA.

        A new token is requested when none is cached, when it expires
        within TOKEN_REFRESH_MARGIN seconds, when the credentials changed
        or when force_refresh is set.

        Args:
            configuration (Optional[Dict]): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            force_refresh (bool): Request a new token.
            is_validation (bool): The request is made by validate().

        Returns:
            str: Access token.
        """
        storage = storage if storage is not None else {}
        credentials_hash = self.get_credentials_hash(configuration)
        if not force_refresh and self._is_cached_token_valid(
            storage, credentials_hash
        ):
            self.logger.debug(
                message=f"{self.log_prefix}: {CONST.DEBUG_TOKEN_REUSED}"
            )
            return storage[CONST.STORAGE_ACCESS_TOKEN]
        access_token, expires_in = self.request_token(
            configuration, is_validation
        )
        storage[CONST.STORAGE_ACCESS_TOKEN] = access_token
        storage[CONST.STORAGE_TOKEN_EXPIRY] = self._now() + expires_in
        storage[CONST.STORAGE_CREDENTIALS_HASH] = credentials_hash
        debug_msg = CONST.DEBUG_TOKEN_GENERATED.format(expires_in=expires_in)
        self.logger.debug(message=f"{self.log_prefix}: {debug_msg}")
        return access_token

    def _is_cached_token_valid(
        self, storage: Dict, credentials_hash: str
    ) -> bool:
        """Check whether the cached token can be used.

        Args:
            storage (Dict): Storage holding the token cache.
            credentials_hash (str): Hash of the current credentials.

        Returns:
            bool: True when the cached token is usable.
        """
        access_token = storage.get(CONST.STORAGE_ACCESS_TOKEN)
        token_expiry = storage.get(CONST.STORAGE_TOKEN_EXPIRY)
        if not access_token or (
            storage.get(CONST.STORAGE_CREDENTIALS_HASH) != credentials_hash
        ):
            return False
        if isinstance(token_expiry, bool) or not isinstance(
            token_expiry, (int, float)
        ):
            return False
        return token_expiry - self._now() > CONST.TOKEN_REFRESH_MARGIN

    def request_token(
        self, configuration: Optional[Dict], is_validation: bool = False
    ) -> Tuple[str, float]:
        """Request a new access token from IDIRA.

        Args:
            configuration (Optional[Dict]): Configuration parameters.
            is_validation (bool): The request is made by validate().

        Returns:
            Tuple[str, float]: Access token and lifetime in seconds.

        Raises:
            PaloAltoNetworksIDIRAAuthenticationException: No token could
                be generated.
        """
        config = self.get_config_params(configuration)
        form_body = {
            CONST.TOKEN_GRANT_TYPE_KEY: CONST.GRANT_TYPE_CLIENT_CREDENTIALS,
            CONST.TOKEN_CLIENT_ID_KEY: config.username,
            CONST.TOKEN_CLIENT_SECRET_KEY: config.password,
        }
        # validate() reports the token errors as a credential check.
        logger_msg = (
            CONST.LOGGER_MSG_USER_INFO
            if is_validation
            else CONST.LOGGER_MSG_TOKEN
        )
        response = self.api_helper(
            logger_msg=logger_msg,
            endpoint=CONST.TOKEN_ENDPOINT,
            configuration=configuration,
            form_body=form_body,
            is_token_call=True,
            is_validation=is_validation,
        )
        access_token = (
            response.get(CONST.ACCESS_TOKEN_KEY)
            if isinstance(response, dict)
            else None
        )
        if not access_token or not isinstance(access_token, str):
            details = self._token_response_details(response)
            message = CONST.ERR_AUTH_02.format(logger_msg=logger_msg)
            self.log_error(
                message,
                details=details,
                resolution=CONST.RES_AUTH_02,
            )
            raise PaloAltoNetworksIDIRAAuthenticationException(
                message,
                resolution=CONST.RES_AUTH_02,
                details=details,
            )
        return access_token, self._get_expires_in(response)

    def _token_response_details(self, response: Any) -> str:
        """Build the log details of an invalid token response.

        The access_token value is replaced whatever its type, and the
        JSON text (not the Python repr) is sanitized, so the token
        patterns apply.

        Args:
            response (Any): Parsed token response.

        Returns:
            str: Sanitized JSON text of the response.
        """
        if isinstance(response, dict) and response.get(
            CONST.ACCESS_TOKEN_KEY
        ):
            response = {**response, CONST.ACCESS_TOKEN_KEY: CONST.REDACTED}
        return self.sanitize_text(json.dumps(response, default=str))

    def _get_expires_in(self, response: Dict) -> float:
        """Get the token lifetime from the token response.

        Args:
            response (Dict): Token response.

        Returns:
            float: Lifetime in seconds; DEFAULT_TOKEN_EXPIRES_IN when it
                is missing, not numeric or not positive.
        """
        expires_in = response.get(CONST.EXPIRES_IN_KEY)
        if isinstance(expires_in, str):
            try:
                expires_in = float(expires_in)
            except ValueError:
                expires_in = None
        if (
            isinstance(expires_in, bool)
            or not isinstance(expires_in, (int, float))
            or not math.isfinite(expires_in)
            or expires_in <= 0
        ):
            return CONST.DEFAULT_TOKEN_EXPIRES_IN
        return expires_in

    def _now(self) -> float:
        """Return the current time as epoch seconds."""
        return time.time()

    # ------------------------------------------------------------------
    # RedRock query builder
    # ------------------------------------------------------------------
    def quote_value(self, value: Any) -> str:
        """Quote a value for a RedRock 'where' clause.

        Args:
            value (Any): Value.

        Returns:
            str: The value in single quotes, with every quote doubled.
        """
        text = str(value).replace(CONST.QUOTE_CHARACTER, CONST.ESCAPED_QUOTE)
        return f"{CONST.QUOTE_CHARACTER}{text}{CONST.QUOTE_CHARACTER}"

    def is_valid_column_name(self, name: Any) -> bool:
        """Check that a name can be used as a RedRock column.

        Args:
            name (Any): Column name.

        Returns:
            bool: True when it matches COLUMN_NAME_PATTERN.
        """
        return isinstance(name, str) and bool(
            re.match(CONST.COLUMN_NAME_PATTERN, name)
        )

    def get_users_columns(self, attributes: List[Dict]) -> List[str]:
        """Get the Users columns to select.

        Args:
            attributes (List[Dict]): Resolved additional attributes.

        Returns:
            List[str]: Standard columns, then one column per attribute,
                each a valid column name and listed once.
        """
        columns = [
            spec[CONST.MAPPING_COLUMN]
            for spec in CONST.USERS_FIELD_MAPPING.values()
        ]
        columns.extend(
            attribute[CONST.ATTRIBUTE_NAME_KEY] for attribute in attributes
        )
        return [
            column
            for column in dict.fromkeys(columns)
            if self.is_valid_column_name(column)
        ]

    def build_select_script(self, columns: List[str]) -> str:
        """Build the RedRock script that pulls the users.

        Args:
            columns (List[str]): Columns to select.

        Returns:
            str: Script with the valid column names only.
        """
        valid_columns = [
            column for column in columns if self.is_valid_column_name(column)
        ]
        return CONST.USERS_SELECT_SCRIPT.format(
            columns=CONST.COLUMN_SEPARATOR.join(valid_columns)
        )

    def build_redrock_body(
        self,
        script: str,
        page: int,
        page_size: int,
        sort_by: Optional[str] = None,
    ) -> Dict:
        """Build the body of a RedRock query.

        Args:
            script (str): RedRock script.
            page (int): Page number, starting at 1.
            page_size (int): Rows per page.
            sort_by (Optional[str]): Sort column, when the query sorts.

        Returns:
            Dict: Request body.
        """
        args = {
            CONST.REDROCK_PAGE_NUMBER_KEY: page,
            CONST.REDROCK_PAGE_SIZE_KEY: page_size,
            CONST.REDROCK_LIMIT_KEY: page_size,
            CONST.REDROCK_CACHING_KEY: CONST.CACHING_LIVE,
        }
        if sort_by:
            args[CONST.REDROCK_SORT_BY_KEY] = sort_by
            args[CONST.REDROCK_DIRECTION_KEY] = (
                CONST.REDROCK_DIRECTION_ASCENDING
            )
        return {CONST.REDROCK_SCRIPT_KEY: script, CONST.REDROCK_ARGS_KEY: args}

    def get_result(self, response: Any) -> Dict:
        """Get the Result object of an IDIRA answer.

        Args:
            response (Any): Parsed JSON response.

        Returns:
            Dict: Result, or {} when there is none.
        """
        if not isinstance(response, dict):
            return {}
        result = response.get(CONST.RESPONSE_RESULT_KEY)
        return result if isinstance(result, dict) else {}

    def get_rows(self, result: Dict) -> List[Dict]:
        """Get the rows of a RedRock result.

        Args:
            result (Dict): RedRock Result object.

        Returns:
            List[Dict]: Row object of each result.
        """
        results = result.get(CONST.RESPONSE_RESULTS_KEY)
        if not isinstance(results, list):
            return []
        rows = []
        for item in results:
            row = item.get(CONST.RESPONSE_ROW_KEY) if isinstance(
                item, dict
            ) else None
            if isinstance(row, dict):
                rows.append(row)
        return rows

    def get_full_count(self, result: Dict) -> Optional[int]:
        """Get the total number of rows of a RedRock query.

        Args:
            result (Dict): RedRock Result object.

        Returns:
            Optional[int]: FullCount, or None when it is not a number.
        """
        full_count = result.get(CONST.RESPONSE_FULL_COUNT_KEY)
        if isinstance(full_count, bool) or not isinstance(full_count, int):
            return None
        return full_count

    # ------------------------------------------------------------------
    # IDIRA calls
    # ------------------------------------------------------------------
    def get_user_info(
        self, configuration: Dict, access_token: str
    ) -> Dict:
        """Check that IDIRA accepts the token (validate() only).

        Every "success": false answer is left to the caller to log.

        Args:
            configuration (Dict): Configuration parameters.
            access_token (str): Token generated by validate().

        Returns:
            Dict: Result object of GetUserInfo.
        """
        response = self.api_helper(
            logger_msg=CONST.LOGGER_MSG_USER_INFO,
            endpoint=CONST.GET_USER_INFO_ENDPOINT,
            configuration=configuration,
            json_body={},
            is_validation=True,
            handled_message_ids=CONST.HANDLE_ALL_MESSAGE_IDS,
            access_token=access_token,
        )
        return self.get_result(response)

    def count_users(self, configuration: Dict, access_token: str) -> int:
        """Count the users the service user can read (validate() only).

        Args:
            configuration (Dict): Configuration parameters.
            access_token (str): Token generated by validate().

        Returns:
            int: FullCount of 'Select ID from Users', or the number of
                rows returned when FullCount is missing.
        """
        response = self.api_helper(
            logger_msg=CONST.LOGGER_MSG_COUNT_USERS,
            endpoint=CONST.REDROCK_QUERY_ENDPOINT,
            configuration=configuration,
            json_body=self.build_redrock_body(
                CONST.USERS_COUNT_SCRIPT,
                CONST.FIRST_PAGE,
                CONST.VALIDATION_PAGE_SIZE,
            ),
            is_validation=True,
            access_token=access_token,
        )
        result = self.get_result(response)
        full_count = self.get_full_count(result)
        if full_count is None:
            return len(self.get_rows(result))
        return full_count

    def iter_redrock_pages(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        script: str,
        page_size: int,
        logger_msg_format: str,
        sort_by: Optional[str] = None,
    ) -> Iterator[Tuple[int, List[Dict]]]:
        """Run a RedRock query page by page.

        FullCount is read from page 1. Paging stops when the rows
        received reach FullCount or when a page is empty. When FullCount
        is missing, it stops at the first page with fewer rows than
        page_size. In every case it stops after MAX_REDROCK_PAGES pages
        (ERR_API_PAGE_LIMIT is logged).

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            script (str): RedRock script.
            page_size (int): Rows per page.
            logger_msg_format (str): Operation, with a {page} field.
            sort_by (Optional[str]): Sort column, when the query sorts.

        Yields:
            Tuple[int, List[Dict]]: Page number and its rows.
        """
        page = CONST.FIRST_PAGE
        received = 0
        full_count = None
        while True:
            response = self.api_helper(
                logger_msg=logger_msg_format.format(page=page),
                endpoint=CONST.REDROCK_QUERY_ENDPOINT,
                configuration=configuration,
                storage=storage,
                json_body=self.build_redrock_body(
                    script, page, page_size, sort_by
                ),
            )
            result = self.get_result(response)
            if page == CONST.FIRST_PAGE:
                full_count = self.get_full_count(result)
            rows = self.get_rows(result)
            if not rows:
                return
            yield page, rows
            received += len(rows)
            if full_count is not None and received >= full_count:
                return
            if full_count is None and len(rows) < page_size:
                return
            if page >= CONST.MAX_REDROCK_PAGES:
                self.log_error(
                    CONST.ERR_API_PAGE_LIMIT.format(
                        logger_msg=logger_msg_format.format(page=page),
                        max_pages=CONST.MAX_REDROCK_PAGES,
                    )
                )
                return
            page += 1

    def get_schema(
        self, configuration: Dict, storage: Optional[Dict]
    ) -> List[Dict]:
        """Get the additional attributes of the users.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.

        Returns:
            List[Dict]: {'Name', 'Type'} of each attribute.
        """
        response = self.api_helper(
            logger_msg=CONST.LOGGER_MSG_SCHEMA,
            endpoint=CONST.GET_SCHEMA_ENDPOINT,
            configuration=configuration,
            storage=storage,
            json_body={CONST.SCHEMA_TABLE_KEY: CONST.SCHEMA_TABLE_USERS},
        )
        columns = self.get_result(response).get(CONST.RESPONSE_COLUMNS_KEY)
        attributes = []
        for column in columns if isinstance(columns, list) else []:
            if not isinstance(column, dict):
                continue
            name = column.get(CONST.ATTRIBUTE_NAME_KEY)
            attribute_type = column.get(CONST.ATTRIBUTE_TYPE_KEY)
            if isinstance(name, str) and name.strip():
                attributes.append(
                    {
                        CONST.ATTRIBUTE_NAME_KEY: name.strip(),
                        CONST.ATTRIBUTE_TYPE_KEY: (
                            attribute_type
                            if isinstance(attribute_type, str)
                            else ""
                        ),
                    }
                )
        return attributes

    def list_static_roles(
        self, configuration: Dict, storage: Optional[Dict]
    ) -> List[Dict]:
        """Get the static roles that are not read-only.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.

        Returns:
            List[Dict]: {'id', 'name'} of each role, sorted by name
                (case-insensitive).
        """
        script = CONST.STATIC_ROLES_SCRIPT.format(
            role_type=self.quote_value(CONST.ROLE_TYPE_STATIC)
        )
        roles = []
        for _, rows in self.iter_redrock_pages(
            configuration,
            storage,
            script,
            CONST.ROLES_PAGE_SIZE,
            CONST.LOGGER_MSG_ROLES_PAGE,
        ):
            for row in rows:
                role = self._to_static_role(row)
                if role:
                    roles.append(role)
        return sorted(
            roles, key=lambda role: role[CONST.ROLE_NAME_KEY].lower()
        )

    def _to_static_role(self, row: Dict) -> Optional[Dict]:
        """Build a role from a Role row when it is static and writable.

        Args:
            row (Dict): Row of the Role table.

        Returns:
            Optional[Dict]: {'id', 'name'}, or None for another role.
        """
        role_id = self._to_string(row.get(CONST.ROLE_ID_COLUMN))
        if not role_id:
            return None
        if row.get(CONST.ROLE_TYPE_COLUMN) != CONST.ROLE_TYPE_STATIC:
            return None
        if self._to_boolean(row.get(CONST.ROLE_READ_ONLY_COLUMN)) is True:
            return None
        name = self._to_string(row.get(CONST.ROLE_NAME_COLUMN)) or role_id
        return {CONST.ROLE_ID_KEY: role_id, CONST.ROLE_NAME_KEY: name}

    def find_role_by_name(
        self, configuration: Dict, storage: Optional[Dict], name: str
    ) -> Optional[str]:
        """Get the ID of a role from its name.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            name (str): Role name.

        Returns:
            Optional[str]: Role ID, or None when no role has this name.
        """
        response = self.api_helper(
            logger_msg=CONST.LOGGER_MSG_FIND_ROLE.format(
                name=self.format_value(name)
            ),
            endpoint=CONST.REDROCK_QUERY_ENDPOINT,
            configuration=configuration,
            storage=storage,
            json_body=self.build_redrock_body(
                CONST.ROLE_BY_NAME_SCRIPT.format(name=self.quote_value(name)),
                CONST.FIRST_PAGE,
                CONST.ROLES_PAGE_SIZE,
            ),
        )
        for row in self.get_rows(self.get_result(response)):
            role_id = self._to_string(row.get(CONST.ROLE_ID_COLUMN))
            if role_id and row.get(CONST.ROLE_NAME_COLUMN) == name:
                return role_id
        return None

    def create_role(
        self, configuration: Dict, storage: Optional[Dict], name: str
    ):
        """Create a static role.

        Every "success": false answer is left to the caller to log.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            name (str): Role name.
        """
        self.api_helper(
            logger_msg=CONST.LOGGER_MSG_CREATE_ROLE.format(
                name=self.format_value(name)
            ),
            endpoint=CONST.STORE_ROLE_ENDPOINT,
            configuration=configuration,
            storage=storage,
            json_body={
                CONST.STORE_ROLE_NAME_KEY: name,
                CONST.STORE_ROLE_DESCRIPTION_KEY: CONST.ROLE_DESCRIPTION,
            },
            handled_message_ids=CONST.HANDLE_ALL_MESSAGE_IDS,
        )

    def lookup_user_ids(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        user_ids: List[str],
        label: str,
    ) -> Set[str]:
        """Get the user IDs that exist in IDIRA.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            user_ids (List[str]): At most ACTION_BATCH_SIZE user IDs.
            label (str): Action label, used in the log messages.

        Returns:
            Set[str]: IDs returned by IDIRA, in lower case.
        """
        script = CONST.USERS_LOOKUP_SCRIPT.format(
            ids=CONST.COLUMN_SEPARATOR.join(
                self.quote_value(user_id) for user_id in user_ids
            )
        )
        response = self.api_helper(
            logger_msg=CONST.LOGGER_MSG_LOOKUP_USERS.format(
                count=len(user_ids), label=label
            ),
            endpoint=CONST.REDROCK_QUERY_ENDPOINT,
            configuration=configuration,
            storage=storage,
            json_body=self.build_redrock_body(
                script,
                CONST.FIRST_PAGE,
                max(CONST.ACTION_BATCH_SIZE, len(user_ids)),
            ),
        )
        found = set()
        for row in self.get_rows(self.get_result(response)):
            user_id = self._to_string(row.get(CONST.COLUMN_ID))
            if user_id:
                found.add(user_id.lower())
        return found

    def update_role_members(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        operation: str,
        role: Dict,
        user_ids: List[str],
        logger_msg: str,
    ):
        """Add users to a role, or remove them from it.

        Every "success": false answer is left to the caller to log.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            operation (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE.
            role (Dict): {'id', 'name'} of the role.
            user_ids (List[str]): User IDs confirmed by the lookup.
            logger_msg (str): The call, used in the log messages; it
                names the action when the call reverts it.
        """
        self.api_helper(
            logger_msg=logger_msg,
            endpoint=CONST.ROLE_OPERATION_ENDPOINTS[operation],
            configuration=configuration,
            storage=storage,
            json_body={
                CONST.ROLE_MEMBERS_NAME_KEY: role[CONST.ROLE_ID_KEY],
                CONST.ROLE_MEMBERS_USERS_KEY: list(user_ids),
            },
            handled_message_ids=CONST.HANDLE_ALL_MESSAGE_IDS,
        )

    def set_attribute(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        user_id: str,
        name: str,
        value: Any,
    ):
        """Set or clear an additional attribute of a user.

        Every "success": false answer is left to the caller to log.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            user_id (str): User ID confirmed by the lookup.
            name (str): Attribute name.
            value (Any): Value to set; ATTRIBUTE_CLEAR_VALUE clears it.
        """
        self.api_helper(
            logger_msg=CONST.LOGGER_MSG_SET_ATTRIBUTE.format(
                name=name, user_id=user_id
            ),
            endpoint=CONST.SET_COLUMNS_ENDPOINT,
            configuration=configuration,
            storage=storage,
            json_body={
                CONST.SCHEMA_TABLE_KEY: CONST.SCHEMA_TABLE_USERS,
                CONST.SCHEMA_ID_KEY: user_id,
                CONST.SCHEMA_COLUMNS_KEY: {name: value},
            },
            handled_message_ids=CONST.HANDLE_ALL_MESSAGE_IDS,
        )

    # ------------------------------------------------------------------
    # Records
    # ------------------------------------------------------------------
    def build_records(
        self, rows: List[Dict], attributes: List[Dict]
    ) -> Tuple[List[Dict], int]:
        """Build the records of a page of users.

        Args:
            rows (List[Dict]): Rows of the Users table.
            attributes (List[Dict]): Resolved additional attributes.

        Returns:
            Tuple[List[Dict], int]: Records, and the number of rows
                skipped because the user ID is missing.
        """
        records = []
        skipped = 0
        for row in rows:
            record = self.build_record(row, attributes)
            if record is None:
                skipped += 1
            else:
                records.append(record)
        return records, skipped

    def build_record(
        self, row: Dict, attributes: List[Dict]
    ) -> Optional[Dict]:
        """Build the record of one user.

        Every field is written, with None for an empty value, so that a
        value cleared in IDIRA is also cleared in Cloud Exchange.

        Args:
            row (Dict): Row of the Users table.
            attributes (List[Dict]): Resolved additional attributes.

        Returns:
            Optional[Dict]: Record, or None when the user ID is missing.
        """
        if not self._to_string(row.get(CONST.COLUMN_ID)):
            return None
        record = {}
        for field_name, spec in CONST.USERS_FIELD_MAPPING.items():
            record[field_name] = self.convert_value(
                row.get(spec[CONST.MAPPING_COLUMN]), spec[CONST.MAPPING_TYPE]
            )
        for attribute in attributes:
            name = attribute[CONST.ATTRIBUTE_NAME_KEY]
            record[CONST.ATTRIBUTE_FIELD_PREFIX + name] = self.convert_value(
                row.get(name),
                self.get_attribute_field_type(attribute),
            )
        return record

    def convert_value(self, value: Any, field_type: str) -> Any:
        """Convert an IDIRA value to an entity field type.

        Args:
            value (Any): IDIRA value.
            field_type (str): Entity field type.

        Returns:
            Any: Converted value, or None when it is empty or does not
                match the type.
        """
        conversion = self._conversions.get(field_type, self._to_string)
        return conversion(value)

    def _to_string(self, value: Any) -> Optional[str]:
        """Convert a value to a text.

        Args:
            value (Any): Value.

        Returns:
            Optional[str]: Trimmed text, or None when it is empty.
        """
        if value is None:
            return None
        if isinstance(value, bool):
            return CONST.TRUE_TEXT if value else CONST.FALSE_TEXT
        if isinstance(value, list):
            items = [self._to_string(item) for item in value]
            text = CONST.ATTRIBUTE_LIST_SEPARATOR.join(
                item for item in items if item
            )
            return text or None
        text = str(value).strip()
        return text or None

    def _to_number(self, value: Any) -> Optional[Union[int, float]]:
        """Convert a value to a number.

        Args:
            value (Any): Value.

        Returns:
            Optional[Union[int, float]]: Number (0 is kept), or None.
        """
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, (int, float)):
            return value if math.isfinite(value) else None
        if not isinstance(value, str) or not value.strip():
            return None
        text = value.strip()
        if re.match(CONST.INTEGER_VALUE_PATTERN, text):
            return int(text)
        try:
            number = float(text)
        except ValueError:
            return None
        return number if math.isfinite(number) else None

    def _to_boolean(self, value: Any) -> Optional[bool]:
        """Convert a value to a boolean.

        Args:
            value (Any): Value.

        Returns:
            Optional[bool]: Boolean (False is kept), or None.
        """
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            text = value.strip().lower()
            if text == CONST.TRUE_TEXT:
                return True
            if text == CONST.FALSE_TEXT:
                return False
        return None

    def parse_idira_date(self, value: Any) -> Optional[datetime]:
        """Convert an IDIRA date '/Date(<milliseconds>)/' to a datetime.

        Args:
            value (Any): IDIRA date.

        Returns:
            Optional[datetime]: Timezone-aware UTC datetime, or None when
                the value does not have this format.
        """
        if not isinstance(value, str):
            return None
        match = re.match(CONST.IDIRA_DATE_PATTERN, value.strip())
        if not match:
            return None
        try:
            return datetime.fromtimestamp(
                int(match.group(1)) / CONST.MILLISECONDS_PER_SECOND,
                tz=timezone.utc,
            )
        except (OverflowError, OSError, ValueError):
            return None

    # ------------------------------------------------------------------
    # Additional attributes
    # ------------------------------------------------------------------
    def find_attribute(
        self, schema: List[Dict], name: Any
    ) -> Optional[Dict]:
        """Find an attribute by name.

        Args:
            schema (List[Dict]): Attributes from GetSchema.
            name (Any): Attribute name.

        Returns:
            Optional[Dict]: The attribute, or None when it is missing.
        """
        if not isinstance(name, str):
            return None
        name = name.strip()
        for attribute in schema or []:
            if attribute[CONST.ATTRIBUTE_NAME_KEY] == name:
                return attribute
        return None

    def get_attribute_field_type(self, attribute: Dict) -> str:
        """Get the entity field type of an attribute.

        Args:
            attribute (Dict): Attribute from GetSchema.

        Returns:
            str: Entity field type; string for an unknown type.
        """
        return CONST.ATTRIBUTE_TYPE_TO_FIELD_TYPE.get(
            attribute.get(CONST.ATTRIBUTE_TYPE_KEY), CONST.FIELD_TYPE_STRING
        )

    def sort_attributes(self, schema: List[Dict]) -> List[Dict]:
        """Sort the attributes by name, case-insensitive.

        Args:
            schema (List[Dict]): Attributes from GetSchema.

        Returns:
            List[Dict]: Sorted attributes, each name listed once.
        """
        unique = {
            attribute[CONST.ATTRIBUTE_NAME_KEY]: attribute
            for attribute in schema or []
        }
        return sorted(unique.values(), key=lambda attribute: attribute[
            CONST.ATTRIBUTE_NAME_KEY
        ].lower())

    # ------------------------------------------------------------------
    # Action parameters
    # ------------------------------------------------------------------
    def _build_param(
        self,
        param_key: str,
        param_type: str,
        mandatory: bool,
        description: str,
        default: Any = "",
        choices: Optional[List[Dict]] = None,
    ) -> Dict:
        """Build an action parameter definition.

        Args:
            param_key (str): Parameter key.
            param_type (str): Parameter type.
            mandatory (bool): The parameter is mandatory.
            description (str): Tooltip.
            default (Any): Default value.
            choices (Optional[List[Dict]]): Choices of a choice field.

        Returns:
            Dict: Parameter definition.
        """
        param = {
            CONST.FIELD_LABEL_KEY: CONST.PARAM_LABELS[param_key],
            CONST.FIELD_KEY_KEY: param_key,
            CONST.FIELD_TYPE_KEY: param_type,
            CONST.FIELD_DEFAULT_KEY: default,
            CONST.FIELD_MANDATORY_KEY: mandatory,
            CONST.FIELD_DESCRIPTION_KEY: description,
        }
        if choices is not None:
            param[CONST.FIELD_CHOICES_KEY] = choices
        return param

    def build_role_action_params(
        self, action_value: str, roles: Optional[List[Dict]]
    ) -> List[Dict]:
        """Build the parameters of Add to Role or Remove from Role.

        Args:
            action_value (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE.
            roles (Optional[List[Dict]]): Static roles, or None when they
                could not be read.

        Returns:
            List[Dict]: User ID, Role and, for Add to Role, New Role Name.
        """
        is_add = action_value == CONST.ACTION_ADD_TO_ROLE
        choices = [
            {
                CONST.CHOICE_KEY: role[CONST.ROLE_NAME_KEY],
                CONST.CHOICE_VALUE: role[CONST.ROLE_ID_KEY],
            }
            for role in roles or []
        ]
        if is_add:
            choices.append(
                {
                    CONST.CHOICE_KEY: CONST.CREATE_NEW_ROLE_LABEL,
                    CONST.CHOICE_VALUE: CONST.CREATE_NEW_ROLE_VALUE,
                }
            )
        elif not choices:
            choices = [
                {
                    CONST.CHOICE_KEY: CONST.NO_STATIC_ROLES_LABEL,
                    CONST.CHOICE_VALUE: CONST.NO_STATIC_ROLES_VALUE,
                }
            ]
        params = [
            self._build_param(
                CONST.PARAM_USER_ID,
                CONST.FIELD_TYPE_TEXT,
                True,
                CONST.DESC_USER_ID_ADD if is_add
                else CONST.DESC_USER_ID_REMOVE,
            ),
            self._build_param(
                CONST.PARAM_ROLE,
                CONST.FIELD_TYPE_CHOICE,
                True,
                CONST.DESC_ROLE_ADD if is_add else CONST.DESC_ROLE_REMOVE,
                default=choices[0][CONST.CHOICE_VALUE],
                choices=choices,
            ),
        ]
        if is_add:
            params.append(
                self._build_param(
                    CONST.PARAM_NEW_ROLE_NAME,
                    CONST.FIELD_TYPE_TEXT,
                    False,
                    CONST.DESC_NEW_ROLE_NAME,
                )
            )
        return params

    def build_attribute_action_params(
        self, schema: Optional[List[Dict]]
    ) -> List[Dict]:
        """Build the parameters of Add/Remove Additional Attribute Value.

        Args:
            schema (Optional[List[Dict]]): Attributes from GetSchema, or
                None when they could not be read.

        Returns:
            List[Dict]: Attribute Action, User ID, Attribute and Value.
        """
        choices = [
            {
                CONST.CHOICE_KEY: CONST.ATTRIBUTE_CHOICE_FORMAT.format(
                    name=attribute[CONST.ATTRIBUTE_NAME_KEY],
                    type=attribute[CONST.ATTRIBUTE_TYPE_KEY],
                ),
                CONST.CHOICE_VALUE: attribute[CONST.ATTRIBUTE_NAME_KEY],
            }
            for attribute in self.sort_attributes(schema or [])
        ] or [
            {
                CONST.CHOICE_KEY: CONST.NO_ATTRIBUTES_LABEL,
                CONST.CHOICE_VALUE: CONST.NO_ATTRIBUTES_VALUE,
            }
        ]
        return [
            self._build_param(
                CONST.PARAM_ATTRIBUTE_ACTION,
                CONST.FIELD_TYPE_CHOICE,
                True,
                CONST.DESC_ATTRIBUTE_ACTION,
                default=CONST.ATTRIBUTE_OP_ADD,
                choices=copy.deepcopy(CONST.ATTRIBUTE_OPERATION_CHOICES),
            ),
            self._build_param(
                CONST.PARAM_USER_ID,
                CONST.FIELD_TYPE_TEXT,
                True,
                CONST.DESC_USER_ID_ATTRIBUTE,
            ),
            self._build_param(
                CONST.PARAM_ATTRIBUTE,
                CONST.FIELD_TYPE_CHOICE,
                True,
                CONST.DESC_ATTRIBUTE,
                default=choices[0][CONST.CHOICE_VALUE],
                choices=choices,
            ),
            self._build_param(
                CONST.PARAM_VALUE,
                CONST.FIELD_TYPE_TEXT,
                False,
                CONST.DESC_VALUE,
            ),
        ]

    # ------------------------------------------------------------------
    # Action values
    # ------------------------------------------------------------------
    def coerce_action_value(self, value: Any, attribute_type: str) -> Any:
        """Convert a Value to what IDIRA expects for the attribute type.

        Args:
            value (Any): Value of the action.
            attribute_type (str): IDIRA attribute type.

        Returns:
            Any: The value to send to IDIRA.

        Raises:
            PaloAltoNetworksIDIRAValidationException: The value does not
                match the type.
        """
        is_valid, result = self._check_action_value(value, attribute_type)
        if not is_valid:
            raise PaloAltoNetworksIDIRAValidationException(
                CONST.ERR_INVALID_VALUE.format(
                    value=self.format_value(value), type=attribute_type
                ),
                resolution=CONST.RES_ACT_11.format(
                    expected=self.get_expected_format(attribute_type)
                ),
            )
        return result

    def is_valid_action_value(self, value: Any, attribute_type: str) -> bool:
        """Check a Value against an attribute type.

        Args:
            value (Any): Value of the action.
            attribute_type (str): IDIRA attribute type.

        Returns:
            bool: True when the value is valid.
        """
        try:
            self.coerce_action_value(value, attribute_type)
        except PaloAltoNetworksIDIRAValidationException:
            return False
        return True

    def _check_action_value(
        self, value: Any, attribute_type: str
    ) -> Tuple[bool, Any]:
        """Check a Value against an attribute type and convert it.

        Args:
            value (Any): Value of the action.
            attribute_type (str): IDIRA attribute type.

        Returns:
            Tuple[bool, Any]: Whether the value is valid, and the value
                to send to IDIRA.
        """
        coercion = self._value_coercions.get(attribute_type)
        if isinstance(value, list):
            if coercion is None:
                value = self._to_string(value)
            elif len(value) == 1:
                value = value[0]
            else:
                return False, None
        if coercion is None:
            return self._coerce_text(value)
        return coercion(value)

    def _coerce_text(self, value: Any) -> Tuple[bool, Any]:
        """Check a text value.

        Args:
            value (Any): Value.

        Returns:
            Tuple[bool, Any]: Valid for a non-empty text; trimmed text.
        """
        if value is None or isinstance(value, dict):
            return False, None
        text = self._to_string(value)
        return bool(text), text

    def _coerce_integer(self, value: Any) -> Tuple[bool, Any]:
        """Check a whole number value.

        Args:
            value (Any): Value.

        Returns:
            Tuple[bool, Any]: Valid for a whole number; the integer.
        """
        if isinstance(value, bool):
            return False, None
        if isinstance(value, int):
            return True, value
        if isinstance(value, float):
            if math.isfinite(value) and value.is_integer():
                return True, int(value)
            return False, None
        if isinstance(value, str) and re.match(
            CONST.INTEGER_VALUE_PATTERN, value.strip()
        ):
            return True, int(value.strip())
        return False, None

    def _coerce_double(self, value: Any) -> Tuple[bool, Any]:
        """Check a number value.

        Args:
            value (Any): Value.

        Returns:
            Tuple[bool, Any]: Valid for a finite number; the number.
        """
        number = self._to_number(value)
        if number is None:
            return False, None
        return True, number

    def _coerce_boolean(self, value: Any) -> Tuple[bool, Any]:
        """Check a boolean value.

        Args:
            value (Any): Value.

        Returns:
            Tuple[bool, Any]: Valid for a boolean or 'true'/'false' in any
                case; the boolean.
        """
        boolean = self._to_boolean(value)
        if boolean is None:
            return False, None
        return True, boolean

    def _coerce_datetime(self, value: Any) -> Tuple[bool, Any]:
        """Check an ISO 8601 date or date-time value.

        A Source Field of type datetime reaches the plugin as a datetime
        (or date) object; it is sent in ISO 8601. A naive datetime is
        taken as UTC.

        Args:
            value (Any): Value.

        Returns:
            Tuple[bool, Any]: Valid for a datetime or date object, or a
                text matching ISO_DATETIME_PATTERN with a real date and
                time; the ISO 8601 text (trimmed text as entered).
        """
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return True, value.isoformat()
        if isinstance(value, date):
            return True, value.isoformat()
        if not isinstance(value, str):
            return False, None
        text = value.strip()
        if not self._is_iso_datetime_text(text):
            return False, None
        return True, text

    def _is_iso_datetime_text(self, text: str) -> bool:
        """Check that a text is a strict ISO 8601 date or date-time.

        Args:
            text (str): Trimmed text.

        Returns:
            bool: True when it matches ISO_DATETIME_PATTERN and its date,
                time and offset are in range.
        """
        match = re.fullmatch(CONST.ISO_DATETIME_PATTERN, text)
        if not match:
            return False
        (
            year,
            month,
            day,
            hour,
            minute,
            second,
            offset_hour,
            offset_minute,
        ) = [int(part or 0) for part in match.groups()]
        try:
            datetime(year, month, day, hour, minute, second)
            # The offset is checked as a time of day: HH <= 23, MM <= 59.
            datetime(year, month, day, offset_hour, offset_minute)
        except ValueError:
            return False
        return True

    def get_expected_format(self, attribute_type: str) -> str:
        """Describe the Value accepted by an attribute type.

        Args:
            attribute_type (str): IDIRA attribute type.

        Returns:
            str: Text for the E-ACT-11 resolution.
        """
        return CONST.ATTRIBUTE_EXPECTED_FORMATS.get(
            attribute_type, CONST.DEFAULT_ATTRIBUTE_EXPECTED_FORMAT
        )

    def parse_user_id(self, value: Any) -> str:
        """Get the IDIRA user ID of an action.

        Args:
            value (Any): User ID parameter; a list of one value is
                accepted (Source Field with the 'append' strategy).

        Returns:
            str: Trimmed user ID.

        Raises:
            PaloAltoNetworksIDIRAValidationException: The value is not an
                IDIRA user ID (a UUID).
        """
        user_id = self.extract_user_id(value)
        if not self.is_valid_uuid(user_id):
            raise PaloAltoNetworksIDIRAValidationException(
                CONST.ERR_INVALID_USER_ID.format(
                    value=self.format_value(user_id)
                ),
                resolution=CONST.RES_ACT_06,
            )
        return user_id

    def is_valid_user_id(self, value: Any) -> bool:
        """Check that a value is an IDIRA user ID.

        Args:
            value (Any): User ID parameter.

        Returns:
            bool: True for a UUID text.
        """
        try:
            self.parse_user_id(value)
        except PaloAltoNetworksIDIRAValidationException:
            return False
        return True

    def extract_user_id(self, value: Any) -> Any:
        """Get the User ID of an action.

        Args:
            value (Any): User ID parameter; a list of one value is
                accepted (Source Field with the 'append' strategy).

        Returns:
            Any: Trimmed text, or the value unchanged when it is not a
                text (it then fails the User ID check).
        """
        if isinstance(value, list) and len(value) == 1:
            value = value[0]
        if isinstance(value, str):
            return value.strip()
        return value

    # ------------------------------------------------------------------
    # Action plumbing
    # ------------------------------------------------------------------
    def get_action(self, action_dict: Any) -> Any:
        """Get the Action object of an execute_actions() entry.

        Args:
            action_dict (Any): {'id', 'params'} entry.

        Returns:
            Any: Action, or None when the entry has none.
        """
        if isinstance(action_dict, dict):
            return action_dict.get(CONST.ACTION_PARAMS_KEY)
        return None

    def get_action_parameters(self, action_dict: Any) -> Dict:
        """Get the parameters of an execute_actions() entry.

        Args:
            action_dict (Any): {'id', 'params'} entry.

        Returns:
            Dict: Action parameters; {} when there are none.
        """
        parameters = getattr(
            self.get_action(action_dict),
            CONST.ACTION_PARAMETERS_ATTRIBUTE,
            None,
        )
        return parameters if isinstance(parameters, dict) else {}

    def get_action_ids(self, actions: List[Any]) -> List[Any]:
        """Get the ids of the execute_actions() entries.

        Args:
            actions (List[Any]): {'id', 'params'} entries.

        Returns:
            List[Any]: Ids, without None.
        """
        return [
            action_dict.get(CONST.ACTION_ID_KEY)
            for action_dict in actions or []
            if isinstance(action_dict, dict)
            and action_dict.get(CONST.ACTION_ID_KEY) is not None
        ]

    def is_revert_action(self, action_dict: Any, revert: bool) -> bool:
        """Check whether an entry must be reverted.

        Cloud Exchange sets the revert argument from the first entry
        only, so each entry is routed by its own performRevert.

        Args:
            action_dict (Any): {'id', 'params'} entry.
            revert (bool): Revert argument of execute_actions().

        Returns:
            bool: True to revert the entry.
        """
        perform_revert = getattr(
            self.get_action(action_dict),
            CONST.ACTION_PERFORM_REVERT_ATTRIBUTE,
            None,
        )
        return revert if perform_revert is None else bool(perform_revert)

    def chunk(self, items: List[Any], size: int) -> Iterator[List[Any]]:
        """Split a list into slices.

        Args:
            items (List[Any]): Items.
            size (int): Slice size.

        Yields:
            List[Any]: Slices of at most size items.
        """
        for index in range(0, len(items), size):
            yield items[index:index + size]
