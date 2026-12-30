"""CRE Saviynt plugin helper.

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

import hashlib
import json
import math
import re
import time
import traceback
from contextlib import contextmanager
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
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
    SaviyntAPIException,
    SaviyntAuthenticationException,
    SaviyntPluginException,
)


class SaviyntConfiguration(NamedTuple):
    """Credentials of the plugin, cleaned for use."""

    tenant_url: str
    username: str
    password: str


class SaviyntToken(NamedTuple):
    """Tokens returned by the login or the token renewal."""

    access_token: str
    refresh_token: Optional[str]
    expires_in: float


class SaviyntPluginHelper:
    """Saviynt API calls, token cache, record building and value checks."""

    def __init__(
        self,
        logger,
        log_prefix: str,
        plugin_name: str,
        plugin_version: str,
        ssl_validation_getter: Optional[Callable[[], bool]] = None,
        proxy_getter: Optional[Callable[[], Optional[Dict]]] = None,
    ):
        """Initialize the helper.

        Cloud Exchange reuses the plugin instance for actions, so the TLS
        flag and the proxy are read through getters when each request is
        sent: a proxy change in Cloud Exchange applies to the next call.

        Args:
            logger: Cloud Exchange logger.
            log_prefix (str): Prefix of every log message.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
            ssl_validation_getter (Optional[Callable[[], bool]]): Returns
                whether to verify the TLS certificate of Saviynt; True
                when not given.
            proxy_getter (Optional[Callable[[], Optional[Dict]]]): Returns
                the current proxy settings of Cloud Exchange; no proxy
                when not given.
        """
        self.logger = logger
        self.log_prefix = log_prefix
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version
        self._ssl_validation_getter = ssl_validation_getter
        self._proxy_getter = proxy_getter
        # True while a UI-driven call runs (see single_attempt()); every
        # request is then sent once, without retry or wait.
        self._single_attempt = False
        self._quiet_errors = False
        # Password values redacted from every logged text.
        self._secret_values = set()
        self._conversions = {
            CONST.CONVERT_TEXT: self._to_string,
            CONST.CONVERT_INTEGER: self._to_integer,
            CONST.CONVERT_BOOLEAN: self._to_boolean,
            CONST.CONVERT_DATETIME: self.parse_saviynt_date,
            CONST.CONVERT_STATUS: self._to_status,
        }

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    @property
    def ssl_validation(self) -> bool:
        """Get the TLS certificate check flag, read when it is used.

        Returns:
            bool: True to verify the TLS certificate of Saviynt.
        """
        if self._ssl_validation_getter is None:
            return True
        return self._ssl_validation_getter()

    @property
    def proxy(self) -> Optional[Dict]:
        """Get the Cloud Exchange proxy settings, read when they are used.

        Returns:
            Optional[Dict]: Proxy settings, or None when no getter is set.
        """
        if self._proxy_getter is None:
            return None
        return self._proxy_getter()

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
            str: Text without tokens or the Password, at most
                MAX_RESPONSE_TEXT_LENGTH characters long.
        """
        text = "" if text is None else str(text)
        text = re.sub(
            CONST.JSON_SECRET_REDACTION_PATTERN,
            CONST.JSON_SECRET_REDACTION_REPLACEMENT,
            text,
        )
        text = re.sub(
            CONST.FORM_SECRET_REDACTION_PATTERN,
            CONST.FORM_SECRET_REDACTION_REPLACEMENT,
            text,
        )
        text = re.sub(CONST.JWT_REDACTION_PATTERN, CONST.REDACTED, text)
        text = re.sub(CONST.BEARER_REDACTION_PATTERN, CONST.REDACTED, text)
        for secret in self._secret_values:
            text = text.replace(secret, CONST.REDACTED)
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
        """Clean a Saviynt 'msg' or 'message' for a log message.

        Args:
            text (Any): Saviynt message.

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

    def describe_error(self, error: SaviyntPluginException) -> str:
        """Describe what Saviynt answered to a failed call.

        Args:
            error (SaviyntPluginException): Error of the call.

        Returns:
            str: Saviynt message, else 'HTTP <status>', else
                DEFAULT_API_MESSAGE.
        """
        if error.api_message:
            return error.api_message
        if error.status_code in CONST.SUCCESS_STATUS_CODES:
            return CONST.INVALID_RESPONSE_TEXT
        if error.status_code is not None:
            return CONST.HTTP_STATUS_TEXT.format(
                status_code=error.status_code
            )
        return CONST.DEFAULT_API_MESSAGE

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
        method: str,
        endpoint: str,
        configuration: Optional[Dict],
        storage: Optional[Dict] = None,
        params: Optional[Dict] = None,
        json_body: Any = None,
        form_body: Optional[Dict] = None,
        is_token_call: bool = False,
        is_validation: bool = False,
        regenerate_auth_token: bool = True,
        access_token: Optional[str] = None,
        accept_reply: Optional[Callable[[Dict], bool]] = None,
        allowed_statuses: Iterable[int] = (),
        log_api_errors: bool = True,
        log_transport_errors: bool = True,
    ) -> Any:
        """Call the Saviynt API with retries and error handling.

        Args:
            logger_msg (str): Operation, used in the log messages.
            method (str): HTTP method.
            endpoint (str): Endpoint path.
            configuration (Optional[Dict]): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            params (Optional[Dict]): Query parameters.
            json_body (Any): JSON body (also sent with GET).
            form_body (Optional[Dict]): Form body.
            is_token_call (bool): The request logs in or renews the
                token; no Authorization header is sent.
            is_validation (bool): The request is made by validate(); no
                retry and no wait.
            regenerate_auth_token (bool): Renew the token once on 401.
            access_token (Optional[str]): Token to send instead of the
                cached one (validate() only); a 401 is then not renewed.
            accept_reply (Optional[Callable[[Dict], bool]]): Returns True
                for an errorCode reply that is not an error for this
                call; the body is then returned to the caller.
            allowed_statuses (Iterable[int]): HTTP statuses returned to
                the caller as a body (412 on fetchUserGroup).
            log_api_errors (bool): Log the HTTP and errorCode errors; when
                False the caller logs them.
            log_transport_errors (bool): Log the errors left after the
                retries (timeouts, connection errors, 429, 5xx).

        Returns:
            Any: Parsed JSON response.

        Raises:
            SaviyntPluginException: The call failed or Saviynt returned
                an error errorCode.
        """
        log_api_errors, log_transport_errors = self._resolve_log_flags(
            is_token_call, log_api_errors, log_transport_errors
        )
        data = self._prepare_body(json_body, form_body)
        url = self._build_url(configuration, endpoint)
        headers = self._build_headers(
            configuration,
            storage,
            is_token_call,
            form_body is not None,
            access_token,
        )
        debug_msg = CONST.DEBUG_API_REQUEST.format(
            logger_msg=logger_msg, method=method, url=url
        )
        self.logger.debug(message=f"{self.log_prefix}: {debug_msg}")
        try:
            response = self._send_with_retry(
                method,
                logger_msg,
                url,
                headers,
                params,
                data,
                is_validation,
            )
        except requests.exceptions.ReadTimeout as error:
            self._raise_request_error(
                error, logger_msg, is_token_call, log_transport_errors
            )
        except requests.exceptions.ProxyError as error:
            self._raise_request_error(
                error, logger_msg, is_token_call, log_transport_errors
            )
        except requests.exceptions.ConnectionError as error:
            self._raise_request_error(
                error, logger_msg, is_token_call, log_transport_errors
            )
        except requests.HTTPError as error:
            self._raise_request_error(
                error, logger_msg, is_token_call, log_transport_errors
            )
        except requests.exceptions.RequestException as error:
            # Includes an invalid Tenant URL (no scheme or invalid host).
            self._raise_request_error(
                error, logger_msg, is_token_call, log_transport_errors
            )
        except Exception as error:
            self._raise_unexpected_error(error, logger_msg)

        status_code = response.status_code
        if (
            status_code == CONST.UNAUTHORIZED_STATUS
            and not is_token_call
            and access_token is None
        ):
            self._check_token_renewal(
                response, logger_msg, regenerate_auth_token
            )
            self.get_access_token(configuration, storage, force_refresh=True)
            return self.api_helper(
                logger_msg=logger_msg,
                method=method,
                endpoint=endpoint,
                configuration=configuration,
                storage=storage,
                params=params,
                json_body=json_body,
                form_body=form_body,
                is_validation=is_validation,
                regenerate_auth_token=False,
                accept_reply=accept_reply,
                allowed_statuses=allowed_statuses,
                log_api_errors=log_api_errors,
                log_transport_errors=log_transport_errors,
            )
        return self._read_response(
            response,
            logger_msg,
            endpoint,
            is_token_call,
            is_validation,
            accept_reply,
            allowed_statuses,
            log_api_errors,
            log_transport_errors,
        )

    def _resolve_log_flags(
        self,
        is_token_call: bool,
        log_api_errors: bool,
        log_transport_errors: bool,
    ) -> Tuple[bool, bool]:
        """Turn the error logging off inside quiet_errors.

        Args:
            is_token_call (bool): The request logs in or renews the
                token; its errors are always handled as asked.
            log_api_errors (bool): Log the HTTP and errorCode errors.
            log_transport_errors (bool): Log the transport errors.

        Returns:
            Tuple[bool, bool]: log_api_errors and log_transport_errors.
        """
        if self._quiet_errors and not is_token_call:
            return False, False
        return log_api_errors, log_transport_errors

    def _prepare_body(
        self, json_body: Any, form_body: Optional[Dict]
    ) -> Any:
        """Build the request body and register the Password for redaction.

        Args:
            json_body (Any): JSON body.
            form_body (Optional[Dict]): Form body; used when set.

        Returns:
            Any: Form dictionary, JSON text, or None.
        """
        if form_body is not None:
            self._register_secret(form_body.get(CONST.LOGIN_PASSWORD_KEY))
            return form_body
        if isinstance(json_body, dict):
            self._register_secret(json_body.get(CONST.LOGIN_PASSWORD_KEY))
        return None if json_body is None else json.dumps(json_body)

    def _read_response(
        self,
        response: requests.models.Response,
        logger_msg: str,
        endpoint: str,
        is_token_call: bool,
        is_validation: bool,
        accept_reply: Optional[Callable[[Dict], bool]],
        allowed_statuses: Iterable[int],
        log_api_errors: bool,
        log_transport_errors: bool,
    ) -> Any:
        """Check the status and the errorCode of a response (not a 401).

        Args:
            response (requests.models.Response): API response.
            logger_msg (str): Operation, used in the log messages.
            endpoint (str): Endpoint path.
            is_token_call (bool): The request logs in or renews the token.
            is_validation (bool): The request was sent once only.
            accept_reply (Optional[Callable[[Dict], bool]]): Returns True
                for an errorCode reply that is not an error for this call.
            allowed_statuses (Iterable[int]): HTTP statuses returned to
                the caller as a body.
            log_api_errors (bool): Log the HTTP and errorCode errors.
            log_transport_errors (bool): Log the 429 and 5xx errors left
                after the retries.

        Returns:
            Any: Parsed JSON response.

        Raises:
            SaviyntPluginException: The call failed or Saviynt returned
                an error errorCode.
        """
        status_code = response.status_code
        if status_code in CONST.RETRY_STATUS_CODES:
            self._raise_retry_exhausted(
                response, logger_msg, is_validation, log_transport_errors
            )
        if status_code in allowed_statuses:
            return self._parse_optional_json(response)
        body = self.handle_error(
            response,
            logger_msg,
            endpoint,
            is_token_call,
            log_api_errors,
        )
        if not is_token_call:
            self._check_error_code(
                body, logger_msg, accept_reply, log_api_errors
            )
        return body

    def _register_secret(self, value: Any):
        """Remember a Password value so that it is redacted from logs.

        Args:
            value (Any): Password.
        """
        if (
            isinstance(value, str)
            and len(value) >= CONST.MIN_REDACTED_SECRET_LENGTH
        ):
            self._secret_values.add(value)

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
        is_form: bool,
        access_token: Optional[str],
    ) -> Dict:
        """Build the request headers.

        Args:
            configuration (Optional[Dict]): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            is_token_call (bool): The request logs in or renews the token.
            is_form (bool): The body is a form.
            access_token (Optional[str]): Token to send, when given.

        Returns:
            Dict: Request headers.
        """
        headers = {
            CONST.HEADER_ACCEPT: CONST.MIME_JSON,
            CONST.HEADER_CONTENT_TYPE: (
                CONST.MIME_FORM if is_form else CONST.MIME_JSON
            ),
        }
        if not is_token_call:
            token = access_token or self.get_access_token(
                configuration, storage
            )
            headers[CONST.HEADER_AUTHORIZATION] = CONST.BEARER_FORMAT.format(
                token=token
            )
        return self._add_user_agent(headers)

    @contextmanager
    def quiet_errors(self) -> Generator[None, None, None]:
        """Leave the logging of failed calls to the caller.

        Used by the lookups of get_action_params and validate_action,
        whose caller logs one E-ACT-13 with the error in its details.
        Login and token renewal errors are still logged.

        Yields:
            None: While the block runs.
        """
        previous = self._quiet_errors
        self._quiet_errors = True
        try:
            yield
        finally:
            self._quiet_errors = previous

    @contextmanager
    def single_attempt(self) -> Generator[None, None, None]:
        """Send every request once, without retry or wait.

        Used by the UI-driven calls (validate, action parameters and
        action validation), so that the UI never waits on retries. Pull
        and action execution keep their retries.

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
        method: str,
        logger_msg: str,
        url: str,
        headers: Dict,
        params: Optional[Dict],
        data: Any,
        is_validation: bool,
    ) -> requests.models.Response:
        """Send a request, retrying 429, 5xx, timeouts and lost connections.

        Proxy and TLS errors are not retried.

        Args:
            method (str): HTTP method.
            logger_msg (str): Operation, used in the log messages.
            url (str): Endpoint URL.
            headers (Dict): Request headers.
            params (Optional[Dict]): Query parameters.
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
                    method=method,
                    url=url,
                    headers=headers,
                    params=params,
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

        A Retry-After header in seconds is used as is, and an epoch time
        or an HTTP date is turned into the seconds left; otherwise the
        wait is DEFAULT_WAIT_TIME doubled for each retry. Both are capped
        at MAX_WAIT_TIME.

        Args:
            headers (Dict): Response headers.
            retry_counter (int): Index of the failed attempt.

        Returns:
            float: Seconds to wait.
        """
        wait_time = None
        retry_after = (headers or {}).get(CONST.HEADER_RETRY_AFTER)
        if retry_after is not None:
            wait_time = self._parse_retry_after(retry_after)
        if wait_time is None or not math.isfinite(wait_time) or (
            wait_time < 0
        ):
            wait_time = CONST.DEFAULT_WAIT_TIME * (
                CONST.BACKOFF_FACTOR ** retry_counter
            )
        return min(wait_time, CONST.MAX_WAIT_TIME)

    def _parse_retry_after(self, retry_after: Any) -> Optional[float]:
        """Turn a Retry-After header into the seconds to wait.

        Args:
            retry_after (Any): Header value: seconds, an epoch time or an
                HTTP date.

        Returns:
            Optional[float]: Seconds to wait (0 for a past time), or None
                when the value cannot be read.
        """
        try:
            value = float(retry_after)
        except (TypeError, ValueError):
            try:
                moment = parsedate_to_datetime(str(retry_after))
            except (TypeError, ValueError, IndexError):
                return None
            if moment is None:
                return None
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return max(moment.timestamp() - time.time(), 0.0)
        if math.isfinite(value) and value >= CONST.RETRY_AFTER_EPOCH_MIN:
            return max(value - time.time(), 0.0)
        return value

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
            SaviyntAuthenticationException: The renewed token was
                rejected (E-AUTH-05).
        """
        if not regenerate_auth_token:
            message = CONST.ERR_AUTH_05.format(logger_msg=logger_msg)
            details = self.sanitize_text(response.text)
            self.log_error(
                message, details=details, resolution=CONST.RES_AUTH_05
            )
            raise SaviyntAuthenticationException(
                message,
                resolution=CONST.RES_AUTH_05,
                status_code=response.status_code,
                details=details,
            )
        message = CONST.MSG_TOKEN_REJECTED.format(logger_msg=logger_msg)
        self.logger.info(message=f"{self.log_prefix}: {message}")

    def _raise_retry_exhausted(
        self,
        response: requests.models.Response,
        logger_msg: str,
        is_validation: bool,
        log: bool,
    ):
        """Raise for a 429 or 5xx response left after the retries.

        Args:
            response (requests.models.Response): Last response.
            logger_msg (str): Operation, used in the log message.
            is_validation (bool): The request was sent once only.
            log (bool): Log the error (E-API-01 or E-API-02).

        Raises:
            SaviyntAPIException: Always.
        """
        status_code = response.status_code
        if status_code == CONST.TOO_MANY_REQUESTS_STATUS:
            resolution = CONST.RES_API_01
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
            resolution = CONST.RES_API_02
        details = self.sanitize_text(
            CONST.DETAILS_HTTP_FORMAT.format(
                status_code=status_code, response=response.text
            )
        )
        if log:
            self.log_error(message, details=details, resolution=resolution)
        raise SaviyntAPIException(
            message,
            resolution=resolution,
            status_code=status_code,
            details=details,
            is_transport_error=True,
            is_logged=log,
        )

    def _raise_request_error(
        self,
        error: Exception,
        logger_msg: str,
        is_token_call: bool,
        log: bool,
    ):
        """Raise for a request that failed without a response.

        Args:
            error (Exception): Timeout, proxy, TLS, connection, HTTP or
                invalid URL error.
            logger_msg (str): Operation, used in the log message.
            is_token_call (bool): The request logs in or renews the token.
            log (bool): Log the error (E-API-03 or E-AUTH-03).

        Raises:
            SaviyntPluginException: Always.
        """
        details = self.sanitize_text(error)
        if is_token_call:
            message = CONST.ERR_AUTH_03.format(logger_msg=logger_msg)
            resolution = CONST.RES_AUTH_03
            exception_class = SaviyntAuthenticationException
        else:
            message = CONST.ERR_API_03.format(logger_msg=logger_msg)
            resolution = CONST.RES_API_03
            exception_class = SaviyntAPIException
        if log:
            self.log_error(message, details=details, resolution=resolution)
        raise exception_class(
            message,
            resolution=resolution,
            details=details,
            is_transport_error=True,
            is_logged=log,
        )

    def _raise_unexpected_error(self, error: Exception, logger_msg: str):
        """Raise for an unexpected error of a request.

        Args:
            error (Exception): Unexpected error.
            logger_msg (str): Operation, used in the log message.

        Raises:
            SaviyntAPIException: Always.
        """
        message = CONST.ERR_GEN_UNEXPECTED.format(
            logger_msg=logger_msg, error=self.sanitize_text(error)
        )
        self.log_error(message, details=traceback.format_exc())
        raise SaviyntAPIException(message)

    def handle_error(
        self,
        response: requests.models.Response,
        logger_msg: str,
        endpoint: str,
        is_token_call: bool = False,
        log: bool = True,
    ) -> Any:
        """Return the JSON of a successful response, else raise.

        Args:
            response (requests.models.Response): API response.
            logger_msg (str): Operation, used in the log message.
            endpoint (str): Endpoint path, named in the 403 resolution.
            is_token_call (bool): The request logs in or renews the token.
            log (bool): Log the error.

        Returns:
            Any: Parsed JSON, or {} for 204.

        Raises:
            SaviyntPluginException: For any other status.
        """
        status_code = response.status_code
        if status_code in CONST.SUCCESS_STATUS_CODES:
            return self.parse_response(
                response, logger_msg, is_token_call, log
            )
        if status_code == CONST.NO_CONTENT_STATUS:
            return {}
        exception_class = SaviyntAPIException
        if is_token_call and status_code in CONST.TOKEN_ERROR_STATUS_CODES:
            message = CONST.ERR_AUTH_01.format(logger_msg=logger_msg)
            resolution = CONST.RES_AUTH_01
            exception_class = SaviyntAuthenticationException
        elif is_token_call and status_code == CONST.NOT_FOUND_STATUS:
            message = CONST.ERR_AUTH_02.format(logger_msg=logger_msg)
            resolution = CONST.RES_AUTH_02
            exception_class = SaviyntAuthenticationException
        elif status_code == CONST.BAD_REQUEST_STATUS:
            message = CONST.ERR_API_04.format(logger_msg=logger_msg)
            resolution = None
        elif status_code == CONST.FORBIDDEN_STATUS:
            message = CONST.ERR_API_05.format(logger_msg=logger_msg)
            resolution = CONST.RES_SAV_ROLE_ACCESS.format(endpoint=endpoint)
        elif status_code == CONST.NOT_FOUND_STATUS:
            message = CONST.ERR_API_06.format(logger_msg=logger_msg)
            resolution = CONST.RES_TENANT_URL
        else:
            message = CONST.ERR_API_07.format(
                logger_msg=logger_msg, status_code=status_code
            )
            resolution = CONST.RES_API_07
        details = self.sanitize_text(
            CONST.DETAILS_HTTP_FORMAT.format(
                status_code=status_code, response=response.text
            )
        )
        if log:
            self.log_error(message, details=details, resolution=resolution)
        body = self._parse_optional_json(response)
        raise exception_class(
            message,
            resolution=resolution,
            status_code=status_code,
            api_message=self.get_api_message(body),
            details=details,
            is_logged=log,
        )

    def parse_response(
        self,
        response: requests.models.Response,
        logger_msg: str,
        is_token_call: bool = False,
        log: bool = True,
    ) -> Any:
        """Parse the JSON body of a response.

        Args:
            response (requests.models.Response): API response.
            logger_msg (str): Operation, used in the log message.
            is_token_call (bool): The request logs in or renews the token.
            log (bool): Log the error.

        Returns:
            Any: Parsed JSON.

        Raises:
            SaviyntPluginException: The body is not JSON, or it could not
                be read.
        """
        try:
            return response.json()
        except Exception as error:
            if not isinstance(error, ValueError):
                # Not a JSON decoding problem: report it as unexpected.
                message = CONST.ERR_GEN_UNEXPECTED.format(
                    logger_msg=logger_msg, error=error
                )
                details = traceback.format_exc()
                if log:
                    self.log_error(message, details=details)
                raise SaviyntAPIException(
                    message,
                    status_code=response.status_code,
                    details=details,
                    is_logged=log,
                )
            if is_token_call:
                message = CONST.ERR_AUTH_02.format(logger_msg=logger_msg)
                resolution = CONST.RES_AUTH_02
                exception_class = SaviyntAuthenticationException
            else:
                message = CONST.ERR_API_08.format(logger_msg=logger_msg)
                resolution = CONST.RES_TENANT_URL
                exception_class = SaviyntAPIException
            details = self.sanitize_text(response.text)
            if log:
                self.log_error(
                    message, details=details, resolution=resolution
                )
            raise exception_class(
                message,
                resolution=resolution,
                status_code=response.status_code,
                details=details,
                is_logged=log,
            )

    def _parse_optional_json(self, response: requests.models.Response) -> Any:
        """Parse a body that may not be JSON.

        Args:
            response (requests.models.Response): API response.

        Returns:
            Any: Parsed JSON, or {} when the body is not JSON.
        """
        try:
            return response.json()
        except ValueError:
            return {}

    def get_error_code(self, body: Any) -> Optional[str]:
        """Get the errorCode (or errorcode) of a Saviynt answer.

        Args:
            body (Any): Parsed JSON response.

        Returns:
            Optional[str]: Trimmed error code as text, or None when it is
                missing.
        """
        if not isinstance(body, dict):
            return None
        for key in CONST.RESPONSE_ERROR_CODE_KEYS:
            value = body.get(key)
            if value is not None and not isinstance(value, bool):
                return str(value).strip()
        return None

    def get_api_message(self, body: Any) -> Optional[str]:
        """Get the 'msg' (or 'message') of a Saviynt answer.

        Args:
            body (Any): Parsed JSON response.

        Returns:
            Optional[str]: Cleaned message, or None when there is none.
        """
        if not isinstance(body, dict):
            return None
        for key in CONST.RESPONSE_MESSAGE_KEYS:
            value = body.get(key)
            if isinstance(value, str) and value.strip():
                return self.format_api_message(value)
        return None

    def get_raw_api_message(self, body: Any) -> str:
        """Get the 'msg' (or 'message') of a Saviynt answer unchanged.

        Args:
            body (Any): Parsed JSON response.

        Returns:
            str: Message, or '' when there is none.
        """
        if not isinstance(body, dict):
            return ""
        for key in CONST.RESPONSE_MESSAGE_KEYS:
            value = body.get(key)
            if isinstance(value, str) and value.strip():
                return value
        return ""

    def is_success_reply(self, body: Any) -> bool:
        """Check that an answer has errorCode "0", 0 or none.

        Args:
            body (Any): Parsed JSON response.

        Returns:
            bool: True for a success answer.
        """
        code = self.get_error_code(body)
        return code is None or code == CONST.SUCCESS_ERROR_CODE

    def get_not_found_check(
        self, endpoint: str
    ) -> Optional[Callable[[Dict], bool]]:
        """Get the check for the "no (more) data" reply of an endpoint.

        Only the documented replies are accepted, compared in lower case
        after trimming: "Entitlements not found " on getEntitlements and
        getEntDetailsforUsers. The other endpoints have no such reply (an
        empty list ends paging there, and fetchUserGroup answers HTTP
        412), so every other errorCode reply raises E-API-09.

        Args:
            endpoint (str): Endpoint path.

        Returns:
            Optional[Callable[[Dict], bool]]: Returns True for the "no
                (more) data" reply, or None when the endpoint has none.
        """
        expected = CONST.NOT_FOUND_REPLIES.get(endpoint)
        if not expected:
            return None

        def is_not_found_reply(body: Dict) -> bool:
            """Check for the end-of-data reply of the endpoint."""
            return self.get_raw_api_message(
                body
            ).strip().lower() in expected

        return is_not_found_reply

    def accept_any_reply(self, body: Any) -> bool:
        """Accept every errorCode reply; the caller reads it.

        Args:
            body (Any): Parsed JSON response.

        Returns:
            bool: Always True.
        """
        return True

    def _check_error_code(
        self,
        body: Any,
        logger_msg: str,
        accept_reply: Optional[Callable[[Dict], bool]],
        log: bool,
    ):
        """Raise when Saviynt answered with an error errorCode.

        Args:
            body (Any): Parsed JSON response.
            logger_msg (str): Operation, used in the log message.
            accept_reply (Optional[Callable[[Dict], bool]]): Returns True
                for a reply that is not an error for this call.
            log (bool): Log the error (E-API-09).

        Raises:
            SaviyntAPIException: errorCode is not "0" and the reply is
                not accepted.
        """
        if self.is_success_reply(body):
            return
        if accept_reply is not None and accept_reply(body):
            return
        api_message = self.get_api_message(body) or (
            CONST.DEFAULT_API_MESSAGE
        )
        message = CONST.ERR_API_09.format(
            logger_msg=logger_msg, api_message=api_message
        )
        details = self.sanitize_text(json.dumps(body, default=str))
        if log:
            self.log_error(
                message, details=details, resolution=CONST.RES_API_09
            )
        raise SaviyntAPIException(
            message,
            resolution=CONST.RES_API_09,
            api_message=api_message,
            details=details,
            is_logged=log,
        )

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------
    def get_config_params(
        self, configuration: Optional[Dict]
    ) -> SaviyntConfiguration:
        """Get the credentials from the configuration.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            SaviyntConfiguration: Tenant URL without whitespace and final
                '/', trimmed Username, and the Password as entered.
        """
        configuration = configuration or {}
        tenant_url = configuration.get(CONST.CONFIG_TENANT_URL)
        username = configuration.get(CONST.CONFIG_USERNAME)
        password = configuration.get(CONST.CONFIG_PASSWORD)
        return SaviyntConfiguration(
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

    def normalize_custom_property_name(self, value: Any) -> Optional[str]:
        """Convert a custom property name to the Saviynt key.

        Args:
            value (Any): For example 'Custom Property 66' or
                'customproperty66'.

        Returns:
            Optional[str]: 'customproperty66', or None when the value is
                not a custom property name.
        """
        if not isinstance(value, str):
            return None
        match = re.match(
            CONST.CUSTOM_PROPERTY_NAME_PATTERN, value.strip(), re.IGNORECASE
        )
        if not match:
            return None
        return CONST.CUSTOM_PROPERTY_FORMAT.format(
            number=int(match.group(1))
        )

    def parse_custom_property_names(self, value: Any) -> Optional[List[str]]:
        """Parse Custom Property Name.

        Args:
            value (Any): Comma-separated custom property names.

        Returns:
            Optional[List[str]]: Saviynt keys (customproperty66, ...) in
                the order entered ([] when empty), or None when the value
                is invalid: an empty entry, a name that is not a custom
                property, or a duplicate.
        """
        if value is None:
            return []
        if not isinstance(value, str):
            return None
        if not value.strip():
            return []
        names = [
            self.normalize_custom_property_name(name)
            for name in value.split(CONST.ADDITIONAL_ATTRIBUTE_SEPARATOR)
        ]
        if any(name is None for name in names):
            return None
        if len(set(names)) != len(names):
            return None
        return names

    def is_valid_custom_property_names(self, value: Any) -> bool:
        """Check Custom Property Name.

        Args:
            value (Any): Custom Property Name.

        Returns:
            bool: True when the value is valid.
        """
        return self.parse_custom_property_names(value) is not None

    def get_selected_custom_properties(
        self, configuration: Optional[Dict]
    ) -> Optional[List[str]]:
        """Get the Custom Properties selected in the configuration.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            Optional[List[str]]: Selected values in the order selected
                (backend keys and, possibly, the Additional Custom
                Property value); None when the value is invalid.
        """
        value = (configuration or {}).get(CONST.CONFIG_ADDITIONAL_ATTRIBUTES)
        if value is None or value == "":
            return []
        if not isinstance(value, list):
            return None
        allowed = CONST.CUSTOM_PROPERTIES + (
            CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE,
        )
        if any(
            not isinstance(item, str) or item not in allowed
            for item in value
        ):
            return None
        return list(dict.fromkeys(value))

    def has_additional_custom_property(
        self, configuration: Optional[Dict]
    ) -> bool:
        """Check whether 'Additional Custom Property' is selected.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            bool: True when it is selected.
        """
        return CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE in (
            self.get_selected_custom_properties(configuration) or []
        )

    def get_additional_attributes(
        self, configuration: Optional[Dict]
    ) -> List[str]:
        """Get the custom property keys to pull.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            List[str]: Backend keys (customproperty1, ...) of the selected
                custom properties followed by the names typed in Custom
                Property Name, each once; [] when none or invalid (an
                invalid value fails validate()).
        """
        selected = self.get_selected_custom_properties(configuration) or []
        names = [
            item
            for item in selected
            if item != CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE
        ]
        if CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE in selected:
            names.extend(
                self.parse_custom_property_names(
                    (configuration or {}).get(
                        CONST.CONFIG_CUSTOM_PROPERTY_NAMES
                    )
                )
                or []
            )
        seen = set()
        result = []
        for name in names:
            if name.lower() not in seen:
                seen.add(name.lower())
                result.append(name)
        return result

    def get_attribute_field_name(self, name: str) -> str:
        """Get the entity field name of a custom property.

        Args:
            name (str): Backend key, for example customproperty1, or a
                name typed by the user.

        Returns:
            str: 'Attribute - Custom Property 1' for a listed custom
                property, else 'Attribute - <name>'.
        """
        normalized = self.normalize_custom_property_name(name)
        if normalized:
            number = normalized[len("customproperty"):]
            name = CONST.CUSTOM_PROPERTY_LABEL_FORMAT.format(number=number)
        return CONST.ATTRIBUTE_FIELD_PREFIX + name

    # ------------------------------------------------------------------
    # Common validation method
    # ------------------------------------------------------------------
    def _check_source_field(
        self,
        label: str,
        value: Any,
        source_field: str,
        resolution: Optional[str],
        message: Optional[str],
    ) -> Tuple[bool, Optional[ValidationResult]]:
        """Apply the Source Field rule of an action parameter.

        Args:
            label (str): Parameter label.
            value (Any): Parameter value.
            source_field (str): SOURCE_FIELD_ALLOWED, SOURCE_FIELD_FORBIDDEN
                or SOURCE_FIELD_REQUIRED.
            resolution (Optional[str]): Resolution of a failure.
            message (Optional[str]): Message used instead of the standard
                one.

        Returns:
            Tuple[bool, Optional[ValidationResult]]: Whether the value is a
                Source Field value (checked when the action runs), and
                the failure, or None.
        """
        context = CONST.CONTEXT_ACTION
        is_source = self.is_source_value(value)
        if source_field == CONST.SOURCE_FIELD_FORBIDDEN and is_source:
            return is_source, self._validation_failure(
                context,
                CONST.VAL_FRAGMENT_SOURCE_FORBIDDEN.format(label=label),
                resolution if message else (
                    CONST.RES_ACT_02_STATIC.format(label=label)
                ),
                message,
            )
        if source_field == CONST.SOURCE_FIELD_REQUIRED and not is_source:
            return is_source, self._validation_failure(
                context,
                CONST.VAL_FRAGMENT_SOURCE_REQUIRED.format(label=label),
                resolution if message else (
                    CONST.RES_ACT_02_SOURCE.format(label=label)
                ),
                message,
            )
        if is_source and source_field == CONST.SOURCE_FIELD_ALLOWED:
            info_msg = CONST.MSG_SOURCE_FIELD_DEFERRED.format(label=label)
            self.logger.info(message=f"{self.log_prefix}: {info_msg}")
        return is_source, None

    def blank_to_none(self, value: Any) -> Any:
        """Treat a text of spaces only as empty.

        For parameters checked without trimming (strip=False) whose
        surrounding spaces are otherwise invalid, so that a blank value
        gives the "required" failure.

        Args:
            value (Any): Parameter value.

        Returns:
            Any: None for a blank text, otherwise the value unchanged.
        """
        if isinstance(value, str) and not value.strip():
            return None
        return value

    def _required_failure(
        self,
        label: str,
        context: str,
        resolution: Optional[str],
        message: Optional[str],
    ) -> ValidationResult:
        """Build the failure of an empty required parameter.

        Args:
            label (str): Parameter label.
            context (str): CONTEXT_CONFIGURATION or CONTEXT_ACTION.
            resolution (Optional[str]): Resolution used with message.
            message (Optional[str]): Message used instead of the standard
                one.

        Returns:
            ValidationResult: Failure.
        """
        if message:
            required_resolution = resolution
        elif context == CONST.CONTEXT_CONFIGURATION:
            required_resolution = CONST.RES_VAL_01.format(label=label)
        else:
            required_resolution = CONST.RES_VAL_02.format(label=label)
        return self._validation_failure(
            context,
            CONST.VAL_FRAGMENT_REQUIRED.format(label=label, context=context),
            required_resolution,
            message,
        )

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
            return self._required_failure(
                label, context, resolution, message
            )
        if context == CONST.CONTEXT_ACTION:
            is_source, failure = self._check_source_field(
                label, value, source_field, resolution, message
            )
            if is_source or failure:
                return failure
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

    def is_valid_user_group_name(self, value: Any) -> bool:
        """Check a New User Group Name.

        Args:
            value (Any): New User Group Name, not trimmed.

        Returns:
            bool: True for a text of at most MAX_USER_GROUP_NAME_LENGTH
                characters without leading or trailing spaces.
        """
        return (
            isinstance(value, str)
            and bool(value.strip())
            and value == value.strip()
            and len(value) <= CONST.MAX_USER_GROUP_NAME_LENGTH
        )

    def is_valid_user_group_description(self, value: Any) -> bool:
        """Check a New User Group Description.

        Args:
            value (Any): New User Group Description, trimmed.

        Returns:
            bool: True for a text of at most
                MAX_USER_GROUP_DESCRIPTION_LENGTH characters.
        """
        return (
            isinstance(value, str)
            and len(value) <= CONST.MAX_USER_GROUP_DESCRIPTION_LENGTH
        )

    def is_valid_custom_property_value(self, value: Any) -> bool:
        """Check a static Value of Add/Remove Custom Property Value.

        Args:
            value (Any): Value.

        Returns:
            bool: True for a text that is not blank and has at most
                MAX_CUSTOM_PROPERTY_VALUE_LENGTH characters.
        """
        return (
            isinstance(value, str)
            and bool(value.strip())
            and len(value) <= CONST.MAX_CUSTOM_PROPERTY_VALUE_LENGTH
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
    ) -> str:
        """Get a valid access token, from the cache or from Saviynt.

        A new token is requested when none is cached, when it expires
        within the refresh margin (TOKEN_REFRESH_MARGIN seconds, or half
        of the token lifetime when shorter), when the credentials changed
        or when force_refresh is set. It is renewed with the cached
        refresh token first, and with a new login when that fails.

        Args:
            configuration (Optional[Dict]): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            force_refresh (bool): Request a new token.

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
        refresh_token = None
        if storage.get(CONST.STORAGE_CREDENTIALS_HASH) == credentials_hash:
            refresh_token = storage.get(CONST.STORAGE_REFRESH_TOKEN)
        token = None
        if isinstance(refresh_token, str) and refresh_token:
            try:
                token = self.refresh_access_token(
                    configuration, refresh_token
                )
            except SaviyntPluginException as error:
                self.logger.info(
                    message=f"{self.log_prefix}: {CONST.MSG_REFRESH_FAILED}",
                    details=error.details or str(error),
                )
        if token is None:
            token = self.login(configuration)
        storage[CONST.STORAGE_ACCESS_TOKEN] = token.access_token
        storage[CONST.STORAGE_REFRESH_TOKEN] = (
            token.refresh_token or refresh_token
        )
        storage[CONST.STORAGE_TOKEN_EXPIRY] = self._now() + token.expires_in
        storage[CONST.STORAGE_TOKEN_EXPIRES_IN] = token.expires_in
        storage[CONST.STORAGE_CREDENTIALS_HASH] = credentials_hash
        debug_msg = CONST.DEBUG_TOKEN_GENERATED.format(
            expires_in=token.expires_in
        )
        self.logger.debug(message=f"{self.log_prefix}: {debug_msg}")
        return token.access_token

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
        return token_expiry - self._now() > self._get_refresh_margin(
            storage.get(CONST.STORAGE_TOKEN_EXPIRES_IN)
        )

    def _get_refresh_margin(self, expires_in: Any) -> float:
        """Get how long before expiry the cached token is renewed.

        The margin is TOKEN_REFRESH_MARGIN, or half of the token
        lifetime when that is shorter, so that a short-lived token is
        still reused.

        Args:
            expires_in (Any): Lifetime of the cached token in seconds.

        Returns:
            float: Margin in seconds.
        """
        if (
            isinstance(expires_in, bool)
            or not isinstance(expires_in, (int, float))
            or not math.isfinite(expires_in)
            or expires_in <= 0
        ):
            return CONST.TOKEN_REFRESH_MARGIN
        return min(CONST.TOKEN_REFRESH_MARGIN, expires_in / 2)

    def login(
        self, configuration: Optional[Dict], is_validation: bool = False
    ) -> SaviyntToken:
        """Log in to Saviynt with the Username and Password.

        Args:
            configuration (Optional[Dict]): Configuration parameters.
            is_validation (bool): The request is made by validate().

        Returns:
            SaviyntToken: Access token, refresh token and lifetime.

        Raises:
            SaviyntAuthenticationException: The login failed.
        """
        config = self.get_config_params(configuration)
        # validate() reports the login errors as a credential check.
        logger_msg = (
            CONST.LOGGER_MSG_VALIDATE_CREDENTIALS
            if is_validation
            else CONST.LOGGER_MSG_TOKEN
        )
        response = self.api_helper(
            logger_msg=logger_msg,
            method=CONST.METHOD_POST,
            endpoint=CONST.LOGIN_ENDPOINT,
            configuration=configuration,
            json_body={
                CONST.LOGIN_USERNAME_KEY: config.username,
                CONST.LOGIN_PASSWORD_KEY: config.password,
            },
            is_token_call=True,
            is_validation=is_validation,
        )
        return self._parse_token_response(response, logger_msg, True)

    def refresh_access_token(
        self, configuration: Optional[Dict], refresh_token: str
    ) -> SaviyntToken:
        """Renew the access token with the refresh token.

        The request is sent once, without retry: any failure makes the
        caller log in again, and the login keeps its own retries. Errors
        are not logged.

        Args:
            configuration (Optional[Dict]): Configuration parameters.
            refresh_token (str): Cached refresh token.

        Returns:
            SaviyntToken: Access token, refresh token and lifetime.

        Raises:
            SaviyntPluginException: The renewal failed.
        """
        with self.single_attempt():
            response = self.api_helper(
                logger_msg=CONST.LOGGER_MSG_REFRESH_TOKEN,
                method=CONST.METHOD_POST,
                endpoint=CONST.REFRESH_TOKEN_ENDPOINT,
                configuration=configuration,
                form_body={
                    CONST.TOKEN_GRANT_TYPE_KEY: (
                        CONST.GRANT_TYPE_REFRESH_TOKEN
                    ),
                    CONST.TOKEN_REFRESH_TOKEN_KEY: refresh_token,
                },
                is_token_call=True,
                log_api_errors=False,
                log_transport_errors=False,
            )
        return self._parse_token_response(
            response, CONST.LOGGER_MSG_REFRESH_TOKEN, False
        )

    def _parse_token_response(
        self, response: Any, logger_msg: str, log: bool
    ) -> SaviyntToken:
        """Read the tokens of a login or renewal response.

        Args:
            response (Any): Parsed response.
            logger_msg (str): Operation, used in the log message.
            log (bool): Log an invalid response (E-AUTH-02).

        Returns:
            SaviyntToken: Access token, refresh token and lifetime.

        Raises:
            SaviyntAuthenticationException: No access token was returned.
        """
        response = response if isinstance(response, dict) else {}
        access_token = response.get(CONST.ACCESS_TOKEN_KEY)
        if not access_token or not isinstance(access_token, str):
            details = self._token_response_details(response)
            message = CONST.ERR_AUTH_02.format(logger_msg=logger_msg)
            if log:
                self.log_error(
                    message, details=details, resolution=CONST.RES_AUTH_02
                )
            raise SaviyntAuthenticationException(
                message,
                resolution=CONST.RES_AUTH_02,
                details=details,
                is_logged=log,
            )
        refresh_token = response.get(CONST.REFRESH_TOKEN_KEY)
        return SaviyntToken(
            access_token=access_token,
            refresh_token=(
                refresh_token
                if isinstance(refresh_token, str) and refresh_token
                else None
            ),
            expires_in=self._get_expires_in(response),
        )

    def _token_response_details(self, response: Dict) -> str:
        """Build the log details of an invalid token response.

        The token values are replaced whatever their type, and the JSON
        text is sanitized, so the token patterns apply.

        Args:
            response (Dict): Parsed token response.

        Returns:
            str: Sanitized JSON text of the response.
        """
        response = dict(response)
        for key in (CONST.ACCESS_TOKEN_KEY, CONST.REFRESH_TOKEN_KEY):
            if response.get(key):
                response[key] = CONST.REDACTED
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
    # Queries and paging
    # ------------------------------------------------------------------
    def quote_value(self, value: Any) -> str:
        """Quote a value for a Saviynt query.

        Args:
            value (Any): Value.

        Returns:
            str: The value in single quotes, with every quote doubled.
        """
        text = str(value).replace(CONST.QUOTE_CHARACTER, CONST.ESCAPED_QUOTE)
        return f"{CONST.QUOTE_CHARACTER}{text}{CONST.QUOTE_CHARACTER}"

    def get_list(self, body: Any, list_key: str) -> List[Dict]:
        """Get the objects of a list response.

        Args:
            body (Any): Parsed JSON response.
            list_key (str): Key of the list.

        Returns:
            List[Dict]: Objects of the list; [] when there are none.
        """
        items = body.get(list_key) if isinstance(body, dict) else None
        if not isinstance(items, list):
            return []
        return [item for item in items if isinstance(item, dict)]

    def get_total(self, body: Any, total_key: Optional[str]) -> Optional[int]:
        """Get the total number of objects of a list response.

        Args:
            body (Any): Parsed JSON response.
            total_key (Optional[str]): Key of the total.

        Returns:
            Optional[int]: Total, or None when it is missing.
        """
        if not total_key or not isinstance(body, dict):
            return None
        total = self._to_integer(body.get(total_key))
        return total if isinstance(total, int) else None

    def iter_pages(
        self,
        logger_msg_format: str,
        method: str,
        endpoint: str,
        configuration: Dict,
        storage: Optional[Dict],
        list_key: str,
        total_key: Optional[str],
        build_request: Callable[[int], Tuple[Optional[Dict], Any]],
        allowed_statuses: Iterable[int] = (),
    ) -> Iterator[Tuple[int, List[Dict]]]:
        """Read a Saviynt list page by page.

        The offset grows by the number of objects returned. Paging stops
        on an empty page or the documented "not found" reply of the
        endpoint (see get_not_found_check), when the offset reaches the
        total, on a page shorter than PAGE_SIZE when the response has no
        total, and in every case after MAX_PAGES pages
        (ERR_API_PAGE_LIMIT is logged).

        Args:
            logger_msg_format (str): Operation, with a {page} field.
            method (str): HTTP method.
            endpoint (str): Endpoint path.
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            list_key (str): Key of the list in the response.
            total_key (Optional[str]): Key of the total, when there is one.
            build_request (Callable[[int], Tuple[Optional[Dict], Any]]):
                Returns the query parameters and the JSON body of an
                offset.
            allowed_statuses (Iterable[int]): HTTP statuses that mean "no
                (more) data".

        Yields:
            Tuple[int, List[Dict]]: Page number and its objects.
        """
        page = CONST.FIRST_PAGE
        offset = CONST.FIRST_OFFSET
        while True:
            logger_msg = logger_msg_format.format(page=page)
            params, json_body = build_request(offset)
            body = self.api_helper(
                logger_msg=logger_msg,
                method=method,
                endpoint=endpoint,
                configuration=configuration,
                storage=storage,
                params=params,
                json_body=json_body,
                accept_reply=self.get_not_found_check(endpoint),
                allowed_statuses=allowed_statuses,
            )
            items = self.get_list(body, list_key)
            total = self.get_total(body, total_key)
            if not items:
                return
            yield page, items
            offset += len(items)
            if total is not None:
                # A page shorter than PAGE_SIZE may be a lower server
                # maximum; the total decides.
                if offset >= total:
                    return
            elif len(items) < CONST.PAGE_SIZE:
                return
            if page >= CONST.MAX_PAGES:
                self.log_error(
                    CONST.ERR_API_PAGE_LIMIT.format(
                        logger_msg=logger_msg, max_pages=CONST.MAX_PAGES
                    ),
                    resolution=CONST.RES_API_PAGE_LIMIT,
                )
                return
            page += 1

    def _page_body(self, offset: int, **fields: Any) -> Dict:
        """Build a paged JSON body; max and offset are texts.

        Args:
            offset (int): Offset of the page.
            **fields (Any): Other body fields.

        Returns:
            Dict: Body.
        """
        body = dict(fields)
        body[CONST.PARAM_MAX] = str(CONST.PAGE_SIZE)
        body[CONST.PARAM_OFFSET] = str(offset)
        return body

    # ------------------------------------------------------------------
    # Saviynt reads
    # ------------------------------------------------------------------
    def check_user_read(self, configuration: Dict, access_token: str):
        """Read one user (validate() only).

        Sent once, without token renewal. No error is logged here; the
        caller logs E-VAL-07.

        Args:
            configuration (Dict): Configuration parameters.
            access_token (str): Token generated by validate().

        Raises:
            SaviyntPluginException: The read failed.
        """
        self.api_helper(
            logger_msg=CONST.LOGGER_MSG_VALIDATE_USERS,
            method=CONST.METHOD_GET,
            endpoint=CONST.USERS_ENDPOINT,
            configuration=configuration,
            params={
                CONST.USERS_QUERY_KEY: CONST.USERS_QUERY_ACTIVE,
                CONST.PARAM_MAX: str(CONST.VALIDATION_PAGE_SIZE),
            },
            is_validation=True,
            access_token=access_token,
            log_api_errors=False,
            log_transport_errors=False,
        )

    def is_entitlement_risk_enabled(
        self, configuration: Optional[Dict]
    ) -> bool:
        """Check whether Pull Entitlement Risk Fields is 'Yes'.

        Args:
            configuration (Optional[Dict]): Configuration parameters.

        Returns:
            bool: True when it is 'Yes'; a missing value means 'No'.
        """
        value = (configuration or {}).get(CONST.CONFIG_PULL_ENTITLEMENT_RISK)
        return isinstance(value, str) and value.strip() == CONST.PULL_YES

    def check_entitlement_read(
        self, configuration: Dict, access_token: str
    ):
        """Read one risky entitlement (validate() only).

        Sent once, without token renewal. An empty answer is a success.
        No error is logged here; the caller logs E-VAL-08.

        Args:
            configuration (Dict): Configuration parameters.
            access_token (str): Token generated by validate().

        Raises:
            SaviyntPluginException: The read failed.
        """
        self.api_helper(
            logger_msg=CONST.LOGGER_MSG_VALIDATE_ENTITLEMENTS,
            method=CONST.METHOD_POST,
            endpoint=CONST.GET_ENTITLEMENTS_ENDPOINT,
            configuration=configuration,
            json_body={
                CONST.ENT_QUERY_KEY: CONST.ENT_QUERY_RISKY,
                CONST.PARAM_MAX: str(CONST.VALIDATION_PAGE_SIZE),
                CONST.PARAM_OFFSET: str(CONST.FIRST_OFFSET),
            },
            is_validation=True,
            access_token=access_token,
            accept_reply=self.get_not_found_check(
                CONST.GET_ENTITLEMENTS_ENDPOINT
            ),
            log_api_errors=False,
            log_transport_errors=False,
        )

    def check_assignment_read(
        self, configuration: Dict, access_token: str
    ):
        """Read one risky entitlement assignment (validate() only).

        Sent once, without token renewal, as a GET with a JSON body like
        the pull. An empty answer is a success. No error is logged here;
        the caller logs E-VAL-09.

        Args:
            configuration (Dict): Configuration parameters.
            access_token (str): Token generated by validate().

        Raises:
            SaviyntPluginException: The read failed.
        """
        self.api_helper(
            logger_msg=CONST.LOGGER_MSG_VALIDATE_ASSIGNMENTS,
            method=CONST.METHOD_GET,
            endpoint=CONST.ENT_DETAILS_ENDPOINT,
            configuration=configuration,
            json_body={
                CONST.ENT_QUERY_KEY: CONST.ENT_QUERY_RISKY,
                CONST.PARAM_MAX: str(CONST.VALIDATION_PAGE_SIZE),
                CONST.PARAM_OFFSET: str(CONST.FIRST_OFFSET),
            },
            is_validation=True,
            access_token=access_token,
            accept_reply=self.get_not_found_check(CONST.ENT_DETAILS_ENDPOINT),
            log_api_errors=False,
            log_transport_errors=False,
        )

    def iter_user_pages(
        self, configuration: Dict, storage: Optional[Dict]
    ) -> Iterator[Tuple[int, List[Dict]]]:
        """Read the users that are not expired, page by page.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.

        Yields:
            Tuple[int, List[Dict]]: Page number and its users.
        """
        def build_request(offset: int) -> Tuple[Dict, None]:
            """Build the query parameters of an offset."""
            return (
                {
                    CONST.USERS_QUERY_KEY: CONST.USERS_QUERY_ACTIVE,
                    CONST.USERS_SORT_KEY: CONST.USERS_SORT_VALUE,
                    CONST.USERS_ORDER_KEY: CONST.USERS_ORDER_VALUE,
                    CONST.PARAM_MAX: str(CONST.PAGE_SIZE),
                    CONST.PARAM_OFFSET: str(offset),
                },
                None,
            )

        return self.iter_pages(
            CONST.LOGGER_MSG_USERS_PAGE,
            CONST.METHOD_GET,
            CONST.USERS_ENDPOINT,
            configuration,
            storage,
            CONST.USERS_LIST_KEY,
            None,
            build_request,
        )

    def iter_risky_entitlement_pages(
        self, configuration: Dict, storage: Optional[Dict]
    ) -> Iterator[Tuple[int, List[Dict]]]:
        """Read the entitlements with a risk above 0, page by page.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.

        Yields:
            Tuple[int, List[Dict]]: Page number and its entitlements.
        """
        return self.iter_pages(
            CONST.LOGGER_MSG_ENTITLEMENTS_PAGE,
            CONST.METHOD_POST,
            CONST.GET_ENTITLEMENTS_ENDPOINT,
            configuration,
            storage,
            CONST.ENTITLEMENTS_LIST_KEY,
            CONST.ENTITLEMENTS_TOTAL_KEY,
            lambda offset: (
                None,
                self._page_body(
                    offset, **{CONST.ENT_QUERY_KEY: CONST.ENT_QUERY_RISKY}
                ),
            ),
        )

    def iter_assignment_pages(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        ent_query: str,
        logger_msg_format: str,
        user_query: Optional[str] = None,
    ) -> Iterator[Tuple[int, List[Dict]]]:
        """Read user-entitlement assignment rows, page by page.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            ent_query (str): entQuery of the rows.
            logger_msg_format (str): Operation, with a {page} field.
            user_query (Optional[str]): userQuery, when the rows of some
                users only are read.

        Yields:
            Tuple[int, List[Dict]]: Page number and its rows.
        """
        fields = {CONST.ENT_QUERY_KEY: ent_query}
        if user_query:
            fields[CONST.USER_QUERY_KEY] = user_query
        # getEntDetailsforUsers is a GET with a JSON body.
        return self.iter_pages(
            logger_msg_format,
            CONST.METHOD_GET,
            CONST.ENT_DETAILS_ENDPOINT,
            configuration,
            storage,
            CONST.ACCESS_DETAILS_LIST_KEY,
            CONST.ACCESS_DETAILS_TOTAL_KEY,
            lambda offset: (None, self._page_body(offset, **fields)),
        )

    def _list_names(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        logger_msg_format: str,
        endpoint: str,
        list_key: str,
        total_key: str,
        allowed_statuses: Iterable[int] = (),
        keep: Optional[Callable[[Dict], bool]] = None,
    ) -> List[Dict]:
        """Read every object of a list endpoint.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            logger_msg_format (str): Operation, with a {page} field.
            endpoint (str): Endpoint path.
            list_key (str): Key of the list in the response.
            total_key (str): Key of the total in the response.
            allowed_statuses (Iterable[int]): HTTP statuses that mean "no
                (more) data".
            keep (Optional[Callable[[Dict], bool]]): Returns True for the
                objects to keep.

        Returns:
            List[Dict]: Objects.
        """
        objects = []
        for _, items in self.iter_pages(
            logger_msg_format,
            CONST.METHOD_POST,
            endpoint,
            configuration,
            storage,
            list_key,
            total_key,
            lambda offset: (None, self._page_body(offset)),
            allowed_statuses=allowed_statuses,
        ):
            objects.extend(
                item for item in items if keep is None or keep(item)
            )
        return objects

    def _sorted_unique(self, names: Iterable[Optional[str]]) -> List[str]:
        """Sort names case-insensitively, each listed once.

        Args:
            names (Iterable[Optional[str]]): Names; empty ones are
                dropped.

        Returns:
            List[str]: Sorted names.
        """
        unique = dict.fromkeys(name for name in names if name)
        return sorted(unique, key=lambda name: (name.lower(), name))

    def list_user_groups(
        self, configuration: Dict, storage: Optional[Dict]
    ) -> List[str]:
        """Get the names of the user groups.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.

        Returns:
            List[str]: Names sorted alphabetically (case-insensitive).
        """
        groups = self._list_names(
            configuration,
            storage,
            CONST.LOGGER_MSG_USER_GROUPS_PAGE,
            CONST.FETCH_USER_GROUP_ENDPOINT,
            CONST.USER_GROUPS_LIST_KEY,
            CONST.USER_GROUPS_TOTAL_KEY,
            allowed_statuses=(CONST.PRECONDITION_FAILED_STATUS,),
        )
        return self._sorted_unique(
            self._to_string(group.get(CONST.USER_GROUP_NAME_KEY))
            for group in groups
        )

    def _find_one(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        logger_msg: str,
        endpoint: str,
        body: Dict,
        list_key: str,
        name_key: str,
        name: str,
        allowed_statuses: Iterable[int] = (),
        keep: Optional[Callable[[Dict], bool]] = None,
    ) -> Optional[Dict]:
        """Look up one object by exact (case-sensitive) name.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            logger_msg (str): Operation, used in the log messages.
            endpoint (str): Endpoint path.
            body (Dict): Request body.
            list_key (str): Key of the list in the response.
            name_key (str): Key of the name of an object.
            name (str): Name to find.
            allowed_statuses (Iterable[int]): HTTP statuses that mean "not
                found".
            keep (Optional[Callable[[Dict], bool]]): Returns True for the
                objects that may be used.

        Returns:
            Optional[Dict]: The object, or None when it does not exist.
        """
        # The name filter may match several objects (fetchUserGroup
        # returns 5 by default), so a full page is asked for.
        body = {**body, CONST.PARAM_MAX: str(CONST.PAGE_SIZE)}
        response = self.api_helper(
            logger_msg=logger_msg,
            method=CONST.METHOD_POST,
            endpoint=endpoint,
            configuration=configuration,
            storage=storage,
            json_body=body,
            accept_reply=self.get_not_found_check(endpoint),
            allowed_statuses=allowed_statuses,
        )
        for item in self.get_list(response, list_key):
            if self._to_string(item.get(name_key)) == name and (
                keep is None or keep(item)
            ):
                return item
        return None

    def find_user_group(
        self, configuration: Dict, storage: Optional[Dict], name: str
    ) -> Optional[Dict]:
        """Look up a user group by exact name.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            name (str): User group name.

        Returns:
            Optional[Dict]: The user group, or None when it is missing.
        """
        return self._find_one(
            configuration,
            storage,
            CONST.LOGGER_MSG_FIND_USER_GROUP.format(
                name=self.format_value(name)
            ),
            CONST.FETCH_USER_GROUP_ENDPOINT,
            {CONST.USER_GROUP_CHECK_KEY: name},
            CONST.USER_GROUPS_LIST_KEY,
            CONST.USER_GROUP_NAME_KEY,
            name,
            allowed_statuses=(CONST.PRECONDITION_FAILED_STATUS,),
        )

    # ------------------------------------------------------------------
    # Saviynt writes
    # ------------------------------------------------------------------
    def update_user_group_members(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        group: str,
        usernames: List[str],
        update_type: str,
        description: Optional[str],
        logger_msg: str,
    ) -> Dict:
        """Add users to a user group, or remove them, in one call.

        Saviynt creates the group when no group has this name. Every
        errorCode reply is returned to the caller, which reads the
        per-user notes; HTTP errors are not logged here.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            group (str): User group name.
            usernames (List[str]): Usernames.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            description (Optional[str]): Description sent only when the
                group is created.
            logger_msg (str): Operation, used in the log messages.

        Returns:
            Dict: Parsed response.
        """
        body = {
            CONST.GROUP_BODY_NAME_KEY: group,
            CONST.GROUP_BODY_OWNER_KEY: self.get_config_params(
                configuration
            ).username,
            CONST.GROUP_BODY_USERS_KEY: [
                {
                    CONST.GROUP_BODY_USERNAME_KEY: username,
                    CONST.GROUP_BODY_UPDATE_TYPE_KEY: update_type,
                }
                for username in usernames
            ],
        }
        if description:
            body[CONST.GROUP_BODY_DESCRIPTION_KEY] = description
        response = self.api_helper(
            logger_msg=logger_msg,
            method=CONST.METHOD_POST,
            endpoint=CONST.CREATE_UPDATE_USER_GROUP_ENDPOINT,
            configuration=configuration,
            storage=storage,
            json_body=body,
            accept_reply=self.accept_any_reply,
            log_api_errors=False,
        )
        return response if isinstance(response, dict) else {}

    def update_custom_property(
        self,
        configuration: Dict,
        storage: Optional[Dict],
        username: str,
        custom_property: str,
        value: str,
        logger_msg: str,
    ) -> Dict:
        """Write one custom property of a user.

        Errors are not logged here; the caller logs them per user.

        Args:
            configuration (Dict): Configuration parameters.
            storage (Optional[Dict]): Storage holding the token cache.
            username (str): Username.
            custom_property (str): Custom property name.
            value (str): Value; "" clears the property.
            logger_msg (str): Operation, used in the log messages.

        Returns:
            Dict: Parsed response.
        """
        response = self.api_helper(
            logger_msg=logger_msg,
            method=CONST.METHOD_POST,
            endpoint=CONST.UPDATE_USER_ENDPOINT,
            configuration=configuration,
            storage=storage,
            json_body={
                CONST.UPDATE_USER_USERNAME_KEY: username,
                custom_property: value,
            },
            log_api_errors=False,
        )
        return response if isinstance(response, dict) else {}

    # ------------------------------------------------------------------
    # Users records
    # ------------------------------------------------------------------
    def build_user_record(
        self, user: Dict, attributes: List[str]
    ) -> Optional[Dict]:
        """Build the record of a Saviynt user.

        A missing attribute is written as empty (None), so that a value
        cleared in Saviynt is also cleared in Cloud Exchange.

        Args:
            user (Dict): User object of GET /ECM/api/v5/user.
            attributes (List[str]): Additional User Attributes.

        Returns:
            Optional[Dict]: Record, or None when the username is missing.
        """
        if not self._to_string(user.get(CONST.USER_USERNAME_KEY)):
            return None
        record = {}
        for field_name, spec in CONST.USERS_FIELD_MAPPING.items():
            conversion = self._conversions.get(
                spec[CONST.MAPPING_CONVERSION], self._to_string
            )
            record[field_name] = conversion(
                user.get(spec[CONST.MAPPING_API_KEY])
            )
        for name in attributes:
            record[self.get_attribute_field_name(name)] = self._to_string(
                user.get(name)
            )
        return record

    def build_risk_map(self, entitlements: Iterable[Dict]) -> Dict[str, int]:
        """Map each risky entitlement key to its risk.

        Args:
            entitlements (Iterable[Dict]): Entitlements of
                getEntitlements.

        Returns:
            Dict[str, int]: entitlement_valuekey (as text) -> risk.
        """
        risk_map = {}
        for entitlement in entitlements:
            key = self._to_string(
                entitlement.get(CONST.ENTITLEMENT_VALUE_KEY_KEY)
            )
            risk = self._to_integer(
                entitlement.get(CONST.ENTITLEMENT_RISK_KEY)
            )
            if key and isinstance(risk, int) and risk > 0:
                risk_map[key] = risk
        return risk_map

    def add_assignment_rows(
        self,
        aggregates: Dict[str, List[Tuple[int, str, str]]],
        rows: Iterable[Dict],
        risk_map: Dict[str, int],
    ):
        """Join assignment rows to their risk, grouped by username.

        A row whose entitlement_valuekey is not in the catalogue is
        skipped.

        Args:
            aggregates (Dict[str, List[Tuple[int, str, str]]]): Per
                username, (risk, entry text, endpoint) of each row;
                extended here.
            rows (Iterable[Dict]): Rows of getEntDetailsforUsers.
            risk_map (Dict[str, int]): entitlement_valuekey -> risk.
        """
        for row in rows:
            username = self._to_string(row.get(CONST.ROW_USERNAME_KEY))
            risk = risk_map.get(
                self._to_string(row.get(CONST.ROW_ENTITLEMENT_VALUE_KEY_KEY))
            )
            if not username or risk is None:
                continue
            endpoint = (
                self._to_string(row.get(CONST.ROW_ENDPOINT_NAME_KEY)) or ""
            )
            name = (
                self._to_string(
                    row.get(CONST.ROW_ENTITLEMENT_DISPLAY_NAME_KEY)
                )
                or self._to_string(row.get(CONST.ROW_ENTITLEMENT_VALUE_KEY))
                or ""
            )
            entry = CONST.RISKY_ENTITLEMENT_FORMAT.format(
                endpoint=endpoint, name=name, risk=risk
            )
            aggregates.setdefault(username, []).append(
                (risk, entry, endpoint)
            )

    def get_derived_fields(
        self, entries: Optional[List[Tuple[int, str, str]]]
    ) -> Dict:
        """Compute the entitlement risk fields of a user.

        Args:
            entries (Optional[List[Tuple[int, str, str]]]): (risk, entry
                text, endpoint) of each risky assignment of the user.

        Returns:
            Dict: Max Entitlement Risk, Risky Entitlement Count, Risky
                Entitlements and Risky Applications; 0, 0, [] and []
                when the user has no risky assignment.
        """
        entries = entries or []
        if not entries:
            return {
                CONST.FIELD_MAX_ENTITLEMENT_RISK: (
                    CONST.DEFAULT_MAX_ENTITLEMENT_RISK
                ),
                CONST.FIELD_RISKY_ENTITLEMENT_COUNT: (
                    CONST.DEFAULT_RISKY_ENTITLEMENT_COUNT
                ),
                CONST.FIELD_RISKY_ENTITLEMENTS: [],
                CONST.FIELD_RISKY_APPLICATIONS: [],
            }
        ordered = sorted(entries, key=lambda entry: (-entry[0], entry[1]))
        return {
            CONST.FIELD_MAX_ENTITLEMENT_RISK: ordered[0][0],
            CONST.FIELD_RISKY_ENTITLEMENT_COUNT: len(entries),
            CONST.FIELD_RISKY_ENTITLEMENTS: [
                entry[1]
                for entry in ordered[:CONST.MAX_RISKY_ENTITLEMENTS]
            ],
            CONST.FIELD_RISKY_APPLICATIONS: sorted(
                {entry[2] for entry in entries if entry[2]}
            ),
        }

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
            text = CONST.LIST_VALUE_SEPARATOR.join(
                item for item in items if item
            )
            return text or None
        if isinstance(value, dict):
            value = json.dumps(value, default=str)
        text = str(value).strip()
        return text or None

    def _to_integer(self, value: Any) -> Optional[Union[int, float]]:
        """Convert a value to a number, an integer when it is whole.

        Args:
            value (Any): Value.

        Returns:
            Optional[Union[int, float]]: Number (0 is kept), or None.
        """
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            if not math.isfinite(value):
                return None
            return int(value) if value.is_integer() else value
        if not isinstance(value, str) or not value.strip():
            return None
        text = value.strip()
        if re.match(CONST.INTEGER_VALUE_PATTERN, text):
            return int(text)
        try:
            number = float(text)
        except ValueError:
            return None
        if not math.isfinite(number):
            return None
        return int(number) if number.is_integer() else number

    def _to_boolean(self, value: Any) -> Optional[bool]:
        """Convert "true" / "false" (any case) to a boolean.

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

    def _to_status(self, value: Any) -> Optional[str]:
        """Convert a statuskey to a status.

        Args:
            value (Any): statuskey.

        Returns:
            Optional[str]: 'Active' for 1, 'Inactive' for 0, else the
                value as text; None when it is empty.
        """
        text = self._to_string(value)
        if text is None:
            return None
        return CONST.STATUS_VALUES.get(text, text)

    def parse_saviynt_date(self, value: Any) -> Optional[datetime]:
        """Convert a Saviynt date 'yyyy-MM-dd HH:mm:ss' to a datetime.

        Args:
            value (Any): Saviynt date.

        Returns:
            Optional[datetime]: Timezone-aware UTC datetime, or None when
                the value does not have this format.
        """
        if not isinstance(value, str):
            return None
        try:
            return datetime.strptime(
                value.strip(), CONST.SAVIYNT_DATETIME_FORMAT
            ).replace(tzinfo=timezone.utc)
        except ValueError:
            return None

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

    def _choice(self, key: str, value: str) -> Dict:
        """Build a choice.

        Args:
            key (str): Label shown.
            value (str): Stored value.

        Returns:
            Dict: {'key', 'value'}.
        """
        return {CONST.CHOICE_KEY: key, CONST.CHOICE_VALUE: value}

    def _user_name_param(self, action_value: str) -> Dict:
        """Build the User Name parameter of an action.

        Args:
            action_value (str): Action value.

        Returns:
            Dict: Parameter definition.
        """
        return self._build_param(
            CONST.PARAM_USER_NAME,
            CONST.FIELD_TYPE_TEXT,
            True,
            CONST.DESC_USER_NAME[action_value],
        )

    def build_user_group_action_params(
        self, action_value: str, groups: Optional[List[str]]
    ) -> List[Dict]:
        """Build the parameters of Add to / Remove from User Group.

        Args:
            action_value (str): ACTION_ADD_TO_USER_GROUP or
                ACTION_REMOVE_FROM_USER_GROUP.
            groups (Optional[List[str]]): User group names, or None when
                they could not be read.

        Returns:
            List[Dict]: User Name, User Group and, for Add to User Group,
                New User Group Name.
        """
        is_add = action_value == CONST.ACTION_ADD_TO_USER_GROUP
        choices = [self._choice(name, name) for name in groups or []]
        if is_add:
            choices.append(
                self._choice(
                    CONST.CREATE_NEW_USER_GROUP_LABEL,
                    CONST.CREATE_NEW_USER_GROUP_VALUE,
                )
            )
        elif not choices:
            choices = [
                self._choice(
                    CONST.NO_USER_GROUPS_LABEL, CONST.NO_USER_GROUPS_VALUE
                )
            ]
        params = [
            self._user_name_param(action_value),
            self._build_param(
                CONST.PARAM_USER_GROUP,
                CONST.FIELD_TYPE_CHOICE,
                True,
                CONST.DESC_USER_GROUP_ADD if is_add
                else CONST.DESC_USER_GROUP_REMOVE,
                default=choices[0][CONST.CHOICE_VALUE],
                choices=choices,
            ),
        ]
        if is_add:
            params.append(
                self._build_param(
                    CONST.PARAM_NEW_USER_GROUP_NAME,
                    CONST.FIELD_TYPE_TEXT,
                    False,
                    CONST.DESC_NEW_USER_GROUP_NAME,
                )
            )
            params.append(
                self._build_param(
                    CONST.PARAM_NEW_USER_GROUP_DESCRIPTION,
                    CONST.FIELD_TYPE_TEXT,
                    False,
                    CONST.DESC_NEW_USER_GROUP_DESCRIPTION,
                )
            )
        return params

    def build_custom_property_action_params(self) -> List[Dict]:
        """Build the parameters of Add/Remove Custom Property Value.

        Returns:
            List[Dict]: Custom Property Action, User Name, Custom Property
                and Value.
        """
        return [
            self._build_param(
                CONST.PARAM_CUSTOM_PROPERTY_ACTION,
                CONST.FIELD_TYPE_CHOICE,
                True,
                CONST.DESC_CUSTOM_PROPERTY_ACTION,
                default=CONST.CUSTOM_PROPERTY_OP_ADD,
                choices=[
                    dict(choice)
                    for choice in CONST.CUSTOM_PROPERTY_OPERATION_CHOICES
                ],
            ),
            self._user_name_param(CONST.ACTION_CUSTOM_PROPERTY),
            self._build_param(
                CONST.PARAM_CUSTOM_PROPERTY,
                CONST.FIELD_TYPE_CHOICE,
                True,
                CONST.DESC_CUSTOM_PROPERTY,
                default=CONST.DEFAULT_CUSTOM_PROPERTY,
                choices=[dict(choice) for choice in CONST.CUSTOM_PROPERTY_CHOICES]
                + [
                    self._choice(
                        CONST.ADDITIONAL_CUSTOM_PROPERTY_LABEL,
                        CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE,
                    )
                ],
            ),
            {
                **self._build_param(
                    CONST.PARAM_NEW_FIELD_NAME,
                    CONST.FIELD_TYPE_TEXT,
                    False,
                    CONST.DESC_NEW_FIELD_NAME,
                ),
                "condition": {
                    "key": CONST.PARAM_CUSTOM_PROPERTY,
                    "values": [CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE],
                },
            },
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
    def extract_user_name(self, value: Any) -> Any:
        """Get the User Name of an action.

        Args:
            value (Any): User Name parameter; a list of one value is
                accepted (Source Field with the 'append' strategy).

        Returns:
            Any: Trimmed text, or the value unchanged when it is not a
                text (it then fails the User Name check).
        """
        if isinstance(value, list) and len(value) == 1:
            value = value[0]
        if isinstance(value, str):
            return value.strip()
        return value

    def is_valid_user_name(self, value: Any) -> bool:
        """Check a run-time User Name.

        Args:
            value (Any): Value returned by extract_user_name().

        Returns:
            bool: True for a non-empty text.
        """
        return isinstance(value, str) and bool(value)

    def to_custom_property_value(self, value: Any) -> str:
        """Convert a Value to the text written to Saviynt.

        Args:
            value (Any): Value of the action (static text or Source
                Field value of any type).

        Returns:
            str: '' for an empty value, 'true'/'false' for a boolean, the
                item of a one-item list, the items joined with ', ' for a
                longer list, else str(value).
        """
        if value is None:
            return CONST.CUSTOM_PROPERTY_CLEAR_VALUE
        if isinstance(value, bool):
            return CONST.TRUE_TEXT if value else CONST.FALSE_TEXT
        if isinstance(value, list):
            if len(value) == 1:
                return self.to_custom_property_value(value[0])
            return CONST.LIST_VALUE_SEPARATOR.join(
                self.to_custom_property_value(item) for item in value
            )
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return value.isoformat()
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return str(value)

    def match_username(
        self, name: str, usernames: Iterable[str]
    ) -> Optional[str]:
        """Find the username named in a Saviynt message.

        Args:
            name (str): Name from the message.
            usernames (Iterable[str]): Usernames that were sent.

        Returns:
            Optional[str]: Exact match, else the only case-insensitive
                match, else None.
        """
        name = name.strip().rstrip(CONST.MESSAGE_END_CHARACTER)
        usernames = list(usernames)
        if name in usernames:
            return name
        matches = [user for user in usernames if user.lower() == name.lower()]
        return matches[0] if len(matches) == 1 else None

    def parse_group_notes(
        self, message: str, usernames: List[str], update_type: str
    ) -> Tuple[Set[str], Set[str], bool]:
        """Read the per-user notes of a createUpdateUserGroup answer.

        Args:
            message (str): Saviynt 'msg', for example " user U1 already
                present in usergroup. user U2 does not exist in
                usergroup.".
            usernames (List[str]): Usernames of the slice.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.

        Returns:
            Tuple[Set[str], Set[str], bool]: Users already in the target
                state, users with the opposite note (failed), and
                whether the message names another problem or no user at
                all.
        """
        message = message or ""
        success_pattern = CONST.GROUP_SUCCESS_NOTE[update_type]
        opposite_pattern = CONST.GROUP_OPPOSITE_NOTE[update_type]
        flags = re.IGNORECASE
        succeeded = set()
        opposite = set()
        unknown_name = False
        for pattern, target in (
            (success_pattern, succeeded),
            (opposite_pattern, opposite),
        ):
            for name in re.findall(pattern, message, flags):
                username = self.match_username(name, usernames)
                if username is None:
                    unknown_name = True
                else:
                    target.add(username)
        residual = re.sub(success_pattern, "", message, flags=flags)
        residual = re.sub(opposite_pattern, "", residual, flags=flags)
        residual = re.sub(CONST.GROUP_NOTE_FILLER_PATTERN, "", residual)
        other_problem = (
            bool(residual) or unknown_name or not (succeeded or opposite)
        )
        return succeeded, opposite - succeeded, other_problem

    def parse_not_found_notes(
        self, message: str, usernames: List[str]
    ) -> Tuple[Set[str], bool]:
        """Read the 'user <name> not found' notes of createUpdateUserGroup.

        Saviynt rejects the whole slice when it names an unknown user, so
        no user of the slice was added or removed.

        Args:
            message (str): Saviynt 'msg', for example " user U1 not
                found. user U2 not found.".
            usernames (List[str]): Usernames of the slice.

        Returns:
            Tuple[Set[str], bool]: Users of the slice named as not found,
                and whether the message holds only such notes, each
                naming a user of the slice.
        """
        message = message or ""
        flags = re.IGNORECASE
        not_found = set()
        unknown_name = False
        for name in re.findall(CONST.GROUP_NOTE_NOT_FOUND, message, flags):
            username = self.match_username(name, usernames)
            if username is None:
                unknown_name = True
            else:
                not_found.add(username)
        residual = re.sub(CONST.GROUP_NOTE_NOT_FOUND, "", message, flags=flags)
        residual = re.sub(CONST.GROUP_NOTE_FILLER_PATTERN, "", residual)
        only_not_found = bool(not_found) and not residual and not unknown_name
        return not_found, only_not_found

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
