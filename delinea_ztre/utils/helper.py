"""CRE Delinea Plugin helper.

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
import re
import time
import traceback
from contextlib import contextmanager
from typing import (
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Tuple,
    Union,
)
from urllib.parse import urlparse

import requests
from netskope.common.utils import add_user_agent

from .constants import (
    ACTION_WORDS,
    BAD_GROUP_RESOLUTION,
    BAD_OPERATION_RESOLUTION,
    BAD_USER_ID_RESOLUTION,
    BATCH_SIZE,
    CREATE_BUCKET_PREFIX,
    CREATE_GROUP_ENDPOINT,
    CREATE_GROUP_ID,
    DEFAULT_TOKEN_EXPIRY,
    DEFAULT_WAIT_TIME,
    ERROR_REASONS,
    ERROR_RESOLUTIONS,
    GET_USERS_ENDPOINT,
    GROUP_ACTION_RESOLUTION,
    GROUP_ENDPOINTS,
    GROUP_MEMBERS_ENDPOINT,
    GROUP_PERMISSION_RESOLUTION,
    INVALID_CREDENTIALS_MESSAGE,
    INVALID_USER_ID_MESSAGE,
    LOCAL_GROUPS_ENDPOINT,
    MAX_API_CALLS,
    MAX_WAIT_TIME,
    MEMBER_TYPE_USER,
    MEMBERS_PAGE_SIZE,
    MEMBERSHIP_RESOLUTION,
    MODULE_NAME,
    NOT_JSON_RESOLUTION,
    OPERATION_ADD,
    OPERATION_LABELS,
    OPERATION_REMOVE,
    PARAM_GROUP,
    PARAM_NEW_GROUP_NAME,
    PARAM_OPERATION,
    PARAM_USER_ID,
    REQUEST_ERRORS,
    REVERT_GROUP_NOT_FOUND_MESSAGE,
    SERVER_ERROR_RESOLUTION,
    SUCCESS_FALSE_RESOLUTION,
    TENANT_DETAILS_ENDPOINT,
    TENANT_ID_REGEX,
    TENANT_RESOLUTION,
    TOKEN_ENDPOINT,
    TOKEN_EXPIRY_MARGIN,
    TOKEN_GRANT_TYPE,
    TOKEN_SCOPE,
    TRANSFORMATION_LOWERCASE,
    UNEXPECTED_STATUS_RESOLUTION,
    UNKNOWN_USER_RESOLUTION,
    USER_READ_RESOLUTION,
    USERS_FIELD_MAPPING,
    UUID_REGEX,
    VALIDATION_ERROR_REASONS,
)
from .exceptions import (
    DelineaAPIException,
    DelineaAuthenticationException,
    DelineaPluginException,
)


class FailureTracker:
    """Collects the failed action log ids of a batch and the reason."""

    OUTCOMES = (
        "invalid_user_or_group",
        "invalid_operation",
        "group_create_failed",
        "group_not_found",
        "chunk_failed",
    )

    def __init__(self) -> None:
        """Create an empty tracker."""
        self._ids: List = []
        self._by_outcome: Dict[str, List] = {
            outcome: [] for outcome in self.OUTCOMES
        }

    def add(self, outcome: str, action_ids: List) -> None:
        """Add failed action ids.

        Args:
            outcome (str): One of OUTCOMES.
            action_ids (List): Ids of the failed action log entries.
        """
        action_ids = list(action_ids)
        self._ids.extend(action_ids)
        self._by_outcome[outcome].extend(action_ids)

    def failed_ids(self) -> List:
        """Return the failed ids, without duplicates, in order.

        Returns:
            List: Failed action log ids.
        """
        return list(dict.fromkeys(self._ids))

    def counts(self) -> Dict[str, int]:
        """Count the failed entries for each outcome.

        Returns:
            Dict[str, int]: Outcome names and counts.
        """
        return {
            outcome: len(set(ids)) for outcome, ids in self._by_outcome.items()
        }


class DelineaPluginHelper:
    """Helper class for the Delinea plugin.

    It sends the API requests, keeps the access token, and holds the
    logic of the group actions.
    """

    def __init__(
        self,
        logger: Any,
        log_prefix: str,
        plugin_name: str,
        plugin_version: str,
        ssl_validation: bool,
        proxy: Optional[Dict],
        storage: Optional[Dict] = None,
    ) -> None:
        """Initialize the helper.

        Args:
            logger: Logger object.
            log_prefix (str): Prefix added to every log message.
            plugin_name (str): Name of the plugin.
            plugin_version (str): Version of the plugin.
            ssl_validation (bool): SSL validation flag of Cloud Exchange.
            proxy (Optional[Dict]): Proxy settings of Cloud Exchange.
            storage (Optional[Dict]): Plugin storage. Only the access
                token cache is kept in it.
        """
        self.logger = logger
        self.log_prefix = log_prefix
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version
        self.verify = ssl_validation
        self.proxies = proxy
        self.storage = storage
        self._affected_ids: List[str] = []

    # ------------------------------------------------------------------
    # Request handling
    # ------------------------------------------------------------------

    def _add_user_agent(self, headers: Optional[Dict] = None) -> Dict:
        """Add the User-Agent header to the request headers.

        Args:
            headers (Optional[Dict]): Request headers.

        Returns:
            Dict: Headers with the User-Agent.
        """
        if headers and "User-Agent" in headers:
            return headers
        headers = add_user_agent(headers or {})
        ce_added_agent = headers.get("User-Agent", "netskope-ce")
        user_agent = "{}-{}-{}-v{}".format(
            ce_added_agent,
            MODULE_NAME.lower(),
            self.plugin_name.lower().replace(" ", "-"),
            self.plugin_version,
        )
        headers.update({"User-Agent": user_agent})
        return headers

    @contextmanager
    def _affected_users(self, user_ids: List[str]) -> Iterator[None]:
        """Add the user ids of a step to every error log made inside it.

        Args:
            user_ids (List[str]): Users that the step works on. They are
                sorted and de-duplicated in the logs.

        Yields:
            None: Nothing.
        """
        self._affected_ids = sorted(set(user_ids))
        try:
            yield
        finally:
            self._affected_ids = []

    def _build_details(self, details: Union[str, Dict]) -> str:
        """Build the details of an error log.

        Args:
            details (Union[str, Dict]): API response, error text, traceback
                or a dict. A dict is written as JSON.

        Returns:
            str: Details with the affected user ids when a step set them.
        """
        if isinstance(details, dict):
            if self._affected_ids:
                details = {**details, "UserIDs": self._affected_ids}
            return json.dumps(details)
        if self._affected_ids:
            return f"{details}\nUser IDs: {', '.join(self._affected_ids)}"
        return details

    def _raise_known_error(
        self,
        err_msg: str,
        resolution: str,
        details: Union[str, Dict],
        exception_class: type = DelineaAPIException,
    ) -> None:
        """Log a known failure and raise a plugin exception.

        Args:
            err_msg (str): Error message.
            resolution (str): Steps to fix the error.
            details (Union[str, Dict]): API response or error text, or a
                dict that is written as JSON.
            exception_class (type): Exception class to raise.

        Raises:
            DelineaPluginException: Always.
        """
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=self._build_details(details),
            resolution=resolution,
        )
        raise exception_class(err_msg)

    def _get_retry_after(self, response: requests.Response) -> int:
        """Get the seconds to wait before the next try.

        Args:
            response (requests.Response): Response of the failed call.

        Returns:
            int: Seconds to wait. Never more than the maximum wait time.
        """
        header = response.headers.get("Retry-After")
        try:
            wait_time = int(float(header))
        except (TypeError, ValueError):
            return DEFAULT_WAIT_TIME
        if wait_time < 0:
            return DEFAULT_WAIT_TIME
        return min(wait_time, MAX_WAIT_TIME)

    @staticmethod
    def _is_retry_status(
        status_code: int, retry_server_errors: bool = True
    ) -> bool:
        """Tell if the status code needs a new try.

        Args:
            status_code (int): HTTP status code.
            retry_server_errors (bool): False to try again on 429 only.

        Returns:
            bool: True for 429, and for 5xx when retry_server_errors is True.
        """
        if status_code == 429:
            return True
        return retry_server_errors and 500 <= status_code <= 599

    def _wait_before_retry(
        self,
        response: requests.Response,
        logger_msg: str,
        retry_counter: int,
    ) -> None:
        """Log the failed call and wait before the next try.

        Args:
            response (requests.Response): Response of the failed call.
            logger_msg (str): Short text about the call.
            retry_counter (int): Index of the call that failed, from 0.
        """
        wait_time = self._get_retry_after(response)
        self.logger.info(
            message=(
                f"{self.log_prefix}: Got status code "
                f"{response.status_code} while {logger_msg}. Trying again "
                f"in {wait_time} second(s). "
                f"{MAX_API_CALLS - 1 - retry_counter} attempt(s) left."
            ),
            details=f"API response: {response.text}",
        )
        time.sleep(wait_time)

    def _repeat_with_new_token(
        self, configuration: Dict, headers: Dict, **request_args
    ) -> Any:
        """Get a new access token and send the request again once.

        Args:
            configuration (Dict): Plugin configuration.
            headers (Dict): Headers of the failed request.
            **request_args: Arguments of the failed request.

        Returns:
            Any: Result of the repeated request.
        """
        self.logger.info(
            f"{self.log_prefix}: The access token is not valid. "
            "Getting a new access token."
        )
        new_header = self.get_auth_header(configuration, force_refresh=True)
        headers = dict(headers)
        headers.update(new_header)
        return self.api_helper(
            headers=headers,
            configuration=configuration,
            regenerate_token=False,
            **request_args,
        )

    def _request_error(
        self, kind: str, err: Exception, logger_msg: str, is_validation: bool
    ) -> None:
        """Log a request error and raise a plugin exception.

        Args:
            kind (str): Key of the error text in REQUEST_ERRORS.
            err (Exception): The request error.
            logger_msg (str): Short text about the call.
            is_validation (bool): True for messages about the configuration.

        Raises:
            DelineaAPIException: Always.
        """
        message, resolution, hint, hint_resolution = REQUEST_ERRORS[kind]
        message = message.format(logger_msg=logger_msg)
        if is_validation:
            message += hint
            resolution = hint_resolution
        self._raise_known_error(message, resolution, str(err))

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        method: str = "GET",
        params: Optional[Dict] = None,
        data: Optional[Dict] = None,
        headers: Optional[Dict] = None,
        json_data: Optional[Dict] = None,
        configuration: Optional[Dict] = None,
        is_handle_error_required: bool = True,
        is_validation: bool = False,
        regenerate_token: bool = True,
        retry_server_errors: bool = True,
        retry: bool = True,
    ) -> Union[Dict, List, requests.Response]:
        """Send an API request with retries.

        It tries up to four times on 429 and 5xx. It gets a new access
        token once on 401 when the configuration is given.

        Args:
            logger_msg (str): Short text about the call.
            url (str): Full URL.
            method (str): HTTP method.
            params (Optional[Dict]): Query parameters.
            data (Optional[Dict]): Form data.
            headers (Optional[Dict]): Request headers.
            json_data (Optional[Dict]): JSON body.
            configuration (Optional[Dict]): Plugin configuration. It is
                used to get a new access token on 401.
            is_handle_error_required (bool): Parse the response and
                raise on errors when True. Return it as it is when False.
            is_validation (bool): True when called from validation. No
                retries and no new token in that case.
            regenerate_token (bool): Allow one new token on 401.
            retry (bool): False to send the request once. Used by the
                calls the Cloud Exchange API process makes, so that a
                throttled Delinea cannot make them wait.
            retry_server_errors (bool): False to retry on 429 only. It is
                used for calls that must not run twice.

        Returns:
            Union[Dict, List, requests.Response]: Parsed JSON, or the
                raw response when is_handle_error_required is False.

        Raises:
            DelineaPluginException: When the call fails.
        """
        headers = self._add_user_agent(dict(headers) if headers else None)
        try:
            for retry_counter in range(MAX_API_CALLS):
                self._log_request(logger_msg, method, url, params)
                response = requests.request(
                    method=method,
                    url=url,
                    params=params,
                    data=data,
                    headers=headers,
                    json=json_data,
                    verify=self.verify,
                    proxies=self.proxies,
                )
                self.logger.debug(
                    f"{self.log_prefix}: Received API response for "
                    f"{logger_msg}. Status code: {response.status_code}."
                )
                if (
                    response.status_code == 401
                    and regenerate_token
                    and configuration is not None
                    and not is_validation
                ):
                    return self._repeat_with_new_token(
                        configuration,
                        headers,
                        logger_msg=logger_msg,
                        url=url,
                        method=method,
                        params=params,
                        data=data,
                        json_data=json_data,
                        is_handle_error_required=is_handle_error_required,
                        is_validation=is_validation,
                        retry_server_errors=retry_server_errors,
                    )
                if (
                    retry
                    and not is_validation
                    and retry_counter < MAX_API_CALLS - 1
                    and self._is_retry_status(
                        response.status_code, retry_server_errors
                    )
                ):
                    self._wait_before_retry(
                        response, logger_msg, retry_counter
                    )
                    continue
                if is_handle_error_required:
                    return self.handle_error(
                        response, logger_msg, is_validation
                    )
                return response
        except DelineaPluginException:
            raise
        except requests.exceptions.ReadTimeout as err:
            self._request_error("timeout", err, logger_msg, is_validation)
        except requests.exceptions.ProxyError as err:
            self._request_error("proxy", err, logger_msg, is_validation)
        except requests.exceptions.ConnectionError as err:
            self._request_error("connection", err, logger_msg, is_validation)
        except requests.exceptions.HTTPError as err:
            self._request_error("http", err, logger_msg, is_validation)
        except requests.exceptions.RequestException as err:
            self._request_error("request", err, logger_msg, is_validation)
        except Exception as err:
            err_msg = f"Unexpected error occurred while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {err}",
                details=self._build_details(traceback.format_exc()),
            )
            raise DelineaAPIException(err_msg)

    def _log_request(
        self, logger_msg: str, method: str, url: str, params: Optional[Dict]
    ) -> None:
        """Log the request at debug level. Body and headers are not logged.

        Args:
            logger_msg (str): Short text about the call.
            method (str): HTTP method.
            url (str): Full URL.
            params (Optional[Dict]): Query parameters.
        """
        message = (
            f"{self.log_prefix}: API request for {logger_msg}. "
            f"Endpoint: {method} {url}"
        )
        if params:
            message += f", params: {params}"
        self.logger.debug(message)

    def handle_error(
        self,
        response: requests.Response,
        logger_msg: str,
        is_validation: bool = False,
    ) -> Union[Dict, List]:
        """Return the parsed body or raise on an HTTP error.

        Args:
            response (requests.Response): Response of the call.
            logger_msg (str): Short text about the call.
            is_validation (bool): Use messages for the configuration.

        Returns:
            Union[Dict, List]: Parsed body. An empty dict for 204.

        Raises:
            DelineaAuthenticationException: On 401.
            DelineaAPIException: On any other error.
        """
        status_code = response.status_code
        if status_code in (200, 201, 202):
            return self.parse_response(response, logger_msg)
        if status_code == 204:
            return {}
        reasons = VALIDATION_ERROR_REASONS if is_validation else ERROR_REASONS
        if status_code in ERROR_RESOLUTIONS:
            reason = reasons[status_code]
            resolution = ERROR_RESOLUTIONS[status_code]
        elif 500 <= status_code <= 599:
            reason = "Delinea had a server error."
            resolution = SERVER_ERROR_RESOLUTION
        else:
            reason = "Delinea returned an unexpected status."
            resolution = UNEXPECTED_STATUS_RESOLUTION
        err_msg = (
            f"Could not complete the request while {logger_msg}. "
            f"Status code: {status_code}. {reason}"
        )
        exception_class = (
            DelineaAuthenticationException
            if status_code == 401
            else DelineaAPIException
        )
        self._raise_known_error(
            err_msg,
            resolution,
            f"API response: {response.text}",
            exception_class,
        )

    def parse_response(
        self, response: requests.Response, logger_msg: str
    ) -> Union[Dict, List]:
        """Parse the JSON body of a response.

        Args:
            response (requests.Response): Response of the call.
            logger_msg (str): Short text about the call.

        Returns:
            Union[Dict, List]: Parsed body.

        Raises:
            DelineaAPIException: When the body is not valid JSON.
        """
        try:
            return response.json()
        except ValueError as err:
            self._raise_known_error(
                f"Delinea sent a response that is not valid JSON while "
                f"{logger_msg}.",
                NOT_JSON_RESOLUTION,
                f"Error: {err}. API response: {response.text}",
            )
        except Exception as err:
            err_msg = f"Unexpected error occurred while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {err}",
                details=self._build_details(traceback.format_exc()),
            )
            raise DelineaAPIException(err_msg)

    def check_success(
        self,
        body: Any,
        logger_msg: str,
        resolution: str = SUCCESS_FALSE_RESOLUTION,
        extra_details: Optional[Dict] = None,
        resolutions: Optional[Dict[str, str]] = None,
    ) -> Dict:
        """Check the success flag in the body of a Delinea response.

        Delinea sends HTTP 200 even when a call fails.

        Args:
            body (Any): Parsed response body.
            logger_msg (str): Short text about the call.
            resolution (str): Steps to fix the error.
            extra_details (Optional[Dict]): Values added to the details of
                the error log, for example the user ids of the call.
            resolutions (Optional[Dict]): Resolution for a MessageID.
                Used when Delinea names a cause that needs different
                steps from the default resolution.

        Returns:
            Dict: The same body.

        Raises:
            DelineaAPIException: When success is not true.
        """
        if isinstance(body, dict) and body.get("success") is True:
            return body
        info = body if isinstance(body, dict) else {}
        message = info.get("Message")
        resolution = (resolutions or {}).get(
            info.get("MessageID"), resolution
        )
        err_msg = f"Delinea returned an error while {logger_msg}."
        if message:
            err_msg += f" Message: {message}"
        details = {
            "Message": message,
            "MessageID": info.get("MessageID"),
            "ErrorID": info.get("ErrorID"),
        }
        details.update(extra_details or {})
        self._raise_known_error(err_msg, resolution, details)

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def get_config_params(self, configuration: Dict) -> Tuple[str, str, str]:
        """Get the configuration values.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Tuple[str, str, str]: Tenant URL, Username, Password.
        """
        url = (configuration.get("url") or "").strip().rstrip("/")
        username = (configuration.get("username") or "").strip()
        # Do not strip password-type fields.
        password = configuration.get("password")
        return url, username, password

    @staticmethod
    def build_url(base_url: str, endpoint: str) -> str:
        """Join the Tenant URL and an endpoint path.

        Args:
            base_url (str): Tenant URL.
            endpoint (str): Endpoint path.

        Returns:
            str: Full URL.
        """
        return f"{base_url}{endpoint}"

    @staticmethod
    def _hash_credentials(url: str, username: str, password: str) -> str:
        """Hash the credentials to find out when they change.

        Args:
            url (str): Tenant URL.
            username (str): Username.
            password (str): Password.

        Returns:
            str: SHA-256 hash.
        """
        return hashlib.sha256(
            f"{url}{username}{password}".encode()
        ).hexdigest()

    def _read_cached_token(self, config_hash: str) -> Optional[str]:
        """Read a valid access token from the plugin storage.

        Args:
            config_hash (str): Hash of the current credentials.

        Returns:
            Optional[str]: Access token, or None when there is no valid one.
        """
        storage = self.storage
        if not storage or storage.get("config_hash") != config_hash:
            return None
        token = storage.get("access_token")
        try:
            expires_at = float(storage.get("expires_at"))
        except (TypeError, ValueError):
            return None
        if not token or expires_at - TOKEN_EXPIRY_MARGIN <= time.time():
            return None
        return token

    @staticmethod
    def _parse_expiry(value: Any) -> int:
        """Convert expires_in to seconds.

        Args:
            value (Any): The expires_in value of the token response.

        Returns:
            int: Seconds. A default is used when the value is not valid.
        """
        try:
            seconds = int(value)
        except (TypeError, ValueError):
            return DEFAULT_TOKEN_EXPIRY
        return seconds if seconds > 0 else DEFAULT_TOKEN_EXPIRY

    def _request_token(
        self, configuration: Dict, is_validation: bool
    ) -> Tuple[str, int]:
        """Get a new access token with the client credentials.

        Args:
            configuration (Dict): Plugin configuration.
            is_validation (bool): True when called from validation.

        Returns:
            Tuple[str, int]: Access token and seconds until it expires.

        Raises:
            DelineaAuthenticationException: When no token is received.
        """
        url, username, password = self.get_config_params(configuration)
        logger_msg = "getting the access token"
        response = self.api_helper(
            logger_msg=logger_msg,
            url=self.build_url(url, TOKEN_ENDPOINT),
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            data={
                "grant_type": TOKEN_GRANT_TYPE,
                "scope": TOKEN_SCOPE,
                # The Delinea token API names these client_id and
                # client_secret. They hold the Username and Password.
                "client_id": username,
                "client_secret": password,
            },
            is_handle_error_required=False,
            is_validation=is_validation,
        )
        if response.status_code in (400, 401, 403):
            self._raise_known_error(
                INVALID_CREDENTIALS_MESSAGE,
                "Check the Username, Password and Tenant URL.",
                f"API response: {response.text}",
                DelineaAuthenticationException,
            )
        body = self.handle_error(response, logger_msg, is_validation)
        token = body.get("access_token") if isinstance(body, dict) else None
        if not token:
            self._raise_known_error(
                "Could not get the access token from Delinea.",
                "Check the Username and the Password.",
                "The response has no access token.",
                DelineaAuthenticationException,
            )
        return token, self._parse_expiry(body.get("expires_in"))

    def get_auth_header(
        self,
        configuration: Dict,
        is_validation: bool = False,
        force_refresh: bool = False,
    ) -> Dict:
        """Get the Authorization header.

        A saved token is used until 60 seconds before it expires, or
        until the credentials change.

        Validation never reads the saved token. That token was issued
        for the credentials that were current at the time, so reusing
        it would check the old credentials: an edit to the Tenant URL,
        the Username or the Password would not be reflected in the
        result. The new token is saved, so the configuration starts
        with a usable one.

        Args:
            configuration (Dict): Plugin configuration.
            is_validation (bool): True when called from validation.
            force_refresh (bool): Ignore the saved token.

        Returns:
            Dict: Header with the Bearer token.
        """
        url, username, password = self.get_config_params(configuration)
        config_hash = self._hash_credentials(url, username, password)
        read_cache = not is_validation and not force_refresh
        if read_cache and self.storage is not None:
            cached_token = self._read_cached_token(config_hash)
            if cached_token:
                return {"Authorization": f"Bearer {cached_token}"}
        token, expires_in = self._request_token(configuration, is_validation)
        if self.storage is not None:
            self.storage.update(
                {
                    "access_token": token,
                    "expires_at": time.time() + expires_in,
                    "config_hash": config_hash,
                }
            )
        return {"Authorization": f"Bearer {token}"}

    def call_api(
        self,
        logger_msg: str,
        configuration: Dict,
        endpoint: str,
        method: str = "GET",
        params: Optional[Dict] = None,
        json_data: Optional[Dict] = None,
        is_validation: bool = False,
        auth_header: Optional[Dict] = None,
        retry_server_errors: bool = True,
        retry: bool = True,
    ) -> Union[Dict, List]:
        """Call a Delinea endpoint with a Bearer token.

        Args:
            logger_msg (str): Short text about the call.
            configuration (Dict): Plugin configuration.
            endpoint (str): Endpoint path.
            method (str): HTTP method.
            params (Optional[Dict]): Query parameters.
            json_data (Optional[Dict]): JSON body.
            is_validation (bool): True when called from validation.
            auth_header (Optional[Dict]): Header to use. A header is
                taken from the cache or a new token when it is None.
            retry_server_errors (bool): False to retry on 429 only.
            retry (bool): False to send the request once.

        Returns:
            Union[Dict, List]: Parsed response body.
        """
        url, _, _ = self.get_config_params(configuration)
        headers = {"Accept": "application/json"}
        headers.update(
            auth_header
            or self.get_auth_header(configuration, is_validation)
        )
        return self.api_helper(
            logger_msg=logger_msg,
            url=self.build_url(url, endpoint),
            method=method,
            params=params,
            headers=headers,
            json_data=json_data,
            configuration=configuration,
            is_validation=is_validation,
            retry_server_errors=retry_server_errors,
            retry=retry,
        )

    # ------------------------------------------------------------------
    # Delinea API calls
    # ------------------------------------------------------------------

    def get_users(
        self,
        configuration: Dict,
        is_validation: bool = False,
        auth_header: Optional[Dict] = None,
    ) -> List[Dict]:
        """Get all users from Delinea.

        Args:
            configuration (Dict): Plugin configuration.
            is_validation (bool): True when called from validation.
            auth_header (Optional[Dict]): Header to use.

        Returns:
            List[Dict]: The Row dict of every user. An item without a
                Row gives an empty dict.

        Raises:
            DelineaAPIException: When the call fails.
        """
        logger_msg = "getting users"
        body = self.call_api(
            logger_msg,
            configuration,
            GET_USERS_ENDPOINT,
            is_validation=is_validation,
            auth_header=auth_header,
        )
        self.check_success(body, logger_msg, USER_READ_RESOLUTION)
        result = body.get("Result")
        items = result.get("Results") if isinstance(result, dict) else None
        if not isinstance(items, list):
            return []
        rows = []
        for item in items:
            row = item.get("Row") if isinstance(item, dict) else None
            rows.append(row if isinstance(row, dict) else {})
        return rows

    @staticmethod
    def get_tenant_id(url: str) -> Optional[str]:
        """Read the tenant id out of the Tenant URL.

        The id is the first label of the host, so
        https://netskope.delinea.app gives 'netskope'.

        Args:
            url (str): Tenant URL from the configuration.

        Returns:
            Optional[str]: Lower case tenant id, or None when the host
                has no leading label.
        """
        if not isinstance(url, str):
            return None
        try:
            host = urlparse(url.strip()).hostname or ""
        except ValueError:
            return None
        match = re.match(TENANT_ID_REGEX, host)
        return match.group("tenant_id").lower() if match else None

    def get_tenant_details(
        self,
        configuration: Dict,
        tenant_id: str,
        is_validation: bool = False,
        auth_header: Optional[Dict] = None,
    ) -> Dict:
        """Get the details of the tenant from the tenant profile API.

        The response is a small object, so this is a cheap way to prove
        the Tenant URL, the credentials and that the tenant exists.
        Unlike the identity API it has no 'success' envelope: a failure
        is an HTTP status.

        Args:
            configuration (Dict): Plugin configuration.
            tenant_id (str): Hostname of the tenant, for example
                'netskope'.
            is_validation (bool): True when called from validation.
            auth_header (Optional[Dict]): Header to use.

        Returns:
            Dict: Tenant details.

        Raises:
            DelineaAPIException: When the call fails or the response
                does not hold a hostname.
        """
        logger_msg = f"getting the details of tenant '{tenant_id}'"
        body = self.call_api(
            logger_msg,
            configuration,
            TENANT_DETAILS_ENDPOINT.format(tenant_id=tenant_id),
            is_validation=is_validation,
            auth_header=auth_header,
        )
        if not isinstance(body, dict) or not body.get("hostname"):
            self._raise_known_error(
                f"Delinea sent an unexpected response while {logger_msg}.",
                TENANT_RESOLUTION,
                f"API response: {json.dumps(body)}",
            )
        return body

    def get_local_groups(
        self,
        configuration: Dict,
        group_filter: Optional[str] = None,
        is_validation: bool = False,
        auth_header: Optional[Dict] = None,
        retry: bool = True,
    ) -> List[Dict]:
        """Get the local groups from Delinea.

        Args:
            configuration (Dict): Plugin configuration.
            group_filter (Optional[str]): Name filter.
            is_validation (bool): True when called from validation.
            auth_header (Optional[Dict]): Header to use.
            retry (bool): False to send the request once.

        Returns:
            List[Dict]: Local groups.

        Raises:
            DelineaAPIException: When the call fails or the response is
                not a list.
        """
        logger_msg = "getting local groups"
        body = self.call_api(
            logger_msg,
            configuration,
            LOCAL_GROUPS_ENDPOINT,
            params={"filter": group_filter} if group_filter else None,
            is_validation=is_validation,
            auth_header=auth_header,
            retry=retry,
        )
        if not isinstance(body, list):
            self._raise_known_error(
                f"Delinea sent an unexpected response while {logger_msg}.",
                GROUP_PERMISSION_RESOLUTION,
                f"API response: {json.dumps(body)}",
            )
        return body

    def create_local_group(self, configuration: Dict, name: str) -> str:
        """Create a local group in Delinea.

        Args:
            configuration (Dict): Plugin configuration.
            name (str): Name of the new group.

        Returns:
            str: Id of the new group.

        Raises:
            DelineaAPIException: When the group is not created.
        """
        logger_msg = f"creating group '{name}'"
        body = self.call_api(
            logger_msg,
            configuration,
            CREATE_GROUP_ENDPOINT,
            method="POST",
            json_data={"Name": name},
            retry_server_errors=False,
        )
        self.check_success(body, logger_msg, GROUP_PERMISSION_RESOLUTION)
        result = body.get("Result")
        group_id = result.get("_RowKey") if isinstance(result, dict) else None
        if not group_id:
            self._raise_known_error(
                f"Delinea did not send the id of group '{name}'.",
                GROUP_PERMISSION_RESOLUTION,
                f"API response: {json.dumps(body)}",
            )
        return group_id

    def get_group_members(
        self, configuration: Dict, group_id: str, group_name: str
    ) -> List[str]:
        """Get the user ids of the members of one local group.

        Delinea ignores the paging arguments on this tenant and sends
        every member in the first response, so the pages are read until
        the rows run out instead of trusting a page count. The number
        of pages is not capped. The loop stops when a page brings no
        row that an earlier page did not already have, which ends it
        on a tenant that repeats the same rows for every page without
        cutting a tenant that really does page.

        Args:
            configuration (Dict): Plugin configuration.
            group_id (str): Uuid of the local group.
            group_name (str): Name of the group. Used in logs only.

        Returns:
            List[str]: Lower case user ids, without duplicates.

        Raises:
            DelineaAPIException: When a page cannot be read.
        """
        logger_msg = f"getting the members of group '{group_name}'"
        user_ids: List[str] = []
        seen = set()
        seen_rows = set()
        rows_read = 0
        page = 0
        while True:
            page += 1
            body = self.call_api(
                logger_msg,
                configuration,
                GROUP_MEMBERS_ENDPOINT,
                method="POST",
                json_data={
                    "Name": group_id,
                    "Args": {
                        "PageNumber": page,
                        "PageSize": MEMBERS_PAGE_SIZE,
                        "Caching": -1,
                    },
                },
            )
            self.check_success(body, logger_msg, MEMBERSHIP_RESOLUTION)
            result = body.get("Result")
            result = result if isinstance(result, dict) else {}
            rows = result.get("Results")
            rows = rows if isinstance(rows, list) else []
            if not rows:
                break
            rows_read += len(rows)
            new_rows = 0
            for item in rows:
                row = item.get("Row") if isinstance(item, dict) else None
                row = row if isinstance(row, dict) else {}
                key = (row.get("Type"), row.get("Guid"))
                if key not in seen_rows:
                    seen_rows.add(key)
                    new_rows += 1
                if row.get("Type") != MEMBER_TYPE_USER:
                    continue
                member = row.get("Guid")
                if not isinstance(member, str) or not member.strip():
                    continue
                member = member.strip().lower()
                if member not in seen:
                    seen.add(member)
                    user_ids.append(member)
            if not new_rows:
                break
            full_count = result.get("FullCount")
            if isinstance(full_count, int) and full_count >= 0:
                if rows_read >= full_count:
                    break
                # FullCount is usable, so a page shorter than the one
                # asked for is a server-side cap, not the last page.
                continue
            if len(rows) < MEMBERS_PAGE_SIZE:
                break
        return user_ids

    def build_group_membership(
        self, configuration: Dict
    ) -> Tuple[Dict[str, List], List[str]]:
        """Map each user id to the names of the groups it belongs to.

        A group whose members cannot be read is logged once and left
        out, so the rest of the membership is still built.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Tuple[Dict[str, List], List[str]]: Lower case user id to
                sorted group names, and the names of the groups whose
                members could not be read.

        Raises:
            DelineaAPIException: When the group list cannot be read.
        """
        groups = self.get_local_groups(configuration)
        membership: Dict[str, List] = {}
        failed = []
        for group in groups:
            if not isinstance(group, dict):
                continue
            group_id = group.get("Uuid")
            name = group.get("Name")
            if not isinstance(group_id, str) or not group_id.strip():
                continue
            if not isinstance(name, str) or not name.strip():
                name = group_id
            try:
                members = self.get_group_members(
                    configuration, group_id.strip(), name
                )
            except DelineaPluginException:
                # The failed call is logged once by the request code.
                failed.append(name)
                continue
            for member in members:
                membership.setdefault(member, []).append(name)
        for names in membership.values():
            names.sort()
        return membership, sorted(failed)

    def modify_group_users(
        self,
        configuration: Dict,
        operation: str,
        group_id: str,
        group_name: str,
        user_ids: List[str],
        batch: int = 1,
    ) -> None:
        """Add users to a group or remove users from a group.

        Args:
            configuration (Dict): Plugin configuration.
            operation (str): 'add' or 'remove'.
            group_id (str): Id of the local group.
            group_name (str): Name of the group. Used in logs only.
            user_ids (List[str]): User ids to send.
            batch (int): Number of the batch. Used in logs only.

        Raises:
            DelineaAPIException: When Delinea does not accept the call.
        """
        words = ACTION_WORDS[operation]
        logger_msg = (
            f"{words['ing']} {len(user_ids)} user(s) {words['to']} "
            f"group '{group_name}' in batch {batch}"
        )
        body = self.call_api(
            logger_msg,
            configuration,
            GROUP_ENDPOINTS[operation],
            method="POST",
            json_data={"Name": group_id, "Users": user_ids},
        )
        self.check_success(
            body,
            logger_msg,
            GROUP_ACTION_RESOLUTION,
            resolutions={
                "_I18N_UserNotFound": UNKNOWN_USER_RESOLUTION,
                "_I18N_PrincipalUnknown": UNKNOWN_USER_RESOLUTION,
            },
        )

    def validate_connectivity(self, configuration: Dict) -> None:
        """Check the configuration with the tenant details call.

        Only the tenant call is made. It proves the Tenant URL and the
        credentials, and it needs no extra permission, so a service
        user that is only allowed to read users still validates. The
        local groups call is deliberately not made here: it is needed
        only by the group action, and a configuration that pulls users
        without using that action would fail on a permission it does
        not need.

        Args:
            configuration (Dict): Plugin configuration.

        Raises:
            DelineaPluginException: When the call fails or the Tenant
                URL holds no tenant name.
        """
        auth_header = self.get_auth_header(configuration, is_validation=True)
        url, _, _ = self.get_config_params(configuration)
        tenant_id = self.get_tenant_id(url)
        if not tenant_id:
            self._raise_known_error(
                "The Tenant URL does not hold a tenant name.",
                TENANT_RESOLUTION,
                f"Tenant URL received: '{url}'.",
            )
        self.get_tenant_details(
            configuration,
            tenant_id,
            is_validation=True,
            auth_header=auth_header,
        )

    # ------------------------------------------------------------------
    # Validators
    # ------------------------------------------------------------------

    @staticmethod
    def is_valid_url(url: str) -> bool:
        """Check that the value is an http or https URL with a host.

        Args:
            url (str): Value to check.

        Returns:
            bool: True when the URL is valid.
        """
        try:
            parsed = urlparse(url)
            return parsed.scheme in ("http", "https") and bool(
                parsed.hostname
            )
        except ValueError:
            return False

    @staticmethod
    def is_valid_uuid(value: Any) -> bool:
        """Check that the value is a UUID string (8-4-4-4-12).

        Args:
            value (Any): Value to check.

        Returns:
            bool: True when the value is a UUID.
        """
        return isinstance(value, str) and bool(re.match(UUID_REGEX, value))

    def check_user_id(self, value: str) -> Union[bool, str]:
        """Check the format of a User ID.

        Args:
            value (str): User ID.

        Returns:
            Union[bool, str]: True, or the error message.
        """
        return True if self.is_valid_uuid(value) else INVALID_USER_ID_MESSAGE

    @staticmethod
    def reject_source_field(err_msg: str) -> Callable[[str], Union[bool, str]]:
        """Build a check that rejects a Source field value.

        Args:
            err_msg (str): Error message to return for a Source field.

        Returns:
            Callable: Check that returns True or the error message.
        """

        def _check(value: str) -> Union[bool, str]:
            """Return the error message when the value has a '$'."""
            return err_msg if "$" in value else True

        return _check

    def group_exists(self, configuration: Dict, group_id: str) -> bool:
        """Check that a local group exists in Delinea.

        This runs in the Cloud Exchange API process, while the action
        configuration is saved, so the call is sent once.

        Args:
            configuration (Dict): Plugin configuration.
            group_id (str): Group id (the Uuid of the group).

        Returns:
            bool: True when the group is in the list of local groups.
        """
        groups = self.get_local_groups(configuration, retry=False)
        return any(
            isinstance(group, dict) and group.get("Uuid") == group_id
            for group in groups
        )

    # ------------------------------------------------------------------
    # Records
    # ------------------------------------------------------------------

    @staticmethod
    def lowercase(value: Any) -> Any:
        """Change a string to lower case.

        Args:
            value (Any): Value to change.

        Returns:
            Any: Lower case string, or the same value if it is not a string.
        """
        return value.lower() if isinstance(value, str) else value

    @staticmethod
    def _extract_field_from_event(
        key: str, event: Dict, default: Any = None
    ) -> Any:
        """Get a value from a dict. Dots in the key go into nested dicts.

        Args:
            key (str): Key, for example 'Row.Uuid'.
            event (Dict): Dict to read.
            default (Any): Value to return when the key is missing.

        Returns:
            Any: The value, or the default.
        """
        value = event
        for part in key.split("."):
            if not isinstance(value, dict):
                return default
            value = value.get(part)
            if value is None:
                return default
        return value

    @staticmethod
    def _add_field(fields: Dict, field_name: str, value: Any) -> None:
        """Put a value on the record, with None for an empty value.

        The field is always set. Cloud Exchange leaves a key that is not
        in the record untouched, so leaving an empty value out would
        keep a value that was cleared in Delinea.

        Args:
            fields (Dict): Record to change.
            field_name (str): Name of the field.
            value (Any): Value to add.
        """
        if isinstance(value, (dict, list, str)) and not value:
            value = None
        fields[field_name] = value

    def extract_entity_fields(self, event: Dict, mapping: Dict) -> Dict:
        """Build a record from a Delinea row.

        Args:
            event (Dict): The Row dict of a user.
            mapping (Dict): Field mapping from the constants.

        Returns:
            Dict: Record with the plugin field names.
        """
        record: Dict = {}
        for field_name, field_info in mapping.items():
            value = self._extract_field_from_event(field_info["key"], event)
            if field_info.get("transformation") == TRANSFORMATION_LOWERCASE:
                value = self.lowercase(value)
            self._add_field(record, field_name, value)
        return record

    def build_user_records(
        self, rows: List[Dict], allowed_ids: Optional[set] = None
    ) -> Tuple[List[Dict], int]:
        """Build the Users records from the Delinea rows.

        Args:
            rows (List[Dict]): Rows from the users call.
            allowed_ids (Optional[set]): Lower case user ids to keep. All
                users are kept when it is None.

        Returns:
            Tuple[List[Dict], int]: Records, and the number of rows
                skipped because they have no Uuid.
        """
        records: List[Dict] = []
        skipped = 0
        for row in rows:
            user_id = row.get("Uuid")
            if not isinstance(user_id, str) or not user_id.strip():
                skipped += 1
                continue
            if allowed_ids is not None and (
                user_id.strip().lower() not in allowed_ids
            ):
                continue
            records.append(
                self.extract_entity_fields(row, USERS_FIELD_MAPPING)
            )
        return records, skipped

    def build_group_choices(self, groups: List[Dict]) -> List[Dict]:
        """Build the Group choices from the local groups.

        Args:
            groups (List[Dict]): Local groups from Delinea.

        Returns:
            List[Dict]: Choices sorted by group name. The value holds
                the group id and name as a JSON string.
        """
        valid_groups = [
            group
            for group in groups
            if isinstance(group, dict)
            and isinstance(group.get("Uuid"), str)
            and isinstance(group.get("Name"), str)
            and group.get("Uuid")
            and group.get("Name")
        ]
        valid_groups.sort(key=lambda group: group["Name"].lower())
        return [
            {
                "key": group["Name"],
                "value": json.dumps(
                    {"id": group["Uuid"], "name": group["Name"]}
                ),
            }
            for group in valid_groups
        ]

    # ------------------------------------------------------------------
    # Group actions
    # ------------------------------------------------------------------

    def _clean_user_id(self, value: Any) -> Optional[str]:
        """Return the lower case user id, or None when it is not a UUID.

        Args:
            value (Any): User ID from the action parameters.

        Returns:
            Optional[str]: Lower case user id, or None.
        """
        if not isinstance(value, str):
            return None
        value = value.strip()
        return value.lower() if self.is_valid_uuid(value) else None

    @staticmethod
    def _parse_operation(params: Dict) -> Optional[str]:
        """Read the operation of an action entry.

        Args:
            params (Dict): Action parameters.

        Returns:
            Optional[str]: 'add' or 'remove', or None when the value is
                not one of the two operations.
        """
        value = params.get(PARAM_OPERATION)
        if not isinstance(value, str):
            return None
        value = value.strip()
        return value if value in OPERATION_LABELS else None

    @staticmethod
    def effective_operation(operation: str, revert: bool) -> str:
        """Return the operation to send to Delinea.

        A revert does the opposite of the operation that was chosen in
        the action: undoing an add removes the users, and undoing a
        remove adds them back.

        Args:
            operation (str): Operation chosen in the action.
            revert (bool): True when the batch is being reverted.

        Returns:
            str: 'add' or 'remove'.
        """
        if not revert:
            return operation
        if operation == OPERATION_ADD:
            return OPERATION_REMOVE
        return OPERATION_ADD

    @staticmethod
    def _parse_group(params: Dict, allow_create: bool) -> Optional[Dict]:
        """Read the group of an action entry.

        Args:
            params (Dict): Action parameters.
            allow_create (bool): True when Create New Group is allowed.

        Returns:
            Optional[Dict]: Bucket details, or None when the group
                value is not usable.
        """
        try:
            info = json.loads(params.get(PARAM_GROUP))
        except (TypeError, ValueError):
            return None
        group_id = info.get("id") if isinstance(info, dict) else None
        if not isinstance(group_id, str) or not group_id.strip():
            return None
        if group_id != CREATE_GROUP_ID:
            name = info.get("name")
            return {
                "key": group_id,
                "group_id": group_id,
                "group_name": name if isinstance(name, str) else group_id,
                "is_new": False,
            }
        new_name = params.get(PARAM_NEW_GROUP_NAME)
        if not allow_create or not isinstance(new_name, str):
            return None
        new_name = new_name.strip()
        if not new_name:
            return None
        return {
            "key": f"{CREATE_BUCKET_PREFIX}{new_name}",
            "group_id": None,
            "group_name": new_name,
            "is_new": True,
        }

    def build_buckets(
        self, actions: List[Dict], failures: FailureTracker
    ) -> Dict[str, Dict]:
        """Group the action entries by operation and target group.

        An entry with a bad User ID, a bad operation or a bad group goes
        to the failures.

        Args:
            actions (List[Dict]): Entries with 'id' and 'params'.
            failures (FailureTracker): Collects the failed action ids.

        Returns:
            Dict[str, Dict]: Buckets. The key is the operation and the
                group id, or 'create:<name>' for Create New Group.
        """
        buckets: Dict[str, Dict] = {}
        bad_users: Dict[str, set] = {"ids": set(), "values": set()}
        bad_groups: Dict[str, set] = {"ids": set(), "values": set()}
        bad_ops: Dict[str, set] = {"ids": set(), "values": set()}
        for item in actions:
            action_id = item.get("id")
            params = getattr(item.get("params"), "parameters", None)
            params = params if isinstance(params, dict) else {}
            user_id = self._clean_user_id(params.get(PARAM_USER_ID))
            operation = self._parse_operation(params)
            group = None
            if operation is not None:
                group = self._parse_group(
                    params, operation == OPERATION_ADD
                )
            if user_id is None:
                bad_users["ids"].add(str(action_id))
                bad_users["values"].add(str(params.get(PARAM_USER_ID)))
            if operation is None:
                bad_ops["ids"].add(str(action_id))
                value = params.get(PARAM_OPERATION)
                if value not in (None, ""):
                    bad_ops["values"].add(str(value))
            elif group is None:
                bad_groups["ids"].add(str(action_id))
                value = params.get(PARAM_GROUP)
                if value not in (None, ""):
                    bad_groups["values"].add(str(value))
            if user_id is None or operation is None or group is None:
                category = (
                    "invalid_operation"
                    if operation is None
                    else "invalid_user_or_group"
                )
                failures.add(category, [action_id])
                continue
            key = f"{operation}|{group['key']}"
            bucket = buckets.setdefault(
                key, {**group, "operation": operation, "entries": []}
            )
            bucket["entries"].append({"id": action_id, "user_id": user_id})
        self._log_bad_entries(bad_users, bad_groups, bad_ops)
        return buckets

    def _log_bad_entries(
        self,
        bad_users: Dict[str, set],
        bad_groups: Dict[str, set],
        bad_ops: Dict[str, set],
    ) -> None:
        """Log the entries that were skipped, one log for each cause.

        Args:
            bad_users (Dict[str, set]): Action ids and values of the
                entries with a User ID that is not valid.
            bad_groups (Dict[str, set]): Action ids and values of the
                entries with a group that is not valid.
            bad_ops (Dict[str, set]): Action ids and values of the
                entries with an operation that is not valid.
        """
        if bad_users["ids"]:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Skipped {len(bad_users['ids'])} "
                    "record(s) because the User ID is not valid."
                ),
                details=json.dumps(
                    {
                        "action_ids": sorted(bad_users["ids"]),
                        "user_ids": sorted(bad_users["values"]),
                    }
                ),
                resolution=BAD_USER_ID_RESOLUTION,
            )
        if bad_groups["ids"]:
            message = (
                f"{self.log_prefix}: Skipped {len(bad_groups['ids'])} "
                "record(s) because the group is not valid."
            )
            values = sorted(bad_groups["values"])
            if len(values) == 1:
                message += f" Group value: '{values[0]}'."
            elif values:
                message += f" {len(values)} different group value(s)."
            self.logger.error(
                message=message,
                details=json.dumps(
                    {
                        "action_ids": sorted(bad_groups["ids"]),
                        "group_values": values,
                    }
                ),
                resolution=BAD_GROUP_RESOLUTION,
            )
        if bad_ops["ids"]:
            message = (
                f"{self.log_prefix}: Skipped {len(bad_ops['ids'])} "
                "record(s) because the operation is not valid."
            )
            values = sorted(bad_ops["values"])
            if len(values) == 1:
                message += f" Operation value: '{values[0]}'."
            elif values:
                message += f" {len(values)} different operation value(s)."
            self.logger.error(
                message=message,
                details=json.dumps(
                    {
                        "action_ids": sorted(bad_ops["ids"]),
                        "operation_values": values,
                    }
                ),
                resolution=BAD_OPERATION_RESOLUTION,
            )

    def _fail_bucket(
        self, bucket: Dict, failures: FailureTracker, category: str
    ) -> None:
        """Mark every entry of a bucket as failed.

        Args:
            bucket (Dict): Bucket to fail.
            failures (FailureTracker): Collects the failed action ids.
            category (str): Reason of the failure.
        """
        failures.add(category, [entry["id"] for entry in bucket["entries"]])
        bucket["entries"] = []

    def resolve_new_groups(
        self,
        configuration: Dict,
        buckets: Dict[str, Dict],
        failures: FailureTracker,
        revert: bool = False,
    ) -> None:
        """Find or create the groups of the Create New Group buckets.

        A revert only looks the group up by name. It never creates one,
        because a group that was never created has no members to undo.

        Args:
            configuration (Dict): Plugin configuration.
            buckets (Dict[str, Dict]): Buckets of the batch.
            failures (FailureTracker): Collects the failed action ids.
            revert (bool): True when the batch is being reverted.
        """
        pending = [
            bucket
            for bucket in buckets.values()
            if bucket["is_new"] and bucket["entries"]
        ]
        if not pending:
            return
        user_ids = [
            entry["user_id"]
            for bucket in pending
            for entry in bucket["entries"]
        ]
        try:
            with self._affected_users(user_ids):
                groups = self.get_local_groups(configuration)
        except DelineaPluginException:
            # The failed call is logged once, with the user ids.
            for bucket in pending:
                self._fail_bucket(bucket, failures, "group_create_failed")
            return
        existing = {
            group.get("Name"): group.get("Uuid")
            for group in groups
            if isinstance(group, dict)
        }
        for bucket in pending:
            self._resolve_group(
                configuration, bucket, existing, failures, revert
            )

    def _resolve_group(
        self,
        configuration: Dict,
        bucket: Dict,
        existing: Dict,
        failures: FailureTracker,
        revert: bool = False,
    ) -> None:
        """Use the group when it exists. Create it when it does not.

        Args:
            configuration (Dict): Plugin configuration.
            bucket (Dict): Bucket of a new group.
            existing (Dict): Group names and ids found in Delinea.
            failures (FailureTracker): Collects the failed action ids.
            revert (bool): True when the group must not be created.
        """
        name = bucket["group_name"]
        if existing.get(name):
            bucket["group_id"] = existing[name]
            self.logger.info(
                f"{self.log_prefix}: Group '{name}' already exists. "
                "Using it."
            )
            return
        user_ids = [entry["user_id"] for entry in bucket["entries"]]
        if revert:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: "
                    + REVERT_GROUP_NOT_FOUND_MESSAGE.format(group_name=name)
                ),
                details=f"User IDs: {', '.join(sorted(user_ids))}",
                resolution=(
                    "Check whether the group was renamed or deleted in "
                    "Delinea. If it was never created, nothing needs to "
                    "be undone."
                ),
            )
            self._fail_bucket(bucket, failures, "group_not_found")
            return
        try:
            with self._affected_users(user_ids):
                bucket["group_id"] = self.create_local_group(
                    configuration, name
                )
        except DelineaPluginException:
            # The failed call is logged once, with the user ids.
            self._fail_bucket(bucket, failures, "group_create_failed")
            return
        self.logger.info(f"{self.log_prefix}: Created group '{name}'.")

    def send_bucket(
        self,
        configuration: Dict,
        operation: str,
        bucket: Dict,
        failures: FailureTracker,
    ) -> None:
        """Send the users of one bucket in chunks of 100.

        Several entries with the same user share one result.

        Args:
            configuration (Dict): Plugin configuration.
            operation (str): Operation to send, 'add' or 'remove'.
            bucket (Dict): Bucket to send.
            failures (FailureTracker): Collects the failed action ids.
        """
        user_map: Dict[str, List] = {}
        for entry in bucket["entries"]:
            user_map.setdefault(entry["user_id"], []).append(entry["id"])
        user_ids = list(user_map)
        for batch, start in enumerate(range(0, len(user_ids), BATCH_SIZE), 1):
            chunk = user_ids[start:start + BATCH_SIZE]
            if not self._send_chunk(
                configuration, operation, bucket, chunk, batch
            ):
                for user_id in chunk:
                    failures.add("chunk_failed", user_map[user_id])

    def _send_chunk(
        self,
        configuration: Dict,
        operation: str,
        bucket: Dict,
        chunk: List[str],
        batch: int,
    ) -> bool:
        """Send one chunk of users. A failure does not stop the next chunk.

        A call that fails is logged once, by the request code, with the
        group, the number of users and the batch number.

        Args:
            configuration (Dict): Plugin configuration.
            operation (str): Operation to send, 'add' or 'remove'.
            bucket (Dict): Bucket of the chunk.
            chunk (List[str]): Up to 100 distinct user ids.
            batch (int): Number of the chunk, starting at 1.

        Returns:
            bool: True when Delinea accepted the call.
        """
        words = ACTION_WORDS[operation]
        name = bucket["group_name"]
        users_text = f"{len(chunk)} user(s) {words['to']} group '{name}'"
        try:
            with self._affected_users(chunk):
                self.modify_group_users(
                    configuration,
                    operation,
                    bucket["group_id"],
                    name,
                    chunk,
                    batch,
                )
        except DelineaPluginException:
            return False
        except Exception as err:
            with self._affected_users(chunk):
                details = self._build_details(traceback.format_exc())
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while "
                    f"{words['ing']} {users_text} in batch {batch}. "
                    f"Error: {err}"
                ),
                details=details,
            )
            return False
        self.logger.info(
            message=(
                f"{self.log_prefix}: {words['past']} {users_text} in "
                f"batch {batch}."
            ),
            details=f"User IDs: {', '.join(chunk)}",
        )
        return True

    def run_group_action(
        self,
        configuration: Dict,
        actions: List[Dict],
        revert: bool = False,
    ) -> Tuple[List, Dict[str, int]]:
        """Run the User Group Management action for a batch.

        Each bucket carries the operation chosen in the action. A revert
        sends the opposite operation, so the group the users are added
        to or removed from is the one the forward run used.

        The user ids are not checked against Delinea first. An add is
        all or nothing on the Delinea side, so a chunk that holds an id
        Delinea does not know fails as a whole and the next chunk is
        still sent.

        Args:
            configuration (Dict): Plugin configuration.
            actions (List[Dict]): Entries with 'id' and 'params'.
            revert (bool): True to undo what the action did.

        Returns:
            Tuple[List, Dict[str, int]]: Ids of the failed action log
                entries, without duplicates and in the order they failed,
                and the number of entries for each outcome.
        """
        failures = FailureTracker()
        buckets = self.build_buckets(actions, failures)
        if buckets:
            self.resolve_new_groups(
                configuration, buckets, failures, revert
            )
        for bucket in buckets.values():
            operation = self.effective_operation(
                bucket["operation"], revert
            )
            self.send_bucket(configuration, operation, bucket, failures)
        failed_ids = failures.failed_ids()
        summary = failures.counts()
        summary["succeeded"] = len(actions) - len(failed_ids)
        return failed_ids, summary
