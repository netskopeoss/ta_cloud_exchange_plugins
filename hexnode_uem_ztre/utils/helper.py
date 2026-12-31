"""
BSD 3-Clause License

Copyright (c) 2021, Netskope OSS
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.

CRE Hexnode UEM plugin helper module.
"""

import math
import time
import traceback
from typing import Any, Dict, Generator, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from netskope.common.utils import add_user_agent

from .constants import (
    ACTION_BATCH_SIZE_KEYS,
    ACTION_OPERATIONS,
    API_KEY_RESOLUTION,
    API_VERSION_PATH,
    BASE_URL_RESOLUTION,
    CREATE_NEW_GROUP_LABEL,
    CREATE_NEW_GROUP_VALUE,
    DEFAULT_ACTION_BATCH_SIZE,
    DEFAULT_WAIT_TIME,
    DEVICES_ENDPOINT,
    DEVICES_ENTITY,
    ENTITY_DETAIL_ENDPOINT,
    ENTITY_ID_FIELD,
    ENTITY_LIST_ENDPOINT,
    ENTITY_SINGULAR,
    FETCH_ACCESS_RESOLUTION,
    GROUP_ACTIONS,
    GROUP_KINDS,
    INVALID_API_KEY_MSG,
    INVALID_BASE_URL_MSG,
    LIST_RESOLUTION,
    MAX_ACTION_BATCH_SIZE,
    MAX_API_CALLS,
    MAX_SERVER_ERROR_CODE,
    MAX_THROTTLE_TIME,
    MAX_WAIT_TIME,
    MEMBER_TYPES,
    MIN_ACTION_BATCH_SIZE,
    MIN_SERVER_ERROR_CODE,
    MIN_THROTTLE_TIME,
    MODULE_NAME,
    NETWORK_RESOLUTION,
    OTHER_ERROR_RESOLUTION,
    PAGE_SIZE,
    POLICIES_ENDPOINT,
    POLICY_ACTIONS,
    REPEATED_PAGE_RESOLUTION,
    REQUIRED_FIELDS,
    RETRY_RESOLUTION,
    RETRY_STATUS_CODE,
    SSL_RESOLUTION,
    THROTTLE_TIME_KEY,
    THROTTLE_TIME_LABEL,
    UPDATE_PROGRESS_INTERVAL,
    USER_POLICY_NOTE,
)
from .exceptions import (
    HexnodeUEMAuthenticationException,
    HexnodeUEMPluginException,
)
from .parser import HexnodeUEMParser

VALIDATION_NETWORK_MSG = (
    "Unable to connect to Hexnode UEM. Check the Base URL and network"
    " connectivity."
)
# Request error type -> (runtime message, validation message, resolution).
REQUEST_ERRORS = {
    "timeout": (
        "Request to Hexnode UEM timed out while {logger_msg}.",
        VALIDATION_NETWORK_MSG,
        NETWORK_RESOLUTION,
    ),
    "proxy": (
        "Proxy error occurred while {logger_msg}.",
        VALIDATION_NETWORK_MSG,
        "Verify the proxy settings.",
    ),
    "ssl": (
        "SSL error occurred while {logger_msg}.",
        "SSL error occurred while connecting to Hexnode UEM.",
        SSL_RESOLUTION,
    ),
    "connection": (
        "Unable to connect to Hexnode UEM while {logger_msg}.",
        VALIDATION_NETWORK_MSG,
        NETWORK_RESOLUTION,
    ),
    "http": (
        "HTTP error occurred while {logger_msg}.",
        "HTTP error occurred while connecting to Hexnode UEM.",
        "Verify the Base URL and network connectivity.",
    ),
}


class HexnodeUEMPluginHelper(object):
    """Helper class for the Hexnode UEM plugin."""

    def __init__(
        self,
        logger,
        log_prefix: str,
        plugin_name: str,
        plugin_version: str,
    ):
        """Initialize the helper.

        Args:
            logger: CE logger object.
            log_prefix (str): Prefix for every log message.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
        """
        self.logger = logger
        self.log_prefix = log_prefix
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version

    # ------------------------------------------------------------------
    # Configuration helpers
    # ------------------------------------------------------------------
    @staticmethod
    def is_retry_status(status_code: int) -> bool:
        """Return True when a request with this status code is retried.

        Args:
            status_code (int): HTTP status code.

        Returns:
            bool: True for 429 and for every 5xx status code.
        """
        return status_code == RETRY_STATUS_CODE or (
            MIN_SERVER_ERROR_CODE <= status_code <= MAX_SERVER_ERROR_CODE
        )

    @staticmethod
    def normalize_base_url(raw_url: Any) -> Tuple[Optional[str], str]:
        """Check and normalize the Base URL.

        Args:
            raw_url (Any): Base URL from the configuration.

        Returns:
            Tuple[Optional[str], str]: (normalized URL, error). The error
                is '' when valid, 'scheme' when the URL is not an HTTP or
                HTTPS URL with a host, and 'path' when it has a path or
                query. HTTP is allowed for on-premises Hexnode servers.
        """
        if not isinstance(raw_url, str):
            return None, "scheme"
        try:
            parsed = urlparse(raw_url.strip())
            hostname = parsed.hostname
        except ValueError:
            return None, "scheme"
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not hostname:
            return None, "scheme"
        path = parsed.path.rstrip("/")
        if path.lower().endswith(API_VERSION_PATH):
            path = path[: -len(API_VERSION_PATH)].rstrip("/")
        if (
            path
            or parsed.query
            or parsed.fragment
            or parsed.params
            or "@" in parsed.netloc
        ):
            return None, "path"
        return f"{scheme}://{parsed.netloc}", ""

    def get_config_params(self, configuration: Optional[Dict]) -> Tuple:
        """Read the Base URL and API key from a configuration.

        Args:
            configuration (Optional[Dict]): Plugin configuration.

        Returns:
            Tuple: (normalized Base URL, API key). The API key is not
                stripped.
        """
        configuration = configuration or {}
        raw_url = configuration.get("base_url") or ""
        base_url, _ = self.normalize_base_url(raw_url)
        if not base_url and isinstance(raw_url, str):
            base_url = raw_url.strip().rstrip("/")
        return base_url, configuration.get("api_key")

    def build_context(
        self, configuration: Optional[Dict], verify: Any, proxy: Any
    ) -> Dict:
        """Build the request context used by the API calls.

        Args:
            configuration (Optional[Dict]): Plugin configuration.
            verify (Any): SSL validation flag.
            proxy (Any): Proxy settings.

        Returns:
            Dict: Base URL, headers, SSL flag and proxy.
        """
        base_url, api_key = self.get_config_params(configuration)
        return {
            "base_url": base_url,
            "headers": {
                "Authorization": api_key,
                "Accept": "application/json",
            },
            "verify": verify,
            "proxy": proxy,
        }

    @staticmethod
    def build_url(base_url: str, endpoint: str) -> str:
        """Build a full API URL.

        Args:
            base_url (str): Normalized Base URL.
            endpoint (str): Endpoint path such as '/devices/'.

        Returns:
            str: Full URL.
        """
        return f"{base_url}{API_VERSION_PATH}{endpoint}"

    @staticmethod
    def get_fetch_details(configuration: Optional[Dict]) -> List[str]:
        """Read the 'Fetch Additional Details' values.

        Args:
            configuration (Optional[Dict]): Plugin configuration.

        Returns:
            List[str]: Selected option values.
        """
        value = (configuration or {}).get("fetch_additional_details")
        if isinstance(value, str):
            return [value.strip()] if value.strip() else []
        if isinstance(value, list):
            return [item.strip() for item in value if isinstance(item, str)]
        return []

    @staticmethod
    def is_valid_batch_size(value: Any) -> bool:
        """Check that a batch size is a whole number from 1 to 1000.

        Args:
            value (Any): Batch size value.

        Returns:
            bool: True when valid.
        """
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        if isinstance(value, float) and not value.is_integer():
            return False
        return MIN_ACTION_BATCH_SIZE <= value <= MAX_ACTION_BATCH_SIZE

    @staticmethod
    def parse_throttle_time(value: Any) -> Tuple[bool, float]:
        """Read the 'API Sleep Time' value.

        The field is a text field, so the value is a string. An empty
        value (None, an empty string or only spaces) is valid and means no
        wait; it is handled before the number conversion, because
        float(None) fails. A number is also accepted, for a value saved
        through the API.

        Args:
            value (Any): API Sleep Time value.

        Returns:
            Tuple[bool, float]: (is valid, seconds to wait). The seconds
                are 0 when the value is empty or not valid.
        """
        if value is None:
            return True, 0.0
        if isinstance(value, str):
            value = value.strip()
            if not value:
                return True, 0.0
        if isinstance(value, bool) or not isinstance(
            value, (str, int, float)
        ):
            return False, 0.0
        try:
            seconds = float(value)
        except (TypeError, ValueError, OverflowError):
            return False, 0.0
        if not math.isfinite(seconds) or not (
            MIN_THROTTLE_TIME <= seconds <= MAX_THROTTLE_TIME
        ):
            return False, 0.0
        return True, seconds

    def is_valid_throttle_time(self, value: Any) -> bool:
        """Check that a throttle time is empty or a number from 0 to 10.

        Args:
            value (Any): API Sleep Time value.

        Returns:
            bool: True when valid.
        """
        return self.parse_throttle_time(value)[0]

    def get_throttle_time(self, configuration: Optional[Dict]) -> float:
        """Return the wait time after each detail call.

        Args:
            configuration (Optional[Dict]): Plugin configuration.

        Returns:
            float: Seconds to wait. 0 when the field is empty or not
                valid.
        """
        value = (configuration or {}).get(THROTTLE_TIME_KEY)
        return self.parse_throttle_time(value)[1]

    def get_batch_size(
        self, configuration: Optional[Dict], action_value: str
    ) -> int:
        """Return the batch size for an action.

        Args:
            configuration (Optional[Dict]): Plugin configuration.
            action_value (str): Action value.

        Returns:
            int: Configured batch size, or the default of 100.
        """
        configuration = configuration or {}
        choice = configuration.get("configure_action_batch_sizes")
        if not isinstance(choice, str) or choice.strip() != "Yes":
            return DEFAULT_ACTION_BATCH_SIZE
        value = configuration.get(ACTION_BATCH_SIZE_KEYS.get(action_value))
        if self.is_valid_batch_size(value):
            return int(value)
        return DEFAULT_ACTION_BATCH_SIZE

    @staticmethod
    def _read(item: Any, key: str) -> Any:
        """Read a key from a dict or an attribute from an object.

        Args:
            item (Any): Dict or object.
            key (str): Key or attribute name.

        Returns:
            Any: The value or None.
        """
        if isinstance(item, dict):
            return item.get(key)
        return getattr(item, key, None)

    def get_mapped_entity_names(self, mapped_entities: Any) -> set:
        """Return the entity names in the CE entity mapping.

        Args:
            mapped_entities (Any): Value of self.mappedEntities.

        Returns:
            set: Mapped entity names.
        """
        if not isinstance(mapped_entities, (list, tuple)):
            return set()
        names = set()
        for entry in mapped_entities:
            name = self._read(entry, "entity")
            if isinstance(name, str):
                names.add(name.strip())
        return names

    def find_unmapped_required_field(
        self, mapped_entities: Any
    ) -> Optional[Tuple[str, str]]:
        """Find a required plugin field that is not mapped.

        Args:
            mapped_entities (Any): Value of self.mappedEntities.

        Returns:
            Optional[Tuple[str, str]]: (entity, field) or None.
        """
        if not isinstance(mapped_entities, (list, tuple)):
            return None
        for entry in mapped_entities:
            entity = self._read(entry, "entity")
            fields = self._read(entry, "fields")
            if entity not in REQUIRED_FIELDS or not isinstance(fields, list):
                continue
            sources = [self._read(field, "source") for field in fields]
            if not any(isinstance(source, str) for source in sources):
                continue
            for required in REQUIRED_FIELDS[entity]:
                if required not in sources:
                    return entity, required
        return None

    # ------------------------------------------------------------------
    # API helpers
    # ------------------------------------------------------------------
    def _add_user_agent(self, headers: Optional[Dict] = None) -> Dict:
        """Add the plugin User-Agent to the headers.

        Args:
            headers (Optional[Dict]): Request headers.

        Returns:
            Dict: Headers with the User-Agent.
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

    @staticmethod
    def _get_wait_time(response: requests.Response) -> int:
        """Get the wait time before a retry.

        Uses the Retry-After header, else 60 seconds. The result is at
        least 1 and at most 300 seconds.

        Args:
            response (requests.Response): Throttled response.

        Returns:
            int: Seconds to wait.
        """
        wait = None
        try:
            wait = float(response.headers.get("Retry-After"))
        except (TypeError, ValueError):
            wait = None
        if wait is None or not math.isfinite(wait) or wait < 0:
            wait = DEFAULT_WAIT_TIME
        return int(min(max(math.ceil(wait), 1), MAX_WAIT_TIME))

    def _raise_request_error(
        self,
        error_type: str,
        error: Exception,
        logger_msg: str,
        is_validation: bool,
    ):
        """Log a request error and raise the plugin exception.

        Args:
            error_type (str): Key of REQUEST_ERRORS.
            error (Exception): Original exception.
            logger_msg (str): Operation text.
            is_validation (bool): Whether this is a validation call.

        Raises:
            HexnodeUEMPluginException: Always.
        """
        runtime_msg, validation_msg, resolution = REQUEST_ERRORS[error_type]
        err_msg = (
            validation_msg
            if is_validation
            else runtime_msg.format(logger_msg=logger_msg)
        )
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=f"Error: {error}",
            resolution=resolution,
        )
        raise HexnodeUEMPluginException(err_msg)

    def _send_with_retry(
        self, logger_msg: str, request_kwargs: Dict, is_validation: bool
    ) -> requests.Response:
        """Send a request and retry on 429 and on any 5xx status code.

        Args:
            logger_msg (str): Operation text.
            request_kwargs (Dict): Arguments for requests.request.
            is_validation (bool): No retry when True.

        Returns:
            requests.Response: The final response.
        """
        for attempt in range(1, MAX_API_CALLS + 1):
            response = requests.request(**request_kwargs)
            status_code = response.status_code
            self.logger.debug(
                f"{self.log_prefix}: Received API Response for"
                f" {logger_msg}. Status Code={status_code}."
            )
            if is_validation or not self.is_retry_status(status_code):
                return response
            if attempt == MAX_API_CALLS:
                err_msg = (
                    f"Received exit code {status_code} while {logger_msg}."
                    " No retries left."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    details=f"API response: {response.text}",
                    resolution=RETRY_RESOLUTION,
                )
                raise HexnodeUEMPluginException(err_msg)
            wait_time = self._get_wait_time(response)
            self.logger.info(
                f"{self.log_prefix}: Received exit code {status_code}"
                f" while {logger_msg}. Retrying after {wait_time}"
                f" second(s). {MAX_API_CALLS - attempt} retry(s) left."
            )
            time.sleep(wait_time)
        return response

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        method: str = "GET",
        params: Optional[Dict] = None,
        json_body: Any = None,
        headers: Optional[Dict] = None,
        verify: Any = True,
        proxy: Any = None,
        is_handle_error_required: bool = True,
        is_validation: bool = False,
    ) -> Any:
        """Call the Hexnode UEM API.

        Args:
            logger_msg (str): Operation text for logs.
            url (str): Full URL.
            method (str): HTTP method.
            params (Optional[Dict]): Query parameters.
            json_body (Any): JSON body.
            headers (Optional[Dict]): Request headers.
            verify (Any): SSL validation flag.
            proxy (Any): Proxy settings.
            is_handle_error_required (bool): Return parsed JSON when True,
                else the raw response.
            is_validation (bool): Validation call. No retries.

        Returns:
            Any: Parsed JSON or requests.Response.
        """
        headers = self._add_user_agent(dict(headers or {}))
        debug_msg = (
            f"{self.log_prefix}: API Request for {logger_msg}."
            f" Endpoint: {method} {url}"
        )
        if params:
            debug_msg += f", params: {params}"
        self.logger.debug(debug_msg)
        request_kwargs = {
            "method": method,
            "url": url,
            "params": params,
            "json": json_body,
            "headers": headers,
            "verify": verify,
            "proxies": proxy,
            "allow_redirects": False,
        }
        try:
            response = self._send_with_retry(
                logger_msg, request_kwargs, is_validation
            )
        except HexnodeUEMPluginException:
            raise
        except requests.exceptions.Timeout as error:
            self._raise_request_error(
                "timeout", error, logger_msg, is_validation
            )
        except requests.exceptions.ProxyError as error:
            self._raise_request_error(
                "proxy", error, logger_msg, is_validation
            )
        except requests.exceptions.SSLError as error:
            self._raise_request_error("ssl", error, logger_msg, is_validation)
        except requests.exceptions.ConnectionError as error:
            self._raise_request_error(
                "connection", error, logger_msg, is_validation
            )
        except requests.HTTPError as error:
            self._raise_request_error(
                "http", error, logger_msg, is_validation
            )
        except Exception as exp:
            err_msg = f"Unexpected error occurred while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
            )
            raise HexnodeUEMPluginException(err_msg)
        if is_handle_error_required:
            return self.handle_error(response, logger_msg)
        return response

    def parse_response(
        self, response: requests.Response, logger_msg: str
    ) -> Any:
        """Return the JSON body of a response.

        Args:
            response (requests.Response): Response object.
            logger_msg (str): Operation text.

        Returns:
            Any: JSON body (dict or list).
        """
        try:
            return response.json()
        except ValueError:
            err_msg = (
                "Base URL appears to be incorrect. Received a non-JSON"
                f" response while {logger_msg}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                details=f"API response: {response.text}",
                resolution=BASE_URL_RESOLUTION,
            )
            raise HexnodeUEMPluginException(err_msg)

    def handle_error(self, response: requests.Response, logger_msg: str):
        """Check the status code and return the JSON body.

        Args:
            response (requests.Response): Response object.
            logger_msg (str): Operation text.

        Returns:
            Any: JSON body for 2xx, {} for 204.

        Raises:
            HexnodeUEMAuthenticationException: For HTTP 401.
            HexnodeUEMPluginException: For any other status code.
        """
        status_code = response.status_code
        if status_code == 204:
            return {}
        if 200 <= status_code < 300:
            return self.parse_response(response, logger_msg)
        exit_msg = f"Received exit code {status_code} while {logger_msg}."
        if status_code == 401:
            err_msg = f"{INVALID_API_KEY_MSG} {exit_msg}"
            resolution = FETCH_ACCESS_RESOLUTION
        elif status_code == 403:
            err_msg = f"Access denied. {exit_msg}"
            resolution = FETCH_ACCESS_RESOLUTION
        elif status_code == 404 or 300 <= status_code < 400:
            err_msg = f"Base URL appears to be incorrect. {exit_msg}"
            resolution = BASE_URL_RESOLUTION
        elif self.is_retry_status(status_code):
            err_msg = exit_msg
            resolution = RETRY_RESOLUTION
        else:
            err_msg = exit_msg
            resolution = OTHER_ERROR_RESOLUTION
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=f"API response: {response.text}",
            resolution=resolution,
        )
        if status_code == 401:
            raise HexnodeUEMAuthenticationException(err_msg)
        raise HexnodeUEMPluginException(err_msg)

    # ------------------------------------------------------------------
    # Paging and pull
    # ------------------------------------------------------------------
    def _check_page_body(self, body: Any, logger_msg: str) -> List:
        """Return the 'results' list of a page, or raise.

        Args:
            body (Any): Parsed page body.
            logger_msg (str): Operation text.

        Returns:
            List: The 'results' list.
        """
        results = body.get("results") if isinstance(body, dict) else None
        if isinstance(results, list):
            return results
        err_msg = (
            f"Unexpected response received from Hexnode UEM while"
            f" {logger_msg}."
        )
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=f"API response: {body}",
            resolution="Verify the Base URL points to a Hexnode UEM API.",
        )
        raise HexnodeUEMPluginException(err_msg)

    @staticmethod
    def _get_page_ids(results: List) -> List[str]:
        """Return the IDs found on a page as strings.

        Args:
            results (List): The 'results' list of a page.

        Returns:
            List[str]: IDs of the items that have one.
        """
        page_ids = []
        for item in results:
            item_id = HexnodeUEMParser.to_id(
                item.get("id") if isinstance(item, dict) else None
            )
            if item_id is not None:
                page_ids.append(item_id)
        return page_ids

    def _log_page_stop(self, label: str, reason: str, resolution: str):
        """Log a paging run that was stopped by a guard.

        Args:
            label (str): What is fetched, for example 'Devices records'.
            reason (str): Why paging stopped.
            resolution (str): What the user can do.
        """
        self.logger.error(
            message=(
                f"{self.log_prefix}: Stopped fetching {label} {reason}."
                " Some records may be missing."
            ),
            resolution=resolution,
        )

    @staticmethod
    def _get_count(body: Dict) -> Optional[int]:
        """Return the total record count of a page body.

        Args:
            body (Dict): Page body with the 'count' key.

        Returns:
            Optional[int]: 'count' when it is an int (not bool), else None.
        """
        count = body.get("count")
        if isinstance(count, bool) or not isinstance(count, int):
            return None
        return count

    def _get_page(
        self,
        label: str,
        url: str,
        page: int,
        context: Dict,
        no_retry: bool,
    ) -> Optional[Dict]:
        """Fetch one page of a Hexnode list API.

        Args:
            label (str): What is fetched.
            url (str): List URL.
            page (int): Page number.
            context (Dict): Request context.
            no_retry (bool): Do not retry on 429 or 5xx when True.

        Returns:
            Optional[Dict]: Page body, or None when a page after the
                first returns 404.
        """
        logger_msg = f"fetching {label} for page {page}"
        response = self.api_helper(
            logger_msg,
            url,
            params={"page": page, "per_page": PAGE_SIZE},
            headers=context["headers"],
            verify=context["verify"],
            proxy=context["proxy"],
            is_handle_error_required=False,
            is_validation=no_retry,
        )
        if response.status_code == 404 and page > 1:
            self.logger.info(
                f"{self.log_prefix}: Received exit code 404 for page"
                f" {page} while fetching {label}. No more pages to"
                " fetch."
            )
            return None
        body = self.handle_error(response, logger_msg)
        self._check_page_body(body, logger_msg)
        return body

    def paginate(
        self,
        label: str,
        endpoint: str,
        context: Dict,
        no_retry: bool = False,
    ) -> Generator[Tuple[int, List], None, None]:
        """Yield the pages of a Hexnode list API.

        Normal stops: 'next' is empty, 'results' is empty, a page after
        the first returns 404, or the number of results received
        (repeats and items without ID included) reaches 'count'.

        When 'count' is an int, records may shift between pages (Hexnode
        sorts by name), so a page with only seen IDs does not stop the
        loop. Callers remove duplicates. Only when 'count' is missing,
        a page that adds no new ID or has no IDs at all stops the loop.
        Guard stops are logged as errors.

        Args:
            label (str): What is fetched, for example 'Devices records'.
            endpoint (str): List endpoint path.
            context (Dict): Request context.
            no_retry (bool): Do not retry on 429 or 5xx when True.

        Yields:
            Tuple[int, List]: Page number and its 'results' list.
        """
        url = self.build_url(context["base_url"], endpoint)
        page, seen_ids, received = 1, set(), 0
        while True:
            body = self._get_page(label, url, page, context, no_retry)
            if body is None or not body["results"]:
                return
            results, count = body["results"], self._get_count(body)
            page_ids = self._get_page_ids(results)
            if (
                count is None
                and page_ids
                and seen_ids.issuperset(page_ids)
            ):
                self._log_page_stop(
                    label,
                    f"at page {page} because the page repeated",
                    REPEATED_PAGE_RESOLUTION,
                )
                return
            seen_ids.update(page_ids)
            received += len(results)
            yield page, results
            if not body.get("next") or (
                count is not None and received >= count
            ):
                return
            if count is None and not page_ids:
                self._log_page_stop(
                    label,
                    f"at page {page} because the page had no record IDs",
                    REPEATED_PAGE_RESOLUTION,
                )
                return
            page += 1

    def list_all(
        self,
        label: str,
        endpoint: str,
        context: Dict,
        no_retry: bool = False,
    ) -> List:
        """Return every item of a Hexnode list API.

        Args:
            label (str): What is fetched, for example 'device groups'.
            endpoint (str): List endpoint path.
            context (Dict): Request context.
            no_retry (bool): Do not retry on 429 or 5xx when True.

        Returns:
            List: All items that are dicts, without repeated IDs.
        """
        items, seen_ids = [], set()
        for _, results in self.paginate(label, endpoint, context, no_retry):
            for item in results:
                if not isinstance(item, dict):
                    continue
                item_id = HexnodeUEMParser.to_id(item.get("id"))
                if item_id is not None:
                    if item_id in seen_ids:
                        continue
                    seen_ids.add(item_id)
                items.append(item)
        return items

    def fetch_entity_records(
        self, entity: str, context: Dict
    ) -> Tuple[List[Dict], int]:
        """Fetch the list-level records of an entity.

        Args:
            entity (str): 'Devices' or 'Users'.
            context (Dict): Request context.

        Returns:
            Tuple[List[Dict], int]: Records and the number of skipped
                items without an ID.
        """
        records, seen_ids, skipped = [], set(), 0
        id_field = ENTITY_ID_FIELD[entity]
        for page, results in self.paginate(
            f"{entity} records", ENTITY_LIST_ENDPOINT[entity], context
        ):
            page_count, page_skipped = 0, 0
            for item in results:
                record = HexnodeUEMParser.parse_list_item(entity, item)
                if record is None:
                    page_skipped += 1
                    continue
                if record[id_field] in seen_ids:
                    continue
                seen_ids.add(record[id_field])
                records.append(record)
                page_count += 1
            skipped += page_skipped
            skipped_text = (
                f", skipped {page_skipped} record(s) without an ID,"
                if page_skipped
                else ""
            )
            self.logger.info(
                f"{self.log_prefix}: Successfully fetched {page_count}"
                f" {entity} record(s){skipped_text} for page {page}."
                f" Total {entity} fetched: {len(records)}."
            )
        return records, skipped

    # ------------------------------------------------------------------
    # Update records
    # ------------------------------------------------------------------
    def _get_device_list_values(self, context: Dict) -> Dict[str, Dict]:
        """Read 'wifi_mac' and 'imei' of every device from the list API.

        Args:
            context (Dict): Request context.

        Returns:
            Dict[str, Dict]: Device ID -> list-level MAC and IMEI. Empty
                when the list call fails.
        """
        values = {}
        try:
            for _, results in self.paginate(
                "the device list for MAC Address and IMEI",
                DEVICES_ENDPOINT,
                context,
            ):
                for item in results:
                    device_id = HexnodeUEMParser.to_id(
                        item.get("id") if isinstance(item, dict) else None
                    )
                    if device_id and device_id not in values:
                        values[device_id] = {
                            "wifi_mac": item.get("wifi_mac"),
                            "imei": item.get("imei"),
                        }
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unable to fetch the device list."
                    " MAC Address and IMEI will use only the device"
                    " details."
                ),
                details=f"Error: {exp}",
                resolution=LIST_RESOLUTION,
            )
            return {}
        return values

    def _fetch_detail(
        self, entity: str, record_id: int, context: Dict
    ) -> Tuple[str, Optional[Dict]]:
        """Fetch the details of one device or user.

        Args:
            entity (str): 'Devices' or 'Users'.
            record_id (int): Hexnode ID.
            context (Dict): Request context.

        Returns:
            Tuple[str, Optional[Dict]]: Status ('updated', 'not_found',
                'failed' or 'unauthorized') and the detail body.
        """
        logger_msg = (
            f"fetching details for {ENTITY_SINGULAR[entity]} ID"
            f" '{record_id}'"
        )
        url = self.build_url(
            context["base_url"],
            ENTITY_DETAIL_ENDPOINT[entity].format(id=record_id),
        )
        try:
            response = self.api_helper(
                logger_msg,
                url,
                headers=context["headers"],
                verify=context["verify"],
                proxy=context["proxy"],
                is_handle_error_required=False,
            )
        except HexnodeUEMPluginException:
            return "failed", None
        status_code = response.status_code
        if status_code == 404:
            return "not_found", None
        if status_code == 401:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {INVALID_API_KEY_MSG} Stopped"
                    f" fetching additional details for {entity}."
                ),
                details=f"API response: {response.text}",
                resolution=API_KEY_RESOLUTION,
            )
            return "unauthorized", None
        if not 200 <= status_code < 300:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Received exit code {status_code}"
                    f" while {logger_msg}."
                ),
                details=f"API response: {response.text}",
                resolution=(
                    FETCH_ACCESS_RESOLUTION
                    if status_code == 403
                    else RETRY_RESOLUTION
                ),
            )
            return "failed", None
        try:
            body = self.parse_response(response, logger_msg)
        except HexnodeUEMPluginException:
            return "failed", None
        if not isinstance(body, dict):
            return "failed", None
        return "updated", body

    @staticmethod
    def _get_enrich_id(
        entity: str, record: Dict
    ) -> Tuple[str, Optional[int]]:
        """Return the Hexnode ID to enrich, or the status to count.

        A record without the Device ID or User ID field (for example a
        record of another plugin) is skipped. A record with an ID that
        is not a positive number is counted as failed.

        Args:
            entity (str): 'Devices' or 'Users'.
            record (Dict): Record received from CE.

        Returns:
            Tuple[str, Optional[int]]: ('', ID) when the record must be
                enriched, else ('skipped' or 'failed', None).
        """
        raw_id = record.get(ENTITY_ID_FIELD[entity])
        if HexnodeUEMParser.to_id(raw_id) is None:
            return "skipped", None
        record_id = HexnodeUEMParser.to_positive_id(raw_id)
        if record_id is None:
            return "failed", None
        return "", record_id

    def _enrich_record(
        self,
        entity: str,
        record_id: int,
        output: Dict,
        context: Dict,
        list_values: Dict,
    ) -> str:
        """Add the detail-level fields to one output record.

        Args:
            entity (str): 'Devices' or 'Users'.
            record_id (int): Hexnode ID.
            output (Dict): Output record to update.
            context (Dict): Request context.
            list_values (Dict): Device list MAC and IMEI values.

        Returns:
            str: Status of the record.
        """
        status, detail = self._fetch_detail(entity, record_id, context)
        if status == "updated":
            output.update(
                HexnodeUEMParser.parse_details(
                    entity, detail, list_values.get(str(record_id))
                )
            )
        return status

    def _plan_records(
        self, entity: str, records: List
    ) -> List[Tuple[Any, str, Optional[int]]]:
        """Prepare the output record, status and ID of every record.

        Args:
            entity (str): 'Devices' or 'Users'.
            records (List): Records received from CE.

        Returns:
            List[Tuple[Any, str, Optional[int]]]: Output record, status
                and the ID to enrich (None when not enriched).
        """
        plan = []
        for record in records:
            if not isinstance(record, dict):
                plan.append((record, "failed", None))
                continue
            status, record_id = self._get_enrich_id(entity, record)
            plan.append(
                (
                    HexnodeUEMParser.keep_required(entity, record),
                    status,
                    record_id,
                )
            )
        return plan

    def enrich_records(
        self,
        entity: str,
        records: List[Dict],
        context: Dict,
        throttle_time: float = 0.0,
    ) -> Tuple[List[Dict], Dict[str, int]]:
        """Fetch the details of every record.

        Only the records whose detail call worked are returned, each
        with '_id', the required fields and every detail-level field.
        Records without the Device ID or User ID field are skipped.
        Records that are skipped, not found or failed are left out, so
        CE does not mark them as updated. The device list is read only
        when at least one record will be enriched. When throttle_time is
        above 0, the plugin waits that many seconds after each detail
        call except the last one.

        Args:
            entity (str): 'Devices' or 'Users'.
            records (List[Dict]): Records received from CE.
            context (Dict): Request context.
            throttle_time (float): Seconds to wait after each detail
                call.

        Returns:
            Tuple[List[Dict], Dict[str, int]]: Updated records and counts.
        """
        plan = self._plan_records(entity, records)
        list_values = {}
        if entity == DEVICES_ENTITY and any(
            record_id is not None for _, _, record_id in plan
        ):
            list_values = self._get_device_list_values(context)
        counts = {"updated": 0, "not_found": 0, "failed": 0, "skipped": 0}
        output, stopped, total = [], False, len(plan)
        remaining = sum(1 for _, _, record_id in plan if record_id is not None)
        if throttle_time > 0 and remaining > 1:
            self.logger.info(
                f"{self.log_prefix}: Waiting {throttle_time:g} second(s)"
                f" after each {ENTITY_SINGULAR[entity]} detail call, as set"
                f" in '{THROTTLE_TIME_LABEL}'."
            )
        for index, (out, status, record_id) in enumerate(plan, start=1):
            if record_id is not None:
                status = "failed"
                if not stopped:
                    status = self._enrich_record(
                        entity, record_id, out, context, list_values
                    )
                    remaining -= 1
                    if throttle_time > 0 and remaining > 0 and (
                        status != "unauthorized"
                    ):
                        time.sleep(throttle_time)
                if status == "unauthorized":
                    stopped, status = True, "failed"
            counts[status] += 1
            if status == "updated":
                output.append(out)
            if index % UPDATE_PROGRESS_INTERVAL == 0:
                self.logger.info(
                    f"{self.log_prefix}: Updated {index} of {total}"
                    f" {entity} record(s)."
                )
        return output, counts

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    @staticmethod
    def _classify_validation_response(
        entity: str, response: requests.Response
    ) -> Optional[Tuple[str, str]]:
        """Turn a connectivity response into an error, if any.

        Args:
            entity (str): 'Users' or 'Devices'.
            response (requests.Response): Response of the list call.

        Returns:
            Optional[Tuple[str, str]]: (message, resolution) or None.
        """
        status_code = response.status_code
        exit_msg = (
            f"Received exit code {status_code} while validating"
            f" connectivity with Hexnode UEM {entity} API."
        )
        if status_code == 401:
            return INVALID_API_KEY_MSG, API_KEY_RESOLUTION
        if status_code == 403:
            return (
                "Access denied. The API key does not have permission to"
                f" read {entity.lower()}.",
                "Verify that API access is enabled and the key is active.",
            )
        if status_code == 404 or 300 <= status_code < 400:
            return INVALID_BASE_URL_MSG, BASE_URL_RESOLUTION
        if HexnodeUEMPluginHelper.is_retry_status(status_code):
            return exit_msg, RETRY_RESOLUTION
        if not 200 <= status_code < 300:
            return exit_msg, "Verify the Base URL and API Key."
        content_type = str(response.headers.get("Content-Type") or "")
        if "application/json" not in content_type.lower():
            return INVALID_BASE_URL_MSG, BASE_URL_RESOLUTION
        try:
            body = response.json()
        except ValueError:
            return INVALID_BASE_URL_MSG, BASE_URL_RESOLUTION
        if (
            not isinstance(body, dict)
            or "count" not in body
            or not isinstance(body.get("results"), list)
        ):
            return (
                "Unexpected response received from Hexnode UEM.",
                "Verify the Base URL points to a Hexnode UEM API.",
            )
        return None

    def check_connectivity(self, entity: str, context: Dict):
        """Check that the list API of an entity can be read.

        Args:
            entity (str): 'Users' or 'Devices'.
            context (Dict): Request context.

        Raises:
            HexnodeUEMPluginException: When the check fails.
        """
        response = self.api_helper(
            f"validating connectivity with the Hexnode UEM {entity} API",
            self.build_url(context["base_url"], ENTITY_LIST_ENDPOINT[entity]),
            params={"per_page": 1},
            headers=context["headers"],
            verify=context["verify"],
            proxy=context["proxy"],
            is_handle_error_required=False,
            is_validation=True,
        )
        error = self._classify_validation_response(entity, response)
        if error:
            err_msg, resolution = error
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Validation error occurred."
                    f" {err_msg}"
                ),
                details=f"API response: {response.text}",
                resolution=resolution,
            )
            raise HexnodeUEMPluginException(err_msg)

    # ------------------------------------------------------------------
    # Groups and policies
    # ------------------------------------------------------------------
    @staticmethod
    def resolve_group_name(
        groups: List[Dict], name: str
    ) -> Tuple[str, Optional[Dict]]:
        """Find a group by name.

        An exact match wins. Else a single match that ignores case is
        used. Several matches that ignore case are ambiguous.

        Args:
            groups (List[Dict]): Group list items.
            name (str): Group name.

        Returns:
            Tuple[str, Optional[Dict]]: ('found', group), ('ambiguous',
                None) or ('not_found', None).
        """
        name = name.strip()
        named = [
            group
            for group in groups
            if isinstance(group.get("groupname"), str)
        ]
        for group in named:
            if group["groupname"].strip() == name:
                return "found", group
        matches = [
            group
            for group in named
            if group["groupname"].strip().lower() == name.lower()
        ]
        if len(matches) == 1:
            return "found", matches[0]
        if matches:
            return "ambiguous", None
        return "not_found", None

    @staticmethod
    def resolve_policy(policies: List[Dict], name: str) -> Optional[Dict]:
        """Find a non-archived policy by name, ignoring case.

        Args:
            policies (List[Dict]): Policy list items.
            name (str): Policy name.

        Returns:
            Optional[Dict]: First matching policy or None.
        """
        name = name.strip().lower()
        for policy in policies:
            policy_name = policy.get("name")
            if (
                isinstance(policy_name, str)
                and policy.get("archived") is not True
                and policy_name.strip().lower() == name
            ):
                return policy
        return None

    def is_dynamic_device_group(self, name: str, context: Dict) -> bool:
        """Check whether a device group name is a dynamic group.

        Args:
            name (str): Device group name.
            context (Dict): Request context.

        Returns:
            bool: True when the group exists and is dynamic.
        """
        groups = self.list_all(
            "device groups",
            GROUP_KINDS["device_group"]["list_endpoint"],
            context,
            no_retry=True,
        )
        status, group = self.resolve_group_name(groups, name)
        return status == "found" and group.get("grouptype") == "dynamic"

    def policy_exists(self, name: str, context: Dict) -> bool:
        """Check that a non-archived policy with this name exists.

        Args:
            name (str): Policy name.
            context (Dict): Request context.

        Returns:
            bool: True when found.
        """
        policies = self.list_all(
            "policies", POLICIES_ENDPOINT, context, no_retry=True
        )
        return self.resolve_policy(policies, name) is not None

    # ------------------------------------------------------------------
    # Action parameters
    # ------------------------------------------------------------------
    def _get_choice_names(
        self, kind: str, context: Dict
    ) -> Optional[List[str]]:
        """Return sorted names for an action choice list.

        Device groups are limited to custom groups and policies to
        non-archived ones.

        Args:
            kind (str): 'device_group', 'user_group' or 'policy'.
            context (Dict): Request context.

        Returns:
            Optional[List[str]]: Names, or None when the list call fails.
        """
        if kind == "policy":
            label, endpoint, key = "policies", POLICIES_ENDPOINT, "name"
        else:
            label = f"{GROUP_KINDS[kind]['label']}s"
            endpoint, key = GROUP_KINDS[kind]["list_endpoint"], "groupname"
        try:
            items = self.list_all(label, endpoint, context, no_retry=True)
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unable to fetch {label} from"
                    " Hexnode UEM. The name can be typed instead."
                ),
                details=f"Error: {exp}",
                resolution=LIST_RESOLUTION,
            )
            return None
        if kind == "device_group":
            items = [i for i in items if i.get("grouptype") == "custom"]
        if kind == "policy":
            items = [i for i in items if i.get("archived") is not True]
        names = HexnodeUEMParser.merge_values(i.get(key) for i in items)
        return sorted(names or [], key=str.lower)

    @staticmethod
    def _text_param(
        key: str, label: str, description: str, mandatory: bool = True
    ) -> Dict:
        """Build a text action parameter.

        Args:
            key (str): Parameter key.
            label (str): Parameter label.
            description (str): Help text.
            mandatory (bool): Whether the parameter is mandatory.

        Returns:
            Dict: Parameter definition.
        """
        return {
            "label": label,
            "key": key,
            "type": "text",
            "default": "",
            "mandatory": mandatory,
            "description": description,
        }

    @staticmethod
    def _choice_param(
        key: str,
        label: str,
        choices: List[Dict],
        description: str,
        default: str = "",
    ) -> Dict:
        """Build a choice action parameter.

        Args:
            key (str): Parameter key.
            label (str): Parameter label.
            choices (List[Dict]): Choices with 'key' and 'value'.
            description (str): Help text.
            default (str): Default value.

        Returns:
            Dict: Parameter definition.
        """
        return {
            "label": label,
            "key": key,
            "type": "choice",
            "choices": choices,
            "default": default,
            "mandatory": True,
            "description": description,
        }

    def _name_param(
        self, kind: str, key: str, label: str, allow_create: bool,
        context: Dict,
    ) -> List[Dict]:
        """Build the group or policy name parameters.

        Args:
            kind (str): 'device_group', 'user_group' or 'policy'.
            key (str): Parameter key.
            label (str): Parameter label.
            allow_create (bool): Add the 'Create New Group' option.
            context (Dict): Request context.

        Returns:
            List[Dict]: Name parameter, plus 'Create Group Name' when a
                group can be created.
        """
        names = self._get_choice_names(kind, context)
        if names is None or (not names and not allow_create):
            return [
                self._text_param(
                    key, label, f"Type the {label}. Static field only."
                )
            ]
        choices = [{"key": name, "value": name} for name in names]
        if allow_create:
            choices.append(
                {
                    "key": CREATE_NEW_GROUP_LABEL,
                    "value": CREATE_NEW_GROUP_VALUE,
                }
            )
        params = [
            self._choice_param(
                key,
                label,
                choices,
                f"Select the {label}. Static field only.",
                choices[0]["value"],
            )
        ]
        if allow_create:
            params.append(
                self._text_param(
                    "create_group_name",
                    "Create Group Name",
                    "Name of the group to create. Required only when"
                    f" '{label}' is '{CREATE_NEW_GROUP_LABEL}' and Action"
                    " is 'Add'. If a group with this name exists, it is"
                    " used. Static field only.",
                    mandatory=False,
                )
            )
        return params

    def _action_choice_param(self, choices: Dict, description: str) -> Dict:
        """Build the 'Action' choice parameter.

        Args:
            choices (Dict): Choice value -> label.
            description (str): Help text.

        Returns:
            Dict: Parameter definition.
        """
        return self._choice_param(
            "action_type",
            "Action",
            [
                {"key": label, "value": value}
                for value, label in choices.items()
            ],
            description,
            next(iter(choices)),
        )

    def get_action_params(
        self, action_value: str, context: Dict
    ) -> List[Dict]:
        """Build the parameters of an action.

        Args:
            action_value (str): Action value.
            context (Dict): Request context.

        Returns:
            List[Dict]: Parameter definitions.
        """
        if action_value not in ACTION_OPERATIONS:
            return []
        kind, member = ACTION_OPERATIONS[action_value]
        member_info = MEMBER_TYPES[member]
        if kind == "scan":
            return [
                self._text_param(
                    "device_id",
                    "Device ID",
                    "ID of the Hexnode device to scan. Use the 'Device ID'"
                    " source field.",
                )
            ]
        if kind == "policy":
            note = USER_POLICY_NOTE if member == "user" else ""
            return [
                self._action_choice_param(
                    POLICY_ACTIONS,
                    "Associate the policy or remove it. Static field"
                    f" only.{note}",
                ),
                self._text_param(
                    member_info["id_param"],
                    member_info["id_label"],
                    f"ID of the Hexnode {member}. Use the"
                    f" '{member_info['id_label']}' source field.",
                ),
            ] + self._name_param(
                "policy", "policy_name", "Policy Name", False, context
            )
        info = GROUP_KINDS[kind]
        name_label = f"{info['title']} Name".title()
        return [
            self._action_choice_param(
                GROUP_ACTIONS,
                f"Add the {member} to the group or remove it from the"
                f" group. '{CREATE_NEW_GROUP_LABEL}' can be used only with"
                " Add. Static field only.",
            ),
            self._text_param(
                info["id_param"],
                info["id_label"],
                f"ID of the Hexnode {member}. Use the"
                f" '{info['id_label']}' source field.",
            ),
        ] + self._name_param(
            kind, info["name_param"], name_label, True, context
        )
