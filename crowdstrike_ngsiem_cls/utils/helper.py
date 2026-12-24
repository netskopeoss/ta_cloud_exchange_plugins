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

CrowdStrike Next-Gen SIEM Helper.
"""

import json
import math
import time
import traceback
from datetime import datetime, timezone
from typing import Any, Dict, List, NamedTuple, Optional, Tuple, Union

import requests
from netskope.common.utils import add_user_agent

from . import constants as CONST
from .exceptions import (
    CrowdStrikeNGSIEMException,
    CrowdStrikeNGSIEMRequestRejectedException,
    MappingValidationError,
)


class Chunk(NamedTuple):
    """One request worth of serialized records.

    Attributes:
        records (List[str]): JSON lines of the request.
        indexes (List[int]): Indexes, in the pushed list, of the records
            of this request.
    """

    records: List[str]
    indexes: List[int]

    @property
    def start(self) -> int:
        """Index of the first record of this request."""
        return self.indexes[0]


class SplitResult(NamedTuple):
    """Result of :func:`split_into_size`.

    Attributes:
        chunks (List[Chunk]): Requests to send.
        oversized (List): Records larger than the 1 MB event limit.
        failed (List): Records that could not be converted to JSON.
        skipped_indexes (List[int]): Indexes, in the pushed list, of the
            oversized and failed records.
        time_fallback (int): Records that had no valid timestamp, for
            which the current time was used.
    """

    chunks: List[Chunk]
    oversized: List
    failed: List
    skipped_indexes: List[int]
    time_fallback: int

    @property
    def not_sent(self) -> List:
        """Return the records that can never be sent."""
        return self.oversized + self.failed


def is_soft_time_limit(error: BaseException) -> bool:
    """Return True for Celery's SoftTimeLimitExceeded.

    It must reach Cloud Exchange unchanged, so that the task is
    rescheduled instead of failing.

    Args:
        error (BaseException): Caught error.

    Returns:
        bool: True for SoftTimeLimitExceeded.
    """
    return type(error).__name__ == CONST.SOFT_TIME_LIMIT_ERROR_NAME


def is_json_format(configuration: dict) -> bool:
    """Return True when the JSON format is selected.

    Older Cloud Exchange versions pass a boolean, where True means
    "transform the data". Newer versions pass the format name.

    Args:
        configuration (dict): Plugin configuration.

    Returns:
        bool: True for the JSON format.
    """
    transform_data = configuration.get(
        CONST.CONFIG_TRANSFORM_DATA, CONST.FORMAT_JSON
    )
    if isinstance(transform_data, bool):
        return not transform_data
    return str(transform_data).strip().lower() == CONST.FORMAT_JSON


def get_crowdstrike_ngsiem_mappings(mappings: dict) -> dict:
    """Return the JSON taxonomy of the mapping.

    The mapping is received parsed while data is shared, and as the
    stored record with a ``jsonData`` string otherwise, so both are
    handled.

    Args:
        mappings (dict): Mapping received from Cloud Exchange.

    Returns:
        dict: Data type keyed JSON taxonomy.

    Raises:
        MappingValidationError: When the mapping can not be read.
    """
    resolved = mappings or {}
    try:
        if (
            CONST.MAPPING_TAXONOMY not in resolved
            and CONST.MAPPING_JSON_DATA in resolved
        ):
            resolved = json.loads(resolved[CONST.MAPPING_JSON_DATA])
        taxonomy = resolved[CONST.MAPPING_TAXONOMY][CONST.MAPPING_JSON]
    except (KeyError, TypeError, ValueError) as err:
        raise MappingValidationError(str(err)) from err
    if not isinstance(taxonomy, dict):
        raise MappingValidationError(CONST.MAPPING_RESOLUTION)
    return taxonomy


def get_nested_field_value(data: dict, field_path: str) -> Tuple:
    """Return the value of a dot notation path in a record.

    Args:
        data (dict): Record.
        field_path (str): Field path, for example ``host_info.device``.

    Returns:
        Tuple: ``(value, True)`` when the path exists, else
            ``(None, False)``.
    """
    current = data
    for part in field_path.split(CONST.NESTED_FIELD_SEPARATOR):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None, False
    return current, True


def _to_epoch_seconds(value: Any) -> Optional[float]:
    """Convert a timestamp value to epoch seconds.

    Args:
        value (Any): Epoch number (seconds or milliseconds), numeric
            string or ISO 8601 string.

    Returns:
        Optional[float]: Epoch seconds, or None if the value is not a
            usable positive time.
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        if not isinstance(value, str):
            return None
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        seconds = parsed.timestamp()
    if not math.isfinite(seconds) or seconds <= 0:
        return None
    if seconds > CONST.MILLISECONDS_THRESHOLD:
        seconds /= 1000
    return seconds


def _webtx_date_time_to_epoch(record: dict) -> Optional[float]:
    """Build epoch seconds from the WebTx "date" and "time" fields (UTC).

    Args:
        record (dict): WebTx record.

    Returns:
        Optional[float]: Epoch seconds, or None if they cannot be read.
    """
    date_value = record.get(CONST.WEBTX_DATE_FIELD)
    time_value = record.get(CONST.WEBTX_TIME_FIELD)
    if not isinstance(date_value, str) or not isinstance(time_value, str):
        return None
    try:
        parsed = datetime.fromisoformat(
            f"{date_value.strip()}T{time_value.strip()}"
        )
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return _to_epoch_seconds(parsed.timestamp())


def resolve_event_time(record: Any, data_type: str = "") -> Optional[float]:
    """Find the event time of a record, in epoch seconds.

    Tries ``timestamp`` and ``x-cs-timestamp``; for WebTx it then tries
    ``date`` and ``time``.

    Args:
        record (Any): Record.
        data_type (str): "alerts", "events" or "webtx".

    Returns:
        Optional[float]: Epoch seconds rounded to milliseconds, or None
            when nothing usable is found.
    """
    if not isinstance(record, dict):
        return None
    for field in CONST.TIMESTAMP_FIELDS:
        seconds = _to_epoch_seconds(record.get(field))
        if seconds is not None:
            return round(seconds, 3)
    if data_type == CONST.DATA_TYPE_WEBTX:
        seconds = _webtx_date_time_to_epoch(record)
        if seconds is not None:
            return round(seconds, 3)
    return None


def serialize_record(record: Any) -> str:
    """Convert a record to one JSON line.

    Args:
        record (Any): Record.

    Returns:
        str: JSON line.
    """
    return json.dumps(record, ensure_ascii=False, default=str)


def split_into_size(
    records: List, log_fields: dict, data_type: str = ""
) -> SplitResult:
    """Wrap the records in the HEC envelope and split them into requests.

    A request holds at most MAX_EVENTS_PER_REQUEST events and
    MAX_PAYLOAD_CHUNK_SIZE_IN_BYTES bytes. An event larger than
    MAX_EVENT_SIZE_IN_BYTES is never sent. The envelope carries ``time``
    (epoch seconds, read by the HEC endpoint) and ``timestamp``.

    Args:
        records (List): Records to send.
        log_fields (dict): Tags added to every event.
        data_type (str): Data type, used to read the event time.

    Returns:
        SplitResult: The requests, and the records that can not be sent.
    """
    chunks, oversized, failed, skipped_indexes = [], [], [], []
    current, current_indexes, current_size = [], [], 0
    time_fallback = 0
    separator_size = len(CONST.RECORD_SEPARATOR.encode(CONST.ENCODING))
    for index, record in enumerate(records):
        event_time = resolve_event_time(record, data_type)
        if event_time is None:
            event_time = round(time.time(), 3)
            time_fallback += 1
        try:
            line = serialize_record(
                {
                    "event": record,
                    "time": event_time,
                    "timestamp": event_time,
                    "fields": log_fields,
                }
            )
            size = len(line.encode(CONST.ENCODING))
        except (TypeError, ValueError, RecursionError):
            failed.append(record)
            skipped_indexes.append(index)
            continue
        if size > CONST.MAX_EVENT_SIZE_IN_BYTES:
            oversized.append(record)
            skipped_indexes.append(index)
            continue
        if current and (
            len(current) >= CONST.MAX_EVENTS_PER_REQUEST
            or current_size + separator_size + size
            > CONST.MAX_PAYLOAD_CHUNK_SIZE_IN_BYTES
        ):
            chunks.append(Chunk(current, current_indexes))
            current, current_indexes, current_size = [], [], 0
        current.append(line)
        current_indexes.append(index)
        current_size += size + separator_size
    if current:
        chunks.append(Chunk(current, current_indexes))
    return SplitResult(
        chunks, oversized, failed, skipped_indexes, time_fallback
    )


def build_validation_record(
    log_source_identifier: str, config_name: str, plugin_version: str
) -> dict:
    """Build the informative event sent to verify the configuration.

    Args:
        log_source_identifier (str): Log Source Identifier.
        config_name (str): Name of the plugin configuration.
        plugin_version (str): Plugin version.

    Returns:
        dict: HEC envelope of the validation event.
    """
    event_time = round(time.time(), 3)
    log_fields = {CONST.TAG_LOG_SOURCE: CONST.CE_LOG_SOURCE}
    if log_source_identifier:
        log_fields[CONST.TAG_LOG_SOURCE_IDENTIFIER] = log_source_identifier
    return {
        "event": {
            "message": CONST.VALIDATION_EVENT_MESSAGE.format(
                platform=CONST.PLATFORM_NAME,
                module=CONST.MODULE_NAME,
                version=plugin_version,
                config_name=config_name or "",
            ),
            "ce_event_type": CONST.VALIDATION_EVENT_TYPE,
            "ce_plugin_version": plugin_version,
            "timestamp": event_time,
        },
        "time": event_time,
        "timestamp": event_time,
        "fields": log_fields,
    }


class CrowdStrikeNGSIEMPluginHelper:
    """CrowdStrike Next-Gen SIEM Helper Class."""

    def __init__(
        self,
        logger,
        log_prefix,
        plugin_name,
        plugin_version,
    ):
        """Initialize CrowdStrike Next-Gen SIEM Client Class.

        Args:
            logger (Logger): Logger object.
            log_prefix (str): Logger prefix.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
        """
        self.logger = logger
        self.log_prefix = log_prefix
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version

    def _add_user_agent(self, headers: Union[Dict, None] = None) -> Dict:
        """Add User-Agent in the headers for third-party requests.

        Produces, for example:
        netskope-ce-7.0.0-cls-crowdstrike-next-gen-siem/1.1.0

        Args:
            headers (Dict): Dictionary containing headers for any request.
        Returns:
            Dict: Dictionary after adding User-Agent.
        """
        if headers and "User-Agent" in headers:
            return headers

        headers = add_user_agent(headers)
        ce_added_agent = headers.get("User-Agent", "netskope-ce")
        user_agent = "{}-{}-{}/{}".format(
            ce_added_agent,
            CONST.MODULE_NAME.lower(),
            self.plugin_name.lower().replace(" ", "-"),
            self.plugin_version,
        )
        headers.update({"User-Agent": user_agent})
        return headers

    def _log_error(
        self, message: str, resolution: str = None, details: str = None
    ):
        """Log an error with the log prefix.

        Args:
            message (str): Message.
            resolution (str): Resolution, when the user can fix the cause.
            details (str): Details; defaults to the current traceback.
        """
        log_kwargs = {
            "message": CONST.LOG_MESSAGE_TEMPLATE.format(
                self.log_prefix, message
            ),
            "details": (
                details
                if details is not None
                else str(traceback.format_exc())
            ),
        }
        if resolution:
            log_kwargs["resolution"] = resolution
        self.logger.error(**log_kwargs)

    @staticmethod
    def _describe_status(status_code: int) -> str:
        """Describe an HTTP status in plain words.

        Args:
            status_code (int): HTTP status.

        Returns:
            str: For example "HTTP status 401 (Unauthorized)".
        """
        reason = CONST.HTTP_STATUS_REASONS.get(status_code)
        if not reason:
            reason = (
                "Server Error"
                if 500 <= status_code < 600
                else "Client Error"
            )
        return f"HTTP status {status_code} ({reason})"

    def parse_response(
        self,
        response: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
    ):
        """Return the JSON of a response.

        Args:
            response (response): Response object.
            logger_msg (str): Logger message.
            is_validation (bool): Is the call made from validation.
        Returns:
            Any: Response Json.
        """
        try:
            return response.json()
        except json.JSONDecodeError as err:
            err_msg = CONST.INVALID_RESPONSE_MESSAGE.format(
                logger_msg=logger_msg, platform=CONST.PLATFORM_NAME
            )
            self._log_error(
                f"{err_msg} Error: {err}",
                CONST.INVALID_RESPONSE_RESOLUTION,
                details=f"API response: {response.text}",
            )
            if is_validation:
                err_msg = (
                    "Invalid response received from "
                    f"{CONST.PLATFORM_NAME}. Verify the API URL and API "
                    "Token provided in the configuration parameters."
                )
            raise CrowdStrikeNGSIEMException(err_msg)
        except Exception as exp:
            if is_soft_time_limit(exp):
                raise
            err_msg = CONST.UNEXPECTED_ERROR_MESSAGE.format(
                logger_msg=f"parsing the response while {logger_msg}"
            )
            self._log_error(
                f"{err_msg} Error: {exp}",
                CONST.UNEXPECTED_ERROR_RESOLUTION,
                details=f"API response: {response.text}",
            )
            if is_validation:
                err_msg = (
                    "Unexpected error occurred while parsing the response. "
                    "Check logs for more details."
                )
            raise CrowdStrikeNGSIEMException(err_msg)

    def handle_error(
        self,
        resp: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
    ):
        """Turn an HTTP status code into a result or an exception.

        Args:
            resp (requests.models.Response): Response object.
            logger_msg (str): Logger message.
            is_validation (bool): Is the call made from validation.
        Returns:
            dict: Response JSON for 200 and 201, {} for 204.
        Raises:
            CrowdStrikeNGSIEMRequestRejectedException: On 400 and 413
                while ingesting data.
            CrowdStrikeNGSIEMException: On any other error status.
        """
        status_code = resp.status_code
        if status_code in (200, 201):
            return self.parse_response(
                response=resp,
                logger_msg=logger_msg,
                is_validation=is_validation,
            )
        if status_code == 204:
            return {}

        status = self._describe_status(status_code)
        if is_validation:
            hint = CONST.VALIDATION_HINTS.get(status_code)
            if not hint:
                hint = (
                    "Try again later."
                    if 500 <= status_code < 600
                    else "Verify the configuration parameters provided."
                )
            err_msg = f"{CONST.PLATFORM_NAME} returned {status}. {hint}"
        else:
            err_msg = (
                f"Error occurred while {logger_msg}. "
                f"{CONST.PLATFORM_NAME} returned {status}."
            )
        resolution = CONST.RESOLUTIONS.get(status_code)
        if not resolution:
            resolution = (
                CONST.SERVER_ERROR_RESOLUTION
                if 500 <= status_code < 600
                else CONST.CLIENT_ERROR_RESOLUTION
            )
        log_msg = (
            f"{CONST.VALIDATION_ERROR_MESSAGE} {err_msg}"
            if is_validation
            else err_msg
        )
        self._log_error(
            log_msg, resolution, details=f"API response: {resp.text}"
        )
        if status_code in (400, 413) and not is_validation:
            raise CrowdStrikeNGSIEMRequestRejectedException(err_msg)
        raise CrowdStrikeNGSIEMException(err_msg)

    def _get_retry_wait_time(
        self, response: requests.models.Response, logger_msg: str
    ) -> int:
        """Work out how long to wait before the next retry.

        ``Retry-After`` is read as a number of seconds. Without a usable
        value the wait is RETRY_SLEEP_TIME. A value above MAX_WAIT_TIME is
        not waited out, so a Celery worker is not held until its time
        limit; the push is handed back to Cloud Exchange instead.

        Args:
            response (requests.models.Response): Response object.
            logger_msg (str): Logger message.

        Returns:
            int: Seconds to wait.

        Raises:
            CrowdStrikeNGSIEMException: If the wait is above the maximum.
        """
        retry_after = response.headers.get("Retry-After")
        if retry_after is None:
            return CONST.RETRY_SLEEP_TIME
        try:
            seconds = float(retry_after)
        except (TypeError, ValueError):
            # Retry-After can also be an HTTP date. It is not parsed.
            return CONST.RETRY_SLEEP_TIME
        if not math.isfinite(seconds) or seconds < 0:
            return CONST.RETRY_SLEEP_TIME
        if seconds > CONST.MAX_WAIT_TIME:
            err_msg = CONST.RETRY_AFTER_EXCEEDED_MESSAGE.format(
                logger_msg=logger_msg,
                platform=CONST.PLATFORM_NAME,
                seconds=int(seconds),
                maximum=CONST.MAX_WAIT_TIME,
            )
            self._log_error(
                err_msg,
                CONST.RETRY_AFTER_EXCEEDED_RESOLUTION,
                details=f"API response: {response.text}",
            )
            raise CrowdStrikeNGSIEMException(err_msg)
        return max(1, math.ceil(seconds))

    def api_helper(
        self,
        logger_msg: str,
        url,
        method,
        params=None,
        data=None,
        headers=None,
        json=None,
        verify=True,
        proxies=None,
        is_handle_error_required=True,
        is_validation=False,
        show_data=True,
    ):
        """API helper to perform API request on ThirdParty platform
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
            verify (bool, optional): Verify SSL. Defaults to True.
            proxies (Dict, optional): Proxies. Defaults to None.
            is_handle_error_required (bool, optional): Does the API helper
            should handle the status codes. Defaults to True.
            is_validation (bool, optional): Does this request coming from
            validate method?. Defaults to False. A validation request is
            not retried, so the user is not kept waiting.
            show_data (bool): Does the API helper show the data.
            Defaults to True.

        Returns:
            dict: Response dictionary.
        """
        try:
            headers = self._add_user_agent(headers)

            debug_msg = f"API request for {logger_msg}. Endpoint: {url}"
            if params:
                debug_msg += f", API params: {params}"
            if data and show_data:
                debug_msg += f", API data: {data}"
            if json and show_data:
                debug_msg += f", API json body: {json}"
            self.logger.debug(f"{self.log_prefix}: {debug_msg}")

            for retry_counter in range(CONST.MAX_RETRIES):
                response = requests.request(
                    url=url,
                    method=method,
                    params=params,
                    data=data,
                    headers=headers,
                    verify=verify,
                    proxies=proxies,
                    json=json,
                )
                status_code = response.status_code
                self.logger.debug(
                    f"{self.log_prefix}: Received API response for "
                    f"{logger_msg}. Status Code={status_code}."
                )

                if (
                    500 <= status_code < 600 or status_code == 429
                ) and not is_validation:
                    if retry_counter == CONST.MAX_RETRIES - 1:
                        err_msg = CONST.RETRY_EXCEEDED_MESSAGE.format(
                            logger_msg=logger_msg, status_code=status_code
                        )
                        self._log_error(
                            err_msg,
                            CONST.RETRY_EXCEEDED_RESOLUTION,
                            details=f"API response: {response.text}",
                        )
                        raise CrowdStrikeNGSIEMException(err_msg)
                    wait_time = self._get_retry_wait_time(
                        response, logger_msg
                    )
                    self.logger.error(
                        message=CONST.LOG_MESSAGE_TEMPLATE.format(
                            self.log_prefix,
                            CONST.RETRY_MESSAGE.format(
                                status_code=status_code,
                                logger_msg=logger_msg,
                                wait_time=wait_time,
                                remaining=(
                                    CONST.MAX_RETRIES - 1 - retry_counter
                                ),
                            ),
                        ),
                        details=f"API response: {response.text}",
                        resolution=CONST.RETRY_EXCEEDED_RESOLUTION,
                    )
                    time.sleep(wait_time)
                    continue
                return (
                    self.handle_error(response, logger_msg, is_validation)
                    if is_handle_error_required
                    else response
                )
        except CrowdStrikeNGSIEMException:
            raise
        except requests.exceptions.ReadTimeout as error:
            err_msg = f"Read Timeout error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "Read Timeout error occurred. Verify the API URL "
                    "provided in the configuration parameters."
                )
            self._log_error(
                f"{err_msg} Error: {error}",
                "Verify the API URL and network connectivity, then try "
                "again.",
            )
            raise CrowdStrikeNGSIEMException(err_msg)
        except requests.exceptions.ProxyError as error:
            err_msg = (
                f"Proxy error occurred while {logger_msg}. Verify the "
                "proxy configuration provided."
            )
            if is_validation:
                err_msg = (
                    "Proxy error occurred. Verify the proxy configuration "
                    "provided."
                )
            self._log_error(
                f"{err_msg} Error: {error}",
                "Verify the proxy configuration of Cloud Exchange.",
            )
            raise CrowdStrikeNGSIEMException(err_msg)
        except requests.exceptions.SSLError as error:
            err_msg = (
                f"SSL error occurred while {logger_msg}. Verify the SSL "
                "certificate of the API URL."
            )
            if is_validation:
                err_msg = (
                    "SSL error occurred. Verify the SSL certificate of the "
                    "API URL, or the SSL validation setting of Cloud "
                    "Exchange."
                )
            self._log_error(
                f"{err_msg} Error: {error}",
                "Ensure that the certificate of the API URL is trusted by "
                "Cloud Exchange.",
            )
            raise CrowdStrikeNGSIEMException(err_msg)
        except requests.exceptions.ConnectionError as error:
            err_msg = (
                "Unable to establish connection with "
                f"{CONST.PLATFORM_NAME} platform while {logger_msg}. Proxy "
                f"server or {CONST.PLATFORM_NAME} server is not reachable."
            )
            if is_validation:
                err_msg = (
                    "Unable to establish connection with "
                    f"{CONST.PLATFORM_NAME} platform. Proxy server or "
                    f"{CONST.PLATFORM_NAME} server is not reachable."
                )
            self._log_error(
                f"{err_msg} Error: {error}",
                "Verify the API URL and the network connectivity of Cloud "
                "Exchange.",
            )
            raise CrowdStrikeNGSIEMException(err_msg)
        except requests.HTTPError as err:
            err_msg = f"HTTP error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "HTTP error occurred. Verify configuration parameters "
                    "provided."
                )
            self._log_error(
                f"{err_msg} Error: {err}", CONST.CLIENT_ERROR_RESOLUTION
            )
            raise CrowdStrikeNGSIEMException(err_msg)
        except Exception as exp:
            # SoftTimeLimitExceeded must reach Cloud Exchange unchanged.
            if is_soft_time_limit(exp):
                raise
            err_msg = f"Unexpected error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "Unexpected error while performing API call to "
                    f"{CONST.PLATFORM_NAME}."
                )
            self._log_error(
                f"{err_msg} Error: {exp}", CONST.UNEXPECTED_ERROR_RESOLUTION
            )
            raise CrowdStrikeNGSIEMException(err_msg)
