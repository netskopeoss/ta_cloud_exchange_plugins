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

CRE Netskope Threat Exchange helper module.
"""

import ipaddress
import json
import time
import re
import requests
import traceback
from typing import Dict, List, Optional, Pattern, Tuple, Union

from netskope.integrations.cte.plugin_base import PushResult
from netskope.common.utils import (
    add_user_agent,
    add_installation_id
)
from netskope.common.utils.handle_exception import (
    handle_exception,
    handle_status_code,
)

from .constants import (
    NETWORK_PROFILE_COUNT_ERROR_PATTERNS,
    DEFAULT_SLEEP_TIME,
    MAX_RETRIES,
    NO_MORE_RETRIES_ERROR_MSG,
    PLUGIN_NAME,
    RETRY_ERROR_MSG,
    URLS,
    DESTINATION_PROFILE_PAYLOAD_LIMIT,
    DESTINATION_PROFILE_PAYLOAD_SAFETY_BUFFER,
    DESTINATION_PROFILE_VALUES_PER_APPEND,
    LIMIT_ERROR_MARKERS,
    MAX_NETWORK_PROFILE_VALUE_LENGTH,
    NETWORK_PROFILE_COMMENT_PREFIXES,
    NETWORK_PROFILE_EMPTY_PLACEHOLDER,
    NETWORK_PROFILE_PAYLOAD_LIMIT,
    NETWORK_PROFILE_PAYLOAD_SAFETY_BUFFER,
    RETRACTION,
    PENDING_CHANGES_DETECTED,
    DESTINATION_PROFILE_EXACT_MATCH_PATTERN,
    DESTINATION_PROFILE_EXACT_TOTAL_LIMIT,
    DESTINATION_PROFILE_EXACT_PER_PROFILE_LIMIT,
    DESTINATION_PROFILE_REGEX_TOTAL_LIMIT,
    PRIVATE_APP_TAG_MAX_LENGTH,
    REGEX_FOR_URL_SCHEME,
    REGEX_FOR_ANY_PROTOCOL_PREFIX,
    SANITIZE_PROTOCOL_ANY,
    SANITIZE_PROTOCOL_CUSTOM,
)


class NetskopeThreatExchangeException(Exception):
    """Custom exception for Netskope Threat Exchange operations."""

    pass


class NetskopeThreatExchangeHelper:
    """Netskope Threat Exchange helper class."""

    def __init__(
        self,
        logger,
        log_prefix: str,
    ):
        """Netskope Threat Exchange Helper initializer.

        Args:
            logger (logger object): Logger object.
            log_prefix (str): log prefix.
        """
        self.logger = logger
        self.log_prefix = log_prefix

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        error_codes,
        method: str = "get",
        message="",
        params=None,
        data: Dict = None,
        headers: Dict = None,
        json: Dict = None,
        verify: bool = None,
        proxies=None,
        is_validation: bool = False,
        is_handle_error_required=True,
        show_params: bool = True
    ):
        """Make API call to Netskope with retry and error handling.

        Args:
            logger_msg (str): Message for logging the API request.
            url (str): API endpoint URL.
            error_codes (list): Error codes for error handling.
            method (str, optional): HTTP method. Defaults to "get".
            message (str, optional): Custom error message. Defaults to "".
            params (dict, optional): Query parameters. Defaults to None.
            data (dict, optional): Request body data. Defaults to None.
            headers (dict, optional): HTTP headers. Defaults to None.
            json (dict, optional): JSON request body. Defaults to None.
            verify (bool, optional): SSL verification. Defaults to None.
            proxies (dict, optional): Proxy configuration. Defaults to None.
            is_validation (bool, optional): Whether this is a validation
                call. Defaults to False.
            is_handle_error_required (bool, optional): Whether to handle
                error status codes. Defaults to True.
            show_params (bool, optional): Whether to log parameters.
                Defaults to True.

        Returns:
            Response: API response object.

        Raises:
            NetskopeThreatExchangeException: If API call fails after
                retries.
        """
        request_func = getattr(requests, method)
        headers = add_installation_id(add_user_agent(headers))
        debug_log_msg = (
            f"{self.log_prefix}: API Request for {logger_msg}. "
            f"Endpoint: {method.upper()} {url}"
        )
        if params and show_params:
            debug_log_msg += f", params: {params}."
        self.logger.debug(debug_log_msg)
        try:
            response = {}
            for retry_count in range(MAX_RETRIES):
                success, response = handle_exception(
                    request_func,
                    error_code=error_codes[0],
                    custom_message=message,
                    plugin=self.log_prefix,
                    url=url,
                    headers=headers,
                    data=data,
                    json=json,
                    params=params,
                    proxies=proxies,
                    verify=verify
                )
                if not success:
                    err_msg = f"Error occurred while {logger_msg}."
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        details=str(response),
                    )
                    raise NetskopeThreatExchangeException(err_msg)
                status_code = response.status_code
                self.logger.debug(
                    f"{self.log_prefix}: Received API Response for "
                    f"{logger_msg}. Status Code={status_code}."
                )

                # Handle Rate limit (429) and 5xx errors
                if not is_validation and (
                    status_code == 429 or 500 <= status_code <= 600
                ):
                    api_err_msg = str(response.text)
                    if retry_count == MAX_RETRIES - 1:
                        err_msg = NO_MORE_RETRIES_ERROR_MSG.format(
                            status_code=status_code,
                            logger_msg=logger_msg,
                        )
                        self.logger.error(
                            message=f"{self.log_prefix}: {err_msg}"
                        )
                        raise NetskopeThreatExchangeException(
                            err_msg
                        )
                    if status_code == 429:
                        error_reason = "API rate limit exceeded"
                    else:
                        error_reason = "HTTP server error occurred"
                    retry_after = DEFAULT_SLEEP_TIME
                    if status_code == 429:
                        retry_after = self._get_rate_limit_wait(response)
                    err_msg = RETRY_ERROR_MSG.format(
                        status_code=status_code,
                        error_reason=error_reason,
                        logger_msg=logger_msg,
                        wait_time=retry_after,
                        retry_remaining=MAX_RETRIES - 1 - retry_count,
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        details=api_err_msg,
                    )
                    time.sleep(retry_after)
                else:
                    if is_handle_error_required:
                        response = handle_status_code(
                            response,
                            error_code=error_codes[1],
                            custom_message=message,
                            plugin=self.log_prefix,
                            notify=False,
                            log=True,
                        )
                    return response
            else:
                self.logger.error(
                    f"{self.log_prefix}: Maximum retry "
                    f"limit reached for url {url}."
                )
                raise requests.exceptions.HTTPError(
                    "Maximum retry limit reached"
                )
        except NetskopeThreatExchangeException:
            raise
        except Exception as error:
            err_msg = f"Unexpected error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "Unexpected error while performing API call to"
                    f" {PLUGIN_NAME}."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
                resolution=(
                    "Please verify the configuration parameters provided."
                )
            )
            raise NetskopeThreatExchangeException(err_msg)

    @staticmethod
    def _get_rate_limit_wait(response) -> int:
        """Get how many seconds to wait after a 429 response.

        Uses the 'RateLimit-Reset' header (seconds until the limit resets)
        when the tenant sends it, plus one second of margin. Falls back to
        DEFAULT_SLEEP_TIME when the header is missing or not usable.

        Args:
            response: API response object.

        Returns:
            int: Seconds to wait before the retry.
        """
        try:
            reset = int(float(response.headers.get("RateLimit-Reset", "")))
        except (TypeError, ValueError, AttributeError):
            return DEFAULT_SLEEP_TIME
        if 0 <= reset < DEFAULT_SLEEP_TIME:
            return reset + 1
        return DEFAULT_SLEEP_TIME

    @staticmethod
    def is_limit_error(response_text: str) -> bool:
        """Check whether an API error body says a tenant limit was reached.

        Args:
            response_text (str): Response body.

        Returns:
            bool: True when the body contains a limit phrase.
        """
        lowered = str(response_text or "").lower()
        return any(marker in lowered for marker in LIMIT_ERROR_MARKERS)

    @staticmethod
    def resolve_limit(value, default: int) -> int:
        """Get a limit from an action parameter, or the default.

        Actions saved before these parameters existed do not have them, and
        an empty number field means "use the default".

        Args:
            value: Value of the action parameter.
            default (int): Value to use when the parameter is missing,
                empty or not a whole number greater than 0.

        Returns:
            int: The limit to use.
        """
        if isinstance(value, bool):
            return default
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        if isinstance(value, str):
            value = value.strip()
            if not value.isdigit():
                return default
            value = int(value)
        if isinstance(value, int) and value > 0:
            return value
        return default

    def _create_profile_error_resolution(
        self, status_code: int, response_text: str, profile_name: str
    ) -> str:
        """Get the resolution for a refused destination profile create.

        Args:
            status_code (int): Status code of the create request.
            response_text (str): Response body of the create request.
            profile_name (str): Name of the profile to create.

        Returns:
            str: Resolution text for the error log.
        """
        lowered = str(response_text or "").lower()
        if status_code == 409 and "already exist" in lowered:
            return (
                f"A Destination Profile named '{profile_name}' already "
                "exists on the Netskope Tenant. The Netskope Tenant does "
                "not count upper and lower case as different in profile "
                "names. Select that profile in 'Destination Profile', or "
                "enter another name in 'Create New Profile'."
            )
        if self.is_limit_error(response_text):
            return (
                "Check that the limit parameters of the action "
                "('Exact Match Value Limit per Profile', 'Max "
                "Destination Profile Values per Tenant' and "
                "'RegEx Value Limit per Tenant') match the "
                "limits of your Netskope Tenant."
            )
        if status_code in [401, 403]:
            return (
                "Check that the V2 API token is valid and has access to "
                "the /api/v2/profiles/destinations endpoint."
            )
        return (
            "Check the error in the details. Fix it on the Netskope "
            "Tenant or in the action, then share again."
        )

    def push_destination_profile_create(
        self,
        profile_name: str,
        description: str,
        match_type: str,
        indicators: List[str],
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict
    ):
        """Create a new destination profile with indicators.

        Args:
            profile_name (str): Name of the destination profile.
            description (str): Description of the destination profile.
            match_type (str): Type of matching (e.g., 'insensitive',
                'sensitive', 'regex').
            indicators (List[str]): List of indicator values to add.
            headers (Dict): HTTP headers for the API request.
            tenant_name (str): Name of the Netskope tenant.
            verify (bool): Whether to verify SSL certificates.
            proxies (dict): Proxy configuration for the API request.

        Returns:
            tuple: Tuple containing (profile_id, overflow_values,
                invalid_indicators, ipv6_iocs, shared_count) or
                PushResult object on error.
        """
        max_bytes = (
            DESTINATION_PROFILE_PAYLOAD_LIMIT
            - DESTINATION_PROFILE_PAYLOAD_SAFETY_BUFFER
        )
        bounded_values = []
        overflow_values = []
        # Start with the size of the body without any values.
        current_size = len(
            json.dumps(
                {
                    "name": profile_name,
                    "description": description,
                    "type": match_type,
                    "values": [],
                }
            ).encode("utf-8")
        )
        for value in indicators:
            value_size = len(json.dumps(value)) + 10
            if current_size + value_size > max_bytes:
                overflow_values.append(value)
                continue
            bounded_values.append(value)
            current_size += value_size

        invalid_indicators = []
        ipv6_iocs = []

        payload = {
            "name": profile_name,
            "description": description,
            "type": match_type,
            "values": bounded_values,
        }
        logger_msg = f"creating new destination profile '{profile_name}'"
        try:
            create_profile = self.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_DESTINATION_PROFILE"].format(tenant_name),
                method="post",
                json=payload,
                error_codes=["CTE_1057", "CTE_1057"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=verify,
                proxies=proxies,
                is_handle_error_required=False,
            )

            if create_profile.status_code in [400, 422]:
                response_json = create_profile.json()
                (
                    invalid_indicators,
                    ipv6_iocs
                ) = self._extract_invalid_destination_values(
                    response_json, bounded_values
                )
                bounded_values = list(
                    set(bounded_values) - set(invalid_indicators)
                )
                if not bounded_values:
                    log_msg = (
                        "No indicators to share after excluding "
                        "invalid indicators."
                    )
                    self.logger.info(f"{self.log_prefix}: {log_msg}")
                    return self.return_push_result(
                        success=True,
                        message=log_msg,
                        failed_iocs=list(
                            set(invalid_indicators + ipv6_iocs)
                        ),
                    )
                payload["values"] = bounded_values
                create_profile = self.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_DESTINATION_PROFILE"].format(tenant_name),
                    method="post",
                    json=payload,
                    error_codes=["CTE_1057", "CTE_1057"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=verify,
                    proxies=proxies,
                )
                if not create_profile.get("id", None):
                    self.logger.error(
                        f"{self.log_prefix}: Error occurred while "
                        f"{logger_msg} after excluding invalid indicators."
                    )
                    return self.return_push_result(
                        success=False,
                        message="Could not share indicators.",
                    )
            elif create_profile.status_code not in [200, 201]:
                err_msg = (
                    f"Error occurred while {logger_msg}."
                )
                response_text = (
                    create_profile.text
                    if hasattr(create_profile, "text")
                    else str(create_profile)
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: {err_msg} Status code: "
                        f"{create_profile.status_code}."
                    ),
                    details=response_text,
                    resolution=self._create_profile_error_resolution(
                        create_profile.status_code,
                        response_text,
                        profile_name,
                    ),
                )
                return self.return_push_result(
                    success=False,
                    message=err_msg,
                )
            else:
                handle_status_code(
                    create_profile,
                    error_code="CTE_1057",
                    custom_message=f"Error occurred while {logger_msg}",
                    plugin=self.log_prefix,
                    log=True,
                )
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} "
                    f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            raise NetskopeThreatExchangeException(error_message)

        profile_id = (
            create_profile.json().get("id")
            if hasattr(create_profile, "json") else None
        )
        log_msg = ""
        if overflow_values:
            log_msg += (
                " Remaining indicators will be shared batch wise."
            )
        if invalid_indicators:
            log_msg += (
                f" Failed to share {len(invalid_indicators)} "
                "indicators due to invalid value."
            )
        self.logger.info(
            f"{self.log_prefix}: Successfully shared "
            f"{len(bounded_values)} indicators out of "
            f"{len(indicators)} indicators to "
            f"destination profile '{profile_name}'.{log_msg}"
        )
        return (
            profile_id,
            overflow_values,
            invalid_indicators,
            ipv6_iocs,
            len(bounded_values),
        )

    def push_destination_profile_append(
        self,
        profile_id: str,
        profile_name: str,
        indicators: List[str],
        existing_values: List[str],
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict,
        apply_pending_changes: str = "No",
        is_retraction: bool = False,
        profile_type: Optional[str] = None,
        use_bulk_patch: bool = False,
    ) -> Union[Tuple[List[str], List[str], List[str]], PushResult]:
        """Append indicators to existing destination profile in batches.

        When use_bulk_patch is set, the new values are first added with one
        PATCH of the profile that holds its whole value list (up to the
        10 MB body limit). Only the values that do not fit, or all of them
        if that request fails, are then added 10 at a time.

        Args:
            profile_id (str): ID of the destination profile.
            profile_name (str): Name of the destination profile.
            indicators (List[str]): List of indicator values to append.
            existing_values (List[str]): List of values already in profile.
            headers (Dict): HTTP headers for the API request.
            tenant_name (str): Name of the Netskope tenant.
            verify (bool): Whether to verify SSL certificates.
            proxies (dict): Proxy configuration for the API request.
            apply_pending_changes (str): Apply pending changes to
            the destination profile.
            is_retraction (bool): Whether this is a retraction operation.
            profile_type (Optional[str]): Match type of the profile on the
                tenant. Needed for the one-request PATCH.
            use_bulk_patch (bool): Add the values with one PATCH of the
                whole value list first. Only for a profile that existed
                before this push and whose existing_values are complete.

        Returns:
            tuple: Tuple containing (invalid_indicators, ipv6_iocs,
                unshared_indicators, shared_count, existing_count) or
                PushResult object on error.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"

        existing_set = set(existing_values)
        invalid_indicators = []
        ipv6_iocs = []
        unshared_indicators = []
        shared_indicators_append = 0
        existing_count = 0
        # Set when the tenant refuses a batch because a limit is reached.
        # The batches after it would be refused too, so they are not sent.
        limit_reached = False
        limit_skipped_count = 0

        def _build_batches(values: List[str]):
            nonlocal existing_count
            batch = []
            for value in values:
                if value in existing_set:
                    existing_count += 1
                    continue
                batch.append(value)
                if len(batch) == DESTINATION_PROFILE_VALUES_PER_APPEND:
                    yield batch
                    batch = []
            if batch:
                yield batch

        values_to_append = indicators
        if use_bulk_patch and not is_retraction and profile_type:
            new_values = list(
                dict.fromkeys(v for v in indicators if v not in existing_set)
            )
            bulk_result = self._bulk_patch_destination_profile(
                profile_id=profile_id,
                profile_name=profile_name,
                profile_type=profile_type,
                new_values=new_values,
                existing_values=existing_values,
                headers=headers,
                tenant_name=tenant_name,
                verify=verify,
                proxies=proxies,
            )
            if bulk_result is not None:
                written, bulk_invalid, bulk_ipv6, values_to_append = (
                    bulk_result
                )
                invalid_indicators.extend(bulk_invalid)
                ipv6_iocs.extend(bulk_ipv6)
                shared_indicators_append += len(written)
                existing_count += sum(
                    1 for v in indicators if v in existing_set
                )
                existing_set.update(written)

        for batch_index, batch in enumerate(
            _build_batches(values_to_append), start=1
        ):
            if limit_reached:
                unshared_indicators.extend(batch)
                limit_skipped_count += len(batch)
                continue
            payload = {
                "operation": {
                    "op": "remove" if is_retraction else "append",
                    "values": batch,
                },
            }
            logger_msg = (
                f"sharing indicators to destination profile "
                f"'{profile_name}' for batch {batch_index}"
            )
            if is_retraction:
                logger_msg = (
                    f"retracting indicators from the destination profile "
                    f"'{profile_name}' for batch {batch_index}"
                )
            try:
                append_response = self.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_DESTINATION_PROFILE_VALUES"].format(
                        tenant_name, profile_id
                    ),
                    method="patch",
                    json=payload,
                    error_codes=["CTE_1058", "CTE_1058"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=verify,
                    proxies=proxies,
                    is_handle_error_required=False,
                )
                response_text = (
                    append_response.text
                    if hasattr(append_response, "text")
                    else str(append_response)
                )
                if (
                    not is_retraction
                    and append_response.status_code not in [200, 201]
                    and self.is_limit_error(response_text)
                ):
                    limit_reached = True
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: The Netskope Tenant "
                            "refused more values for destination profile "
                            f"'{profile_name}' because a limit is reached. "
                            "The remaining indicators will not be shared."
                        ),
                        details=response_text,
                        resolution=(
                            "Check that the limit parameters of the action "
                            "('Exact Match Value Limit per Profile', 'Max "
                            "Destination Profile Values per Tenant' and "
                            "'RegEx Value Limit per Tenant') match the "
                            "limits of your Netskope Tenant."
                        ),
                    )
                    unshared_indicators.extend(batch)
                    continue
                if append_response.status_code in [400, 422]:
                    response_json = append_response.json()
                    batch_invalid, batch_ipv6 = (
                        self._extract_invalid_destination_values(
                            response_json, batch
                        )
                    )
                    invalid_indicators.extend(batch_invalid)
                    ipv6_iocs.extend(batch_ipv6)
                    batch = list(set(batch) - set(batch_invalid))
                    if not batch:
                        log_msg = (
                            f"No indicators to "
                            f"{'retract' if is_retraction else 'share'} "
                            f"after excluding invalid "
                            f"indicators from batch {batch_index}."
                        )
                        self.logger.info(f"{self.log_prefix}: {log_msg}")
                        continue
                    payload["operation"]["values"] = batch
                    append_response = self.api_helper(
                        logger_msg=logger_msg,
                        url=URLS["V2_DESTINATION_PROFILE_VALUES"].format(
                            tenant_name, profile_id
                        ),
                        method="patch",
                        json=payload,
                        error_codes=["CTE_1059", "CTE_1059"],
                        message=f"Error occurred while {logger_msg}",
                        headers=headers,
                        verify=verify,
                        proxies=proxies,
                    )
                    if not append_response.get("id", None):
                        self.logger.error(
                            f"{self.log_prefix}: Error occurred "
                            f"while {logger_msg} "
                            "after excluding invalid indicators."
                        )
                        unshared_indicators.extend(batch)
                        continue
                elif (
                    append_response.status_code in [409]
                    and PENDING_CHANGES_DETECTED in response_text
                ):
                    log_msg = (
                        "Pending changes detected "
                        f"for profile {profile_name}."
                    )
                    if apply_pending_changes == "Yes":
                        self.logger.info(
                            f"{self.log_prefix}: {log_msg} "
                            "Applying pending changes and sharing indicators."
                        )
                        success, deploy_response = self._apply_pending_changes(
                            profile_id=profile_id,
                            tenant_name=tenant_name,
                            headers=headers,
                            verify=verify,
                            proxies=proxies,
                        )
                        if not success:
                            self.logger.error(
                                message=(
                                    f"{self.log_prefix}: Error occurred "
                                    "while applying pending changes."
                                ),
                                details=str(deploy_response)
                            )
                            unshared_indicators.extend(batch)
                            continue

                        append_result = self.push_destination_profile_append(  # noqa
                            profile_id=profile_id,
                            profile_name=profile_name,
                            indicators=batch,
                            existing_values=existing_values,
                            headers=headers,
                            tenant_name=tenant_name,
                            verify=verify,
                            proxies=proxies,
                            apply_pending_changes="No",
                            is_retraction=is_retraction,
                        )
                        (
                            invalid_append,
                            ipv6_append,
                            unshared_from_append,
                            shared_from_append,
                            _,
                        ) = append_result
                        invalid_indicators.extend(invalid_append)
                        ipv6_iocs.extend(ipv6_append)
                        unshared_indicators.extend(unshared_from_append)
                        shared_indicators_append += shared_from_append
                        continue  # Skip the normal success counting below
                    else:
                        resolution = (
                            f"Ensure that the Destination Profile "
                            f"'{profile_name}' has no pending changes. "
                            f"To resolve this:\n"
                            f"1. Set 'Apply Pending Changes' to 'Yes' in the "
                            f"action configuration to automatically apply "
                            f"pending changes, OR\n"
                            f"2. Manually apply the pending changes for "
                            f"Destination Profile '{profile_name}' from the "
                            f"Netskope Tenant UI before sharing indicators."
                        )
                        self.logger.error(
                            message=(
                                f"{self.log_prefix}: {log_msg} "
                                "Skipping indicator sharing to "
                                f"Destination Profile '{profile_name}'."
                            ),
                            resolution=resolution,
                            details=response_text,
                        )
                        unshared_indicators.extend(batch)
                        continue
                elif append_response.status_code not in [200, 201]:
                    err_msg = f"Error occurred while {logger_msg}."
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        details=response_text,
                    )
                    unshared_indicators.extend(batch)
                    continue
                else:
                    handle_status_code(
                        append_response,
                        error_code="CTE_1060",
                        custom_message=f"Error occurred while {logger_msg}",
                        plugin=self.log_prefix,
                        log=True,
                    )
            except NetskopeThreatExchangeException:
                unshared_indicators.extend(batch)
                continue
            except Exception as err:
                error_message = f"Error occurred while {logger_msg}."
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: {error_message} "
                        f"Error: {err}"
                    ),
                    details=str(traceback.format_exc()),
                )
                unshared_indicators.extend(batch)
                continue

            log_msg = ""
            if invalid_indicators:
                log_msg = (
                    f" Failed to {'retract' if is_retraction else 'share'} "
                    f"{len(invalid_indicators)} "
                    "indicators due to invalid value."
                )
            self.logger.info(
                f"{self.log_prefix}: Successfully "
                f"{'retracted' if is_retraction else 'shared'} "
                f"{len(batch)} indicators to destination profile "
                f"'{profile_name}' in batch {batch_index}.{log_msg}"
            )
            shared_indicators_append += len(batch)

        if limit_skipped_count:
            self.logger.info(
                f"{self.log_prefix}: Did not send {limit_skipped_count} "
                f"indicator(s) to destination profile '{profile_name}' "
                "because the Netskope Tenant reported that a limit is "
                "reached."
            )
        return (
            invalid_indicators,
            ipv6_iocs,
            unshared_indicators,
            shared_indicators_append,
            existing_count,
        )

    def _bulk_patch_destination_profile(
        self,
        profile_id: str,
        profile_name: str,
        profile_type: str,
        new_values: List[str],
        existing_values: List[str],
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict,
    ) -> Optional[Tuple[List[str], List[str], List[str], List[str]]]:
        """Add values with one PATCH that holds the profile's whole list.

        The PATCH replaces the value list, so it always carries every
        existing value plus as many new values as fit in the 10 MB body.
        It is used only when it saves requests: more than 10 new values
        fit. It sends the profile's own type, because the tenant changes
        the type to the one in the body.

        Args:
            profile_id (str): ID of the destination profile.
            profile_name (str): Name of the destination profile.
            profile_type (str): Match type of the profile on the tenant.
            new_values (List[str]): Values to add, none already on it.
            existing_values (List[str]): Every value on the profile.
            headers (Dict): HTTP headers for the API request.
            tenant_name (str): Name of the Netskope tenant.
            verify (bool): Whether to verify SSL certificates.
            proxies (dict): Proxy configuration for the API request.

        Returns:
            None when the PATCH is not used. Otherwise a tuple of
            (written, invalid, ipv6, remaining): values written, values
            the tenant named as invalid and the IPv6 ones among them, and
            values left for the 10-at-a-time requests (all new values that
            were not written if the PATCH failed).
        """
        budget = (
            DESTINATION_PROFILE_PAYLOAD_LIMIT
            - DESTINATION_PROFILE_PAYLOAD_SAFETY_BUFFER
        )
        # Body size as requests sends it: json.dumps with ', ' between
        # values and non-ASCII characters escaped.
        size = len(json.dumps({"type": profile_type, "values": []}))
        for value in existing_values:
            size += len(json.dumps(value)) + 2
        chunk = []
        if size <= budget:
            for value in new_values:
                value_size = len(json.dumps(value)) + 2
                if size + value_size > budget:
                    break
                chunk.append(value)
                size += value_size
        if len(chunk) <= DESTINATION_PROFILE_VALUES_PER_APPEND:
            return None
        remaining = new_values[len(chunk):]
        url = URLS["V2_DESTINATION_PROFILE_BY_ID"].format(
            tenant_name, profile_id
        )
        logger_msg = (
            f"sharing {len(chunk)} indicator(s) to destination profile "
            f"'{profile_name}' in one request"
        )
        invalid: List[str] = []
        ipv6_iocs: List[str] = []
        response_text = ""
        for attempt in range(2):
            try:
                response = self.api_helper(
                    logger_msg=logger_msg,
                    url=url,
                    method="patch",
                    json={
                        "type": profile_type,
                        "values": list(existing_values) + chunk,
                    },
                    error_codes=["CTE_1058", "CTE_1058"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=verify,
                    proxies=proxies,
                    is_handle_error_required=False,
                )
            except Exception as err:
                # The result is not known (for example a timeout after the
                # tenant wrote the list), so read the profile again and
                # send only what is not on it. Adding a value that is
                # already there would create a duplicate.
                self.logger.info(
                    f"{self.log_prefix}: Could not share the indicators to "
                    f"destination profile '{profile_name}' in one request. "
                    "They will be shared 10 at a time.",
                    details=str(err),
                )
                on_profile = self._get_destination_profile_values(
                    profile_id, profile_name, headers, tenant_name,
                    verify, proxies,
                )
                if on_profile is None:
                    return [], invalid, ipv6_iocs, chunk + remaining
                written = [v for v in chunk if v in on_profile]
                left = [v for v in chunk if v not in on_profile]
                return written, invalid, ipv6_iocs, left + remaining
            if response.status_code in [200, 201]:
                msg = (
                    f"Successfully shared {len(chunk)} indicator(s) to "
                    f"destination profile '{profile_name}' in one request."
                )
                if remaining:
                    msg += (
                        f" The remaining {len(remaining)} indicator(s) "
                        "will be shared 10 at a time because of the 10 MB "
                        "request limit."
                    )
                self.logger.info(f"{self.log_prefix}: {msg}")
                return chunk, invalid, ipv6_iocs, remaining
            response_text = getattr(response, "text", str(response))
            if (
                attempt == 0
                and response.status_code in [400, 422]
                and not self.is_limit_error(response_text)
            ):
                try:
                    response_json = response.json()
                except Exception:
                    response_json = {}
                bad, bad_ipv6 = self._extract_invalid_destination_values(
                    response_json if isinstance(response_json, dict) else {},
                    list(existing_values) + chunk,
                )
                bad_set = set(bad)
                # Remove the refused new values and try once more, as the
                # 10-at-a-time requests do. A refused existing value
                # cannot be removed here.
                if bad and bad_set.issubset(set(chunk)):
                    invalid.extend(bad)
                    ipv6_iocs.extend(bad_ipv6)
                    chunk = [v for v in chunk if v not in bad_set]
                    if not chunk:
                        return [], invalid, ipv6_iocs, remaining
                    continue
            break
        # The tenant refused the request, so nothing was written. Share
        # the values 10 at a time, which handles limits, pending changes
        # and errors as before.
        self.logger.info(
            f"{self.log_prefix}: Could not share the indicators to "
            f"destination profile '{profile_name}' in one request. They "
            "will be shared 10 at a time.",
            details=response_text,
        )
        return [], invalid, ipv6_iocs, chunk + remaining

    def _get_destination_profile_values(
        self,
        profile_id: str,
        profile_name: str,
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict,
    ) -> Optional[set]:
        """Read the values of one destination profile.

        Args:
            profile_id (str): ID of the destination profile.
            profile_name (str): Name of the destination profile.
            headers (Dict): HTTP headers for the API request.
            tenant_name (str): Name of the Netskope tenant.
            verify (bool): Whether to verify SSL certificates.
            proxies (dict): Proxy configuration for the API request.

        Returns:
            Optional[set]: The values, or None if they could not be read.
        """
        logger_msg = (
            f"fetching the values of destination profile '{profile_name}'"
        )
        try:
            response = self.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_DESTINATION_PROFILE_BY_ID"].format(
                    tenant_name, profile_id
                ),
                method="get",
                error_codes=["CTE_1058", "CTE_1058"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=verify,
                proxies=proxies,
                is_handle_error_required=False,
            )
            if response.status_code == 200:
                return set(response.json().get("values") or [])
        except Exception as err:
            self.logger.debug(
                f"{self.log_prefix}: Could not read the values of "
                f"destination profile '{profile_name}'. Error: {err}"
            )
        return None

    def _apply_pending_changes(
        self,
        profile_id: str,
        tenant_name: str,
        headers: dict,
        verify: bool,
        proxies: dict,
    ) -> tuple[bool, dict]:
        """Apply pending changes to a destination profile.

        Args:
            profile_id (str): ID of the destination profile.

        Returns:
            bool: True if pending changes were applied successfully,\
                False otherwise.
            dict: Deploy changes response
        """
        logger_msg = (
            "applying pending changes"
        )
        payload = {
            "ids": [
                profile_id
            ]
        }
        deploy_response = {}
        try:
            deploy_response = self.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_DESTINATION_PROFILE_DEPLOY"].format(
                    tenant_name
                ),
                method="post",
                json=payload,
                error_codes=["CTE_1062", "CTE_1062"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=verify,
                proxies=proxies,
            )
            if deploy_response and isinstance(deploy_response, dict):
                resp_id = deploy_response.get("applied", [])
                if resp_id and len(resp_id) > 0 and resp_id[0] == profile_id:
                    return True, deploy_response
            return False, deploy_response
        except Exception as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while {logger_msg}. "
                    f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            return False, deploy_response

    def _validate_destination_profile_indicator(
        self,
        indicator_value: str,
        match_type: str
    ) -> bool:
        """
        Validate destination profile indicators based on match type.

        Args:
            indicators: List of indicator values to validate
            match_type: Match type - "sensitive", "insensitive", or "regex"

        Returns:
            Tuple of (valid_indicators, invalid_indicators)
        """
        # For regex match type, accept all non-empty strings
        if match_type == "regex":
            return True

        # For exact match types, validate format
        if match_type not in ["sensitive", "insensitive"]:
            return True

        exact_match_pattern = re.compile(
            DESTINATION_PROFILE_EXACT_MATCH_PATTERN
        )

        # Check for schemes (not allowed)
        if (
            indicator_value.startswith('http://')
            or indicator_value.startswith('https://')
        ):
            return False

        # Check for port ranges (not allowed)
        if re.search(r':[0-9]+-[0-9]+', indicator_value):
            return False

        # Validate RANGE notation - start IP must be < end IP
        if indicator_value.startswith('RANGE:'):
            range_match = re.match(
                r'RANGE:((?:\d{1,3}\.){3}\d{1,3})-((?:\d{1,3}\.){3}\d{1,3})',  # noqa
                indicator_value
            )
            if range_match:
                start_ip = range_match.group(1)
                end_ip = range_match.group(2)
                try:
                    start_ip_obj = ipaddress.IPv4Address(start_ip)
                    end_ip_obj = ipaddress.IPv4Address(end_ip)
                    if start_ip_obj >= end_ip_obj:
                        return False
                except ValueError:
                    return False

        # Validate against pattern
        if not exact_match_pattern.match(indicator_value):
            return False

        return True

    @staticmethod
    def parse_custom_protocols(
        custom_protocols: str,
    ) -> Tuple[List[str], List[str]]:
        """Split the comma-separated custom protocol names.

        Each name is the scheme only (for example ``hxxp``), without the
        ``://`` part. Names are lower-cased and de-duplicated.

        Args:
            custom_protocols (str): Comma-separated protocol names.

        Returns:
            Tuple[List[str], List[str]]: (valid_protocols,
                invalid_protocols). Empty entries are ignored.
        """
        valid, invalid = [], []
        if not isinstance(custom_protocols, str):
            return valid, invalid
        for item in custom_protocols.split(","):
            item = item.strip()
            if not item:
                continue
            if not re.match(REGEX_FOR_URL_SCHEME, item):
                invalid.append(item)
                continue
            item = item.lower()
            if item not in valid:
                valid.append(item)
        return valid, invalid

    def build_sanitize_protocol_pattern(
        self,
        sanitize_protocols,
        custom_protocols: str = "",
    ) -> Optional[Pattern]:
        """Build the regex that strips the selected protocols from a value.

        Args:
            sanitize_protocols (list): Selected "Sanitize Protocol" values.
            custom_protocols (str, optional): Comma-separated names from
                "Sanitize URL with Custom Protocol". Used only when
                "Custom Protocol" is selected. Defaults to "".

        Returns:
            Optional[Pattern]: Compiled pattern that matches the leading
                ``<protocol>://``, or None when sanitization is disabled
                (nothing selected). With "Any", the pattern matches a
                leading ``<protocol>://`` of any protocol name.
        """
        if not sanitize_protocols or not isinstance(
            sanitize_protocols, (list, tuple, set)
        ):
            return None
        if SANITIZE_PROTOCOL_ANY in sanitize_protocols:
            return re.compile(REGEX_FOR_ANY_PROTOCOL_PREFIX)
        protocols = [
            protocol
            for protocol in sanitize_protocols
            if protocol != SANITIZE_PROTOCOL_CUSTOM
        ]
        if SANITIZE_PROTOCOL_CUSTOM in sanitize_protocols:
            custom, _ = self.parse_custom_protocols(custom_protocols)
            protocols.extend(custom)
        protocols = list(dict.fromkeys(p.lower() for p in protocols))
        if not protocols:
            return None
        return re.compile(
            r"^(?:" + "|".join(re.escape(p) for p in protocols) + r")://",
            re.IGNORECASE,
        )

    @staticmethod
    def strip_protocol(value: str, pattern: Optional[Pattern]) -> str:
        """Strip the leading protocol (``<protocol>://``) from a value.

        Only a protocol at the start of the value, and its ``://``, is
        removed. The rest of the value, including its case, path and
        query, is kept as it is. A value that does not start with a
        protocol is not changed.

        Args:
            value (str): Indicator value.
            pattern (Optional[Pattern]): Pattern from
                ``build_sanitize_protocol_pattern``. None means no change.

        Returns:
            str: The value without its leading protocol.
        """
        if pattern is None or not isinstance(value, str):
            return value
        return pattern.sub("", value, count=1)

    def sanitize_value(
        self, value: str, pattern: Optional[Pattern], is_url: bool
    ) -> str:
        """Sanitize a URL value before it is shared to a Destination Profile.

        Only URL indicators are sanitized: the leading protocol is removed
        (see ``strip_protocol``), then the trailing '/' (for example
        'https://bad.com/' becomes 'bad.com'), unless the value has a
        query string or fragment, where a final '/' belongs to them.
        Values of other indicator types are returned unchanged. Nothing is
        changed when "Sanitize Protocol" is empty.

        Args:
            value (str): Indicator value.
            pattern (Optional[Pattern]): Pattern from
                ``build_sanitize_protocol_pattern``. None means no change.
            is_url (bool): True when the indicator type is URL.

        Returns:
            str: The sanitized value.
        """
        if pattern is None or not is_url or not isinstance(value, str):
            return value
        value = self.strip_protocol(value, pattern)
        if "?" not in value and "#" not in value:
            value = value.rstrip("/")
        return value

    def calculate_destination_profile_capacity(
        self,
        profiles: Dict[str, Dict],
        target_profile_name: str,
        match_type: str,
        indicators_count: int,
        exact_profile_limit: int = DESTINATION_PROFILE_EXACT_PER_PROFILE_LIMIT,
        tenant_total_limit: int = DESTINATION_PROFILE_EXACT_TOTAL_LIMIT,
        regex_total_limit: int = DESTINATION_PROFILE_REGEX_TOTAL_LIMIT,
    ) -> Tuple[int, Dict[str, int]]:
        """
        Calculate available capacity for destination profile sharing.

        Args:
            profiles: Dictionary of all destination profiles
            target_profile_name: Name of the profile to share to
            match_type: Type of profile (sensitive/insensitive/regex)
            indicators_count: Number of indicators to share
            exact_profile_limit: Values one exact-type profile can hold
            tenant_total_limit: Values all destination profiles (Exact
                and RegEx) can hold together
            regex_total_limit: Values all regex-type profiles can hold

        Returns:
            Tuple of (max_shareable_count, usage_stats)
            - max_shareable_count: Maximum indicators that can be shared
            - usage_stats: Dictionary with current usage statistics
        """
        # The tenant limit counts the values of every destination
        # profile, Exact and RegEx.
        total_usage = sum(
            profile.get("values_count", 0) for profile in profiles.values()
        )
        total_available = tenant_total_limit - total_usage
        if match_type in ["sensitive", "insensitive"]:
            # Exact-type profile

            target_profile_usage = profiles.get(
                target_profile_name, {}
            ).get("values_count", 0)

            per_profile_available = (
                exact_profile_limit - target_profile_usage
            )

            # Take minimum of both limits
            max_shareable = min(
                total_available,
                per_profile_available,
                indicators_count
            )

            # Ensure non-negative
            max_shareable = max(0, max_shareable)

            usage_stats = {
                "total_available": total_available,
                "profile_available": per_profile_available,
            }

        else:
            # Regex-type profile
            total_regex_usage = sum(
                profile.get("values_count", 0)
                for _, profile in profiles.items()
                if profile.get("type") == "regex"
            )

            total_regex_available = (
                regex_total_limit - total_regex_usage
            )

            max_shareable = min(
                total_available,
                total_regex_available,
                indicators_count
            )

            # Ensure non-negative
            max_shareable = max(0, max_shareable)

            usage_stats = {
                "total_available": total_available,
                "total_regex_available": total_regex_available,
            }

        return max_shareable, usage_stats

    def _extract_invalid_destination_values(
        self, response_json: dict, values: list[str]
    ) -> tuple[list[str], list[str]]:
        """Extract invalid and IPv6 values from API validation errors.

        Args:
            response_json (dict): API response containing validation errors.
            values (list[str]): List of values that were sent to the API.

        Returns:
            tuple[list[str], list[str]]: Tuple of (invalid_values,
                ipv6_iocs).
        """
        errors = response_json.get("validation_errors", [])
        values_len = len(values)
        is_valid_ipv6 = self.is_valid_ipv6

        invalid = []
        ipv6_iocs = []

        for err in errors:
            field = err.get("field")
            if not field:
                continue

            # Fast index extraction
            start = field.rfind("[")
            end = field.rfind("]")
            if start == -1 or end == -1 or end < start:
                continue

            try:
                idx = int(field[start + 1:end])
            except ValueError:
                continue

            if 0 <= idx < values_len:
                val = values[idx]
                invalid.append(val)

                if is_valid_ipv6(val):
                    ipv6_iocs.append(val)

        return invalid, ipv6_iocs

    def return_push_result(
        self,
        success: bool,
        message: str,
        failed_iocs: list = [],
        skipped_iocs: list = [],
    ) -> PushResult:
        """Return a PushResult object with optional failed/skipped IOCs.

        Args:
            success (bool): Whether the push operation was successful.
            message (str): Message describing the push result.
            failed_iocs (list): Indicators that were sent to Netskope and
                rejected (e.g. API returned an error for that value).
            skipped_iocs (list): Indicators the plugin discarded before
                ever attempting to share them (e.g. unsupported type,
                invalid format, size/capacity limit) — core has no other
                way to know about these.

        Returns:
            PushResult: PushResult object with success status, message,
                and optionally failed_iocs/skipped_iocs.
        """
        kwargs = {"success": success, "message": message}
        if failed_iocs and "failed_iocs" in PushResult.model_fields:
            kwargs["failed_iocs"] = failed_iocs
        if skipped_iocs and "skipped_iocs" in PushResult.model_fields:
            kwargs["skipped_iocs"] = skipped_iocs
        return PushResult(**kwargs)

    def is_valid_ipv6(self, address: str) -> bool:
        """Validate if the given address is a valid IPv6 address.

        Args:
            address (str): Address string to validate.

        Returns:
            bool: True if valid IPv6 address, False otherwise.
        """
        try:
            ipaddress.IPv6Address(address)
            return True
        except Exception:
            return False

    def get_configuration_parameters(
        self, configuration: Dict
    ) -> Tuple[str, str, int, str, str]:
        """Extract configuration parameters from configuration dict.

        Args:
            configuration (Dict): Configuration dictionary containing
                plugin settings.

        Returns:
            Tuple[str, str, int, str, str]: Tuple containing
                (is_pull_required, threat_data_type, initial_range,
                enable_tagging, enable_retrohunt).
        """
        is_pull_required = configuration.get("is_pull_required")
        threat_data_type = configuration.get("threat_data_type")
        initial_range = configuration.get("days")
        enable_tagging = configuration.get("enable_tagging")
        enable_retrohunt = configuration.get("enable_retrohunt_and_fp")

        return (
            is_pull_required,
            threat_data_type,
            initial_range,
            enable_tagging,
            enable_retrohunt
        )

    def _parse_security_categories(
        self, raw_categories: List[str],
    ) -> List[Dict]:
        """Parse '<name> (Block|Sinkhole)' strings into payload dicts.

        Returns a list of ``{"name": ..., "action": ...}`` dicts, one
        per input string that matches the expected format. Strings that
        don't match are skipped silently.
        """
        pattern = re.compile(
            r"^(?P<name>.+?)\s*\((?P<action>Block|Sinkhole)\)$"
        )
        parsed: List[Dict] = []
        for category in raw_categories:
            match = pattern.match(category)
            if not match:
                continue
            parsed.append(
                {
                    "name": match.group("name").strip(),
                    "action": match.group("action"),
                }
            )
        return parsed

    def build_dns_profile_create_body(
        self,
        profile_name: str,
        action_params: Dict,
        action_type: str,
    ) -> Dict:
        """Build the POST body for creating a DNS profile with IOCs.

        Returns a skeleton body with an empty ``domain_names`` list in
        the target allow_list/block_list entry. The packer fills in the
        domains.
        """
        list_key = (
            "allow_list"
            if action_type == "add_to_allow_list"
            else "block_list"
        )

        security_categories = self._parse_security_categories(
            action_params.get("dns_security_categories", [])
        )
        has_sinkhole_category = any(
            c["action"] == "Sinkhole" for c in security_categories
        )

        domain_config: Dict = {
            list_key: [
                {
                    "record_types": list(
                        action_params.get("dns_record_types", [])
                    ),
                    "domain_names": [],
                }
            ],
            "security_categories": security_categories,
            "block_all_except_allow_list": (
                action_params.get(
                    "block_all_except_allow_list", "False"
                ) == "True"
            ),
        }

        if has_sinkhole_category:
            sinkhole_ip = action_params.get(
                "sinkhole_ip", ""
            ).strip()
            if sinkhole_ip:
                domain_config["sinkhole_ip"] = sinkhole_ip

        return {
            "name": profile_name,
            "description": action_params.get(
                "new_profile_description", ""
            ).strip(),
            "domain_config": domain_config,
        }

    def build_dns_profile_patch_body(
        self,
        existing_profile: Dict,
        action_params: Dict,
        action_type: str,
    ) -> Dict:
        """Build the PATCH body for an existing DNS profile.

        Includes only the fields that need to change:
        - ``security_categories`` only if the user's parsed selection
          differs (as a set of ``(name, action)`` pairs) from what the
          profile already has. On mismatch the user's full list is
          sent as a replacement.
        - ``sinkhole_ip`` only if the user provided a different value.
        - ``block_all_except_allow_list`` only if the user's selection
          differs from the existing profile's value.
        - The list (``allow_list`` or ``block_list``) being modified;
          the other is omitted entirely.

        For the modified list, if an existing entry has the same set of
        ``record_types`` as the user's selection, the new domains are
        appended to that entry instead of creating a duplicate. The
        target entry is placed last so the packer can keep using
        ``[-1]`` to find it.
        """
        existing_dc = existing_profile.get("domain_config", {})
        patch_dc: Dict = {}

        new_security_categories = self._parse_security_categories(
            action_params.get("dns_security_categories", [])
        )
        existing_security_categories = existing_dc.get(
            "security_categories", []
        )
        new_sc_pairs = {
            (c["name"], c["action"])
            for c in new_security_categories
        }
        existing_sc_pairs = {
            (c.get("name"), c.get("action"))
            for c in existing_security_categories
        }
        if new_sc_pairs != existing_sc_pairs:
            patch_dc["security_categories"] = new_security_categories

        new_sinkhole_ip = action_params.get("sinkhole_ip", "").strip()
        if (
            new_sinkhole_ip
            and new_sinkhole_ip != existing_dc.get("sinkhole_ip", "")
        ):
            patch_dc["sinkhole_ip"] = new_sinkhole_ip

        new_block_all = (
            action_params.get(
                "block_all_except_allow_list", "False"
            ) == "True"
        )
        if new_block_all != existing_dc.get(
            "block_all_except_allow_list", False
        ):
            patch_dc["block_all_except_allow_list"] = new_block_all

        list_key = (
            "allow_list"
            if action_type == "add_to_allow_list"
            else "block_list"
        )
        new_record_types = list(
            action_params.get("dns_record_types", [])
        )
        existing_entries = existing_dc.get(list_key, [])

        target_entry = None
        other_entries: List[Dict] = []
        for entry in existing_entries:
            if (
                target_entry is None
                and set(entry.get("record_types", []))
                == set(new_record_types)
            ):
                target_entry = {
                    "record_types": list(
                        entry.get("record_types", [])
                    ),
                    "domain_names": list(
                        entry.get("domain_names", [])
                    ),
                }
            else:
                other_entries.append(
                    {
                        "record_types": list(
                            entry.get("record_types", [])
                        ),
                        "domain_names": list(
                            entry.get("domain_names", [])
                        ),
                    }
                )

        if target_entry is None:
            target_entry = {
                "record_types": new_record_types,
                "domain_names": [],
            }

        patch_dc[list_key] = other_entries + [target_entry]
        return {"domain_config": patch_dc}

    def pack_domains_within_budget(
        self,
        body: Dict,
        list_key: str,
        candidate_domains: List[str],
        budget_bytes: int,
    ) -> Tuple[List[str], List[str]]:
        """Pack the longest fitting prefix of candidates into body.

        Walks ``candidate_domains`` once, maintaining a running byte
        count of the JSON-encoded body. Each domain's incremental cost
        is its ``json.dumps`` byte length plus 2 bytes for the ``", "``
        separator (only when ``domain_names`` already has at least one
        item). Accepts the first ``K`` candidates that fit and drops
        the rest (first-come-first-served — no cherry-picking smaller
        domains from later in the list). Mutates ``body``'s last
        ``domain_config[list_key]`` entry in place. Runs in O(N) where
        N = len(candidate_domains).

        NOTE: The 2-byte separator constant assumes Python's default
        ``json.dumps`` separators of ``(', ', ': ')``. If anything
        upstream of the API call changes those (for example
        ``indent=2`` or ``separators=(",", ":")``), the byte estimate
        diverges from the actual payload size.
        """
        target_entry = body.get("domain_config", {}).get(
            list_key, []
        )[-1]
        domain_names = target_entry["domain_names"]

        current_size = len(json.dumps(body).encode("utf-8"))
        if current_size > budget_bytes:
            return [], list(candidate_domains)

        item_sep_bytes = 2  # default item separator is ", "
        accepted_count = 0
        for domain in candidate_domains:
            encoded_len = len(json.dumps(domain).encode("utf-8"))
            delta = encoded_len + (
                item_sep_bytes if domain_names else 0
            )
            if current_size + delta > budget_bytes:
                break
            domain_names.append(domain)
            current_size += delta
            accepted_count += 1

        return (
            list(candidate_domains[:accepted_count]),
            list(candidate_domains[accepted_count:]),
        )

    def is_valid_domain_length(self, domain: str) -> bool:
        """Check whether a domain name meets RFC length limits.

        Total length must not exceed 253 characters and each label
        (between dots) must be 1-63 characters.
        """
        if not domain or len(domain) > 253:
            return False
        return all(
            label and len(label) <= 63 for label in domain.split(".")
        )

    def validate_tags_for_private_app(
        self,
        tags_to_push: List[str],
        private_app_name: str
    ) -> Tuple[List[Dict], List[str], int]:
        """Validate and sanitize tags before pushing to a Netskope private app.

        For each tag, the ``<`` and ``>`` characters are replaced with their
        HTML-escaped equivalents (``&lt;`` and ``&gt;``) and the resulting
        length is checked against ``PRIVATE_APP_TAG_MAX_LENGTH``. Tags that
        are empty, exceed the maximum length, or raise an error during
        length computation are skipped and recorded.

        Args:
            tags_to_push (List[str]): Tags to be validated for the private
                app.
            private_app_name (str): Name of the private app the tags will
                be pushed to. Used in error/log messages for context.

        Returns:
            Tuple[List[Dict], List[str], int]: A tuple of
                (valid_tags, skipped_tags, skip_count) where
                ``valid_tags`` is a list of ``{"tag_name": <tag>}`` dicts
                ready to be sent in the API payload, ``skipped_tags`` is
                the list of tag strings that were skipped, and
                ``skip_count`` is the total number of skipped tags
                (including those skipped due to errors).
        """
        valid_tags = []
        skipped_tags = []
        skip_count = 0
        for tag in tags_to_push:
            try:
                tag = tag.replace("<", "&lt;").replace(">", "&gt;")
                tag_length = len(tag)
            except Exception as err:
                self.logger.error(
                    f"{self.log_prefix}: Error occurred while determining"
                    f" length of tag, hence skipped sharing tag {tag} to"
                    f" private app {private_app_name}. Error: {err}."
                )
                skip_count += 1
                continue
            if tag_length == 0 or tag_length > PRIVATE_APP_TAG_MAX_LENGTH:
                skipped_tags.append(tag)
                skip_count += 1
            else:
                valid_tags.append({"tag_name": tag})
        return valid_tags, skipped_tags, skip_count

    # ------------------------------------------------------------------
    # Network profile helpers (Add to Network Profile action)
    # ------------------------------------------------------------------

    @staticmethod
    def is_mask_cidr(value: str) -> bool:
        """Check if a value is a CIDR written with a netmask or hostmask.

        For example '10.0.0.0/255.0.0.0' or '10.0.0.0/0.255.255.255'.
        The Netskope Tenant accepts only a prefix length ('10.0.0.0/8').

        Args:
            value (str): Raw value.

        Returns:
            bool: True if the part after '/' is a mask, not a number.
        """
        value = str(value or "").strip()
        if value.count("/") != 1:
            return False
        prefix = value.split("/", 1)[1]
        if prefix.isascii() and prefix.isdigit():
            return False
        try:
            ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        return True

    @staticmethod
    def format_network_profile_value(value: str) -> Optional[str]:
        """Check a network profile value and return it in the API format.

        A valid value is one of:
        - an IPv4 or IPv6 address, for example '10.50.2.2';
        - an IPv4 or IPv6 CIDR block with a prefix length, for example
          '10.50.0.0/12'. A netmask or hostmask CIDR such as
          '10.0.0.0/255.0.0.0' is not valid: the Netskope Tenant refuses it;
        - an IPv4 or IPv6 range 'start-end' where both ends are the same
          IP version and start is lower than end, for example
          '10.0.0.0-10.0.0.240'. Spaces around '-' are removed.

        The value must also fit in MAX_NETWORK_PROFILE_VALUE_LENGTH.

        Args:
            value (str): Raw value.

        Returns:
            Optional[str]: The value to send, or None if it is not valid.
        """
        value = str(value or "").strip()
        if not value:
            return None
        formatted = None
        if "/" in value:
            if NetskopeThreatExchangeHelper.is_mask_cidr(value):
                return None
            try:
                ipaddress.ip_network(value, strict=False)
                formatted = value
            except ValueError:
                return None
        elif "-" in value:
            parts = value.split("-")
            if len(parts) != 2:
                return None
            start, end = parts[0].strip(), parts[1].strip()
            try:
                start_ip = ipaddress.ip_address(start)
                end_ip = ipaddress.ip_address(end)
            except ValueError:
                return None
            if (
                start_ip.version != end_ip.version
                or int(start_ip) >= int(end_ip)
            ):
                return None
            formatted = f"{start}-{end}"
        else:
            try:
                ipaddress.ip_address(value)
                formatted = value
            except ValueError:
                return None
        if len(formatted) > MAX_NETWORK_PROFILE_VALUE_LENGTH:
            return None
        return formatted

    @staticmethod
    def is_network_profile_comment(value: str) -> bool:
        """Check whether a network profile value is a comment.

        Args:
            value (str): Profile value.

        Returns:
            bool: True when the value starts with '#' or ';'.
        """
        return str(value or "").strip().startswith(
            NETWORK_PROFILE_COMMENT_PREFIXES
        )

    @staticmethod
    def is_network_profile_placeholder(
        value: str, default_value: str = ""
    ) -> bool:
        """Check whether a value is the placeholder this plugin writes.

        The placeholder is written when a retraction would leave a profile
        empty. Both the configured Default Value and the built-in default
        are matched, so a placeholder written before the parameter was
        changed is still found.

        Args:
            value (str): Profile value.
            default_value (str): Default Value of the action.

        Returns:
            bool: True when the value is the placeholder.
        """
        stripped = str(value or "").strip()
        if not stripped:
            return False
        return stripped in {
            str(default_value or "").strip()
            or NETWORK_PROFILE_EMPTY_PLACEHOLDER,
            NETWORK_PROFILE_EMPTY_PLACEHOLDER,
        }

    def ordered_network_profile_group(
        self,
        profiles: Dict,
        base_name: str,
        default_value: str = "",
    ) -> List[Dict]:
        """Get the profiles of a roll-over group, ordered by number.

        A group is the profile the action names ('<name>', number 1) and
        its roll-over profiles '<name> 2', '<name> 3' and so on. The name
        is matched exactly, with case. Any profile named like a roll-over
        profile of the group is treated as part of it.

        Args:
            profiles (Dict): Profile name to profile details, with values.
            base_name (str): Name of the profile the action names.
            default_value (str): Default Value of the action, so the
                placeholder can be told apart from real values.

        Returns:
            List[Dict]: {name, id, number, values, real_values, status}
                for each profile. 'real_values' leaves out this plugin's
                placeholder. An operator's comment counts as a real value,
                because it uses a value slot.
        """
        if not base_name:
            return []
        pattern = re.compile(rf"^{re.escape(base_name)}(?: (\d+))?\Z")
        members = []
        for name, details in (profiles or {}).items():
            match = pattern.match(str(name))
            if not match:
                continue
            number = int(match.group(1)) if match.group(1) else 1
            if match.group(1) and number < 2:
                # '<name> 0' or '<name> 1' is not a roll-over profile.
                continue
            values = [
                str(value)
                for value in (details or {}).get("values") or []
                if value
            ]
            members.append(
                {
                    "name": name,
                    "id": str((details or {}).get("id", "") or ""),
                    "number": number,
                    "values": values,
                    "real_values": [
                        value
                        for value in values
                        if not self.is_network_profile_placeholder(
                            value, default_value
                        )
                    ],
                    "status": (details or {}).get("status", ""),
                }
            )
        members.sort(key=lambda member: member["number"])
        return members

    @staticmethod
    def is_network_profile_count_error(response_text: str) -> bool:
        """Check whether an error says the tenant has its most profiles.

        Args:
            response_text (str): Response body.

        Returns:
            bool: True when the body says no more network profiles can be
                created.
        """
        lowered = str(response_text or "").lower()
        return any(
            re.search(pattern, lowered)
            for pattern in NETWORK_PROFILE_COUNT_ERROR_PATTERNS
        )

    def delete_network_profile(
        self,
        profile_id: str,
        profile_name: str,
        status: str,
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict,
        apply_pending_changes: str = "No",
    ) -> str:
        """Delete a network profile.

        A 409 means the profile has pending changes or a policy uses it.
        When the profile has pending changes and Apply Pending Changes is
        'Yes', the changes are applied and the delete is tried once more.
        Any other 409 is taken as "a policy uses it".

        Args:
            profile_id (str): Network profile ID.
            profile_name (str): Network profile name, for logs.
            status (str): Status of the profile from the last fetch.
            headers (Dict): Request headers with the API token.
            tenant_name (str): Netskope tenant URL.
            verify (bool): SSL verification.
            proxies (dict): Proxy settings.
            apply_pending_changes (str): 'Yes' or 'No'.

        Returns:
            str: 'deleted', 'pending' (the tenant staged the delete),
                'in_use' (refused, for example a policy uses it) or
                'failed'.
        """
        url = URLS["V2_NETWORK_PROFILE_BY_ID"].format(tenant_name, profile_id)
        logger_msg = f"deleting network profile '{profile_name}'"
        has_pending_changes = str(status or "").startswith("pending")
        for attempt in range(2):
            try:
                response = self.api_helper(
                    logger_msg=logger_msg,
                    url=url,
                    method="delete",
                    error_codes=["CTE_1070", "CTE_1070"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=verify,
                    proxies=proxies,
                    is_handle_error_required=False,
                )
            except Exception as err:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Error occurred while "
                        f"{logger_msg}. Error: {err}"
                    ),
                    details=str(traceback.format_exc()),
                    resolution=(
                        f"Delete the network profile '{profile_name}' on "
                        "the Netskope Tenant if it is no longer needed."
                    ),
                )
                return "failed"
            status_code = response.status_code
            if status_code in [200, 201, 204, 404]:
                return "deleted"
            if status_code == 202:
                return "pending"
            if status_code == 409:
                if (
                    attempt == 0
                    and has_pending_changes
                    and apply_pending_changes == "Yes"
                    and self.deploy_network_profile(
                        profile_id=profile_id,
                        headers=headers,
                        tenant_name=tenant_name,
                        verify=verify,
                        proxies=proxies,
                    )
                ):
                    continue
                return "in_use"
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while {logger_msg}. "
                    f"Received status code {status_code}."
                ),
                details=str(getattr(response, "text", response)),
                resolution=(
                    "Check that the V2 API token has access to the "
                    "/api/v2/profiles/networks endpoint. Delete the network "
                    f"profile '{profile_name}' on the Netskope Tenant if it "
                    "is no longer needed."
                ),
            )
            return "failed"
        return "in_use"

    def fit_network_profile_values(
        self, values: List[str], base_body: Dict
    ) -> Tuple[List[str], List[str]]:
        """Split values into the part that fits one request and the rest.

        Args:
            values (List[str]): Values to add, in order.
            base_body (Dict): Request body without these values (for
                example {"values": [values the profile keeps]}).

        Returns:
            Tuple[List[str], List[str]]: (values that fit, the rest).
        """
        budget = (
            NETWORK_PROFILE_PAYLOAD_LIMIT
            - NETWORK_PROFILE_PAYLOAD_SAFETY_BUFFER
        )
        base_size = len(json.dumps(base_body).encode("utf-8"))
        return self.split_values_within_budget(values, base_size, budget)

    def pack_network_profile_values(
        self, values: List[str], per_profile_limit: int
    ) -> List[List[str]]:
        """Split values into profile-sized groups.

        Each group holds at most 'per_profile_limit' values and fits one
        request body, whichever comes first.

        Args:
            values (List[str]): Values, in order.
            per_profile_limit (int): Values one profile can hold.

        Returns:
            List[List[str]]: The groups, in order.
        """
        limit = max(1, per_profile_limit)
        chunks = []
        rest = list(values)
        while rest:
            fit, _ = self.fit_network_profile_values(
                rest[:limit], {"values": []}
            )
            if not fit:
                fit = rest[:1]
            chunks.append(fit)
            rest = rest[len(fit):]
        return chunks

    @staticmethod
    def split_values_within_budget(
        values: List[str], base_size: int, budget: int
    ) -> Tuple[List[str], List[str]]:
        """Split values into the part that fits a request body and the rest.

        Args:
            values (List[str]): Values in the order they should be sent.
            base_size (int): Size in bytes of the body without any values.
            budget (int): Largest body size in bytes.

        Returns:
            Tuple[List[str], List[str]]: (values that fit, the rest).
        """
        current_size = base_size
        for index, value in enumerate(values):
            # Quoted JSON string plus the separator.
            value_size = len(json.dumps(value).encode("utf-8")) + 2
            if current_size + value_size > budget:
                return values[:index], values[index:]
            current_size += value_size
        return list(values), []

    def deploy_network_profile(
        self,
        profile_id: str,
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict,
    ) -> bool:
        """Apply the pending changes of a network profile.

        Args:
            profile_id (str): Network profile ID.
            headers (Dict): Request headers with the API token.
            tenant_name (str): Netskope tenant URL.
            verify (bool): SSL verification.
            proxies (dict): Proxy settings.

        Returns:
            bool: True when the tenant reports the profile as applied.
        """
        logger_msg = (
            f"applying pending changes for network profile ID {profile_id}"
        )
        try:
            response = self.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_NETWORK_PROFILE_DEPLOY"].format(tenant_name),
                method="post",
                json={"ids": [profile_id]},
                error_codes=["CTE_1069", "CTE_1069"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=verify,
                proxies=proxies,
                is_handle_error_required=False,
            )
            if response.status_code not in [200, 201]:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Error occurred while "
                        f"{logger_msg}. Received status code "
                        f"{response.status_code}."
                    ),
                    details=str(response.text),
                    resolution=(
                        "Check that the V2 API token has access to the "
                        "/api/v2/profiles/networks/deploy endpoint, or apply "
                        "the pending changes on the Netskope Tenant."
                    ),
                )
                return False
            applied = (response.json() or {}).get("applied", []) or []
            return str(profile_id) in [str(item) for item in applied]
        except Exception as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while {logger_msg}. "
                    f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
                resolution=(
                    "Check that the Netskope Tenant is reachable, or apply "
                    "the pending changes on the Netskope Tenant."
                ),
            )
            return False

    def send_network_profile_request(
        self,
        url: str,
        method: str,
        body: Dict,
        profile_id: str,
        profile_name: str,
        logger_msg: str,
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict,
        apply_pending_changes: str = "No",
        error_code: str = "CTE_1068",
    ) -> Tuple[str, object]:
        """Send one network profile write request.

        When the profile has pending changes (409) and Apply Pending
        Changes is 'Yes', the changes are applied and the request is sent
        once more.

        Args:
            url (str): Request URL.
            method (str): HTTP method.
            body (Dict): JSON body.
            profile_id (str): Network profile ID ('' when creating).
            profile_name (str): Network profile name, for logs.
            logger_msg (str): What the request does, for logs.
            headers (Dict): Request headers with the API token.
            tenant_name (str): Netskope tenant URL.
            verify (bool): SSL verification.
            proxies (dict): Proxy settings.
            apply_pending_changes (str): 'Yes' or 'No'.
            error_code (str): Error code for logs.

        Returns:
            Tuple[str, object]: (outcome, response). The outcome is 'ok',
                'pending' (pending changes not applied), 'limit' (a tenant
                limit is reached), 'invalid' (400/422, the caller can read
                the bad values from the response) or 'error'.
        """
        response = None
        for attempt in range(2):
            response = self.api_helper(
                logger_msg=logger_msg,
                url=url,
                method=method,
                json=body,
                error_codes=[error_code, error_code],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=verify,
                proxies=proxies,
                is_handle_error_required=False,
            )
            status_code = response.status_code
            response_text = (
                response.text if hasattr(response, "text") else str(response)
            )
            if status_code in [200, 201]:
                return "ok", response
            if (
                status_code == 409
                and PENDING_CHANGES_DETECTED in response_text
            ):
                if apply_pending_changes == "Yes" and attempt == 0:
                    self.logger.info(
                        f"{self.log_prefix}: Network profile "
                        f"'{profile_name}' has pending changes. Applying "
                        "the pending changes and trying again."
                    )
                    if self.deploy_network_profile(
                        profile_id=profile_id,
                        headers=headers,
                        tenant_name=tenant_name,
                        verify=verify,
                        proxies=proxies,
                    ):
                        continue
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Could not apply the pending "
                            f"changes of network profile '{profile_name}'."
                        ),
                        details=response_text,
                        resolution=(
                            "Apply the pending changes of network profile "
                            f"'{profile_name}' on the Netskope Tenant."
                        ),
                    )
                    return "pending", response
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Network profile "
                        f"'{profile_name}' has pending changes, so the "
                        "indicators were not changed on it."
                    ),
                    details=response_text,
                    resolution=(
                        "Set 'Apply Pending Changes' to 'Yes' in the action, "
                        "or apply the pending changes of network profile "
                        f"'{profile_name}' on the Netskope Tenant."
                    ),
                )
                return "pending", response
            if self.is_limit_error(response_text):
                return "limit", response
            if status_code in [400, 422]:
                return "invalid", response
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while {logger_msg}. "
                    f"Received status code {status_code}."
                ),
                details=response_text,
                resolution=(
                    "Check that the Netskope Tenant is reachable, that the V2 "
                    "API token has access to the /api/v2/profiles/networks "
                    f"endpoint and that network profile '{profile_name}' "
                    "still exists on the Netskope Tenant."
                ),
            )
            return "error", response
        return "error", response

    def _log_network_limit_error(self, profile_name: str, response) -> None:
        """Log that the tenant refused values because a limit is reached.

        Args:
            profile_name (str): Network profile name.
            response: API response.
        """
        self.logger.error(
            message=(
                f"{self.log_prefix}: The Netskope Tenant refused more values "
                f"for network profile '{profile_name}' because a limit is "
                "reached."
            ),
            details=str(getattr(response, "text", response)),
            resolution=(
                "Check that 'Value Limit per Profile' and 'Value Limit per "
                "Tenant' in the action match the limits of your Netskope "
                "Tenant."
            ),
        )

    def _log_network_invalid_error(
        self, profile_name: str, response, values: List[str]
    ) -> None:
        """Log that the tenant refused the values of a request.

        Args:
            profile_name (str): Network profile name.
            response: API response.
            values (List[str]): Values that were sent.
        """
        # Keep indicator values out of the log: the tenant names the refused
        # value in its message, so it is masked in the details.
        details = str(getattr(response, "text", response))
        for value in self._invalid_values_from_response(response, values):
            details = re.sub(
                r"(?<![\w.:/%-])" + re.escape(value) + r"(?![\w.:/%-])",
                "<refused value>",
                details,
            )
        self.logger.error(
            message=(
                f"{self.log_prefix}: The Netskope Tenant refused the values "
                f"for network profile '{profile_name}', so none of the "
                f"{len(values)} value(s) in the request were written."
            ),
            details=details,
            resolution=(
                "Find the indicators marked as failed for this destination "
                "in Threat Exchange > Threat IoCs, then remove the refused "
                "value from the source or exclude it from the sharing rule."
            ),
        )

    def _invalid_values_from_response(
        self, response, values: List[str]
    ) -> List[str]:
        """Get the values a 400/422 response names as invalid.

        Used to mask those values in the log details.

        The network profile API names one bad value in the message, either
        by its index ("invalid format: operation.values[1] is not a valid
        network profile value") or by the value itself ("invalid format:
        failed to parse cidr: invalid CIDR address: 10.0.0.0/255.0.0.0").
        A 'validation_errors' list is read as well.

        Args:
            response: API response.
            values (List[str]): Values that were sent.

        Returns:
            List[str]: Values the response names as invalid.
        """
        try:
            response_json = response.json()
        except Exception as err:
            self.logger.debug(
                f"{self.log_prefix}: Could not read the refused values from "
                f"the Netskope Tenant response. Error: {err}"
            )
            return []
        if not isinstance(response_json, dict):
            return []
        invalid, _ = self._extract_invalid_destination_values(
            response_json, values
        )
        message = str(response_json.get("message", ""))
        for index in re.findall(r"values\[(\d+)\]", message):
            index = int(index)
            if 0 <= index < len(values) and values[index] not in invalid:
                invalid.append(values[index])
        if not invalid and message:
            # The full-list PATCH and the create name the bad value in the
            # text instead, for example "invalid format: failed to parse
            # cidr: invalid CIDR address: 10.0.0.0/255.0.0.0". Match a sent
            # value only as a whole token, so '10.0.0.1' does not match
            # inside '10.0.0.10'.
            for value in dict.fromkeys(values):
                if re.search(
                    r"(?<![\w.:/%-])" + re.escape(value) + r"(?![\w.:/%-])",
                    message,
                ):
                    invalid.append(value)
        return invalid

    def create_network_profile(
        self,
        profile_name: str,
        description: str,
        values: List[str],
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict,
    ) -> Dict:
        """Create a network profile with as many values as fit one request.

        Args:
            profile_name (str): Name of the new profile.
            description (str): Description of the new profile.
            values (List[str]): Values the profile should hold.
            headers (Dict): Request headers with the API token.
            tenant_name (str): Netskope tenant URL.
            verify (bool): SSL verification.
            proxies (dict): Proxy settings.

        Returns:
            Dict: {'outcome', 'profile_id', 'sent', 'overflow',
                'count_error'}. 'sent' are the values in the new profile,
                'overflow' the values that did not fit the request (they go
                into the next profile), and 'count_error' is True when the
                tenant refused because it already has its most network
                profiles. If the tenant refuses a value, the profile is not
                created and none of the values are sent again.
        """
        budget = (
            NETWORK_PROFILE_PAYLOAD_LIMIT
            - NETWORK_PROFILE_PAYLOAD_SAFETY_BUFFER
        )
        base_size = len(
            json.dumps(
                {
                    "name": profile_name,
                    "description": description,
                    "values": [],
                }
            ).encode("utf-8")
        )
        chunk, overflow = self.split_values_within_budget(
            values, base_size, budget
        )
        if not chunk and values:
            chunk, overflow = values[:1], values[1:]
        result = {
            "outcome": "error",
            "profile_id": "",
            "sent": [],
            "overflow": overflow,
            "count_error": False,
        }
        logger_msg = f"creating network profile '{profile_name}'"
        self.logger.info(
            f"{self.log_prefix}: Creating network profile '{profile_name}' "
            f"with {len(chunk)} value(s)."
        )
        outcome, response = self.send_network_profile_request(
            url=URLS["V2_NETWORK_PROFILE"].format(tenant_name),
            method="post",
            body={
                "name": profile_name,
                "description": description,
                "values": chunk,
            },
            profile_id="",
            profile_name=profile_name,
            logger_msg=logger_msg,
            headers=headers,
            tenant_name=tenant_name,
            verify=verify,
            proxies=proxies,
            error_code="CTE_1067",
        )
        if outcome == "invalid":
            # The values are not sent again without the refused one: the
            # whole request fails, as in the CRE Netskope plugin.
            self._log_network_invalid_error(profile_name, response, chunk)
        elif outcome == "limit":
            response_text = str(getattr(response, "text", response))
            if self.is_network_profile_count_error(response_text):
                result["count_error"] = True
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: The Netskope Tenant refused to "
                        f"create network profile '{profile_name}' because it "
                        "already has its most network profiles."
                    ),
                    details=response_text,
                    resolution=(
                        "Delete network profiles that are not used on the "
                        "Netskope Tenant."
                    ),
                )
            else:
                self._log_network_limit_error(profile_name, response)
        result["outcome"] = outcome
        if outcome != "ok":
            return result
        try:
            result["profile_id"] = str(
                (response.json() or {}).get("id", "") or ""
            )
        except Exception as err:
            self.logger.debug(
                f"{self.log_prefix}: Could not read the ID of the new network "
                f"profile '{profile_name}' from the response. Error: {err}"
            )
            result["profile_id"] = ""
        result["sent"] = chunk
        self.logger.info(
            f"{self.log_prefix}: Successfully created network profile "
            f"'{profile_name}' with {len(chunk)} value(s)."
        )
        return result

    def replace_network_profile_values(
        self,
        profile_id: str,
        profile_name: str,
        values: List[str],
        headers: Dict,
        tenant_name: str,
        verify: bool,
        proxies: dict,
        apply_pending_changes: str = "No",
    ) -> str:
        """Write the full value list of a network profile in one request.

        The request replaces every value of the profile, so 'values' must
        hold everything the profile should keep. If the tenant refuses a
        value, the whole request fails and nothing is written.

        Args:
            profile_id (str): Network profile ID.
            profile_name (str): Network profile name.
            values (List[str]): All values the profile should hold. Must
                not be empty.
            headers (Dict): Request headers with the API token.
            tenant_name (str): Netskope tenant URL.
            verify (bool): SSL verification.
            proxies (dict): Proxy settings.
            apply_pending_changes (str): 'Yes' or 'No'.

        Returns:
            str: Outcome, as returned by send_network_profile_request.
        """
        outcome, response = self.send_network_profile_request(
            url=URLS["V2_NETWORK_PROFILE_BY_ID"].format(
                tenant_name, profile_id
            ),
            method="patch",
            body={"values": values},
            profile_id=profile_id,
            profile_name=profile_name,
            logger_msg=(
                f"updating the values of network profile '{profile_name}'"
            ),
            headers=headers,
            tenant_name=tenant_name,
            verify=verify,
            proxies=proxies,
            apply_pending_changes=apply_pending_changes,
            error_code="CTE_1070",
        )
        if outcome == "limit":
            self._log_network_limit_error(profile_name, response)
        elif outcome == "invalid":
            self._log_network_invalid_error(profile_name, response, values)
        return outcome
