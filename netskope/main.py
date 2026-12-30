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

Netskope Plugin implementation to push and pull the data from Netskope Tenant.
"""

import datetime
import ipaddress
import json
import re
import traceback
from typing import Dict, List, Optional, Pattern, Set, Tuple, Union, Literal

from netskope.common.utils import (
    AlertsHelper,
    resolve_secret,
)
from netskope.common.utils.handle_exception import (
    handle_status_code,
)
from netskope.common.utils.plugin_provider_helper import PluginProviderHelper
from netskope.integrations.cte.models import (
    Indicator,
    IndicatorGenerator,
    IndicatorType,
    SeverityType,
    TagIn,
)
from netskope.integrations.cte.models.business_rule import (
    Action,
    ActionWithoutParams,
)
from netskope.integrations.cte.plugin_base import (
    PluginBase,
    PushResult,
    ValidationResult,
)
from netskope.integrations.cte.utils import TagUtils

from .utils.helper import (
    NetskopeThreatExchangeException,
    NetskopeThreatExchangeHelper,
)
from .utils.constants import (
    NETWORK_PROFILE_ROLL_OVER_SUFFIX_LENGTH,
    SKIP_EXCESS_IPS_OPTIONS,
    MAX_URL_LIST_RETRACTION_SIZE_MB,
    CUSTOM_SEPARATOR,
    REGEX_FOR_DOMAIN,
    REGEX_FOR_URL,
    REGEX_FOR_IPV4_RANGE,
    REGEX_HOST,
    BATCH_SIZE,
    DEFAULT_URL_LIST_COUNT_LIMIT,
    DEFAULT_FILE_HASH_COUNT_LIMIT,
    DEFAULT_PRIVATE_APP_HOST_LIMIT,
    DEFAULT_DNS_PROFILE_SIZE_MB,
    MAX_DNS_PROFILE_SIZE_MB,
    DESTINATION_PROFILE_EXACT_TOTAL_LIMIT,
    DESTINATION_PROFILE_EXACT_PER_PROFILE_LIMIT,
    DESTINATION_PROFILE_REGEX_TOTAL_LIMIT,
    NETWORK_PROFILE_PER_PROFILE_LIMIT,
    NETWORK_PROFILE_TENANT_TOTAL_LIMIT,
    MAX_NETWORK_PROFILE_NAME_LENGTH,
    MAX_NETWORK_PROFILE_DESC_LENGTH,
    MAX_NETWORK_PROFILE_VALUE_LENGTH,
    NETWORK_PROFILE_NAME_FORBIDDEN_CHARS,
    NETWORK_PROFILE_COMMENT_PREFIXES,
    NETWORK_PROFILE_EMPTY_PLACEHOLDER,
    NETWORK_PROFILE_STATUS_PENDING_DELETE,
    URLS,
    MODULE_NAME,
    PLUGIN_NAME,
    PLUGIN_VERSION,
    PRIVATE_APP_TAG_MAX_LENGTH,
    MAX_QUERY_INDICATORS,
    RETRACTION,
    BYTES_TO_MB,
    DNS_PROFILE_PAYLOAD_SAFETY_BUFFER,
    MAX_DNS_PROFILE_DESC_LENGTH,
    MAX_DNS_PROFILE_NAME_LENGTH,
    MAX_PROFILE_NAME_LENGTH,
    MAX_PROFILE_DESC_LENGTH,
    VALIDATION_ERROR_MSG,
    MAX_INITIAL_RANGE,
    ENABLE_POLLING_OPTIONS,
    ENABLE_TAGGING_OPTIONS,
    TYPES_OF_THREATS_OPTIONS,
    EMPTY_ERROR_MESSAGE,
    TYPE_ERROR_MESSAGE,
    INVALID_VALUE_ERROR_MESSAGE,
    URL_LIST_TYPE_OPTIONS,
    PROTOCOL_OPTIONS,
    USE_PUBLISHER_OPTIONS,
    MATCH_TYPE_OPTIONS,
    DNS_PROFILE_ACTION_TYPE_OPTIONS,
    BLOCK_ALL_EXCEPT_ALLOW_LIST_OPTIONS,
    DUPLICATE_FILE_HASH_REQUEST,
    SANITIZE_PROTOCOL_ANY,
    SANITIZE_PROTOCOL_CUSTOM,
    SANITIZE_PROTOCOL_OPTIONS,
)

plugin_provider_helper = PluginProviderHelper()
RETROHUNT_FP_SEVERITY_MAPPING = {
    "1": SeverityType.LOW,
    "2": SeverityType.MEDIUM,
    "3": SeverityType.HIGH,
}


class NetskopePlugin(PluginBase):
    """NetskopePlugin class having concrete implementation \
        for pulling and pushing threat information."""

    def __init__(
        self,
        name,
        configuration,
        storage,
        last_run_at,
        logger,
        use_proxy=False,
        ssl_validation=True,
    ):
        """Initialize."""
        super().__init__(
            name,
            configuration,
            storage,
            last_run_at,
            logger,
            use_proxy,
            ssl_validation,
        )
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{MODULE_NAME} {self.plugin_name}"
        self.config_name = name
        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"
        self.netskope_helper = NetskopeThreatExchangeHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
        )

    def _get_plugin_info(self) -> Tuple:
        """Get plugin name and version from manifest.

        Returns:
            tuple: Tuple of plugin's name and version fetched from manifest.
        """
        try:
            manifest_json = NetskopePlugin.metadata
            plugin_name = manifest_json.get("name", PLUGIN_NAME)
            plugin_version = manifest_json.get("version", PLUGIN_VERSION)
            return (plugin_name, plugin_version)
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{MODULE_NAME} {PLUGIN_NAME}: Error occurred while"
                    f" getting plugin details. Error: {exp}"
                ),
                details=str(traceback.format_exc()),
            )
        return (PLUGIN_NAME, PLUGIN_VERSION)

    def convert_epoch_to_datetime(self, epoch: float) -> datetime.datetime:
        """
        Convert an epoch timestamp to a datetime object.

        Args:
            epoch (float): The epoch timestamp to be converted.

        Returns:
            datetime.datetime: The corresponding datetime object.
        """
        try:
            return datetime.datetime.fromtimestamp(float(epoch))
        except Exception:
            return datetime.datetime.now()

    def create_indicator(
        self,
        threat_value: str,
        threat_type: IndicatorType,
        severity: SeverityType,
        timestamp: float,
        comment_str: str,
    ) -> Indicator:
        """Create the cte.models.Indicator object.

        Args:
            threat_value (str): Value of the indicator.
            threat_type (IndicatorType): Type of the indicator.
            severity (SeverityType): Severity of the indicator.
            timestamp (float): Timestamp of the indicator.
            comment_str (str): Comment of the indicator.
        Returns:
            cte.models.Indicator: Indicator object.
        """
        return Indicator(
            value=threat_value,
            type=threat_type,
            severity=severity,
            firstSeen=self.convert_epoch_to_datetime(timestamp),
            lastSeen=self.convert_epoch_to_datetime(timestamp),
            comments=comment_str,
        )

    def get_indicators_from_json(
        self, json_data: List[Dict]
    ) -> List[Indicator]:
        """Create the cte.models.Indicator object from the JSON object.

        Args:
            json_data (List[Dict]): List of indicators received from Netskope.
        Returns:
            List[Indicator]: List of Indicator objects from the dictionary.
        """
        indicator_list = []
        tenant_name = self.tenant.parameters.get("tenantName").replace(" ", "")
        tenant_url = tenant_name
        comment_str = tenant_url
        current_page_ioc_counts = {"sha256": 0, "md5": 0, "url": 0}
        for threat in json_data:
            severity = SeverityType.UNKNOWN
            if threat.get("severity", "").lower() in list(SeverityType):
                severity = SeverityType(threat.get("severity", "").lower())
            if threat.get("alert_type", "").lower() == "malware":
                comment_str = f"{comment_str} - {threat.get('object', '')}"
                if malware_name := threat.get("malware_name"):
                    comment_str = (
                        f"{comment_str}, Malware Name: {malware_name}"
                    )
                if malware_type := threat.get("malware_type"):
                    comment_str = (
                        f"{comment_str}, Malware Type: {malware_type}"
                    )
                # Check for MD5 in configuration
                if "MD5" in self.configuration.get(
                    "threat_data_type", ["MD5"]
                ):
                    local_md5 = threat.get("local_md5")
                    md5 = threat.get("md5")

                    # Check if local_md5 matches md5 also they should
                    # have some value
                    if local_md5 == md5 and md5:
                        # Increment the count and create an indicator
                        # for md5
                        current_page_ioc_counts["md5"] += 1
                        indicator_list.append(
                            self.create_indicator(
                                threat["md5"],
                                IndicatorType.MD5,
                                severity,
                                threat.get("timestamp"),
                                comment_str,
                            )
                        )
                    else:
                        if local_md5:
                            # Increment the count and create an indicator
                            # for local_md5 if it is present
                            current_page_ioc_counts["md5"] += 1
                            indicator_list.append(
                                self.create_indicator(
                                    threat["local_md5"],
                                    IndicatorType.MD5,
                                    severity,
                                    threat.get("timestamp"),
                                    comment_str,
                                )
                            )
                        if md5:
                            # Increment the count and create an indicator
                            # for md5 if it is present
                            current_page_ioc_counts["md5"] += 1
                            indicator_list.append(
                                self.create_indicator(
                                    threat["md5"],
                                    IndicatorType.MD5,
                                    severity,
                                    threat.get("timestamp"),
                                    comment_str,
                                )
                            )
                # Check for SHA256 in configuration
                if "SHA256" in self.configuration.get(
                    "threat_data_type", ["SHA256"]
                ):
                    local_sha256 = threat.get("local_sha256")
                    sha256 = threat.get("sha256")

                    # Check if local_sha256 matches sha256 also they
                    # should have some value
                    if local_sha256 == sha256 and sha256:
                        # Increment the count and create an indicator
                        # for sha256
                        current_page_ioc_counts["sha256"] += 1
                        indicator_list.append(
                            self.create_indicator(
                                local_sha256,
                                IndicatorType.SHA256,
                                severity,
                                threat.get("timestamp"),
                                comment_str,
                            )
                        )
                    else:
                        if local_sha256:
                            # Increment the count and create an indicator
                            # for local_sha256 if it is present
                            current_page_ioc_counts["sha256"] += 1
                            indicator_list.append(
                                self.create_indicator(
                                    local_sha256,
                                    IndicatorType.SHA256,
                                    severity,
                                    threat.get("timestamp"),
                                    comment_str,
                                )
                            )
                        if sha256:
                            # Increment the count and create an indicator
                            # for sha256 if it is present
                            current_page_ioc_counts["sha256"] += 1
                            indicator_list.append(
                                self.create_indicator(
                                    sha256,
                                    IndicatorType.SHA256,
                                    severity,
                                    threat.get("timestamp"),
                                    comment_str,
                                )
                            )

            elif threat.get(
                "alert_type", ""
            ).lower() == "malsite" and threat.get("url", None):
                current_page_ioc_counts["url"] += 1
                malsite_category = ", ".join(
                    threat.get("malsite_category", [])
                )
                comment_str = f"{comment_str} - {malsite_category}"
                indicator_list.append(
                    self.create_indicator(
                        threat["url"],
                        IndicatorType.URL,
                        severity,
                        threat.get("timestamp"),
                        comment_str,
                    )
                )
            comment_str = tenant_url
        self.logger.debug(
            f"{self.log_prefix}: Pull stat: SHA256:"
            f" {current_page_ioc_counts.get('sha256')}, MD5:"
            f" {current_page_ioc_counts.get('md5')}, URL:"
            f" {current_page_ioc_counts.get('url')}, "
            f" were fetched."
        )
        return indicator_list

    def _is_valid_domain_or_ip(self, indicator_value: str) -> bool:
        """Check if a given string is a valid domain or IP address.

        Args:
            indicator_value (str): The string to be checked.
        Returns:
            bool: True if the string is a valid domain or IP address, \
                False otherwise.
        """
        # Regular expression for a valid domain or IP address
        domain_or_ip_regex = re.compile(REGEX_HOST)

        # Check if the input string matches the domain or IP regex
        return bool(domain_or_ip_regex.match(indicator_value))

    def _extract_indicator_values(self, items: List) -> List[str]:
        """Extract indicator values from mixed data types.

        Args:
            items (List): List that may contain Indicator objects or
                string values

        Returns:
            List[str]: List of indicator values as strings
        """
        result = []
        for item in items:
            if isinstance(item, Indicator):
                result.append(item.value)
            else:
                # Assume it's already a string value
                result.append(item)
        return result

    def _create_indicator_batch(
        self,
        indicators: List[Indicator],
        indicator_types: List[IndicatorType],
        max_len: int = None,
    ) -> (List[str], List[str], List[str], int, List[Indicator]):
        """
        Generate a batch of indicators from a list of indicators \
            based on specified criteria.

        Parameters:
            indicators (List[Indicator]): A list of Indicator objects
            representing the indicators to be included in the batch.
            indicator_types (List[IndicatorType]): A list of IndicatorType
            objects representing the types of indicators to be included in the
            batch.
            max_len (int, optional): The maximum number of strings to include
            in the batch. Defaults to ... (ellipsis).
            max_size (int, optional): The maximum size of the batch in
            characters. Defaults to ... (ellipsis).

        Returns:
            List[str]: A list of strings representing the indicators included
            in the batch.
            List[str]: A list of strings representing the tags included
            in the batch.
            List[str]: A list of strings representing the indicators skipped
            due to being invalid hosts.
            List[str]: A list of strings representing the indicators skipped
            due to being IPv6.
            List[str]: A list of strings representing the indicators skipped
            due to being of an unsupported type.
            int: The total count of indicators.
            List[Indicator]: The list of indicators that were not shared.
        """
        # Materialize once so the truncation remainder can be computed by
        # index-slicing below instead of re-iterating `indicators` a second
        # time — re-iterating is unsafe here since `indicators` may be a
        # one-shot generator (second pass yields nothing) or a re-iterable
        # object (second pass restarts from the top and duplicates counts).
        indicators = list(indicators)
        total_count = len(indicators)
        out = []
        tags = []
        skip_invalid_host = []
        skip_invalid_type = []
        skip_ipv6 = []
        remaining_indicators = []
        for i, indicator in enumerate(indicators):
            # skip indicators of other types
            indicator_value = indicator.value
            if indicator.type not in indicator_types:
                skip_invalid_type.append(indicator_value)
                continue
            if indicator.type == getattr(IndicatorType, "IPV4_CIDR", None):
                # strict=True rejects a CIDR whose host bits aren't all
                # zero (e.g. 10.10.11.1/24 — the last octet must be 0 for
                # a /24 to be a valid network address), for any prefix
                # length. Sent to Private App as-is, with no prefix.
                try:
                    ipaddress.ip_network(indicator_value, strict=True)
                except ValueError:
                    skip_invalid_host.append(indicator_value)
                    continue
                out.append(indicator_value)
                tags.extend(indicator.tags)
                if max_len and len(out) >= max_len:
                    remaining_indicators = indicators[i + 1:]
                    break
                continue
            if not self._is_valid_domain_or_ip(indicator_value):
                if self.netskope_helper.is_valid_ipv6(indicator_value):
                    skip_ipv6.append(indicator_value)
                    continue
                skip_invalid_host.append(indicator_value)
                continue
            out.append(indicator_value)
            tags.extend(indicator.tags)
            if max_len and len(out) >= max_len:
                remaining_indicators = indicators[i + 1:]
                break
        unshared_indicators = remaining_indicators + skip_invalid_type

        return (
            out,
            tags,
            skip_invalid_host,
            skip_ipv6,
            skip_invalid_type,
            remaining_indicators,
            total_count,
            unshared_indicators,
        )

    def make_batch(
        self,
        indicators: List[Indicator],
        indicator_types: List[IndicatorType],
        max_len: int = ...,
        max_size: int = ...,
    ) -> Tuple[List[str], List[str], List[str], int, List[Indicator]]:
        """
        Generate a batch of indicators from a list of indicators \
            based on specified criteria.

        Parameters:
            indicators (List[Indicator]): A list of Indicator objects
            representing the indicators to be included in the batch.
            indicator_types (List[IndicatorType]): A list of IndicatorType
            objects representing the types of indicators to be included in the
            batch.
            max_len (int, optional): The maximum number of strings to include
            in the batch. Defaults to ... (ellipsis).
            max_size (int, optional): The maximum size of the batch in
            characters. Defaults to ... (ellipsis).

        Returns:
            List[str]: A list of strings representing the indicators included
            in the batch.
            List[str]: The list of indicators of the specified types that were
            skipped due to being invalid.
            int: The count of indicators of the specified types that were
            skipped due to exceeding the maximum size.
            int: The total count of indicators.
            List[Indicator]: The list of indicators that were not shared.
        """
        out = []
        # Start with the size of the JSON structure that will wrap the URLs
        current_size = 0
        skip_count_invalid = []
        invalid_cidr = []
        indicators = list(indicators)
        total_indicators = len(indicators)
        remaining_valid_count = 0
        unshared_indicators = []

        # Calculate the initial count of indicators of the specified types
        initial_type_count = sum(
            1 for indicator in indicators if indicator.type in indicator_types
        )
        for i, indicator in enumerate(indicators):
            # skip indicators of other types
            if indicator.type not in indicator_types:
                skip_count_invalid.append(indicator.value)
                continue

            if indicator.type == getattr(IndicatorType, "IPV4_CIDR", None):
                # Reject a CIDR whose host bits aren't all zero (e.g.
                # 10.10.10.10/16 — the last two octets must be 0 for a
                # /16 to be a valid network address), for any prefix
                # length — matches what the Netskope API itself
                # enforces ("Non-zero host in CIDR prefix"). This is a
                # genuinely invalid value, not an unsupported type, so
                # it's tracked separately from skip_count_invalid.
                try:
                    ipaddress.ip_network(indicator.value, strict=True)
                except ValueError:
                    invalid_cidr.append(indicator.value)
                    continue

            # Add 2 for quotes and 1 for comma if not the first item
            url_size = len(json.dumps(indicator.value)) + (3 if out else 4)

            # Check if adding this URL would exceed our limits
            if (len(out) >= max_len) or (current_size + url_size > max_size):
                remaining_valid_count = initial_type_count - len(out)
                unshared_indicators = indicators[i:]
                break

            out.append(indicator.value)
            current_size += url_size

        return (
            out,
            skip_count_invalid,
            invalid_cidr,
            remaining_valid_count,
            total_indicators,
            unshared_indicators,
        )

    @staticmethod
    def _create_tags(utils, tag_name):
        """Create custom tag if it does not already exist.

        Args:
            utils (TagUtils): Object of class TagUtils for tag operations.
            tag_name (str): Name of the tag to create.
        """
        if not utils.exists(tag_name):
            utils.create_tag(TagIn(name=tag_name, color="#ED3347"))

    def get_publishers(self) -> Dict:
        """Retrieve a dictionary of publishers from Netskope.

        Returns:
            Dict: Dictionary with publisher names as keys and IDs
                as values.
        """
        dict_publishers = {}
        tenant_name = self.tenant.parameters.get("tenantName").strip()
        logger_msg = "fetching publishers"
        params = {"fields": "publisher_id,publisher_name"}
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        try:
            publishers_json = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_PUBLISHER"].format(tenant_name),
                method="get",
                params=params,
                error_codes=["CTE_1047", "CTE_1048"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
            )
            existing_publishers = publishers_json.get("data", {}).get(
                "publishers", []
            )
            # Private app from netskope.
            for x in existing_publishers:
                dict_publishers[x["publisher_name"]] = x["publisher_id"]
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            raise NetskopeThreatExchangeException(error_message)
        return dict_publishers

    def get_private_apps(self) -> Dict:
        """Retrieve private apps from Netskope.

        Returns:
            Dict: Dictionary with app names as keys and app IDs
                as values.
        """
        dict_of_private_apps = {}
        tenant_name = self.tenant.parameters.get("tenantName").strip()

        logger_msg = "checking private apps"
        params = {"fields": "app_id,app_name"}  # we need only 2 fields
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        try:
            private_app_netskope_json = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_PRIVATE_APP"].format(tenant_name),
                method="get",
                params=params,
                error_codes=["CTE_1040", "CTE_1041"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
            )

            existing_private_apps = private_app_netskope_json.get(
                "data", {}
            ).get("private_apps", [])
            # Private app from netskope.
            for x in existing_private_apps:
                dict_of_private_apps[x["app_name"]] = x["app_id"]
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            raise NetskopeThreatExchangeException(error_message)
        return dict_of_private_apps

    def get_url_lists(
        self, data_required: bool = False, is_retraction: bool = False
    ) -> Dict:
        """Retrieve URL lists from Netskope.

        Args:
            data_required: Whether to fetch URL list data
            is_retraction: Whether this is a retraction operation

        Returns:
            Dict: Dictionary with list names as keys and list IDs
                as values.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"
        dict_of_urls = {}
        tenant_name = self.tenant.parameters.get("tenantName").strip()

        logger_msg = "checking url list"
        params = {"field": "id,name"}  # we need only 2 fields
        if data_required:
            params["field"] = "id,name,data"
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        try:
            urllist_netskope_json = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_URL_LIST"].format(tenant_name),
                method="get",
                params=params,
                error_codes=["CTE_1016", "CTE_1026"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
            )
            for x in urllist_netskope_json:
                if data_required:
                    dict_of_urls[x["name"]] = x
                else:
                    dict_of_urls[x["name"]] = x["id"]
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            raise NetskopeThreatExchangeException(error_message)
        return dict_of_urls

    def _get_destination_profiles(
        self, is_values_required: bool = False, is_retraction: bool = False
    ) -> Dict:
        """Fetch destination profiles from Netskope.

        Args:
            is_values_required: If True, include profile values.
            is_retraction: If True, add Retraction in logger.

        Returns:
            Dict: Mapping of profile name to profile metadata (id, type).
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"

        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        profiles = {}
        offset = 0
        limit = 100
        total_count = 1
        logger_msg = "fetching destination profiles"
        try:
            while offset < total_count:
                params = {
                    "fields": (
                        "id,name,type,values_count"
                        + (",values" if is_values_required else "")
                    ),
                    "offset": offset,
                    "limit": limit,
                }
                response_json = self.netskope_helper.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_DESTINATION_PROFILE"].format(tenant_name),
                    method="get",
                    params=params,
                    error_codes=["CTE_1055", "CTE_1056"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                )
                elements = response_json.get("elements", [])
                total_count = response_json.get("total_count", len(elements))
                for profile in elements:
                    profiles[profile.get("name", "")] = profile
                offset += limit
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            raise NetskopeThreatExchangeException(error_message)
        return profiles

    def _get_network_profiles(
        self,
        is_values_required: bool = False,
        is_retraction: bool = False,
        name_contains: Optional[str] = None,
    ) -> Dict:
        """Fetch network profiles from the Netskope Tenant.

        Args:
            is_values_required (bool): If True, fetch the full profiles,
                including 'values' and 'status'. 'values' cannot be asked
                for in 'fields', so no 'fields' are sent in that case.
            is_retraction (bool): If True, add Retraction in logs.
            name_contains (Optional[str]): Fetch only the profiles whose
                name contains this text (filter 'name co'). Every profile
                of a group contains the group name, so the result holds
                the whole group. The match is partial and ignores case,
                so other profiles can come back too:
                ordered_network_profile_group keeps only the group's
                profiles. Do not use the result for tenant-wide totals.
                Not used when the text has a double quote, which would
                break the filter.

        Returns:
            Dict: Profile name to profile details.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"
        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        profiles = {}
        offset = 0
        limit = 100
        logger_msg = "fetching network profiles"
        try:
            # Stop when a page has fewer items than asked for, so a wrong
            # total count cannot end the loop early or make it endless.
            while True:
                params = {"offset": offset, "limit": limit}
                if not is_values_required:
                    params["fields"] = "id,name,values_count"
                if name_contains and '"' not in name_contains:
                    params["filter"] = f'name co "{name_contains}"'
                response_json = self.netskope_helper.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_NETWORK_PROFILE"].format(tenant_name),
                    method="get",
                    params=params,
                    error_codes=["CTE_1065", "CTE_1066"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                )
                elements = response_json.get("elements", []) or []
                for profile in elements:
                    profiles[profile.get("name", "")] = profile
                if len(elements) < limit:
                    break
                offset += len(elements)
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {error_message} Error: {err}",
                details=str(traceback.format_exc()),
                resolution=(
                    "Check that the Netskope Tenant is reachable and that "
                    "the V2 API token has access to the "
                    "/api/v2/profiles/networks endpoint."
                ),
            )
            raise NetskopeThreatExchangeException(error_message)
        self.logger.debug(
            f"{self.log_prefix}: Fetched {len(profiles)} network "
            "profile(s) from the Netskope Tenant."
        )
        return profiles

    def _batch_generator(
        self,
        items: List[Indicator],
        batch_size: int = BATCH_SIZE,
        types: List = [
            IndicatorType.MD5,
            IndicatorType.SHA256,
            IndicatorType.URL,
            IndicatorType.FQDN,
            IndicatorType.DOMAIN,
            IndicatorType.HOSTNAME,
            IndicatorType.IPV4,
            IndicatorType.IPV6,
        ],
    ) -> List:
        """Yield batches of items.

        Args:
            items (List[Indicator]): List of indicators to batch.
            batch_size (int): Size of each batch. Defaults to BATCH_SIZE.
            types (List): List of indicator types to include in batches.

        Yields:
            List: Batches of indicator values.
        """
        batch = []
        for item in items:
            if isinstance(item, Indicator):
                if item.type in types:
                    batch.append(item.value)
            else:
                batch.append(item)

            if len(batch) == batch_size:
                yield batch
                batch = []
        if batch:
            yield batch

    def _add_and_remove_tags(
        self,
        indicators: List,
        add_tag: str = None,
        remove_tag: str = None,
    ) -> int:
        """Add or remove tags from indicators.

        Args:
            indicators (List): List of indicators to tag.
            add_tag (str, optional): Tag name to add. Defaults to None.
            remove_tag (str, optional): Tag name to remove.
                Defaults to None.

        Returns:
            int: Count of indicators tagged.
        """
        tag_utils = TagUtils()
        if add_tag:
            self._create_tags(tag_utils, add_tag)
        count = 0
        for batch in self._batch_generator(indicators):
            count += len(batch)

            if remove_tag:
                tag_utils.on_indicators(
                    {
                        "value": {"$in": batch},
                    }
                ).remove(remove_tag)
            if add_tag:
                tag_utils.on_indicators(
                    {
                        "value": {"$in": batch},
                    }
                ).add(add_tag)
        return count

    def get_types_to_pull(self, data_type: str) -> List[str]:
        """Get the types of data to pull based on configuration.

        Args:
            data_type (str): The data type to pull (e.g., 'alerts').

        Returns:
            List[str]: List of sub types to pull (e.g., 'Malware',
                'malsite').
        """
        threat_types = self.configuration.get("threat_data_type", [])
        sub_types = []
        if (
            data_type == "alerts"
            and self.configuration.get("is_pull_required") == "Yes"
        ):
            if "SHA256" in threat_types or "MD5" in threat_types:
                sub_types.append("Malware")
            if "URL" in threat_types:
                sub_types.append("malsite")
        return sub_types

    def pull(self) -> List[Indicator]:
        """Pull the Threat information from Netskope Tenant.

        Returns:
            List[Indicator]: List of indicator objects \
                received from the Netskope.
        """
        (
            is_pull_required,
            threat_data_type,
            _,
            _,
            enable_retrohunt,
        ) = self.netskope_helper.get_configuration_parameters(
            self.configuration
        )
        helper = AlertsHelper()
        self.tenant = helper.get_tenant_cte(self.name)
        tenant_name = self.tenant.parameters.get("tenantName").strip()
        if is_pull_required == "Yes":
            self.logger.debug(f"{self.log_prefix}: Polling is enabled.")
            threat_type = threat_data_type
            alerts = []
            if "SHA256" in threat_type or "MD5" in threat_type:
                if self.sub_type.lower() == "malware":
                    malware = self.get_indicators_from_json(self.data)
                    if enable_retrohunt == "yes":
                        filtered_malware = self._filter_false_positive_hashes(
                            indicators=malware,
                            tenant_name=tenant_name,
                            is_retraction=False,
                        )
                        skipped = len(malware) - len(filtered_malware)
                        self.logger.info(
                            f"{self.log_prefix}: {skipped} indicator(s) "
                            "skipped due to clean."
                        )
                        alerts += filtered_malware
                    else:
                        alerts += malware
            if "URL" in threat_type:
                if self.sub_type.lower() == "malsite":
                    alerts += self.get_indicators_from_json(self.data)
            self.logger.info(
                f"{self.log_prefix}: Successfully extracted "
                f" {len(alerts)} indicator(s) from "
                f"Netskope Tenant."
            )
            return alerts
        else:
            self.logger.info(
                f"{self.log_prefix}: " f"Polling is disabled, skipping."
            )
            return []

    def _extract_invalid_indicators(self, data: Dict) -> List[Indicator]:
        """Extract invalid indicators from API response.

        Args:
            data (Dict): API response containing validation errors.

        Returns:
            tuple: Tuple of (invalid_indicators, ipv6_iocs).
        """
        indicators = []
        ipv6_iocs = []
        for message in data.get("message", []):
            indicators.append(message[0])
            if self.netskope_helper.is_valid_ipv6(message[0]):
                ipv6_iocs.append(message[0])
        return indicators, ipv6_iocs

    def _push_private_app(
        self,
        indicators: List[Indicator],
        existing_private_app_name: str,
        new_private_app_name: str,
        protocol_type: List[str],
        tcp_ports: List[int],
        udp_ports: List[int],
        publishers: List[str],
        use_publisher_dns: bool,
        enable_tagging: bool,
        default_url: str,
        max_hosts: int = DEFAULT_PRIVATE_APP_HOST_LIMIT,
    ) -> PushResult:
        """Push a private app to Netskope with the provided indicators, \
            app names, protocols, and publishers.

        Args:
            indicators (List[Indicator]): The list of indicators to be pushed.
            existing_private_app_name (str): The name of an existing \
                private app.
            new_private_app_name (str): The name of a new private app.
            protocol_type (List[str]): The list of protocol types.
            tcp_ports (List[int]): The list of TCP ports.
            udp_ports (List[int]): The list of UDP ports.
            publishers (List[str]): The list of publishers.
            use_publisher_dns (bool): A boolean indicating whether to \
                use the publisher DNS.
            enable_tagging (bool): A boolean indicating whether to \
                enable tagging.
            default_url (str): The default host.
            max_hosts (int): Most hosts to share to the private app
                ('Host Limit per Private App').
        Returns:
            PushResult: An object representing the result of \
                the push operation.
        """
        tenant_name = self.tenant.parameters.get("tenantName").strip()
        (
            indicators_to_push,
            tags_to_push,
            skip_invalid_host,
            skip_ipv6,
            skip_invalid_type,
            remaining_indicators,
            total_hosts,
            unshared_indicators,
        ) = self._create_indicator_batch(
            indicators,
            [
                IndicatorType.URL,
                IndicatorType.FQDN,
                IndicatorType.DOMAIN,
                IndicatorType.HOSTNAME,
                IndicatorType.IPV4,
                getattr(IndicatorType, "IPV4_CIDR", None),
            ],
            max_len=max_hosts,
        )

        try:
            if not indicators_to_push and total_hosts > 0:
                self.logger.info(
                    f"{self.log_prefix}: No host indicators to push. "
                    "The private app's page will remain unchanged. "
                    f"Skipped {len(skip_invalid_host)} indicators "
                    "due to being invalid hosts. "
                    f"Skipped {len(skip_ipv6)} IPv6 indicators "
                    "as IPv6 is not supported on Netskope. "
                    f"Skipped {len(skip_invalid_type)} indicators "
                    "due to being of unsupported type."
                )
                # skipped_iocs: unsupported type only. failed_iocs:
                # skip_invalid_host (malformed value) and skip_ipv6 (type
                # is accepted, but Netskope doesn't support the value).
                skipped_iocs = skip_invalid_type
                failed_iocs = skip_invalid_host + skip_ipv6
                tag_targets = failed_iocs + skipped_iocs
                if enable_tagging and tag_targets:
                    count_skipped = self._add_and_remove_tags(
                        tag_targets, add_tag="Unshared"
                    )
                    if count_skipped:
                        self.logger.debug(
                            f"{self.log_prefix}: Skipped sharing of "
                            f"{count_skipped} indicator(s) due to "
                            "invalid type or invalid value."
                        )
                kwargs = {
                    "success": True,
                    "message": "No host indicators to push.",
                }
                if failed_iocs and "failed_iocs" in PushResult.model_fields:
                    kwargs["failed_iocs"] = failed_iocs
                if (
                    skipped_iocs
                    and "skipped_iocs" in PushResult.model_fields
                ):
                    kwargs["skipped_iocs"] = skipped_iocs
                return PushResult(**kwargs)
            logger_msg = (
                f"Out of {total_hosts}, attempting to "
                f"push {len(indicators_to_push)} host(s) to Netskope."
            )
            if skip_invalid_host:
                logger_msg += (
                    f" Skipping {len(skip_invalid_host)} indicators "
                    "due to being invalid hosts."
                )
            if skip_ipv6:
                logger_msg += (
                    f" Skipping {len(skip_ipv6)} IPv6 indicators as "
                    "IPv6 is not supported on Netskope."
                )
            if skip_invalid_type:
                logger_msg += (
                    f" Skipping {len(skip_invalid_type)} indicators "
                    "due to being of unsupported type."
                )
            if remaining_indicators:
                logger_msg += (
                    f" Skipping {len(remaining_indicators)} indicators "
                    f"because the private app can hold at most {max_hosts} "
                    "hosts ('Host Limit per Private App')."
                )
            self.logger.info(f"{self.log_prefix}: {logger_msg}")
            if existing_private_app_name == "create":
                private_app_name = f"[{new_private_app_name}]"
            else:
                private_app_name = existing_private_app_name
            existing_private_apps = self.get_private_apps()
            existing_publishers = self.get_publishers()
            protocols_list = []
            for protocol in protocol_type:
                if protocol == "TCP":
                    protocols_list.append(
                        {"type": "tcp", "ports": ",".join(tcp_ports)}
                    )
                if protocol == "UDP":
                    protocols_list.append(
                        {"type": "udp", "ports": ",".join(udp_ports)}
                    )

            publishers_list = []
            skipped_publishers = []
            for publisher in publishers:
                if publisher in existing_publishers:
                    publishers_list.append(
                        {
                            "publisher_id": existing_publishers[publisher],
                            "publisher_name": publisher,
                        }
                    )
                else:
                    skipped_publishers.append(publisher)

            if not publishers_list and skipped_publishers:
                self.logger.error(
                    f"{self.log_prefix}: Unable to find the "
                    f"provided publishers [{','.join(skipped_publishers)}]."
                )
                return PushResult(
                    success=False,
                    message=(
                        "Could not create new private app to share indicators."
                    ),
                )

            if skipped_publishers:
                self.logger.error(
                    f"{self.log_prefix}: Unable to find the "
                    f"following publishers [{','.join(skipped_publishers)}]. "
                    "Hence ignoring them while creating "
                    f"the private app '{private_app_name}'."
                )
            # Check if the private app already exists
            if private_app_name not in existing_private_apps:
                # Creating URL List
                self.logger.debug(
                    f"{self.log_prefix}: Private app '{private_app_name}' "
                    "does not exist. Creating a new private app."
                )

                if existing_private_app_name == "create":
                    app_name_to_create = new_private_app_name
                else:
                    app_name_to_create = existing_private_app_name

                data = {
                    "app_name": app_name_to_create,
                    "host": default_url,
                    "protocols": protocols_list,
                    "publishers": publishers_list,
                    "use_publisher_dns": use_publisher_dns,
                }
                logger_msg = "creating private app on the Netskope Tenant"
                headers = {
                    "Netskope-API-Token": resolve_secret(
                        self.tenant.parameters.get("v2token")
                    )
                }
                create_private_app = self.netskope_helper.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_PRIVATE_APP"].format(tenant_name),
                    method="post",
                    json=data,
                    error_codes=["CTE_1043", "CTE_1044"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    is_handle_error_required=False,
                )
                if create_private_app.status_code not in [
                    200,
                    201,
                ]:
                    self.logger.error(
                        f"{self.log_prefix}: Error occurred while {logger_msg}.",  # noqa
                        details=str(create_private_app.text),
                    )
                    return PushResult(
                        success=False,
                        message=(
                            "Could not create new private app "
                            "to share indicators."
                        ),
                    )

                create_private_app_json = handle_status_code(
                    create_private_app,
                    error_code="CTE_1044",
                    custom_message=f"Error occurred while {logger_msg}",
                    plugin=self.log_prefix,
                    log=True,
                )

                if create_private_app_json.get("status", "") != "success":
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Error occurred "
                            f"while {logger_msg}."
                        ),
                        details=repr(create_private_app_json),
                    )
                    return PushResult(
                        success=False,
                        message=(
                            "Could not create new private app "
                            "to share indicators."
                        ),
                    )

                existing_private_apps[
                    create_private_app_json["data"]["app_name"]
                ] = create_private_app_json["data"]["app_id"]

            # append hosts to private app
            tags, skipped_tags, skip_tag_count = (
                self.netskope_helper.validate_tags_for_private_app(
                    tags_to_push=tags_to_push,
                    private_app_name=private_app_name,
                )
            )
            if skip_tag_count > 0:
                self.logger.info(
                    message=(
                        f"{self.log_prefix}: Skipped sharing {skip_tag_count}"
                        f" tag(s) to private app {private_app_name} as they"
                        " were empty or they exceeded maximum allowed"
                        f" character limit of {PRIVATE_APP_TAG_MAX_LENGTH}."
                    ),
                    details=f"Skipped Tags: {', '.join(skipped_tags)}",
                )
            data = {
                "host": (
                    ",".join(indicators_to_push)
                    if total_hosts > 0
                    else default_url
                ),
                "tags": tags,
                "protocols": protocols_list,
                "publishers": publishers_list,
                "use_publisher_dns": use_publisher_dns,
            }
            logger_msg = (
                "adding indicators to private app on the Netskope Tenant"
            )
            headers = {
                "Netskope-API-Token": resolve_secret(
                    self.tenant.parameters.get("v2token")
                )
            }
            append_privateapp_netskope = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_PRIVATE_APP_PATCH"].format(
                    tenant_name, existing_private_apps[private_app_name]
                ),
                method="patch",
                json=data,
                error_codes=["CTE_1045", "CTE_1046"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                is_handle_error_required=False,
            )

            if append_privateapp_netskope.status_code not in [
                200,
                201,
            ]:
                self.logger.error(
                    f"{self.log_prefix}: Error occurred while {logger_msg}.",
                    details=str(append_privateapp_netskope.text),
                )
                return PushResult(
                    success=False,
                    message="Could not share indicators.",
                )

            patch_private_app_json = handle_status_code(
                append_privateapp_netskope,
                error_code="CTE_1046",
                custom_message=f"Error occurred while {logger_msg}",
                plugin=self.log_prefix,
                log=True,
            )

            if patch_private_app_json.get("status", "") != "success":
                self.logger.error(
                    f"{self.log_prefix}: Error occurred while {logger_msg}.",
                    details=repr(patch_private_app_json),
                )
                return PushResult(
                    success=False,
                    message="Could not share indicators.",
                )

            invalid_indicators = skip_invalid_host
            if invalid_indicators:
                self._add_and_remove_tags(
                    invalid_indicators, add_tag="Invalid app"
                )
            self._add_and_remove_tags(
                indicators_to_push, remove_tag="Invalid app"
            )

            # skipped_iocs: unsupported type only. failed_iocs: malformed
            # value (skip_invalid_host), IPv6 unsupported by the platform
            # (skip_ipv6 — the type itself is accepted here), and the
            # size-cutoff remainder that never got attempted this cycle.
            skipped_iocs = skip_invalid_type
            failed_iocs = (
                skip_ipv6
                + invalid_indicators
                + self._extract_indicator_values(remaining_indicators)
            )
            if enable_tagging:
                self._add_and_remove_tags(
                    indicators_to_push, remove_tag="Unshared"
                )
                count_skipped = self._add_and_remove_tags(
                    failed_iocs + skipped_iocs, add_tag="Unshared"
                )
                if count_skipped:
                    self.logger.debug(
                        f"{self.log_prefix}: Skipped sharing of "
                        f"{count_skipped} indicator(s) due to "
                        "size limit or invalid type."
                    )

            self.logger.info(
                f"{self.log_prefix}: Successfully shared "
                f"{len(indicators_to_push)} indicator(s) "
                f"to the Private App '{private_app_name}'."
            )
            kwargs = {
                "success": True,
                "message": "Successfully shared indicators.",
            }
            if failed_iocs and "failed_iocs" in PushResult.model_fields:
                kwargs["failed_iocs"] = failed_iocs
            if skipped_iocs and "skipped_iocs" in PushResult.model_fields:
                kwargs["skipped_iocs"] = skipped_iocs
            return PushResult(**kwargs)
        except Exception as e:
            self.notifier.error(
                f"Plugin: Netskope - {tenant_name} "
                f"Exception occurred while pushing data to private app. "
                f"{re.sub(r'token=([0-9a-zA-Z]*)', 'token=********&', str(repr(e)))}"  # noqa
            )
            self.logger.error(
                f"{self.log_prefix}: "
                f"Exception occurred while pushing data to private app.",
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
                error_code="CTE_1021",
            )
            return PushResult(success=False, message=str(e))

    def _push_destination_profile(
        self,
        indicators: List[Indicator],
        profile_name: str,
        new_profile_description: str,
        match_type: str,
        apply_pending_changes: str,
        enable_tagging: bool,
        sanitize_pattern: Optional[Pattern] = None,
        exact_profile_limit: int = DESTINATION_PROFILE_EXACT_PER_PROFILE_LIMIT,
        tenant_total_limit: int = DESTINATION_PROFILE_EXACT_TOTAL_LIMIT,
        regex_total_limit: int = DESTINATION_PROFILE_REGEX_TOTAL_LIMIT,
    ) -> PushResult:
        """Push indicators to the destination profile on the Netskope Tenant.

        Args:
            indicators (List[Indicator]): List of indicators to push
            profile_name (str): Destination profile name
            new_profile_description (str): New destination profile description
            match_type (str): Destination profile match type
            apply_pending_changes (str): Apply pending changes
            enable_tagging (bool): Enable tagging
            sanitize_pattern (Optional[Pattern]): Pattern that matches the
                leading protocol(s) to strip from the values before they
                are shared. None means the values are shared as they are.
            exact_profile_limit (int): Values one exact-type profile can
                hold ('Exact Match Value Limit per Profile').
            tenant_total_limit (int): Values all destination profiles
                (Exact and RegEx) can hold together ('Max Destination
                Profile Values per Tenant').
            regex_total_limit (int): Values all regex-type profiles can
                hold ('RegEx Value Limit per Tenant').

        Returns:
            PushResult: An object representing the result of
            the push operation.
        """
        tenant_name = self.tenant.parameters.get("tenantName").strip()

        allowed_types = [
            IndicatorType.URL,
            IndicatorType.IPV4,
            getattr(IndicatorType, "IPV4_CIDR", None),
            IndicatorType.HOSTNAME,
            IndicatorType.DOMAIN,
            IndicatorType.FQDN,
        ]
        # The tenant does not accept IPv6 in a destination profile, as an
        # address or as a CIDR, so both are skipped before sending.
        ipv6_types = (
            IndicatorType.IPV6,
            getattr(IndicatorType, "IPV6_CIDR", None),
        )
        indicators = list(indicators)
        if not indicators:
            log_msg = "No indicators to share to the Destination Profile."
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            return self.netskope_helper.return_push_result(
                success=True,
                message=log_msg,
                failed_iocs=[],
            )

        total_indicators = len(indicators)
        indicators_to_push = []
        skip_invalid_type = []
        ipv6_indicators = []
        invalid_format_indicators = []
        limit_exceeded_indicators = []
        existing_values = []
        # Maps the value pushed to the tenant (CIDR:/RANGE:-prefixed and/or
        # with the protocol stripped) back to the raw indicator value(s),
        # so tag reconciliation (which matches indicators by their raw
        # stored value) keeps working for them. It is one-to-many because
        # values such as 'http://a.com' and 'https://a.com' become the same
        # pushed value once the protocol is stripped.
        push_value_to_raw = {}
        sanitized_count = 0
        merged_duplicate_count = 0

        # Get destination profile details
        profiles = self._get_destination_profiles(is_values_required=True)
        profile_exists = profile_name in profiles
        # The one-request PATCH replaces the whole value list, so it is used
        # only when the list read from the tenant is complete.
        existing_values_complete = False
        if profile_dict := profiles.get(profile_name, {}):
            profile_id = profile_dict.get("id", "")
            existing_values = profile_dict.get("values", [])
            match_type = profile_dict.get("type", match_type)
            existing_values_complete = len(existing_values) == (
                profile_dict.get("values_count")
            )

        # Calculate available capacity based on limits
        max_shareable, usage_stats = (
            self.netskope_helper.calculate_destination_profile_capacity(
                profiles=profiles,
                target_profile_name=profile_name,
                match_type=match_type,
                indicators_count=len(indicators),
                exact_profile_limit=exact_profile_limit,
                tenant_total_limit=tenant_total_limit,
                regex_total_limit=regex_total_limit,
            )
        )

        _cidr_types = (
            getattr(IndicatorType, "IPV4_CIDR", None),
            getattr(IndicatorType, "IPV6_CIDR", None),
        )

        def _sanitize(ind_value: str, ind_type) -> str:
            # For URL indicators only: strips the selected protocol(s)
            # from the start of the value, and the trailing '/'. Other
            # types, and every value when "Sanitize Protocol" is empty,
            # are not changed.
            return self.netskope_helper.sanitize_value(
                ind_value, sanitize_pattern, ind_type == IndicatorType.URL
            )

        def _compute_push_value(ind_value: str, ind_type) -> str:
            # There is no dedicated IndicatorType for IP ranges, so ranges
            # arrive as plain values (e.g. "1.1.1.1-1.1.1.10") and are
            # detected by pattern instead of by indicator_type. Exact
            # match types require CIDR:/RANGE: prefix (e.g.
            # "CIDR:10.0.0.0/8", "RANGE:10.0.0.1-10.0.0.10"); regex match
            # type accepts the raw notation without prefix.
            is_ip_range = bool(re.match(REGEX_FOR_IPV4_RANGE, ind_value))
            return (
                f"CIDR:{ind_value}"
                if match_type in ("sensitive", "insensitive")
                and ind_type in _cidr_types
                else f"RANGE:{ind_value}"
                if match_type in ("sensitive", "insensitive") and is_ip_range
                else ind_value
            )

        existing_values_set = set(existing_values)

        if max_shareable == 0:
            tenant_full_msg = (
                "The Destination Profiles on the Netskope Tenant already "
                f"hold {tenant_total_limit} values, which is the 'Max "
                "Destination Profile Values per Tenant'. Skipping sharing "
                "indicators. If Netskope has raised this limit for your "
                "tenant, update the parameter in the action."
            )
            if match_type in ["sensitive", "insensitive"]:
                if usage_stats["total_available"] <= 0:
                    logger_msg = tenant_full_msg
                elif usage_stats["profile_available"] <= 0:
                    logger_msg = (
                        f"Destination Profile '{profile_name}' already "
                        f"holds {exact_profile_limit} values, which is the "
                        "'Exact Match Value Limit per Profile'. Skipping "
                        "sharing indicators. If Netskope has raised this "
                        "limit for your tenant, update the parameter in the "
                        "action."
                    )
                else:
                    logger_msg = (
                        "Destination Profile limit reached "
                        "on the Netskope Tenant. Skipping sharing indicators."
                    )
            elif usage_stats["total_available"] <= 0:
                logger_msg = tenant_full_msg
            else:
                logger_msg = (
                    "The RegEx type Destination Profiles on the Netskope "
                    f"Tenant already hold {regex_total_limit} values, which "
                    "is the 'RegEx Value Limit per Tenant'. Skipping sharing "
                    "indicators. If Netskope has raised this limit for your "
                    "tenant, update the parameter in the action."
                )

            self.logger.info(f"{self.log_prefix}: {logger_msg}")
            # This is a capacity/limit rejection, not an unsupported-type
            # discard, so it's failed_iocs, not skipped_iocs — the IOCs
            # are valid, just not shared due to the destination profile
            # limit. Values already present in the profile don't consume
            # any new capacity — re-evaluating them on a since-filled
            # profile shouldn't flip their Sharing Result to "failed"
            # when they're correctly sitting there already, so they're
            # excluded from failed_iocs here.
            failed_iocs = [
                indicator.value
                for indicator in indicators
                if _compute_push_value(
                    _sanitize(indicator.value, indicator.type),
                    indicator.type,
                )
                not in existing_values_set
            ]
            if enable_tagging and failed_iocs:
                count_skipped = self._add_and_remove_tags(
                    failed_iocs, add_tag="Unshared"
                )
                if count_skipped:
                    self.logger.debug(
                        f"{self.log_prefix}: Skipped sharing of "
                        f"{count_skipped} indicator(s) due to "
                        "destination profile limit."
                    )
            return self.netskope_helper.return_push_result(
                success=True,
                message=logger_msg,
                failed_iocs=failed_iocs,
            )

        # Values already present in the profile don't consume any new
        # capacity — re-sharing them this cycle should never be blocked
        # by max_shareable, otherwise a profile that's genuinely full
        # (or was full on an earlier cycle) misclassifies its own
        # previously-successful entries as capacity failures every time
        # it's re-evaluated, flipping their Sharing Result to "failed"
        # even though they're correctly sitting in the destination and
        # remain in Shared With. Only genuinely new values are counted
        # against the cap (new_count).
        new_count = 0

        for indicator in indicators:
            indicator_type = indicator.type
            indicator_value = indicator.value

            if indicator_type in ipv6_types:
                ipv6_indicators.append(indicator_value)
                continue

            if indicator_type not in allowed_types:
                skip_invalid_type.append(indicator_value)
                continue

            sanitized_value = _sanitize(indicator_value, indicator_type)
            if not sanitized_value.strip():
                # Nothing is left after stripping the protocol (for example
                # the value was only 'http://').
                invalid_format_indicators.append(indicator_value)
                continue
            push_value = _compute_push_value(sanitized_value, indicator_type)

            # Validate indicators based on match type
            ioc_valid = (
                self.netskope_helper._validate_destination_profile_indicator(
                    indicator_value=push_value, match_type=match_type
                )
            )
            if not ioc_valid:
                invalid_format_indicators.append(indicator_value)
                continue

            if push_value in push_value_to_raw:
                # Same value is already queued in this run (for example
                # 'http://a.com' and 'https://a.com' with the protocol
                # stripped). Push it once and remember every raw indicator.
                push_value_to_raw[push_value].append(indicator_value)
                merged_duplicate_count += 1
                if sanitized_value != indicator_value:
                    sanitized_count += 1
                continue

            already_exists = push_value in existing_values_set
            if not already_exists and new_count >= max_shareable:
                limit_exceeded_indicators.append(indicator_value)
                continue

            indicators_to_push.append(push_value)
            push_value_to_raw[push_value] = [indicator_value]
            if sanitized_value != indicator_value:
                sanitized_count += 1
            if not already_exists:
                new_count += 1

        limit_exceeded_count = len(limit_exceeded_indicators)
        limit_msg = ""
        if limit_exceeded_count > 0:
            tenant_limit_msg = (
                f" Skipping {limit_exceeded_count} indicators because the "
                f"'Max Destination Profile Values per Tenant' of "
                f"{tenant_total_limit} values is reached."
            )
            if match_type in ["sensitive", "insensitive"]:
                if (
                    usage_stats["total_available"]
                    <= usage_stats["profile_available"]
                ):
                    limit_msg = tenant_limit_msg
                else:
                    limit_msg = (
                        f" Skipping {limit_exceeded_count} indicators "
                        "because the 'Exact Match Value Limit per Profile' "
                        f"of {exact_profile_limit} values is reached."
                    )
            elif (
                usage_stats["total_available"]
                <= usage_stats["total_regex_available"]
            ):
                limit_msg = tenant_limit_msg
            else:
                limit_msg = (
                    f" Skipping {limit_exceeded_count} indicators "
                    "because the 'RegEx Value Limit per Tenant' of "
                    f"{regex_total_limit} values is reached."
                )

        if not indicators_to_push and total_indicators > 0:
            log_msg = (
                f"Out of {total_indicators}, no indicators are valid to "
                f"share to the Netskope Destination Profile '{profile_name}'."
            )
            if skip_invalid_type:
                log_msg += (
                    f" Skipping {len(skip_invalid_type)} indicators "
                    "due to being of unsupported type."
                )
            if invalid_format_indicators:
                log_msg += (
                    f" Skipping {len(invalid_format_indicators)} indicators "
                    f"due to invalid values for match type '{match_type}'."
                )
            if ipv6_indicators:
                log_msg += (
                    f" Skipping {len(ipv6_indicators)} IPv6 indicators "
                    "as IPv6 is not supported for Destination Profile."
                )
            if limit_msg:
                log_msg += limit_msg
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            # skipped_iocs: type unsupported for Destination Profile
            # (skip_invalid_type, and IPv6 — never an accepted type here).
            # failed_iocs: everything else — a genuinely invalid value for
            # the match type, or capacity/limit exceeded.
            skipped_iocs = list(set(skip_invalid_type + ipv6_indicators))
            failed_iocs = list(
                set(invalid_format_indicators + limit_exceeded_indicators)
            )
            tag_targets = list(set(skipped_iocs + failed_iocs))
            if enable_tagging and tag_targets:
                count_skipped = self._add_and_remove_tags(
                    tag_targets, add_tag="Unshared"
                )
                if count_skipped:
                    self.logger.debug(
                        f"{self.log_prefix}: Skipped sharing of "
                        f"{count_skipped} indicator(s) due to "
                        "invalid type or invalid value or "
                        "destination profile limit."
                    )
            return self.netskope_helper.return_push_result(
                success=True,
                message=log_msg,
                failed_iocs=failed_iocs,
                skipped_iocs=skipped_iocs,
            )

        logger_msg = (
            f"Out of {total_indicators}, "
            f"attempting to push {len(indicators_to_push)} indicator(s) "
            f"to the Netskope Destination Profile '{profile_name}'."
        )
        if limit_msg:
            logger_msg += limit_msg
        if sanitized_count:
            logger_msg += (
                f" Removed the protocol or the trailing '/' from "
                f"{sanitized_count} indicator(s) before sharing."
            )
        if merged_duplicate_count:
            logger_msg += (
                f" Merged {merged_duplicate_count} indicator(s) that "
                "became duplicates after removing the protocol."
            )
        if skip_invalid_type:
            logger_msg += (
                f" Skipping {len(skip_invalid_type)} indicators "
                "due to being of unsupported type."
            )
        if invalid_format_indicators:
            logger_msg += (
                f" Skipping {len(invalid_format_indicators)} indicators "
                f"due to invalid values for match type '{match_type}'."
            )
        if ipv6_indicators:
            logger_msg += (
                f" Skipping {len(ipv6_indicators)} IPv6 indicators "
                "as IPv6 is not supported for Destination Profile."
            )
        self.logger.info(f"{self.log_prefix}: {logger_msg}")

        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }

        try:
            create_result = None
            append_queue = indicators_to_push
            invalid_indicators = []
            unshared_indicators = []
            total_shared_indicators = 0
            # ipv6_indicators (already populated above) is the
            # upfront-discarded — never attempted — bucket. Values the
            # API itself rejects as IPv6 (a subset of invalid_indicators)
            # are tracked separately here, since they were attempted and
            # failed, not discarded before attempting.
            ipv6_iocs_from_api = []

            if not profile_exists:
                create_result = self.netskope_helper.push_destination_profile_create(  # noqa
                    profile_name=profile_name,
                    description=(
                        new_profile_description or "Created from Netskope CE."
                    ),
                    match_type=match_type,
                    indicators=indicators_to_push,
                    headers=headers,
                    tenant_name=tenant_name,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                )
                if isinstance(create_result, PushResult):
                    # push_destination_profile_create() only knows about
                    # indicators it actually attempted (and had API-
                    # rejected) — it has no visibility into
                    # skip_invalid_type / ipv6_indicators, which were
                    # discarded upfront in this method before the helper
                    # was ever called, or invalid_format_indicators /
                    # limit_exceeded_indicators (a genuinely invalid value
                    # for the match type, or capacity exceeded). Merge
                    # them in so they aren't silently dropped from this
                    # early return, landing neither indicators are marked
                    # as shared even though nothing was pushed for them.
                    upfront_skipped = list(
                        set(skip_invalid_type + ipv6_indicators)
                    )
                    upfront_failed = list(
                        set(
                            invalid_format_indicators
                            + limit_exceeded_indicators
                        )
                    )
                    # A successful early return means the tenant refused
                    # every value of the create. Its failed_iocs hold the
                    # values as sent (sanitized, CIDR:/RANGE: prefixed), so
                    # map them back to the indicator values and tag them
                    # like the values refused in the other requests.
                    refused_raw = []
                    if create_result.success:
                        for value in create_result.failed_iocs or []:
                            refused_raw.extend(
                                push_value_to_raw.get(value, [value])
                            )
                        refused_raw = list(set(refused_raw))
                        if "failed_iocs" in PushResult.model_fields:
                            create_result.failed_iocs = refused_raw
                    if enable_tagging and refused_raw:
                        refused_not_ipv6 = [
                            value
                            for value in refused_raw
                            if not self.netskope_helper.is_valid_ipv6(value)
                        ]
                        if refused_not_ipv6:
                            self._add_and_remove_tags(
                                refused_not_ipv6, add_tag="Invalid host"
                            )
                        self._add_and_remove_tags(
                            refused_raw, add_tag="Unshared"
                        )
                    if upfront_skipped or upfront_failed:
                        if enable_tagging:
                            self._add_and_remove_tags(
                                list(set(upfront_skipped + upfront_failed)),
                                add_tag="Unshared",
                            )
                        if create_result.success:
                            if (
                                upfront_skipped
                                and "skipped_iocs" in PushResult.model_fields
                            ):
                                create_result.skipped_iocs = list(
                                    set(
                                        list(create_result.skipped_iocs or [])
                                        + upfront_skipped
                                    )
                                )
                            if (
                                upfront_failed
                                and "failed_iocs" in PushResult.model_fields
                            ):
                                create_result.failed_iocs = list(
                                    set(
                                        list(create_result.failed_iocs or [])
                                        + upfront_failed
                                    )
                                )
                    return create_result
                (
                    profile_id,
                    append_queue,
                    invalid_from_create,
                    ipv6_from_create,
                    shared_from_create,
                ) = create_result

                invalid_indicators.extend(invalid_from_create)
                ipv6_iocs_from_api.extend(ipv6_from_create)
                total_shared_indicators += shared_from_create
                if not profile_id:
                    profiles = self._get_destination_profiles(
                        is_values_required=True
                    )
                    profile_id = profiles.get(profile_name, {}).get("id")
                    existing_values = profiles.get(profile_name, {}).get(
                        "values", []
                    )
                if append_queue and not profile_id:
                    err_msg = (
                        "Could not find destination profile identifier to "
                        "share indicators."
                    )
                    self.logger.error(f"{self.log_prefix}: {err_msg}")
                    return self.netskope_helper.return_push_result(
                        success=False,
                        message=err_msg,
                        failed_iocs=list(
                            set(
                                invalid_indicators
                                + ipv6_indicators
                                + skip_invalid_type
                            )
                        ),
                    )
                # A new profile has no values from before this push. When
                # the profile was read again to find its id, the values it
                # holds are the ones the create just wrote; they are
                # already counted as shared, not as "already exist".
                existing_count = 0

            if profile_exists or append_queue:
                if not profile_id:
                    err_msg = (
                        "Could not find destination profile to share "
                        "indicators."
                    )
                    self.logger.error(f"{self.log_prefix}: {err_msg}")
                    return self.netskope_helper.return_push_result(
                        success=False,
                        message=err_msg,
                        failed_iocs=list(
                            set(
                                invalid_indicators
                                + ipv6_indicators
                                + skip_invalid_type
                            )
                        ),
                    )
                append_result = self.netskope_helper.push_destination_profile_append(  # noqa
                    profile_id=profile_id,
                    profile_name=profile_name,
                    indicators=append_queue,
                    existing_values=existing_values,
                    headers=headers,
                    tenant_name=tenant_name,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    apply_pending_changes=apply_pending_changes,
                    profile_type=match_type,
                    # Not after a create: existing_values does not hold
                    # the values the create just wrote.
                    use_bulk_patch=profile_exists and existing_values_complete,
                )
                (
                    invalid_append,
                    ipv6_append,
                    unshared_from_append,
                    shared_from_append,
                    existing_count,
                ) = append_result
                invalid_indicators.extend(invalid_append)
                ipv6_iocs_from_api.extend(ipv6_append)
                unshared_indicators.extend(unshared_from_append)
                total_shared_indicators += shared_from_append

            # Tag reconciliation matches indicators by their raw stored
            # value, so CIDR:/RANGE: prefixed push values must be mapped
            # back to the raw value before being used for tagging or
            # reported as failed_iocs.
            def _to_raw(values):
                raw_values = []
                for v in values:
                    raw_values.extend(push_value_to_raw.get(v, [v]))
                return raw_values

            invalid_indicators = _to_raw(invalid_indicators)
            unshared_indicators = _to_raw(unshared_indicators)

            invalid_iocs_without_ipv6 = list(
                set(invalid_indicators) - set(ipv6_iocs_from_api)
            )

            self._add_and_remove_tags(
                _to_raw(indicators_to_push), remove_tag="Unshared"
            )
            self._add_and_remove_tags(
                _to_raw(indicators_to_push), remove_tag="Invalid host"
            )
            # skipped_iocs: type unsupported for Destination Profile
            # (skip_invalid_type, and IPv6 — never an accepted type here).
            # failed_iocs: everything attempted-and-rejected by the API
            # (invalid_indicators, unshared_indicators) plus genuinely
            # invalid values / capacity limits discovered pre-attempt.
            skipped_iocs = list(set(skip_invalid_type + ipv6_indicators))
            failed_iocs = list(
                set(
                    invalid_indicators
                    + unshared_indicators
                    + invalid_format_indicators
                    + limit_exceeded_indicators
                )
            )
            if enable_tagging:
                if invalid_iocs_without_ipv6:
                    self._add_and_remove_tags(
                        invalid_iocs_without_ipv6, add_tag="Invalid host"
                    )
                count_skipped = self._add_and_remove_tags(
                    indicators=list(set(skipped_iocs + failed_iocs)),
                    add_tag="Unshared",
                )
                if count_skipped:
                    self.logger.debug(
                        f"{self.log_prefix}: Skipped sharing of "
                        f"{count_skipped} indicator(s) "
                        "due to invalid type or invalid value or "
                        "destination profile having pending changes."
                    )

            log_msg = ""
            if existing_count > 0:
                log_msg += (
                    f" Skipped sharing of {existing_count} indicator(s) "
                    "as they are already exist in destination profile."
                )
            if len(invalid_indicators) > 0:
                log_msg += (
                    f" Failed {len(invalid_indicators)} indicators "
                    "due to being invalid value."
                )
            self.logger.info(
                f"{self.log_prefix}: Successfully shared "
                f"{total_shared_indicators} indicators to "
                f"destination profile '{profile_name}'."
                f"{log_msg}"
            )

            return self.netskope_helper.return_push_result(
                success=True,
                message="Successfully shared indicators.",
                failed_iocs=failed_iocs,
                skipped_iocs=skipped_iocs,
            )

        except Exception as e:
            self.logger.error(
                f"{self.log_prefix}: Exception occurred while "
                "pushing destination profile data to Netskope.",
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
                error_code="CTE_1061",
            )
            return PushResult(success=False, message=str(e))

    def _push_network_profile(
        self,
        indicators: List[Indicator],
        profile_name: str,
        new_profile_description: str,
        apply_pending_changes: str,
        enable_tagging: bool,
        per_profile_limit: int = NETWORK_PROFILE_PER_PROFILE_LIMIT,
        tenant_limit: int = NETWORK_PROFILE_TENANT_TOTAL_LIMIT,
        default_value: str = NETWORK_PROFILE_EMPTY_PLACEHOLDER,
        skip_excess_ips: str = "No",
    ) -> PushResult:
        """Share IP indicators to a network profile group on the tenant.

        IPv4/IPv6 addresses, CIDR blocks and ranges are shared. The group
        is the named profile and its roll-over profiles '<name> 2',
        '<name> 3' and so on. Values already in the group are not sent
        again. The profiles are filled in order. When they are full, the
        rest go into new roll-over profiles, unless 'Skip Excess IPs' is
        'Yes'. The named profile is created when it does not exist.
        Each profile is written with one request that holds its full value
        list (current values plus new ones). A profile takes values up to
        'Value Limit per Profile' or what fits one request body, whichever
        comes first. Values written by others between the fetch and the
        write can be lost.

        Args:
            indicators (List[Indicator]): Indicators to share.
            profile_name (str): Network profile name (the group's name).
            new_profile_description (str): Description used when a
                profile is created.
            apply_pending_changes (str): 'Yes' to apply pending changes of
                a profile and try again.
            enable_tagging (bool): Tag unshared indicators.
            per_profile_limit (int): Values one profile can hold.
            tenant_limit (int): Values all profiles together can hold.
            default_value (str): Placeholder written by a retraction that
                empties a profile. It is replaced by real values.
            skip_excess_ips (str): 'Yes' to not create roll-over profiles.

        Returns:
            PushResult: Result of the push.
        """
        helper = self.netskope_helper
        indicators = list(indicators)
        if not indicators:
            log_msg = "No indicators to share to the Network Profile."
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            return helper.return_push_result(success=True, message=log_msg)

        ip_types = {
            IndicatorType.IPV4,
            IndicatorType.IPV6,
            getattr(IndicatorType, "IPV4_CIDR", None),
            getattr(IndicatorType, "IPV6_CIDR", None),
        }
        ip_types.discard(None)
        skipped_iocs = []
        invalid_iocs = []
        # Value sent to the tenant -> raw indicator value(s). Several raw
        # values can give the same value, for example '1.1.1.1 - 1.1.1.9'
        # and '1.1.1.1-1.1.1.9'.
        value_to_raw = {}
        for indicator in indicators:
            if (
                indicator.type not in ip_types
                and indicator.type != IndicatorType.URL
            ):
                skipped_iocs.append(indicator.value)
                continue
            value = helper.format_network_profile_value(indicator.value)
            if value is None:
                if (
                    indicator.type == IndicatorType.URL
                    or helper.is_mask_cidr(indicator.value)
                ):
                    # A URL that is not an IP, CIDR or range, or a CIDR
                    # with a netmask (the tenant refuses it).
                    skipped_iocs.append(indicator.value)
                else:
                    invalid_iocs.append(indicator.value)
                continue
            value_to_raw.setdefault(value, []).append(indicator.value)

        def _to_raw(values) -> List[str]:
            raw_values = []
            for value in values:
                raw_values.extend(value_to_raw.get(value, [value]))
            return raw_values

        def _finish(
            shared_values: List[str], failed_values: List[str], message: str
        ) -> PushResult:
            shared_raw = _to_raw(shared_values)
            failed_raw = list(set(invalid_iocs + _to_raw(failed_values)))
            skipped_raw = list(set(skipped_iocs))
            if shared_raw:
                self._add_and_remove_tags(shared_raw, remove_tag="Unshared")
            if enable_tagging and (failed_raw or skipped_raw):
                self._add_and_remove_tags(
                    list(set(failed_raw + skipped_raw)), add_tag="Unshared"
                )
            return helper.return_push_result(
                success=True,
                message=message,
                failed_iocs=failed_raw,
                skipped_iocs=skipped_raw,
            )

        skip_msg = ""
        if skipped_iocs:
            skip_msg += (
                f" Skipping {len(skipped_iocs)} indicator(s) that are not "
                "an IP address, IP range or CIDR such as 10.0.0.0/8."
            )
        if invalid_iocs:
            skip_msg += (
                f" Skipping {len(invalid_iocs)} indicator(s) with an "
                "invalid IP value."
            )
        if not value_to_raw:
            log_msg = (
                f"Out of {len(indicators)}, no indicators can be shared to "
                f"the Network Profile '{profile_name}'.{skip_msg}"
            )
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            return _finish([], [], log_msg)

        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        common = {
            "headers": headers,
            "tenant_name": tenant_name,
            "verify": self.ssl_validation,
            "proxies": self.proxy,
        }
        values = list(value_to_raw)
        try:
            # Only the group's profiles are fetched with their values.
            profiles = self._get_network_profiles(
                is_values_required=True, name_contains=profile_name
            )
            members = helper.ordered_network_profile_group(
                profiles, profile_name, default_value
            )
            base = next((m for m in members if m["number"] == 1), None)
            if base and (
                base["status"] == NETWORK_PROFILE_STATUS_PENDING_DELETE
            ):
                log_msg = (
                    f"Network Profile '{profile_name}' is waiting to be "
                    "deleted on the Netskope Tenant, so indicators cannot be "
                    "shared to it."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {log_msg}",
                    resolution=(
                        "Apply or cancel the pending delete of Network "
                        f"Profile '{profile_name}' on the Netskope Tenant, "
                        "or select another profile in the action."
                    ),
                )
                return _finish([], values, log_msg)
            # A roll-over profile waiting to be deleted is not written to,
            # but it still has its name, so its number is not reused.
            taken_numbers = {m["number"] for m in members}
            writable = [
                m
                for m in members
                if m["status"] != NETWORK_PROFILE_STATUS_PENDING_DELETE
            ]
            waiting = [m["name"] for m in members if m not in writable]
            if waiting:
                self.logger.info(
                    f"{self.log_prefix}: Skipping {len(waiting)} Network "
                    "Profile(s) that are waiting to be deleted on the "
                    f"Netskope Tenant: {', '.join(waiting)}."
                )

            in_group = set()
            for member in writable:
                in_group.update(member["real_values"])
            already_present = [v for v in values if v in in_group]
            new_values = [v for v in values if v not in in_group]

            def _count(profile: Dict) -> int:
                count = profile.get("values_count")
                if isinstance(count, int):
                    return count
                return len(profile.get("values") or [])

            def _placeholder_only(member: Dict) -> bool:
                return bool(member["values"]) and not member["real_values"]

            # The tenant-wide total needs every profile, but only its
            # value count, so this fetch carries no values.
            all_profiles = self._get_network_profiles()
            tenant_room = tenant_limit - sum(
                _count(profile) for profile in all_profiles.values()
            )
            for member in writable:
                if _placeholder_only(member):
                    # The placeholder is replaced, so its slot is free.
                    tenant_room += len(member["values"])

            group_label = f"Network Profile '{profile_name}'"
            self.logger.info(
                f"{self.log_prefix}: Out of {len(indicators)} indicator(s), "
                f"attempting to share {len(_to_raw(new_values))} "
                f"indicator(s) to the {group_label} and its roll-over "
                f"profiles. {len(_to_raw(already_present))} indicator(s) "
                f"are already on them.{skip_msg}"
            )

            shared = []
            failed = []
            # Profiles whose request the tenant refused because of a value.
            refused_requests = []
            # Values not shared because of a limit, and why.
            not_placed = []
            not_placed_msg = ""
            added_counts = {}
            create_state = {"count_error": False}

            def _add_to_member(member: Dict, chunk: List[str]) -> str:
                """Add values to an existing profile. Returns how it ended.

                The profile is written with one request that holds its
                current values (without the placeholder) and the new ones.
                """
                name = member["name"]
                outcome = helper.replace_network_profile_values(
                    profile_id=member["id"],
                    profile_name=name,
                    values=member["real_values"] + chunk,
                    apply_pending_changes=apply_pending_changes,
                    **common,
                )
                if outcome != "ok":
                    # Nothing was written to this profile.
                    failed.extend(chunk)
                    if outcome == "invalid":
                        refused_requests.append(name)
                    return outcome
                shared.extend(chunk)
                added_counts[name] = added_counts.get(name, 0) + len(chunk)
                member["real_values"] = member["real_values"] + chunk
                member["values"] = list(member["real_values"])
                return "ok"

            def _create_member(
                name: str, chunk: List[str]
            ) -> Tuple[str, List[str]]:
                """Create a profile with values.

                Returns how it ended, and the values that did not fit the
                request body (they go into the next profile).
                """
                result = helper.create_network_profile(
                    profile_name=name,
                    description=(
                        new_profile_description or "Created from Netskope CE."
                    ),
                    values=chunk,
                    **common,
                )
                create_state["count_error"] = result.get("count_error", False)
                if result["outcome"] != "ok":
                    # Nothing was written: the profile was not created.
                    if result["outcome"] == "limit":
                        not_placed.extend(chunk)
                    else:
                        failed.extend(chunk)
                        if result["outcome"] == "invalid":
                            refused_requests.append(name)
                    return result["outcome"], []
                shared.extend(result["sent"])
                added_counts[name] = len(result["sent"])
                return "ok", list(result["overflow"])

            tenant_limit_msg = (
                "the 'Value Limit per Tenant' of "
                f"{tenant_limit} values is reached. If Netskope has raised "
                "this limit for your tenant, update the parameter in the "
                "action."
            )
            index = 0
            stopped = ""
            # STEP 1: fill the profiles that exist, in order.
            for member in writable:
                if index >= len(new_values) or stopped:
                    break
                if tenant_room <= 0:
                    break
                used = 0 if _placeholder_only(member) else len(
                    member["values"]
                )
                take = min(
                    per_profile_limit - used,
                    tenant_room,
                    len(new_values) - index,
                )
                if take <= 0:
                    continue
                # Only what fits one request body goes to this profile; the
                # rest goes to the next one.
                chunk, _ = helper.fit_network_profile_values(
                    new_values[index:index + take],
                    {"values": member["real_values"]},
                )
                if not chunk:
                    continue
                index += len(chunk)
                before = len(shared)
                outcome = _add_to_member(member, chunk)
                tenant_room -= len(shared) - before
                if outcome == "limit":
                    stopped = "limit"
                    not_placed_msg = (
                        f" The Netskope Tenant refused more values for "
                        f"Network Profile '{member['name']}' because a "
                        "limit is reached, so the remaining values were not "
                        "shared."
                    )
                elif outcome == "error":
                    stopped = "error"
                    not_placed_msg = (
                        " Stopped after errors while adding values to "
                        f"Network Profile '{member['name']}', so the "
                        "remaining values were not shared."
                    )

            # STEP 2: put the rest into new profiles.
            remaining = new_values[index:]
            if remaining and not stopped:
                need_base = base is None
                next_number = max(taken_numbers | {1}) + 1
                while remaining:
                    if tenant_room <= 0:
                        not_placed.extend(remaining)
                        not_placed_msg = (
                            f" {len(_to_raw(remaining))} indicator(s) were "
                            f"not shared because {tenant_limit_msg}"
                        )
                        remaining = []
                        break
                    if not need_base and skip_excess_ips == "Yes":
                        not_placed.extend(remaining)
                        not_placed_msg = (
                            f" {len(_to_raw(remaining))} indicator(s) were "
                            "not shared because the profiles are full and "
                            "'Skip Excess "
                            "IPs' is 'Yes', so no roll-over profile is "
                            "created."
                        )
                        remaining = []
                        break
                    if need_base:
                        name = profile_name
                    else:
                        name = f"{profile_name} {next_number}"
                    take = min(per_profile_limit, tenant_room, len(remaining))
                    chunk, remaining = remaining[:take], remaining[take:]
                    if not need_base:
                        self.logger.info(
                            f"{self.log_prefix}: The profiles of the "
                            f"{group_label} are full. Creating the roll-over "
                            f"profile '{name}' for {len(_to_raw(chunk))} "
                            "indicator(s)."
                        )
                    before = len(shared)
                    outcome, overflow = _create_member(name, chunk)
                    tenant_room -= len(shared) - before
                    # Values that did not fit the create request go into
                    # the next profile.
                    remaining = overflow + remaining
                    if need_base:
                        need_base = False
                    else:
                        next_number += 1
                    if outcome == "ok":
                        continue
                    # The tenant refused or failed the create. Do not try
                    # more profiles: the values have nowhere to go.
                    not_placed.extend(remaining)
                    if outcome == "limit":
                        reason = (
                            "it already has its most network profiles"
                            if create_state["count_error"]
                            else "a limit is reached"
                        )
                        not_placed_msg = (
                            " The Netskope Tenant refused to create Network "
                            f"Profile '{name}' because {reason}, so "
                            f"{len(_to_raw(not_placed))} indicator(s) were "
                            "not shared."
                        )
                    elif remaining:
                        not_placed_msg = (
                            f" Could not create Network Profile '{name}', so "
                            f"the {len(_to_raw(remaining))} indicator(s) "
                            "after it were not shared."
                        )
                    remaining = []
                    break
            elif remaining:
                not_placed.extend(remaining)

            failed.extend(not_placed)
            result_msg = (
                f"Shared {len(_to_raw(shared + already_present))} out of "
                f"{len(indicators)} indicator(s) to the {group_label} and "
                "its roll-over profiles"
            )
            if added_counts:
                result_msg += " (values added: " + ", ".join(
                    f"'{name}': {count}"
                    for name, count in added_counts.items()
                ) + ")"
            result_msg += (
                f". {len(_to_raw(already_present))} of them were already on "
                "the profiles."
            )
            api_failed = len(
                _to_raw(set(failed) - set(not_placed))
            )
            if api_failed > 0:
                result_msg += f" Could not share {api_failed} indicator(s)"
                if refused_requests:
                    result_msg += (
                        " (the Netskope Tenant refused a value in the "
                        "request for "
                        + ", ".join(f"'{n}'" for n in refused_requests)
                        + ", so the whole request failed)"
                    )
                result_msg += "."
            result_msg += not_placed_msg
            if not_placed and not not_placed_msg:
                result_msg += (
                    f" {len(_to_raw(not_placed))} indicator(s) were not "
                    "shared because a limit is reached."
                )
            result_msg += skip_msg
            self.logger.info(f"{self.log_prefix}: {result_msg}")
            return _finish(shared + already_present, failed, result_msg)
        except Exception as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while sharing "
                    f"indicators to the Network Profile '{profile_name}'. "
                    f"Error: {err}"
                ),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
                error_code="CTE_1071",
                resolution=(
                    "Check the details of this error and that the Netskope "
                    "Tenant is reachable. The indicators are shared again "
                    "in the next sharing cycle."
                ),
            )
            return PushResult(success=False, message=str(err))

    def _push_malsites(
        self,
        indicators: List[Indicator],
        list_name: str,
        list_type: str,
        max_size: int,
        default_url: str,
        enable_tagging: bool,
        is_retraction: bool = False,
        max_count: int = DEFAULT_URL_LIST_COUNT_LIMIT,
    ) -> PushResult:
        """
        Pushes malsite indicators to a URL list in Netskope.

        Args:
            indicators (List[Indicator]): A list of malware indicators to push.
            list_name (str): The name of the URL list.
            list_type (str): The type of the URL list.
            max_size (int): The maximum size of the URL list.
            default_url (str): The default URL to be added to the URL list.
            enable_tagging (bool): Whether to enable tagging for the URL list.
            is_retraction (bool): Whether this is a retraction operation.

        Returns:
            PushResult: An object containing the result of the push operation.

        Raises:
            Exception: If an error occurs while pushing the data to Netskope.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"

        tenant_name = self.tenant.parameters.get("tenantName").strip()
        (
            indicators_to_push,
            skip_count_invalid_urls,
            invalid_cidr_urls,
            remaining_count,
            total_indicators,
            unshared_indicators,
        ) = self.make_batch(
            indicators,
            [
                IndicatorType.URL,
                IndicatorType.IPV4,
                getattr(IndicatorType, "IPV4_CIDR", None),
                IndicatorType.HOSTNAME,
                IndicatorType.DOMAIN,
                IndicatorType.FQDN,
            ],
            max_len=max_count,
            max_size=max_size,
        )

        try:
            if not indicators_to_push and total_indicators > 0:
                self.logger.info(
                    f"{self.log_prefix}: No valid malsite indicators to push."
                )
                # skipped_iocs: unsupported type only. failed_iocs:
                # invalid CIDR (host bits set) and the size-cutoff
                # remainder — neither was a type mismatch.
                skipped_iocs = skip_count_invalid_urls
                failed_iocs = (
                    invalid_cidr_urls
                    + self._extract_indicator_values(unshared_indicators)
                )
                tag_targets = failed_iocs + skipped_iocs
                if enable_tagging and tag_targets:
                    count_skipped = self._add_and_remove_tags(
                        tag_targets, add_tag="Unshared"
                    )
                    if count_skipped:
                        self.logger.debug(
                            f"{self.log_prefix}: Skipped sharing of "
                            f"{count_skipped} indicator(s) due to "
                            "invalid type or exceeding size limit."
                        )
                kwargs = {
                    "success": True,
                    "message": "No malsite indicators to push.",
                }
                if failed_iocs and "failed_iocs" in PushResult.model_fields:
                    kwargs["failed_iocs"] = failed_iocs
                if (
                    skipped_iocs
                    and "skipped_iocs" in PushResult.model_fields
                ):
                    kwargs["skipped_iocs"] = skipped_iocs
                return PushResult(**kwargs)
            indicators_to_push_count = len(indicators_to_push)
            if not is_retraction:
                self.logger.info(
                    f"{self.log_prefix}: Out of {total_indicators}, "
                    f"attempting to push {indicators_to_push_count} "
                    "indicator(s) to Netskope URL list. Skipping "
                    f"{len(skip_count_invalid_urls)} indicator(s) due to "
                    "being of unsupported type, "
                    f"Skipping {len(invalid_cidr_urls)} indicator(s) due to "
                    "being an invalid CIDR, "
                    f"Skipping {remaining_count} indicator(s) due to "
                    "exceeding "
                    f"the 'List Size' of {max_size // BYTES_TO_MB} MB "
                    f"or the 'URL List Value Limit' of {max_count} "
                    "indicators."
                )
            url_lists = self.get_url_lists(is_retraction=is_retraction)
            if list_name not in url_lists:
                # Creating URL List
                self.logger.debug(
                    f"{self.log_prefix}: URL list {list_name} does not exist. "
                    "Creating a new list."
                )
                data = {
                    "name": list_name,
                    "data": {
                        "urls": [default_url],
                        "type": list_type,
                    },
                }
                logger_msg = "creating urllist on the Netskope Tenant"
                headers = {
                    "Netskope-API-Token": resolve_secret(
                        self.tenant.parameters.get("v2token")
                    )
                }
                create_urllist = self.netskope_helper.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_URL_LIST"].format(tenant_name),
                    method="post",
                    json=data,
                    error_codes=["CTE_1017", "CTE_1018"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    is_handle_error_required=False,
                )
                if create_urllist.status_code not in [
                    200,
                    201,
                ]:
                    self.logger.error(
                        f"{self.log_prefix}: Error occurred while {logger_msg}.",  # noqa
                        details=str(create_urllist.text),
                    )
                    return PushResult(
                        success=False,
                        message="Could not create new URL list to share indicators.",  # noqa
                    )
            url_lists = self.get_url_lists(is_retraction=is_retraction)
            # append url to list
            data = {
                "data": {
                    "urls": (
                        indicators_to_push
                        if indicators_to_push_count > 0
                        else [default_url]
                    ),
                    "type": list_type,
                },
            }

            logger_msg = (
                "appending indicators to the URL list on the Netskope Tenant"
            )
            url_list_endpoint = URLS["V2_URL_LIST_APPEND"].format(
                tenant_name, url_lists[list_name]
            )
            if is_retraction:
                logger_msg = (
                    f"retracting indicators from the URL list '{list_name}' "
                    "on the Netskope Tenant"
                )
                url_list_endpoint = URLS["V2_URL_LIST_REPLACE"].format(
                    tenant_name, url_lists[list_name]
                )
            headers = {
                "Netskope-API-Token": resolve_secret(
                    self.tenant.parameters.get("v2token")
                )
            }
            append_urllist_netskope = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=url_list_endpoint,
                method="patch",
                json=data,
                error_codes=["CTE_1018", "CTE_1029"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                is_handle_error_required=False,
            )
            if indicators_to_push_count == 0:
                return PushResult(
                    success=True,
                    message="Successfully shared indicators.",
                    should_run_cleanup=True,
                )
            invalid_indicators = []
            ipv6_iocs = []
            if append_urllist_netskope.status_code == 400:
                response_json = append_urllist_netskope.json()
                invalid_indicators, ipv6_iocs = (
                    self._extract_invalid_indicators(response_json)
                )
                indicators_to_push = list(
                    set(indicators_to_push) - set(invalid_indicators)
                )
                if not indicators_to_push:
                    self.logger.info(
                        f"{self.log_prefix}: No URL(s) to share "
                        "after excluding invalid URL(s)."
                    )
                    # skipped_iocs: unsupported type only. failed_iocs:
                    # invalid_indicators (attempted, API-rejected via the
                    # 400 response), invalid CIDR, and the size-cutoff
                    # remainder.
                    skipped_iocs = skip_count_invalid_urls
                    failed_iocs = (
                        invalid_cidr_urls
                        + self._extract_indicator_values(unshared_indicators)
                        + invalid_indicators
                    )
                    tag_targets = failed_iocs + skipped_iocs
                    if enable_tagging and tag_targets:
                        count_skipped = self._add_and_remove_tags(
                            tag_targets, add_tag="Unshared"
                        )
                        if count_skipped:
                            self.logger.debug(
                                f"{self.log_prefix}: Skipped sharing of "
                                f"{count_skipped} indicator(s) due to "
                                "invalid type, invalid value, or "
                                "exceeding size limit."
                            )
                    kwargs = {
                        "success": True,
                        "message": (
                            "No URL(s) to share after "
                            "excluding invalid URL(s)."
                        ),
                    }
                    if (
                        failed_iocs
                        and "failed_iocs" in PushResult.model_fields
                    ):
                        kwargs["failed_iocs"] = failed_iocs
                    if (
                        skipped_iocs
                        and "skipped_iocs" in PushResult.model_fields
                    ):
                        kwargs["skipped_iocs"] = skipped_iocs
                    return PushResult(**kwargs)
                data = {
                    "data": {
                        "urls": indicators_to_push,
                        "type": list_type,
                    },
                }
                append_urllist_netskope = self.netskope_helper.api_helper(
                    logger_msg=logger_msg,
                    url=url_list_endpoint,
                    method="patch",
                    json=data,
                    error_codes=["CTE_1029", "CTE_1030"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    is_handle_error_required=False,
                )
                if append_urllist_netskope.status_code not in [
                    200,
                    201,
                ]:
                    return PushResult(
                        success=False,
                        message=f"Error occurred while {logger_msg}",
                    )
            elif append_urllist_netskope.status_code not in [200, 201]:
                return PushResult(
                    success=False,
                    message=f"Error occurred while {logger_msg}",
                )
            handle_status_code(
                append_urllist_netskope,
                error_code="CTE_1030",
                custom_message=f"Error occurred while {logger_msg}",
                plugin=self.log_prefix,
                log=True,
            )
            invalid_iocs_without_valid_ipv6 = list(
                set(invalid_indicators) - set(ipv6_iocs)
            )
            if invalid_iocs_without_valid_ipv6:
                self._add_and_remove_tags(
                    invalid_iocs_without_valid_ipv6, add_tag="Invalid host"
                )
            if enable_tagging:
                self._add_and_remove_tags(
                    indicators_to_push, remove_tag="Unshared"
                )
            self._add_and_remove_tags(
                indicators_to_push, remove_tag="Invalid host"
            )
            # skipped_iocs: unsupported type only (skip_count_invalid_urls).
            # failed_iocs: attempted-and-API-rejected (invalid_indicators,
            # which already includes ipv6_iocs as a subset), invalid CIDR,
            # and the size-cutoff remainder — none of those are a type
            # mismatch. Must be computed regardless of enable_tagging —
            # failed_iocs/skipped_iocs need the complete sets independent
            # of whether we also tag them.
            skipped_iocs = skip_count_invalid_urls
            failed_iocs = (
                invalid_indicators
                + invalid_cidr_urls
                + self._extract_indicator_values(unshared_indicators)
            )
            if enable_tagging:
                count_skipped = self._add_and_remove_tags(
                    failed_iocs + skipped_iocs, add_tag="Unshared"
                )
                if count_skipped:
                    self.logger.debug(
                        f"{self.log_prefix}: Skipped sharing of "
                        f"{count_skipped} indicator(s) due to size "
                        "limit or invalid type."
                    )

            if not is_retraction:
                self.logger.info(
                    f"{self.log_prefix}: Successfully shared "
                    f"{len(indicators_to_push)} indicators "
                    "(URL, IPv4, IPv4 CIDR, FQDN, hostname and domain) to "
                    f"the URL list '{list_name}'. "
                    f"Failed {len(invalid_indicators)} indicators "
                    "due to being invalid value."
                )
            kwargs = {
                "success": True,
                "message": "Successfully shared indicators.",
                "should_run_cleanup": True,
            }
            if failed_iocs and "failed_iocs" in PushResult.model_fields:
                kwargs["failed_iocs"] = failed_iocs
            if skipped_iocs and "skipped_iocs" in PushResult.model_fields:
                kwargs["skipped_iocs"] = skipped_iocs
            return PushResult(**kwargs)
        except Exception as e:
            self.notifier.error(
                f"Plugin: Netskope - {tenant_name} "
                f"Exception occurred while pushing data to url list. "
                f"{re.sub(r'token=([0-9a-zA-Z]*)', 'token=********&', str(repr(e)))}"  # noqa
            )
            self.logger.error(
                f"{self.log_prefix}: "
                f"Exception occurred while pushing data to url list.",
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
                error_code="CTE_1021",
            )
            return PushResult(success=False, message=str(e))

    def push(self, indicators: List[Indicator], action_dict: Dict):
        """Push the Indicator list to the Netskope file or URL list.

        Args:
            indicators (List[cte.models.Indicators]): List of Indicator \
                objects to be pushed.
        Returns:
            cte.plugin_base.PushResult: PushResult object with \
                success flag and Push result message.
        """
        (
            _,
            _,
            _,
            enable_tagging,
            _,
        ) = self.netskope_helper.get_configuration_parameters(
            self.configuration
        )
        helper = AlertsHelper()
        if not isinstance(indicators, IndicatorGenerator):
            indicators = (i for i in indicators)
        self.tenant = helper.get_tenant_cte(self.name)
        action_value = action_dict.get("value")
        action_dict = action_dict.get("parameters")
        self.logger.debug(
            f"{self.log_prefix}: "
            f"Executing push method for Netskope plugin."
        )

        if action_value == "url":
            return self._push_malsites(
                indicators,
                list_name=(
                    action_dict.get("list")
                    if self.tenant.parameters.get("v2token")
                    and action_dict.get("list") != "create"
                    else action_dict.get("name")
                ),
                list_type=action_dict.get("url_list_type").lower(),
                max_size=action_dict.get("max_url_list_cap") * BYTES_TO_MB,
                default_url=action_dict.get("default_url", "").strip(),
                enable_tagging=enable_tagging == "yes",
                max_count=self.netskope_helper.resolve_limit(
                    action_dict.get("max_url_list_count"),
                    DEFAULT_URL_LIST_COUNT_LIMIT,
                ),
            )
        elif action_value == "file":
            token = resolve_secret(self.tenant.parameters.get("token"))
            if not token:
                self.logger.error(
                    f"{self.log_prefix}: Could not share indicators to file "
                    f"hash list as V1 API token is missing."
                )
                return PushResult(
                    success=False,
                    message="Could not share indicators.",
                )
            return self._push_malwares(
                indicators,
                list_name=action_dict.get("file_list"),
                max_size=action_dict.get("max_file_hash_cap") * BYTES_TO_MB,
                enable_tagging=enable_tagging == "yes",
                default_file_hash=action_dict.get(
                    "default_file_hash",
                    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",  # noqa
                ),
                auth_token=token,
                max_count=self.netskope_helper.resolve_limit(
                    action_dict.get("max_file_hash_count"),
                    DEFAULT_FILE_HASH_COUNT_LIMIT,
                ),
            )
        elif action_value == "private_app":
            protocols = action_dict.get("protocol", [])
            tcp_port = action_dict.get("tcp_ports", "")
            tcp_port_list = [
                port.strip() for port in tcp_port.split(",") if port.strip()
            ]
            udp_port = action_dict.get("udp_ports", "")
            udp_port_list = [
                port.strip() for port in udp_port.split(",") if port.strip()
            ]
            use_publisher_dns = action_dict.get("use_publisher_dns", False)
            return self._push_private_app(
                indicators,
                existing_private_app_name=action_dict.get("private_app_name"),
                new_private_app_name=action_dict.get("name"),
                protocol_type=protocols,
                tcp_ports=tcp_port_list,
                udp_ports=udp_port_list,
                publishers=action_dict.get("publishers", []),
                use_publisher_dns=use_publisher_dns,
                enable_tagging=enable_tagging == "yes",
                default_url=action_dict.get("default_url", "").strip(),
                max_hosts=self.netskope_helper.resolve_limit(
                    action_dict.get("max_private_app_hosts"),
                    DEFAULT_PRIVATE_APP_HOST_LIMIT,
                ),
            )
        elif action_value == "destination_profile":
            profile_name = action_dict.get("destination_profile_name")
            if profile_name == "create":
                profile_name = action_dict.get("new_profile_name", "").strip()

            new_profile_description = action_dict.get(
                "new_profile_description", ""
            ).strip()
            match_type = action_dict.get("profile_match_type", "insensitive")
            apply_pending_changes = action_dict.get(
                "apply_pending_changes", "No"
            )
            enable_tagging = enable_tagging == "yes"
            sanitize_pattern = (
                self.netskope_helper.build_sanitize_protocol_pattern(
                    action_dict.get("sanitize_protocols") or [],
                    action_dict.get("sanitize_custom_protocol") or "",
                )
            )
            resolve_limit = self.netskope_helper.resolve_limit
            return self._push_destination_profile(
                indicators=indicators,
                profile_name=profile_name,
                new_profile_description=new_profile_description,
                match_type=match_type,
                apply_pending_changes=apply_pending_changes,
                enable_tagging=enable_tagging,
                sanitize_pattern=sanitize_pattern,
                exact_profile_limit=resolve_limit(
                    action_dict.get("exact_match_profile_limit"),
                    DESTINATION_PROFILE_EXACT_PER_PROFILE_LIMIT,
                ),
                tenant_total_limit=resolve_limit(
                    action_dict.get("exact_match_total_limit"),
                    DESTINATION_PROFILE_EXACT_TOTAL_LIMIT,
                ),
                regex_total_limit=resolve_limit(
                    action_dict.get("regex_total_limit"),
                    DESTINATION_PROFILE_REGEX_TOTAL_LIMIT,
                ),
            )
        elif action_value == "dns_profile":
            selected_profile = action_dict.get("dns_profile_name", "")
            try:
                _, profile_id = selected_profile.rsplit(CUSTOM_SEPARATOR, 1)
            except ValueError:
                profile_id = ""

            if profile_id == "create":
                profile_name = action_dict.get("new_profile_name", "").strip()
            else:
                profile_name = selected_profile.rsplit(CUSTOM_SEPARATOR, 1)[0]

            return self._push_dns_profile(
                indicators=indicators,
                profile_name=profile_name,
                action_type=action_dict.get("dns_profile_action_type"),
                action_params=action_dict,
                enable_tagging=enable_tagging == "yes",
            )
        elif action_value == "network_profile":
            profile_name = action_dict.get("network_profile_name", "")
            if profile_name == "create":
                profile_name = (
                    action_dict.get("new_profile_name") or ""
                ).strip()
            resolve_limit = self.netskope_helper.resolve_limit
            return self._push_network_profile(
                indicators=indicators,
                profile_name=profile_name,
                new_profile_description=(
                    action_dict.get("new_profile_description") or ""
                ).strip(),
                apply_pending_changes=action_dict.get(
                    "apply_pending_changes", "No"
                ),
                enable_tagging=enable_tagging == "yes",
                per_profile_limit=resolve_limit(
                    action_dict.get("network_profile_value_limit"),
                    NETWORK_PROFILE_PER_PROFILE_LIMIT,
                ),
                tenant_limit=resolve_limit(
                    action_dict.get("network_profile_total_limit"),
                    NETWORK_PROFILE_TENANT_TOTAL_LIMIT,
                ),
                default_value=(
                    (action_dict.get("default_value") or "").strip()
                    or NETWORK_PROFILE_EMPTY_PLACEHOLDER
                ),
                skip_excess_ips=action_dict.get("skip_excess_ips") or "No",
            )

    def _push_dns_profile(
        self,
        indicators: List[Indicator],
        profile_name: str,
        action_type: str,
        action_params: Dict,
        enable_tagging: bool,
    ) -> PushResult:
        """Push indicators to a DNS profile on the Netskope tenant.

        Looks up the profile; if it doesn't exist, sends a single
        combined create payload (POST) carrying the profile config and
        as many filtered domains as fit under the
        'Profile Size' parameter. If the profile exists, builds a
        minimal PATCH payload containing only the fields being updated
        and packs the new domains into the matching list under the
        same byte budget.
        """
        if not indicators:
            log_msg = "No indicators to share to the DNS Profile."
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            return self.netskope_helper.return_push_result(
                success=True,
                message=log_msg,
                failed_iocs=[],
            )
        # skipped_iocs: unsupported type only (not_supported_indicators).
        # failed_iocs: everything else — invalid_domains (malformed) and,
        # further below, domains dropped for exceeding the payload budget.
        failed_iocs: Set[str] = set()
        skipped_iocs: Set[str] = set()
        valid_domains, not_supported_indicators, invalid_domains = (
            self._filter_and_validate_domains(indicators)
        )
        skipped_iocs.update(not_supported_indicators)
        failed_iocs.update(invalid_domains)
        not_supported_total = len(not_supported_indicators)
        invalid_domains_total = len(invalid_domains)
        total_indicators = (
            len(valid_domains) + not_supported_total + invalid_domains_total
        )

        if action_type == "add_to_allow_list":
            list_key = "allow_list"
            list_key_label = "allowlist"
        elif action_type == "add_to_block_list":
            list_key = "block_list"
            list_key_label = "blocklist"
        else:
            err_msg = (
                f"Invalid action type {action_type}. Valid values are"
                " 'add_to_allow_list' or 'add_to_block_list'."
            )
            self.logger.error(f"{self.log_prefix}: {err_msg}")
            raise NetskopeThreatExchangeException(err_msg)

        if not valid_domains:
            log_msg = (
                "No valid domain indicators to share to the DNS "
                "Profile after filtering."
            )
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            return self.netskope_helper.return_push_result(
                success=True,
                message=log_msg,
                failed_iocs=list(failed_iocs),
                skipped_iocs=list(skipped_iocs),
            )
        if not_supported_indicators:
            self.logger.info(
                f"{self.log_prefix}: Skipped sharing "
                f"{not_supported_total}"
                f" Indicator(s) to {list_key_label} of DNS Profile"
                f" '{profile_name}' as DNS profile supports only Domains"
                " and FQDN."
            )
        if invalid_domains:
            self.logger.info(
                f"{self.log_prefix}: Skipped sharing "
                f"{invalid_domains_total}"
                f" Domain(s)/FQDN(s) to {list_key_label} of DNS Profile"
                f" '{profile_name}' since they were of invalid type."
            )

        existing_profile = self._get_dns_profile_by_name(profile_name)
        profile_size_mb = min(
            self.netskope_helper.resolve_limit(
                action_params.get("max_dns_profile_size"),
                DEFAULT_DNS_PROFILE_SIZE_MB,
            ),
            MAX_DNS_PROFILE_SIZE_MB,
        )
        budget = (
            profile_size_mb * BYTES_TO_MB - DNS_PROFILE_PAYLOAD_SAFETY_BUFFER
        )

        if not existing_profile:
            body = self.netskope_helper.build_dns_profile_create_body(
                profile_name=profile_name,
                action_params=action_params,
                action_type=action_type,
            )
            method = "post"
            url = URLS["V2_DNS_PROFILE"].format(
                self.tenant.parameters.get("tenantName").strip()
            )
            log_action = f"creating DNS profile '{profile_name}'"
        else:
            body = self.netskope_helper.build_dns_profile_patch_body(
                existing_profile=existing_profile,
                action_params=action_params,
                action_type=action_type,
            )
            method = "patch"
            url = URLS["V2_DNS_PROFILE_BY_ID"].format(
                self.tenant.parameters.get("tenantName").strip(),
                existing_profile.get("id"),
            )
            log_action = f"updating DNS profile '{profile_name}'"

        # Domains that are already in the matching list entry are not
        # sent again. The tenant keeps only one copy anyway, and sending
        # them again would use up the size budget and report them as
        # skipped even though they are on the profile.
        already_present: List[str] = []
        if existing_profile:
            target_entries = body.get("domain_config", {}).get(list_key, [])
            existing_names = (
                set(target_entries[-1].get("domain_names", []))
                if target_entries
                else set()
            )
            already_present = [
                domain for domain in valid_domains if domain in existing_names
            ]
        already_present_set = set(already_present)
        new_domains = list(
            dict.fromkeys(
                domain
                for domain in valid_domains
                if domain not in already_present_set
            )
        )

        accepted, skipped = self.netskope_helper.pack_domains_within_budget(
            body=body,
            list_key=list_key,
            candidate_domains=new_domains,
            budget_bytes=budget,
        )
        failed_iocs.update(skipped)

        # Defensive: in the patch flow, if the packer accepted zero
        # candidates and the trailing target entry was a freshly
        # created one (or a matching entry that was already empty),
        # drop it so the patch body never carries a meaningless
        # ``{"record_types": [...], "domain_names": []}`` entry. The
        # not-accepted short-circuit below would currently catch this
        # before any API call, but the cleanup keeps the body
        # well-formed if that short-circuit ever changes.
        if existing_profile:
            list_entries = body.get("domain_config", {}).get(list_key, [])
            if list_entries and not list_entries[-1].get("domain_names"):
                list_entries.pop()

        if already_present:
            self._add_and_remove_tags(already_present, remove_tag="Unshared")
            self._add_and_remove_tags(
                already_present, remove_tag="Invalid host"
            )
        # Other profile settings (security categories, sinkhole IP, block
        # all) are still updated when every domain is already there.
        other_changes = bool(existing_profile) and any(
            key != list_key for key in body.get("domain_config", {})
        )
        if not new_domains and not other_changes:
            log_msg = (
                f"All {len(already_present)} domain(s) are already on the "
                f"{list_key_label} of DNS profile '{profile_name}'. "
                "Nothing to update."
            )
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            return self.netskope_helper.return_push_result(
                success=True,
                message=log_msg,
                failed_iocs=list(failed_iocs),
                skipped_iocs=list(skipped_iocs),
            )

        if new_domains and not accepted:
            log_msg = (
                "DNS profile API payload size limit reached for "
                f"{list_key_label} before any domains could be added; "
                "skipping all "
                f"{len(skipped)} new domain(s)."
            )
            if already_present:
                log_msg += (
                    f" {len(already_present)} domain(s) are already on the "
                    "profile."
                )
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            return self.netskope_helper.return_push_result(
                success=True,
                message=log_msg,
                failed_iocs=list(failed_iocs),
                skipped_iocs=list(skipped_iocs),
            )

        self.logger.info(
            f"{self.log_prefix}: Out of {total_indicators}, "
            f"attempting to push {len(accepted)} domain(s) "
            f"to Netskope. {len(already_present)} domain(s) are already "
            f"on the profile. Skipping {not_supported_total} "
            "indicator(s) due to being of unsupported type, "
            f"Skipping {invalid_domains_total} indicator(s) due "
            "to being invalid Domain/FQDN, "
            f"Skipping {len(skipped)} domain(s) due to exceeding "
            f"the 'Profile Size' of {profile_size_mb} MB."
        )

        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        try:
            self.netskope_helper.api_helper(
                logger_msg=log_action,
                url=url,
                method=method,
                json=body,
                error_codes=["CTE_1063", "CTE_1064"],
                message=f"Error occurred while {log_action}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
            )
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {log_action}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
            )
            failed_iocs.update(accepted)
            return self.netskope_helper.return_push_result(
                success=False,
                message=error_message,
            )

        self._add_and_remove_tags(accepted, remove_tag="Unshared")
        self._add_and_remove_tags(accepted, remove_tag="Invalid host")
        if enable_tagging:
            if invalid_domains:
                self._add_and_remove_tags(
                    list(invalid_domains), add_tag="Invalid host"
                )
            unshared_iocs = (
                list(not_supported_indicators)
                + list(invalid_domains)
                + skipped
            )
            count_skipped = self._add_and_remove_tags(
                indicators=unshared_iocs,
                add_tag="Unshared",
            )
            if count_skipped:
                self.logger.debug(
                    f"{self.log_prefix}: Skipped sharing of "
                    f"{count_skipped} indicator(s) "
                    "due to invalid type or invalid value or "
                    "DNS profile payload size limit."
                )

        self.logger.info(
            f"{self.log_prefix}: Successfully shared "
            f"{len(accepted)} domain(s) to {list_key_label} of "
            f"DNS profile '{profile_name}'."
        )
        # `skipped` (domains dropped for exceeding the payload budget)
        # was already folded into failed_iocs above — a size issue, not
        # a type mismatch, so it belongs there rather than skipped_iocs.
        return self.netskope_helper.return_push_result(
            success=True,
            message="Successfully shared indicators.",
            failed_iocs=list(failed_iocs),
            skipped_iocs=list(skipped_iocs),
        )

    def _push_malwares(
        self,
        indicators: List[Indicator],
        list_name,
        max_size,
        enable_tagging: bool,
        default_file_hash,
        auth_token: str,
        max_count: int = DEFAULT_FILE_HASH_COUNT_LIMIT,
    ):
        """
        Pushes a list of malware indicators to Netskope.

        Args:
            indicators (List[Indicator]): The list of indicators to push.
            list_name (str): The name of the list to push the indicators to.
            max_size (int): The maximum size of the list in bytes.
            enable_tagging (bool): Whether to enable tagging for the list.
            default_file_hash (str): The default file hash to add to the list.
            auth_token (str): The authentication token for the Netskope API.

        Returns:
            PushResult: The result of the push operation.

        Raises:
            Exception: If an error occurs while pushing the indicators.
        """
        tenant_name = self.tenant.parameters.get("tenantName").strip()
        (
            indicators_to_push,
            skip_count_invalid_hashes,
            _invalid_cidr_unused,  # IPV4_CIDR is never in this action's
            # allowed types, so this is always empty here.
            remaining_count,
            total_indicators,
            unshared_indicators,
        ) = self.make_batch(
            indicators,
            [IndicatorType.MD5, IndicatorType.SHA256],
            max_len=max_count,
            max_size=max_size,
        )
        try:
            if not indicators_to_push and total_indicators > 0:
                self.logger.info(
                    f"{self.log_prefix}: No valid malware indicators to push."
                )
                # skipped_iocs: unsupported type only. failed_iocs: the
                # size-cutoff remainder — not a type mismatch.
                skipped_iocs = skip_count_invalid_hashes
                failed_iocs = self._extract_indicator_values(
                    unshared_indicators
                )
                tag_targets = failed_iocs + skipped_iocs
                if enable_tagging and tag_targets:
                    count_skipped = self._add_and_remove_tags(
                        tag_targets, add_tag="Unshared"
                    )
                    if count_skipped:
                        self.logger.debug(
                            f"{self.log_prefix}: Skipped sharing of "
                            f"{count_skipped} indicator(s) due to "
                            "invalid type or exceeding size limit."
                        )
                kwargs = {
                    "success": True,
                    "message": "No malware indicators to push.",
                }
                if failed_iocs and "failed_iocs" in PushResult.model_fields:
                    kwargs["failed_iocs"] = failed_iocs
                if (
                    skipped_iocs
                    and "skipped_iocs" in PushResult.model_fields
                ):
                    kwargs["skipped_iocs"] = skipped_iocs
                return PushResult(**kwargs)

            self.logger.info(
                f"{self.log_prefix}: Out of {total_indicators}, "
                f"attempting to push {len(indicators_to_push)} hash(es)"
                f"to Netskope. Skipping {len(skip_count_invalid_hashes)} "
                "indicators due to being invalid hash(es),"
                f"Skipping {remaining_count} hash(es) due to "
                f"exceeding the 'List Size' of {max_size // BYTES_TO_MB} MB "
                f"or the 'File Hash List Value Limit' of {max_count} "
                "indicators."
            )
            data = {
                "name": list_name,
                "list": (
                    ",".join(indicators_to_push)
                    if len(indicators_to_push) > 0
                    else default_file_hash
                ),
                "token": auth_token,  # Authentication token
            }

            logger_msg = "pushing file hash list on the Netskope Tenant"
            file_hash_json = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=URLS["V1_FILEHASH_LIST"].format(tenant_name),
                method="post",
                json=data,
                error_codes=["CTE_1035", "CTE_1036"],
                message=f"Error occurred while {logger_msg}",
                verify=self.ssl_validation,
                proxies=self.proxy,
            )
            if file_hash_json.get("status") == "error":
                file_hash_errors = str(file_hash_json.get("errors", []))
                if DUPLICATE_FILE_HASH_REQUEST in file_hash_errors:
                    self.logger.info(
                        message=(
                            f"{self.log_prefix}: File hashes are not "
                            "shared as there are no changes in file hashes "
                            f"in '{list_name}' File list name "
                            "on the Netskope Tenant."
                        ),
                    )
                    # No API attempt happened here (duplicate/no-op
                    # response), but skip_count_invalid_hashes and the
                    # size-cutoff remainder were still determined
                    # upfront by make_batch and must still be reported,
                    # otherwise these values are left unexcluded from
                    # core's broad sharedWith update. skipped_iocs:
                    # unsupported type only. failed_iocs: the size-cutoff
                    # remainder — not a type mismatch.
                    skipped_iocs = skip_count_invalid_hashes
                    failed_iocs = self._extract_indicator_values(
                        unshared_indicators
                    )
                    tag_targets = failed_iocs + skipped_iocs
                    if enable_tagging and tag_targets:
                        self._add_and_remove_tags(
                            tag_targets, add_tag="Unshared"
                        )
                    kwargs = {
                        "success": True,
                        "message": "No changes in file hashes.",
                    }
                    if (
                        failed_iocs
                        and "failed_iocs" in PushResult.model_fields
                    ):
                        kwargs["failed_iocs"] = failed_iocs
                    if (
                        skipped_iocs
                        and "skipped_iocs" in PushResult.model_fields
                    ):
                        kwargs["skipped_iocs"] = skipped_iocs
                    return PushResult(**kwargs)
                else:
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Error while pushing "
                            "file hash list to Netskope."
                        ),
                        details=str(file_hash_errors),
                    )
                    return PushResult(
                        success=False,
                        message="Could not share indicators.",
                    )
            # skipped_iocs: unsupported type only. failed_iocs: the
            # size-cutoff remainder — not a type mismatch. Must be
            # computed regardless of enable_tagging — failed_iocs/
            # skipped_iocs need the complete sets independent of whether
            # we also tag them.
            skipped_iocs = skip_count_invalid_hashes
            failed_iocs = self._extract_indicator_values(unshared_indicators)
            if enable_tagging:
                self._add_and_remove_tags(
                    indicators_to_push, remove_tag="Unshared"
                )
                count_skipped = self._add_and_remove_tags(
                    failed_iocs + skipped_iocs, add_tag="Unshared"
                )
                if count_skipped:
                    self.logger.debug(
                        f"{self.log_prefix}: Skipped sharing of "
                        f"{count_skipped} indicator(s) due to "
                        "size limit or invalid type."
                    )
            self.logger.info(
                f"{self.log_prefix}: Successfully shared "
                f"{len(indicators_to_push)} hash(es) "
                f"to the File Hash List '{list_name}'."
            )
            kwargs = {
                "success": True,
                "message": "Successfully shared indicators.",
            }
            if failed_iocs and "failed_iocs" in PushResult.model_fields:
                kwargs["failed_iocs"] = failed_iocs
            if skipped_iocs and "skipped_iocs" in PushResult.model_fields:
                kwargs["skipped_iocs"] = skipped_iocs
            return PushResult(**kwargs)

        except Exception as e:
            self.notifier.error(
                f"Plugin: Netskope - {tenant_name} "
                f"Exception occurred while pushing data to Netskope. "
                f"{re.sub(r'token=([0-9a-zA-Z]*)', 'token=********&', str(repr(e)))}"  # noqa
            )
            self.logger.error(
                f"{self.log_prefix}: "
                f"Exception occurred while pushing data to Netskope.",
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
                error_code="CTE_1021",
            )
            return PushResult(success=False, message=str(e))

    def _validate_retrohunt_and_fp(self, tenant_name: str, token: str) -> bool:
        """Validate the Retrohunt and False Positive configuration.

        Args:
            tenant_name (str): Name of the Netskope tenant.
            token (str): API v2 token.

        Returns:
            bool: True if validation successful, False otherwise.
        """
        err_msg = (
            "Error occurred while validating Retrohunt API. "
            "Check if the configured tenant has 'Advanced Threat Protection' "
            "license and 'Retrohunt API Query' flag is enabled"
        )
        data = {"hash": ["ffffffffffffffffffffffffffffffff"]}
        logger_msg = "validating Retrohunt API"
        headers = {"Netskope-API-Token": resolve_secret(token)}
        try:
            response = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_RETROHUNT_HASH_INFO"].format(tenant_name),
                method="post",
                json=data,
                error_codes=["CTE_1035", "CTE_1036"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
            )

            status = response.get("status", "")
            if status and status.lower() == "error":
                self.logger.error(
                    f"{self.log_prefix}: "
                    f"{err_msg}. "
                    f"Error message: {response.get('error_message')}."
                )
                return False
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            raise NetskopeThreatExchangeException(error_message)
        return True

    def _validate_sanitize_protocol(
        self, sanitize_protocols, custom_protocols
    ) -> Union[ValidationResult, None]:
        """Validate the Sanitize Protocol action parameters.

        Rules: an empty selection means sanitization is off. 'Any' cannot
        be combined with other options. 'Custom Protocol' needs at least
        one valid protocol name in 'Sanitize URL with Custom Protocol';
        that field is ignored when 'Custom Protocol' is not selected.

        Args:
            sanitize_protocols (list): Selected protocol values.
            custom_protocols (str): Comma-separated custom protocol names.

        Returns:
            ValidationResult if the values are invalid, otherwise None.
        """
        field_name = "Sanitize Protocol (Select Protocol to strip)"
        if validation_result := self._validate_parameters(
            parameter_type="action",
            field_name=field_name,
            field_value=sanitize_protocols,
            field_type=list,
            allowed_values=SANITIZE_PROTOCOL_OPTIONS,
            is_required=False,
        ):
            return validation_result

        if (
            SANITIZE_PROTOCOL_ANY in sanitize_protocols
            and len(sanitize_protocols) > 1
        ):
            err_msg = (
                f"'Any' cannot be combined with other options in "
                f"'{field_name}'."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {VALIDATION_ERROR_MSG}{err_msg}",
                resolution=(
                    "Select only 'Any', or remove 'Any' and select the "
                    "specific protocols. 'Any' already removes every "
                    "protocol, so it is not needed with other options, "
                    "including 'Custom Protocol'."
                ),
            )
            return ValidationResult(success=False, message=err_msg)

        if SANITIZE_PROTOCOL_CUSTOM not in sanitize_protocols:
            # The custom protocol field is ignored in this case.
            return None

        custom_field_name = "Sanitize URL with Custom Protocol"
        if validation_result := self._validate_parameters(
            parameter_type="action",
            field_name=custom_field_name,
            field_value=custom_protocols,
            field_type=str,
        ):
            return validation_result
        valid_protocols, invalid_protocols = (
            self.netskope_helper.parse_custom_protocols(custom_protocols)
        )
        if invalid_protocols or not valid_protocols:
            err_msg = (
                f"Invalid protocol name provided in '{custom_field_name}'."
            )
            if invalid_protocols:
                err_msg += (
                    f" Invalid value(s): {', '.join(invalid_protocols)}."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {VALIDATION_ERROR_MSG}{err_msg}",
                resolution=(
                    "Provide comma-separated protocol names only, without "
                    "'://'. A name must start with a letter and can contain "
                    "letters, digits, '+', '.' and '-'. Example: hxxp, hxxps"
                ),
            )
            return ValidationResult(success=False, message=err_msg)
        return None

    def _validate_network_profile_action(
        self, action: Action
    ) -> Union[ValidationResult, None]:
        """Validate the Add to Network Profile action parameters.

        The limit parameters are checked in _validate_action_limits.

        Args:
            action (Action): Action to validate.

        Returns:
            Union[ValidationResult, None]: A failed result, or None when
                the parameters are valid.
        """
        try:
            network_profiles = self._get_network_profiles()
        except Exception as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while fetching "
                    "network profiles to validate the action. "
                    f"Error: {err}"
                ),
                details=traceback.format_exc(),
                resolution=(
                    "Check that the Netskope Tenant is reachable and that "
                    "the V2 API token has access to the "
                    "/api/v2/profiles/networks endpoint, then save the "
                    "action again."
                ),
            )
            return ValidationResult(success=False, message=str(err))

        def _fail(err_msg: str, resolution: str) -> ValidationResult:
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution=resolution,
            )
            return ValidationResult(success=False, message=err_msg)

        selected_profile = action.parameters.get("network_profile_name")
        if selected_profile not in list(network_profiles.keys()) + ["create"]:
            return _fail(
                "Invalid Network Profile provided. Select a Network Profile "
                "from the dropdown.",
                "Select a Network Profile from the dropdown, or select "
                "'Create new profile'.",
            )
        new_profile_name = action.parameters.get("new_profile_name", "")
        if not isinstance(new_profile_name, str):
            return _fail(
                "Invalid value provided for 'Create New Profile'.",
                "Provide a text value for 'Create New Profile'.",
            )
        new_profile_name = new_profile_name.strip()
        max_name_length = (
            MAX_NETWORK_PROFILE_NAME_LENGTH
            - NETWORK_PROFILE_ROLL_OVER_SUFFIX_LENGTH
        )
        skip_excess_ips = action.parameters.get("skip_excess_ips", "No")
        if validation_result := self._validate_parameters(
            parameter_type="action",
            field_name="Skip Excess IPs",
            field_value=skip_excess_ips,
            field_type=str,
            allowed_values=SKIP_EXCESS_IPS_OPTIONS,
        ):
            return validation_result
        if (
            selected_profile != "create"
            and skip_excess_ips == "No"
            and len(selected_profile) > max_name_length
        ):
            return _fail(
                f"The name of Network Profile '{selected_profile}' is too "
                "long to name its roll-over profiles.",
                "Select 'Yes' in 'Skip Excess IPs', or select a Network "
                f"Profile with a name of at most {max_name_length} "
                "characters.",
            )
        if selected_profile == "create":
            if not new_profile_name:
                return _fail(
                    "'Create New Profile' should not be empty when 'Create "
                    "new profile' is selected in 'Network Profile'.",
                    "Provide the name of the Network Profile to create.",
                )
            if len(new_profile_name) > max_name_length:
                return _fail(
                    "'Create New Profile' should have at most "
                    f"{max_name_length} characters.",
                    "Provide a shorter name for the Network Profile. "
                    f"{NETWORK_PROFILE_ROLL_OVER_SUFFIX_LENGTH} characters "
                    "are kept for the number of roll-over profiles.",
                )
            if any(
                char in new_profile_name
                for char in NETWORK_PROFILE_NAME_FORBIDDEN_CHARS
            ):
                return _fail(
                    "'Create New Profile' cannot contain '\"' or ';'.",
                    "Remove '\"' and ';' from the Network Profile name.",
                )

        description = action.parameters.get("new_profile_description", "")
        if validation_result := self._validate_parameters(
            parameter_type="action",
            field_name="Profile Description",
            field_value=description,
            field_type=str,
            is_required=False,
        ):
            return validation_result
        if len((description or "").strip()) > MAX_NETWORK_PROFILE_DESC_LENGTH:
            return _fail(
                "'Profile Description' should have at most "
                f"{MAX_NETWORK_PROFILE_DESC_LENGTH} characters.",
                "Provide a shorter Profile Description.",
            )

        if validation_result := self._validate_parameters(
            parameter_type="action",
            field_name="Apply Pending Changes",
            field_value=action.parameters.get("apply_pending_changes"),
            field_type=str,
            allowed_values=ENABLE_POLLING_OPTIONS,
        ):
            return validation_result

        default_value = action.parameters.get("default_value", "")
        if not isinstance(default_value, str):
            return _fail(
                "Invalid value provided for 'Default Value'.",
                "Provide a text value that starts with '#' or ';'.",
            )
        default_value = default_value.strip()
        if default_value and (
            not default_value.startswith(NETWORK_PROFILE_COMMENT_PREFIXES)
            or len(default_value) < 2
            or len(default_value) > MAX_NETWORK_PROFILE_VALUE_LENGTH
        ):
            return _fail(
                "'Default Value' should start with '#' or ';', have text "
                "after it, and have at most "
                f"{MAX_NETWORK_PROFILE_VALUE_LENGTH} characters.",
                "Use a comment such as "
                f"'{NETWORK_PROFILE_EMPTY_PLACEHOLDER}'. Do not use an IP "
                "address, because an empty profile may still be used by a "
                "policy.",
            )
        return None

    def _validate_parameters(
        self,
        parameter_type: Literal["configuration", "action"],
        field_name: str,
        field_value: Union[str, List, bool, int],
        field_type: type,
        allowed_values: Dict = None,
        min_value: int = None,
        max_value: int = None,
        is_required: bool = True,
    ) -> Union[ValidationResult, None]:
        """
        Validate the given configuration field value.

        Args:
            parameter_type (Literal["configuration", "action"]): Type of
                parameter.
            field_name (str): Name of the configuration field.
            field_value (str, List, bool, int): Value of the configuration
                field.
            field_type (type): Expected type of the configuration field.
            allowed_values (Dict, optional): Dictionary of allowed values for
                the configuration field. Defaults to None.
            min_value (int, optional): Minimum allowed value for the
                configuration field. Defaults to None.
            max_value (int, optional): Maximum allowed value for the
                configuration field. Defaults to None.
            is_required (bool, optional): Whether the field is required.
                Defaults to True.

        Returns:
            ValidationResult: ValidationResult object indicating whether the
                validation was successful or not.
        """
        if field_type is str and isinstance(field_value, str):
            field_value = field_value.strip()
        if (
            is_required
            and not isinstance(field_value, int)
            and not field_value
        ):
            err_msg = EMPTY_ERROR_MESSAGE.format(
                field_name=field_name, parameter_type=parameter_type
            )
            self.logger.error(
                message=f"{self.log_prefix}: {VALIDATION_ERROR_MSG}{err_msg}",
                resolution=(
                    f"Ensure that '{field_name}' field value is provided."
                ),
            )
            return ValidationResult(
                success=False,
                message=err_msg,
            )
        if not isinstance(field_value, field_type):
            err_msg = TYPE_ERROR_MESSAGE.format(
                field_name=field_name,
                parameter_type=parameter_type,
            )
            self.logger.error(
                message=f"{self.log_prefix}: {VALIDATION_ERROR_MSG}{err_msg}",
                resolution=(
                    f"Ensure that '{field_name}' field value is valid."
                ),
            )
            return ValidationResult(
                success=False,
                message=err_msg,
            )

        if allowed_values:
            allowed_values_str = ", ".join(allowed_values.values())
            err_msg = TYPE_ERROR_MESSAGE.format(
                field_name=field_name,
                parameter_type=parameter_type,
            )
            err_msg += INVALID_VALUE_ERROR_MESSAGE.format(
                allowed_values=allowed_values_str
            )
            if field_type is str and field_value not in allowed_values.keys():
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: {VALIDATION_ERROR_MSG}{err_msg}"
                    ),
                    resolution=(
                        "Ensure that selected value is from the "
                        "allowed values. Allowed values are: "
                        f"{allowed_values_str}."
                    ),
                )
                return ValidationResult(
                    success=False,
                    message=err_msg,
                )
            elif field_type == list:
                for value in field_value:
                    if value not in allowed_values.keys():
                        self.logger.error(
                            message=(
                                f"{self.log_prefix}: {VALIDATION_ERROR_MSG}"
                                f"{err_msg}"
                            ),
                            resolution=(
                                "Ensure that selected values are from the "
                                "allowed values. Allowed values are: "
                                f"{allowed_values_str}."
                            ),
                        )
                        return ValidationResult(
                            success=False,
                            message=err_msg,
                        )
        if (
            max_value
            and isinstance(field_value, int)
            and (field_value > max_value or field_value < min_value)
        ):
            err_msg = TYPE_ERROR_MESSAGE.format(
                field_name=field_name,
                parameter_type=parameter_type,
            )
            err_msg += (
                " Valid value should be an integer "
                f"greater than {min_value} and less than {max_value}."
            )
            self.logger.error(
                f"{self.log_prefix}: {VALIDATION_ERROR_MSG}{err_msg}",
                resolution=(
                    f"Ensure that the {field_name} value is between "
                    f"{min_value} and {max_value}."
                ),
            )
            return ValidationResult(
                success=False,
                message=err_msg,
            )

    def validate(self, configuration, tenant_name=None):
        """Validate the Plugin configuration parameters.

        Args:
            configuration: Plugin configuration parameters.
            tenant_name: Name of the tenant.

        Returns:
            cte.plugin_base.ValidateResult: ValidateResult object \
                with success flag and message.
        """
        (
            is_pull_required,
            threat_data_type,
            initial_range,
            enable_tagging,
            enable_retrohunt,
        ) = self.netskope_helper.get_configuration_parameters(configuration)

        # Validate Enable Polling
        if validation_result := self._validate_parameters(
            parameter_type="configuration",
            field_name="Enable Polling",
            field_value=is_pull_required,
            field_type=str,
            allowed_values=ENABLE_POLLING_OPTIONS,
        ):
            return validation_result

        # Validate Types of Threat Data to Pull
        if validation_result := self._validate_parameters(
            parameter_type="configuration",
            field_name="Types of Threat Data to Pull",
            field_value=threat_data_type,
            field_type=list,
            allowed_values=TYPES_OF_THREATS_OPTIONS,
        ):
            return validation_result

        # Validate Initial Range (in days)
        if validation_result := self._validate_parameters(
            parameter_type="configuration",
            field_name="Initial Range (in days)",
            field_value=initial_range,
            field_type=int,
            min_value=0,
            max_value=MAX_INITIAL_RANGE,
        ):
            return validation_result

        # Validate Enable Tagging
        if validation_result := self._validate_parameters(
            parameter_type="configuration",
            field_name="Enable Tagging",
            field_value=enable_tagging,
            field_type=str,
            allowed_values=ENABLE_TAGGING_OPTIONS,
        ):
            return validation_result

        # Validate Enable Retrohunt
        if validation_result := self._validate_parameters(
            parameter_type="configuration",
            field_name="Enable Retrohunt",
            field_value=enable_retrohunt,
            field_type=str,
            allowed_values=ENABLE_TAGGING_OPTIONS,
        ):
            return validation_result

        types = []
        if "SHA256" in threat_data_type or "MD5" in threat_data_type:
            types.append("Malware")
        if "URL" in threat_data_type:
            types.append("malsite")

        helper = AlertsHelper()
        if not tenant_name:
            tenant_name = helper.get_tenant_cte(self.name).name
        provider = plugin_provider_helper.get_provider(tenant_name=tenant_name)
        provider.permission_check(
            {"alerts": types},
            plugin_name=self.plugin_name,
            configuration_name=self.name,
        )

        if enable_retrohunt == "yes":
            tenant_name = provider.configuration.get("tenantName").strip()
            token = provider.configuration.get("v2token")
            validation = self._validate_retrohunt_and_fp(
                tenant_name=tenant_name, token=token
            )
            if not validation:
                return ValidationResult(
                    success=False,
                    message=(
                        "Validation failed querying Retrohunt API "
                        "for Clean Indicators. Check if the configured "
                        "tenant has 'Advanced Threat Protection' "
                        "license and 'Retrohunt API Query' flag is enabled."
                    ),
                )

        return ValidationResult(
            success=True,
            message="Validation Successful for Netskope plugin.",
        )

    def get_actions(self):
        """Get available actions."""
        return [
            ActionWithoutParams(
                label="Add to URL List", value="url", patch_supported=True
            ),
            ActionWithoutParams(
                label="Add to File Hash List",
                value="file",
                patch_supported=False,
            ),
            ActionWithoutParams(
                label="Add to Private App",
                value="private_app",
                patch_supported=False,
            ),
            ActionWithoutParams(
                label="Add to Destination Profile",
                value="destination_profile",
                patch_supported=True,
            ),
            ActionWithoutParams(
                label="Add to DNS Profile",
                value="dns_profile",
                patch_supported=True,
            ),
            ActionWithoutParams(
                label="Add to Network Profile",
                value="network_profile",
                patch_supported=True,
            ),
        ]

    def run_action_cleanup(self):
        """Deploy URL list changes to Netskope.

        Executes the deploy API call to apply URL list changes
        on the Netskope tenant.
        """
        helper = AlertsHelper()
        self.tenant = helper.get_tenant_cte(self.name)
        tenant_name = self.tenant.parameters.get("tenantName").strip()
        # deploy the changes.
        self.logger.debug(
            f"{self.log_prefix}: Deploying URL list changes on Netskope."
        )

        logger_msg = "deploying URL list changes on the Netskope Tenant"
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        try:
            deploy_urllist = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_URL_LIST_DEPLOY"].format(tenant_name),
                method="post",
                error_codes=["CTE_1019", "CTE_1033"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                is_handle_error_required=False,
            )
            if deploy_urllist.status_code == 400:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Error occurred "
                        f"while {logger_msg}."
                    ),
                    details=str(deploy_urllist.json().get("message", [""])[0]),
                )
                return PushResult(
                    success=False,
                    message=(
                        "Could not deploy the URL lists "
                        "on the Netskope Tenant."
                    ),
                )
            deploy_urllist = handle_status_code(
                deploy_urllist,
                error_code="CTE_1033",
                custom_message=f"Error while {logger_msg}",
                plugin=self.log_prefix,
                log=True,
            )
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            raise NetskopeThreatExchangeException(error_message)

    def validate_port(self, port) -> bool:
        """Validate the port or port range.

        Args:
            port: Port number as int/str or port range as 'lower-upper' string

        Returns:
            bool: True if port or port range is valid, False otherwise
        """
        # Handle port range (e.g., '1000-2000')
        if isinstance(port, str) and "-" in port:
            try:
                lower, upper = port.split("-")
                lower_port = int(lower.strip())
                upper_port = int(upper.strip())
                # Check if ports are within valid range
                if not (0 <= lower_port <= 65535 and 0 <= upper_port <= 65535):
                    return False
                # Check if lower is less than upper and they are not equal
                if lower_port >= upper_port:
                    return False
                return True
            except (ValueError, AttributeError):
                return False

        # Handle single port
        try:
            port = int(port)
            return 0 <= port <= 65535
        except (ValueError, TypeError):
            return False

    def validate_action(self, action: Action):
        """Validate action parameters for Netskope plugin.

        Args:
            action (Action): Action object containing parameters
                to validate.

        Returns:
            ValidationResult: Result of the validation.
        """
        if action.value not in [
            "url",
            "file",
            "private_app",
            "destination_profile",
            "dns_profile",
            "network_profile",
        ]:
            error_msg = (
                "Unsupported sharing target provided. "
                "Supported actions are 'Add to URL List', "
                "'Add to File Hash List', 'Add to Private App', "
                "'Add to Destination Profile', 'Add to DNS Profile' and "
                "'Add to Network Profile'."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {error_msg}",
                resolution=(
                    "Ensure that valid sharing target is selected "
                    "from the dropdown."
                ),
            )
            return ValidationResult(success=False, message=error_msg)

        helper = AlertsHelper()
        self.tenant = helper.get_tenant_cte(self.name)
        if action.value == "url":
            if self.tenant.parameters.get("v2token"):
                try:
                    urls = self.get_url_lists()
                except Exception as e:
                    self.logger.info(
                        message=(
                            f"{self.log_prefix}: "
                            f"Exception occurred while "
                            "validating action parameters."
                        ),
                        details=traceback.format_exc(),
                        error_code="CTE_1024",
                    )
                    return ValidationResult(success=False, message=str(e))
                list_of_urls_keys = list(urls.keys())
                list_of_urls_keys.append("create")

                list_name = action.parameters.get("list")
                new_list_name = action.parameters.get("name")

                if list_name not in list_of_urls_keys:
                    err_msg = (
                        "Invalid URL list provided. Select URL List "
                        "from the dropdown."
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        resolution=(
                            "Ensure that the URL List is selected "
                            "from the dropdown only."
                        ),
                    )
                    return ValidationResult(success=False, message=err_msg)
                if list_name == "create" and new_list_name == "":
                    err_msg = (
                        "'Create New List' should not be empty "
                        "if Create new list is selected in List Name. "
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        resolution=(
                            "Ensure that valid New List name is provided."
                        ),
                    )
                    return ValidationResult(success=False, message=err_msg)

                # Validate URL List Type
                url_list_type = action.parameters.get("url_list_type")
                if validation_result := self._validate_parameters(
                    parameter_type="action",
                    field_name="URL List Type",
                    field_value=url_list_type,
                    field_type=str,
                    allowed_values=URL_LIST_TYPE_OPTIONS,
                    is_required=False,
                ):
                    return validation_result
            else:
                if action.parameters.get("name", "") == "":
                    err_msg = "List Name should not be empty."
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        resolution=(
                            "Ensure that valid List Name is provided."
                        ),
                    )
                    return ValidationResult(success=False, message=err_msg)

            # Validate List Size
            max_url_list_cap = action.parameters.get("max_url_list_cap")
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="List Size",
                field_value=max_url_list_cap,
                field_type=int,
                min_value=0,
                max_value=7,
            ):
                return validation_result

            # Validate Default URL
            default_url = action.parameters.get("default_url", "")
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Default URL",
                field_value=default_url,
                field_type=str,
                is_required=False,
            ):
                return validation_result

            if default_url and not re.compile(REGEX_FOR_URL).match(
                default_url.strip()
            ):
                err_msg = "Invalid Default URL provided."
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=("Ensure that valid Default URL is provided."),
                )
                return ValidationResult(success=False, message=err_msg)
        elif action.value == "private_app":
            try:
                existing_private_apps = self.get_private_apps()
                existing_publishers = self.get_publishers()
            except Exception as e:
                self.logger.info(
                    f"{self.log_prefix}: "
                    f"Exception occurred while validating action parameters.",
                    details=traceback.format_exc(),
                    error_code="CTE_1042",
                )
                return ValidationResult(success=False, message=str(e))

            list_of_private_apps_list = list(existing_private_apps.keys())
            list_of_private_apps_list.append("create")

            private_app_name = action.parameters.get("private_app_name")
            new_app_name = action.parameters.get("name", "")
            if private_app_name not in list_of_private_apps_list:
                err_msg = (
                    "Invalid Private App provided. Select Private App "
                    "from the dropdown."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that the Private App is selected "
                        "from the dropdown only."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
            if private_app_name == "create" and new_app_name == "":
                err_msg = (
                    "'New Private App Name' should not be empty "
                    "if Create new private app is selected "
                    "in Private App Name."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that valid New Private App Name is provided."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # Validate Protocol
            protocols = action.parameters.get("protocol", [])
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Protocol",
                field_value=protocols,
                field_type=list,
                allowed_values=PROTOCOL_OPTIONS,
            ):
                return validation_result

            tcp_port = action.parameters.get("tcp_ports", "")
            tcp_port_list = [
                port.strip() for port in tcp_port.split(",") if port.strip()
            ]
            udp_port = action.parameters.get("udp_ports", "")
            udp_port_list = [
                port.strip() for port in udp_port.split(",") if port.strip()
            ]

            if "TCP" in protocols:
                if not tcp_port_list:
                    err_msg = (
                        "'TCP Ports' should not be empty "
                        "if 'TCP' is selected in Protocols."
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        resolution=("Ensure that valid TCP Port is provided."),
                    )
                    return ValidationResult(success=False, message=err_msg)
                if not all(self.validate_port(port) for port in tcp_port_list):
                    err_msg = (
                        "Invalid TCP Port or Port Range provided. "
                        "Valid values are between 0 and 65535."
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        resolution=(
                            "Ensure that valid TCP Port or Port Range "
                            "between 0 and 65535 provided."
                        ),
                    )
                    return ValidationResult(success=False, message=err_msg)
            if "UDP" in protocols:
                if not udp_port_list:
                    err_msg = (
                        "'UDP Ports' should not be empty "
                        "if 'UDP' is selected in Protocols."
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        resolution=("Ensure that valid UDP Port is provided."),
                    )
                    return ValidationResult(success=False, message=err_msg)
                if not all(self.validate_port(port) for port in udp_port_list):
                    err_msg = (
                        "Invalid UDP Port or Port Range provided. "
                        "Valid values are between 0 and 65535."
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        resolution=(
                            "Ensure that valid UDP Port or Port Range "
                            "between 0 and 65535 provided."
                        ),
                    )
                    return ValidationResult(success=False, message=err_msg)

            publishers = action.parameters.get("publishers", [])
            if publishers and not all(
                publisher in existing_publishers for publisher in publishers
            ):
                err_msg = "Invalid publisher provided."
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that valid publisher is selected "
                        "from the dropdown."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # Validate Use Publisher DNS
            use_publisher_dns = action.parameters.get(
                "use_publisher_dns", False
            )
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Use Publisher DNS",
                field_value=use_publisher_dns,
                field_type=bool,
                allowed_values=USE_PUBLISHER_OPTIONS,
            ):
                return validation_result

            default_url = action.parameters.get("default_url", "")
            if default_url is None or not re.compile(REGEX_HOST).match(
                default_url.strip()
            ):
                err_msg = "Invalid Default Host provided."
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=("Ensure that valid Default Host is provided."),
                )
                return ValidationResult(success=False, message=err_msg)
        elif action.value == "file":
            is_v1_token = resolve_secret(self.tenant.parameters.get("token"))
            if not is_v1_token:
                err_msg = (
                    "V1 token is not provided. "
                    "Please configure V1 token under Settings > "
                    "Tenants to share file hashes."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that V1 token is configured for "
                        "Netskope Tenant."
                        "Please configure V1 token under Settings > "
                        "Tenants to share file hashes."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # Validate List Name
            file_list_name = action.parameters.get("file_list", "")
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="List Name",
                field_value=file_list_name,
                field_type=str,
            ):
                return validation_result

            # Validate List Size
            max_file_hash_cap = action.parameters.get("max_file_hash_cap")
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="List Size",
                field_value=max_file_hash_cap,
                field_type=int,
                min_value=0,
                max_value=8,
            ):
                return validation_result
        elif action.value == "destination_profile":
            destination_profiles = self._get_destination_profiles()
            profile_names = list(destination_profiles.keys()) + ["create"]
            selected_profile = action.parameters.get(
                "destination_profile_name"
            )
            if selected_profile not in profile_names:
                error_msg = (
                    "Invalid Destination Profile provided. "
                    "Select Destination Profile from the dropdown."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {error_msg}",
                    resolution=(
                        "Ensure that the Destination Profile "
                        "is selected from the dropdown."
                    ),
                )
                return ValidationResult(
                    success=False,
                    message=error_msg,
                )

            new_profile_name = action.parameters.get(
                "new_profile_name", ""
            ).strip()
            if selected_profile == "create" and not new_profile_name:
                error_msg = (
                    "Create New Profile should not be empty if "
                    "'Create new profile' is selected in "
                    "Destination Profile."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {error_msg}",
                    resolution=(
                        "Ensure that a non empty valid 'Create New Profile' "
                        "is provided."
                    ),
                )
                return ValidationResult(
                    success=False,
                    message=error_msg,
                )
            if (
                new_profile_name
                and len(new_profile_name) > MAX_PROFILE_NAME_LENGTH
            ):
                error_msg = (
                    f"Create New Profile should be less than or equal to "
                    f"{MAX_PROFILE_NAME_LENGTH} characters."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {error_msg}",
                    resolution=(
                        "Ensure that the Create New Profile is less than "
                        f"or equal to {MAX_PROFILE_NAME_LENGTH} characters."
                    ),
                )
                return ValidationResult(
                    success=False,
                    message=error_msg,
                )

            # Validate Profile Description
            new_profile_description = action.parameters.get(
                "new_profile_description", ""
            )
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Profile Description",
                field_value=new_profile_description,
                field_type=str,
                is_required=False,
            ):
                return validation_result
            if (
                new_profile_name
                and new_profile_description
                and len(new_profile_description) > MAX_PROFILE_DESC_LENGTH
            ):
                error_msg = (
                    f"Profile Description should be less than or equal to "
                    f"{MAX_PROFILE_DESC_LENGTH} characters."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {error_msg}",
                    resolution=(
                        "Ensure that the Profile Description is less than "
                        f"or equal to {MAX_PROFILE_DESC_LENGTH} characters."
                    ),
                )
                return ValidationResult(
                    success=False,
                    message=error_msg,
                )

            # Validate Match Type
            match_type = action.parameters.get(
                "profile_match_type", "insensitive"
            )
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Match Type",
                field_value=match_type,
                field_type=str,
                allowed_values=MATCH_TYPE_OPTIONS,
                is_required=False,
            ):
                return validation_result

            # Validate Apply Pending Changes
            apply_pending_changes = action.parameters.get(
                "apply_pending_changes", "No"
            )
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Apply Pending Changes",
                field_value=apply_pending_changes,
                field_type=str,
                allowed_values=ENABLE_POLLING_OPTIONS,
            ):
                return validation_result

            # Validate Sanitize Protocol
            if validation_result := self._validate_sanitize_protocol(
                action.parameters.get("sanitize_protocols") or [],
                action.parameters.get("sanitize_custom_protocol") or "",
            ):
                return validation_result
        elif action.value == "dns_profile":
            try:
                dns_profiles = self._get_dns_profiles()
                valid_security_categories = self._get_security_categories()
                valid_record_types = self._get_record_types()
            except Exception as e:
                self.logger.info(
                    message=(
                        f"{self.log_prefix}: "
                        "Exception occurred while validating "
                        "action parameters."
                    ),
                    details=traceback.format_exc(),
                )
                return ValidationResult(success=False, message=str(e))

            # Validate Action Type
            dns_profile_action_type = action.parameters.get(
                "dns_profile_action_type"
            )
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Action Type",
                field_value=dns_profile_action_type,
                field_type=str,
                allowed_values=DNS_PROFILE_ACTION_TYPE_OPTIONS,
            ):
                return validation_result

            # Validate DNS Profile selection
            valid_profile_values = {
                f"{name}{CUSTOM_SEPARATOR}{profile_id}"
                for name, profile_id in dns_profiles.items()
            }
            valid_profile_values.add(
                f"Create new DNS Profile{CUSTOM_SEPARATOR}create"
            )
            selected_profile = action.parameters.get("dns_profile_name")
            if selected_profile not in valid_profile_values:
                err_msg = (
                    "Invalid DNS Profile provided. Select DNS Profile "
                    "from the dropdown."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that the DNS Profile is selected "
                        "from the dropdown only."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            is_create_new_profile = selected_profile.endswith(
                f"{CUSTOM_SEPARATOR}create"
            )
            new_profile_name = action.parameters.get(
                "new_profile_name", ""
            ).strip()
            if is_create_new_profile and not new_profile_name:
                err_msg = (
                    "'Create New DNS Profile' should not be empty if "
                    "'Create new DNS Profile' is selected in DNS Profile."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that valid 'Create New DNS Profile' "
                        "is provided."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
            if (
                new_profile_name
                and len(new_profile_name) > MAX_DNS_PROFILE_NAME_LENGTH
            ):
                err_msg = (
                    "'Create New DNS Profile' should be less than or "
                    f"equal to {MAX_DNS_PROFILE_NAME_LENGTH} characters."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that 'Create New DNS Profile' is less "
                        "than or equal to "
                        f"{MAX_DNS_PROFILE_NAME_LENGTH} characters."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
            if new_profile_name and any(
                ch in new_profile_name for ch in ("(", ")", '"')
            ):
                err_msg = (
                    "'Create New DNS Profile' cannot contain "
                    "parentheses '(' or ')' or double quotes '\"'."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Remove parentheses and double quotes from "
                        "'Create New DNS Profile'."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # Validate Profile Description
            new_profile_description = action.parameters.get(
                "new_profile_description", ""
            )
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Profile Description",
                field_value=new_profile_description,
                field_type=str,
                is_required=False,
            ):
                return validation_result
            if (
                new_profile_description
                and len(new_profile_description) > MAX_DNS_PROFILE_DESC_LENGTH
            ):
                err_msg = (
                    "Profile Description should be less than or equal to "
                    f"{MAX_DNS_PROFILE_DESC_LENGTH} characters."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that the Profile Description is less than "
                        f"or equal to {MAX_DNS_PROFILE_DESC_LENGTH} "
                        "characters."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # Validate Categories
            selected_categories = action.parameters.get(
                "dns_security_categories", []
            )
            if not isinstance(selected_categories, list):
                err_msg = (
                    "Invalid value provided for the action parameter "
                    "'Categories'."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that Categories are selected "
                        "from the dropdown only."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
            invalid_categories = [
                category
                for category in selected_categories
                if category not in valid_security_categories
            ]
            if invalid_categories:
                err_msg = (
                    "Invalid Categories provided: "
                    f"{', '.join(invalid_categories)}."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that Categories are selected "
                        "from the dropdown only."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # Disallow selecting the same Security Category with both
            # '(Block)' and '(Sinkhole)' actions.
            category_action_pattern = re.compile(
                r"^(?P<base>.+?)\s*\((?P<action>Block|Sinkhole)\)$"
            )
            base_to_actions: Dict[str, set] = {}
            has_sinkhole_category = False
            for category in selected_categories:
                match = category_action_pattern.match(category)
                if not match:
                    continue
                base = match.group("base").strip()
                action_suffix = match.group("action")
                base_to_actions.setdefault(base, set()).add(action_suffix)
                if action_suffix == "Sinkhole":
                    has_sinkhole_category = True
            conflicting_categories = sorted(
                base
                for base, actions in base_to_actions.items()
                if {"Block", "Sinkhole"}.issubset(actions)
            )
            if conflicting_categories:
                err_msg = (
                    "Conflicting Categories provided: "
                    f"{', '.join(conflicting_categories)}. "
                    "A Category cannot be selected with both "
                    "'(Block)' and '(Sinkhole)' actions."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Select either the '(Block)' or '(Sinkhole)' "
                        "variant of a Category, not both."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # Validate Sinkhole IP
            sinkhole_ip = action.parameters.get("sinkhole_ip", "").strip()
            if has_sinkhole_category and not sinkhole_ip:
                err_msg = (
                    "Sinkhole IP is required when a Category "
                    "with the '(Sinkhole)' action is selected."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Provide a valid IPv4 address for Sinkhole IP."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
            if sinkhole_ip:
                try:
                    ipaddress.IPv4Address(sinkhole_ip)
                except ValueError:
                    err_msg = (
                        "Invalid Sinkhole IP provided. Provide a valid "
                        "IPv4 address."
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg}",
                        resolution=(
                            "Ensure that a valid IPv4 address is "
                            "provided for Sinkhole IP."
                        ),
                    )
                    return ValidationResult(success=False, message=err_msg)

            # Validate Record Types
            selected_record_types = action.parameters.get(
                "dns_record_types", []
            )
            if not isinstance(selected_record_types, list):
                err_msg = (
                    "Invalid value provided for the action parameter "
                    "'Record Types'."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that Record Types are selected "
                        "from the dropdown only."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
            if not selected_record_types:
                err_msg = "Record Types is a required action parameter."
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Select one or more Record Types from the " "dropdown."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
            invalid_record_types = [
                record_type
                for record_type in selected_record_types
                if record_type not in valid_record_types
            ]
            if invalid_record_types:
                err_msg = (
                    "Invalid Record Types provided: "
                    f"{', '.join(invalid_record_types)}."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Ensure that Record Types are selected "
                        "from the dropdown only."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # 'All Record Types' is exclusive — it cannot be combined
            # with any other Record Type value.
            if (
                "All Record Types" in selected_record_types
                and len(selected_record_types) > 1
            ):
                err_msg = (
                    "'All Record Types' cannot be selected together "
                    "with other Record Types."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Either select 'All Record Types' on its own "
                        "or select specific Record Types without "
                        "'All Record Types'."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

            # Validate Block all except Allow list
            block_all_except_allow_list = action.parameters.get(
                "block_all_except_allow_list"
            )
            if validation_result := self._validate_parameters(
                parameter_type="action",
                field_name="Block all except Allow list",
                field_value=block_all_except_allow_list,
                field_type=str,
                allowed_values=BLOCK_ALL_EXCEPT_ALLOW_LIST_OPTIONS,
            ):
                return validation_result

            # 'Block all except Allow list' must be 'No' when Action Type
            # is 'Add to DNS Profile Block List'.
            if (
                dns_profile_action_type == "add_to_block_list"
                and block_all_except_allow_list == "True"
            ):
                err_msg = (
                    "'Block all except Allow list' must be 'No' when "
                    "Action Type is 'Add to Domain Blocklist'."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=(
                        "Select 'No' for 'Block all except Allow list' "
                        "or change Action Type to 'Add to Domain "
                        "Allowlist'."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
        elif action.value == "network_profile":
            if validation_result := self._validate_network_profile_action(
                action
            ):
                return validation_result

        if validation_result := self._validate_action_limits(action):
            return validation_result

        return ValidationResult(success=True, message="Validation successful.")

    def _validate_limit_value(
        self, field_name: str, value, max_value: int = None
    ) -> Union[ValidationResult, None]:
        """Validate one limit action parameter.

        Empty means "use the default", so it is valid.

        Args:
            field_name (str): Field label.
            value: Field value.
            max_value (int, optional): Highest allowed value.

        Returns:
            Union[ValidationResult, None]: A failed result, or None when
                the value is valid.
        """
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        number = None
        if isinstance(value, bool):
            number = None
        elif isinstance(value, int):
            number = value
        elif isinstance(value, float) and value.is_integer():
            number = int(value)
        elif isinstance(value, str) and value.strip().isdigit():
            number = int(value.strip())
        if number is None or number < 1 or (
            max_value is not None and number > max_value
        ):
            if max_value is None:
                err_msg = (
                    f"'{field_name}' should be a whole number greater "
                    "than 0."
                )
                resolution = (
                    f"Provide a whole number greater than 0 for "
                    f"'{field_name}', or leave it empty to use the default."
                )
            else:
                err_msg = (
                    f"'{field_name}' should be a whole number between 1 "
                    f"and {max_value}."
                )
                resolution = (
                    f"Provide a whole number between 1 and {max_value} for "
                    f"'{field_name}', or leave it empty to use the default."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {VALIDATION_ERROR_MSG}{err_msg}",
                resolution=resolution,
            )
            return ValidationResult(success=False, message=err_msg)
        return None

    def _validate_action_limits(
        self, action: Action
    ) -> Union[ValidationResult, None]:
        """Validate the limit action parameters of an action.

        Args:
            action (Action): Action to validate.

        Returns:
            Union[ValidationResult, None]: A failed result, or None when
                every limit is valid.
        """
        # (label, key, default, highest allowed value)
        limit_fields = {
            "url": [
                (
                    "URL List Value Limit",
                    "max_url_list_count",
                    DEFAULT_URL_LIST_COUNT_LIMIT,
                    None,
                ),
            ],
            "file": [
                (
                    "File Hash List Value Limit",
                    "max_file_hash_count",
                    DEFAULT_FILE_HASH_COUNT_LIMIT,
                    None,
                ),
            ],
            "private_app": [
                (
                    "Host Limit per Private App",
                    "max_private_app_hosts",
                    DEFAULT_PRIVATE_APP_HOST_LIMIT,
                    None,
                ),
            ],
            "destination_profile": [
                (
                    "Exact Match Value Limit per Profile",
                    "exact_match_profile_limit",
                    DESTINATION_PROFILE_EXACT_PER_PROFILE_LIMIT,
                    None,
                ),
                (
                    "Max Destination Profile Values per Tenant",
                    "exact_match_total_limit",
                    DESTINATION_PROFILE_EXACT_TOTAL_LIMIT,
                    None,
                ),
                (
                    "RegEx Value Limit per Tenant",
                    "regex_total_limit",
                    DESTINATION_PROFILE_REGEX_TOTAL_LIMIT,
                    None,
                ),
            ],
            "dns_profile": [
                (
                    "Profile Size",
                    "max_dns_profile_size",
                    DEFAULT_DNS_PROFILE_SIZE_MB,
                    MAX_DNS_PROFILE_SIZE_MB,
                ),
            ],
            "network_profile": [
                (
                    "Value Limit per Profile",
                    "network_profile_value_limit",
                    NETWORK_PROFILE_PER_PROFILE_LIMIT,
                    None,
                ),
                (
                    "Value Limit per Tenant",
                    "network_profile_total_limit",
                    NETWORK_PROFILE_TENANT_TOTAL_LIMIT,
                    None,
                ),
            ],
        }
        fields = limit_fields.get(action.value, [])
        for label, key, _, max_value in fields:
            if validation_result := self._validate_limit_value(
                label, action.parameters.get(key), max_value
            ):
                return validation_result

        # A per-profile limit cannot be more than the per-tenant limit.
        pairs = {
            "destination_profile": (0, 1),
            "network_profile": (0, 1),
        }
        if action.value in pairs:
            per_index, total_index = pairs[action.value]
            per_label, per_key, per_default, _ = fields[per_index]
            total_label, total_key, total_default, _ = fields[total_index]
            per_value = self.netskope_helper.resolve_limit(
                action.parameters.get(per_key), per_default
            )
            total_value = self.netskope_helper.resolve_limit(
                action.parameters.get(total_key), total_default
            )
            if per_value > total_value:
                err_msg = (
                    f"'{per_label}' ({per_value}) cannot be more than "
                    f"'{total_label}' ({total_value})."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {VALIDATION_ERROR_MSG}"
                    f"{err_msg}",
                    resolution=(
                        f"Make '{per_label}' less than or equal to "
                        f"'{total_label}'."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)
        return None

    @staticmethod
    def _limit_field(
        label: str, key: str, default: int, description: str
    ) -> Dict:
        """Build a number field for a limit action parameter.

        Args:
            label (str): Field label.
            key (str): Field key.
            default (int): Default limit.
            description (str): What the limit is. The default value and
                how to use the field are added to it.

        Returns:
            Dict: Field definition.
        """
        return {
            "label": label,
            "key": key,
            "type": "number",
            "default": default,
            "mandatory": False,
            "description": (
                f"{description} The default is {default}. Change it only "
                "if your Netskope Tenant has a different limit. Leave it "
                f"empty to use {default}."
            ),
        }

    def get_action_fields(self, action: Action):
        """Get action-specific fields for the given action.

        Args:
            action (Action): Action object to get fields for.

        Returns:
            List: List of field definitions for the action.
        """
        helper = AlertsHelper()
        self.tenant = helper.get_tenant_cte(self.name)
        if action.value == "url":
            if self.tenant.parameters.get("v2token"):
                urls = self.get_url_lists()
                field = [
                    {
                        "label": "List Name",
                        "key": "list",
                        "type": "choice",
                        "choices": [
                            {"key": key, "value": key}
                            for key in sorted(urls.keys())
                        ]
                        + [{"key": "Create new list", "value": "create"}],
                        "default": "",
                        "mandatory": True,
                        "description": "Select a URL list.",
                    },
                    {
                        "label": "Create New List",
                        "key": "name",
                        "type": "text",
                        "default": "",
                        "mandatory": False,
                        "description": (
                            "Create URL list with given name. "
                            "(Only Enter if you have selected "
                            "'Create new list' in List.)"
                        ),
                    },
                    {
                        "label": "URL List Type",
                        "key": "url_list_type",
                        "type": "choice",
                        "choices": [
                            {"key": "Exact", "value": "Exact"},
                            {"key": "Regex", "value": "Regex"},
                        ],
                        "default": "Exact",
                        "mandatory": False,
                        "description": (
                            "Type of URL List on Netskope where malsites "
                            "should be stored."
                        ),
                    },
                ]
            else:
                field = [
                    {
                        "label": "List Name",
                        "key": "name",
                        "type": "text",
                        "default": "",
                        "mandatory": True,
                        "description": (
                            "Update Existing URL list with given name."
                        ),
                    }
                ]

            return [
                *field,
                {
                    "label": "List Size",
                    "key": "max_url_list_cap",
                    "type": "number",
                    "default": 7,
                    "mandatory": True,
                    "description": (
                        "Size of allowed payload(In MBs) for URL list. "
                        "Maximum size of the list is 7MB."
                    ),
                },
                self._limit_field(
                    label="URL List Value Limit",
                    key="max_url_list_count",
                    default=DEFAULT_URL_LIST_COUNT_LIMIT,
                    description=(
                        "Maximum number of indicators to share to the URL "
                        "list."
                    ),
                ),
                {
                    "label": "Default URL",
                    "key": "default_url",
                    "type": "text",
                    "default": "cedefaultpush.io",
                    "mandatory": False,
                    "description": (
                        "The default URL to be used when "
                        "the URL list is empty."
                    ),
                },
            ]
        if action.value == "file":
            return [
                {
                    "label": "List Name",
                    "key": "file_list",
                    "type": "text",
                    "default": "",
                    "mandatory": True,
                    "description": (
                        "The name of Existing File Hash List on Netskope "
                        "where malware file hashes should be pushed."
                    ),
                },
                {
                    "label": "List Size",
                    "key": "max_file_hash_cap",
                    "type": "number",
                    "default": 8,
                    "mandatory": True,
                    "description": (
                        "Size of allowed payload(In MBs) for File Hash List. "
                        "Maximum size of the list is 8MB."
                    ),
                },
                self._limit_field(
                    label="File Hash List Value Limit",
                    key="max_file_hash_count",
                    default=DEFAULT_FILE_HASH_COUNT_LIMIT,
                    description=(
                        "Maximum number of file hashes to share to the File "
                        "Hash List."
                    ),
                ),
                {
                    "label": "Default File Hash",
                    "key": "default_file_hash",
                    "type": "text",
                    "default": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",  # noqa
                    "mandatory": False,
                    "description": (
                        "The default MD5/SHA256 file hash to be used "
                        "when the file hash list is empty."
                    ),
                },
            ]
        if action.value == "private_app":
            existing_private_apps = self.get_private_apps()
            existing_publishers = self.get_publishers()
            field = [
                {
                    "label": "Private App Name",
                    "key": "private_app_name",
                    "type": "choice",
                    "choices": [
                        {"key": key, "value": key}
                        for key in sorted(existing_private_apps.keys())
                    ]
                    + [{"key": "Create new private app", "value": "create"}],
                    "default": "",
                    "mandatory": True,
                    "description": "Select a private app.",
                },
                {
                    "label": "Create New Private App",
                    "key": "name",
                    "type": "text",
                    "default": "",
                    "mandatory": False,
                    "description": (
                        "Create private app with given name. "
                        "(Only enter if you have selected "
                        "'Create new private app' in Private App Name.)"
                    ),
                },
                {
                    "label": "Protocol",
                    "key": "protocol",
                    "type": "multichoice",
                    "choices": [
                        {"key": "UDP", "value": "UDP"},
                        {"key": "TCP", "value": "TCP"},
                    ],
                    "default": ["TCP", "UDP"],
                    "mandatory": True,
                    "description": "Protocol.",
                },
                {
                    "label": "TCP Ports",
                    "key": "tcp_ports",
                    "type": "text",
                    "default": "",
                    "mandatory": False,
                    "description": (
                        "Comma-separated ports or port ranges for "
                        "the TCP protocol. (e.g. 443, 8080-8090)"
                        "(Only enter if you have selected 'TCP' in Protocol.)"
                    ),
                },
                {
                    "label": "UDP Ports",
                    "key": "udp_ports",
                    "type": "text",
                    "default": "",
                    "mandatory": False,
                    "description": (
                        "Comma-separated ports or port ranges for "
                        "the UDP protocol. (e.g. 443, 8080-8090)"
                        "(Only enter if you have selected 'UDP' in Protocol.)"
                    ),
                },
                {
                    "label": "Publisher",
                    "key": "publishers",
                    "type": "multichoice",
                    "choices": [
                        {"key": key, "value": key}
                        for key in sorted(existing_publishers.keys())
                    ],
                    "default": (
                        []
                        if not existing_publishers.keys()
                        else [list(existing_publishers.keys())[0]]
                    ),
                    "mandatory": False,
                    "description": "Select publishers.",
                },
                {
                    "label": "Use Publisher DNS",
                    "key": "use_publisher_dns",
                    "type": "choice",
                    "choices": [
                        {"key": "No", "value": False},
                        {"key": "Yes", "value": True},
                    ],
                    "default": False,
                    "mandatory": True,
                    "description": "Use publishers DNS.",
                },
                {
                    "label": "Default Host",
                    "key": "default_url",
                    "type": "text",
                    "default": "cedefaultpush.io",
                    "mandatory": False,
                    "description": (
                        "The default Host to be used when the "
                        "private app is empty."
                    ),
                },
                self._limit_field(
                    label="Host Limit per Private App",
                    key="max_private_app_hosts",
                    default=DEFAULT_PRIVATE_APP_HOST_LIMIT,
                    description=(
                        "Maximum number of hosts to share to the private "
                        "app. Hosts over this limit are not shared."
                    ),
                ),
            ]
            return field
        if action.value == "destination_profile":
            destination_profiles = self._get_destination_profiles()
            fields = [
                {
                    "label": "Destination Profile",
                    "key": "destination_profile_name",
                    "type": "choice",
                    "choices": [
                        {"key": key, "value": key}
                        for key in sorted(destination_profiles.keys())
                    ]
                    + [{"key": "Create new profile", "value": "create"}],
                    "default": "",
                    "mandatory": True,
                    "description": "Select a Destination Profile list.",
                },
                {
                    "label": "Create New Profile",
                    "key": "new_profile_name",
                    "type": "text",
                    "default": "",
                    "mandatory": False,
                    "description": (
                        "Create Destination Profile with given name. "
                        "(Only Enter if you have selected "
                        "'Create new profile' in Destination Profile Name) "
                        "Create New Profile should be less than or equal to "
                        f"{MAX_PROFILE_NAME_LENGTH} characters."
                    ),
                },
                {
                    "label": "Profile Description",
                    "key": "new_profile_description",
                    "type": "text",
                    "default": "Created from Netskope CE.",
                    "mandatory": False,
                    "description": (
                        "Create Destination Profile with given description. "
                        "(Only Enter if you have selected "
                        "'Create new profile' in Destination Profile Name) "
                        "Profile Description should be less than or equal to "
                        f"{MAX_PROFILE_DESC_LENGTH} characters."
                    ),
                },
                {
                    "label": "Match Type",
                    "key": "profile_match_type",
                    "type": "choice",
                    "choices": [
                        {
                            "key": "Exact (Case Insensitive)",
                            "value": "insensitive",
                        },
                        {
                            "key": "Exact (Case Sensitive)",
                            "value": "sensitive",
                        },
                        {"key": "RegEx", "value": "regex"},
                    ],
                    "default": "insensitive",
                    "mandatory": False,
                    "description": (
                        "Match Type of New Destination Profile on Netskope "
                        "where malsites is shared."
                    ),
                },
                {
                    "label": "Sanitize Protocol (Select Protocol to strip)",
                    "key": "sanitize_protocols",
                    "type": "multichoice",
                    "choices": [
                        {"key": label, "value": value}
                        for value, label in SANITIZE_PROTOCOL_OPTIONS.items()
                    ],
                    "default": [],
                    "mandatory": False,
                    "description": (
                        "Select the protocol(s) to remove from the start of "
                        "URL values before sharing them to the Destination "
                        "Profile. For example, 'https://example.com/path' "
                        "is shared as 'example.com/path'. The trailing '/' "
                        "is removed as well, so 'https://bad.com/' is shared "
                        "as 'bad.com'. Only URL indicators are changed. This "
                        "applies to "
                        "all Match Types. Select 'Any' to remove any "
                        "protocol at the start of the value, together with "
                        "its '://'. A '://' later in the value is not "
                        "changed. "
                        "'Any' cannot be combined with other options, "
                        "including 'Custom Protocol', as it already removes "
                        "any protocol. "
                        "Select 'Custom Protocol' to remove the "
                        "protocol(s) given in 'Sanitize URL with Custom "
                        "Protocol'. Leave it empty to share the values "
                        "without any change."
                    ),
                },
                {
                    "label": "Sanitize URL with Custom Protocol",
                    "key": "sanitize_custom_protocol",
                    "type": "text",
                    "default": "",
                    "mandatory": False,
                    "description": (
                        "Comma-separated protocol name(s) to remove, for "
                        "example 'hxxp, hxxps'. Provide only the protocol "
                        "name, without '://'. This is used only when "
                        "'Custom Protocol' is selected in 'Sanitize "
                        "Protocol (Select Protocol to strip)'; otherwise it "
                        "is ignored."
                    ),
                },
                {
                    "label": "Apply Pending Changes",
                    "key": "apply_pending_changes",
                    "type": "choice",
                    "choices": [
                        {"key": "Yes", "value": "Yes"},
                        {"key": "No", "value": "No"},
                    ],
                    "default": "No",
                    "mandatory": True,
                    "description": (
                        "Apply pending changes to the provided "
                        "Destination Profile before sharing new indicators."
                    ),
                },
                self._limit_field(
                    label="Exact Match Value Limit per Profile",
                    key="exact_match_profile_limit",
                    default=DESTINATION_PROFILE_EXACT_PER_PROFILE_LIMIT,
                    description=(
                        "Maximum number of values one Exact (Case Sensitive "
                        "or Case Insensitive) Destination Profile can hold "
                        "on your Netskope Tenant. Not used for RegEx "
                        "profiles."
                    ),
                ),
                self._limit_field(
                    label="Max Destination Profile Values per Tenant",
                    key="exact_match_total_limit",
                    default=DESTINATION_PROFILE_EXACT_TOTAL_LIMIT,
                    description=(
                        "Maximum number of values all Destination Profiles "
                        "together can hold on your Netskope Tenant. Counts "
                        "the values of Exact (Case Sensitive or Case "
                        "Insensitive) and RegEx profiles."
                    ),
                ),
                self._limit_field(
                    label="RegEx Value Limit per Tenant",
                    key="regex_total_limit",
                    default=DESTINATION_PROFILE_REGEX_TOTAL_LIMIT,
                    description=(
                        "Maximum number of values all RegEx Destination "
                        "Profiles together can hold on your Netskope "
                        "Tenant. Not used for Exact profiles."
                    ),
                ),
            ]
            return fields
        if action.value == "dns_profile":

            dns_profiles = self._get_dns_profiles()
            dns_profiles["Create new DNS Profile"] = "create"
            dns_profiles_list = [
                {"key": name, "value": f"{name}{CUSTOM_SEPARATOR}{id}"}
                for name, id in dns_profiles.items()
            ]

            record_types = self._get_record_types()
            record_types_list = [
                {"key": rt, "value": rt} for rt in record_types
            ]

            security_categories = self._get_security_categories()
            security_categories_list = [
                {"key": sc, "value": sc} for sc in security_categories
            ]
            fields = [
                {
                    "label": "Action Type",
                    "key": "dns_profile_action_type",
                    "type": "choice",
                    "choices": [
                        {
                            "key": "Add to Domain Allowlist",
                            "value": "add_to_allow_list",
                        },
                        {
                            "key": "Add to Domain Blocklist",
                            "value": "add_to_block_list",
                        },
                    ],
                    "default": "add_to_allow_list",
                    "mandatory": True,
                    "description": "Select action to perform on DNS Profile.",
                },
                {
                    "label": "DNS Profile",
                    "key": "dns_profile_name",
                    "type": "choice",
                    # Using () as custom separator since DNS profile name does
                    # not support circular brackets
                    "choices": dns_profiles_list,
                    "default": dns_profiles_list[0]["value"],
                    "mandatory": True,
                    "description": "Select a existing DNS Profile.",
                },
                {
                    "label": "Create New DNS Profile",
                    "key": "new_profile_name",
                    "type": "text",
                    "default": "",
                    "mandatory": False,
                    "description": (
                        "Create DNS Profile with the given name. "
                        "(Only Enter if you have selected "
                        "'Create new profile' in DNS Profile parameter) "
                        "Create New Profile should be less than or equal to "
                        f"{MAX_DNS_PROFILE_NAME_LENGTH} characters."
                    ),
                },
                {
                    "label": "Profile Description",
                    "key": "new_profile_description",
                    "type": "text",
                    "default": "Created from Netskope CE.",
                    "mandatory": False,
                    "description": (
                        "Create DNS Profile with given description. "
                        "(Only Enter if you have selected "
                        "'Create new profile' in DNS Profile parameter) "
                        "Profile Description should be less than or equal to "
                        f"{MAX_DNS_PROFILE_DESC_LENGTH} characters."
                    ),
                },
                {
                    "label": "Categories",
                    "key": "dns_security_categories",
                    "type": "multichoice",
                    "choices": security_categories_list,
                    "default": (
                        [security_categories_list[0]["value"]]
                        if security_categories_list
                        else []
                    ),
                    "mandatory": False,
                    "description": (
                        "Select one or more Categories along with "
                        "the action to apply (Block or Sinkhole). The same "
                        "category cannot be selected with both 'Block' "
                        "and 'Sinkhole' actions. Selecting any "
                        "'Sinkhole' variant requires a value in the "
                        "'Sinkhole IP' parameter."
                    ),
                },
                {
                    "label": "Sinkhole IP",
                    "key": "sinkhole_ip",
                    "type": "text",
                    "default": "",
                    "mandatory": False,
                    "description": (
                        "Enter a Sinkhole IP. (Only enter if you have selected"
                        " a sinkhole category action in the Categories"
                        " parameter)"
                    ),
                },
                {
                    "label": "Record Types",
                    "key": "dns_record_types",
                    "type": "multichoice",
                    "choices": record_types_list,
                    "default": (
                        [record_types_list[0]["value"]]
                        if record_types_list
                        else []
                    ),
                    "mandatory": True,
                    "description": (
                        "Select one or more Record Types. "
                        "'All Record Types' cannot be selected together "
                        "with any other Record Type value."
                    ),
                },
                {
                    "label": "Block all except Allow list",
                    "key": "block_all_except_allow_list",
                    "type": "choice",
                    "choices": [
                        {
                            "key": "Yes",
                            "value": "True",
                        },
                        {
                            "key": "No",
                            "value": "False",
                        },
                    ],
                    "default": "False",
                    "mandatory": True,
                    "description": (
                        "Select 'Yes' to block all DNS traffic "
                        "except domains on this profile's allowlist; select "
                        "'No' to allow all traffic except the listed domains."
                    ),
                },
                {
                    "label": "Profile Size",
                    "key": "max_dns_profile_size",
                    "type": "number",
                    "default": DEFAULT_DNS_PROFILE_SIZE_MB,
                    "mandatory": False,
                    "description": (
                        "Maximum size (in MB) of the DNS Profile request "
                        "that holds the domains. The Allow List and the "
                        "Block List each have their own limit of this size; "
                        "they do not share it. Domains that do not fit are "
                        f"not shared. The value must be between 1 and "
                        f"{MAX_DNS_PROFILE_SIZE_MB}. Leave it empty to use "
                        f"{DEFAULT_DNS_PROFILE_SIZE_MB}."
                    ),
                },
            ]
            return fields
        if action.value == "network_profile":
            network_profiles = self._get_network_profiles()
            max_name_length = (
                MAX_NETWORK_PROFILE_NAME_LENGTH
                - NETWORK_PROFILE_ROLL_OVER_SUFFIX_LENGTH
            )
            return [
                {
                    "label": "Network Profile",
                    "key": "network_profile_name",
                    "type": "choice",
                    "choices": [
                        {"key": name, "value": name}
                        for name in sorted(network_profiles.keys())
                    ]
                    + [{"key": "Create new profile", "value": "create"}],
                    "default": "",
                    "mandatory": True,
                    "description": (
                        "Select a Network Profile, or select 'Create new "
                        "profile' to create one."
                    ),
                },
                {
                    "label": "Create New Profile",
                    "key": "new_profile_name",
                    "type": "text",
                    "default": "",
                    "mandatory": False,
                    "description": (
                        "Name of the Network Profile to create. Used only "
                        "when 'Create new profile' is selected in 'Network "
                        "Profile'. It can have at most "
                        f"{max_name_length} "
                        "characters, to leave room for the number of "
                        "roll-over profiles, and cannot contain '\"' or ';'."
                    ),
                },
                {
                    "label": "Profile Description",
                    "key": "new_profile_description",
                    "type": "text",
                    "default": "Created from Netskope CE.",
                    "mandatory": False,
                    "description": (
                        "Description of the new Network Profile. Used only "
                        "when the profile is created. It can have at most "
                        f"{MAX_NETWORK_PROFILE_DESC_LENGTH} characters."
                    ),
                },
                {
                    "label": "Apply Pending Changes",
                    "key": "apply_pending_changes",
                    "type": "choice",
                    "choices": [
                        {"key": "Yes", "value": "Yes"},
                        {"key": "No", "value": "No"},
                    ],
                    "default": "No",
                    "mandatory": True,
                    "description": (
                        "Select 'Yes' to apply the pending changes of the "
                        "Network Profile and try again when the profile has "
                        "changes that are not applied yet."
                    ),
                },
                self._limit_field(
                    label="Value Limit per Profile",
                    key="network_profile_value_limit",
                    default=NETWORK_PROFILE_PER_PROFILE_LIMIT,
                    description=(
                        "Maximum number of values one Network Profile can "
                        "hold on your Netskope Tenant. When the profile is "
                        "full, the next values go into roll-over profiles "
                        "named '<name> 2', '<name> 3' and so on, unless "
                        "'Skip Excess IPs' is 'Yes'."
                    ),
                ),
                {
                    "label": "Skip Excess IPs",
                    "key": "skip_excess_ips",
                    "type": "choice",
                    "choices": [
                        {"key": "Yes", "value": "Yes"},
                        {"key": "No", "value": "No"},
                    ],
                    "default": "No",
                    "mandatory": True,
                    "description": (
                        "Select 'No' to create roll-over profiles ('<name> "
                        "2', '<name> 3' and so on) for the IP values that "
                        "do not fit the full profiles. Select 'Yes' to not "
                        "share those values instead. Room in roll-over "
                        "profiles that already exist is always used. A "
                        "policy should use all the profiles of the group."
                    ),
                },
                self._limit_field(
                    label="Value Limit per Tenant",
                    key="network_profile_total_limit",
                    default=NETWORK_PROFILE_TENANT_TOTAL_LIMIT,
                    description=(
                        "Maximum number of values all Network Profiles "
                        "together can hold on your Netskope Tenant."
                    ),
                ),
                {
                    "label": "Default Value",
                    "key": "default_value",
                    "type": "text",
                    "default": NETWORK_PROFILE_EMPTY_PLACEHOLDER,
                    "mandatory": False,
                    "description": (
                        "Value written to the Network Profile when a "
                        "retraction would leave it empty. It must start with "
                        "'#' or ';', which makes it a comment that matches "
                        "no traffic. Do not use an IP address, because the "
                        "profile may still be used by a policy. It can have "
                        f"at most {MAX_NETWORK_PROFILE_VALUE_LENGTH} "
                        "characters. Leave it empty to use "
                        f"'{NETWORK_PROFILE_EMPTY_PLACEHOLDER}'."
                    ),
                },
            ]

    def _process_retrohunt_hash_responses(
        self,
        batch: List[Indicator],
        response: Dict,
        is_retraction: bool,
        updated_iocs: List[Indicator],
        false_positives: List[Indicator],
    ):
        """
        Process the responses from the Retrohunt API.

        Args:
            batch (List[Indicator]): List of indicators to process.
            response (Dict): Response from \
                the Retrohunt API.
            is_retraction (bool): Whether the update is a retraction.
            updated_iocs (List[Indicator]): List of updated indicators.
            false_positives (List[Indicator]): List of false positives.
        """
        for ioc in batch:
            false_positive_data = response.get(ioc.value, {})
            if not is_retraction:
                self._process_severity_update(
                    ioc, false_positive_data, updated_iocs
                )
            else:
                self._process_false_positive(
                    ioc, false_positive_data, false_positives
                )

    def _process_severity_update(
        self,
        ioc: Indicator,
        false_positive_data: Dict,
        updated_iocs: List[Indicator],
    ):
        """
        Process the severity update from the Retrohunt API.

        Args:
            ioc (Indicator): Indicator to process.
            false_positive_data (Dict): False positive data\
                from the Retrohunt API.
            updated_iocs (List[Indicator]): List of updated indicators.
        """
        verdict = false_positive_data.get("verdict", "")
        verdict_updated = false_positive_data.get("verdict_updated", "")
        if (verdict_updated and verdict_updated.lower() == "clean") or (
            not verdict_updated and verdict and verdict.lower() == "clean"
        ):
            self.logger.debug(
                f"{self.log_prefix}: Skipping indicator {ioc.value} "
                "as it is clean on the Netskope tenant."
            )
            return
        severity = self._determine_severity(ioc, false_positive_data)
        if severity != ioc.severity:
            ioc.severity = severity
        updated_iocs.append(ioc)

    def _process_false_positive(
        self,
        ioc: Indicator,
        false_positive_data: Dict,
        false_positives: List[Indicator],
    ):
        """
        Process the false positive from the Retrohunt API.

        Args:
            ioc (Indicator): Indicator to process.
            false_positive_data (Dict): False positive data from \
                the Retrohunt API.
            false_positives (List[Indicator]): List of false positives.
        """
        verdict_updated = false_positive_data.get("verdict_updated", "")
        if (
            false_positive_data
            and verdict_updated
            and verdict_updated.lower() == "clean"
        ):
            self.logger.debug(
                f"{self.log_prefix}: Indicator {ioc.value} "
                "is considered as a clean, "
                "will be marked retracted."
            )
            false_positives.append(ioc.value)
        else:
            self.logger.debug(
                f"{self.log_prefix}: Indicator {ioc.value} "
                "was not present in the clean list "
                "or is still considered malicious."
            )

    def _determine_severity(
        self,
        ioc: Indicator,
        false_positive_data: Dict,
    ) -> int:
        """
        Determine the severity of the indicator.

        Args:
            ioc (Indicator): Indicator to process.
            false_positive_data (Dict): False positive data \
                from the Retrohunt API.

        Returns:
            int: Severity of the indicator.
        """
        severity_value = 0
        if false_positive_data:
            severity_value = false_positive_data.get(
                "severity_updated", 0
            ) or false_positive_data.get("severity", 0)

        if severity_value and severity_value > 0:
            return RETROHUNT_FP_SEVERITY_MAPPING.get(
                str(severity_value), ioc.severity
            )
        return ioc.severity

    def _filter_false_positive_hashes(
        self,
        indicators: List[Indicator],
        tenant_name: str,
        is_retraction: bool = False,
    ) -> List[Indicator]:
        """
        Filter out False Positive hashes using the Retrohunt API.

        Args:
            indicators (List[Indicator]): List of indicators
            tenant_name (str): Tenant name

        Returns:
            List of indicators without false positives

        Raises:
            No exception, prints error if unable to contact Retrohunt API
        """
        self.logger.debug(
            f"{self.log_prefix}: Querying Retrohunt API for "
            "checking clean hashes."
        )
        err_msg = (
            "Error occurred while querying Retrohunt API "
            "for clean hashes in batch {batch_count}. "
            "Hence, skipping this batch for "
            "fetching clean hashes"
        )
        if not is_retraction:
            err_msg = (
                "Error occurred while querying Retrohunt API "
                "for severity update in batch {batch_count}. "
                "Hence, skipping this batch for "
                "fetching updated severity"
            )
        # Filter only MD5 and SHA256 indicators
        hash_indicators = [
            ioc
            for ioc in indicators
            if ioc.type in [IndicatorType.MD5, IndicatorType.SHA256]
        ]
        false_positives = []
        updated_iocs = []
        try:
            for i in range(0, len(hash_indicators), MAX_QUERY_INDICATORS):
                batch = hash_indicators[i:i + MAX_QUERY_INDICATORS]
                batch_count = i // MAX_QUERY_INDICATORS + 1
                data = {"hash": [indicator.value for indicator in batch]}
                logger_msg = (
                    "querying Retrohunt API "
                    f"for clean hashes in batch {batch_count}"
                )
                headers = {
                    "Netskope-API-Token": resolve_secret(
                        self.tenant.parameters.get("v2token")
                    )
                }
                try:
                    response = self.netskope_helper.api_helper(
                        logger_msg=logger_msg,
                        url=URLS["V2_RETROHUNT_HASH_INFO"].format(tenant_name),
                        method="post",
                        json=data,
                        error_codes=["CTE_1035", "CTE_1036"],
                        message=err_msg.format(batch_count=batch_count),
                        headers=headers,
                        verify=self.ssl_validation,
                        proxies=self.proxy,
                    )
                except Exception:
                    self.logger.error(
                        f"{self.log_prefix}: "
                        f"{err_msg.format(batch_count=batch_count)}."
                    )
                    if not is_retraction:
                        updated_iocs.extend(batch)
                    continue
                status = response.get("status", "")
                if status and status.lower() == "error":
                    self.logger.error(
                        f"{self.log_prefix}: "
                        f"{err_msg.format(batch_count=batch_count)}. "
                        f"Error message: {response.get('error_message')}."
                    )
                    if not is_retraction:
                        updated_iocs.extend(batch)
                    continue

                self._process_retrohunt_hash_responses(
                    batch,
                    response.get("result", {}),
                    is_retraction,
                    updated_iocs,
                    false_positives,
                )

            return updated_iocs if not is_retraction else false_positives
        except Exception as e:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while filtering "
                    f"clean hashes. Error: {str(e)}"
                ),
                details=str(traceback.format_exc()),
            )
            if not is_retraction:
                return updated_iocs
            return false_positives

    def get_modified_indicators(
        self, source_indicators: List[List[Indicator]]
    ):
        """Get all modified indicators status.

        Args:
            source_indicators (List[List[Indicator]]): Source Indicators.

        Yields:
            tuple: Modified Indicators and Status.
        """
        if RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"
        if self.configuration.get("enable_retrohunt_and_fp") == "no":
            log_msg = (
                "Retrohunt is disabled for the "
                f'configuration "{self.config_name}". '
                "Skipping retraction of IoC(s)."
            )
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            yield [], True

        self.logger.info(
            f"{self.log_prefix}: Verifying clean status "
            "of Indicators on the Netskope Tenant."
        )
        helper = AlertsHelper()
        self.tenant = helper.get_tenant_cte(self.name)
        tenant_name = self.tenant.parameters.get("tenantName").strip()
        for source_ioc_list in source_indicators:
            try:
                retracted_hashes = self._filter_false_positive_hashes(
                    indicators=source_ioc_list,
                    tenant_name=tenant_name,
                    is_retraction=True,
                )
                self.logger.info(
                    f"{self.log_prefix}: {len(retracted_hashes)}"
                    " indicator(s) will be marked as retracted "
                    f"from total {len(source_ioc_list)} indicator(s)."
                )
                yield retracted_hashes, False
            except Exception as e:
                err_msg = (
                    "Error while fetching clean "
                    "hashes from the Netskope tenant."
                )
                self.logger.error(
                    message=(f"{self.log_prefix}: {err_msg} Error: {e}"),
                    details=traceback.format_exc(),
                )
                raise NetskopeThreatExchangeException(err_msg)

    def retract_indicators(
        self,
        retracted_indicators_lists: List[List[Indicator]],
        list_action_dict: List[Action],
    ):
        """Retract/Delete Indicators from Netskope Tenant.

        Args:
            retracted_indicators_lists (List[List[Indicator]]):
                Retract indicators list
            list_action_dict (List[Action]): List of action dict

        Yields:
            ValidationResult: Validation result.
        """
        helper = AlertsHelper()
        self.tenant = helper.get_tenant_cte(self.name)

        if RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"
        # The helper keeps its own copy of the prefix, so its logs (and the
        # API request logs) also need the retraction label.
        self.netskope_helper.log_prefix = self.log_prefix

        self.logger.info(
            f"{self.log_prefix}: Starting retraction of indicator(s) "
            f"from the Netskope Tenant."
        )

        # Validate that there are indicators to retract
        if not retracted_indicators_lists:
            self.logger.info(f"{self.log_prefix}: No indicators to retract.")
            yield ValidationResult(
                success=True, message="No indicators to retract."
            )
            return

        # (URL list name, type). Each list is rebuilt once, even when
        # several actions use it.
        url_list_actions = set()
        destination_profile_actions = set()
        dns_profile_actions = set()
        network_profile_actions = set()

        for action in list_action_dict:
            action_value = action.value
            action_params = action.parameters
            if action_value == "url":
                url_list_name = action_params.get("list", "")
                url_list_type = action_params.get("url_list_type", "").lower()
                if url_list_name == "create":
                    url_list_name = action_params.get("name", "")

                if not url_list_name:
                    self.logger.info(
                        f"{self.log_prefix}: URL list name is empty, "
                        f"skipping retraction."
                    )
                    continue

                url_list_actions.add((url_list_name, url_list_type))
            elif action_value == "destination_profile":
                profile_name = action_params.get(
                    "destination_profile_name", ""
                )
                apply_pending_changes = action_params.get(
                    "apply_pending_changes", "No"
                )
                if profile_name == "create":
                    profile_name = action_params.get("new_profile_name", "")
                if not profile_name:
                    self.logger.info(
                        f"{self.log_prefix}: Profile name is empty, "
                        "skipping retraction."
                    )
                    continue
                # The protocol is stripped the same way as while sharing,
                # so the value that was shared is the one that is removed.
                destination_profile_actions.add(
                    (
                        profile_name,
                        apply_pending_changes,
                        tuple(action_params.get("sanitize_protocols") or []),
                        (
                            action_params.get("sanitize_custom_protocol")
                            or ""
                        ).strip(),
                    )
                )
            elif action_value == "dns_profile":
                selected_profile = action_params.get("dns_profile_name", "")
                try:
                    _, profile_id = selected_profile.rsplit(
                        CUSTOM_SEPARATOR, 1
                    )
                except ValueError:
                    profile_id = ""
                if profile_id == "create":
                    profile_name = action_params.get(
                        "new_profile_name", ""
                    ).strip()
                else:
                    profile_name = selected_profile.rsplit(
                        CUSTOM_SEPARATOR, 1
                    )[0]
                if not profile_name:
                    self.logger.info(
                        f"{self.log_prefix}: DNS profile name is empty, "
                        "skipping retraction."
                    )
                    continue
                # Action type is intentionally dropped — retraction
                # removes matching indicators from both allow_list and
                # block_list regardless of how the action was set up.
                dns_profile_actions.add(profile_name)
            elif action_value == "network_profile":
                profile_name = action_params.get("network_profile_name", "")
                if profile_name == "create":
                    profile_name = (
                        action_params.get("new_profile_name") or ""
                    ).strip()
                if not profile_name:
                    self.logger.info(
                        f"{self.log_prefix}: Network profile name is "
                        "empty, skipping retraction."
                    )
                    continue
                network_profile_actions.add(
                    (
                        profile_name,
                        action_params.get("apply_pending_changes", "No"),
                        (action_params.get("default_value") or "").strip()
                        or NETWORK_PROFILE_EMPTY_PLACEHOLDER,
                        self.netskope_helper.resolve_limit(
                            action_params.get("network_profile_value_limit"),
                            NETWORK_PROFILE_PER_PROFILE_LIMIT,
                        ),
                    )
                )

        try:
            if url_list_actions:
                self.logger.info(
                    f"{self.log_prefix}: Retracting indicator(s) from "
                    f"{len(url_list_actions)} URL list(s)."
                )

                self._url_list_retract_indicators(
                    url_list_names=list(url_list_actions),
                    retracted_indicators_lists=retracted_indicators_lists,
                )

                # Deploy URL list changes to Netskope
                self.run_action_cleanup()
        except Exception:
            error_msg = (
                "Error occurred while retracting "
                "indicator(s) from the URL list(s)."
            )
            self.logger.error(
                message=(f"{self.log_prefix}: {error_msg}"),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
            )
            yield ValidationResult(
                success=False,
                message=error_msg,
            )

        try:
            if destination_profile_actions:
                self.logger.info(
                    f"{self.log_prefix}: Retracting indicator(s) from "
                    f"{len(destination_profile_actions)} "
                    "destination profile(s)."
                )

                self._destination_profile_retract_indicators(
                    destination_profile_names=(
                        list(destination_profile_actions)
                    ),
                    retracted_indicators_lists=retracted_indicators_lists,
                )
        except Exception:
            error_msg = (
                "Error occurred while "
                "retracting indicator(s) from the "
                "destination profile(s)."
            )
            self.logger.error(
                message=(f"{self.log_prefix}: {error_msg}"),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
            )
            yield ValidationResult(
                success=False,
                message=error_msg,
            )

        try:
            if dns_profile_actions:
                self.logger.info(
                    f"{self.log_prefix}: Retracting indicator(s) from "
                    f"{len(dns_profile_actions)} DNS profile(s)."
                )

                self._dns_profile_retract_indicators(
                    dns_profile_names=list(dns_profile_actions),
                    retracted_indicators_lists=retracted_indicators_lists,
                )
        except Exception:
            error_msg = (
                "Error occurred while "
                "retracting indicator(s) from the DNS profile(s)."
            )
            self.logger.error(
                message=(f"{self.log_prefix}: {error_msg}"),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
            )
            yield ValidationResult(
                success=False,
                message=error_msg,
            )

        try:
            if network_profile_actions:
                self.logger.info(
                    f"{self.log_prefix}: Retracting indicator(s) from "
                    f"{len({a[0] for a in network_profile_actions})} "
                    "network profile group(s)."
                )
                self._network_profile_retract_indicators(
                    network_profile_actions=list(network_profile_actions),
                    retracted_indicators_lists=retracted_indicators_lists,
                )
        except Exception:
            error_msg = (
                "Error occurred while retracting indicator(s) from the "
                "network profile(s)."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {error_msg}",
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
                resolution=(
                    "Check the details of this error and that the Netskope "
                    "Tenant is reachable. The indicators are retracted "
                    "again in the next retraction cycle."
                ),
            )
            yield ValidationResult(success=False, message=error_msg)

        yield ValidationResult(
            success=True,
            message=("Completed execution for retraction."),
        )

    def _url_list_retract_indicators(
        self,
        url_list_names: List[Tuple[str, str]],
        retracted_indicators_lists: List[List[Indicator]],
    ) -> None:
        """
        Retract indicators from URL lists.

        The list is written again without the retracted values. The
        action's 'List Size' and 'URL List Value Limit' are not used here:
        they limit one share, while the list can hold values from many
        shares and other sources. Using them would drop values that are
        still active. The URL List maximum is used instead.

        Args:
            url_list_names: List of (URL list name, type) to process
            retracted_indicators_lists: List of retracted indicators to remove
        """
        if RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"
        # Get URL lists with data for retraction
        url_lists = self.get_url_lists(data_required=True, is_retraction=True)

        for url_list_name, url_list_type in url_list_names:
            if url_list_name not in url_lists:
                self.logger.info(
                    f"{self.log_prefix}: URL List '{url_list_name}' "
                    "not found on the Netskope Tenant. "
                    "Hence, skip retracting indicator(s) for this list."
                )
                continue

            existing_urls = (
                url_lists.get(url_list_name, {})
                .get("data", {})
                .get("urls", [])
            )
            retraction_batch_count = 1
            for retraction_batch in retracted_indicators_lists:
                try:
                    if not retraction_batch:
                        continue

                    retracted_values = {ioc.value for ioc in retraction_batch}
                    existing_set = set(existing_urls)

                    remaining_iocs = [
                        Indicator(value=val, type=IndicatorType.URL)
                        for val in existing_set - retracted_values
                    ]

                    self.logger.info(
                        f"{self.log_prefix}: Retracting indicator(s) "
                        f"from the URL list '{url_list_name}' "
                        f"for retraction batch {retraction_batch_count}."
                    )
                    push_result = self._push_malsites(
                        indicators=remaining_iocs,
                        list_name=url_list_name,
                        list_type=url_list_type,
                        max_size=(
                            MAX_URL_LIST_RETRACTION_SIZE_MB * BYTES_TO_MB
                        ),
                        default_url="cedefaultpush.io",
                        enable_tagging="no",
                        is_retraction=True,
                        max_count=DEFAULT_URL_LIST_COUNT_LIMIT,
                    )

                    if not push_result.success:
                        self.logger.error(
                            f"{self.log_prefix}: Unable to retract "
                            f"indicator(s) from the URL list "
                            f"'{url_list_name}' for retraction batch "
                            f"{retraction_batch_count}."
                        )
                        continue

                    self.logger.info(
                        f"{self.log_prefix}: Successfully retracted "
                        f"{len(retracted_values)} indicator(s) from "
                        f"the URL list '{url_list_name}' "
                        f"for retraction batch {retraction_batch_count}."
                    )

                    # Update existing_urls with current state after retraction
                    existing_urls = [
                        val
                        for val in existing_urls
                        if val not in retracted_values
                    ]
                except Exception as err:
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Unexpected error occurred "
                            f"while retracting batch {retraction_batch_count} "
                            f"from URL list '{url_list_name}'. Error: {err}"
                        ),
                        details=str(traceback.format_exc()),
                    )
                finally:
                    retraction_batch_count += 1

    def _destination_profile_retract_indicators(
        self,
        destination_profile_names: List[Tuple],
        retracted_indicators_lists: List[List[Indicator]],
    ) -> None:
        """
        Retract indicators from destination profiles.

        Args:
            destination_profile_names: List of tuples of (profile name,
                apply pending changes, sanitize protocols, sanitize custom
                protocol), one for each destination profile action
            retracted_indicators_lists: List of retracted indicators to remove
        """
        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        # Get destination profiles for retraction
        profile_lists = self._get_destination_profiles(is_retraction=True)

        for (
            profile_name,
            apply_pending_changes,
            sanitize_protocols,
            sanitize_custom_protocol,
        ) in destination_profile_names:
            sanitize_pattern = (
                self.netskope_helper.build_sanitize_protocol_pattern(
                    sanitize_protocols, sanitize_custom_protocol
                )
            )
            if profile_name not in profile_lists:
                self.logger.info(
                    f"{self.log_prefix}: Destination Profile '{profile_name}' "
                    "not found on the Netskope Tenant. "
                    "Hence, skip retracting indicator(s) for this profile."
                )
                continue

            profile_id = profile_lists.get(profile_name, {}).get("id", "")
            profile_match_type = profile_lists.get(profile_name, {}).get(
                "type", "insensitive"
            )
            retraction_batch_count = 1
            for retraction_batch in retracted_indicators_lists:
                try:
                    if not retraction_batch:
                        continue

                    _cidr_types = (
                        getattr(IndicatorType, "IPV4_CIDR", None),
                        getattr(IndicatorType, "IPV6_CIDR", None),
                    )
                    retracted_iocs = []
                    for ioc in retraction_batch:
                        ioc_value = self.netskope_helper.sanitize_value(
                            ioc.value,
                            sanitize_pattern,
                            ioc.type == IndicatorType.URL,
                        )
                        if not ioc_value.strip():
                            continue
                        if (
                            ioc.type in _cidr_types
                            and profile_match_type
                            in ("sensitive", "insensitive")
                        ):
                            ioc_value = f"CIDR:{ioc_value}"
                        elif (
                            profile_match_type
                            in ("sensitive", "insensitive")
                            and re.match(REGEX_FOR_IPV4_RANGE, ioc_value)
                        ):
                            ioc_value = f"RANGE:{ioc_value}"
                        retracted_iocs.append(ioc_value)
                    # Values that are the same after stripping the protocol
                    # are removed once.
                    retracted_iocs = list(dict.fromkeys(retracted_iocs))
                    if not retracted_iocs:
                        continue

                    self.logger.info(
                        f"{self.log_prefix}: Retracting indicator(s) "
                        f"from the Destination Profile '{profile_name}' "
                        f"for retraction batch {retraction_batch_count}."
                    )
                    append_result = self.netskope_helper.push_destination_profile_append(  # noqa
                        profile_id=profile_id,
                        profile_name=profile_name,
                        indicators=retracted_iocs,
                        existing_values=[],
                        headers=headers,
                        tenant_name=tenant_name,
                        verify=self.ssl_validation,
                        proxies=self.proxy,
                        apply_pending_changes=apply_pending_changes,
                        is_retraction=True,
                    )
                    (
                        _,
                        _,
                        _,
                        shared_from_append,
                        _,
                    ) = append_result

                    if shared_from_append == 0:
                        self.logger.error(
                            f"{self.log_prefix}: Unable to retract "
                            f"indicator(s) from the Destination Profile "
                            f"'{profile_name}' for retraction batch "
                            f"{retraction_batch_count}."
                        )
                        continue

                    self.logger.info(
                        f"{self.log_prefix}: Successfully retracted "
                        f"{len(retracted_iocs)} indicator(s) from "
                        f"the Destination Profile '{profile_name}' "
                        f"for retraction batch {retraction_batch_count}."
                    )
                except Exception as err:
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Unexpected error occurred "
                            f"while retracting batch {retraction_batch_count} "
                            f"from Destination Profile '{profile_name}'. "
                            f"Error: {err}"
                        ),
                        details=str(traceback.format_exc()),
                    )
                finally:
                    retraction_batch_count += 1

    def _network_profile_retract_indicators(
        self,
        network_profile_actions: List[Tuple[str, str, str, int]],
        retracted_indicators_lists: List[List[Indicator]],
    ) -> None:
        """Retract indicators from network profile groups.

        A group is the named profile and its roll-over profiles '<name> 2',
        '<name> 3' and so on. The retracted values are removed from every
        profile of the group that holds them, with one request per profile
        that writes the values it keeps. A roll-over profile left
        empty is deleted. If the tenant refuses the delete (for example a
        policy uses it), it holds only the Default Value instead. The named
        profile is never deleted: it holds only the Default Value.

        After the removal, each group that lost values is compacted: its
        values are moved into as few profiles as the limit allows and the
        extra roll-over profiles are removed. A share never removes values,
        so retraction is the only time a group can be compacted.

        Args:
            network_profile_actions: List of (profile name, apply pending
                changes, default value, value limit per profile), one for
                each action.
            retracted_indicators_lists: Lists of retracted indicators.
        """
        helper = self.netskope_helper
        common = {
            "headers": {
                "Netskope-API-Token": resolve_secret(
                    self.tenant.parameters.get("v2token")
                )
            },
            "tenant_name": self.tenant.parameters.get("tenantName").strip(),
            "verify": self.ssl_validation,
            "proxies": self.proxy,
        }
        # Several actions can use the same group. Use the first action's
        # settings, and the smallest limit, for the group.
        groups = {}
        for (
            profile_name,
            apply_pending_changes,
            default_value,
            per_profile_limit,
        ) in sorted(network_profile_actions):
            if profile_name in groups:
                groups[profile_name]["limit"] = min(
                    groups[profile_name]["limit"], per_profile_limit
                )
                continue
            groups[profile_name] = {
                "apply_pending_changes": apply_pending_changes,
                "default_value": default_value,
                "limit": per_profile_limit,
            }
        # The members of each group, found once. They are updated as
        # values are removed, so every batch sees the current profiles.
        group_state = {}
        for profile_name, settings in groups.items():
            # Only the group's profiles are fetched with their values.
            profiles = self._get_network_profiles(
                is_values_required=True,
                is_retraction=True,
                name_contains=profile_name,
            )
            members = [
                member
                for member in helper.ordered_network_profile_group(
                    profiles, profile_name, settings["default_value"]
                )
                if member["status"] != NETWORK_PROFILE_STATUS_PENDING_DELETE
            ]
            if not members:
                self.logger.info(
                    f"{self.log_prefix}: Network Profile '{profile_name}' "
                    "not found on the Netskope Tenant, or it is waiting to "
                    "be deleted. Hence, skip retracting indicator(s) for "
                    "this profile."
                )
                continue
            group_state[profile_name] = {"members": members, "changed": False}
        if not group_state:
            return

        # Read the retracted indicators one batch at a time, and remove each
        # batch from every group before reading the next one.
        for batch_count, retraction_batch in enumerate(
            retracted_indicators_lists, start=1
        ):
            retraction_batch = list(retraction_batch or [])
            if not retraction_batch:
                continue
            # Value on the tenant -> number of retracted indicators that
            # give it.
            value_counts = {}
            skipped_count = 0
            for ioc in retraction_batch:
                value = helper.format_network_profile_value(ioc.value)
                if value:
                    value_counts[value] = value_counts.get(value, 0) + 1
                else:
                    skipped_count += 1
            remove_set = set(value_counts)
            total = len(retraction_batch)
            for profile_name, group in group_state.items():
                settings = groups[profile_name]
                self._retract_batch_from_network_profile_group(
                    profile_name=profile_name,
                    group=group,
                    settings=settings,
                    batch_count=batch_count,
                    total=total,
                    value_counts=value_counts,
                    remove_set=remove_set,
                    skipped_count=skipped_count,
                    common=common,
                )

        for profile_name, group in group_state.items():
            if group["changed"]:
                settings = groups[profile_name]
                self._compact_network_profile_group(
                    profile_name=profile_name,
                    per_profile_limit=settings["limit"],
                    default_value=settings["default_value"],
                    apply_pending_changes=settings["apply_pending_changes"],
                    common=common,
                )

    def _retract_batch_from_network_profile_group(
        self,
        profile_name: str,
        group: Dict,
        settings: Dict,
        batch_count: int,
        total: int,
        value_counts: Dict[str, int],
        remove_set: Set[str],
        skipped_count: int,
        common: Dict,
    ) -> None:
        """Remove one retraction batch from one network profile group.

        Each profile of the group that holds a retracted value is written
        once with the values it keeps. A profile that would be empty is
        disposed of (see _dispose_network_profile). The group's members are
        updated in place, and group['changed'] is set when a value was
        removed.

        Args:
            profile_name (str): Name of the selected profile.
            group (Dict): {'members': [...], 'changed': bool}.
            settings (Dict): The group's apply_pending_changes and
                default_value.
            batch_count (int): Number of the batch, for the logs.
            total (int): Number of indicators in the batch.
            value_counts (Dict[str, int]): Value -> number of indicators of
                the batch that give it.
            remove_set (set): Values to remove.
            skipped_count (int): Indicators of the batch that are not an IP
                address, CIDR or IP range.
            common (Dict): Headers, tenant name, verify and proxies.
        """
        helper = self.netskope_helper
        members = group["members"]
        apply_pending_changes = settings["apply_pending_changes"]
        default_value = settings["default_value"]
        try:
            removed_values = set()
            failed_values = set()
            for member in list(members):
                present = [
                    v for v in member["real_values"] if v in remove_set
                ]
                if not present:
                    continue
                left = [
                    v for v in member["real_values"] if v not in remove_set
                ]
                if not left:
                    # The profile would be empty.
                    if self._dispose_network_profile(
                        member=member,
                        is_base=member["number"] == 1,
                        default_value=default_value,
                        apply_pending_changes=apply_pending_changes,
                        common=common,
                    ):
                        removed_values.update(present)
                        group["changed"] = True
                        if member.get("deleted"):
                            members.remove(member)
                    else:
                        failed_values.update(present)
                    continue
                # One request writes the values the profile keeps.
                outcome = helper.replace_network_profile_values(
                    profile_id=member["id"],
                    profile_name=member["name"],
                    values=left,
                    apply_pending_changes=apply_pending_changes,
                    **common,
                )
                if outcome != "ok":
                    failed_values.update(present)
                    continue
                group["changed"] = True
                removed_values.update(present)
                member["values"] = list(left)
                member["real_values"] = list(left)
            # A value on two profiles of the group counts once.
            failed_values -= removed_values
            removed_count = sum(value_counts[v] for v in removed_values)
            failed_count = sum(value_counts[v] for v in failed_values)
            absent_count = total - skipped_count - removed_count - (
                failed_count
            )
            msg = (
                f"Retraction batch {batch_count}: removed "
                f"{removed_count} out of {total} indicator(s) from "
                f"the Network Profile '{profile_name}' and its "
                f"roll-over profiles."
            )
            if absent_count:
                msg += (
                    f" {absent_count} indicator(s) were not on the "
                    "profiles."
                )
            if skipped_count:
                msg += (
                    f" Skipped {skipped_count} indicator(s) that are "
                    "not an IP address, IP range or CIDR such as "
                    "10.0.0.0/8."
                )
            self.logger.info(f"{self.log_prefix}: {msg}")
            if failed_count:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Unable to remove "
                        f"{failed_count} indicator(s) of retraction "
                        f"batch {batch_count} from the Network "
                        f"Profile '{profile_name}' and its roll-over "
                        "profiles."
                    ),
                    resolution=(
                        "Check the errors above. CE still marks these "
                        "indicators as retracted, so remove their "
                        "values from the profiles on the Netskope "
                        "Tenant if they should no longer be blocked."
                    ),
                )
            # CE marks the whole batch as retracted, including indicators
            # whose value could not be removed (logged above).
            self.logger.info(
                f"{self.log_prefix}: {total} indicator(s) will be "
                f"marked as retracted from total {total} indicator(s) "
                f"for the Network Profile '{profile_name}'."
            )
        except Exception as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred "
                    f"while retracting batch {batch_count} from "
                    f"Network Profile '{profile_name}'. Error: {err}"
                ),
                details=str(traceback.format_exc()),
                resolution=(
                    "Check the details of this error. Remove the "
                    "values of this batch from the profiles on the "
                    "Netskope Tenant if they should no longer be "
                    "blocked."
                ),
            )

    def _dispose_network_profile(
        self,
        member: Dict,
        is_base: bool,
        default_value: str,
        apply_pending_changes: str,
        common: Dict,
    ) -> bool:
        """Remove a network profile that should hold no values.

        A roll-over profile is deleted. When the tenant refuses the delete
        (for example a policy uses the profile), it is set to hold only the
        Default Value. The profile the action names is never deleted, so
        the next share can still find it: it holds only the Default Value.

        Args:
            member (Dict): The profile, from ordered_network_profile_group.
                'deleted' is set to True when it is deleted.
            is_base (bool): True for the profile the action names.
            default_value (str): Default Value of the action.
            apply_pending_changes (str): 'Yes' or 'No'.
            common (Dict): headers, tenant_name, verify and proxies.

        Returns:
            bool: True when the profile was deleted or now holds only the
                Default Value.
        """
        helper = self.netskope_helper
        name = member["name"]
        if not is_base:
            outcome = helper.delete_network_profile(
                profile_id=member["id"],
                profile_name=name,
                status=member.get("status", ""),
                apply_pending_changes=apply_pending_changes,
                **common,
            )
            if outcome in ("deleted", "pending"):
                member["deleted"] = True
                self.logger.info(
                    f"{self.log_prefix}: Deleted the roll-over Network "
                    f"Profile '{name}' because it holds no values."
                    + (
                        " The Netskope Tenant will apply the delete later."
                        if outcome == "pending"
                        else ""
                    )
                )
                return True
            if outcome == "in_use":
                self.logger.info(
                    f"{self.log_prefix}: Could not delete the roll-over "
                    f"Network Profile '{name}' because the Netskope Tenant "
                    "refused it (for example a policy uses it). It will "
                    f"hold only '{default_value}'."
                )
        outcome = helper.replace_network_profile_values(
            profile_id=member["id"],
            profile_name=name,
            values=[default_value],
            apply_pending_changes=apply_pending_changes,
            **common,
        )
        if outcome != "ok":
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Could not empty the Network Profile "
                    f"'{name}'. Its values are still on it."
                ),
                resolution=(
                    "Check the errors above, then remove the values from "
                    "the profile on the Netskope Tenant."
                ),
            )
            return False
        member["values"] = [default_value]
        member["real_values"] = []
        self.logger.info(
            f"{self.log_prefix}: The Network Profile '{name}' is now empty, "
            f"so it holds only '{default_value}'."
        )
        return True

    def _compact_network_profile_group(
        self,
        profile_name: str,
        per_profile_limit: int,
        default_value: str,
        apply_pending_changes: str,
        common: Dict,
    ) -> None:
        """Move a group's values into as few profiles as possible.

        A retraction removes values in place, which can leave the group
        with profiles that are only partly full (for example '<name>' with
        20000 values, '<name> 2' with 4000 and '<name> 3' with 1200). The
        values are written again into the lowest-numbered profiles, each
        up to 'Value Limit per Profile' or what fits one request body,
        whichever comes first, and the roll-over profiles no longer needed
        are removed.

        Runs only when it would remove a profile. Every value is written
        to its new profile before any profile is removed. If a write fails,
        nothing is removed, so no value is lost (the group just keeps one
        more profile than it needs). Any error is logged and the
        retraction goes on.

        Args:
            profile_name (str): Name of the group (the named profile).
            per_profile_limit (int): Values one profile can hold.
            default_value (str): Default Value of the action.
            apply_pending_changes (str): 'Yes' or 'No'.
            common (Dict): headers, tenant_name, verify and proxies.
        """
        helper = self.netskope_helper
        try:
            # Fetch again: the retraction just changed the group.
            profiles = self._get_network_profiles(
                is_values_required=True,
                is_retraction=True,
                name_contains=profile_name,
            )
            members = [
                member
                for member in helper.ordered_network_profile_group(
                    profiles, profile_name, default_value
                )
                if member["status"] != NETWORK_PROFILE_STATUS_PENDING_DELETE
            ]
            if len(members) <= 1:
                return
            all_values = list(
                dict.fromkeys(
                    value
                    for member in members
                    for value in member["real_values"]
                )
            )
            if not all_values:
                return
            # Each profile holds up to the limit, or what fits one request
            # body, whichever comes first.
            chunks = helper.pack_network_profile_values(
                all_values, per_profile_limit
            )
            needed = len(chunks)
            if len(members) <= needed:
                return
            self.logger.info(
                f"{self.log_prefix}: Compacting the Network Profile "
                f"'{profile_name}' and its roll-over profiles from "
                f"{len(members)} to {needed} profile(s)."
            )
            for member, chunk in zip(members, chunks):
                if chunk == member["values"]:
                    continue
                if helper.replace_network_profile_values(
                    profile_id=member["id"],
                    profile_name=member["name"],
                    values=chunk,
                    apply_pending_changes=apply_pending_changes,
                    **common,
                ) != "ok":
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Could not compact the "
                            f"Network Profile '{profile_name}' and its "
                            "roll-over profiles, so no profile was removed. "
                            "All values are still on the Netskope Tenant."
                        ),
                        resolution=(
                            "Check the errors above. The next retraction "
                            "will try again."
                        ),
                    )
                    return
            for member in members[len(chunks):]:
                self._dispose_network_profile(
                    member=member,
                    is_base=member["number"] == 1,
                    default_value=default_value,
                    apply_pending_changes=apply_pending_changes,
                    common=common,
                )
            self.logger.info(
                f"{self.log_prefix}: Compacted the Network Profile "
                f"'{profile_name}' and its roll-over profiles into "
                f"{len(chunks)} profile(s)."
            )
        except Exception as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Error occurred while compacting the "
                    f"Network Profile '{profile_name}' and its roll-over "
                    f"profiles. The retraction is done; only the compaction "
                    f"was skipped. Error: {err}"
                ),
                details=str(traceback.format_exc()),
                resolution=(
                    "No action is needed. Compaction runs again after the "
                    "next retraction that changes this profile group."
                ),
            )

    def _dns_profile_retract_indicators(
        self,
        dns_profile_names: List[str],
        retracted_indicators_lists: List[List[Indicator]],
    ) -> None:
        """Retract indicators from DNS profiles.

        For each profile, fetches its current state, strips matching
        domains from both ``allow_list`` and ``block_list``, and
        PATCHes back a minimal body containing just the cleaned list
        (no other domain_config fields). Each list is patched in its
        own request so a failure on one doesn't block the other.

        Args:
            dns_profile_names: DNS profile names to retract from.
            retracted_indicators_lists: Per-batch lists of Indicator
                objects to remove from the matching DNS profile lists.
        """
        retracted_domains: Set[str] = set()
        not_supported_indicators: Set[str] = set()
        invalid_domains: Set[str] = set()
        for batch in retracted_indicators_lists:
            if not batch:
                continue
            (
                valid_domains,
                batch_not_supported,
                batch_invalid,
            ) = self._filter_and_validate_domains(batch)
            retracted_domains.update(valid_domains)
            not_supported_indicators.update(batch_not_supported)
            invalid_domains.update(batch_invalid)

        if not_supported_indicators:
            self.logger.info(
                f"{self.log_prefix}: Skipped retracting "
                f"{len(not_supported_indicators)} Indicator(s) from DNS "
                "profile(s) as DNS profile supports only Domains and "
                "FQDN."
            )
        if invalid_domains:
            self.logger.info(
                f"{self.log_prefix}: Skipped retracting "
                f"{len(invalid_domains)} Domain(s)/FQDN(s) from DNS "
                "profile(s) since they were of invalid type."
            )

        if not retracted_domains:
            self.logger.info(
                f"{self.log_prefix}: No valid domain indicators to "
                "retract from DNS profile(s)."
            )
            return

        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }

        for profile_name in dns_profile_names:
            existing = self._get_dns_profile_by_name(
                profile_name, is_retraction=True
            )
            if not existing:
                self.logger.info(
                    f"{self.log_prefix}: DNS profile '{profile_name}' "
                    "not found on the Netskope Tenant. "
                    "Hence, skip retracting indicator(s) for this "
                    "profile."
                )
                continue

            profile_id = existing.get("id")
            existing_dc = existing.get("domain_config", {})
            url = URLS["V2_DNS_PROFILE_BY_ID"].format(tenant_name, profile_id)

            for list_key, list_key_label in [
                ("allow_list", "allowlist"),
                ("block_list", "blocklist"),
            ]:
                existing_entries = existing_dc.get(list_key, [])
                cleaned_entries: List[Dict] = []
                any_removed = False
                retracted_iocs_matched: Set[str] = set()
                for entry in existing_entries:
                    existing_domains = entry.get("domain_names", [])
                    remaining = []
                    for existing_domain in existing_domains:
                        if existing_domain in retracted_domains:
                            retracted_iocs_matched.add(existing_domain)
                        else:
                            remaining.append(existing_domain)
                    if len(remaining) < len(existing_domains):
                        any_removed = True
                    if remaining:
                        cleaned_entries.append(
                            {
                                "record_types": list(
                                    entry.get("record_types", [])
                                ),
                                "domain_names": remaining,
                            }
                        )

                if not any_removed:
                    continue

                patch_body = {"domain_config": {list_key: cleaned_entries}}
                success = len(retracted_iocs_matched)
                logger_msg = (
                    f"retracting {success} domain indicators from"
                    f" {list_key_label} of DNS profile '{profile_name}'"
                )
                try:
                    self.netskope_helper.api_helper(
                        logger_msg=logger_msg,
                        url=url,
                        method="patch",
                        json=patch_body,
                        error_codes=["CTE_1063", "CTE_1064"],
                        message=f"Error occurred while {logger_msg}",
                        headers=headers,
                        verify=self.ssl_validation,
                        proxies=self.proxy,
                    )

                    did_not_exist = len(retracted_domains) - success
                    final_log = (
                        f"Successfully retracted {success} domain(s) from "
                        f"{list_key_label}"
                    )
                    if did_not_exist:
                        final_log += (
                            f", skipped retraction of {did_not_exist} domain"
                            f"(s) as they were not present in {list_key_label}"
                        )
                    self.logger.info(
                        f"{self.log_prefix}: {final_log} of DNS"
                        f" profile '{profile_name}'."
                    )
                except NetskopeThreatExchangeException as err:
                    self.logger.error(
                        f"{self.log_prefix}: Error occurred while {logger_msg}"
                        f". Error: {err}"
                    )
                except Exception as err:
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Unexpected error occurred"
                            f" while {logger_msg}. Error: {err}"
                        ),
                        details=re.sub(
                            r"token=([0-9a-zA-Z]*)",
                            "token=********&",
                            traceback.format_exc(),
                        ),
                    )

    def _get_dns_profiles(self, is_retraction: bool = False) -> Dict:
        """Fetch DNS profiles from Netskope.

        Args:
            is_retraction: If True, add Retraction in logger.

        Returns:
            Dict: Mapping of profile name to profile metadata.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"

        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        profiles = {}
        offset = 0
        limit = 150
        total_count = 1
        page_number = 1
        params = {
            "offset": offset,
            "limit": limit,
            # Do not add a space after the comma in the fields query parameter
            # else API gives error
            "fields": "id,name",
        }
        try:
            while offset < total_count:
                logger_msg = f"fetching DNS Profiles for page {page_number}"
                response_json = self.netskope_helper.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_DNS_PROFILE"].format(tenant_name),
                    method="get",
                    params=params,
                    error_codes=["CTE_1063", "CTE_1064"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                )
                dns_profiles = response_json.get("profiles", [])
                if not dns_profiles:
                    break
                total_count = response_json.get("total", len(dns_profiles))
                for dns_profile in dns_profiles:
                    dns_profile_name = dns_profile.get("name", "")
                    dns_profile_id = dns_profile.get("id")
                    if dns_profile_name and dns_profile_id:
                        profiles[dns_profile_name] = dns_profile_id
                offset += limit
                params["offset"] = offset
                page_number += 1
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
            )
            raise NetskopeThreatExchangeException(error_message)
        self.logger.debug(
            f"{self.log_prefix}: Successfully fetched {len(profiles)} DNS"
            " Profiles from Netskope Tenant."
        )
        return profiles

    def _get_dns_profile_by_name(
        self, profile_name: str, is_retraction: bool = False
    ) -> Dict:
        """Fetch a DNS profile by its name.

        Args:
            profile_name: Name of the DNS profile to look up.
            is_retraction: If True, add Retraction in logger.

        Returns:
            Dict: The full DNS profile object as returned by the API,
            or an empty dict if no profile with that name exists.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"

        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        logger_msg = f"fetching DNS profile '{profile_name}'"
        try:
            params = {
                "filter": f'name eq "{profile_name}"',
                "offset": 0,
                "limit": 150,
                # Do not add a space after the comma in the fields query
                # parameter, else the API gives an error.
                "fields": "id,name,description,domain_config,status",
            }
            response_json = self.netskope_helper.api_helper(
                logger_msg=logger_msg,
                url=URLS["V2_DNS_PROFILE"].format(tenant_name),
                method="get",
                params=params,
                error_codes=["CTE_1063", "CTE_1064"],
                message=f"Error occurred while {logger_msg}",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
            )
            for profile in response_json.get("profiles", []):
                if profile.get("name") == profile_name:
                    return profile
            return {}
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
            )
            raise NetskopeThreatExchangeException(error_message)

    def _get_security_categories(
        self, is_retraction: bool = False
    ) -> List[str]:
        """Fetch all DNS categories.

        Args:
            is_retraction: If True, add Retraction in logger.

        Returns:
            List[str]: List of Security category name.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"

        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        categories = []
        offset = 0
        limit = 150
        total_count = 1
        page_number = 1
        try:
            while offset < total_count:
                logger_msg = (
                    f"fetching DNS Categories for page " f"{page_number}"
                )
                params = {
                    "offset": offset,
                    "limit": limit,
                    "sortby": "name",
                    "sortorder": "asc",
                }
                response_json = self.netskope_helper.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_DNS_DOMAIN_CATEGORIES"].format(tenant_name),
                    method="get",
                    params=params,
                    error_codes=["CTE_1063", "CTE_1064"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                )
                domain_categories = response_json.get("domaincategories", [])
                if not domain_categories:
                    break
                for category in domain_categories:
                    category_name = category.get("name", "")
                    if (
                        category_name
                        and category.get("category_type", "").lower()
                        == "security"
                    ):
                        categories.extend(
                            [
                                f"{category_name} (Block)",
                                f"{category_name} (Sinkhole)",
                            ]
                        )
                total_count = response_json.get(
                    "total", len(domain_categories)
                )
                offset += limit
                page_number += 1
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
            )
            raise NetskopeThreatExchangeException(error_message)
        self.logger.debug(
            f"{self.log_prefix}: Successfully fetched DNS Categories"
            " from Netskope Tenant.",
        )
        return categories

    def _get_record_types(self, is_retraction: bool = False) -> List[str]:
        """Fetch all DNS record types.

        Args:
            is_retraction: If True, add Retraction in logger.

        Returns:
            List[str]: List of Record type name.
        """
        if is_retraction and RETRACTION not in self.log_prefix:
            self.log_prefix = self.log_prefix + f" [{RETRACTION}]"

        tenant_name = self.tenant.parameters.get("tenantName").strip()
        headers = {
            "Netskope-API-Token": resolve_secret(
                self.tenant.parameters.get("v2token")
            )
        }
        record_types = []
        offset = 0
        limit = 150
        total_count = 1
        page_number = 1
        try:
            while offset < total_count:
                logger_msg = (
                    f"fetching DNS Record Types for page {page_number}"
                )
                params = {
                    "offset": offset,
                    "limit": limit,
                    "sortby": "name",
                    "sortorder": "asc",
                }
                response_json = self.netskope_helper.api_helper(
                    logger_msg=logger_msg,
                    url=URLS["V2_DNS_RECORD_TYPES"].format(tenant_name),
                    method="get",
                    params=params,
                    error_codes=["CTE_1063", "CTE_1064"],
                    message=f"Error occurred while {logger_msg}",
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                )
                elements = response_json.get("recordtypes", [])
                if not elements:
                    break
                for record_type in elements:
                    if record_type_name := record_type.get("name", ""):
                        record_types.append(record_type_name)
                total_count = response_json.get("total", len(elements))
                offset += limit
                page_number += 1
        except NetskopeThreatExchangeException:
            raise
        except Exception as err:
            error_message = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {error_message} " f"Error: {err}"
                ),
                details=re.sub(
                    r"token=([0-9a-zA-Z]*)",
                    "token=********&",
                    traceback.format_exc(),
                ),
            )
            raise NetskopeThreatExchangeException(error_message)
        self.logger.debug(
            f"{self.log_prefix}: Successfully fetched DNS record types from"
            " Netskope Tenant.",
        )
        return record_types

    def _filter_and_validate_domains(
        self, indicators: List[Indicator]
    ) -> Tuple[List[str], Set[str], Set[str]]:
        """Filter indicators and validate domain values.

        - IPv4, IPv6, HOSTNAME, MD5 and SHA256 indicators are unsupported
          and collected in not_supported_indicators.
        - DOMAIN and FQDN indicators are validated against RFC length
          limits and added to valid_domains, or collected as invalid.
        - URL indicators are matched against REGEX_FOR_URL; the host
          portion is extracted, length validated, and added to
          valid_domains or collected as invalid.

        Returns:
            Tuple of (valid_domains, not_supported_indicators,
            invalid_domains) where the second and third elements
            are sets of indicator values.
        """
        valid_domains = []
        not_supported_indicators = set()
        invalid_domains = set()
        not_supported_types = {
            IndicatorType.IPV4,
            IndicatorType.IPV6,
            getattr(IndicatorType, "IPV4_CIDR", None),
            getattr(IndicatorType, "IPV6_CIDR", None),
            IndicatorType.HOSTNAME,
            IndicatorType.MD5,
            IndicatorType.SHA256,
        }
        for indicator in indicators:
            indicator_type = indicator.type
            indicator_value = indicator.value
            if indicator_type in not_supported_types:
                not_supported_indicators.add(indicator_value)
                continue
            if indicator_type in (
                IndicatorType.DOMAIN,
                IndicatorType.FQDN,
            ):
                if self.netskope_helper.is_valid_domain_length(
                    indicator_value
                ):
                    valid_domains.append(indicator_value)
                else:
                    invalid_domains.add(indicator_value)
                continue
            if indicator_type == IndicatorType.URL:
                domain_match = re.match(REGEX_FOR_DOMAIN, indicator_value)
                if domain_match:
                    if self.netskope_helper.is_valid_domain_length(
                        indicator_value
                    ):
                        valid_domains.append(indicator_value)
                    else:
                        invalid_domains.add(indicator_value)
                else:
                    not_supported_indicators.add(indicator_value)
        return valid_domains, not_supported_indicators, invalid_domains
