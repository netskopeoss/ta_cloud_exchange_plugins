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

CTE Web Page IOC Scraper Plugin.
"""

import html
import json
import re
import traceback
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from typing import Callable, Dict, Iterator, List, Tuple, Union

from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlparse
from pydantic import TypeAdapter, ValidationError

from netskope.integrations.cte.models import (
    Indicator,
    IndicatorType,
    SeverityType,
    TagIn,
)

from netskope.integrations.cte.plugin_base import (
    PluginBase,
    ValidationResult,
)
from netskope.integrations.cte.utils import TagUtils

from .utils.constants import (
    CIDR_PREFIX_LENGTH_REGEX,
    DEFAULT_BATCH_SIZE,
    DOMAIN_REGEX,
    DOMAIN_REGEX_2,
    ENABLE_TAGGING_LABELS,
    ENABLE_TAGGING_VALUES,
    ENABLE_TAGGING_YES,
    FILE_TYPES,
    FILE_TYPES_LABELS,
    GITEA_AUTH_HEADER_FORMAT,
    GITHUB_AUTH_HEADER_FORMAT,
    GITHUB_RAW_ACCEPT_HEADER,
    GITHUB_WEB_HOSTS,
    IOC_RECORD_DATETIME_FIELDS,
    IOC_RECORD_IP_FAMILY_TYPES,
    IOC_RECORD_LOG_TRUNCATE_LENGTH,
    IOC_RECORD_OPTIONAL_FIELDS,
    IOC_RECORD_REPUTATION_MAX,
    IOC_RECORD_REPUTATION_MIN,
    IOC_RECORD_SAMPLE_SIZE,
    IOC_RECORD_SEVERITIES,
    IOC_RECORD_SKIP_REASONS,
    IOC_RECORD_SUPPORTED_TYPES,
    IOC_RECORD_TAG_COLOR,
    IOC_RECORD_TAG_MAX_LENGTH,
    IOC_RECORD_TYPE_KEY,
    IOC_RECORD_VALUE_KEY,
    IOC_TYPE_DISPLAY_NAMES,
    IPV4_CIDR_REGEX,
    IPV4_REGEX,
    IPV6_CIDR_MAX_LENGTH,
    IPV6_CIDR_REGEX,
    IPV6_REGEX,
    IPV6_TOKEN_REGEX,
    IPV6_TOKEN_STRIP_CHARS,
    MD5_FULL_REGEX,
    MD5_REGEX,
    MIN_CIDR_PREFIX_LENGTH,
    MODULE_NAME,
    NO_PROXY_SETTINGS,
    PARSING_METHOD_IOC_RECORDS,
    PARSING_METHOD_PATTERN,
    PARSING_METHODS,
    PARSING_METHODS_LABELS,
    PLATFORM_NAME,
    PLUGIN_VERSION,
    PRIVATE_SOURCE_PLATFORM_NAMES,
    PRIVATE_SOURCE_PULL_TIMEOUT,
    PRIVATE_SOURCE_TYPES,
    PRIVATE_SOURCE_VALIDATION_TIMEOUT,
    PUBLIC_SOURCE_VALIDATION_TIMEOUT,
    RESPONSE_LIST_REGEX,
    RETRACTION,
    RETRACTION_IOC_TAG,
    SENSITIVE_QUERY_PARAMS,
    SHA256_FULL_REGEX,
    SHA256_REGEX,
    SOURCE_TYPE_GITEA,
    SOURCE_TYPE_GITHUB,
    SOURCE_TYPES,
    SOURCE_TYPES_LABELS,
    THREAT_TYPES,
    THREAT_TYPES_LABELS,
    USE_PROXY_LABELS,
    USE_PROXY_NO,
    USE_PROXY_VALUES,
    VALIDATION_ERROR_MESSAGE,
)

from .utils.helper import (
    WebPageIOCScraperPluginException,
    WebPageIOCScraperPluginHelper,
    mask_url,
)

# Parses ISO 8601 strings and Unix epoch seconds or milliseconds.
DATETIME_ADAPTER = TypeAdapter(datetime)


class WebPageIOCScraperPlugin(PluginBase):
    """Web Page IOC Scraper Plugin class template implementation."""

    def __init__(
        self,
        name,
        *args,
        **kwargs,
    ):
        """Initialize Plugin class."""
        super().__init__(
            name,
            *args,
            **kwargs,
        )
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{MODULE_NAME} {self.plugin_name}"
        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"
        self.web_page_ioc_scraper_helper = WebPageIOCScraperPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
        )

    def _get_plugin_info(self) -> tuple:
        """Get plugin name and version from metadata.

        Returns:
            tuple: Tuple of plugin's name and version fetched from metadata.
        """
        try:
            metadata_json = WebPageIOCScraperPlugin.metadata
            plugin_name = metadata_json.get("name", PLATFORM_NAME)
            plugin_version = metadata_json.get("version", PLUGIN_VERSION)
            return (plugin_name, plugin_version)
        except Exception as exp:
            self.logger.error(
                message=(
                    "{} {}: Error occurred while"
                    " getting plugin details. Error: {}".format(
                        MODULE_NAME, PLATFORM_NAME, exp
                    )
                ),
                details=traceback.format_exc(),
            )
        return (PLATFORM_NAME, PLUGIN_VERSION)

    def _get_indicator_types(self, threat_types: List) -> Dict:
        """Return a mapping of Indicator Types, Based on the threat types to \
        pull configuration parameter And, Depending on Neskope CE Version.

        Args:
            - threat_types: A list of threat types to pull.
        Returns:
            - Dictionary mapping of Indicator Types to Netskope CE Supported
            Indicator Types.
        """
        indicator_types = {}

        if "md5" in threat_types:
            indicator_types["md5"] = IndicatorType.MD5

        if "sha256" in threat_types:
            indicator_types["sha256"] = IndicatorType.SHA256

        if "url" in threat_types:
            indicator_types["url"] = IndicatorType.URL

        if "domain" in threat_types:
            indicator_types["domain"] = getattr(
                IndicatorType, "DOMAIN", IndicatorType.URL
            )

        if "ipv4" in threat_types:
            indicator_types["ipv4"] = getattr(
                IndicatorType, "IPV4", IndicatorType.URL
            )

        if "ipv6" in threat_types:
            indicator_types["ipv6"] = getattr(
                IndicatorType, "IPV6", IndicatorType.URL
            )

        if "ipv4_cidr" in threat_types:
            indicator_types["ipv4_cidr"] = getattr(
                IndicatorType, "IPV4_CIDR", IndicatorType.URL
            )

        if "ipv6_cidr" in threat_types:
            indicator_types["ipv6_cidr"] = getattr(
                IndicatorType, "IPV6_CIDR", IndicatorType.URL
            )
        return indicator_types

    def pull(self) -> List[Indicator]:
        """Pull indicators from Web Page IOC Scraper Plugin."""
        source_settings = self._get_source_settings(self.configuration)
        url = source_settings["url"]
        display_url = mask_url(url)

        try:
            indicator_types = self._get_indicator_types(
                threat_types=self.configuration.get("type", "")
            )
            ioc_label = (
                "modified IOC(s)"
                if RETRACTION in self.log_prefix
                else "IOC(s)"
            )
            self.logger.info(
                f"{self.log_prefix}: Pulling {ioc_label} from {display_url}."
            )
            response = self.web_page_ioc_scraper_helper.api_helper(
                url=url,
                method="GET",
                verify=self.ssl_validation,
                proxies=self._get_proxies(source_settings["use_proxy"]),
                logger_msg=f"pulling {ioc_label}",
                **self._get_request_options(source_settings),
            )
            if source_settings["source_type"] == SOURCE_TYPE_GITHUB and (
                response_error := self._get_github_response_error(response)
            ):
                err_msg, resolution = response_error
                self.logger.error(
                    f"{self.log_prefix}: {err_msg}", resolution=resolution
                )
                raise WebPageIOCScraperPluginException(err_msg)
            if source_settings["parsing_method"] == PARSING_METHOD_IOC_RECORDS:
                indicators, skipped_count, indicator_type_count = (
                    self._extract_ioc_records(response, indicator_types)
                )
            else:
                indicators, skipped_count, indicator_type_count = (
                    self.extract_indicators(response, indicator_types)
                )

            pull_stats = ", ".join(
                [
                    f"{str(val)} {IOC_TYPE_DISPLAY_NAMES.get(key, key.upper())}"  # noqa: E501
                    for key, val in indicator_type_count.items()
                ]
            )
            self.logger.debug(
                f"{self.log_prefix}: Pull Stats: {pull_stats} "
                f"{ioc_label} pulled."
            )
            total_fetched = sum(indicator_type_count.values())
            skipped_log = (
                f" Skipped {skipped_count} record(s) as IOC value might be"
                " duplicate, invalid or the IOC type does not match the"
                ' "Type of Threat data to pull" selected in the'
                " configuration parameter."
                if skipped_count > 0
                else ""
            )
            self.logger.info(
                f"{self.log_prefix}: Successfully pulled {total_fetched}"
                f" {ioc_label} from '{display_url}'.{skipped_log}"
            )
            if hasattr(self, "sub_checkpoint"):

                def _indicator_generator():
                    for batch in self._yield_indicator_batches(indicators):
                        yield batch, None

                return _indicator_generator()

            return indicators

        except WebPageIOCScraperPluginException as exp:
            err_msg = "Error occurred while pulling IOC(s)."
            self.logger.error(
                message=(f"{self.log_prefix}: {err_msg} Error: {str(exp)}"),
                details=str(traceback.format_exc()),
            )
            raise exp
        except Exception as exp:
            err_msg = "Error occurred while pulling IOC(s)."
            self.logger.error(
                message=(f"{self.log_prefix}: {err_msg} Error: {str(exp)}"),
                details=str(traceback.format_exc()),
            )
            raise exp

    def get_modified_indicators(self, indicators):
        """Get all modified indicators status for retraction.

        Re-fetches the configured URL, extracts fresh IOC(s), and compares
        them against the previously stored indicators. Any stored indicator
        no longer present in the fresh response is yielded for retraction.
        """
        if RETRACTION not in self.log_prefix:
            self.log_prefix = f"{self.log_prefix} {RETRACTION}"
            self.web_page_ioc_scraper_helper.log_prefix = self.log_prefix

        url = mask_url(self._get_source_settings(self.configuration)["url"])
        fresh_indicators = []
        try:
            fresh_iocs = self.pull()
            if isinstance(fresh_iocs, list):
                fresh_indicators = [ioc.value for ioc in fresh_iocs]
            else:
                for batch in fresh_iocs:
                    batch_indicators = batch
                    if isinstance(batch, tuple):
                        batch_indicators = batch[0]
                    fresh_indicators.extend(
                        [ioc.value for ioc in batch_indicators]
                    )
            self.logger.info(
                f"{self.log_prefix}: Successfully pulled "
                f"{len(fresh_indicators)} IOC(s) from '{url}' "
                f"as part of {RETRACTION_IOC_TAG} task."
            )
            if not fresh_indicators:
                self.logger.info(
                    f"{self.log_prefix}: No IOC(s) were returned from '{url}' "
                    f"during {RETRACTION_IOC_TAG} task. "
                    "All stored IOC(s) will be considered for retraction."
                )
        except WebPageIOCScraperPluginException as exp:
            err_msg = (
                f"Error occurred while pulling IOC(s) for "
                f"{RETRACTION_IOC_TAG} task."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {str(exp)}",
                details=str(traceback.format_exc()),
            )
            raise exp
        except Exception as exp:
            err_msg = (
                f"Error occurred while pulling IOC(s) for "
                f"{RETRACTION_IOC_TAG} task."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {str(exp)}",
                details=str(traceback.format_exc()),
            )
            raise exp

        stored_indicators = set()
        for indicator_list in indicators:
            for indicator in indicator_list:
                stored_indicators.add(indicator.value)

        if not stored_indicators:
            self.logger.info(
                f"{self.log_prefix}: No stored IOC(s) found in CE "
                f"for {RETRACTION_IOC_TAG} task."
            )

        retracted_indicators = list(stored_indicators - set(fresh_indicators))
        self.logger.info(
            f"{self.log_prefix}: Total {len(retracted_indicators)} "
            f"IOC(s) will be retracted as part of {RETRACTION_IOC_TAG} task "
            f"out of {len(stored_indicators)} total stored IOC(s)."
        )
        if not retracted_indicators:
            yield retracted_indicators, False
            return

        for batch in self._yield_value_batches(retracted_indicators):
            yield batch, False

    def extract_indicators(
        self, response, indicator_types: Dict
    ) -> Tuple[List[Indicator], int, Dict]:
        """Extract IOCs from response for all configured indicator types."""
        response = self._prepare_response_text(response)

        all_indicators_set = set()
        indicators = []
        skipped_count = 0
        indicator_type_count = {
            "sha256": 0,
            "md5": 0,
            "url": 0,
            "domain": 0,
            "ipv4": 0,
            "ipv6": 0,
            "ipv4_cidr": 0,
            "ipv6_cidr": 0,
        }

        if "sha256" in indicator_types:
            iocs, skipped = self._extract_sha256_iocs(
                response, indicator_types["sha256"], all_indicators_set
            )
            indicators.extend(iocs)
            indicator_type_count["sha256"] = len(iocs)
            skipped_count += skipped

        if "md5" in indicator_types:
            iocs, skipped = self._extract_md5_iocs(
                response, indicator_types["md5"], all_indicators_set
            )
            indicators.extend(iocs)
            indicator_type_count["md5"] = len(iocs)
            skipped_count += skipped

        if "ipv4" in indicator_types:
            iocs, skipped = self._extract_ipv4_iocs(
                response, indicator_types["ipv4"], all_indicators_set
            )
            indicators.extend(iocs)
            indicator_type_count["ipv4"] = len(iocs)
            skipped_count += skipped

        if "ipv6" in indicator_types:
            iocs, skipped = self._extract_ipv6_iocs(
                response, indicator_types["ipv6"], all_indicators_set
            )
            indicators.extend(iocs)
            indicator_type_count["ipv6"] = len(iocs)
            skipped_count += skipped

        if "ipv4_cidr" in indicator_types:
            iocs, skipped = self._extract_ipv4_cidr_iocs(
                response, indicator_types["ipv4_cidr"], all_indicators_set
            )
            indicators.extend(iocs)
            indicator_type_count["ipv4_cidr"] = len(iocs)
            skipped_count += skipped

        if "ipv6_cidr" in indicator_types:
            iocs, skipped = self._extract_ipv6_cidr_iocs(
                response, indicator_types["ipv6_cidr"], all_indicators_set
            )
            indicators.extend(iocs)
            indicator_type_count["ipv6_cidr"] = len(iocs)
            skipped_count += skipped

        if "url" in indicator_types or "domain" in indicator_types:
            url_iocs, domain_iocs, skipped = self._extract_url_domain_iocs(
                response, indicator_types, all_indicators_set
            )
            indicators.extend(url_iocs + domain_iocs)
            indicator_type_count["url"] = len(url_iocs)
            indicator_type_count["domain"] = len(domain_iocs)
            skipped_count += skipped

        return indicators, skipped_count, indicator_type_count

    def _extract_sha256_iocs(
        self,
        response: str,
        ioc_type,
        all_indicators_set: set,
    ) -> Tuple[List[Indicator], int]:
        """Extract SHA256 hash IOCs from response."""
        extracted, skipped = [], 0
        for value in re.findall(SHA256_REGEX, response):
            try:
                value = value.strip()
                if value not in all_indicators_set:
                    extracted.append(Indicator(value=value, type=ioc_type))
                    all_indicators_set.add(value)
            except (ValidationError, Exception):
                skipped += 1
        return extracted, skipped

    def _extract_md5_iocs(
        self,
        response: str,
        ioc_type,
        all_indicators_set: set,
    ) -> Tuple[List[Indicator], int]:
        """Extract MD5 hash IOCs from response."""
        extracted, skipped = [], 0
        for value in re.findall(MD5_REGEX, response):
            try:
                value = value.strip()
                if value not in all_indicators_set:
                    extracted.append(Indicator(value=value, type=ioc_type))
                    all_indicators_set.add(value)
            except (ValidationError, Exception):
                skipped += 1
        return extracted, skipped

    def _extract_ipv4_iocs(
        self,
        response: str,
        ioc_type,
        all_indicators_set: set,
    ) -> Tuple[List[Indicator], int]:
        """Extract IPv4 address IOCs from response."""
        extracted, skipped = [], 0
        for value in re.findall(IPV4_REGEX, response):
            try:
                value = value.strip().strip("/")
                if (
                    isinstance(ip_address(value), IPv4Address)
                    and value not in all_indicators_set
                ):  # noqa: E501
                    extracted.append(Indicator(value=value, type=ioc_type))
                    all_indicators_set.add(value)
            except (ValidationError, Exception):
                skipped += 1
        return extracted, skipped

    def _extract_ipv6_iocs(
        self,
        response: str,
        ioc_type,
        all_indicators_set: set,
    ) -> Tuple[List[Indicator], int]:
        """Extract IPv6 address IOCs from response."""
        extracted, skipped = [], 0
        pattern = re.compile(IPV6_REGEX, re.VERBOSE | re.MULTILINE)
        ipv6_list = [
            match[0]
            for token in self._iter_ipv6_tokens(response)
            for match in re.findall(pattern, token)
        ]
        for value in ipv6_list:
            try:
                value = value.strip().strip("/")
                if (
                    isinstance(ip_address(value), IPv6Address)
                    and value not in all_indicators_set
                ):  # noqa: E501
                    extracted.append(Indicator(value=value, type=ioc_type))
                    all_indicators_set.add(value)
            except (ValidationError, Exception):
                skipped += 1
        return extracted, skipped

    @staticmethod
    def _iter_ipv6_tokens(response) -> Iterator[str]:
        """Yield the tokens of a response that can hold an IPv6 value.

        The response is split on whitespace, quotes, separators, brackets
        and the angle brackets of HTML/XML tags (IPV6_TOKEN_REGEX), and a
        sentence-ending period is stripped. So '"2001:db8::1",',
        '<td>2001:db8::1</td>' and '2001:db8::1.' all give '2001:db8::1'.
        Tokens without ':' are dropped, as every IPv6 value has one.

        Args:
            response: Response text.

        Yields:
            str: Candidate token for IPv6 address or CIDR matching.
        """
        for match in re.finditer(IPV6_TOKEN_REGEX, str(response)):
            token = match.group().strip(IPV6_TOKEN_STRIP_CHARS)
            if ":" in token:
                yield token

    @staticmethod
    def _parse_cidr(value: str) -> Union[IPv4Network, IPv6Network, None]:
        """Parse a CIDR range that can be stored as an IOC.

        Only a numeric prefix length is accepted, so netmask and hostmask
        notation (10.0.0.0/255.0.0.0) is rejected. A prefix length below
        MIN_CIDR_PREFIX_LENGTH is rejected too, so catch-all ranges
        (0.0.0.0/0, ::/0) are never stored.

        Args:
            value (str): Value to parse.

        Returns:
            Union[IPv4Network, IPv6Network, None]: Parsed network, or None
                if the value is not a usable CIDR range.
        """
        if not re.fullmatch(CIDR_PREFIX_LENGTH_REGEX, value):
            return None
        try:
            network = ip_network(value, strict=False)
        except ValueError:
            return None
        if network.prefixlen < MIN_CIDR_PREFIX_LENGTH[network.version]:
            return None
        return network

    def _is_valid_ipv4_cidr(self, value: str) -> bool:
        """Validate IPv4 CIDR notation (e.g. 192.168.1.0/24).

        Args:
            value (str): Value to validate.

        Returns:
            bool: True if usable IPv4 CIDR else False.
        """
        return isinstance(self._parse_cidr(value), IPv4Network)

    def _is_valid_ipv6_cidr(self, value: str) -> bool:
        """Validate IPv6 CIDR notation (e.g. 2001:db8::/32).

        Args:
            value (str): Value to validate.

        Returns:
            bool: True if usable IPv6 CIDR else False.
        """
        return isinstance(self._parse_cidr(value), IPv6Network)

    def _extract_ipv4_cidr_iocs(
        self,
        response: str,
        ioc_type,
        all_indicators_set: set,
    ) -> Tuple[List[Indicator], int]:
        """Extract IPv4 CIDR range IOCs from response."""
        extracted, skipped = [], 0
        for value in re.findall(IPV4_CIDR_REGEX, response):
            try:
                value = value.strip()
                if value in all_indicators_set:
                    continue
                if self._is_valid_ipv4_cidr(value):
                    extracted.append(Indicator(value=value, type=ioc_type))
                    all_indicators_set.add(value)
                else:
                    skipped += 1
                    all_indicators_set.add(value)
            except (ValidationError, Exception):
                skipped += 1
        return extracted, skipped

    def _extract_ipv6_cidr_iocs(
        self,
        response: str,
        ioc_type,
        all_indicators_set: set,
    ) -> Tuple[List[Indicator], int]:
        """Extract IPv6 CIDR range IOCs from response."""
        extracted, skipped = [], 0
        pattern = re.compile(IPV6_CIDR_REGEX)
        ipv6_cidr_list = [
            token
            for token in self._iter_ipv6_tokens(response)
            if len(token) <= IPV6_CIDR_MAX_LENGTH and pattern.match(token)
        ]
        for value in ipv6_cidr_list:
            try:
                value = value.strip()
                if value in all_indicators_set:
                    continue
                if self._is_valid_ipv6_cidr(value):
                    extracted.append(Indicator(value=value, type=ioc_type))
                    all_indicators_set.add(value)
                else:
                    skipped += 1
                    all_indicators_set.add(value)
            except (ValidationError, Exception):
                skipped += 1
        return extracted, skipped

    def _extract_url_domain_iocs(
        self,
        response: str,
        indicator_types: Dict,
        all_indicators_set: set,
    ) -> Tuple[List[Indicator], List[Indicator], int]:
        """Extract URL and Domain IOCs from response."""
        extract_domains_setting = self.configuration.get(
            "extract_domains", "yes"
        )
        has_url = "url" in indicator_types
        has_domain = "domain" in indicator_types
        should_extract_domains = has_domain or (
            has_url and extract_domains_setting == "yes"
        )
        add_full_urls = has_url and extract_domains_setting == "no"
        domain_type = getattr(IndicatorType, "DOMAIN", IndicatorType.URL)
        url_indicators, domain_indicators = [], []
        skipped_count = 0

        for indicator in re.findall(RESPONSE_LIST_REGEX, response):
            try:
                try:
                    parse_result = urlparse(indicator)
                except Exception as e:
                    err_msg = f"Error while parsing IOC {indicator}."
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg} Error: {e}",
                        details=traceback.format_exc(),
                    )
                    if indicator not in all_indicators_set:
                        all_indicators_set.add(indicator)
                        skipped_count += 1
                    continue

                netloc = parse_result.netloc.strip()
                fragment = parse_result.fragment.strip()
                path = parse_result.path.strip()

                if should_extract_domains:
                    if netloc and netloc not in all_indicators_set:
                        domain_indicators.append(
                            Indicator(value=netloc, type=domain_type)
                        )
                        all_indicators_set.add(netloc)
                    else:
                        extracted_domain = re.findall(DOMAIN_REGEX, path)
                        if not extracted_domain:
                            extracted_domain = re.findall(DOMAIN_REGEX_2, path)
                        if (
                            extracted_domain
                            and extracted_domain[0] != fragment
                            and extracted_domain[0] not in all_indicators_set
                        ):
                            domain_indicators.append(
                                Indicator(
                                    value=extracted_domain[0],
                                    type=domain_type,
                                )
                            )
                            all_indicators_set.add(extracted_domain[0])
                        elif indicator not in all_indicators_set:
                            if not add_full_urls:
                                skipped_count += 1
                                all_indicators_set.add(indicator)

                if add_full_urls and indicator not in all_indicators_set:
                    url_indicators.append(
                        Indicator(value=indicator, type=IndicatorType.URL)
                    )
                    all_indicators_set.add(indicator)

            except Exception as e:
                err_msg = f"Error while parsing IOC {indicator}."
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg} Error: {e}",
                    details=traceback.format_exc(),
                )
                if has_url and indicator not in all_indicators_set:
                    url_indicators.append(
                        Indicator(value=indicator, type=IndicatorType.URL)
                    )
                    all_indicators_set.add(indicator)
                elif indicator not in all_indicators_set:
                    skipped_count += 1
                    all_indicators_set.add(indicator)
                continue

        return url_indicators, domain_indicators, skipped_count

    def _prepare_response_text(self, response):
        """Normalize API response into plain text based on the
        configured file_type."""
        file_type = self.configuration.get("file_type", "plain_text")

        if isinstance(response, (bytes, bytearray)):
            response = response.decode("utf-8", errors="ignore")

        if not isinstance(response, str):
            response = str(response)

        if file_type == "json":
            try:
                json_payload = json.loads(response.strip())
            except (ValueError, TypeError):
                json_payload = (
                    response if isinstance(response, (dict, list)) else None
                )
            if json_payload is not None:
                flattened_values = self._flatten_json_values(json_payload)
                response = "\n".join(flattened_values)

        elif file_type == "xml":
            try:
                root = ET.fromstring(response.strip())
                texts: List[str] = []
                for elem in root.iter():
                    if elem.text and elem.text.strip():
                        texts.append(elem.text.strip())
                response = "\n".join(texts)
            except ET.ParseError:
                pass

        elif file_type == "html":

            class _HTMLValueExtractor(HTMLParser):
                def __init__(self):
                    super().__init__()
                    self.values: List[str] = []

                def handle_data(self, data):
                    value = html.unescape(data).strip()
                    if value:
                        self.values.append(value)

            parser = _HTMLValueExtractor()
            parser.feed(response)
            response = "\n".join(parser.values)
        return response

    def _flatten_json_values(self, payload) -> List[str]:
        """Recursively extract only string values from a JSON payload
        (int/float skipped)."""
        flattened_values: List[str] = []
        if isinstance(payload, dict):
            for value in payload.values():
                flattened_values.extend(self._flatten_json_values(value))
        elif isinstance(payload, list):
            for item in payload:
                flattened_values.extend(self._flatten_json_values(item))
        elif isinstance(payload, str):
            value = payload.strip()
            if value:
                flattened_values.append(value)
        return flattened_values

    def is_url(self, url: str) -> bool:
        """Validate URL.

        Args:
            url (str): URL for validation.
        Returns:
            bool: True if URL is valid else False
        """
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except (ValueError, Exception):
            return False

    def _validate_url(
        self,
        url,
        file_type="plain_text",
        request_options: Dict = None,
        response_check: Callable = None,
        proxies: Dict = None,
    ):
        """Validate URL connectivity and verify the response format
        in one call.

        Args:
            url (str): URL to validate.
            file_type (str): Configured File Type.
            request_options (Dict, optional): Source specific request options
                from _get_request_options() (auth headers, redirects,
                timeout).
            response_check (Callable, optional): Source specific response
                check returning (error message, resolution) or None.
            proxies (Dict, optional): Proxies for the request, from
                _get_proxies(). Defaults to the CE proxy.
        """
        try:
            self.logger.debug(
                f"{self.log_prefix}: Validating URL provided in "
                "configuration parameters."
            )
            response = self.web_page_ioc_scraper_helper.api_helper(
                url=url,
                method="GET",
                verify=self.ssl_validation,
                proxies=self.proxy if proxies is None else proxies,
                logger_msg=f"verifying the connectivity with {mask_url(url)}",
                is_validation=True,
                **(request_options or {}),
            )

            if response_check and (response_error := response_check(response)):
                err_msg, resolution = response_error
                self.logger.error(
                    f"{self.log_prefix}: {VALIDATION_ERROR_MESSAGE} {err_msg}",
                    resolution=resolution,
                )
                return ValidationResult(success=False, message=err_msg)

            if file_type != "plain_text":
                if isinstance(response, (bytes, bytearray)):
                    response = response.decode("utf-8", errors="ignore")
                if not isinstance(response, str):
                    response = str(response)
                raw = response.strip()

                if file_type == "json":
                    try:
                        json.loads(raw)
                    except (ValueError, TypeError):
                        err_msg = (
                            "File Type is set to 'JSON' but the response "
                            "is not valid JSON. "
                            "Please verify the URL or change the File Type."
                        )
                        self.logger.error(
                            f"{self.log_prefix}: {err_msg}",
                            resolution=(
                                "Ensure that the feed returns JSON content "
                                "or select the appropriate File Type."
                            ),
                        )
                        return ValidationResult(success=False, message=err_msg)

                elif file_type == "xml":
                    err_msg = (
                        "File Type is set to 'XML' but the response "
                        "is not valid XML. "
                        "Please verify the URL or change the File Type."
                    )
                    resolution = (
                        "Ensure that the feed returns XML content "
                        "or select the appropriate File Type."
                    )
                    try:
                        ET.fromstring(raw)
                        html_pattern = re.search(
                            r"<!DOCTYPE\s+html|<(?:html|head|body|div|p|br"
                            r"|span|table|tr|td|script|meta)[\s>\/]",
                            raw[:2000],
                            re.IGNORECASE,
                        )
                        if html_pattern:
                            self.logger.error(
                                f"{self.log_prefix}: {err_msg}",
                                resolution=resolution,
                            )
                            return ValidationResult(
                                success=False, message=err_msg
                            )
                    except ET.ParseError:
                        self.logger.error(
                            f"{self.log_prefix}: {err_msg}",
                            resolution=resolution,
                        )
                        return ValidationResult(success=False, message=err_msg)

                elif file_type == "html":
                    has_html = re.search(
                        r"<!DOCTYPE\s+html"
                        r"|<(?:html|head|body|div|p|br|span|table"
                        r"|tr|td|th|ul|ol|li|h[1-6]|script|style"
                        r"|meta|form|input|a\b|img\b)[\s>\/]",
                        raw,
                        re.IGNORECASE,
                    )
                    if not has_html:
                        err_msg = (
                            "File Type is set to 'HTML' but the response "
                            "does not appear to contain HTML markup. "
                            "Please verify the URL or change the File Type."
                        )
                        self.logger.error(
                            f"{self.log_prefix}: {err_msg}",
                            resolution=(
                                "Ensure that the feed returns HTML content "
                                "or select the appropriate File Type."
                            ),
                        )
                        return ValidationResult(success=False, message=err_msg)

            validation_msg = (
                f"Validation successful for {MODULE_NAME} "
                f"{self.plugin_name} Plugin."
            )
            self.logger.debug(f"{self.log_prefix}: {validation_msg}")
            return ValidationResult(
                success=True,
                message=validation_msg,
            )
        except WebPageIOCScraperPluginException as exp:
            err_msg = f"Validation error occurred. Error: {exp}"
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                details=str(traceback.format_exc()),
            )
            return ValidationResult(success=False, message=str(exp))
        except Exception as exp:
            validation_err = "Validation error occurred."
            err_msg = f"{validation_err} Check logs for more details."
            self.logger.error(
                message=f"{self.log_prefix}: {validation_err} Error: {exp}",
                details=str(traceback.format_exc()),
            )
            return ValidationResult(success=False, message=err_msg)

    def _validate_configuration_parameters(
        self,
        field_name: str,
        field_value: Union[str, List, bool, int],
        field_type: type,
        is_required: bool = True,
        allowed_values: list = None,
        display_values: list = None,
        validation_err_msg: str = VALIDATION_ERROR_MESSAGE,
        required_field_message: str = None,
    ) -> Union[ValidationResult, None]:
        """
        Validate the given configuration field value.

        Args:
            field_name (str): Name of the configuration field.
            field_value (str, List, bool, int): Value of the configuration
                field.
            field_type (type): Expected type of the configuration field.
            allowed_values (Dict, optional): Dictionary of allowed values for
                the configuration field. Defaults to None.
            custom_validation_func (Callable, optional): Custom validation
                function to be applied. Defaults to None.
            is_required (bool, optional): Whether the field is required.
                Defaults to True.
            validation_err_msg (str, optional): Error message to be logged in
                case of validation failure. Defaults to "Validation error
                occurred. ".

        Returns:
            ValidationResult: ValidationResult object indicating whether the
                validation was successful or not.
        """

        validation_err = validation_err_msg
        display_field_name = field_name

        def _log_and_return(
            message: str, resolution: str = None
        ) -> ValidationResult:
            self.logger.error(
                f"{self.log_prefix}: {validation_err} {message}",
                resolution=resolution,
            )
            return ValidationResult(success=False, message=message)

        value = field_value

        if isinstance(value, str):
            value = value.strip()

        if is_required:
            missing = value is None
            if isinstance(value, str):
                missing = not value
            elif isinstance(value, list):
                missing = len(value) == 0
            if missing:
                err_msg = (
                    required_field_message
                    or f"{display_field_name} is a required "
                    "configuration parameter."
                )
                resolution = (
                    f"Ensure that {display_field_name} is provided "
                    "in the configuration parameters."
                )
                return _log_and_return(err_msg, resolution)

        if value is not None and not isinstance(value, field_type):
            err_msg = f"Invalid value for {display_field_name} provided."
            resolution = (
                f"Ensure that {display_field_name} value matches "
                f"type {field_type.__name__}."
            )
            return _log_and_return(err_msg, resolution)

        if allowed_values and value is not None:
            labels = display_values or allowed_values
            if isinstance(value, list):
                invalid_values = [
                    val for val in value if val not in allowed_values
                ]
                if invalid_values:
                    err_msg = (
                        f"Invalid value for {display_field_name} provided."
                        f" Allowed values are {', '.join(map(str, labels))}."
                    )
                    resolution = (
                        f"Ensure that the value for "
                        f"{display_field_name} is one of: "
                        f"{', '.join(map(str, labels))}."
                    )
                    return _log_and_return(err_msg, resolution)
            else:
                if value not in allowed_values:
                    err_msg = (
                        f"Invalid value for {display_field_name} provided."
                        f" Allowed values are {', '.join(map(str, labels))}."
                    )
                    resolution = (
                        f"Ensure that the value for "
                        f"{display_field_name} is one of: "
                        f"{', '.join(map(str, labels))}."
                    )
                    return _log_and_return(err_msg, resolution)

        return None

    def validate(self, configuration) -> ValidationResult:
        """Validate the Plugin configuration parameters."""

        (
            url,
            threat_types,
            extract_domains,
            file_type,
            source_type,
            use_proxy,
        ) = self.web_page_ioc_scraper_helper.get_config_params(
            configuration,
            [
                "url",
                "threat_types",
                "extract_domains",
                "file_type",
                "source_type",
                "use_proxy",
            ],
        )

        if source_type_validation := self._validate_configuration_parameters(
            field_name="Source Type",
            field_value=source_type,
            field_type=str,
            allowed_values=SOURCE_TYPES,
            display_values=SOURCE_TYPES_LABELS,
            required_field_message=(
                "Source Type is a required configuration parameter."
            ),
        ):
            return source_type_validation

        if url_validation := self._validate_configuration_parameters(
            field_name="URL",
            field_value=url,
            field_type=str,
            required_field_message=(
                "URL is a required configuration parameter."
            ),
        ):
            return url_validation

        if threat_type_validation := self._validate_configuration_parameters(
            field_name="Type of Threat data to pull",
            field_value=threat_types,
            field_type=list,
            allowed_values=THREAT_TYPES,
            display_values=THREAT_TYPES_LABELS,
            required_field_message=(
                "Type of Threat data to pull is a required "
                "configuration parameter."
            ),
        ):
            return threat_type_validation

        if file_type_validation := self._validate_configuration_parameters(
            field_name="File Type",
            field_value=file_type,
            field_type=str,
            allowed_values=FILE_TYPES,
            display_values=FILE_TYPES_LABELS,
            required_field_message=(
                "File Type is a required configuration parameter."
            ),
        ):
            return file_type_validation

        if extract_domains_validation := self._validate_configuration_parameters(  # noqa: E501
            field_name="Extract Domains from URL",
            field_value=extract_domains,
            field_type=str,
            allowed_values=["yes", "no"],
            required_field_message=(
                "Extract Domains from URL is a required "
                "configuration parameter."
            ),
        ):
            return extract_domains_validation

        if use_proxy_validation := self._validate_configuration_parameters(
            field_name="Use CE Proxy",
            field_value=use_proxy,
            field_type=str,
            allowed_values=USE_PROXY_VALUES,
            display_values=USE_PROXY_LABELS,
            required_field_message=(
                "Use CE Proxy is a required configuration parameter."
            ),
        ):
            return use_proxy_validation

        if not self.is_url(url):
            err_msg = "Invalid URL provided in configuration parameters."
            self.logger.error(
                f"{self.log_prefix}: {VALIDATION_ERROR_MESSAGE} {err_msg}",
                resolution="Ensure that the URL is valid.",
            )
            return ValidationResult(success=False, message=err_msg)

        if source_type in PRIVATE_SOURCE_TYPES:
            return self._validate_private_source(
                self._get_source_settings(configuration)
            )

        return self._validate_url(
            url,
            file_type,
            request_options=self._get_request_options(
                self._get_source_settings(configuration), is_validation=True
            ),
            proxies=self._get_proxies(use_proxy),
        )

    def _get_source_settings(self, configuration: Dict) -> Dict:
        """Resolve the effective source settings from the configuration.

        Only parameters relevant to the selected Source Type are used. The CE
        UI keeps values of hidden fields, so e.g. a Public configuration may
        still contain an Access Token or a Gitea Parsing Method.

        Args:
            configuration (Dict): Plugin configuration parameters.

        Returns:
            Dict: Effective source settings.
        """
        (
            url,
            file_type,
            source_type,
            access_token,
            gitea_parsing_method,
            use_proxy,
            enable_tagging,
        ) = self.web_page_ioc_scraper_helper.get_config_params(
            configuration,
            [
                "url",
                "file_type",
                "source_type",
                "access_token",
                "gitea_parsing_method",
                "use_proxy",
                "enable_tagging",
            ],
        )
        is_private = source_type in PRIVATE_SOURCE_TYPES
        parsing_method = (
            gitea_parsing_method
            if source_type == SOURCE_TYPE_GITEA
            else PARSING_METHOD_PATTERN
        )
        return {
            "source_type": source_type,
            "is_private": is_private,
            "platform_name": PRIVATE_SOURCE_PLATFORM_NAMES.get(source_type),
            "url": url,
            "access_token": access_token if is_private else "",
            "parsing_method": parsing_method,
            "file_type": file_type,
            "use_proxy": use_proxy,
            "enable_tagging": enable_tagging,
        }

    def _get_proxies(self, use_proxy: str) -> Dict:
        """Return the proxies to use for requests of this configuration.

        CE 6.0 and later apply the CE proxy to every configuration, and CE
        also exports it as HTTP(S)_PROXY environment variables. "Use CE Proxy"
        set to "No" lets a configuration reach a server that the proxy cannot
        reach, such as an internal Gitea server.

        Args:
            use_proxy (str): Sanitized "Use CE Proxy" value ("yes" or "no").

        Returns:
            Dict: The CE proxy, or NO_PROXY_SETTINGS for a direct connection.
        """
        if use_proxy == USE_PROXY_NO:
            self.logger.debug(
                f"{self.log_prefix}: 'Use CE Proxy' is set to 'No'. Connecting "
                "directly, without the proxy configured in CE."
            )
            return dict(NO_PROXY_SETTINGS)
        return self.proxy

    def _get_request_options(
        self, source_settings: Dict, is_validation: bool = False
    ) -> Dict:
        """Build source specific request options for the API helper.

        Public sources send no auth header and follow redirects, as in
        previous plugin versions. Their validation request uses a timeout,
        because it runs in the CE API process, which has no default timeout.
        Their pull request has no plugin timeout, and the CE worker default
        applies. Private sources send the Access Token in the Authorization
        header, do not follow redirects and use a request timeout.

        Args:
            source_settings (Dict): Effective source settings.
            is_validation (bool): Whether the request is for validation.

        Returns:
            Dict: Keyword arguments for the API helper.
        """
        if not source_settings["is_private"]:
            if is_validation:
                return {"timeout": PUBLIC_SOURCE_VALIDATION_TIMEOUT}
            return {}

        token = source_settings["access_token"]
        if source_settings["source_type"] == SOURCE_TYPE_GITHUB:
            headers = {
                "Authorization": GITHUB_AUTH_HEADER_FORMAT.format(token=token),
                "Accept": GITHUB_RAW_ACCEPT_HEADER,
            }
        else:
            headers = {
                "Authorization": GITEA_AUTH_HEADER_FORMAT.format(token=token),
            }
        return {
            "headers": headers,
            "allow_redirects": False,
            "timeout": (
                PRIVATE_SOURCE_VALIDATION_TIMEOUT
                if is_validation
                else PRIVATE_SOURCE_PULL_TIMEOUT
            ),
            "is_private_source": True,
        }

    def _get_private_source_url_error(
        self, source_settings: Dict
    ) -> Union[Tuple[str, str], None]:
        """Check the URL format of a private repository source.

        Args:
            source_settings (Dict): Effective source settings.

        Returns:
            Union[Tuple[str, str], None]: (error message, resolution) if the
                URL is not supported, otherwise None.
        """
        parsed_url = urlparse(source_settings["url"])
        if parsed_url.scheme.lower() not in ["http", "https"]:
            return (
                "Invalid URL provided. Private repository sources support "
                "only HTTP and HTTPS URLs.",
                "Ensure that the URL starts with https:// or http://.",
            )

        query_keys = {
            key.lower()
            for key, _ in parse_qsl(parsed_url.query, keep_blank_values=True)
        }
        if query_keys.intersection(SENSITIVE_QUERY_PARAMS):
            return (
                "The URL must not contain credentials as query parameters "
                "(for example 'token'). Provide the token in the Access "
                "Token parameter instead.",
                "Remove the credential query parameter from the URL. The "
                "'token' parameter that GitHub adds to Raw file links is "
                "a temporary token that GitHub rotates, so the link stops "
                "working after some time.",
            )

        host = (parsed_url.hostname or "").lower()
        path_segments = [
            segment for segment in parsed_url.path.split("/") if segment
        ]
        source_type = source_settings["source_type"]
        if source_type == SOURCE_TYPE_GITHUB and host in GITHUB_WEB_HOSTS:
            return (
                "The URL points to a GitHub web page, which is not supported "
                "for private repositories.",
                "Use the GitHub API contents URL https://api.github.com/repos"
                "/<owner>/<repository>/contents/<file path>?ref=<branch> or "
                "the raw URL https://raw.githubusercontent.com/<owner>/"
                "<repository>/<branch>/<file path>.",
            )
        if source_type == SOURCE_TYPE_GITEA:
            for index in range(2, len(path_segments) - 1):
                if path_segments[index] == "src" and path_segments[
                    index + 1
                ] in ["branch", "commit", "tag"]:
                    return (
                        "The URL points to the Gitea file view page instead "
                        "of the raw file.",
                        "Replace '/src/' with '/raw/' in the URL, for example"
                        " http(s)://<host>/<owner>/<repository>/raw/branch/"
                        "<branch>/<file path>.",
                    )
        return None

    def _validate_private_source(
        self, source_settings: Dict
    ) -> ValidationResult:
        """Validate a private repository (GitHub / Gitea) source.

        Args:
            source_settings (Dict): Effective source settings.

        Returns:
            ValidationResult: Validation result.
        """
        if token_validation := self._validate_configuration_parameters(
            field_name="Access Token",
            field_value=source_settings["access_token"],
            field_type=str,
            required_field_message=(
                "Access Token is a required configuration parameter for "
                "private repository sources."
            ),
        ):
            return token_validation

        if source_settings["source_type"] == SOURCE_TYPE_GITEA:
            if parsing_validation := self._validate_configuration_parameters(
                field_name="Gitea Parsing Method",
                field_value=source_settings["parsing_method"],
                field_type=str,
                allowed_values=PARSING_METHODS,
                display_values=PARSING_METHODS_LABELS,
                required_field_message=(
                    "Gitea Parsing Method is a required configuration "
                    "parameter."
                ),
            ):
                return parsing_validation

            if tagging_validation := self._validate_configuration_parameters(
                field_name="Enable Tagging",
                field_value=source_settings["enable_tagging"],
                field_type=str,
                allowed_values=ENABLE_TAGGING_VALUES,
                display_values=ENABLE_TAGGING_LABELS,
                required_field_message=(
                    "Enable Tagging is a required configuration parameter."
                ),
            ):
                return tagging_validation

        if url_error := self._get_private_source_url_error(source_settings):
            err_msg, resolution = url_error
            self.logger.error(
                f"{self.log_prefix}: {VALIDATION_ERROR_MESSAGE} {err_msg}",
                resolution=resolution,
            )
            return ValidationResult(success=False, message=err_msg)

        request_options = self._get_request_options(
            source_settings, is_validation=True
        )
        proxies = self._get_proxies(source_settings["use_proxy"])
        if source_settings["parsing_method"] == PARSING_METHOD_IOC_RECORDS:
            return self._validate_ioc_records_source(
                source_settings["url"], request_options, proxies=proxies
            )
        return self._validate_url(
            source_settings["url"],
            source_settings["file_type"],
            request_options=request_options,
            proxies=proxies,
            response_check=(
                self._get_github_response_error
                if source_settings["source_type"] == SOURCE_TYPE_GITHUB
                else None
            ),
        )

    @staticmethod
    def _get_github_response_error(response) -> Union[Tuple[str, str], None]:
        """Detect GitHub contents API responses that are not file content.

        A contents API URL that points to a directory returns a JSON listing,
        which pattern extraction would otherwise scrape for github.com URLs.

        Args:
            response: Response text returned by the API helper.

        Returns:
            Union[Tuple[str, str], None]: (error message, resolution) if the
                response is a directory listing or file metadata, else None.
        """
        if isinstance(response, (bytes, bytearray)):
            response = response.decode("utf-8", errors="ignore")
        if not isinstance(response, str):
            return None
        raw = response.strip()
        if not raw.startswith(("[", "{")):
            return None
        try:
            payload = json.loads(raw)
        except ValueError:
            return None

        def _is_content_entry(item) -> bool:
            return isinstance(item, dict) and {
                "type",
                "sha",
                "path",
                "git_url",
            }.issubset(item)

        if (
            isinstance(payload, list)
            and payload
            and all(_is_content_entry(item) for item in payload)
        ):
            return (
                "The URL points to a GitHub directory, not a file.",
                "Ensure that the URL points to a single file, for example "
                "https://api.github.com/repos/<owner>/<repository>/contents/"
                "<file path>?ref=<branch>.",
            )
        if _is_content_entry(payload) and payload.get("encoding") == "base64":
            return (
                "GitHub returned file metadata instead of the raw file "
                "content.",
                "Ensure that the URL is a GitHub contents API URL of a file "
                "and that no proxy removes the 'Accept' request header.",
            )
        return None

    def _validate_ioc_records_source(
        self, url: str, request_options: Dict, proxies: Dict = None
    ) -> ValidationResult:
        """Validate connectivity and the IOC Records (JSON array) format.

        Args:
            url (str): Raw file URL.
            request_options (Dict): Source specific request options.
            proxies (Dict, optional): Proxies for the request, from
                _get_proxies(). Defaults to the CE proxy.

        Returns:
            ValidationResult: Validation result.
        """
        try:
            self.logger.debug(
                f"{self.log_prefix}: Validating URL provided in "
                "configuration parameters."
            )
            response = self.web_page_ioc_scraper_helper.api_helper(
                url=url,
                method="GET",
                verify=self.ssl_validation,
                proxies=self.proxy if proxies is None else proxies,
                logger_msg=f"verifying the connectivity with {mask_url(url)}",
                is_validation=True,
                **request_options,
            )
            records = self._load_ioc_records(response)
            self.logger.debug(
                f"{self.log_prefix}: Found {len(records)} IOC record(s) in "
                "the configured file."
            )
            validation_msg = (
                f"Validation successful for {MODULE_NAME} "
                f"{self.plugin_name} Plugin."
            )
            self.logger.debug(f"{self.log_prefix}: {validation_msg}")
            return ValidationResult(success=True, message=validation_msg)
        except WebPageIOCScraperPluginException as exp:
            return ValidationResult(success=False, message=str(exp))
        except Exception as exp:
            validation_err = "Validation error occurred."
            self.logger.error(
                message=f"{self.log_prefix}: {validation_err} Error: {exp}",
                details=str(traceback.format_exc()),
                resolution=(
                    "Ensure that the configuration parameters are correct and "
                    "that the URL returns a JSON array of IOC records."
                ),
            )
            return ValidationResult(
                success=False,
                message=f"{validation_err} Check logs for more details.",
            )

    def _load_ioc_records(self, response) -> List:
        """Parse the response as a JSON array of IOC records.

        An empty or malformed response raises an error so that a broken
        feed never results in an empty pull (which would retract all stored
        IOC(s)). An explicit empty array is a valid, empty feed.

        Args:
            response: Response text returned by the API helper.

        Raises:
            WebPageIOCScraperPluginException: If the response is empty, not
                valid JSON or not a JSON array.

        Returns:
            List: IOC records.
        """
        resolution = (
            "Ensure that the configured file contains a JSON array of IOC "
            'records, for example [{"value": "1.2.3.4", "type": "ipv4", '
            '"comment": "..."}], or select "Pattern Extraction" as the '
            "Gitea Parsing Method."
        )

        def _raise(err_msg: str):
            self.logger.error(
                f"{self.log_prefix}: {err_msg}", resolution=resolution
            )
            raise WebPageIOCScraperPluginException(err_msg)

        if isinstance(response, (bytes, bytearray)):
            response = response.decode("utf-8", errors="ignore")

        if isinstance(response, str):
            raw = response.strip().lstrip("\ufeff").strip()
            if not raw:
                _raise(
                    "The response is empty. Expected a JSON array of IOC "
                    "records."
                )
            try:
                payload = json.loads(raw)
            except (ValueError, TypeError) as err:
                _raise(
                    "The response is not valid JSON. Expected a JSON array "
                    f"of IOC records. Error: {err}"
                )
        elif isinstance(response, dict) and not response:
            # The API helper returns {} for HTTP 204 (No Content).
            _raise(
                "The response is empty. Expected a JSON array of IOC records."
            )
        else:
            payload = response

        if not isinstance(payload, list):
            json_type_names = {
                dict: "object",
                str: "string",
                int: "number",
                float: "number",
                bool: "boolean",
                type(None): "null",
            }
            _raise(
                "Expected a JSON array of IOC records but received a JSON "
                f"{json_type_names.get(type(payload), 'value')}."
            )
        return payload

    def _detect_ip_type(self, value: str) -> Union[str, None]:
        """Classify a value as IPv4, IPv6, IPv4 CIDR or IPv6 CIDR.

        Args:
            value (str): Value to classify.

        Returns:
            Union[str, None]: IOC type key, or None if the value is not an IP
                address or a usable CIDR range (see _parse_cidr).
        """
        try:
            address = ip_address(value)
            return "ipv4" if isinstance(address, IPv4Address) else "ipv6"
        except ValueError:
            pass
        if "/" in value:
            network = self._parse_cidr(value)
            if network is not None:
                return (
                    "ipv4_cidr"
                    if isinstance(network, IPv4Network)
                    else "ipv6_cidr"
                )
        return None

    def _detect_ioc_type(self, value: str) -> Union[str, None]:
        """Detect the IOC type of a record value without a declared type.

        Order: IPv4/IPv6/CIDR, SHA256, MD5, URL, Domain.

        Args:
            value (str): Record value.

        Returns:
            Union[str, None]: IOC type key, or None if undetectable.
        """
        ip_type = self._detect_ip_type(value)
        if ip_type:
            return ip_type
        if "/" in value:
            try:
                ip_network(value, strict=False)
                # An IP range rejected by _parse_cidr (a catch-all /0 or
                # netmask notation) is an invalid value, not a URL.
                return None
            except ValueError:
                pass
        if re.fullmatch(SHA256_FULL_REGEX, value):
            return "sha256"
        if re.fullmatch(MD5_FULL_REGEX, value):
            return "md5"
        if len(value) <= 3 or re.search(r"\s", value):
            return None
        if "://" in value or "/" in value:
            return "url"
        if re.fullmatch(DOMAIN_REGEX, value):
            return "domain"
        return None

    def _classify_ioc_record_value(
        self, value: str, declared_type: Union[str, None]
    ) -> Union[str, None]:
        """Resolve the final IOC type of a record value.

        IP family types are classified from the value, so that a CIDR
        declared as "ipv4" becomes IPv4 CIDR. Other declared types are kept
        when the value is valid for them. CE core drops values that do not
        match their indicator type, so invalid values are rejected here.

        Args:
            value (str): Record value.
            declared_type (Union[str, None]): Normalized declared type, or
                None when the record does not declare a type.

        Returns:
            Union[str, None]: IOC type key, or None if the value is invalid.
        """
        if declared_type is None:
            return self._detect_ioc_type(value)
        if declared_type in IOC_RECORD_IP_FAMILY_TYPES:
            return self._detect_ip_type(value)
        if declared_type == "sha256":
            return "sha256" if re.fullmatch(SHA256_FULL_REGEX, value) else None
        if declared_type == "md5":
            return "md5" if re.fullmatch(MD5_FULL_REGEX, value) else None
        if declared_type in ["domain", "url"]:
            if len(value) > 3 and not re.search(r"\s", value):
                return declared_type
            return None
        return None

    @staticmethod
    def _normalize_ioc_record_type(raw_type) -> Union[str, None]:
        """Normalize a declared record type.

        Args:
            raw_type: Raw "type" value of the record.

        Returns:
            Union[str, None]: Normalized type, or None if not declared.
        """
        if raw_type is None:
            return None
        normalized = re.sub(r"[\s\-]+", "_", str(raw_type).strip().lower())
        return normalized or None

    @staticmethod
    def _get_ioc_record_value(raw_value) -> Union[str, None]:
        """Return the trimmed record value, or None if missing or invalid.

        Args:
            raw_value: Raw "value" of the record.

        Returns:
            Union[str, None]: Trimmed value or None.
        """
        if isinstance(raw_value, bool) or not isinstance(
            raw_value, (str, int, float)
        ):
            return None
        value = str(raw_value).strip()
        return value or None

    @staticmethod
    def _get_ioc_record_comment(raw_comment) -> str:
        """Return the record comment as text.

        Args:
            raw_comment: Raw "comment" of the record.

        Returns:
            str: Comment text.
        """
        if raw_comment is None:
            return ""
        if isinstance(raw_comment, str):
            return raw_comment
        if isinstance(raw_comment, (dict, list)):
            return json.dumps(raw_comment)
        return str(raw_comment)

    @staticmethod
    def _get_ioc_record_severity(raw_severity) -> Union[SeverityType, None]:
        """Map the record severity to a CE severity (case-insensitive).

        Args:
            raw_severity: Raw "severity" of the record.

        Returns:
            Union[SeverityType, None]: Mapped severity, or None if the value
                is not a CE severity.
        """
        if isinstance(raw_severity, str):
            severity = raw_severity.strip().lower()
            if severity in IOC_RECORD_SEVERITIES:
                return SeverityType(severity)
        return None

    @staticmethod
    def _get_ioc_record_reputation(raw_reputation) -> Union[int, None]:
        """Return the record reputation as an integer from 1 to 10.

        Accepts integers, whole-number floats (8.0) and digit strings ("8").

        Args:
            raw_reputation: Raw "reputation" of the record.

        Returns:
            Union[int, None]: Reputation, or None if invalid.
        """
        if isinstance(raw_reputation, bool):
            return None
        reputation = None
        if isinstance(raw_reputation, int):
            reputation = raw_reputation
        elif isinstance(raw_reputation, float) and raw_reputation.is_integer():
            reputation = int(raw_reputation)
        elif isinstance(raw_reputation, str) and re.fullmatch(
            r"\d+", raw_reputation.strip()
        ):
            reputation = int(raw_reputation.strip())
        if (
            reputation is not None
            and IOC_RECORD_REPUTATION_MIN
            <= reputation
            <= IOC_RECORD_REPUTATION_MAX
        ):
            return reputation
        return None

    @staticmethod
    def _get_ioc_record_datetime(raw_datetime) -> Union[datetime, None]:
        """Parse a record timestamp to a UTC datetime without timezone.

        Accepts ISO 8601 strings (2026-11-20T08:30:00Z, 2026-11-20) and Unix
        epoch seconds or milliseconds, as numbers or digit strings. Values
        without a timezone are treated as UTC. CE core compares timestamps
        after dropping their timezone, so other offsets are converted to UTC
        first.

        Args:
            raw_datetime: Raw firstSeen, lastSeen or expiresAt of the record.

        Returns:
            Union[datetime, None]: Parsed timestamp, or None if invalid.
        """
        if isinstance(raw_datetime, bool) or not isinstance(
            raw_datetime, (str, int, float)
        ):
            return None
        if isinstance(raw_datetime, str):
            raw_datetime = raw_datetime.strip()
        try:
            parsed = DATETIME_ADAPTER.validate_python(raw_datetime)
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValidationError, ValueError, OverflowError):
            return None
        return parsed

    @staticmethod
    def _get_ioc_record_reference_url(raw_url) -> Union[str, None]:
        """Return the record extendedInformation if it is an http(s) URL.

        CE core rejects any other value for this field.

        Args:
            raw_url: Raw "extendedInformation" of the record.

        Returns:
            Union[str, None]: Trimmed URL, or None if invalid.
        """
        if not isinstance(raw_url, str):
            return None
        url = raw_url.strip()
        try:
            parsed = urlparse(url)
        except ValueError:
            return None
        if parsed.scheme in ["http", "https"] and parsed.netloc.strip():
            return url
        return None

    def _has_ioc_record_tags(self, record: Dict) -> bool:
        """Return whether an IOC record has a non-empty "tags" field.

        Args:
            record (Dict): IOC record.

        Returns:
            bool: True if the record has tags.
        """
        return any(
            key in record and not self._is_empty_ioc_record_field(record[key])
            for key in IOC_RECORD_OPTIONAL_FIELDS["tags"]
        )

    @staticmethod
    def _get_ioc_record_tags(raw_tags) -> Tuple[List[str], bool]:
        """Return the valid tag names of a record.

        Accepts a list of strings or a single string. Names are trimmed and
        de-duplicated. Empty, non-string and over-long names are dropped.

        Args:
            raw_tags: Raw "tags" of the record.

        Returns:
            Tuple[List[str], bool]: Valid tag names, and whether any entry
                was dropped as invalid.
        """
        entries = [raw_tags] if isinstance(raw_tags, str) else raw_tags
        if not isinstance(entries, list):
            return [], True
        tags, has_invalid = [], False
        for entry in entries:
            name = entry.strip() if isinstance(entry, str) else ""
            if not name or len(name) > IOC_RECORD_TAG_MAX_LENGTH:
                has_invalid = True
                continue
            if name not in tags:
                tags.append(name)
        return tags, has_invalid

    @staticmethod
    def _is_empty_ioc_record_field(raw_value) -> bool:
        """Return True for null, blank string, empty list or empty object."""
        if raw_value is None:
            return True
        if isinstance(raw_value, str):
            return not raw_value.strip()
        if isinstance(raw_value, (list, dict)):
            return not raw_value
        return False

    def _get_ioc_record_fields(
        self, record: Dict, include_tags: bool
    ) -> Tuple[Dict, List[Tuple[str, str]]]:
        """Read the optional fields of an IOC record.

        Missing or empty fields are left out so the CE default applies.
        Invalid values are left out as well and returned for logging.

        Args:
            record (Dict): IOC record.
            include_tags (bool): Whether to read the "tags" field. Tags are
                not read during retraction, where only values are compared.

        Returns:
            Tuple[Dict, List[Tuple[str, str]]]: Indicator keyword arguments,
                and (record key, raw value) pairs of the ignored values.
        """
        parsers = {
            "severity": self._get_ioc_record_severity,
            "comments": self._get_ioc_record_comment,
            "reputation": self._get_ioc_record_reputation,
            "extendedInformation": self._get_ioc_record_reference_url,
        }
        for field in IOC_RECORD_DATETIME_FIELDS:
            parsers[field] = self._get_ioc_record_datetime

        fields, invalid_fields = {}, []
        for field, keys in IOC_RECORD_OPTIONAL_FIELDS.items():
            if field == "tags" and not include_tags:
                continue
            key = next((key for key in keys if key in record), None)
            if key is None or self._is_empty_ioc_record_field(record[key]):
                continue
            raw_value = record[key]
            if field == "tags":
                tags, has_invalid = self._get_ioc_record_tags(raw_value)
                if has_invalid:
                    invalid_fields.append((keys[0], raw_value))
                if tags:
                    fields[field] = tags
                continue
            parsed = parsers[field](raw_value)
            if parsed is None:
                invalid_fields.append((keys[0], raw_value))
            else:
                fields[field] = parsed
        return fields, invalid_fields

    def _get_available_tags(
        self,
        tag_names: List[str],
        tag_cache: Dict[str, bool],
        created_tags: List[str],
    ) -> List[str]:
        """Return the tags that exist in CE, creating the missing ones.

        CE rejects an indicator whose tags do not exist, so tags are created
        before the indicator is built. Each name is checked once per pull. A
        tag that cannot be created is left off the IOC and the IOC is still
        stored.

        Args:
            tag_names (List[str]): Tag names of one record.
            tag_cache (Dict[str, bool]): Availability of names already
                checked in this pull.
            created_tags (List[str]): Names created in this pull (updated).

        Returns:
            List[str]: Tag names that can be applied.
        """
        tag_utils = TagUtils()
        available_tags = []
        for name in tag_names:
            if name not in tag_cache:
                try:
                    if not tag_utils.exists(name):
                        tag_utils.create_tag(
                            TagIn(name=name, color=IOC_RECORD_TAG_COLOR)
                        )
                        created_tags.append(name)
                    tag_cache[name] = True
                except Exception as exp:
                    # Another configuration may have created it meanwhile.
                    try:
                        tag_cache[name] = bool(tag_utils.exists(name))
                    except Exception:
                        tag_cache[name] = False
                    if not tag_cache[name]:
                        self.logger.error(
                            message=(
                                f"{self.log_prefix}: Unable to create tag "
                                f"'{self._truncate_for_log(name)}'. IOC(s) "
                                "will be stored without this tag. "
                                f"Error: {exp}"
                            ),
                            details=str(traceback.format_exc()),
                            resolution=(
                                "Ensure that the CE database is available, "
                                "or create the tag in Threat Exchange > "
                                "Manage Tags so that the next pull can apply "
                                "it."
                            ),
                        )
            if tag_cache[name]:
                available_tags.append(name)
        return available_tags

    @staticmethod
    def _truncate_for_log(value) -> str:
        """Return a string representation truncated for logging."""
        text = str(value)
        if len(text) > IOC_RECORD_LOG_TRUNCATE_LENGTH:
            return f"{text[:IOC_RECORD_LOG_TRUNCATE_LENGTH]}..."
        return text

    def _extract_ioc_records(
        self, response, indicator_types: Dict
    ) -> Tuple[List[Indicator], int, Dict]:
        """Extract IOCs from a JSON array of IOC records.

        Record structure: {"value": ..., "type": ..., "severity": ...,
        "comment": ..., "reputation": ..., "tags": [...], "firstSeen": ...,
        "lastSeen": ..., "expiresAt": ..., "extendedInformation": ...}. Only
        "value" is required. See BCE-2575 design for the full rules.

        Args:
            response: Response text returned by the API helper.
            indicator_types (Dict): Selected IOC types mapped to CE
                indicator types.

        Returns:
            Tuple[List[Indicator], int, Dict]: Indicators, skipped record
                count and per type indicator count.
        """
        records = self._load_ioc_records(response)

        indicators = []
        seen_values = set()
        indicator_type_count = {ioc_type: 0 for ioc_type in THREAT_TYPES}
        skip_counts = {reason: 0 for reason in IOC_RECORD_SKIP_REASONS}
        skip_samples = {reason: [] for reason in IOC_RECORD_SKIP_REASONS}
        reclassified_count = 0
        # Tags are not created during retraction: only values are compared
        # there, and a new tag would make the record fail and the IOC be
        # retracted by mistake. "Enable Tagging" set to "No" ignores the
        # "tags" field.
        is_retraction = RETRACTION in self.log_prefix
        tagging_enabled = (
            self._get_source_settings(self.configuration)["enable_tagging"]
            == ENABLE_TAGGING_YES
        )
        include_tags = tagging_enabled and not is_retraction
        ignored_tags_count = 0
        tag_cache, created_tags = {}, []
        invalid_field_counts, invalid_field_samples = {}, {}

        def _skip(reason: str, sample: str):
            skip_counts[reason] += 1
            if len(skip_samples[reason]) < IOC_RECORD_SAMPLE_SIZE:
                skip_samples[reason].append(self._truncate_for_log(sample))

        def _count_invalid_fields(value: str, invalid_fields: List):
            for key, raw_value in invalid_fields:
                invalid_field_counts.setdefault(key, 0)
                invalid_field_counts[key] += 1
                samples = invalid_field_samples.setdefault(key, [])
                if len(samples) < IOC_RECORD_SAMPLE_SIZE:
                    samples.append(
                        self._truncate_for_log(
                            f"{json.dumps(raw_value, default=str)} ({value})"
                        )
                    )

        for index, record in enumerate(records):
            try:
                if not isinstance(record, dict):
                    _skip("malformed", f"#{index}: {record}")
                    continue

                value = self._get_ioc_record_value(
                    record.get(IOC_RECORD_VALUE_KEY)
                )
                if value is None:
                    _skip(
                        "invalid_value",
                        f"#{index}: {record.get(IOC_RECORD_VALUE_KEY)}",
                    )
                    continue

                declared_type = self._normalize_ioc_record_type(
                    record.get(IOC_RECORD_TYPE_KEY)
                )
                if (
                    declared_type is not None
                    and declared_type not in IOC_RECORD_SUPPORTED_TYPES
                ):
                    _skip("unsupported_type", f"{value} ({declared_type})")
                    continue

                ioc_type = self._classify_ioc_record_value(
                    value, declared_type
                )
                if ioc_type is None:
                    _skip(
                        "invalid_value",
                        f"{value} ({declared_type or 'type not declared'})",
                    )
                    continue
                if declared_type not in [None, "cidr", ioc_type]:
                    reclassified_count += 1

                if ioc_type not in indicator_types:
                    _skip("not_selected", f"{value} ({ioc_type})")
                    continue

                if value in seen_values:
                    _skip("duplicate", value)
                    continue

                fields, invalid_fields = self._get_ioc_record_fields(
                    record, include_tags
                )
                if not tagging_enabled and not is_retraction:
                    ignored_tags_count += self._has_ioc_record_tags(record)
                if fields.get("tags"):
                    fields["tags"] = self._get_available_tags(
                        fields["tags"], tag_cache, created_tags
                    )
                indicators.append(
                    Indicator(
                        value=value,
                        type=indicator_types[ioc_type],
                        **fields,
                    )
                )
                seen_values.add(value)
                indicator_type_count[ioc_type] += 1
                _count_invalid_fields(value, invalid_fields)
            except Exception as exp:
                _skip("error", f"#{index}")
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Error occurred while processing "
                        f"IOC record at index {index}. Record: "
                        f"{self._truncate_for_log(record)}. Error: {exp}"
                    ),
                    details=str(traceback.format_exc()),
                    resolution=(
                        "Ensure that the IOC record shown in this log follows "
                        "the IOC Records JSON format. The other records in "
                        "the file are still processed."
                    ),
                )

        skipped_count = sum(skip_counts.values())
        summary = (
            f"{self.log_prefix}: Processed {len(records)} IOC record(s), "
            f"{len(indicators)} IOC(s) extracted"
        )
        if skipped_count:
            breakdown = ", ".join(
                f"{count} {IOC_RECORD_SKIP_REASONS[reason]}"
                for reason, count in skip_counts.items()
                if count
            )
            summary += f", {skipped_count} skipped ({breakdown})"
        self.logger.info(f"{summary}.")

        if invalid_field_counts:
            breakdown = ", ".join(
                f"{key} ({count})"
                for key, count in invalid_field_counts.items()
            )
            self.logger.info(
                f"{self.log_prefix}: Ignored "
                f"{sum(invalid_field_counts.values())} invalid optional field "
                f"value(s) in the extracted IOC record(s): {breakdown}. These "
                "IOC(s) were stored with the CE default value for the "
                "ignored field(s)."
            )
            for key, samples in invalid_field_samples.items():
                self.logger.debug(
                    f"{self.log_prefix}: Sample of ignored '{key}' value(s): "
                    f"{', '.join(samples)}."
                )
        if ignored_tags_count:
            self.logger.info(
                f"{self.log_prefix}: Ignored the 'tags' field of "
                f"{ignored_tags_count} IOC record(s) because 'Enable "
                "Tagging' is set to 'No'."
            )
        if created_tags:
            self.logger.info(
                f"{self.log_prefix}: Created {len(created_tags)} new tag(s) "
                "from the 'tags' field of the IOC record(s)."
            )
            created_sample = ", ".join(
                self._truncate_for_log(name)
                for name in created_tags[:IOC_RECORD_SAMPLE_SIZE]
            )
            self.logger.debug(
                f"{self.log_prefix}: Sample of created tag(s): "
                f"{created_sample}."
            )

        if reclassified_count:
            self.logger.debug(
                f"{self.log_prefix}: {reclassified_count} IOC record(s) were "
                "stored with the type matching their value instead of the "
                "declared type (for example a CIDR range declared as ipv4)."
            )
        for reason, samples in skip_samples.items():
            if samples:
                self.logger.debug(
                    f"{self.log_prefix}: Sample of IOC record(s) skipped due "
                    f"to {IOC_RECORD_SKIP_REASONS[reason]}: "
                    f"{', '.join(samples)}."
                )
        return indicators, skipped_count, indicator_type_count

    def _yield_indicator_batches(
        self, indicators: List[Indicator], batch_size: int = None
    ) -> Iterator[List[Indicator]]:
        """Yield indicators in fixed-size batches."""

        if batch_size is None:
            batch_size = DEFAULT_BATCH_SIZE

        total = len(indicators)
        for start_index in range(0, total, batch_size):
            yield indicators[start_index : start_index + batch_size]

    def _yield_value_batches(
        self, values: List[str], batch_size: int = None
    ) -> Iterator[List[str]]:
        """Yield list values (e.g., retractions) in fixed-size batches."""

        if batch_size is None:
            batch_size = DEFAULT_BATCH_SIZE

        total = len(values)
        for start_index in range(0, total, batch_size):
            batch = values[start_index : start_index + batch_size]
            yield batch
