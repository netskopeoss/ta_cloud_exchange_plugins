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

CTE Palo Alto Networks Cortex XDR plugin's main file which contains
the implementation of all the plugin's methods.
"""

import traceback
from datetime import datetime, timedelta
from typing import Callable, Dict, Iterator, List, Optional, Set, Tuple
from urllib.parse import urlparse

from netskope.integrations.cte.models import Indicator, IndicatorType
from netskope.integrations.cte.models.business_rule import (
    Action,
    ActionWithoutParams,
)
from netskope.integrations.cte.models.tags import TagIn
from netskope.integrations.cte.plugin_base import (
    PluginBase,
    PushResult,
    ValidationResult,
)
from netskope.integrations.cte.utils import TagUtils
from pydantic import ValidationError

from .utils.case_parser import (
    SKIP_EMPTY,
    SKIP_INVALID,
    SKIP_UNSUPPORTED,
    as_list,
    build_case_filters,
    build_case_tag_names,
    build_comment,
    build_file_tag_names,
    build_push_row,
    case_matches_status,
    chunk_list,
    get_valid_url,
    is_malicious_file,
    iter_artifact_rows,
    now_epoch_ms,
    epoch_ms,
    format_epoch_ms,
    read_artifact_values,
    unique_values,
)
from .utils.constants import (
    ACTION_CONFIGURATION,
    CASE_GONE_STATUS_CODE,
    AUTH_METHODS,
    CASE_ARTIFACTS_ENDPOINT,
    CASE_DOMAINS,
    CASE_SEARCH_ENDPOINT,
    CASE_STATUSES,
    CASE_TIME_FIELD,
    CHECKPOINT_KEY,
    CONFIGURATION,
    CREATE_IOCS_ACTION,
    CREATE_IOCS_LABEL,
    DELETE_BATCH_SIZE,
    FALLBACK_TAGS,
    INVALID_BASE_URL_MSG,
    INVALID_CHOICE_MSG,
    INVALID_RANGE_MSG,
    INVALID_VALUE_MSG,
    IOC_DELETE_ENDPOINT,
    IOC_INSERT_ENDPOINT,
    LEGACY_CHECKPOINT_KEY,
    MAX_DAYS,
    MAX_FAILED_CASE_IDS_LOGGED,
    MAX_TAG_LENGTH,
    MIN_DAYS,
    MODULE_NAME,
    MS_PER_DAY,
    PLATFORM_NAME,
    PULL_COUNT_LABELS,
    PLUGIN_NAME,
    PLUGIN_VERSION,
    PULL_PAGE_SIZE,
    PUSH_BATCH_SIZE,
    REMOVED_THREAT_DATA_TYPES,
    REQUIRED_FIELD_MSG,
    RETRACTION,
    SEVERITIES,
    SEVERITY_FILTER_VALUES,
    SORT_ORDER_ASC,
    SUB_CHECKPOINT_FIELD,
    TAG_COLOR,
    THREAT_DATA_TYPES,
    VALIDATION_ERROR_PREFIX,
    YES_NO_CHOICES,
)
from .utils.helper import (
    get_model_fields,
    PaloAltoNetworksCortexXDRPluginException,
    PaloAltoNetworksCortexXDRPluginHelper,
)

# Pulled value kinds to CE indicator types. A network row (IP or DOMAIN)
# is read for both network_remote_ip and network_domain. IPs and CIDRs
# from either field give ipv4, ipv4_cidr, ipv6 or ipv6_cidr; domains of
# the domain field give domain. Any other value is pulled as url.
# None means the running CE has no such type (the CIDR types came in CE
# 7.0.0): the value is then pulled as URL with the FALLBACK_TAGS tag.
KIND_TO_INDICATOR_TYPE = {
    "sha256": IndicatorType.SHA256,
    "ipv4": getattr(IndicatorType, "IPV4", IndicatorType.URL),
    "ipv4_cidr": getattr(IndicatorType, "IPV4_CIDR", None),
    "ipv6": getattr(IndicatorType, "IPV6", IndicatorType.URL),
    "ipv6_cidr": getattr(IndicatorType, "IPV6_CIDR", None),
    "domain": getattr(IndicatorType, "DOMAIN", IndicatorType.URL),
    "url": IndicatorType.URL,
}
FALLBACK_INDICATOR_TYPE = IndicatorType.URL
# Indicator types this version can pull. Used to scope pull retraction.
PULLABLE_INDICATOR_TYPES = tuple(
    dict.fromkeys(
        indicator_type or FALLBACK_INDICATOR_TYPE
        for indicator_type in KIND_TO_INDICATOR_TYPE.values()
    )
)


def _build_push_type_map() -> dict:
    """Map CE indicator types to Cortex IOC type names (push).

    Types that the running CE does not define are left out, so an
    older CE never maps them onto the URL type by mistake.

    Returns:
        dict: CE indicator type to Cortex IOC type name.
    """
    push_map = {
        IndicatorType.SHA256: "HASH",
        IndicatorType.MD5: "HASH",
        IndicatorType.URL: "URL",
    }
    for type_name, cortex_type in (
        ("IPV4", "IP"),
        ("DOMAIN", "DOMAIN_NAME"),
        ("FQDN", "DOMAIN_NAME"),
        ("HOSTNAME", "DOMAIN_NAME"),
    ):
        indicator_type = getattr(IndicatorType, type_name, None)
        if indicator_type is not None:
            push_map[indicator_type] = cortex_type
    return push_map


# CE indicator type to Cortex IOC type (push). Type names are case
# sensitive: Cortex drops an unknown name without any error.
INDICATOR_TO_CORTEX_TYPE = _build_push_type_map()


class PaloAltoNetworksCortexXDRPlugin(PluginBase):
    """Palo Alto Networks Cortex XDR CTE plugin."""

    def __init__(self, name, *args, **kwargs):
        """Initialize the plugin.

        Args:
            name (str): Plugin configuration name.
        """
        super().__init__(name, *args, **kwargs)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{MODULE_NAME} {self.plugin_name}"
        self.config_name = name
        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"
        self.cortex_helper = PaloAltoNetworksCortexXDRPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
        )
        self._tag_utils = None
        self._known_tags = set()
        self._skipped_tags = set()

    def _get_plugin_info(self) -> Tuple[str, str]:
        """Get the plugin name and version from the manifest.

        Returns:
            Tuple[str, str]: Plugin name and version.
        """
        try:
            manifest_json = PaloAltoNetworksCortexXDRPlugin.metadata
            plugin_name = manifest_json.get("name", PLUGIN_NAME)
            plugin_version = manifest_json.get("version", PLUGIN_VERSION)
            return plugin_name, plugin_version
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{MODULE_NAME} {PLUGIN_NAME}: Unexpected error occurred"
                    f" while reading plugin details. Error: {exp}"
                ),
                details=str(traceback.format_exc()),
            )
        return PLUGIN_NAME, PLUGIN_VERSION

    def _get_storage(self) -> Dict:
        """Get the plugin storage.

        Returns:
            Dict: Storage dictionary.
        """
        return self.storage if self.storage is not None else {}

    def _set_retraction_prefix(self):
        """Add the [Retraction] marker to the log prefix."""
        if RETRACTION not in self.log_prefix:
            self.log_prefix = f"{self.log_prefix} [{RETRACTION}]"
        self.cortex_helper.log_prefix = self.log_prefix

    @staticmethod
    def _is_yes(value) -> bool:
        """Check a Yes/No choice value, ignoring case.

        Args:
            value: Choice value.

        Returns:
            bool: True for "yes".
        """
        return str(value or "").strip().lower() == "yes"

    @staticmethod
    def _to_int(value) -> Optional[int]:
        """Convert a value to int, or None when it is not a number.

        Args:
            value: Value.

        Returns:
            Optional[int]: Integer value or None.
        """
        if isinstance(value, bool):
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def _get_pull_settings(self, configuration: Dict) -> Dict:
        """Read the pull filters from the configuration.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Dict: Pull settings.
        """
        # Empty multichoice values mean all values (Case Domain: Security).
        severities = [
            SEVERITY_FILTER_VALUES.get(item, item)
            for item in (configuration.get("severity") or SEVERITIES)
        ]
        threat_types = [
            item
            for item in (
                configuration.get("threat_data_type") or THREAT_DATA_TYPES
            )
            if item in THREAT_DATA_TYPES
        ]
        return {
            "threat_types": threat_types,
            "case_domains": list(configuration.get("case_domain") or [])
            or ["Security"],
            "case_statuses": list(configuration.get("case_status") or []),
            "severities": severities,
            "only_malicious": self._is_yes(
                configuration.get("only_malicious", "No")
            ),
            "tagging": self._is_yes(configuration.get("enable_tagging")),
        }

    # ------------------------------------------------------------------
    # Pull
    # ------------------------------------------------------------------

    def pull(self) -> List[Indicator]:
        """Pull indicators from Cortex XDR case artifacts.

        Returns:
            List[Indicator]: Indicators, or a generator of
                (indicators, sub_checkpoint) when CE supports
                sub-checkpoints.
        """
        if not self._is_yes(self.configuration.get("is_pull_required")):
            self.logger.info(
                f"{self.log_prefix}: Polling is disabled in the "
                f"configuration. Skipping pull from {PLATFORM_NAME}."
            )
            return []
        if hasattr(self, "sub_checkpoint"):

            def wrapper(self):
                yield from self._pull()

            return wrapper(self)
        indicators = []
        try:
            for batch in self._pull():
                indicators.extend(batch)
        except PaloAltoNetworksCortexXDRPluginException:
            self.logger.info(
                f"{self.log_prefix}: Pull stopped early. Keeping "
                f"{len(indicators)} indicator(s) pulled so far. The next "
                "cycle starts from the last saved checkpoint."
            )
        self.logger.info(
            f"{self.log_prefix}: Total {len(indicators)} indicator(s) "
            f"fetched from {PLATFORM_NAME}."
        )
        return indicators

    def _get_pull_start(self, storage: Dict) -> Tuple[int, str]:
        """Get the pull window start in epoch ms.

        Order: sub-checkpoint, saved checkpoint, last run time, then
        the initial range. A storage that only has the v1.0.0 key starts
        a fresh initial range.

        Args:
            storage (Dict): Plugin storage.

        Returns:
            Tuple[int, str]: Start time and a short reason for the log.
        """
        sub_checkpoint = getattr(self, "sub_checkpoint", None)
        if isinstance(sub_checkpoint, dict):
            value = self._to_int(sub_checkpoint.get(SUB_CHECKPOINT_FIELD))
            if value is not None:
                return value, "sub-checkpoint"
        saved = storage.get(CHECKPOINT_KEY)
        if isinstance(saved, dict):
            value = self._to_int(saved.get(SUB_CHECKPOINT_FIELD))
            if value is not None:
                return value, "saved checkpoint"
        elif (
            not saved
            and self.last_run_at
            and LEGACY_CHECKPOINT_KEY not in storage
        ):
            return epoch_ms(self.last_run_at), "last run time"
        days = self._to_int(self.configuration.get("days")) or 7
        start = datetime.now() - timedelta(days=days)
        return epoch_ms(start), f"initial range of {days} day(s)"

    def _pull(
        self, is_retraction: bool = False, retraction_start_ms: int = None
    ) -> Iterator:
        """Pull indicators page by page.

        Args:
            is_retraction (bool): True to only collect values for the
                retraction check. No storage or tag changes are made.
            retraction_start_ms (int): Retraction window start.

        Yields:
            Pull: (indicators, sub_checkpoint) or indicators.
            Retraction: set of indicator values per page.
        """
        if is_retraction:
            self._set_retraction_prefix()
        settings = self._get_pull_settings(self.configuration)
        storage = self._get_storage()
        end_ms = now_epoch_ms()
        if is_retraction:
            start_ms, reason = retraction_start_ms, "retraction interval"
        else:
            start_ms, reason = self._get_pull_start(storage)
        self._log_pull_start(settings, start_ms, end_ms, reason)
        stats = self._new_pull_stats()
        if not is_retraction and not isinstance(
            storage.get(CHECKPOINT_KEY), dict
        ):
            # Stamp the start now, so a run that stops early does not
            # make the next run start from last_run_at.
            self._save_checkpoint(storage, start_ms)
        saved_time = None
        for page, cases in self._iter_case_pages(
            settings, start_ms, end_ms, is_retraction
        ):
            if is_retraction:
                yield self._collect_page_values(cases, settings, stats)
                continue
            batch, last_time = self._build_page_indicators(
                cases, settings, stats
            )
            self._log_page_stats(page, batch, stats)
            if batch and hasattr(self, "sub_checkpoint"):
                yield batch, {SUB_CHECKPOINT_FIELD: last_time}
            elif batch:
                yield batch
            # Code after a yield runs only when CE asks for the next
            # batch, so the checkpoint never moves past unsaved data.
            if last_time is not None:
                saved_time = last_time
                self._save_checkpoint(storage, last_time)
        if is_retraction:
            return
        if saved_time is None:
            # No case in the window. Keep the same start.
            self._save_checkpoint(storage, start_ms)
        self._log_pull_summary(stats)

    def _save_checkpoint(self, storage: Dict, value: int):
        """Save the pull checkpoint and drop the v1.0.0 key.

        Args:
            storage (Dict): Plugin storage.
            value (int): modification_time of the last processed case.
        """
        storage[CHECKPOINT_KEY] = {SUB_CHECKPOINT_FIELD: value}
        storage.pop(LEGACY_CHECKPOINT_KEY, None)

    def _log_pull_start(
        self, settings: Dict, start_ms: int, end_ms: int, reason: str
    ):
        """Log the pull window and filters.

        Args:
            settings (Dict): Pull settings.
            start_ms (int): Window start.
            end_ms (int): Window end.
            reason (str): Where the start time came from.
        """
        statuses = settings["case_statuses"] or "all"
        self.logger.info(
            f"{self.log_prefix}: Pulling cases from {PLATFORM_NAME} updated "
            f"from {format_epoch_ms(start_ms)} to {format_epoch_ms(end_ms)} "
            f"(start taken from the {reason}). Case domain: "
            f"{settings['case_domains']}, severity: "
            f"{settings['severities']}, case status: {statuses}."
        )
        self.logger.debug(
            f"{self.log_prefix}: Pull window in epoch ms: {start_ms} to "
            f"{end_ms}."
        )

    @staticmethod
    def _new_pull_stats() -> Dict:
        """Create empty pull statistics.

        Returns:
            Dict: Statistics dictionary.
        """
        return {
            "counts": {key: 0 for key in PULL_COUNT_LABELS},
            "page_counts": {key: 0 for key in PULL_COUNT_LABELS},
            "total": 0,
            "cases_checked": 0,
            "cases_status_skipped": 0,
            "cases_failed": 0,
            "failed_case_ids": [],
            "failed": 0,
            "skipped": {
                SKIP_INVALID: 0,
                SKIP_EMPTY: 0,
                SKIP_UNSUPPORTED: 0,
                "type_not_selected": 0,
                "not_malicious": 0,
                "duplicate": 0,
            },
        }

    def _iter_case_pages(
        self,
        settings: Dict,
        start_ms: int,
        end_ms: int,
        is_retraction: bool,
    ) -> Iterator[Tuple[int, List[Dict]]]:
        """Page through case/search, oldest change first.

        Pages are read by time, not by offset: each next page asks for
        cases changed at or after the last case seen, and drops the
        cases already returned at that exact time. Offset paging would
        skip a case when another case changes during the run and leaves
        the result set. Offsets are used only inside one time value that
        fills a whole page.

        Args:
            settings (Dict): Pull settings.
            start_ms (int): Window start in epoch ms.
            end_ms (int): Window end in epoch ms.
            is_retraction (bool): True for the retraction check.

        Raises:
            PaloAltoNetworksCortexXDRPluginException: When a page can not
                be fetched.

        Yields:
            Tuple[int, List[Dict]]: Page number and new cases.
        """
        cursor, offset, page = start_ms, 0, 1
        seen_at_cursor = set()
        while True:
            cases = self._search_cases(
                settings, cursor, end_ms, offset, page, is_retraction
            )
            new_cases = [
                case
                for case in cases
                if not (
                    self._to_int(case.get(CASE_TIME_FIELD)) == cursor
                    and case.get("case_id") in seen_at_cursor
                )
            ]
            if new_cases:
                yield page, new_cases
            if len(cases) < PULL_PAGE_SIZE:
                return
            last_time = self._to_int(cases[-1].get(CASE_TIME_FIELD))
            if last_time is None or last_time <= cursor:
                offset += PULL_PAGE_SIZE
            else:
                cursor, offset, seen_at_cursor = last_time, 0, set()
            seen_at_cursor.update(
                case.get("case_id")
                for case in cases
                if self._to_int(case.get(CASE_TIME_FIELD)) == cursor
            )
            page += 1

    def _search_cases(
        self,
        settings: Dict,
        start_ms: int,
        end_ms: int,
        offset: int,
        page: int,
        is_retraction: bool,
    ) -> List[Dict]:
        """Fetch one page of cases from case/search.

        Args:
            settings (Dict): Pull settings.
            start_ms (int): Page start time in epoch ms.
            end_ms (int): Window end in epoch ms.
            offset (int): search_from value.
            page (int): Page number, for logs.
            is_retraction (bool): True for the retraction check.

        Returns:
            List[Dict]: Cases.
        """
        body = {
            "request_data": {
                "filters": build_case_filters(
                    start_ms,
                    end_ms,
                    settings["case_domains"],
                    settings["severities"],
                    settings["case_statuses"],
                ),
                "search_from": offset,
                "search_to": offset + PULL_PAGE_SIZE,
                "sort": {"field": CASE_TIME_FIELD, "keyword": SORT_ORDER_ASC},
            }
        }
        reply = self._get_reply(
            self.cortex_helper.api_helper(
                logger_msg=(
                    f"fetching cases for page {page} from {PLATFORM_NAME}"
                ),
                url=self.cortex_helper.build_url(
                    CASE_SEARCH_ENDPOINT, self.configuration
                ),
                method="POST",
                configuration=self.configuration,
                json=body,
                verify=self.ssl_validation,
                proxies=self.proxy,
                is_retraction=is_retraction,
            ),
            f"fetching cases for page {page}",
        )
        cases = [
            case
            for case in as_list(reply.get("DATA"))
            if isinstance(case, dict)
        ]
        self.logger.info(
            f"{self.log_prefix}: Fetched {len(cases)} case(s) in page {page} "
            f"from {PLATFORM_NAME}."
        )
        self.logger.debug(
            f"{self.log_prefix}: Page {page} asked for cases changed from "
            f"{start_ms} (offset {offset}). Matching case(s): "
            f"{reply.get('FILTER_COUNT')}."
        )
        return cases

    def _get_reply(self, response, logger_msg: str) -> Dict:
        """Read the "reply" object of a case/search response.

        Args:
            response: Parsed response.
            logger_msg (str): Operation text.

        Raises:
            PaloAltoNetworksCortexXDRPluginException: When the response
                has no reply object.

        Returns:
            Dict: Reply object.
        """
        reply = response.get("reply") if isinstance(response, dict) else None
        if isinstance(reply, dict):
            return reply
        err_msg = f"Unexpected response received while {logger_msg}."
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=f"API response: {str(response)[:1000]}",
            resolution=f"Check that the Base URL points to {PLATFORM_NAME}.",
        )
        raise PaloAltoNetworksCortexXDRPluginException(err_msg)

    def _fetch_case_artifacts(self, case_id, is_retraction: bool = False):
        """Fetch the artifacts of one case.

        Args:
            case_id: Case ID.
            is_retraction (bool): True for the retraction check.

        Returns:
            list: case/artifacts response (a top-level list).
        """
        endpoint = CASE_ARTIFACTS_ENDPOINT.format(case_id=case_id)
        return self.cortex_helper.api_helper(
            logger_msg=(
                f"fetching artifacts of case '{case_id}' from {PLATFORM_NAME}"
            ),
            url=self.cortex_helper.build_url(endpoint, self.configuration),
            method="GET",
            configuration=self.configuration,
            verify=self.ssl_validation,
            proxies=self.proxy,
            is_retraction=is_retraction,
        )

    def _build_page_indicators(
        self, cases: List[Dict], settings: Dict, stats: Dict
    ) -> Tuple[List[Indicator], Optional[int]]:
        """Create the indicators for one page of cases.

        A case whose artifacts can not be fetched (after the retries for
        429 and 5xx) is skipped and the pull moves on. The error is
        logged by the API helper. The checkpoint is not held back for
        it: only a case/search failure stops the pull.

        Args:
            cases (List[Dict]): Cases in the page.
            settings (Dict): Pull settings.
            stats (Dict): Pull statistics, updated in place.

        Returns:
            Tuple: Indicators and the modification_time of the last case.
        """
        indicators, last_time = [], None
        for case in cases:
            case_time = self._to_int(case.get(CASE_TIME_FIELD))
            last_time = case_time if case_time is not None else last_time
            stats["cases_checked"] += 1
            if not case_matches_status(case, settings["case_statuses"]):
                stats["cases_status_skipped"] += 1
                continue
            case_id = case.get("case_id")
            try:
                artifacts = self._fetch_case_artifacts(case_id)
            except PaloAltoNetworksCortexXDRPluginException:
                stats["cases_failed"] += 1
                stats["failed_case_ids"].append(case_id)
                self.logger.info(
                    f"{self.log_prefix}: Skipping case '{case_id}' because "
                    "its artifacts could not be fetched. Moving on to the "
                    "next case."
                )
                continue
            indicators.extend(
                self._create_case_indicators(case, artifacts, settings, stats)
            )
        return indicators, last_time

    def _create_case_indicators(
        self, case: Dict, artifacts, settings: Dict, stats: Dict
    ) -> List[Indicator]:
        """Create indicators from the artifacts of one case.

        Tags come only from this case. A value is kept once per case;
        the same value in another case is sent again so CE adds that
        case's tags too.

        Args:
            case (Dict): Case record.
            artifacts: case/artifacts response.
            settings (Dict): Pull settings.
            stats (Dict): Pull statistics, updated in place.

        Returns:
            List[Indicator]: Indicators.
        """
        case_tags = (
            self._create_tags(build_case_tag_names(case))
            if settings["tagging"]
            else []
        )
        extended_info = get_valid_url(case.get("xdr_url"))
        indicators, seen = [], set()
        for artifact, is_file in iter_artifact_rows(artifacts):
            for choice, kind, value, skip_reason in read_artifact_values(
                artifact
            ):
                skip_reason = skip_reason or self._get_selection_skip_reason(
                    choice, kind, value, artifact, is_file, settings, seen
                )
                if skip_reason:
                    stats["skipped"][skip_reason] += 1
                    continue
                seen.add((kind, value))
                indicator = self._create_indicator(
                    case,
                    artifact if is_file else None,
                    kind,
                    value,
                    case_tags,
                    extended_info,
                    settings["tagging"],
                )
                if indicator is None:
                    stats["failed"] += 1
                    continue
                indicators.append(indicator)
                stats["counts"][kind] += 1
                stats["page_counts"][kind] += 1
                stats["total"] += 1
        return indicators

    @staticmethod
    def _get_selection_skip_reason(
        choice: str,
        kind: str,
        value: str,
        artifact: Dict,
        is_file: bool,
        settings: Dict,
        seen: Set,
    ) -> Optional[str]:
        """Apply the configured artifact filters.

        Only Malicious applies to file hashes only. Network artifacts
        have no maliciousness field, so they are always kept.

        Args:
            choice (str): Type of Threat data choice that controls the
                value (sha256; ip for an IP or CIDR; domain for a domain;
                url for any other network field value).
            kind (str): Value kind, for example ipv6_cidr or url.
            value (str): Indicator value.
            artifact (Dict): Artifact row.
            is_file (bool): True for a file artifact.
            settings (Dict): Pull settings.
            seen (Set): (kind, value) pairs already used in this case.

        Returns:
            Optional[str]: Skip reason, or None to keep the artifact.
        """
        if choice not in settings["threat_types"]:
            return "type_not_selected"
        if (
            is_file
            and settings["only_malicious"]
            and not is_malicious_file(artifact)
        ):
            return "not_malicious"
        if (kind, value) in seen:
            return "duplicate"
        return None

    def _create_indicator(
        self,
        case: Dict,
        file_artifact: Optional[Dict],
        kind: str,
        value: str,
        case_tags: List[str],
        extended_info: Optional[str],
        tagging: bool,
    ) -> Optional[Indicator]:
        """Create one indicator. Errors skip this indicator only.

        Severity, reputation, firstSeen and lastSeen are left to CE on
        purpose: Cortex gives them for the case, not the artifact.

        Args:
            case (Dict): Case record.
            file_artifact (Optional[Dict]): File artifact or None.
            kind (str): Value kind, a key of KIND_TO_INDICATOR_TYPE.
            value (str): Indicator value.
            case_tags (List[str]): Tags of the case.
            extended_info (Optional[str]): Case URL.
            tagging (bool): True when tagging is enabled.

        Returns:
            Optional[Indicator]: Indicator, or None when it failed.
        """
        tags = list(case_tags)
        if tagging and file_artifact:
            tags = unique_values(
                tags + self._create_tags(build_file_tag_names(file_artifact))
            )
        indicator_type = KIND_TO_INDICATOR_TYPE[kind]
        if indicator_type is None:
            # This CE has no CIDR type (before CE 7.0.0). The tag marks
            # what the URL indicator really is, so it is added even when
            # tagging is off.
            indicator_type = FALLBACK_INDICATOR_TYPE
            tags = unique_values(
                tags + self._create_tags([FALLBACK_TAGS[kind]])
            )
        kwargs = {
            "value": value,
            "type": indicator_type,
            "comments": build_comment(case),
            "tags": tags,
        }
        if extended_info:
            kwargs["extendedInformation"] = extended_info
        try:
            return Indicator(**kwargs)
        except ValidationError as error:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Skipping indicator '{value}' from "
                    f"case '{case.get('case_id')}' because it is not valid. "
                    f"Error: {error}"
                ),
                resolution=(
                    f"Check the artifact value in the case on {PLATFORM_NAME}."
                ),
            )
        except Exception as error:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while "
                    f"creating indicator '{value}'. Error: {error}"
                ),
                details=traceback.format_exc(),
            )
        return None

    def _create_tags(self, tag_names: List[str]) -> List[str]:
        """Create tags in CE and return the names that can be used.

        Names are stripped once and the same text is used for TagIn and
        the indicator. Names over 500 characters are skipped.

        Args:
            tag_names (List[str]): Tag names.

        Returns:
            List[str]: Usable tag names.
        """
        usable = []
        for raw_name in tag_names:
            name = str(raw_name or "").strip()
            if not name:
                continue
            if len(name) > MAX_TAG_LENGTH:
                self._skipped_tags.add(f"{name[:50]}...")
                continue
            if name in self._known_tags or self._ensure_tag(name):
                self._known_tags.add(name)
                usable.append(name)
            else:
                self._skipped_tags.add(name)
        return unique_values(usable)

    def _ensure_tag(self, name: str) -> bool:
        """Create a tag if it does not exist.

        Args:
            name (str): Tag name.

        Returns:
            bool: True when the tag exists after the call.
        """
        if self._tag_utils is None:
            self._tag_utils = TagUtils()
        try:
            if not self._tag_utils.exists(name):
                self._tag_utils.create_tag(TagIn(name=name, color=TAG_COLOR))
            return True
        except (ValueError, ValidationError):
            # The tag may have been created by another run meanwhile.
            try:
                return bool(self._tag_utils.exists(name))
            except Exception:
                return False
        except Exception as error:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while "
                    f"creating tag '{name}'. Error: {error}"
                ),
                details=traceback.format_exc(),
            )
            return False

    def _collect_page_values(
        self, cases: List[Dict], settings: Dict, stats: Dict
    ) -> Set[str]:
        """Collect indicator values of a page for the retraction check.

        Every type this plugin can pull is collected, whatever Type of
        Threat data or Only Malicious say, so a settings change never
        retracts old indicators. A deleted case (404) holds no values.
        Any other artifact error stops the check, so no indicator is
        retracted from partial data.

        Args:
            cases (List[Dict]): Cases in the page.
            settings (Dict): Pull settings.
            stats (Dict): Pull statistics, updated in place.

        Returns:
            Set[str]: Lowercase indicator values.
        """
        values = set()
        for case in cases:
            stats["cases_checked"] += 1
            if not case_matches_status(case, settings["case_statuses"]):
                stats["cases_status_skipped"] += 1
                continue
            try:
                artifacts = self._fetch_case_artifacts(
                    case.get("case_id"), is_retraction=True
                )
            except PaloAltoNetworksCortexXDRPluginException as error:
                if error.status_code != CASE_GONE_STATUS_CODE:
                    raise
                continue
            for artifact, _ in iter_artifact_rows(artifacts):
                for _, _, value, skip_reason in read_artifact_values(
                    artifact
                ):
                    if not skip_reason:
                        values.add(value.lower())
        return values

    def _log_page_stats(self, page: int, batch: List, stats: Dict):
        """Log the indicators pulled in one page.

        Args:
            page (int): Page number.
            batch (List): Indicators of the page.
            stats (Dict): Pull statistics.
        """
        type_text = ", ".join(
            f"{label}: {stats['page_counts'][key]}"
            for key, label in PULL_COUNT_LABELS.items()
        )
        stats["page_counts"] = {key: 0 for key in PULL_COUNT_LABELS}
        self.logger.info(
            f"{self.log_prefix}: Pulled {len(batch)} indicator(s) in page "
            f"{page} from {PLATFORM_NAME} ({type_text}). Total "
            f"indicator(s) pulled: {stats['total']}."
        )

    def _log_pull_summary(self, stats: Dict):
        """Log the totals of the pull.

        Args:
            stats (Dict): Pull statistics.
        """
        counts, skipped = stats["counts"], stats["skipped"]
        type_text = ", ".join(
            f"{label}: {counts[key]}"
            for key, label in PULL_COUNT_LABELS.items()
        )
        self.logger.info(
            f"{self.log_prefix}: Pulled {stats['total']} indicator(s) from "
            f"{PLATFORM_NAME}. {type_text}. Cases checked: "
            f"{stats['cases_checked']}, skipped by case status: "
            f"{stats['cases_status_skipped']}, artifacts not fetched: "
            f"{stats['cases_failed']}. Skipped artifact(s): type not "
            f"selected {skipped['type_not_selected']}, not malicious "
            f"{skipped['not_malicious']}, repeated in a case "
            f"{skipped['duplicate']}, invalid {skipped[SKIP_INVALID]}, "
            f"empty {skipped[SKIP_EMPTY]}, unsupported "
            f"{skipped[SKIP_UNSUPPORTED]}. Failed indicator(s): "
            f"{stats['failed']}."
        )
        failed_ids = stats["failed_case_ids"]
        if failed_ids:
            shown = failed_ids[:MAX_FAILED_CASE_IDS_LOGGED]
            more = len(failed_ids) - len(shown)
            more_text = f" and {more} more" if more else ""
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Indicators of {len(failed_ids)} "
                    "case(s) were not pulled because their artifacts could "
                    f"not be fetched: {shown}{more_text}."
                ),
                resolution=(
                    f"Check these cases on {PLATFORM_NAME}. A case is read "
                    "again only when it changes after this pull."
                ),
            )
        if self._skipped_tags:
            self.logger.info(
                f"{self.log_prefix}: Skipped {len(self._skipped_tags)} "
                "tag(s) because they were too long or could not be "
                f"created: {sorted(self._skipped_tags)}."
            )

    # ------------------------------------------------------------------
    # Push
    # ------------------------------------------------------------------

    def push(
        self,
        indicators: List[Indicator],
        action_dict: Dict,
        source: str = None,
        business_rule: str = None,
        plugin_name: str = None,
    ) -> PushResult:
        """Share indicators to Cortex XDR IOC rules.

        Args:
            indicators (List[Indicator]): Indicators to share.
            action_dict (Dict): Action dictionary.
            source (str): Source configuration name.
            business_rule (str): Business rule name.
            plugin_name (str): Source plugin name.

        Returns:
            PushResult: Result with failed and skipped indicator values.
        """
        action_label = action_dict.get("label") or CREATE_IOCS_LABEL
        action_value = action_dict.get("value")
        self.logger.info(
            f"{self.log_prefix}: Executing push for '{action_label}' action."
        )
        if action_value != CREATE_IOCS_ACTION:
            err_msg = (
                f"Unsupported action '{action_value}'. Supported action: "
                f"{CREATE_IOCS_LABEL}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution="Select the Create IOCs action in the rule.",
            )
            return PushResult(success=False, message=err_msg)
        batch_size = self._get_push_batch_size(
            action_dict.get("parameters") or {}
        )
        rows, skipped_iocs = self._build_push_rows(indicators)
        failed_iocs = []
        for batch_number, batch in enumerate(
            chunk_list(rows, batch_size), start=1
        ):
            failed_iocs.extend(self._share_batch(batch, batch_number))
        total = len(rows)
        shared = total - len(failed_iocs)
        message = (
            f"Shared {shared} out of {total} indicator(s) to "
            f"{PLATFORM_NAME}. Failed: {len(failed_iocs)}. Skipped "
            f"(type not supported): {len(skipped_iocs)}."
        )
        self.logger.info(
            f"{self.log_prefix}: {message} Total indicator(s) shared: "
            f"{shared}."
        )
        return self._build_push_result(
            shared > 0 or not failed_iocs, message, failed_iocs, skipped_iocs
        )

    def _build_push_result(
        self,
        success: bool,
        message: str,
        failed_iocs: List[str],
        skipped_iocs: List[str],
    ) -> PushResult:
        """Build the push result for the running CE version.

        CE 7.0.0 has a skipped_iocs field. CE 6.1.0 does not and drops it
        silently, so CE would mark skipped indicators as shared to
        Cortex XDR. There they are reported as failed instead.

        Args:
            success (bool): Push success.
            message (str): Result message.
            failed_iocs (List[str]): Values Cortex XDR did not store.
            skipped_iocs (List[str]): Values not sent (type not supported).

        Returns:
            PushResult: Push result.
        """
        fields = get_model_fields(PushResult)
        result = {"success": success, "message": message}
        if "skipped_iocs" in fields:
            result["skipped_iocs"] = skipped_iocs
        else:
            failed_iocs = failed_iocs + skipped_iocs
            if skipped_iocs:
                self.logger.info(
                    f"{self.log_prefix}: {len(skipped_iocs)} skipped "
                    "indicator(s) are reported as failed, because this "
                    "Cloud Exchange version can not mark them as skipped."
                )
        if "failed_iocs" in fields:
            result["failed_iocs"] = failed_iocs
        return PushResult(**result)

    def _get_push_batch_size(self, parameters: Dict) -> int:
        """Read the Batch Size action parameter.

        Args:
            parameters (Dict): Action parameters.

        There is no upper limit, as in v1.0.0.

        Returns:
            int: Batch size, or the default when the value is not a
                number greater than 0.
        """
        batch_size = self._to_int(parameters.get("batch_size"))
        if batch_size is None or batch_size < 1:
            return PUSH_BATCH_SIZE
        return batch_size

    def _build_push_rows(self, indicators) -> Tuple[List[Dict], List[str]]:
        """Build insert_jsons rows, one per unique indicator value.

        IPv6 and CIDR indicators are skipped: Cortex reports success
        for them but stores nothing.

        Args:
            indicators: Indicators to share.

        Returns:
            Tuple[List[Dict], List[str]]: Rows and skipped values.
        """
        rows, skipped, seen = [], [], set()
        for indicator in indicators or []:
            if not indicator or indicator.value in seen:
                continue
            seen.add(indicator.value)
            row = build_push_row(
                indicator, INDICATOR_TO_CORTEX_TYPE.get(indicator.type)
            )
            if row is None:
                skipped.append(indicator.value)
            else:
                rows.append(row)
        if skipped:
            self.logger.info(
                f"{self.log_prefix}: Skipped {len(skipped)} indicator(s) "
                f"because {PLATFORM_NAME} does not support their type "
                "(for example IPv6 or CIDR)."
            )
        return rows, skipped

    def _share_batch(self, batch: List[Dict], batch_number: int) -> List[str]:
        """Share one batch. A failed batch is logged and skipped.

        Args:
            batch (List[Dict]): insert_jsons rows.
            batch_number (int): Batch number.

        Returns:
            List[str]: Values that were not shared.
        """
        values = [row["indicator"] for row in batch]
        self.logger.info(
            f"{self.log_prefix}: Sharing {len(values)} indicator(s) in "
            f"batch {batch_number} to {PLATFORM_NAME}."
        )
        try:
            failed = self._push_batch(batch, batch_number)
        except PaloAltoNetworksCortexXDRPluginException:
            failed = values
            self.logger.info(
                f"{self.log_prefix}: Could not share batch {batch_number} "
                f"to {PLATFORM_NAME}. Hence skipping this batch."
            )
        except Exception as error:
            failed = values
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while "
                    f"sharing batch {batch_number} to {PLATFORM_NAME}. "
                    f"Hence skipping this batch. Error: {error}"
                ),
                details=traceback.format_exc(),
            )
        self.logger.info(
            f"{self.log_prefix}: Shared {len(values) - len(failed)} out of "
            f"{len(values)} indicator(s) in batch {batch_number}. Failed: "
            f"{len(failed)}."
        )
        return failed

    def _push_batch(self, batch: List[Dict], batch_number: int) -> List[str]:
        """Send one batch and read the result from the insert response.

        Values listed in validation_errors count as failed; every other
        value counts as shared. IPv6 and CIDR values, which Cortex drops
        without an error, are skipped before this call.

        Args:
            batch (List[Dict]): insert_jsons rows.
            batch_number (int): Batch number.

        Returns:
            List[str]: Values that Cortex rejected.
        """
        logger_msg = f"sharing batch {batch_number} to {PLATFORM_NAME}"
        response = self.cortex_helper.api_helper(
            logger_msg=logger_msg,
            url=self.cortex_helper.build_url(
                IOC_INSERT_ENDPOINT, self.configuration
            ),
            method="POST",
            configuration=self.configuration,
            json={"request_data": batch, "validate": True},
            verify=self.ssl_validation,
            proxies=self.proxy,
        )
        # A bare {"reply": true} means no validation errors.
        reply = (
            {}
            if isinstance(response, dict) and response.get("reply") is True
            else self._get_reply(response, logger_msg)
        )
        rejected = {
            str(item.get("indicator", "")).lower()
            for item in as_list(reply.get("validation_errors"))
            if isinstance(item, dict)
        }
        if rejected:
            self.logger.info(
                f"{self.log_prefix}: {PLATFORM_NAME} rejected "
                f"{len(rejected)} indicator(s) in batch {batch_number}."
            )
        return [
            row["indicator"]
            for row in batch
            if row["indicator"].lower() in rejected
        ]

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def get_actions(self) -> List[ActionWithoutParams]:
        """Get the supported push actions.

        Returns:
            List[ActionWithoutParams]: Actions.
        """
        return [
            ActionWithoutParams(
                label=CREATE_IOCS_LABEL, value=CREATE_IOCS_ACTION
            ),
        ]

    def get_action_fields(self, action: Action) -> List[Dict]:
        """Get the fields of an action.

        Args:
            action (Action): Action.

        Returns:
            List[Dict]: Action fields.
        """
        if action.value != CREATE_IOCS_ACTION:
            return []
        return [
            {
                "label": "Batch Size",
                "key": "batch_size",
                "type": "number",
                "default": PUSH_BATCH_SIZE,
                "mandatory": True,
                "description": (
                    "Number of indicators to share in one API call. Value "
                    "must be greater than 0."
                ),
            }
        ]

    def validate_action(self, action: Action) -> ValidationResult:
        """Validate the action configuration.

        Args:
            action (Action): Action.

        Returns:
            ValidationResult: Validation result.
        """
        if action.value != CREATE_IOCS_ACTION:
            err_msg = (
                f"Unsupported action '{action.value}'. Supported action: "
                f"{CREATE_IOCS_LABEL}."
            )
            return self._validation_error(
                err_msg, "Select the Create IOCs action."
            )
        if result := self._validate_configuration_parameters(
            field_name="Batch Size",
            field_value=(action.parameters or {}).get("batch_size"),
            field_type=int,
            custom_validation_func=lambda value: value > 0,
            custom_error_msg=(
                "Invalid value provided for the action configuration "
                "parameter 'Batch Size'. It must be greater than 0."
            ),
            parameter_type=ACTION_CONFIGURATION,
        ):
            return result
        return ValidationResult(success=True, message="Validation successful.")

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def _validate_url(self, url: str) -> bool:
        """Check that a URL is an https URL with a host.

        Args:
            url (str): URL.

        Returns:
            bool: True when valid.
        """
        parsed_url = urlparse(url)
        return parsed_url.scheme == "https" and bool(parsed_url.netloc)

    def _get_validation_rules(self, configuration: Dict) -> List[Dict]:
        """List the checks for every manifest parameter, in order.

        "show_if" mirrors the manifest "condition": the Yes/No switches
        that must all be Yes for the field to be shown and used.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            List[Dict]: Arguments for _validate_configuration_parameters.
        """
        base_url, api_key_id, api_key, auth_method = (
            self.cortex_helper.get_config_params(configuration)
        )
        day_range = {"min_value": MIN_DAYS, "max_value": MAX_DAYS}
        pull_on = ("is_pull_required",)
        return [
            {"field_name": "Base URL", "field_value": base_url,
             "field_type": str, "custom_validation_func": self._validate_url,
             "custom_error_msg": INVALID_BASE_URL_MSG},
            {"field_name": "API Key ID", "field_value": api_key_id,
             "field_type": str},
            {"field_name": "API Key", "field_value": api_key,
             "field_type": str, "strip_value": False},
            {"field_name": "Authentication Method", "field_value": auth_method,
             "field_type": str, "allowed_values": AUTH_METHODS},
            {"field_name": "Enable Polling",
             "field_value": configuration.get("is_pull_required"),
             "field_type": str, "allowed_values": YES_NO_CHOICES},
            {"field_name": "Type of Threat data to pull", "show_if": pull_on,
             "field_value": configuration.get("threat_data_type"),
             "field_type": list, "allowed_values": THREAT_DATA_TYPES,
             "removed_values": REMOVED_THREAT_DATA_TYPES,
             "is_required": False},
            {"field_name": "Case Domain", "show_if": pull_on,
             "field_value": configuration.get("case_domain"),
             "field_type": list, "allowed_values": CASE_DOMAINS,
             "is_required": False},
            {"field_name": "Case Status", "show_if": pull_on,
             "field_value": configuration.get("case_status"),
             "field_type": list, "allowed_values": CASE_STATUSES,
             "is_required": False},
            {"field_name": "Pull Only Malicious Artifacts", "show_if": pull_on,
             "field_value": configuration.get("only_malicious"),
             "field_type": str, "allowed_values": YES_NO_CHOICES},
            {"field_name": "Severity", "show_if": pull_on,
             "field_value": configuration.get("severity"),
             "field_type": list, "allowed_values": SEVERITIES,
             "is_required": False},
            {"field_name": "Enable Tagging", "show_if": pull_on,
             "field_value": configuration.get("enable_tagging"),
             "field_type": str, "allowed_values": YES_NO_CHOICES},
            {"field_name": "Retraction Interval (in days)",
             "show_if": pull_on,
             "field_value": configuration.get("retraction_interval"),
             "field_type": int, "is_required": False, **day_range},
            {"field_name": "Enable Push Retraction",
             "field_value": configuration.get("enable_push_retraction"),
             "field_type": str, "allowed_values": YES_NO_CHOICES},
            {"field_name": "Initial Range (in days)", "show_if": pull_on,
             "field_value": configuration.get("days"),
             "field_type": int, **day_range},
        ]

    def validate(self, configuration: Dict) -> ValidationResult:
        """Validate the plugin configuration.

        Every shown parameter is checked in manifest order. A field
        hidden by its condition is not checked: the admin can not see it
        to fix it, and the plugin does not use it. The API check runs
        last.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            ValidationResult: Validation result.
        """
        for rule in self._get_validation_rules(configuration):
            switches = rule.pop("show_if", ())
            if not all(
                self._is_yes(configuration.get(key)) for key in switches
            ):
                continue
            if result := self._validate_configuration_parameters(**rule):
                return result
        return self._validate_auth_params(configuration)

    def _validation_error(
        self, err_msg: str, resolution: str
    ) -> ValidationResult:
        """Log a validation error and build the failed result.

        Args:
            err_msg (str): Error message (without the log prefix).
            resolution (str): How to fix it.

        Returns:
            ValidationResult: Failed result.
        """
        self.logger.error(
            message=f"{self.log_prefix}: {VALIDATION_ERROR_PREFIX} {err_msg}",
            resolution=resolution,
        )
        return ValidationResult(success=False, message=err_msg)

    @staticmethod
    def _is_valid_type(field_value, field_type: type) -> bool:
        """Check the type of a parameter value.

        Args:
            field_value: Value.
            field_type (type): Expected type (str, int or list).

        Returns:
            bool: True when the type is right.
        """
        if field_type is int:
            return isinstance(field_value, int) and not isinstance(
                field_value, bool
            )
        if field_type is list:
            return isinstance(field_value, list) and all(
                isinstance(item, str) for item in field_value
            )
        return isinstance(field_value, field_type)

    def _validate_configuration_parameters(
        self,
        field_name: str,
        field_value,
        field_type: type,
        is_required: bool = True,
        allowed_values: Dict = None,
        removed_values: Dict = None,
        min_value: int = None,
        max_value: int = None,
        custom_validation_func: Callable = None,
        custom_error_msg: str = None,
        strip_value: bool = True,
        parameter_type: str = CONFIGURATION,
    ) -> Optional[ValidationResult]:
        """Validate one configuration or action parameter.

        Args:
            field_name (str): Parameter label.
            field_value: Parameter value.
            field_type (type): Expected type (str, int or list).
            is_required (bool): True when the value is mandatory.
            allowed_values (Dict): Allowed values (value: label).
            removed_values (Dict): Values no longer supported (value:
                reason).
            min_value (int): Lowest allowed number.
            max_value (int): Highest allowed number.
            custom_validation_func (Callable): Extra check.
            custom_error_msg (str): Message when the extra check fails.
            strip_value (bool): False for secrets, which are never
                stripped.
            parameter_type (str): "configuration" or
                "action configuration".

        Returns:
            Optional[ValidationResult]: Failed result, or None when valid.
        """
        if strip_value and isinstance(field_value, str):
            field_value = field_value.strip()
        if field_value is None or field_value in ("", []):
            if not is_required:
                return None
            return self._validation_error(
                REQUIRED_FIELD_MSG.format(field_name, parameter_type),
                f"Provide a value for '{field_name}'.",
            )
        invalid_msg = INVALID_VALUE_MSG.format(parameter_type, field_name)
        if not self._is_valid_type(field_value, field_type):
            return self._validation_error(
                invalid_msg, f"Provide a valid value for '{field_name}'."
            )
        if field_type is int and min_value is not None and not (
            min_value <= field_value <= max_value
        ):
            return self._validation_error(
                INVALID_RANGE_MSG.format(
                    parameter_type, field_name, min_value, max_value
                ),
                f"Use a value from {min_value} to {max_value}.",
            )
        values = field_value if field_type is list else [field_value]
        for value in values:
            if removed_values and value in removed_values:
                return self._validation_error(
                    f"{invalid_msg} {removed_values[value]}",
                    f"Remove '{value}' from '{field_name}'.",
                )
            if allowed_values and not self._is_allowed(value, allowed_values):
                return self._validation_error(
                    INVALID_CHOICE_MSG.format(
                        parameter_type,
                        field_name,
                        ", ".join(allowed_values.values()),
                    ),
                    f"Select '{field_name}' from the allowed values.",
                )
        if custom_validation_func and not custom_validation_func(field_value):
            return self._validation_error(
                custom_error_msg or invalid_msg,
                f"Provide a valid value for '{field_name}'.",
            )
        return None

    @staticmethod
    def _is_allowed(value: str, allowed_values: Dict) -> bool:
        """Check a choice value. Yes/No values ignore case.

        Args:
            value (str): Value.
            allowed_values (Dict): Allowed values.

        Returns:
            bool: True when allowed.
        """
        if allowed_values is YES_NO_CHOICES:
            return value.strip().lower() in allowed_values
        return value in allowed_values

    def _validate_auth_params(self, configuration: Dict) -> ValidationResult:
        """Check the credentials with one small case/search call.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            ValidationResult: Validation result.
        """
        try:
            self.cortex_helper.api_helper(
                logger_msg=f"validating connectivity with {PLATFORM_NAME}",
                url=self.cortex_helper.build_url(
                    CASE_SEARCH_ENDPOINT, configuration
                ),
                method="POST",
                configuration=configuration,
                json={
                    "request_data": {
                        "filters": [],
                        "search_from": 0,
                        "search_to": 1,
                    }
                },
                verify=self.ssl_validation,
                proxies=self.proxy,
                is_validation=True,
            )
        except PaloAltoNetworksCortexXDRPluginException as error:
            return ValidationResult(success=False, message=str(error))
        except Exception as error:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while "
                    f"validating connectivity with {PLATFORM_NAME}. "
                    f"Error: {error}"
                ),
                details=traceback.format_exc(),
            )
            return ValidationResult(
                success=False,
                message="Unexpected error occurred. Check logs for details.",
            )
        self.logger.debug(
            f"{self.log_prefix}: Validation completed successfully."
        )
        return ValidationResult(success=True, message="Validation successful.")

    # ------------------------------------------------------------------
    # Pull retraction
    # ------------------------------------------------------------------

    def get_modified_indicators(self, source_indicators) -> Iterator:
        """Find pulled indicators that Cortex XDR no longer supports.

        The cases updated within Retraction Interval are read again with
        the same case filters as the pull. A value that none of those
        cases still holds is retracted.

        Args:
            source_indicators: Batches of indicators from CE.

        Yields:
            Tuple[List[str], bool]: Values to retract, and True when
                retraction is turned off.
        """
        self._set_retraction_prefix()
        interval = self._get_pull_retraction_interval()
        if interval is None:
            yield [], True
            return
        start_ms = now_epoch_ms() - interval * MS_PER_DAY
        try:
            window_values = self._get_retraction_window_values(start_ms)
        except Exception as error:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Could not read cases from "
                    f"{PLATFORM_NAME} for retraction. No indicator(s) will "
                    f"be retracted in this cycle. Error: {error}"
                ),
                details=traceback.format_exc(),
            )
            return
        total_retracted = 0
        for batch_number, source_list in enumerate(source_indicators, 1):
            retract = self._get_retracted_values(
                source_list, window_values, batch_number
            )
            if retract:
                total_retracted += len(retract)
                yield retract, False
        self.logger.info(
            f"{self.log_prefix}: {total_retracted} indicator(s) will be "
            f"marked as retracted in total for {PLATFORM_NAME}."
        )

    def _get_pull_retraction_interval(self) -> Optional[int]:
        """Read the pull retraction settings.

        Returns:
            Optional[int]: Interval in days, or None when pull
                retraction is off or the interval is not set.
        """
        if not self._is_yes(self.configuration.get("is_pull_required")):
            # Retraction Interval is hidden while polling is off, so a
            # stored value must not keep retracting.
            self.logger.info(
                f"{self.log_prefix}: Polling is disabled in the "
                "configuration. Skipping retraction of indicator(s)."
            )
            return None
        interval = self._to_int(self.configuration.get("retraction_interval"))
        if interval is None or not MIN_DAYS <= interval <= MAX_DAYS:
            self.logger.info(
                f"{self.log_prefix}: Retraction Interval is not set for the "
                f"configuration '{self.config_name}'. Skipping retraction "
                "of indicator(s)."
            )
            return None
        return interval

    def _get_retraction_window_values(self, start_ms: int) -> Set[str]:
        """Collect every value held by matching cases in the window.

        Args:
            start_ms (int): Window start in epoch ms.

        Returns:
            Set[str]: Lowercase indicator values.
        """
        values = set()
        for page_values in self._pull(
            is_retraction=True, retraction_start_ms=start_ms
        ):
            values.update(page_values)
        self.logger.info(
            f"{self.log_prefix}: Found {len(values)} unique indicator(s) in "
            f"matching cases on {PLATFORM_NAME} in the retraction window."
        )
        return values

    def _get_retracted_values(
        self,
        source_list,
        window_values: Set[str],
        batch_number: int,
    ) -> List[str]:
        """Pick the values of one CE batch to retract.

        The values of the batch minus the values found in the window are
        retracted. Types this version can not pull (MD5 from v1.0.0) are
        never retracted, because no case can hold them.

        Args:
            source_list: Indicators from CE.
            window_values (Set[str]): Lowercase values found in the
                window.
            batch_number (int): Batch number, for logs.

        Returns:
            List[str]: Values to retract.
        """
        values, not_checked = {}, set()
        for ioc in source_list or []:
            if not ioc:
                continue
            if ioc.type not in PULLABLE_INDICATOR_TYPES:
                not_checked.add(ioc.value)
            else:
                values.setdefault(ioc.value, None)
        # Values are compared in lowercase: window values are lowercase.
        retract = [
            value
            for value in values
            if str(value).strip().lower() not in window_values
        ]
        self.logger.info(
            f"{self.log_prefix}: {len(retract)} indicator(s) will be marked "
            f"as retracted from {len(values)} total indicator(s) checked "
            f"in batch {batch_number}. Kept because a matching case still "
            f"holds them: {len(values) - len(retract)}. Not checked "
            f"(type that can not be pulled): {len(not_checked)}."
        )
        return retract

    # ------------------------------------------------------------------
    # Push retraction
    # ------------------------------------------------------------------

    def retract_indicators(
        self, retracted_indicators_lists, list_action_dict: List[Action]
    ) -> Iterator[ValidationResult]:
        """Delete retracted indicators from Cortex XDR IOC rules.

        Args:
            retracted_indicators_lists: Batches of indicators to delete.
            list_action_dict (List[Action]): Actions of the rule.

        Yields:
            ValidationResult: One result per batch. success is False only
                when no value of the batch could be deleted. CE stops at
                the first False and marks every retraction of the source
                as failed for good, so a batch that partly worked must not
                end the run.
        """
        self._set_retraction_prefix()
        if not self._is_yes(
            self.configuration.get("enable_push_retraction", "No")
        ):
            message = (
                "Push retraction is disabled in the configuration. "
                f"Skipping retraction of indicator(s) from {PLATFORM_NAME}."
            )
            self.logger.info(f"{self.log_prefix}: {message}")
            yield ValidationResult(
                success=False, disabled=True, message=message
            )
            return
        self.logger.info(
            f"{self.log_prefix}: Starting retraction of indicator(s) from "
            f"{PLATFORM_NAME}."
        )
        for batch_number, batch in enumerate(retracted_indicators_lists, 1):
            values, skipped = self._get_deletable_values(batch)
            deleted, failed_values = self._delete_iocs(values, batch_number)
            failed = len(failed_values)
            message = (
                f"Retracted {deleted} indicator(s) and failed to retract "
                f"{failed} indicator(s) out of {len(values)} in batch "
                f"{batch_number} from {PLATFORM_NAME}. Not found: "
                f"{len(values) - deleted - failed}. Skipped (type not "
                f"supported): {skipped}."
            )
            self.logger.info(f"{self.log_prefix}: {message}")
            if failed_values:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Could not retract {failed} "
                        f"indicator(s) in batch {batch_number} from "
                        f"{PLATFORM_NAME}. Their IOC rules may still be "
                        "active. The values are listed in the details."
                    ),
                    details=f"Values not retracted: {failed_values}",
                )
            yield ValidationResult(
                success=not values or failed < len(values),
                message=message,
            )

    @staticmethod
    def _get_deletable_values(batch) -> Tuple[List[str], int]:
        """Get the unique values of a batch that Cortex can hold.

        Args:
            batch: Indicators.

        Returns:
            Tuple[List[str], int]: Values and the skipped count.
        """
        values, skipped = [], set()
        for ioc in batch or []:
            if not ioc:
                continue
            if ioc.type in INDICATOR_TO_CORTEX_TYPE:
                values.append(ioc.value)
            else:
                skipped.add(ioc.value)
        return unique_values(values), len(skipped)

    def _delete_iocs(
        self, values: List[str], batch_number: int
    ) -> Tuple[int, List[str]]:
        """Delete IOC rules by value, at most 100 values per call.

        Args:
            values (List[str]): Values to delete.
            batch_number (int): Batch number, for logs.

        Returns:
            Tuple[int, List[str]]: Deleted rule count and the values whose
                delete call failed.
        """
        deleted, failed = 0, []
        url = self.cortex_helper.build_url(
            IOC_DELETE_ENDPOINT, self.configuration
        )
        for part, chunk in enumerate(
            chunk_list(values, DELETE_BATCH_SIZE), start=1
        ):
            body = {
                "request_data": {
                    "filters": [
                        {
                            "field": "indicator",
                            "operator": "IN",
                            "value": chunk,
                        }
                    ]
                }
            }
            try:
                response = self.cortex_helper.api_helper(
                    logger_msg=(
                        f"deleting part {part} of batch {batch_number} from "
                        f"{PLATFORM_NAME}"
                    ),
                    url=url,
                    method="POST",
                    configuration=self.configuration,
                    json=body,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    is_retraction=True,
                )
                deleted += min(
                    self._to_int(
                        (response or {}).get("objects_count")
                        if isinstance(response, dict)
                        else 0
                    )
                    or 0,
                    len(chunk),
                )
            except PaloAltoNetworksCortexXDRPluginException:
                failed.extend(chunk)
            except Exception as error:
                failed.extend(chunk)
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Unexpected error occurred while "
                        f"deleting part {part} of batch {batch_number} from "
                        f"{PLATFORM_NAME}. Error: {error}"
                    ),
                    details=traceback.format_exc(),
                )
        return deleted, failed
