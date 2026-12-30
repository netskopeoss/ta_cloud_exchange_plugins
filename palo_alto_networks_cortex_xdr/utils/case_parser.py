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

CTE Palo Alto Networks Cortex XDR case and artifact parsing.

Pure functions with no API calls and no logging. They turn Cortex
case/search and case/artifacts responses into indicator values,
comments and tag names, and turn CE indicators into insert_jsons rows.
"""

import ipaddress
import re
from datetime import datetime, timezone
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from .constants import (
    DOMAIN_FIELD_SELECTION,
    ARTIFACT_TYPE_DOMAIN,
    ARTIFACT_TYPE_HASH,
    ARTIFACT_TYPE_IP,
    BOOLEAN_TAG_TEXT,
    CASE_STATUS_RESOLVED,
    CASE_TIME_FIELD,
    CORTEX_SEVERITIES,
    CORTEX_VENDOR_NAME,
    DEFAULT_CORTEX_SEVERITY,
    IP_FIELD_SELECTION,
    URL_SELECTION,
    MALICIOUS_VERDICTS,
    NEVER_EXPIRES,
    RESOLVED_REASONS,
    TAG_CASE_SEVERITY,
    TAG_CASE_STATUS,
    TAG_IS_MALICIOUS,
    TAG_LOW_CONFIDENCE,
    TAG_WILDFIRE_VERDICT,
)

SHA256_REGEX = re.compile(r"^[0-9a-f]{64}$")
DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)((?!-)[a-z0-9_-]{1,63}(?<!-)\.)+"
    r"(xn--[a-z0-9-]{1,59}|[a-z]{2,63})$"
)

# Skip reasons used in pull statistics.
SKIP_INVALID = "invalid"
SKIP_UNSUPPORTED = "unsupported"
SKIP_EMPTY = "empty"


def epoch_ms(value: datetime) -> int:
    """Convert a datetime to epoch milliseconds.

    A naive datetime is read as local time, which is how CE stamps
    last_run_at and expiresAt.

    Args:
        value (datetime): Datetime value.

    Returns:
        int: Epoch milliseconds.
    """
    return int(value.timestamp() * 1000)


def now_epoch_ms() -> int:
    """Get the current time in epoch milliseconds.

    Returns:
        int: Current epoch milliseconds.
    """
    return epoch_ms(datetime.now(timezone.utc))


def format_epoch_ms(value: int) -> str:
    """Format epoch milliseconds as a UTC date and time for logs.

    Args:
        value (int): Epoch milliseconds.

    Returns:
        str: Date and time, e.g. "2026-12-06 10:00:00 UTC".
    """
    try:
        moment = datetime.fromtimestamp(value / 1000, tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return str(value)
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def as_list(value) -> List:
    """Read a Cortex list field defensively.

    Cortex returns these fields as null, a list, a single string or a
    {"DATA": [...]} object, whatever the schema says.

    Args:
        value: Field value.

    Returns:
        List: List of values.
    """
    if value is None:
        return []
    if isinstance(value, dict):
        return as_list(value.get("DATA"))
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def chunk_list(values: List, size: int) -> Iterator[List]:
    """Split a list into chunks.

    Args:
        values (List): Values.
        size (int): Chunk size.

    Yields:
        List: Chunk of values.
    """
    for index in range(0, len(values), size):
        yield values[index : index + size]  # noqa: E203


def get_case_status(case: Dict) -> str:
    """Get the case status text used in comments and tags.

    Args:
        case (Dict): Case record.

    Returns:
        str: resolve_reason for a resolved case, else status_progress.
    """
    status = case.get("status_progress") or ""
    reason = case.get("resolve_reason")
    if status == CASE_STATUS_RESOLVED and reason:
        return reason
    return status


def get_status_filter_values(case_statuses: List[str]) -> List[str]:
    """Get the status_progress values to send for a case status choice.

    Args:
        case_statuses (List[str]): Selected case statuses.

    Returns:
        List[str]: Distinct status_progress values.
    """
    values = []
    for status in case_statuses:
        value = (
            CASE_STATUS_RESOLVED if status in RESOLVED_REASONS else status
        )
        if value not in values:
            values.append(value)
    return values


def case_matches_status(case: Dict, case_statuses: List[str]) -> bool:
    """Check a case against the Case Status choice on the client side.

    resolve_reason can not be filtered by the API, so resolved cases
    are checked here. An empty choice matches every case. A resolved
    case with no reason or a reason this plugin does not know is kept
    (fail safe: never drop data on an unknown value).

    Args:
        case (Dict): Case record.
        case_statuses (List[str]): Selected case statuses.

    Returns:
        bool: True if the case matches.
    """
    if not case_statuses:
        return True
    selected = {status.lower() for status in case_statuses}
    status = (case.get("status_progress") or "").strip()
    if status != CASE_STATUS_RESOLVED:
        return status.lower() in selected
    reason = (case.get("resolve_reason") or "").strip()
    known_reasons = {item.lower() for item in RESOLVED_REASONS}
    if not reason or reason.lower() not in known_reasons:
        return any(item.lower() in selected for item in RESOLVED_REASONS)
    return reason.lower() in selected


def build_case_filters(
    start_ms: int,
    end_ms: int,
    case_domains: List[str],
    severities: List[str],
    case_statuses: List[str],
) -> List[Dict]:
    """Build the case/search filters.

    Args:
        start_ms (int): Window start in epoch ms (inclusive).
        end_ms (int): Window end in epoch ms (inclusive).
        case_domains (List[str]): Case domains.
        severities (List[str]): Case severities.
        case_statuses (List[str]): Case statuses. Empty means all.

    Returns:
        List[Dict]: Filters.
    """
    filters = [
        {"field": CASE_TIME_FIELD, "operator": "gte", "value": start_ms},
        {"field": CASE_TIME_FIELD, "operator": "lte", "value": end_ms},
        {"field": "case_domain", "operator": "in", "value": case_domains},
        {"field": "severity", "operator": "in", "value": severities},
    ]
    if case_statuses:
        filters.append(
            {
                "field": "status_progress",
                "operator": "in",
                "value": get_status_filter_values(case_statuses),
            }
        )
    return filters


def normalize_sha256(value) -> Tuple[Optional[str], Optional[str]]:
    """Normalize a SHA256 value.

    Args:
        value: Raw value.

    Returns:
        Tuple: (value, None) when valid, else (None, skip reason).
    """
    if not value or not isinstance(value, str):
        return None, SKIP_EMPTY
    value = value.strip().lower()
    if not SHA256_REGEX.match(value) or not value.strip("0"):
        return None, SKIP_INVALID
    return value, None


def classify_ip_value(value) -> Tuple[Optional[str], Optional[str]]:
    """Classify a network_remote_ip value.

    Addresses and CIDRs are written in standard form: CIDRs in network
    form (10.1.2.3/24 becomes 10.1.2.0/24) and IPv6 compressed, so the
    same address or range always has the same value.

    Args:
        value: Raw value.

    Returns:
        Tuple: (kind, value), where kind is ipv4, ipv4_cidr, ipv6,
            ipv6_cidr or url (any other text). (None, None) when empty.
    """
    if not isinstance(value, str) or not value.strip():
        return None, None
    text = value.strip()
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            kind = "ipv4_cidr" if network.version == 4 else "ipv6_cidr"
            return kind, str(network)
        address = ipaddress.ip_address(text)
    except ValueError:
        return "url", text
    return ("ipv4" if address.version == 4 else "ipv6"), str(address)


def classify_domain_value(value) -> Tuple[Optional[str], Optional[str]]:
    """Classify a network_domain value.

    An IP address or CIDR in this field is classified as an IP, so the
    IP choice controls it like the same value in network_remote_ip.

    Args:
        value: Raw value.

    Returns:
        Tuple: (kind, value), where kind is domain (lowercase, no
            trailing dot) for a domain or FQDN, an IP kind for an
            address or CIDR, else url with the text as received.
            (None, None) when empty.
    """
    if not isinstance(value, str) or not value.strip():
        return None, None
    text = value.strip()
    ip_kind = get_ip_kind(text)
    if ip_kind:
        return classify_ip_value(text)
    domain = text.lower().rstrip(".")
    if DOMAIN_REGEX.match(domain):
        return "domain", domain
    return "url", text


def get_ip_kind(value) -> Optional[str]:
    """Get the IP kind of a value, if it is an address or a CIDR.

    Args:
        value: Value.

    Returns:
        Optional[str]: ipv4, ipv4_cidr, ipv6 or ipv6_cidr, else None.
    """
    kind, _ = classify_ip_value(value)
    return kind if kind not in (None, "url") else None


# Type of Threat data choice that controls each value kind. The choice
# follows the value, not the field it was read from.
KIND_TO_SELECTION = {
    "ipv4": IP_FIELD_SELECTION,
    "ipv4_cidr": IP_FIELD_SELECTION,
    "ipv6": IP_FIELD_SELECTION,
    "ipv6_cidr": IP_FIELD_SELECTION,
    "domain": DOMAIN_FIELD_SELECTION,
    "url": URL_SELECTION,
}

# Network fields: (field, Type of Threat data choice, classifier).
NETWORK_FIELDS = {
    "ip": ("network_remote_ip", IP_FIELD_SELECTION, classify_ip_value),
    "domain": (
        "network_domain",
        DOMAIN_FIELD_SELECTION,
        classify_domain_value,
    ),
}
# Field order per network row type: its own field first.
NETWORK_FIELD_ORDER = {
    ARTIFACT_TYPE_IP: ("ip", "domain"),
    ARTIFACT_TYPE_DOMAIN: ("domain", "ip"),
}


def iter_artifact_rows(artifacts_response) -> Iterator[Tuple[Dict, bool]]:
    """Walk every file and network artifact in a case/artifacts reply.

    Args:
        artifacts_response: Response body (a top-level list).

    Yields:
        Tuple[Dict, bool]: Artifact and True for a file artifact.
    """
    for block in as_list(artifacts_response):
        if not isinstance(block, dict):
            continue
        for artifact in as_list(block.get("file_artifacts")):
            if isinstance(artifact, dict):
                yield artifact, True
        for artifact in as_list(block.get("network_artifacts")):
            if isinstance(artifact, dict):
                yield artifact, False


def read_artifact_values(artifact: Dict) -> List[Tuple]:
    """Read the indicator values of one artifact row.

    A HASH row gives its SHA256. An IP or DOMAIN row is read for both
    network_remote_ip and network_domain, since both row types carry
    both fields; an empty field is ignored.

    Args:
        artifact (Dict): Artifact row.

    Returns:
        List[Tuple]: (choice, kind, value, None) per value, where choice
            is the Type of Threat data choice that controls it: IP for an
            IP or CIDR, Domain for a domain, URL for any other value of
            either network field. When
            nothing can be read: one (choice, None, None, skip reason).
    """
    artifact_type = (artifact.get("type") or "").upper()
    if artifact_type == ARTIFACT_TYPE_HASH:
        value, skip_reason = normalize_sha256(artifact.get("file_sha256"))
        return [("sha256", "sha256" if value else None, value, skip_reason)]
    field_order = NETWORK_FIELD_ORDER.get(artifact_type)
    if not field_order:
        return [(None, None, None, SKIP_UNSUPPORTED)]
    values = []
    for field_key in field_order:
        field_name, _, classify = NETWORK_FIELDS[field_key]
        kind, value = classify(artifact.get(field_name))
        if kind:
            values.append((KIND_TO_SELECTION[kind], kind, value, None))
    if not values:
        choice = NETWORK_FIELDS[field_order[0]][1]
        return [(choice, None, None, SKIP_EMPTY)]
    return values


def is_malicious_file(artifact: Dict) -> bool:
    """Check if a file artifact is malicious.

    Args:
        artifact (Dict): File artifact.

    Returns:
        bool: True for is_malicious or a malicious WildFire verdict.
    """
    verdict = (artifact.get("file_wildfire_verdict") or "").upper()
    return artifact.get("is_malicious") is True or (
        verdict in MALICIOUS_VERDICTS
    )


def build_comment(case: Dict) -> str:
    """Build the indicator comment from the case.

    The case link is in extendedInformation, and the case severity is
    a tag, so the comment keeps only the status and the score.

    Args:
        case (Dict): Case record.

    Returns:
        str: Comment text.
    """
    parts = [f"Case Status: {get_case_status(case)}"]
    if case.get("aggregated_score") is not None:
        parts.append(f"Aggregated Score: {case.get('aggregated_score')}")
    return ", ".join(parts)


def build_case_tag_names(case: Dict) -> List[str]:
    """Build the tag names that every artifact of a case gets.

    Args:
        case (Dict): Case record.

    Returns:
        List[str]: Tag names (case tags, MITRE, case status, case
            severity).
    """
    names = []
    for field_name in (
        "tags",
        "mitre_tactics_ids_and_names",
        "mitre_techniques_ids_and_names",
    ):
        names.extend(
            item for item in as_list(case.get(field_name)) if item
        )
    status = get_case_status(case)
    if status:
        names.append(TAG_CASE_STATUS.format(status))
    if case.get("severity"):
        names.append(TAG_CASE_SEVERITY.format(case.get("severity")))
    return [str(name) for name in names]


def build_file_tag_names(artifact: Dict) -> List[str]:
    """Build the tag names that only file artifacts get.

    A tag is left out when its field is missing.

    Args:
        artifact (Dict): File artifact.

    Returns:
        List[str]: Tag names.
    """
    names = []
    verdict = artifact.get("file_wildfire_verdict")
    if verdict:
        names.append(TAG_WILDFIRE_VERDICT.format(verdict))
    for field_name, template in (
        ("is_malicious", TAG_IS_MALICIOUS),
        ("low_confidence", TAG_LOW_CONFIDENCE),
    ):
        value = artifact.get(field_name)
        if isinstance(value, bool):
            names.append(template.format(BOOLEAN_TAG_TEXT[value]))
    return names


def get_valid_url(value) -> Optional[str]:
    """Return the value when it is an http(s) URL.

    Args:
        value: Raw value.

    Returns:
        Optional[str]: URL or None.
    """
    if not value or not isinstance(value, str):
        return None
    value = value.strip()
    if re.match(r"^https?://[^\s/$.?#][^\s]*$", value, re.IGNORECASE):
        return value
    return None


def get_cortex_severity(severity) -> str:
    """Get the Cortex severity for a CE indicator severity.

    Cortex has no "unknown" severity and fails the whole insert_jsons
    call for a value it does not know, so such a value is sent as
    DEFAULT_CORTEX_SEVERITY.

    Args:
        severity: CE indicator severity, such as "high" or "unknown".

    Returns:
        str: Cortex severity, such as "HIGH".
    """
    severity = severity.upper() if isinstance(severity, str) else ""
    if severity in CORTEX_SEVERITIES:
        return severity
    return DEFAULT_CORTEX_SEVERITY


def build_push_row(indicator, cortex_type: Optional[str]) -> Optional[Dict]:
    """Build one insert_jsons row from a CE indicator.

    Args:
        indicator: CE indicator.
        cortex_type (Optional[str]): Cortex IOC type of the indicator
            type, or None when Cortex does not support it.

    Returns:
        Optional[Dict]: Row, or None when Cortex does not support the
            indicator type: IPv6 and CIDR types, and an IPv6 address or
            CIDR stored as URL on an older CE.
    """
    if not cortex_type:
        return None
    if cortex_type == "URL" and get_ip_kind(indicator.value) in (
        "ipv4_cidr",
        "ipv6",
        "ipv6_cidr",
    ):
        # An IPv6 or CIDR value stored as URL on an older CE. Cortex has
        # no IOC type for it, and it is not a URL.
        return None
    expires_at = getattr(indicator, "expiresAt", None)
    return {
        "indicator": indicator.value,
        "type": cortex_type,
        "severity": get_cortex_severity(indicator.severity),
        "comment": str(indicator.comments or ""),
        "expiration_date": (
            epoch_ms(expires_at) if expires_at else NEVER_EXPIRES
        ),
        "vendors": [{"vendor_name": CORTEX_VENDOR_NAME}],
    }


def unique_values(values: Iterable[str]) -> List[str]:
    """Remove duplicates and keep the first order.

    Args:
        values (Iterable[str]): Values.

    Returns:
        List[str]: Unique values.
    """
    return list(dict.fromkeys(value for value in values if value))
