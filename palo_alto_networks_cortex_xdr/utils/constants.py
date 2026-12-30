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

CTE Palo Alto Networks Cortex XDR plugin constants.
"""

# Plugin details.
MODULE_NAME = "CTE"
PLUGIN_NAME = "Palo Alto Networks Cortex XDR"
PLATFORM_NAME = "Palo Alto Networks Cortex XDR"
PLUGIN_VERSION = "2.0.0"
RETRACTION = "Retraction"

# HTTP behaviour (design doc section 5).
MAX_API_CALLS = 4
# Wait before a retry when the response has no Retry-After header.
DEFAULT_WAIT_TIME = 60
MAX_WAIT_TIME = 300
REQUEST_TIMEOUT = (10, 60)
# Cortex uses 599 for request errors such as bad filters. Never retry it.
NON_RETRYABLE_STATUS_CODES = (599,)

# API endpoints.
CASE_SEARCH_ENDPOINT = "/public_api/v1/case/search"
CASE_ARTIFACTS_ENDPOINT = "/public_api/v1/case/artifacts/{case_id}/"
IOC_INSERT_ENDPOINT = "/public_api/v1/indicators/insert_jsons"
IOC_DELETE_ENDPOINT = "/public_api/v1/indicators/delete"

# Paging and batch sizes.
PULL_PAGE_SIZE = 100
PUSH_BATCH_SIZE = 1000
# Deleting more than 100 values in one call corrupts the extra values.
DELETE_BATCH_SIZE = 100
MIN_DAYS = 1
MAX_DAYS = 365
MS_PER_DAY = 24 * 60 * 60 * 1000
# Artifact error that means the case is gone. Pull retraction treats
# such a case as holding no values; any other artifact error stops it.
CASE_GONE_STATUS_CODE = 404
# Most case IDs listed in the log of cases whose artifacts failed.
MAX_FAILED_CASE_IDS_LOGGED = 50

# Storage and checkpoint keys.
CHECKPOINT_KEY = "cases_checkpoint"
LEGACY_CHECKPOINT_KEY = "palo_alto_networks_cortex_xdr_checkpoint"
SUB_CHECKPOINT_FIELD = "modification_time"

# Case search fields and values.
CASE_TIME_FIELD = "modification_time"
SORT_ORDER_ASC = "asc"
CASE_STATUS_RESOLVED = "Resolved"

# Configuration choices.
AUTH_METHODS = {"standard": "Standard", "advanced": "Advanced"}
YES_NO_CHOICES = {"yes": "Yes", "no": "No"}
THREAT_DATA_TYPES = {
    "sha256": "SHA256",
    "ip": "IP",
    "domain": "Domain",
    "url": "URL",
}
REMOVED_THREAT_DATA_TYPES = {
    "md5": (
        "MD5 can not be pulled because Cortex XDR case artifacts carry "
        "only SHA256."
    ),
}
CASE_DOMAINS = {
    "Security": "Security",
    "Posture": "Posture",
    "Health": "Health",
    "Hunting": "Hunting",
    "IT": "IT",
    "Initiative": "Initiative",
}
RESOLVED_REASONS = (
    "Resolved - Known Issue",
    "Resolved - Duplicate Case",
    "Resolved - False Positive",
    "Resolved - Other",
    "Resolved - True Positive",
    "Resolved - Security Testing",
)
CASE_STATUSES = {
    "New": "New",
    "In Progress": "In Progress",
    **{reason: reason for reason in RESOLVED_REASONS},
}
# Stored Severity values, unchanged from v1.0.0 so upgraded configurations
# stay valid. case/search expects "info" for Informational, so values are
# mapped with SEVERITY_FILTER_VALUES only when the filter is built.
SEVERITIES = {
    "informational": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}
SEVERITY_FILTER_VALUES = {"informational": "info"}

# Case artifact types.
ARTIFACT_TYPE_HASH = "HASH"
ARTIFACT_TYPE_IP = "IP"
ARTIFACT_TYPE_DOMAIN = "DOMAIN"
MALICIOUS_VERDICTS = ("MALWARE",)

# A CIDR value is pulled as URL with this tag on a CE that has no CIDR
# types (before CE 7.0.0).
FALLBACK_TAGS = {"ipv4_cidr": "IPv4-CIDR", "ipv6_cidr": "IPv6-CIDR"}
# Type of Threat data choice that controls the values of each field.
IP_FIELD_SELECTION = "ip"
# Values of either network field that are not IPs or domains.
URL_SELECTION = "url"
DOMAIN_FIELD_SELECTION = "domain"
# Pull counts by kind, in log order.
PULL_COUNT_LABELS = {
    "sha256": "SHA256",
    "ipv4": "IPv4",
    "ipv4_cidr": "IPv4 CIDR",
    "ipv6": "IPv6",
    "ipv6_cidr": "IPv6 CIDR",
    "domain": "Domain",
    "url": "URL",
}
# Severity values Cortex accepts for an IOC rule. They are case
# sensitive, and a row is required to have one. Any other value, such as
# the CE severity "unknown", fails the whole insert_jsons call, so it is
# sent as DEFAULT_CORTEX_SEVERITY.
CORTEX_SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
DEFAULT_CORTEX_SEVERITY = "INFO"
CORTEX_VENDOR_NAME = "Netskope Cloud Exchange"
NEVER_EXPIRES = -1

# Push action.
CREATE_IOCS_ACTION = "create_iocs"
CREATE_IOCS_LABEL = "Create IOCs"

# Tags.
TAG_COLOR = "#ED3347"
MAX_TAG_LENGTH = 500
TAG_CASE_STATUS = "Case Status: {}"
TAG_CASE_SEVERITY = "Case Severity: {}"
TAG_WILDFIRE_VERDICT = "File Wildfire Verdict: {}"
TAG_IS_MALICIOUS = "Is Malicious: {}"
TAG_LOW_CONFIDENCE = "Low Confidence: {}"
# CE tags are case sensitive, so the boolean text must never vary.
BOOLEAN_TAG_TEXT = {True: "True", False: "False"}

# Validation messages.
VALIDATION_ERROR_PREFIX = "Validation error occurred."
REQUIRED_FIELD_MSG = "{} is a required {} parameter."
INVALID_VALUE_MSG = "Invalid value provided for the {} parameter '{}'."
INVALID_RANGE_MSG = (
    "Invalid value provided for the {} parameter '{}'. "
    "Value must be a whole number from {} to {}."
)
INVALID_CHOICE_MSG = (
    "Invalid value provided for the {} parameter '{}'. "
    "Allowed values are: {}."
)
INVALID_BASE_URL_MSG = (
    "Invalid value provided for the configuration parameter 'Base URL'. "
    "Use an https URL like https://api-tenant.xdr.us.paloaltonetworks.com."
)
CONFIGURATION = "configuration"
ACTION_CONFIGURATION = "action configuration"
