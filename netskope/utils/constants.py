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
"""

"""Netskope CTE Plugin constants."""

REGEX_FOR_MD5 = r"^[0-9a-fA-F]{32}$"
REGEX_FOR_SHA256 = r"^[0-9a-fA-F]{64}$"
REGEX_FOR_URL = r"^(\*.?)?(https?:\/\/)?[a-zA-Z0-9]+(\.[a-zA-Z0-9]+)*\.[a-zA-Z]+(\/[\w]*)*$"  # noqa
REGEX_HOST = (
    # (?![\d.]+$) rejects an all-digit-and-dot value outright, so a
    # malformed IPv4-shaped string (e.g. "256.1.1.1", "1.2.3") can't slip
    # through as a "hostname" — it's forced onto the dedicated IPv4
    # alternative below, which validates each octet properly.
    r"^(?!:\/\/)(?![\d.]+$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$|"  # noqa
    r"^(?:(?:25[0-5]|(2[0-4]|1\d|[1-9]|)\d)\.){3}(?:25[0-5]|(?:2[0-4]|1\d|[1-9]|)\d)$"  # noqa
)
REGEX_FOR_DOMAIN = r"^(?!.{254})(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63})$"
REGEX_FOR_IPV4_RANGE = (
    r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)'  # noqa
    r'-'
    r'(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'  # noqa
)
DESTINATION_PROFILE_EXACT_MATCH_PATTERN = (
    r'^'
    r'(?:'
        r'CIDR:(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/(?:[0-9]|[12][0-9]|3[0-2])(?::[0-9]{1,5})?(?://[^\s]*|/[^\s]*|\?[^\s]*)?'  # noqa IPv4 CIDR
        r'|'
        r'RANGE:(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)-(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?::[0-9]{1,5})?(?://[^\s]*|/[^\s]*|\?[^\s]*)?'  # noqa
        r'|'
        r'(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?::[0-9]{1,5})?(?://[^\s]*|/[^\s]*|\?[^\s]*)?'  # noqa
        r'|'
        r'\*\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z]{2,}(?::[0-9]{1,5})?(?://[^\s]*|/[^\s]*|\?[^\s]*)?'  # noqa
        r'|'
        r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?::[0-9]{1,5})?(?://[^\s]*|/[^\s]*|\?[^\s]*)?'  # noqa
    r')'
    r'$'
)
BATCH_SIZE = 10000
MAX_PUSH_INDICATORS = 300000
MAX_PUSH_HOSTS = 500
MAX_QUERY_INDICATORS = 500
URLS = {
    "V2_URL_LIST": "{}/api/v2/policy/urllist",
    "V2_URL_LIST_DEPLOY": "{}/api/v2/policy/urllist/deploy",
    "V1_FILEHASH_LIST": "{}/api/v1/updateFileHashList",
    "V2_URL_LIST_REPLACE": "{}/api/v2/policy/urllist/{}/replace",
    "V2_URL_LIST_APPEND": "{}/api/v2/policy/urllist/{}/append",
    "V2_DESTINATION_PROFILE": "{}/api/v2/profiles/destinations",
    "V2_DESTINATION_PROFILE_BY_ID": "{}/api/v2/profiles/destinations/{}",
    "V2_DESTINATION_PROFILE_VALUES": (
        "{}/api/v2/profiles/destinations/{}/values"
    ),
    "V2_DESTINATION_PROFILE_DEPLOY": "{}/api/v2/profiles/destinations/deploy",
    "V2_DNS_PROFILE": "{}/api/v2/profiles/dns",
    "V2_DNS_PROFILE_BY_ID": "{}/api/v2/profiles/dns/{}",
    "V2_DNS_DOMAIN_CATEGORIES": "{}/api/v2/profiles/dns/domaincategories",
    "V2_DNS_RECORD_TYPES": "{}/api/v2/profiles/dns/recordtypes",
    "V2_PRIVATE_APP": "{}/api/v2/steering/apps/private",
    "V2_PRIVATE_APP_PATCH": "{}/api/v2/steering/apps/private/{}",
    "V2_PUBLISHER": "{}/api/v2/infrastructure/publishers",
    "V2_RETROHUNT_HASH_INFO": "{}/api/v2/nsiq/retrohunt/ioc/getinfo",
    "V2_NETWORK_PROFILE": "{}/api/v2/profiles/networks",
    "V2_NETWORK_PROFILE_BY_ID": "{}/api/v2/profiles/networks/{}",
    "V2_NETWORK_PROFILE_DEPLOY": "{}/api/v2/profiles/networks/deploy",
}
MODULE_NAME = "CTE"
PLUGIN_NAME = "Netskope Threat Exchange"
PLUGIN_VERSION = "2.7.0"
BYTES_TO_MB = 1024 * 1024
# Retraction Constant
RETRACTION = "Retraction"

MAX_RETRIES = 4
DEFAULT_SLEEP_TIME = 60
MAX_INITIAL_RANGE = 365
MAXIMUM_CE_VERSION = "5.1.2"
PRIVATE_APP_TAG_MAX_LENGTH = 30
MAX_PROFILE_NAME_LENGTH = 100
MAX_PROFILE_DESC_LENGTH = 200
MAX_DNS_PROFILE_NAME_LENGTH = 255
MAX_DNS_PROFILE_DESC_LENGTH = 255
DNS_PROFILE_PAYLOAD_LIMIT = 16 * 1024 * 1024
# Validated against the API: bodies up to 16,776,706 bytes are
# accepted and bodies at 16,777,572 are rejected. 1 KiB of margin
# below the empirically proven-good size leaves room for any small
# client/server byte-counting variance without giving up capacity.
DNS_PROFILE_PAYLOAD_SAFETY_BUFFER = 1024
# The DNS Profile Size action parameter (in MB) can only be lowered below
# this maximum, because the limit is the API request body size.
DEFAULT_DNS_PROFILE_SIZE_MB = DNS_PROFILE_PAYLOAD_LIMIT // BYTES_TO_MB
MAX_DNS_PROFILE_SIZE_MB = DEFAULT_DNS_PROFILE_SIZE_MB

# Destination profile request body limit, for the create (POST) and the
# PATCH of one profile (by id): 10 MiB (413 above it). The profile itself
# holds about 10.4 million characters of values; the tenant refuses more
# with a limit error (403).
DESTINATION_PROFILE_PAYLOAD_LIMIT = 10 * 1024 * 1024
DESTINATION_PROFILE_PAYLOAD_SAFETY_BUFFER = 1024
# The destination profile values endpoint takes at most this many values
# in one append/remove call.
DESTINATION_PROFILE_VALUES_PER_APPEND = 10

# Default limits. Each one can be changed by the user in the action
# parameters, because Netskope can change them for a tenant.
DEFAULT_URL_LIST_COUNT_LIMIT = MAX_PUSH_INDICATORS
# URL List retraction writes the list again without the retracted values.
# It uses the URL List maximum, never the action's limits.
MAX_URL_LIST_RETRACTION_SIZE_MB = 7
DEFAULT_FILE_HASH_COUNT_LIMIT = MAX_PUSH_INDICATORS
DEFAULT_PRIVATE_APP_HOST_LIMIT = MAX_PUSH_HOSTS
DESTINATION_PROFILE_EXACT_TOTAL_LIMIT = 300000  # All profiles, Exact and RegEx
DESTINATION_PROFILE_EXACT_PER_PROFILE_LIMIT = 100000  # One exact profile
DESTINATION_PROFILE_REGEX_TOTAL_LIMIT = 1000  # All regex-type profiles
NETWORK_PROFILE_PER_PROFILE_LIMIT = 20000  # One network profile
NETWORK_PROFILE_TENANT_TOTAL_LIMIT = 300000  # All network profiles

# Network Profile (Add to Network Profile action).
# The number of network profiles a tenant can hold is not checked by the
# plugin. The tenant refuses the create when it is reached, and the
# roll-over stops there.
MAX_NETWORK_PROFILE_NAME_LENGTH = 150
# Roll-over profiles are named "<name> 2", "<name> 3" ... A name must leave
# room for this many characters (a space and up to 3 digits).
NETWORK_PROFILE_ROLL_OVER_SUFFIX_LENGTH = 4
# 'Skip Excess IPs' values.
SKIP_EXCESS_IPS_OPTIONS = {"Yes": "Yes", "No": "No"}
# Phrases in an error body that mean the tenant refused because it already
# has its most network profiles (not because a profile has too many
# values). Matched in lower case with re.search.
NETWORK_PROFILE_COUNT_ERROR_PATTERNS = [
    r"more than\s+\d+\s+(?:\w+\s+)?profiles\b",
    r"\bprofiles\s+in\s+a\s+tenant\b",
    r"\bnumber\s+of\s+(?:\w+\s+)?profiles\b",
]
MAX_NETWORK_PROFILE_DESC_LENGTH = 200
NETWORK_PROFILE_NAME_FORBIDDEN_CHARS = ['"', ";"]
# Longest value (address, CIDR, range or comment) a profile accepts.
MAX_NETWORK_PROFILE_VALUE_LENGTH = 80
# Create/by-id request body limit, with a safety buffer.
NETWORK_PROFILE_PAYLOAD_LIMIT = 10 * 1024 * 1024
NETWORK_PROFILE_PAYLOAD_SAFETY_BUFFER = 1024
# Status of a network profile that is staged for deletion. Never write to
# or deploy such a profile: deploying it applies the delete.
NETWORK_PROFILE_STATUS_PENDING_DELETE = "pending-delete"
# A value that starts with one of these is a comment. It matches no
# traffic, but it still uses a value slot on the profile.
NETWORK_PROFILE_COMMENT_PREFIXES = ("#", ";")
# Written to a profile that a retraction would leave empty. It is a
# comment, so the profile matches no traffic.
NETWORK_PROFILE_EMPTY_PLACEHOLDER = "# Empty Profile"

# Words in an API error body that mean a tenant limit was reached. Matched
# in lower case.
LIMIT_ERROR_MARKERS = [
    "maximum number",
    "limit exceeded",
    "limit has been reached",
    "limit reached",
    "profile limit",
    "cannot have more than",
]

# Sanitize Protocol (Destination Profile action). The keys are the stored
# values, the values are the labels shown in the UI.
SANITIZE_PROTOCOL_ANY = "any"
SANITIZE_PROTOCOL_CUSTOM = "custom"
SANITIZE_PROTOCOL_OPTIONS = {
    "http": "HTTP",
    "https": "HTTPS",
    "ftp": "FTP",
    "ftps": "FTPS",
    "sftp": "SFTP",
    "ws": "WS",
    "wss": "WSS",
    "ssh": "SSH",
    "telnet": "TELNET",
    "ldap": "LDAP",
    "ldaps": "LDAPS",
    "smb": "SMB",
    "rdp": "RDP",
    SANITIZE_PROTOCOL_ANY: "Any",
    SANITIZE_PROTOCOL_CUSTOM: "Custom Protocol",
}
# URL scheme grammar (RFC 3986): a letter, then letters, digits, "+", "." or
# "-". Used to validate custom protocol names.
REGEX_FOR_URL_SCHEME = r"^[A-Za-z][A-Za-z0-9+.\-]*$"
# "Any" option: a protocol of any name at the start of the value, followed
# by "://". The name follows the URL scheme grammar above, so a "://" later
# in the value (for example in a query string) is never matched.
REGEX_FOR_ANY_PROTOCOL_PREFIX = r"^[A-Za-z][A-Za-z0-9+.\-]*://"

DUPLICATE_FILE_HASH_REQUEST = "Duplicate request, no change in file hashes"
PENDING_CHANGES_DETECTED = (
    "non-interactive operation on pending profile is not allowed"
)
RETRY_ERROR_MSG = (
    "Received exit code {status_code}, {error_reason} "
    "while {logger_msg}. Retrying after {wait_time} "
    "seconds. {retry_remaining} retries remaining."
)
NO_MORE_RETRIES_ERROR_MSG = (
    "Received exit code {status_code}, API rate limit "
    "exceeded while {logger_msg}. Max retries for rate "
    "limit handler exceeded hence returning status "
    "code {status_code}."
)
VALIDATION_ERROR_MSG = "Validation error occurred. "
INVALID_VALUE_ERROR_MESSAGE = " Allowed values are '{allowed_values}'"
EMPTY_ERROR_MESSAGE = "{field_name} is a required {parameter_type} parameter."
TYPE_ERROR_MESSAGE = (
    "Invalid value provided for the {parameter_type} parameter '{field_name}'."
)
ENABLE_TAGGING_OPTIONS = {
    "yes": "Yes",
    "no": "No",
}
ENABLE_POLLING_OPTIONS = {
    "Yes": "Yes",
    "No": "No",
}
TYPES_OF_THREATS_OPTIONS = {
    "MD5": "MD5",
    "SHA256": "SHA256",
    "URL": "URL",
}
URL_LIST_TYPE_OPTIONS = {
    "Exact": "Exact",
    "Regex": "Regex",
}
PROTOCOL_OPTIONS = {
    "UDP": "UDP",
    "TCP": "TCP",
}
USE_PUBLISHER_OPTIONS = {
    False: "No",
    True: "Yes",
}
MATCH_TYPE_OPTIONS = {
    "insensitive": "Exact (Case Insensitive)",
    "sensitive": "Exact (Case Sensitive)",
    "regex": "RegEx"
}
DNS_PROFILE_ACTION_TYPE_OPTIONS = {
    "add_to_allow_list": "Add to Domain Allowlist",
    "add_to_block_list": "Add to Domain Blocklist",
}
BLOCK_ALL_EXCEPT_ALLOW_LIST_OPTIONS = {
    "True": "Yes",
    "False": "No",
}
CUSTOM_SEPARATOR = "()"
