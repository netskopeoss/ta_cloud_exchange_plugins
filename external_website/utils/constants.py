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

CTE Web Page IOC Scraper Plugin constants.
"""

MODULE_NAME = "CTE"
PLATFORM_NAME = "Web Page IOC Scraper"
PLUGIN_VERSION = "2.1.0"
MAX_API_CALLS = 4
DEFAULT_WAIT_TIME = 60
DEFAULT_BATCH_SIZE = 5000
THREAT_TYPES = [
    "sha256",
    "md5",
    "url",
    "domain",
    "ipv4",
    "ipv6",
    "ipv4_cidr",
    "ipv6_cidr",
]
THREAT_TYPES_LABELS = [
    "SHA256",
    "MD5",
    "URL",
    "Domain",
    "IPv4",
    "IPv6",
    "IPv4 CIDR",
    "IPv6 CIDR",
]
IOC_TYPE_DISPLAY_NAMES = {
    "sha256": "SHA256",
    "md5": "MD5",
    "url": "URL",
    "domain": "DOMAIN",
    "ipv4": "IPV4",
    "ipv6": "IPV6",
    "ipv4_cidr": "IPv4 CIDR",
    "ipv6_cidr": "IPv6 CIDR",
}
RETRACTION_IOC_TAG = "IOC(s) Retraction"
RETRACTION = "[Retraction]"
FILE_TYPES = ["plain_text", "json", "xml", "html"]
FILE_TYPES_LABELS = ["Plain Text", "JSON", "XML", "HTML"]
VALIDATION_ERROR_MESSAGE = "Validation error occurred."

# Source types. Existing configurations without "source_type" are Public.
SOURCE_TYPE_PUBLIC = "public"
SOURCE_TYPE_GITHUB = "github_private"
SOURCE_TYPE_GITEA = "gitea_private"
SOURCE_TYPES = [SOURCE_TYPE_PUBLIC, SOURCE_TYPE_GITHUB, SOURCE_TYPE_GITEA]
SOURCE_TYPES_LABELS = [
    "Public Website",
    "Private Repository - GitHub",
    "Private Repository - Gitea",
]
PRIVATE_SOURCE_TYPES = [SOURCE_TYPE_GITHUB, SOURCE_TYPE_GITEA]
PRIVATE_SOURCE_PLATFORM_NAMES = {
    SOURCE_TYPE_GITHUB: "GitHub",
    SOURCE_TYPE_GITEA: "Gitea",
}

# "Use CE Proxy" configuration parameter. Configurations saved before the
# parameter existed use the CE proxy ("yes"), as before.
USE_PROXY_YES = "yes"
USE_PROXY_NO = "no"
USE_PROXY_VALUES = [USE_PROXY_YES, USE_PROXY_NO]
USE_PROXY_LABELS = ["Yes", "No"]
# "Enable Tagging" (Gitea IOC Records). Configurations saved before the
# parameter existed keep applying the "tags" field of the records.
ENABLE_TAGGING_YES = "yes"
ENABLE_TAGGING_NO = "no"
ENABLE_TAGGING_VALUES = [ENABLE_TAGGING_YES, ENABLE_TAGGING_NO]
ENABLE_TAGGING_LABELS = ["Yes", "No"]
# "proxies" value used when "Use CE Proxy" is "No". Empty values make requests
# connect directly. They also override the HTTP(S)_PROXY environment
# variables that CE sets in its processes when a proxy is configured, which
# would otherwise apply to every request.
NO_PROXY_SETTINGS = {"http": "", "https": ""}
USE_PROXY_RESOLUTION = (
    " If the URL is on an internal server that cannot be reached through "
    "the proxy, set 'Use CE Proxy' to 'No' in this configuration."
)

# Parsing methods. "IOC Records" is selectable only for Gitea sources.
PARSING_METHOD_IOC_RECORDS = "ioc_records"
PARSING_METHOD_PATTERN = "pattern_extraction"
PARSING_METHODS = [PARSING_METHOD_IOC_RECORDS, PARSING_METHOD_PATTERN]
PARSING_METHODS_LABELS = ["IOC Records (JSON)", "Pattern Extraction"]

# Public Website validation timeout in seconds, as (connect, read).
# Validation runs in the CE API process, which has no default request
# timeout, so a server that never answers would block the CE API.
# Public pulls run in CE workers, which apply the CE default timeout.
PUBLIC_SOURCE_VALIDATION_TIMEOUT = (10, 30)

# Private repository request settings.
PRIVATE_SOURCE_VALIDATION_TIMEOUT = 30
PRIVATE_SOURCE_PULL_TIMEOUT = 60
GITEA_AUTH_HEADER_FORMAT = "token {token}"
GITHUB_AUTH_HEADER_FORMAT = "Bearer {token}"
# Returns raw file content from the GitHub contents API. Ignored by
# raw.githubusercontent.com.
GITHUB_RAW_ACCEPT_HEADER = "application/vnd.github.raw+json"
GITHUB_WEB_HOSTS = ["github.com", "www.github.com"]
# Query parameters that carry credentials. Rejected in private source URLs
# and masked whenever a URL is logged.
SENSITIVE_QUERY_PARAMS = [
    "token",
    "access_token",
    "private_token",
    "api_key",
    "apikey",
]
MASKED_VALUE = "****"

# IOC Records (customer record structure) parsing.
IOC_RECORD_VALUE_KEY = "value"
IOC_RECORD_TYPE_KEY = "type"
# Optional record fields, keyed by CE Indicator field. The first listed key
# present in a record is used. Missing, null or empty fields keep the CE
# default; invalid values are ignored (the IOC is still stored) and logged.
# test, safe, active, sharedWith and retracted are managed by CE core and
# are never read from the feed.
IOC_RECORD_OPTIONAL_FIELDS = {
    "severity": ["severity"],
    "comments": ["comment", "comments"],
    "reputation": ["reputation"],
    "tags": ["tags"],
    "firstSeen": ["firstSeen", "first_seen"],
    "lastSeen": ["lastSeen", "last_seen"],
    "expiresAt": ["expiresAt", "expires_at"],
    "extendedInformation": ["extendedInformation", "extended_information"],
}
IOC_RECORD_DATETIME_FIELDS = ["firstSeen", "lastSeen", "expiresAt"]
IOC_RECORD_REPUTATION_MIN = 1
IOC_RECORD_REPUTATION_MAX = 10
# CE tag names are limited to 500 characters (TagIn model).
IOC_RECORD_TAG_MAX_LENGTH = 500
IOC_RECORD_TAG_COLOR = "#ED3347"
# Declared types in the IP family are re-classified from the value, so
# a CIDR declared as "ipv4" is stored as IPv4 CIDR. CE core drops values
# that do not match their indicator type.
IOC_RECORD_IP_FAMILY_TYPES = ["ipv4", "ipv6", "ipv4_cidr", "ipv6_cidr", "cidr"]
IOC_RECORD_SUPPORTED_TYPES = IOC_RECORD_IP_FAMILY_TYPES + [
    "domain",
    "url",
    "sha256",
    "md5",
]
IOC_RECORD_SEVERITIES = ["unknown", "low", "medium", "high", "critical"]
IOC_RECORD_SKIP_REASONS = {
    "malformed": "not a JSON object",
    "invalid_value": "invalid or empty value",
    "unsupported_type": "unsupported type",
    "not_selected": (
        'type not selected in "Type of Threat data to pull"'
    ),
    "duplicate": "duplicate value",
    "error": "processing error",
}
IOC_RECORD_SAMPLE_SIZE = 5
IOC_RECORD_LOG_TRUNCATE_LENGTH = 300
# IPv6 addresses and CIDR ranges are matched against tokens, not the whole
# response. In a plain text response the value can be attached to markup or
# punctuation: '"2001:db8::1",' (JSON), '<td>2001:db8::1</td>' (HTML/XML),
# 'ip=2001:db8::1', '[2001:db8::1]:443' or '2001:db8::1,' (CSV). The
# response is split on whitespace and on these characters, none of which
# can occur in an IPv6 value.
IPV6_TOKEN_REGEX = r"[^\s\"'`,;=|<>()\[\]{}]+"
# Stripped from both ends of a token, e.g. '2001:db8::/32.' at the end of a
# sentence.
IPV6_TOKEN_STRIP_CHARS = "."
# Longest valid IPv6 CIDR: ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128.
# Longer tokens are skipped before IPV6_CIDR_REGEX runs, whose matching time
# grows with the square of the token length.
IPV6_CIDR_MAX_LENGTH = 49
# A CIDR IOC must use a numeric prefix length. Netmask and hostmask notation
# (10.0.0.0/255.0.0.0, 10.0.0.0/0.0.0.255) is rejected.
CIDR_PREFIX_LENGTH_REGEX = r"[^/\s]+/\d{1,3}"
# Smallest prefix length accepted for a CIDR IOC, per IP version. A /0
# range (0.0.0.0/0, ::/0) covers every address. It appears in firewall and
# cloud documentation ("allowed 0.0.0.0/0") but is never an IOC, and
# sharing it to a block list would block all traffic.
MIN_CIDR_PREFIX_LENGTH = {4: 1, 6: 1}
SHA256_FULL_REGEX = r"[A-Fa-f0-9]{64}"
MD5_FULL_REGEX = r"[A-Fa-f0-9]{32}"

SHA256_REGEX = r"\b[a-fA-F0-9]{64}\b"
MD5_REGEX = r"\b[a-fA-F\d]{32}\b"
IPV4_REGEX = r"(?<![:\/\.\d])\b(?:\d{1,3}\.){3}\d{1,3}\b\/*?(?![:\/\.\dA-Za-z])"  # noqa: E501
IPV6_REGEX = (  # noqa: E501
    r"^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
    r"|([0-9a-fA-F]{1,4}:){1,7}:"
    r"|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
    r"|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}"
    r"|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}"
    r"|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}"
    r"|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}"
    r"|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})"
    r"|:((:[0-9a-fA-F]{1,4}){1,7}|:)"
    r"|([0-9a-fA-F]{1,4}:){1,7}:)(\/*)?$"
)
# The lookahead accepts a period that is not followed by a digit, such as a
# sentence-ending period ("Block 10.0.0.0/8.") or a file extension
# ("10.0.0.0/8.txt"), but rejects values such as 10.0.0.0/8.5.
IPV4_CIDR_REGEX = (  # noqa: E501
    r"(?<![:\/\.\w])(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}(?![\/\w]|\.\d)"
)
IPV6_CIDR_REGEX = r"^[0-9a-fA-F:]*:[0-9a-fA-F:.]*\/\d{1,3}$"
RESPONSE_LIST_REGEX = r"[^\s]+"
DOMAIN_REGEX = (  # noqa: E501
    r"^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}"
)
DOMAIN_REGEX_2 = (  # noqa: E501
    r"(?<!-)(?<![:\/\w.])(?:\*\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}"
    r"|(?<!\*)[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})"
    r"(?::(?:6553[0-5]|655[0-2]\d|65[0-4]\d{2}|6[0-4]\d{3}"
    r"|[1-5]\d{4}|\d{1,4}))?(?:\/)?(?![:\/\w])"
)
