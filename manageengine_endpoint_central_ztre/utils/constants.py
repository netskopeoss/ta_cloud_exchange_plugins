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

CRE ManageEngine Endpoint Central Plugin constants module.
"""

MODULE_NAME = "CRE"
PLATFORM_NAME = "ManageEngine Endpoint Central"
PLUGIN_NAME = "ManageEngine Endpoint Central"
PLUGIN_VERSION = "1.0.0"

# Retries and back off. Endpoint Central returns no rate limit header
# of any kind, so exponential back off is the primary strategy and a
# Retry-After header is honoured only when one happens to be present.
MAX_API_CALLS = 4
DEFAULT_WAIT_TIME = 60
MAX_RETRY_AFTER = 300
BACKOFF_FACTOR = 2

# Page sizes, one per API family. See the known-behaviour guide for
# how each was verified. These are the built-in defaults, used unless
# 'Configure Pagination Limits' is 'Yes' and the matching configuration
# parameter overrides them (see PAGE_SIZE_CONFIG_MAP below).
SOM_PAGE_SIZE = 1000
PATCH_REPORT_PAGE_SIZE = 1000
VULNERABILITY_PAGE_SIZE = 500
MISCONFIGURATION_PAGE_SIZE = 500
PROHIBITED_SOFTWARE_PAGE_SIZE = 1000
EDR_PAGE_SIZE = 1000
MDM_PAGE_SIZE = 1000
# Stops a paginator that never reports an end.
MAX_PAGES = 10000

# Valid range for every page-size override parameter.
MIN_PAGE_SIZE = 1
MAX_PAGE_SIZE = 1000

# Vulnerability Pull Page Size and Misconfiguration Pull Page Size
# each drive a /dcapi/threats/systemreport/* endpoint that rejects
# anything above 500.
THREAT_MAX_PAGE_SIZE = 500

# Batch sizes for the bulk action calls. See the known-behaviour guide
# for how each was verified.
CUSTOM_FIELD_BATCH_SIZE = 100
ISOLATION_BATCH_SIZE = 50
GROUP_MEMBER_BATCH_SIZE = 100

# Parameter type labels used in validation messages.
CONFIGURATION = "configuration"
ACTION = "action"

DEVICES_ENTITY = "Devices"
SUPPORTED_ENTITIES = [DEVICES_ENTITY]

# ----------------------------------------------------------------------
# Configuration parameters
# ----------------------------------------------------------------------

CONFIG_REGION = "region"
CONFIG_CUSTOM_BASE_URL = "custom_base_url"
CONFIG_CUSTOM_ACCOUNTS_URL = "custom_accounts_url"
CONFIG_CLIENT_ID = "client_id"
CONFIG_CLIENT_SECRET = "client_secret"
CONFIG_AUTH_CODE = "auth_code"
CONFIG_ADDITIONAL_DETAILS = "fetch_additional_details"
CONFIG_LIVE_ONLY = "live_only"
CONFIG_CONFIGURE_PAGINATION_LIMITS = "configure_pagination_limits"
CONFIG_DEVICE_PULL_PAGE_SIZE = "device_pull_page_size"
CONFIG_EDR_PULL_PAGE_SIZE = "edr_pull_page_size"
CONFIG_MDM_PULL_PAGE_SIZE = "mdm_pull_page_size"
CONFIG_VULNERABILITY_PULL_PAGE_SIZE = "vulnerability_pull_page_size"
CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE = "misconfiguration_pull_page_size"
CONFIG_PATCH_COMPLIANCE_PULL_PAGE_SIZE = "patch_compliance_pull_page_size"
CONFIG_PROHIBITED_SOFTWARE_PULL_PAGE_SIZE = (
    "prohibited_software_pull_page_size"
)

CONFIG_FIELD_LABELS = {
    CONFIG_REGION: "ManageEngine Endpoint Central Region",
    CONFIG_CUSTOM_BASE_URL: "Custom Endpoint Central URL",
    CONFIG_CUSTOM_ACCOUNTS_URL: "Custom Accounts Server URL",
    CONFIG_CLIENT_ID: "Client ID",
    CONFIG_CLIENT_SECRET: "Client Secret",
    CONFIG_AUTH_CODE: "Auth Code",
    CONFIG_ADDITIONAL_DETAILS: "Fetch Additional Details",
    CONFIG_LIVE_ONLY: "Pull Only Live Computers",
    CONFIG_CONFIGURE_PAGINATION_LIMITS: "Configure Pagination Limits",
    CONFIG_DEVICE_PULL_PAGE_SIZE: "Device Pull Page Size",
    CONFIG_EDR_PULL_PAGE_SIZE: "EDR Device Pull Page Size",
    CONFIG_MDM_PULL_PAGE_SIZE: "MDM Data Pull Page Size",
    CONFIG_VULNERABILITY_PULL_PAGE_SIZE: "Vulnerability Pull Page Size",
    CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE: (
        "Misconfiguration Pull Page Size"
    ),
    CONFIG_PATCH_COMPLIANCE_PULL_PAGE_SIZE: (
        "Patch Compliance Pull Page Size"
    ),
    CONFIG_PROHIBITED_SOFTWARE_PULL_PAGE_SIZE: (
        "Prohibited Software Pull Page Size"
    ),
}

# One row per overridable page-size parameter: its configuration key
# and the built-in default to fall back to when 'Configure Pagination
# Limits' is 'No', or the override is missing/invalid.
PAGE_SIZE_CONFIG_MAP = (
    (CONFIG_DEVICE_PULL_PAGE_SIZE, SOM_PAGE_SIZE),
    (CONFIG_EDR_PULL_PAGE_SIZE, EDR_PAGE_SIZE),
    (CONFIG_MDM_PULL_PAGE_SIZE, MDM_PAGE_SIZE),
    (CONFIG_VULNERABILITY_PULL_PAGE_SIZE, VULNERABILITY_PAGE_SIZE),
    (CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE, MISCONFIGURATION_PAGE_SIZE),
    (CONFIG_PATCH_COMPLIANCE_PULL_PAGE_SIZE, PATCH_REPORT_PAGE_SIZE),
    (
        CONFIG_PROHIBITED_SOFTWARE_PULL_PAGE_SIZE,
        PROHIBITED_SOFTWARE_PAGE_SIZE,
    ),
)

# Endpoint Central Cloud runs in nine data centres, each on its own
# domain, and a refresh token is only accepted by the Zoho accounts
# server of the same data centre. The region parameter picks a row,
# and both URLs are read from it, so the two can never be paired
# wrongly. One row per data centre: name, region value, Endpoint
# Central URL, Zoho accounts server.
DATA_CENTRES = (
    (
        "United States",
        "us",
        "https://endpointcentral.manageengine.com",
        "https://accounts.zoho.com",
    ),
    (
        "Europe",
        "eu",
        "https://endpointcentral.manageengine.eu",
        "https://accounts.zoho.eu",
    ),
    (
        "India",
        "in",
        "https://endpointcentral.manageengine.in",
        "https://accounts.zoho.in",
    ),
    (
        "Australia",
        "au",
        "https://endpointcentral.manageengine.com.au",
        "https://accounts.zoho.com.au",
    ),
    (
        "China",
        "cn",
        "https://endpointcentral.manageengine.cn",
        "https://accounts.zoho.cn",
    ),
    (
        "Japan",
        "jp",
        "https://endpointcentral.manageengine.jp",
        "https://accounts.zoho.jp",
    ),
    (
        # Zoho hosts the Canadian accounts server on
        # zohocloud.ca, not on zoho.ca as the Endpoint Central
        # data centre table prints it.
        "Canada",
        "ca",
        "https://endpointcentral.manageengine.ca",
        "https://accounts.zohocloud.ca",
    ),
    (
        "United Kingdom",
        "uk",
        "https://endpointcentral.manageengine.uk",
        "https://accounts.zoho.uk",
    ),
    (
        "Saudi Arabia",
        "sa",
        "https://endpointcentral.manageengine.sa",
        "https://accounts.zoho.sa",
    ),
)

# The last choice of the region parameter. Selecting it reveals the
# two free text URL parameters, so a data centre added after this
# release can be configured without a plugin change.
CUSTOM_REGION_VALUE = "custom"

REGION_NAMES = {code: name for name, code, _, _ in DATA_CENTRES}
REGION_BASE_URLS = {code: base for _, code, base, _ in DATA_CENTRES}
REGION_ACCOUNTS_URLS = {
    code: accounts for _, code, _, accounts in DATA_CENTRES
}
ALLOWED_REGIONS = list(REGION_NAMES) + [CUSTOM_REGION_VALUE]

TOGGLE_YES = "Yes"
TOGGLE_NO = "No"
TOGGLE_VALUES = [TOGGLE_YES, TOGGLE_NO]

# Values of the 'Fetch Additional Details' multichoice parameter. Each
# one gates both an enrichment pull in update_records and the matching
# fields in get_entities.
DETAIL_PATCH_COMPLIANCE = "patch_compliance"
DETAIL_VULNERABILITIES = "vulnerabilities"
DETAIL_MISCONFIGURATIONS = "misconfigurations"
DETAIL_CUSTOM_FIELDS = "custom_fields"
DETAIL_FIREWALL = "firewall"
DETAIL_PROHIBITED_SOFTWARE = "prohibited_software"
DETAIL_USER_DETAILS = "user_details"
DETAIL_EDR = "edr"

ADDITIONAL_DETAIL_VALUES = [
    DETAIL_PATCH_COMPLIANCE,
    DETAIL_VULNERABILITIES,
    DETAIL_MISCONFIGURATIONS,
    DETAIL_CUSTOM_FIELDS,
    DETAIL_FIREWALL,
    DETAIL_PROHIBITED_SOFTWARE,
    DETAIL_USER_DETAILS,
    DETAIL_EDR,
]

DETAIL_LABELS = {
    DETAIL_PATCH_COMPLIANCE: "Patch Compliance",
    DETAIL_VULNERABILITIES: "Vulnerabilities",
    DETAIL_MISCONFIGURATIONS: "Misconfigurations",
    DETAIL_CUSTOM_FIELDS: "Custom Fields",
    DETAIL_FIREWALL: "Firewall",
    DETAIL_PROHIBITED_SOFTWARE: "Prohibited Software",
    DETAIL_USER_DETAILS: "User Details (MDM)",
    DETAIL_EDR: "EDR",
}

# ----------------------------------------------------------------------
# API endpoints
# ----------------------------------------------------------------------

TOKEN_ENDPOINT = "{accounts_url}/oauth/v2/token"

# The Auth Code is exchanged for an access token and a refresh
# token once, and the refresh token is kept in the plugin storage
# and used for every renewal after that. A Zoho grant code is
# single use, so the stored refresh token is the only thing that
# keeps the configuration working.
TOKEN_OPERATION_GENERATE = "generate"
TOKEN_OPERATION_REGENERATE = "regenerate"
GRANT_TYPE_AUTH_CODE = "authorization_code"
GRANT_TYPE_REFRESH_TOKEN = "refresh_token"

# Keys of the plugin storage.
STORAGE_ACCESS_TOKEN = "access_token"
STORAGE_REFRESH_TOKEN = "refresh_token"
STORAGE_CONFIG_HASH = "config_hash"
STORAGE_TOKEN_ISSUED_AT = "token_issued_at"

# The connectivity probe. It is the smallest authenticated call
# the product offers: no pagination, a handful of names in the
# body, and it needs only Common.READ, so a failure here is the
# token, the region or the tenant URL and nothing else.
SERVER_PROPERTIES_ENDPOINT = (
    "{base_url}/api/1.4/desktop/serverproperties"
)
SOM_COMPUTERS_ENDPOINT = "{base_url}/api/1.4/som/computers"
SYSTEM_COMPLIANCE_ENDPOINT = (
    "{base_url}/dcapi/patch/reports/systemCompliance"
)
HOST_VULNERABILITIES_ENDPOINT = (
    "{base_url}/dcapi/threats/systemreport/vulnerabilities"
)
HOST_MISCONFIGURATIONS_ENDPOINT = (
    "{base_url}/dcapi/threats/systemreport/systemmisconfigurations"
)
MISCONFIGURATION_CATALOG_ENDPOINT = (
    "{base_url}/dcapi/threats/systemmisconfigurations"
)
CUSTOM_FIELDS_ENDPOINT = (
    "{base_url}/dcapi/customFields/computers/{resource_id}"
)
FIREWALL_ENDPOINT = (
    "{base_url}/dcapi/inventory/computers/{resource_id}/firewall"
)
PROHIBITED_SOFTWARE_ENDPOINT = (
    "{base_url}/dcapi/inventory/viewData/prohibitedSW"
)
COMPUTERS_BY_SOFTWARE_ENDPOINT = (
    "{base_url}/dcapi/inventory/viewData/computersBySW"
)
EDR_DEVICES_ENDPOINT = "{base_url}/edr/api/view/devices"
EDR_BULK_ISOLATION_ENDPOINT = "{base_url}/edr/api/ai/devices/bulkIsolation"
MDM_DEVICES_ENDPOINT = "{base_url}/api/v1/mdm/devices"
MDM_GROUPS_ENDPOINT = "{base_url}/api/v1/mdm/groups"
MDM_GROUP_MEMBERS_ENDPOINT = (
    "{base_url}/api/v1/mdm/groups/{group_id}/members"
)
MDM_GROUP_MEMBER_ENDPOINT = (
    "{base_url}/api/v1/mdm/groups/{group_id}/members/{member_id}"
)
MODIFY_CUSTOM_COLUMN_VALUE_ENDPOINT = (
    "{base_url}/dcapi/customColumn/modifyCustomColumnValue"
)
ADD_CUSTOM_COLUMN_ENDPOINT = (
    "{base_url}/dcapi/customColumn/addCustomColumn"
)

# Mandatory query parameter on every MDM call. Without it the call
# fails with 400 COM00015 "Service parameter missing".
MDM_SERVICE_PARAM = {"service": "MDM"}

# Mandatory, and different per Inventory viewData grid.
PROHIBITED_SOFTWARE_TOOL_ID = "2181"
COMPUTERS_BY_SOFTWARE_TOOL_ID = "4202"

LIVE_STATUS_FILTER_LIVE = "1"

# ----------------------------------------------------------------------
# Accept and Content-Type media types
# ----------------------------------------------------------------------

ACCEPT_JSON = "application/json"
ACCEPT_ANY = "*/*"
ACCEPT_FIREWALL_INFO = "application/firewallInfo.v1+json"
ACCEPT_INVENTORY_GRID = "application/InventoryMobileAPI.v1+json"
ACCEPT_MODIFY_CUSTOM_COLUMN = "application/modifyCustomColumn.v1+json"
ACCEPT_ADD_CUSTOM_COLUMN = "application/addCustomColumnStatus.v1+json"
ACCEPT_UPDATE_CUSTOM_FIELD = "application/updateCustomFieldStatus.v1+json"

CONTENT_TYPE_JSON = "application/json"
CONTENT_TYPE_FORM = "application/x-www-form-urlencoded"
CONTENT_TYPE_ADD_CUSTOM_COLUMN = "application/customColumnDetails.v1+json"
CONTENT_TYPE_UPDATE_CUSTOM_FIELD = "application/updateCustomField.v1+json"

# Endpoint to Accept media type map. Every /dcapi/* endpoint has its
# own versioned media type and plain application/json returns 406 on
# the patch report and inventory endpoints, so the Accept header is
# resolved per request from this map instead of being hardcoded.
# The first fragment found in the request path wins, so the most
# specific fragments are listed first.
ENDPOINT_ACCEPT_RULES = (
    ("/dcapi/customColumn/modifyCustomColumnValue",
     ACCEPT_MODIFY_CUSTOM_COLUMN),
    ("/dcapi/customColumn/addCustomColumn", ACCEPT_ADD_CUSTOM_COLUMN),
    # The per host custom field write is the only path ending in
    # "/update".
    ("/update", ACCEPT_UPDATE_CUSTOM_FIELD),
    ("/firewall", ACCEPT_FIREWALL_INFO),
    ("/dcapi/inventory/viewData/", ACCEPT_INVENTORY_GRID),
    ("/dcapi/customFields/computers/", ACCEPT_ANY),
    ("/dcapi/patch/reports/", ACCEPT_ANY),
    ("/dcapi/threats/", ACCEPT_JSON),
    ("/api/1.4/", ACCEPT_JSON),
    ("/api/v1/mdm/", ACCEPT_JSON),
    ("/edr/", ACCEPT_JSON),
)
DEFAULT_ACCEPT_HEADER = ACCEPT_ANY

# ----------------------------------------------------------------------
# Entity field names
# ----------------------------------------------------------------------

FIELD_RESOURCE_ID = "Resource ID"
FIELD_SERIAL_NUMBER = "Serial Number"
FIELD_COMPUTER_NAME = "Computer Name"
FIELD_FQDN = "FQDN"
FIELD_MAC_ADDRESS = "MAC Address"
FIELD_IP_ADDRESS = "IP Address"
FIELD_DOMAIN = "Domain"
FIELD_OS_NAME = "OS Name"
FIELD_OS_VERSION = "OS Version"
FIELD_PLATFORM = "Platform"
FIELD_LIVE_STATUS = "Live Status"
FIELD_LOGGED_ON_USERS = "Logged-On Users"
FIELD_OWNER_EMAIL = "Owner Email"
FIELD_SEARCH_TAG = "Search Tag"
FIELD_MANAGED_STATUS = "Managed Status"

FIELD_PATCH_COMPLIANCE = "Patch Compliance (%)"
FIELD_PATCH_COMPLIANCE_STATUS = "Patch Compliance Status"

FIELD_OPEN_VULNERABILITIES = "Open Vulnerabilities"
FIELD_CRITICAL_VULNERABILITIES = "Critical Vulnerabilities"
FIELD_IMPORTANT_VULNERABILITIES = "Important Vulnerabilities"
FIELD_HIGHEST_CVSS = "Highest CVSS v3 Score"
FIELD_CVES = "CVEs"
FIELD_VULNERABLE_SOFTWARE = "Vulnerable Software"

FIELD_MISCONFIGURATION_COUNT = "Misconfiguration Count"
FIELD_MISCONFIGURATION_TITLES = "Misconfiguration Titles"

FIELD_CUSTOM_FIELDS = "Endpoint Central Custom Fields"

FIELD_DOMAIN_FIREWALL = "Domain Firewall Profile"
FIELD_PRIVATE_FIREWALL = "Private Firewall Profile"
FIELD_PUBLIC_FIREWALL = "Public Firewall Profile"
FIELD_EXTERNAL_FIREWALL_ENABLED = "External Firewall Enabled"
FIELD_EXTERNAL_FIREWALL_NAME = "External Firewall Name"

FIELD_PROHIBITED_SOFTWARE_COUNT = "Prohibited Software Installed Count"
FIELD_PROHIBITED_SOFTWARE = "Prohibited Software"

FIELD_USER_EMAIL = "User Email"
FIELD_MDM_USER_ID = "MDM User ID"
FIELD_MDM_DEVICE_ID = "MDM Device ID"

FIELD_ISOLATION_STATUS = "EDR Isolation Status"
FIELD_EDR_ALERTS_COUNT = "EDR Alerts Count"
FIELD_EDR_COMPONENT_ID = "EDR Component ID"

# Fields the core SOM pull always provides, mapped to their keys in
# the /api/1.4/som/computers response.
SOM_FIELD_MAPPING = {
    FIELD_RESOURCE_ID: {"key": "resource_id", "transformation": "string"},
    FIELD_SERIAL_NUMBER: {
        "key": "managedcomputerextn.service_tag",
        "transformation": "decode_serial_number",
    },
    FIELD_COMPUTER_NAME: {
        "key": "resource_name",
        "transformation": "clean_text",
    },
    FIELD_FQDN: {"key": "fqdn_name", "transformation": "clean_text"},
    FIELD_MAC_ADDRESS: {
        "key": "mac_address",
        "transformation": "split_comma_values",
    },
    FIELD_IP_ADDRESS: {
        "key": "ip_address",
        "transformation": "split_comma_values",
    },
    FIELD_DOMAIN: {
        "key": "domain_netbios_name",
        "transformation": "clean_text",
    },
    FIELD_OS_NAME: {"key": "os_name", "transformation": "clean_text"},
    FIELD_OS_VERSION: {"key": "os_version", "transformation": "clean_text"},
    FIELD_PLATFORM: {
        "key": "os_platform_name",
        "transformation": "clean_text",
    },
    FIELD_LIVE_STATUS: {
        "key": "computer_live_status",
        "transformation": "map_live_status",
    },
    FIELD_LOGGED_ON_USERS: {
        "key": "agent_logged_on_users",
        "transformation": "split_logged_on_users",
    },
    FIELD_OWNER_EMAIL: {
        "key": "owner_email_id",
        "transformation": "clean_text",
    },
    FIELD_SEARCH_TAG: {"key": "search_tag", "transformation": "clean_text"},
    FIELD_MANAGED_STATUS: {
        "key": "managed_status",
        "transformation": "map_managed_status",
    },
}

# systemCompliance report keys. Carries ResourceId directly, so no
# separate join is needed.
SYSTEM_COMPLIANCE_FIELD_MAPPING = {
    FIELD_PATCH_COMPLIANCE: {
        "key": "CompliancePercentage",
        "transformation": "percentage_to_int",
    },
    FIELD_PATCH_COMPLIANCE_STATUS: {
        "key": "ComplianceStatus",
        "transformation": "clean_text",
    },
}

FIREWALL_FIELD_MAPPING = {
    FIELD_DOMAIN_FIREWALL: {
        "key": "domainProfileStatus",
        "transformation": "clean_text",
    },
    FIELD_PRIVATE_FIREWALL: {
        "key": "privateProfileStatus",
        "transformation": "clean_text",
    },
    FIELD_PUBLIC_FIREWALL: {
        "key": "publicProfileStatus",
        "transformation": "clean_text",
    },
    FIELD_EXTERNAL_FIREWALL_ENABLED: {
        "key": "isExternalFirewallEnabled",
        "transformation": "clean_text",
    },
    FIELD_EXTERNAL_FIREWALL_NAME: {
        "key": "externalFirewallName",
        "transformation": "clean_text",
    },
}

MDM_DEVICE_FIELD_MAPPING = {
    FIELD_USER_EMAIL: {
        "key": "user.user_email",
        "transformation": "clean_text",
    },
    FIELD_MDM_USER_ID: {
        "key": "user.user_id",
        "transformation": "to_str_or_none",
    },
    FIELD_MDM_DEVICE_ID: {
        "key": "device_id",
        "transformation": "to_str_or_none",
    },
}

EDR_DEVICE_FIELD_MAPPING = {
    FIELD_ISOLATION_STATUS: {
        "key": "isolation_status",
        "transformation": "map_isolation_status",
        "default": "Not Isolated (Never Isolated)",
    },
    FIELD_EDR_ALERTS_COUNT: {
        "key": "device_alerts_count",
        "transformation": "alert_count_to_int",
    },
    FIELD_EDR_COMPONENT_ID: {
        "key": "component_id",
        "transformation": "to_str_or_none",
    },
}

# Fields each 'Fetch Additional Details' category adds to the Devices
# entity. get_entities() exposes a field only when its category is
# selected, so the schema matches what update_records populates.
CATEGORY_FIELDS = {
    DETAIL_PATCH_COMPLIANCE: [
        FIELD_PATCH_COMPLIANCE,
        FIELD_PATCH_COMPLIANCE_STATUS,
    ],
    DETAIL_VULNERABILITIES: [
        FIELD_OPEN_VULNERABILITIES,
        FIELD_CRITICAL_VULNERABILITIES,
        FIELD_IMPORTANT_VULNERABILITIES,
        FIELD_HIGHEST_CVSS,
        FIELD_CVES,
        FIELD_VULNERABLE_SOFTWARE,
    ],
    DETAIL_MISCONFIGURATIONS: [
        FIELD_MISCONFIGURATION_COUNT,
        FIELD_MISCONFIGURATION_TITLES,
    ],
    DETAIL_CUSTOM_FIELDS: [FIELD_CUSTOM_FIELDS],
    DETAIL_FIREWALL: [
        FIELD_DOMAIN_FIREWALL,
        FIELD_PRIVATE_FIREWALL,
        FIELD_PUBLIC_FIREWALL,
        FIELD_EXTERNAL_FIREWALL_ENABLED,
        FIELD_EXTERNAL_FIREWALL_NAME,
    ],
    DETAIL_PROHIBITED_SOFTWARE: [
        FIELD_PROHIBITED_SOFTWARE_COUNT,
        FIELD_PROHIBITED_SOFTWARE,
    ],
    DETAIL_USER_DETAILS: [
        FIELD_USER_EMAIL,
        FIELD_MDM_USER_ID,
        FIELD_MDM_DEVICE_ID,
    ],
    DETAIL_EDR: [
        FIELD_ISOLATION_STATUS,
        FIELD_EDR_ALERTS_COUNT,
        FIELD_EDR_COMPONENT_ID,
    ],
}

# ----------------------------------------------------------------------
# Value maps
# ----------------------------------------------------------------------

# The vendor's marker for "no value". It is used instead of null or 0
# on most string fields.
EMPTY_MARKERS = ("--", "-", "")

LIVE_STATUS_MAP = {
    "1": "Live",
    "2": "Down",
    "3": "Unknown",
}

MANAGED_STATUS_MAP = {
    "61": "Managed by DC",
    "62": "Not Managed by DC",
    "65": "Managed by SDP",
    "68": "Inactive State",
}

# Confirmed EDR isolation_status codes. A code outside this set is
# passed through as a raw string rather than guessed at. A missing or
# null value means isolation has never been performed on the device,
# handled via EDR_DEVICE_FIELD_MAPPING's "default" instead of an entry
# here.
ISOLATION_STATUS_MAP = {
    "1": "Quarantine In Progress",
    "2": "Quarantine Failed",
    "3": "Quarantine Active (Isolated)",
    "4": "Quarantine Unblock In Progress",
    "5": "Quarantine Unblock Failed (Still Isolated)",
    "6": "Not Isolated (Active)",
}

SEVERITY_CRITICAL = "Critical"
SEVERITY_IMPORTANT = "Important"

VULNERABILITY_SEVERITY_FIELDS = {
    SEVERITY_CRITICAL: FIELD_CRITICAL_VULNERABILITIES,
    SEVERITY_IMPORTANT: FIELD_IMPORTANT_VULNERABILITIES,
}

VULNERABILITY_STATUS_OPEN = "open"
MISCONFIGURATION_STATUS_OPEN = "open"

# ----------------------------------------------------------------------
# Actions
# ----------------------------------------------------------------------

ACTION_NO_ACTION = "generate"
ACTION_ISOLATE = "isolate"
ACTION_UPSERT_CUSTOM_FIELD = "upsert_custom_field"
ACTION_REMOVE_CUSTOM_FIELD = "remove_custom_field"
ACTION_DEVICE_GROUP = "device_group"
ACTION_USER_GROUP = "user_group"

SUPPORTED_ACTIONS = [
    ACTION_ISOLATE,
    ACTION_UPSERT_CUSTOM_FIELD,
    ACTION_REMOVE_CUSTOM_FIELD,
    ACTION_DEVICE_GROUP,
    ACTION_USER_GROUP,
    ACTION_NO_ACTION,
]

ACTION_LABELS = {
    ACTION_NO_ACTION: "No Action",
    ACTION_ISOLATE: "Network Quarantine / Unblock Device (EDR)",
    ACTION_UPSERT_CUSTOM_FIELD: "Add/Update Custom Field Value",
    ACTION_REMOVE_CUSTOM_FIELD: "Remove Custom Field Value",
    ACTION_DEVICE_GROUP: "Device Group Management (MDM)",
    ACTION_USER_GROUP: "User Group Management (MDM)",
}

PARAM_COMPONENT_ID = "component_id"
PARAM_ISOLATION_MODE = "isolation_mode"
PARAM_REMARKS = "remarks"
PARAM_RESOURCE_ID = "resource_id"
PARAM_CUSTOM_FIELD = "custom_field"
PARAM_NEW_FIELD_NAME = "new_field_name"
PARAM_DATA_TYPE = "data_type"
PARAM_SIZE = "size"
PARAM_IS_PII = "is_pii"
PARAM_CUSTOM_FIELD_VALUE = "custom_field_value"
PARAM_CUSTOM_FIELD_INTEGER_VALUE = "custom_field_integer_value"
PARAM_CUSTOM_FIELD_BOOLEAN_VALUE = "custom_field_boolean_value"
PARAM_DEVICE_ID = "device_id"
PARAM_USER_ID = "user_id"
PARAM_GROUP_OPERATION = "group_operation"
PARAM_TARGET_GROUP = "target_group"
PARAM_NEW_GROUP_NAME = "new_group_name"
PARAM_GROUP_DESCRIPTION = "group_description"
PARAM_RESET_MODE = "reset_mode"

ACTION_PARAM_LABELS = {
    PARAM_COMPONENT_ID: "EDR Component ID",
    PARAM_ISOLATION_MODE: "Operation",
    PARAM_REMARKS: "Remarks",
    PARAM_RESOURCE_ID: "Resource ID",
    PARAM_CUSTOM_FIELD: "Target Custom Field",
    PARAM_NEW_FIELD_NAME: "New Custom Field Name",
    PARAM_DATA_TYPE: "Custom Field Type",
    PARAM_SIZE: "Field Size",
    PARAM_IS_PII: "Mark as PII",
    PARAM_CUSTOM_FIELD_VALUE: "Value",
    PARAM_CUSTOM_FIELD_INTEGER_VALUE: "Integer Value",
    PARAM_CUSTOM_FIELD_BOOLEAN_VALUE: "Boolean Value",
    PARAM_DEVICE_ID: "MDM Device ID",
    PARAM_USER_ID: "MDM User ID",
    PARAM_GROUP_OPERATION: "Operation",
    PARAM_TARGET_GROUP: "Target Group",
    PARAM_NEW_GROUP_NAME: "New Group Name",
    PARAM_GROUP_DESCRIPTION: "Group Description",
    PARAM_RESET_MODE: "Reset To",
}

ISOLATION_MODE_QUARANTINE = "Network Quarantine"
ISOLATION_MODE_UNBLOCK = "Unblock Device"
ISOLATION_MODES = [ISOLATION_MODE_QUARANTINE, ISOLATION_MODE_UNBLOCK]

GROUP_OPERATION_ADD = "Add to group"
GROUP_OPERATION_REMOVE = "Remove from group"
GROUP_OPERATIONS = [GROUP_OPERATION_ADD, GROUP_OPERATION_REMOVE]

RESET_MODE_DEFAULT = "Default"
RESET_MODE_EMPTY = "Empty"
RESET_MODES = [RESET_MODE_DEFAULT, RESET_MODE_EMPTY]

DATA_TYPE_INTEGER = "INTEGER"
DATA_TYPE_BOOLEAN = "BOOLEAN"
# CHAR is deliberately not offered for creation: the live API rejects
# it (see the known behaviour guide). An existing CHAR field, created
# by an admin through the console, is still usable for writes.
DATA_TYPES = [DATA_TYPE_INTEGER, DATA_TYPE_BOOLEAN]

# Sentinels offered alongside the live choices, so one dropdown can
# either pick an existing object or create a new one.
CREATE_NEW_FIELD_VALUE = "create_new_field"
CREATE_NEW_FIELD_LABEL = "Create new field"
CREATE_NEW_GROUP_VALUE = "create_new_group"
CREATE_NEW_GROUP_LABEL = "Create new group"

# Separator packed between the parts of a choice value so the name and
# type are available at execution time without another API call.
CHOICE_VALUE_SEPARATOR = "^#*@$"

DEVICE_GROUP_TYPE = "6"
USER_GROUP_TYPE = "7"
ACTION_GROUP_TYPES = {
    ACTION_DEVICE_GROUP: DEVICE_GROUP_TYPE,
    ACTION_USER_GROUP: USER_GROUP_TYPE,
}

# The custom field table the plugin writes to. Computer View fields
# live in ManagedComputerCustomFields.
CUSTOM_FIELD_TABLE_NAME = "ManagedComputerCustomFields"
# A literal constant declaring what kind of id selectedResources
# holds. It is not the computer's name.
CUSTOM_FIELD_RESOURCE_NAME = "RESOURCE_ID"
# Endpoint Central's own placeholder for "no value configured" on a
# custom field's defaultValue (and on value, before anything has ever
# been written). Confirmed live on both an INTEGER and a BOOLEAN field
# created with no default in the request body. Never write this
# through as if it were real data.
CUSTOM_FIELD_NO_VALUE_SENTINEL = "--"

# Limits confirmed against the live API.
MAX_GROUP_NAME_LENGTH = 100
MAX_CUSTOM_FIELD_NAME_LENGTH = 50
MIN_CUSTOM_FIELD_SIZE = 1
MAX_CUSTOM_FIELD_SIZE = 1000
INTEGER_FIELD_MIN = -2147483648
INTEGER_FIELD_MAX = 2147483647
BOOLEAN_TRUE_VALUES = ("true", "1")
BOOLEAN_FALSE_VALUES = ("false", "0")
FORBIDDEN_GROUP_NAME_CHARS = ("<", ">", "&", '"', "'")

# ----------------------------------------------------------------------
# Message templates
# ----------------------------------------------------------------------

VALIDATION_ERROR_MESSAGE = "Validation error occurred."
EMPTY_ERROR_MESSAGE = (
    "Empty value provided for the '{field_name}' {parameter_type}"
    " parameter."
)
TYPE_ERROR_MESSAGE = (
    "Invalid value provided for the '{field_name}' {parameter_type}"
    " parameter."
)
INVALID_VALUE_ERROR_MESSAGE = (
    "Invalid value(s) {invalid_values} provided for the '{field_name}'"
    " {parameter_type} parameter. Allowed values are {allowed_values}."
)
UNMAPPED_CATEGORY_MESSAGE = (
    "Fetch additional option '{label}' is selected but its"
    " corresponding entity fields are not mapped, hence skipping the"
    " data pull for option '{label}'."
)
UNMAPPED_CATEGORY_RESOLUTION = (
    "If you want to pull data for option '{label}' then map any one"
    " of the following field(s) in the entity mappings of the"
    " {entity} entity: {fields}."
)
STATIC_FIELD_ERROR_MESSAGE = (
    "'{field_name}' contains the Source Field. Please select"
    " '{field_name}' from the Static Field dropdown only."
)
RETRY_ERROR_MSG = (
    "Received exit code {status_code}, {error_reason} while"
    " {logger_msg}. Retrying after {wait_time} seconds."
    " {retry_remaining} retries remaining."
)
NO_MORE_RETRIES_ERROR_MSG = (
    "Received exit code {status_code} while {logger_msg}. Max retries"
    " reached."
)
CLIENT_ERROR_MSG = "Received exit code {status_code}, HTTP Client Error."
SERVER_ERROR_MSG = "Received exit code {status_code}, HTTP Server Error."
GENERIC_ERROR_MSG = "Received exit code {status_code}, HTTP Error."

ERROR_MESSAGE_MAP = {
    400: "Received exit code 400, Bad Request.",
    401: "Received exit code 401, Unauthorized access.",
    403: "Received exit code 403, Forbidden.",
    404: "Received exit code 404, Resource not found.",
    406: "Received exit code 406, Not Acceptable.",
    409: "Received exit code 409, Conflict.",
    412: "Received exit code 412, Precondition Failed.",
    415: "Received exit code 415, Unsupported Media Type.",
    429: "Received exit code 429, Too Many Requests.",
}

RESOLUTION_MESSAGE_MAP = {
    400: (
        "Verify the region provided in the configuration parameters"
        " and check the logs for the API response."
    ),
    401: (
        "Verify the Client ID, Client Secret and Auth Code provided in"
        " the configuration parameters, and verify that the OAuth"
        " scopes listed in the plugin guide are granted."
    ),
    403: (
        "Verify permission for the Auth Code provided in the"
        " configuration parameters. The OAuth scopes listed in the"
        " plugin guide must be granted to the Self Client"
        " application."
    ),
    404: (
        "Verify the Endpoint Central URL provided in the configuration"
        " parameters."
    ),
    406: (
        "The endpoint was called with the wrong Accept media type."
        " Report this to Netskope support with the logs."
    ),
    409: "Check the logs for the API response.",
    412: "Check the logs for the API response.",
    415: (
        "The endpoint was called with the wrong Content-Type media"
        " type. Report this to Netskope support with the logs."
    ),
    429: (
        "Endpoint Central rate limited the plugin. Reduce the number of"
        " selected 'Fetch Additional Details' categories, or give the"
        " plugin its own technician account."
    ),
}

CLIENT_ERROR_RESOLUTION = (
    "Verify the configuration parameters provided and check the logs"
    " for the API response."
)
SERVER_ERROR_RESOLUTION = (
    "Verify that the Endpoint Central server is reachable and check the"
    " logs for the API response."
)
SCOPE_ERROR_MESSAGE = (
    "The OAuth token is missing a scope needed while {logger_msg}."
)
SCOPE_ERROR_RESOLUTION = (
    "Grant the OAuth scopes listed in the plugin guide to the Self"
    " Client application, then generate a new Auth Code and save the"
    " plugin configuration again."
)
TOKEN_ERROR_MESSAGE = (
    "Invalid Client ID, Client Secret or Auth Code provided, or the"
    " wrong region was selected."
)
TOKEN_ERROR_RESOLUTION = (
    "Verify the Client ID and Client Secret provided in the"
    " configuration parameters, and verify that the region matches"
    " the data center of the Endpoint Central tenant. An Auth Code"
    " can only be used once and expires within minutes of being"
    " generated, so generate a new one from the Self Client page of"
    " the Zoho API Console and save the configuration again."
)
REFRESH_TOKEN_MISSING_MESSAGE = (
    "The access token expired and no refresh token is held for this"
    " configuration, so it could not be renewed."
)
REFRESH_TOKEN_MISSING_RESOLUTION = (
    "Generate a new Auth Code from the Self Client page of the Zoho"
    " API Console and save the plugin configuration again. That"
    " exchanges it for a new refresh token."
)
RESOURCE_GONE_MESSAGE = (
    "Endpoint Central no longer has the computer with Resource ID"
    " '{resource_id}'."
)
NON_JSON_RESPONSE_MESSAGE = (
    "Endpoint Central returned a non JSON response while {logger_msg}."
)
CUSTOM_FIELD_CHOICES_ERROR_MESSAGE = (
    "Could not read the custom field definitions to build the"
    " 'Custom Field' action parameter choices."
)
CUSTOM_FIELD_CHOICES_ERROR_RESOLUTION = (
    "Check the API response in the logs. Only 'Create new field' is"
    " offered until this is resolved."
)
GROUP_CHOICES_ERROR_MESSAGE = (
    "Could not read the MDM groups to build the 'Target Group' action"
    " parameter choices."
)
GROUP_CHOICES_ERROR_RESOLUTION = (
    "Check the API response in the logs. Only 'Create new group' is"
    " offered until this is resolved."
)

# Error codes the plugin reacts to by name.
ERROR_CODE_RESOURCE_GONE = "20000"
ERROR_CODE_UNRESOLVED_RESOURCES = "USER0005"
ERROR_CODE_ALREADY_IN_GROUP = "GRP0001"
ERROR_CODE_FIELD_EXISTS = "GENERIC0013"
ERROR_CODE_INVALID_SCOPE = "INVALID_OAUTHSCOPE"

UNRESOLVED_RESOURCES_MESSAGE = (
    "Endpoint Central could not resolve one or more of the selected"
    " computers for this custom-field write."
)
VALUE_REQUIRED_FOR_TYPE_MESSAGE = (
    "The target custom field is of type {data_type}, so a value must"
    " be provided in the '{field_name}' action parameter."
)
VALUE_TYPE_MISMATCH_MESSAGE = (
    "Custom field '{field_name}' is of type {data_type} (max {size}"
    " characters); the supplied value is not valid for that type."
)
GROUP_EXISTS_MESSAGE = "A group named '{group_name}' already exists."
INTEGER_RANGE_MESSAGE = (
    "Value for an INTEGER field must be a whole number between"
    " -2147483648 and 2147483647."
)
BOOLEAN_VALUE_MESSAGE = (
    "Value for a BOOLEAN field must be true or false."
)
BOOLEAN_RESET_EMPTY_MESSAGE = (
    "Custom field '{field_name}' is of type BOOLEAN, which cannot be"
    " set to an empty value. Select 'Default' for Reset To instead."
)
GROUP_NAME_LENGTH_MESSAGE = (
    "Group name must be 100 characters or fewer."
)
GROUP_NAME_EMPTY_MESSAGE = "Group name cannot be empty."
GROUP_NAME_CHARS_MESSAGE = (
    "Group name cannot contain any of these characters: < > & \" '"
)
FIELD_NAME_CHARS_MESSAGE = (
    "Custom field name may contain only letters, digits and spaces."
)
FIELD_NAME_LENGTH_MESSAGE = (
    "Custom field name is too long (maximum 50 characters)."
)
DATA_TYPE_MESSAGE = (
    "Custom field type must be INTEGER or BOOLEAN."
)
GROUP_TYPE_MISMATCH_MESSAGE = (
    "The selected group is not a {expected_label} group."
)
ID_FORMAT_MESSAGE = (
    "'{field_name}' must be one or more numeric IDs separated by"
    " commas."
)

# ----------------------------------------------------------------------
# Entity schema
# ----------------------------------------------------------------------

# The fields the core SOM pull always provides, in the order they are
# shown on the entity.
CORE_ENTITY_FIELDS = [
    FIELD_RESOURCE_ID,
    FIELD_SERIAL_NUMBER,
    FIELD_COMPUTER_NAME,
    FIELD_FQDN,
    FIELD_MAC_ADDRESS,
    FIELD_IP_ADDRESS,
    FIELD_DOMAIN,
    FIELD_OS_NAME,
    FIELD_OS_VERSION,
    FIELD_PLATFORM,
    FIELD_LIVE_STATUS,
    FIELD_LOGGED_ON_USERS,
    FIELD_OWNER_EMAIL,
    FIELD_SEARCH_TAG,
    FIELD_MANAGED_STATUS,
]

# The only fields the platform passes back into update_records, and
# the keys the enrichment joins are built on.
REQUIRED_ENTITY_FIELDS = [FIELD_RESOURCE_ID, FIELD_SERIAL_NUMBER]

# Type and description of every entity field, keyed by field name.
# get_entities() builds the Devices entity from this map, so a field
# is described in exactly one place.
ENTITY_FIELD_SPECS = {
    FIELD_RESOURCE_ID: (
        "STRING",
        "Endpoint Central's internal identifier for the computer."
        " Used by the Add/Update and Remove Custom Field Value"
        " actions.",
    ),
    FIELD_SERIAL_NUMBER: (
        "STRING",
        "Serial number of the computer, often a VM UUID on virtual"
        " machines. This field can be used to merge Device records"
        " with other CRE plugins.",
    ),
    FIELD_COMPUTER_NAME: ("STRING", "Name of the computer."),
    FIELD_FQDN: ("STRING", "Fully qualified domain name."),
    FIELD_MAC_ADDRESS: (
        "LIST",
        "MAC address(es) of the computer. A multi-homed device"
        " reports one per network interface.",
    ),
    FIELD_IP_ADDRESS: (
        "LIST",
        "IP address(es) of the computer. A multi-homed device"
        " reports one per network interface.",
    ),
    FIELD_DOMAIN: ("STRING", "NetBIOS domain or workgroup."),
    FIELD_OS_NAME: ("STRING", "Operating system of the computer."),
    FIELD_OS_VERSION: ("STRING", "Operating system version."),
    FIELD_PLATFORM: ("STRING", "Windows, Mac or Linux."),
    FIELD_LIVE_STATUS: (
        "STRING",
        "Whether the computer is Live, Down or Unknown.",
    ),
    FIELD_LOGGED_ON_USERS: (
        "LIST",
        "Users logged on to the computer.",
    ),
    FIELD_OWNER_EMAIL: (
        "STRING",
        "Email address of the asset owner recorded in Endpoint"
        " Central. Empty on estates that do not record asset"
        " ownership.",
    ),
    FIELD_SEARCH_TAG: (
        "STRING",
        "Free text tag kept in Endpoint Central. Read only.",
    ),
    FIELD_MANAGED_STATUS: (
        "STRING",
        "Whether Endpoint Central still manages the computer. Patch"
        " and vulnerability data of a computer that is not managed"
        " may be out of date.",
    ),
    FIELD_PATCH_COMPLIANCE: (
        "NUMBER",
        "Percentage of applicable patches that are installed.",
    ),
    FIELD_PATCH_COMPLIANCE_STATUS: (
        "STRING",
        "Patch compliance status reported by Endpoint Central.",
    ),
    FIELD_OPEN_VULNERABILITIES: (
        "NUMBER",
        "Number of open vulnerabilities on the computer.",
    ),
    FIELD_CRITICAL_VULNERABILITIES: (
        "NUMBER",
        "Number of open vulnerabilities rated Critical.",
    ),
    FIELD_IMPORTANT_VULNERABILITIES: (
        "NUMBER",
        "Number of open vulnerabilities rated Important.",
    ),
    FIELD_HIGHEST_CVSS: (
        "NUMBER",
        "Highest CVSS v3 score among the open vulnerabilities.",
    ),
    FIELD_CVES: (
        "LIST",
        "Every CVE ID reported for the computer.",
    ),
    FIELD_VULNERABLE_SOFTWARE: (
        "LIST",
        "Vulnerable files and their versions.",
    ),
    FIELD_MISCONFIGURATION_COUNT: (
        "NUMBER",
        "Number of open system misconfigurations.",
    ),
    FIELD_MISCONFIGURATION_TITLES: (
        "LIST",
        "Titles of the open system misconfigurations, with their"
        " severity.",
    ),
    FIELD_CUSTOM_FIELDS: (
        "LIST",
        "Custom field values set on the computer, named as they"
        " appear in the Endpoint Central console.",
    ),
    FIELD_DOMAIN_FIREWALL: (
        "STRING",
        "Windows firewall status of the domain profile.",
    ),
    FIELD_PRIVATE_FIREWALL: (
        "STRING",
        "Windows firewall status of the private profile.",
    ),
    FIELD_PUBLIC_FIREWALL: (
        "STRING",
        "Windows firewall status of the public profile.",
    ),
    FIELD_EXTERNAL_FIREWALL_ENABLED: (
        "STRING",
        "Whether a third party firewall is enabled.",
    ),
    FIELD_EXTERNAL_FIREWALL_NAME: (
        "STRING",
        "Names of the third party firewall products installed.",
    ),
    FIELD_PROHIBITED_SOFTWARE_COUNT: (
        "NUMBER",
        "Number of distinct prohibited applications installed.",
    ),
    FIELD_PROHIBITED_SOFTWARE: (
        "LIST",
        "Names of the prohibited applications installed.",
    ),
    FIELD_USER_EMAIL: (
        "STRING",
        "Email address of the user the device is assigned to in MDM."
        " Empty for computers that are not enrolled in MDM.",
    ),
    FIELD_MDM_USER_ID: (
        "STRING",
        "MDM identifier of the assigned user. Used by the User Group"
        " Management action.",
    ),
    FIELD_MDM_DEVICE_ID: (
        "STRING",
        "MDM identifier of the device. Used by the Device Group"
        " Management action.",
    ),
    FIELD_ISOLATION_STATUS: (
        "STRING",
        "EDR containment state: Quarantine Active In Progress,"
        " Quarantine Active Failed, Quarantine Active (Isolated),"
        " Quarantine Unblock In Progress, Quarantine Unblock Failed"
        " (Still Isolated), Quarantine Unblocked (Not Isolated), or"
        " Not Isolated (Never Isolated) when the device has no"
        " isolation history. Any other value is shown as the raw code"
        " Endpoint Central returned.",
    ),
    FIELD_EDR_ALERTS_COUNT: (
        "NUMBER",
        "Number of EDR alerts raised for the computer.",
    ),
    FIELD_EDR_COMPONENT_ID: (
        "STRING",
        "EDR identifier of the computer. Used by the Network"
        " Quarantine / Unblock Device action — not the same value as"
        " the Resource ID.",
    ),
}

VALUE_LENGTH_MESSAGE = "Value must be {size} characters or fewer."
NO_GROUP_FOR_REMOVE_MESSAGE = (
    "Select an existing group to remove the member from. A newly"
    " created group has no members."
)
INVALID_TARGET_GROUP_MESSAGE = (
    "Select a group from the '{field_name}' dropdown."
)
CUSTOM_FIELD_GONE_MESSAGE = (
    "Custom field '{field_name}' no longer exists in Endpoint"
    " Central."
)
CUSTOM_FIELD_NO_DEFAULT_MESSAGE = (
    "Custom field '{field_name}' has no default value configured in"
    " Endpoint Central, so 'Default' cannot be used for Reset To."
    " Select 'Empty' instead, or set a default value for this field"
    " in the Endpoint Central console."
)

INVALID_OPERATION_MESSAGE = (
    "Unsupported value '{value}' provided for the '{field_name}'"
    " action parameter. Allowed values are {allowed_values}."
)
REVERT_GROUP_NOT_FOUND_MESSAGE = (
    "Could not revert: the group '{group_name}' does not exist, so"
    " there is nothing to undo."
)
CUSTOM_FIELD_REVERT_NOT_SUPPORTED_MESSAGE = (
    "Revert is not supported for the '{action_label}' action."
)
