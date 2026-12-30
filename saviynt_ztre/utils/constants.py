"""CRE Saviynt plugin constants.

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

# ----------------------------------------------------------------------
# Plugin identity
# ----------------------------------------------------------------------
MODULE_NAME = "CRE"
PLUGIN_NAME = "Saviynt"
PLATFORM_NAME = "Saviynt"
PLUGIN_VERSION = "1.0.0"
LOG_PREFIX_FORMAT = "{module} {plugin}"
LOG_PREFIX_NAME_FORMAT = "{prefix} [{name}]"
METADATA_NAME_KEY = "name"
METADATA_VERSION_KEY = "version"

# ----------------------------------------------------------------------
# Configuration parameters
# ----------------------------------------------------------------------
CONFIG_TENANT_URL = "tenant_url"
CONFIG_USERNAME = "username"
CONFIG_PASSWORD = "password"
CONFIG_ADDITIONAL_ATTRIBUTES = "additional_attributes"
CONFIG_CUSTOM_PROPERTY_NAMES = "custom_property_names"
CONFIG_PULL_ENTITLEMENT_RISK = "pull_entitlement_risk_fields"
CONFIG_LABELS = {
    CONFIG_TENANT_URL: "Tenant URL",
    CONFIG_USERNAME: "Username",
    CONFIG_PASSWORD: "Password",
    CONFIG_ADDITIONAL_ATTRIBUTES: "Custom Properties",
    CONFIG_CUSTOM_PROPERTY_NAMES: "Custom Property Name",
    CONFIG_PULL_ENTITLEMENT_RISK: "Pull Entitlement Risk Fields",
}
# Values of Pull Entitlement Risk Fields; 'No' is the default.
PULL_YES = "yes"
PULL_NO = "no"
PULL_VALUES = (PULL_YES, PULL_NO)
# The Tenant URL has no path ("/" only is allowed).
ADDITIONAL_ATTRIBUTE_SEPARATOR = ","

# Contexts of the common validation method.
CONTEXT_CONFIGURATION = "configuration"
CONTEXT_ACTION = "action"
# Source Field rules of the common validation method.
SOURCE_FIELD_ALLOWED = "allowed"
SOURCE_FIELD_FORBIDDEN = "forbidden"
SOURCE_FIELD_REQUIRED = "required"
SOURCE_FIELD_MARKER = "$"

# Entity mapping of the configuration (self.mappedEntities).
MAPPED_ENTITIES_ATTRIBUTE = "mappedEntities"
MAPPING_ENTITY_KEY = "entity"
MAPPING_FIELDS_KEY = "fields"
MAPPING_SOURCE_KEY = "source"

# Keys of an action parameter definition.
FIELD_LABEL_KEY = "label"
FIELD_KEY_KEY = "key"
FIELD_TYPE_KEY = "type"
FIELD_CHOICES_KEY = "choices"
FIELD_DEFAULT_KEY = "default"
FIELD_MANDATORY_KEY = "mandatory"
FIELD_DESCRIPTION_KEY = "description"
FIELD_TYPE_TEXT = "text"
FIELD_TYPE_CHOICE = "choice"
CHOICE_KEY = "key"
CHOICE_VALUE = "value"

# ----------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------
URL_PATH_SEPARATOR = "/"
URL_FORMAT = "{base_url}{endpoint}"
METHOD_GET = "GET"
METHOD_POST = "POST"
LOGIN_ENDPOINT = "/ECM/api/login"
REFRESH_TOKEN_ENDPOINT = "/ECM/oauth/access_token"
USERS_ENDPOINT = "/ECM/api/v5/user"
GET_ENTITLEMENTS_ENDPOINT = "/ECM/api/v5/getEntitlements"
ENT_DETAILS_ENDPOINT = "/ECM/api/v5/getEntDetailsforUsers"
FETCH_USER_GROUP_ENDPOINT = "/ECM/api/v5/fetchUserGroup"
CREATE_UPDATE_USER_GROUP_ENDPOINT = "/ECM/api/v5/createUpdateUserGroup"
UPDATE_USER_ENDPOINT = "/ECM/api/v5/updateUser"

HEADER_ACCEPT = "Accept"
HEADER_CONTENT_TYPE = "Content-Type"
HEADER_AUTHORIZATION = "Authorization"
HEADER_USER_AGENT = "User-Agent"
HEADER_RETRY_AFTER = "Retry-After"
MIME_JSON = "application/json"
MIME_FORM = "application/x-www-form-urlencoded"
BEARER_FORMAT = "Bearer {token}"
DEFAULT_CE_USER_AGENT = "netskope-ce"
USER_AGENT_FORMAT = "{ce_agent}-{module}-{plugin}-v{version}"
USER_AGENT_SPACE = " "
USER_AGENT_SPACE_REPLACEMENT = "-"
TEXT_ENCODING = "utf-8"
HASH_SEPARATOR = "\n"

# ----------------------------------------------------------------------
# Retry
# ----------------------------------------------------------------------
# Attempts in total (1 attempt + 3 retries) for a request answered with
# 429 or 5xx, or failing with a timeout or a connection error.
MAX_API_CALLS = 4
# Wait before the first retry when no numeric Retry-After header is
# returned; doubled on each further retry (15, 30, 60 seconds).
DEFAULT_WAIT_TIME = 15
BACKOFF_FACTOR = 2
MAX_WAIT_TIME = 300
# Retry-After values from this one up are epoch times, not seconds.
RETRY_AFTER_EPOCH_MIN = 1000000000
CONNECT_TIMEOUT = 30
READ_TIMEOUT = 300
REQUEST_TIMEOUT = (CONNECT_TIMEOUT, READ_TIMEOUT)
TOO_MANY_REQUESTS_STATUS = 429
SERVER_ERROR_STATUS_CODES = range(500, 600)
RETRY_STATUS_CODES = frozenset(
    [TOO_MANY_REQUESTS_STATUS] + list(SERVER_ERROR_STATUS_CODES)
)
SUCCESS_STATUS_CODES = (200, 201, 202)
NO_CONTENT_STATUS = 204
BAD_REQUEST_STATUS = 400
UNAUTHORIZED_STATUS = 401
FORBIDDEN_STATUS = 403
NOT_FOUND_STATUS = 404
PRECONDITION_FAILED_STATUS = 412
TOKEN_ERROR_STATUS_CODES = (BAD_REQUEST_STATUS, UNAUTHORIZED_STATUS)

# Log redaction.
MAX_RESPONSE_TEXT_LENGTH = 500
MAX_API_MESSAGE_LENGTH = 300
MAX_LOGGED_VALUE_LENGTH = 100
MIN_REDACTED_SECRET_LENGTH = 4
JWT_REDACTION_PATTERN = r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
BEARER_REDACTION_PATTERN = r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+"
# "access_token", "refresh_token" and "password" JSON values.
JSON_SECRET_REDACTION_PATTERN = (
    r'("(?:access_token|refresh_token|password)"\s*:\s*")[^"]*(")'
)
JSON_SECRET_REDACTION_REPLACEMENT = r"\1[REDACTED]\2"
# refresh_token=... and password=... form values.
FORM_SECRET_REDACTION_PATTERN = r"((?:refresh_token|password)=)[^&\s]*"
FORM_SECRET_REDACTION_REPLACEMENT = r"\1[REDACTED]"
REDACTED = "[REDACTED]"
MESSAGE_END_CHARACTER = "."
WORD_SEPARATOR = " "

# ----------------------------------------------------------------------
# Access token
# ----------------------------------------------------------------------
LOGIN_USERNAME_KEY = "username"
LOGIN_PASSWORD_KEY = "password"
TOKEN_GRANT_TYPE_KEY = "grant_type"
GRANT_TYPE_REFRESH_TOKEN = "refresh_token"
TOKEN_REFRESH_TOKEN_KEY = "refresh_token"
ACCESS_TOKEN_KEY = "access_token"
REFRESH_TOKEN_KEY = "refresh_token"
EXPIRES_IN_KEY = "expires_in"
DEFAULT_TOKEN_EXPIRES_IN = 3600
# A cached token is renewed when less than this many seconds remain
# (or half of its lifetime, when that is shorter).
TOKEN_REFRESH_MARGIN = 300
STORAGE_ACCESS_TOKEN = "access_token"
STORAGE_REFRESH_TOKEN = "refresh_token"
STORAGE_TOKEN_EXPIRY = "token_expiry"
STORAGE_TOKEN_EXPIRES_IN = "token_expires_in"
STORAGE_CREDENTIALS_HASH = "credentials_hash"

# ----------------------------------------------------------------------
# Saviynt responses
# ----------------------------------------------------------------------
# errorCode is "errorcode" (a number) on fetchUserGroup.
RESPONSE_ERROR_CODE_KEYS = ("errorCode", "errorcode")
RESPONSE_MESSAGE_KEYS = ("msg", "message")
SUCCESS_ERROR_CODE = "0"
# Documented "no (more) data" replies per endpoint: "Entitlements not
# found ". Compared exactly, in lower case, after trimming. /user has
# none (an empty list ends paging) and fetchUserGroup answers HTTP 412.
ENTITLEMENTS_NOT_FOUND_TEXT = "entitlements not found"
NOT_FOUND_REPLIES = {
    GET_ENTITLEMENTS_ENDPOINT: (ENTITLEMENTS_NOT_FOUND_TEXT,),
    ENT_DETAILS_ENDPOINT: (ENTITLEMENTS_NOT_FOUND_TEXT,),
}
DEFAULT_API_MESSAGE = "No error message was returned"
HTTP_STATUS_TEXT = "HTTP {status_code}"
INVALID_RESPONSE_TEXT = "Invalid JSON response received"
DETAILS_HTTP_FORMAT = "HTTP status: {status_code}. Response: {response}"
DETAILS_ERROR_FORMAT = "Error: {error} {details}"

# ----------------------------------------------------------------------
# Paging
# ----------------------------------------------------------------------
PAGE_SIZE = 500
VALIDATION_PAGE_SIZE = 1
FIRST_PAGE = 1
FIRST_OFFSET = 0
# Safety net: a list is never read beyond this many pages, even if
# Saviynt keeps returning full pages (ERR_API_PAGE_LIMIT is logged).
MAX_PAGES = 10000
# 'Risky Entitlements' keeps only the highest-risk entries of a user, so
# that a single record cannot grow without limit. The count, the maximum
# risk and the applications still cover every assignment.
MAX_RISKY_ENTITLEMENTS = 1000
PARAM_MAX = "max"
PARAM_OFFSET = "offset"
USERS_QUERY_KEY = "q"
USERS_QUERY_ACTIVE = "accountExpired:0"
USERS_SORT_KEY = "sort"
USERS_SORT_VALUE = "username"
USERS_ORDER_KEY = "order"
USERS_ORDER_VALUE = "asc"
ENT_QUERY_KEY = "entQuery"
USER_QUERY_KEY = "userQuery"
ENT_QUERY_RISKY = "ent.risk > 0"
QUOTE_CHARACTER = "'"
ESCAPED_QUOTE = "''"

# List key and total key of each list response.
USERS_LIST_KEY = "results"
ENTITLEMENTS_LIST_KEY = "Entitlementdetails"
ENTITLEMENTS_TOTAL_KEY = "totalEntitlementCount"
ACCESS_DETAILS_LIST_KEY = "accessDetails"
ACCESS_DETAILS_TOTAL_KEY = "totalCount"
USER_GROUPS_LIST_KEY = "usergroups"
USER_GROUPS_TOTAL_KEY = "totalcount"

# Keys of the Saviynt objects.
USER_USERNAME_KEY = "username"
ENTITLEMENT_VALUE_KEY_KEY = "entitlement_valuekey"
ENTITLEMENT_RISK_KEY = "risk"
ROW_USERNAME_KEY = "username"
ROW_ENDPOINT_NAME_KEY = "endpointname"
ROW_ENTITLEMENT_VALUE_KEY = "entitlement_value"
ROW_ENTITLEMENT_DISPLAY_NAME_KEY = "entdisplayname"
ROW_ENTITLEMENT_VALUE_KEY_KEY = "entitlement_valuekey"
USER_GROUP_NAME_KEY = "user_groupname"
USER_GROUP_CHECK_KEY = "usergroupname"

# ----------------------------------------------------------------------
# Users entity
# ----------------------------------------------------------------------
# The plugin computes no CE score: the Saviynt values are stored as
# returned, or as derived from the entitlement risk.
ENTITY_USERS = "Users"
ENTITY_USERS_LABEL = "Users"
FIELD_USER_NAME = "User Name"
REQUIRED_ENTITY_FIELDS = (FIELD_USER_NAME,)
FIELD_TYPE_STRING = "string"
FIELD_TYPE_NUMBER = "number"
FIELD_TYPE_BOOLEAN = "boolean"
FIELD_TYPE_DATETIME = "datetime"
FIELD_TYPE_LIST = "list"
MAPPING_API_KEY = "api_key"
MAPPING_TYPE = "type"
MAPPING_CONVERSION = "conversion"
MAPPING_DESCRIPTION = "description"
CONVERT_TEXT = "text"
CONVERT_INTEGER = "integer"
CONVERT_BOOLEAN = "boolean"
CONVERT_DATETIME = "datetime"
CONVERT_STATUS = "status"
# Entity field -> key of the Saviynt user object, field type, conversion
# and description, in the order of the entity. CE 7.0 shows the
# description; CE 6.1 ignores it.
USERS_FIELD_MAPPING = {
    FIELD_USER_NAME: {
        MAPPING_API_KEY: "username",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: (
            "Username of the user in Saviynt. The actions use it to "
            "identify the user."
        ),
    },
    "User Key": {
        MAPPING_API_KEY: "userKey",
        MAPPING_TYPE: FIELD_TYPE_NUMBER,
        MAPPING_CONVERSION: CONVERT_INTEGER,
        MAPPING_DESCRIPTION: "Internal key of the user in Saviynt.",
    },
    "Email": {
        MAPPING_API_KEY: "email",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: (
            "Email address of the user in Saviynt. Empty when not set."
        ),
    },
    "First Name": {
        MAPPING_API_KEY: "firstname",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "First name of the user.",
    },
    "Last Name": {
        MAPPING_API_KEY: "lastname",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "Last name of the user.",
    },
    "Employee ID": {
        MAPPING_API_KEY: "employeeid",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "Employee ID of the user.",
    },
    "System User Name": {
        MAPPING_API_KEY: "systemUserName",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: (
            "System username of the user in Saviynt, often the Active "
            "Directory login."
        ),
    },
    "Title": {
        MAPPING_API_KEY: "title",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "Job title of the user.",
    },
    "Department": {
        MAPPING_API_KEY: "departmentname",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "Department of the user.",
    },
    "Employee Type": {
        MAPPING_API_KEY: "employeeType",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "Employee type of the user.",
    },
    "Manager": {
        MAPPING_API_KEY: "manager",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "Saviynt username of the user's manager.",
    },
    "Status": {
        MAPPING_API_KEY: "statuskey",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_STATUS,
        MAPPING_DESCRIPTION: (
            "Status of the user in Saviynt: 'Active' or 'Inactive'."
        ),
    },
    "Enabled": {
        MAPPING_API_KEY: "enabled",
        MAPPING_TYPE: FIELD_TYPE_BOOLEAN,
        MAPPING_CONVERSION: CONVERT_BOOLEAN,
        MAPPING_DESCRIPTION: "Whether the user is enabled in Saviynt.",
    },
    "Account Locked": {
        MAPPING_API_KEY: "accountLocked",
        MAPPING_TYPE: FIELD_TYPE_BOOLEAN,
        MAPPING_CONVERSION: CONVERT_BOOLEAN,
        MAPPING_DESCRIPTION: "Whether the user is locked in Saviynt.",
    },
    "Saviynt Risk Score": {
        MAPPING_API_KEY: "riskscore",
        MAPPING_TYPE: FIELD_TYPE_NUMBER,
        MAPPING_CONVERSION: CONVERT_INTEGER,
        MAPPING_DESCRIPTION: (
            "Risk score of the user in Saviynt, as returned. Higher is "
            "riskier. Empty when Saviynt has no risk score for the user."
        ),
    },
    "City": {
        MAPPING_API_KEY: "city",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "City of the user.",
    },
    "Cost Center": {
        MAPPING_API_KEY: "costcenter",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "Cost center of the user.",
    },
    "Job Code Description": {
        MAPPING_API_KEY: "jobcodedesc",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_CONVERSION: CONVERT_TEXT,
        MAPPING_DESCRIPTION: "Job code description of the user.",
    },
    "Start Date": {
        MAPPING_API_KEY: "startdate",
        MAPPING_TYPE: FIELD_TYPE_DATETIME,
        MAPPING_CONVERSION: CONVERT_DATETIME,
        MAPPING_DESCRIPTION: "Start date of the user, read as UTC.",
    },
    "Last Certified Date": {
        MAPPING_API_KEY: "lastCertifiedDate",
        MAPPING_TYPE: FIELD_TYPE_DATETIME,
        MAPPING_CONVERSION: CONVERT_DATETIME,
        MAPPING_DESCRIPTION: (
            "Date of the last access certification of the user, read as "
            "UTC."
        ),
    },
}
# Fields derived from the risk of the entitlements each user holds.
FIELD_MAX_ENTITLEMENT_RISK = "Max Entitlement Risk"
FIELD_RISKY_ENTITLEMENT_COUNT = "Risky Entitlement Count"
FIELD_RISKY_ENTITLEMENTS = "Risky Entitlements"
FIELD_RISKY_APPLICATIONS = "Risky Applications"
DERIVED_FIELDS = {
    FIELD_MAX_ENTITLEMENT_RISK: {
        MAPPING_TYPE: FIELD_TYPE_NUMBER,
        MAPPING_DESCRIPTION: (
            "Highest Saviynt risk (1 to 5) of the entitlements the user "
            "holds; 0 when the user holds no entitlement with a risk above "
            "0."
        ),
    },
    FIELD_RISKY_ENTITLEMENT_COUNT: {
        MAPPING_TYPE: FIELD_TYPE_NUMBER,
        MAPPING_DESCRIPTION: (
            "Number of entitlement assignments of the user with a Saviynt "
            "risk above 0."
        ),
    },
    FIELD_RISKY_ENTITLEMENTS: {
        MAPPING_TYPE: FIELD_TYPE_LIST,
        MAPPING_DESCRIPTION: (
            "Entitlements of the user with a Saviynt risk above 0, as "
            "'<endpoint>: <entitlement> (risk <n>)', highest risk first. "
            f"Only the first {MAX_RISKY_ENTITLEMENTS} entries are kept."
        ),
    },
    FIELD_RISKY_APPLICATIONS: {
        MAPPING_TYPE: FIELD_TYPE_LIST,
        MAPPING_DESCRIPTION: (
            "Saviynt endpoints (applications) in which the user holds an "
            "entitlement with a risk above 0."
        ),
    },
}
DEFAULT_MAX_ENTITLEMENT_RISK = 0
DEFAULT_RISKY_ENTITLEMENT_COUNT = 0
RISKY_ENTITLEMENT_FORMAT = "{endpoint}: {name} (risk {risk})"
ATTRIBUTE_FIELD_PREFIX = "Attribute - "
ATTRIBUTE_FIELD_DESCRIPTION = (
    "Value of the Saviynt user custom property '{name}', selected in "
    "Custom Properties."
)
STATUS_VALUES = {"1": "Active", "0": "Inactive"}
SAVIYNT_DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S"
INTEGER_VALUE_PATTERN = r"^[+-]?\d+$"
TRUE_TEXT = "true"
FALSE_TEXT = "false"
LIST_VALUE_SEPARATOR = ", "

# ----------------------------------------------------------------------
# Actions
# ----------------------------------------------------------------------
ACTION_NO_ACTION = "generate"
ACTION_ADD_TO_USER_GROUP = "add_to_user_group"
ACTION_REMOVE_FROM_USER_GROUP = "remove_from_user_group"
ACTION_CUSTOM_PROPERTY = "add_remove_custom_property_value"
ACTION_LABELS = {
    ACTION_ADD_TO_USER_GROUP: "Add to User Group",
    ACTION_REMOVE_FROM_USER_GROUP: "Remove from User Group",
    ACTION_CUSTOM_PROPERTY: "Add/Remove Custom Property Value",
    ACTION_NO_ACTION: "No Action",
}
SUPPORTED_ACTIONS = (
    ACTION_ADD_TO_USER_GROUP,
    ACTION_REMOVE_FROM_USER_GROUP,
    ACTION_CUSTOM_PROPERTY,
    ACTION_NO_ACTION,
)
USER_GROUP_ACTIONS = (ACTION_ADD_TO_USER_GROUP, ACTION_REMOVE_FROM_USER_GROUP)
REVERTIBLE_ACTIONS = USER_GROUP_ACTIONS
ACTION_PARAMS_KEY = "params"
ACTION_ID_KEY = "id"
ACTION_PERFORM_REVERT_ATTRIBUTE = "performRevert"
ACTION_VALUE_ATTRIBUTE = "value"
ACTION_LABEL_ATTRIBUTE = "label"
ACTION_PARAMETERS_ATTRIBUTE = "parameters"

# User group operations: the createUpdateUserGroup updateType.
UPDATE_TYPE_ADD = "ADD"
UPDATE_TYPE_REMOVE = "REMOVE"
# updateType of each user group action, and the one that reverts it.
USER_GROUP_OPERATION = {
    ACTION_ADD_TO_USER_GROUP: UPDATE_TYPE_ADD,
    ACTION_REMOVE_FROM_USER_GROUP: UPDATE_TYPE_REMOVE,
}
REVERT_UPDATE_TYPE = {
    UPDATE_TYPE_ADD: UPDATE_TYPE_REMOVE,
    UPDATE_TYPE_REMOVE: UPDATE_TYPE_ADD,
}
GROUP_BODY_NAME_KEY = "usergroup"
GROUP_BODY_OWNER_KEY = "username"
GROUP_BODY_DESCRIPTION_KEY = "user_groupdescription"
GROUP_BODY_USERS_KEY = "users"
GROUP_BODY_USERNAME_KEY = "username"
GROUP_BODY_UPDATE_TYPE_KEY = "updateType"
# Description of a created user group when New User Group Description
# is empty.
USER_GROUP_DESCRIPTION = "Created from Netskope CE"
# Per-user notes of createUpdateUserGroup. Saviynt applies the slice; a
# note in the target state of the operation counts as success, the
# opposite note fails that user (E-ACT-05).
GROUP_NOTE_ALREADY_PRESENT = (
    r"user\s+(\S+)\s+already\s+present\s+in\s+usergroup"
)
GROUP_NOTE_NOT_MEMBER = r"user\s+(\S+)\s+does\s+not\s+exist\s+in\s+usergroup"
# A user Saviynt does not know. Saviynt then rejects the whole slice
# (no user is added or removed), so the other users are sent again.
GROUP_NOTE_NOT_FOUND = r"user\s+(\S+)\s+not\s+found"
GROUP_NOT_FOUND_MESSAGE = "user not found"
GROUP_SUCCESS_NOTE = {
    UPDATE_TYPE_ADD: GROUP_NOTE_ALREADY_PRESENT,
    UPDATE_TYPE_REMOVE: GROUP_NOTE_NOT_MEMBER,
}
GROUP_OPPOSITE_NOTE = {
    UPDATE_TYPE_ADD: GROUP_NOTE_NOT_MEMBER,
    UPDATE_TYPE_REMOVE: GROUP_NOTE_ALREADY_PRESENT,
}
# Characters left in a note text once the notes are removed that are
# not another problem.
GROUP_NOTE_FILLER_PATTERN = r"[\s.,;]+"
MAX_USER_GROUP_NAME_LENGTH = 255
# Saviynt answers "Internal error occurred" above 255 (tested 2026-12-15).
MAX_USER_GROUP_DESCRIPTION_LENGTH = 255

# Add/Remove Custom Property Value.
CUSTOM_PROPERTY_FORMAT = "customproperty{number}"
# Saviynt has customproperty1 to customproperty65; updateUser answers
# success for customproperty66 but stores nothing (tested 2026-12-15).
CUSTOM_PROPERTY_COUNT = 65
CUSTOM_PROPERTY_LABEL_FORMAT = "Custom Property {number}"
# Choice of Custom Properties that lets the user type property names that
# are not in the list (properties Saviynt may add in the future).
ADDITIONAL_CUSTOM_PROPERTY_LABEL = "Additional Custom Property"
ADDITIONAL_CUSTOM_PROPERTY_VALUE = "additional_custom_property"
CUSTOM_PROPERTIES = tuple(
    CUSTOM_PROPERTY_FORMAT.format(number=number)
    for number in range(1, CUSTOM_PROPERTY_COUNT + 1)
)
DEFAULT_CUSTOM_PROPERTY = CUSTOM_PROPERTIES[0]
# Backend key -> label shown, for example customproperty1 -> Custom Property 1.
CUSTOM_PROPERTY_LABELS = {
    key: CUSTOM_PROPERTY_LABEL_FORMAT.format(number=number)
    for number, key in enumerate(CUSTOM_PROPERTIES, start=1)
}
CUSTOM_PROPERTY_CHOICES = [
    {CHOICE_KEY: label, CHOICE_VALUE: key}
    for key, label in CUSTOM_PROPERTY_LABELS.items()
]
# Accepted spellings of a custom property: 'Custom Property 66',
# 'customproperty66', 'custom_property_66', ...
CUSTOM_PROPERTY_NAME_PATTERN = r"^custom[\s_-]*property[\s_-]*(\d+)$"
# Field returned by get_dynamic_fields() after Custom Properties (and after
# Custom Property Name), so that it is shown below them. It is not declared
# in manifest.json.
PULL_ENTITLEMENT_RISK_FIELD = {
    "label": "Pull Entitlement Risk Fields",
    "key": "pull_entitlement_risk_fields",
    "type": "choice",
    "choices": [
        {"key": "Yes", "value": "yes"},
        {"key": "No", "value": "no"},
    ],
    "default": "no",
    "mandatory": True,
    "description": (
        "Select 'Yes' to pull the risk of the entitlements each user holds "
        "and add the 'Max Entitlement Risk', 'Risky Entitlement Count', "
        "'Risky Entitlements' and 'Risky Applications' fields to the "
        "'Users' entity. This needs two more web services in the SAV role "
        "of the API user (getEntitlements and getEntDetailsforUsers), which "
        "are checked when the configuration is saved, and makes the pull a "
        "little longer. Select 'No' to pull the users only."
    ),
}
# Field returned by get_dynamic_fields() when 'Additional Custom Property'
# is selected in Custom Properties. It is not declared in manifest.json.
CUSTOM_PROPERTY_NAMES_FIELD = {
    "label": "Custom Property Name",
    "key": "custom_property_names",
    "type": "text",
    "default": "",
    "mandatory": True,
    "placeholder": "Custom Property 66, Custom Property 67",
    "description": (
        "Comma-separated Saviynt custom properties to pull that are not in "
        "the Custom Properties list, for example Custom Property 66, Custom "
        "Property 67 (customproperty66 is accepted too). Each one is added "
        "to the 'Users' entity as 'Attribute - Custom Property <number>'."
    ),
}
CUSTOM_PROPERTY_OP_ADD = "add"
CUSTOM_PROPERTY_OP_REMOVE = "remove"
CUSTOM_PROPERTY_OPERATIONS = (
    CUSTOM_PROPERTY_OP_ADD,
    CUSTOM_PROPERTY_OP_REMOVE,
)
CUSTOM_PROPERTY_OPERATION_CHOICES = [
    {CHOICE_KEY: "Add", CHOICE_VALUE: CUSTOM_PROPERTY_OP_ADD},
    {CHOICE_KEY: "Remove", CHOICE_VALUE: CUSTOM_PROPERTY_OP_REMOVE},
]
MAX_CUSTOM_PROPERTY_VALUE_LENGTH = 255
UPDATE_USER_USERNAME_KEY = "username"
# Value sent by Remove to clear the custom property.
CUSTOM_PROPERTY_CLEAR_VALUE = ""

ACTION_BATCH_SIZE = 50

# Action parameters.
PARAM_USER_NAME = "user_name"
PARAM_USER_GROUP = "user_group"
PARAM_NEW_USER_GROUP_NAME = "new_user_group_name"
PARAM_NEW_USER_GROUP_DESCRIPTION = "new_user_group_description"
PARAM_CUSTOM_PROPERTY_ACTION = "custom_property_action"
PARAM_CUSTOM_PROPERTY = "custom_property"
PARAM_NEW_FIELD_NAME = "additional_custom_property_name"
PARAM_VALUE = "value"
PARAM_LABELS = {
    PARAM_USER_NAME: "User Name",
    PARAM_USER_GROUP: "User Group",
    PARAM_NEW_USER_GROUP_NAME: "New User Group Name",
    PARAM_NEW_USER_GROUP_DESCRIPTION: "New User Group Description",
    PARAM_CUSTOM_PROPERTY_ACTION: "Custom Property Action",
    PARAM_CUSTOM_PROPERTY: "Custom Property",
    PARAM_NEW_FIELD_NAME: "Additional Custom Property Name",
    PARAM_VALUE: "Value",
}
CREATE_NEW_USER_GROUP_VALUE = "create_new_user_group"
CREATE_NEW_USER_GROUP_LABEL = "Create New User Group"
NO_USER_GROUPS_VALUE = "no_user_groups"
NO_USER_GROUPS_LABEL = "No user groups found"

# Objects named in E-ACT-03, E-ACT-12 and E-ACT-13.
OBJECT_USER_GROUP = "User group"
OBJECTS_USER_GROUPS = "user groups"

# Action parameter descriptions.
DESC_USER_NAME = {
    ACTION_ADD_TO_USER_GROUP: (
        "Saviynt username of the user to add to the user group. Select the "
        "'User Name' field of the 'Users' entity from the Source Field "
        "dropdown, or provide a static username."
    ),
    ACTION_REMOVE_FROM_USER_GROUP: (
        "Saviynt username of the user to remove from the user group. Select "
        "the 'User Name' field of the 'Users' entity from the Source Field "
        "dropdown, or provide a static username."
    ),
    ACTION_CUSTOM_PROPERTY: (
        "Saviynt username of the user to update. Select the 'User Name' "
        "field of the 'Users' entity from the Source Field dropdown, or "
        "provide a static username."
    ),
}
DESC_USER_GROUP_ADD = (
    "Saviynt user group to add the user to. Choices are the tenant's user "
    "groups, sorted alphabetically (case-insensitive), followed by 'Create "
    "New User Group' (value create_new_user_group). Each choice stores the "
    "group name. Static field only."
)
DESC_USER_GROUP_REMOVE = (
    "Saviynt user group to remove the user from. Choices are the tenant's "
    "user groups, sorted alphabetically (case-insensitive); 'No user groups "
    "found' (value no_user_groups) when the tenant has none. Each choice "
    "stores the group name. Static field only."
)
DESC_NEW_USER_GROUP_NAME = (
    "Name of the user group to create. Required only when 'Create New User "
    "Group' is selected in User Group. If a user group with this name "
    "already exists, that group is used. Static field only."
)
DESC_NEW_USER_GROUP_DESCRIPTION = (
    "Description of the user group to create, at most 255 characters. Used "
    "only when 'Create New User Group' is selected in User Group and the "
    "group does not exist yet; an existing group keeps its description. "
    "Leave empty to use 'Created from Netskope CE'. Static field only."
)
DESC_CUSTOM_PROPERTY_ACTION = (
    "Select 'Add' to set the value of the custom property on the user, or "
    "'Remove' to clear it. Options: Add (add), Remove (remove). This action "
    "cannot be reverted. Static field only."
)
DESC_CUSTOM_PROPERTY = (
    "Saviynt user custom property to update. Options: Custom Property 1 to "
    "Custom Property 65 (customproperty1 to customproperty65 in Saviynt) "
    "and 'Additional Custom Property' for a field that Saviynt may "
    "introduce in the future. Select a custom property that is not used by any other "
    "process in Saviynt; Add overwrites its value and Remove clears it. "
    "Static field only."
)
DESC_NEW_FIELD_NAME = (
    "Name of the Saviynt custom property to update, for example Custom "
    "Property 66 (customproperty66 is accepted too). Required only when "
    "'Additional Custom Property' is selected in Custom Property. Static "
    "field only."
)
DESC_VALUE = (
    "Value to set on the custom property, at most 255 characters. Required "
    "when Custom Property Action is 'Add', and ignored when it is 'Remove'. "
    "Source or static field."
)

# ----------------------------------------------------------------------
# Operations used in the log messages ("while <operation>")
# ----------------------------------------------------------------------
LOGGER_MSG_TOKEN = "generating the access token"
LOGGER_MSG_VALIDATE_CREDENTIALS = "validating the credentials"
LOGGER_MSG_REFRESH_TOKEN = "renewing the access token"
LOGGER_MSG_VALIDATE_USERS = "reading users from Saviynt"
LOGGER_MSG_VALIDATE_ENTITLEMENTS = "reading risky entitlements from Saviynt"
LOGGER_MSG_VALIDATE_ASSIGNMENTS = (
    "reading risky entitlement assignments from Saviynt"
)
LOGGER_MSG_PULL = "pulling users"
LOGGER_MSG_USERS_PAGE = "pulling users from page {page}"
LOGGER_MSG_ENTITLEMENTS_PAGE = "pulling risky entitlements from page {page}"
LOGGER_MSG_ASSIGNMENTS_PAGE = (
    "pulling risky entitlement assignments from page {page}"
)
LOGGER_MSG_USER_GROUPS_PAGE = "pulling user groups from page {page}"
LOGGER_MSG_LOAD_CHOICES = "pulling {objects} from Saviynt"
LOGGER_MSG_FIND_USER_GROUP = "checking the user group '{name}'"
LOGGER_MSG_GROUP_MEMBERS = {
    UPDATE_TYPE_ADD: "adding {count} user(s) to the user group '{group}'",
    UPDATE_TYPE_REMOVE: (
        "removing {count} user(s) from the user group '{group}'"
    ),
}
GROUP_OPERATION_TEXT = {
    UPDATE_TYPE_ADD: "adding users to",
    UPDATE_TYPE_REMOVE: "removing users from",
}
LOGGER_MSG_UPDATE_USER = {
    CUSTOM_PROPERTY_OP_ADD: (
        "setting the value of the custom property '{name}' for a user"
    ),
    CUSTOM_PROPERTY_OP_REMOVE: (
        "removing the value of the custom property '{name}' for a user"
    ),
}
LOGGER_MSG_VALIDATE = "validating the configuration"
LOGGER_MSG_VALIDATE_ACTION = "validating the action '{label}'"
LOGGER_MSG_EXECUTE_ACTION = "executing the action '{label}'"
LOGGER_MSG_REVERT_ACTION = "reverting the action '{label}'"
LOGGER_MSG_GROUP_TARGET = "{action_context} for the user group '{group}'"
LOGGER_MSG_CUSTOM_PROPERTY_TARGET = (
    "{action_context} for the custom property '{name}'"
)
LOGGER_MSG_PLUGIN_INFO = "getting the plugin details"
# What the plugin is doing with an action, keyed by the revert flag. It
# fills the {action_context} of the messages, so that the messages
# logged while reverting say "reverting the action '<label>'".
ACTION_CONTEXT = {
    False: LOGGER_MSG_EXECUTE_ACTION,
    True: LOGGER_MSG_REVERT_ACTION,
}

# A call made to revert an action, for example "reverting the action
# 'Add to User Group' by removing 50 user(s) from the user group 'X'".
REVERT_OPERATION_FORMAT = "{action_context} by {operation}"
RESOLUTION_KEY = "resolution"

# ----------------------------------------------------------------------
# Error messages (after the log prefix) and resolutions
# ----------------------------------------------------------------------
ERR_GEN_UNEXPECTED = "Error occurred while {logger_msg}. Error: {error}"

ERR_API_01 = (
    "Error occurred while {logger_msg}. Rate limit reached and the request "
    "was retried {retries} times."
)
RES_API_01 = (
    "Ensure that the poll interval and the number of actions stay within "
    "the API rate limit of the Saviynt tenant, then try again."
)
ERR_API_02 = (
    "Error occurred while {logger_msg}. Saviynt returned a server error "
    "({status_code})."
)
RES_API_02 = (
    "Ensure that the Saviynt tenant is available, then try again later."
)
ERR_API_03 = "Error occurred while {logger_msg}. Unable to connect to Saviynt."
RES_API_03 = (
    "Ensure that the Tenant URL is reachable from Cloud Exchange and that "
    "the proxy configuration is correct."
)
ERR_API_04 = (
    "Error occurred while {logger_msg}. Saviynt rejected the request as "
    "invalid (400)."
)
ERR_API_05 = (
    "Error occurred while {logger_msg}. The API user is not allowed to "
    "perform this operation (403)."
)
RES_SAV_ROLE_ACCESS = (
    "Ensure that the API user's SAV role has access to {endpoint}."
)
ERR_API_06 = (
    "Error occurred while {logger_msg}. Saviynt endpoint not found (404)."
)
RES_TENANT_URL = (
    "Ensure that the Tenant URL is the Saviynt EIC tenant URL, for example "
    "https://<tenant>.saviyntcloud.com."
)
ERR_API_07 = (
    "Error occurred while {logger_msg}. Saviynt returned HTTP "
    "{status_code}."
)
RES_API_07 = (
    "Ensure that the configuration and the action parameters are valid "
    "for the Saviynt tenant; see the details for the Saviynt response."
)
ERR_API_08 = (
    "Error occurred while {logger_msg}. Invalid JSON response received."
)
ERR_API_09 = (
    "Error occurred while {logger_msg}. Saviynt returned an error: "
    "{api_message}."
)
RES_API_09 = (
    "Ensure that the API user's SAV role allows this operation; see the "
    "details for the Saviynt response."
)
ERR_API_PAGE_LIMIT = (
    "Error occurred while {logger_msg}. The limit of {max_pages} pages was "
    "reached, hence the remaining pages were not pulled."
)
RES_API_PAGE_LIMIT = (
    "Ensure that Netskope support is contacted: the Saviynt list is longer "
    "than the plugin reads in one run."
)

# The token errors name the operation: "validating the credentials"
# when validate() logs in, else "generating the access token".
ERR_AUTH_01 = (
    "Error occurred while {logger_msg}. Invalid credentials provided."
)
RES_AUTH_01 = "Ensure that the Tenant URL, Username and Password are correct."
ERR_AUTH_02 = (
    "Error occurred while {logger_msg}. Invalid response received from "
    "Saviynt."
)
RES_AUTH_02 = RES_AUTH_01
ERR_AUTH_03 = (
    "Error occurred while {logger_msg}. Unable to connect to Saviynt."
)
RES_AUTH_03 = (
    "Ensure that the Tenant URL is correct and reachable from Cloud "
    "Exchange."
)
ERR_AUTH_05 = (
    "Error occurred while {logger_msg}. The access token was rejected "
    "after it was renewed."
)
RES_AUTH_05 = (
    "Ensure that the API user is active and its SAV role allows API access."
)

ERR_PUL_01 = "Error occurred while pulling users."
RES_PUL_01 = (
    "Ensure that the cause of the error logged before this one is fixed, "
    "then wait for the next pull."
)
ERR_PUL_04 = (
    "Error occurred while processing {count} user(s) on page {page}. They "
    "were skipped because the username is missing."
)
RES_PUL_04 = "Ensure that every user in Saviynt has a username."
ERR_PUL_05 = (
    "Error occurred while pulling records. Entity '{entity}' is not "
    "supported; only 'Users' is supported."
)
RES_PUL_05 = (
    "Ensure that only the 'Users' entity is mapped for this configuration."
)

ERR_ACT_01 = (
    "Error occurred while validating the action. Unsupported action "
    "'{action}' provided."
)
RES_ACT_01 = "Ensure that a supported action is selected."
ERR_ACT_03 = (
    "Error occurred while {action_context}. {object} '{name}' was not found "
    "in Saviynt."
)
RES_ACT_03 = (
    "Ensure that the {object} exists in Saviynt, and select it again in the "
    "action configuration."
)
ERR_ACT_04 = (
    "Error occurred while creating the user group '{name}' in Saviynt."
)
RES_ACT_04 = (
    "Ensure that the API user's SAV role allows creating user groups and "
    "that the New User Group Name and Description are valid; see the "
    "details for the Saviynt response."
)
# E-ACT-05, E-ACT-06 and E-ACT-11 are logged once per user group
# or custom property; the usernames are in the details, not the message.
ERR_ACT_05 = (
    "Error occurred while {action_context}. Saviynt rejected {count} "
    "user(s); see the details for the usernames and the Saviynt response."
)
RES_ACT_05 = (
    "Ensure that the User Name field contains the username of an existing "
    "Saviynt user."
)
ERR_ACT_06 = (
    "Error occurred while {action_context}. {count} action(s) have an "
    "invalid User Name; see the details for the values."
)
RES_ACT_06 = "Ensure that the User Name field contains a Saviynt username."
ERR_ACT_07 = (
    "Error occurred while {operation} the user group '{group}' for {count} "
    "user(s). Saviynt returned an error: {api_message}."
)
RES_ACT_07 = (
    "Ensure that the user group exists in Saviynt and that the User Name "
    "field contains Saviynt usernames; see the details for the Saviynt "
    "response."
)
ERR_ACT_09 = (
    "Error occurred while reverting the action '{label}'. Reverting is not "
    "supported, hence {count} record(s) were not sent to "
    f"{PLATFORM_NAME}."
)
RES_ACT_09 = (
    "Ensure that only the 'Add to User Group' and 'Remove from User Group' "
    "actions are reverted."
)
ERR_ACT_11 = (
    "Error occurred while {action_context}. The Value of {count} action(s) "
    "is empty or longer than 255 characters; see the details for the "
    "usernames."
)
VALUE_PROBLEM_EMPTY = "empty"
VALUE_PROBLEM_TOO_LONG = "longer than 255 characters"
RES_ACT_11 = (
    "Ensure that the Value is not empty and is at most 255 characters."
)
ERR_ACT_12 = (
    "Error occurred while {action_context}. The API user is not authorized "
    "to perform this operation."
)
RES_ACT_12 = RES_SAV_ROLE_ACCESS
ERR_ACT_13 = "Error occurred while pulling {objects} from Saviynt."

# Common validation method. The message is the context prefix followed
# by one of the VAL_FRAGMENT_* texts.
VALIDATION_PREFIXES = {
    CONTEXT_CONFIGURATION: (
        "Error occurred while validating configuration parameters."
    ),
    CONTEXT_ACTION: "Error occurred while validating the action.",
}
VALIDATION_MESSAGE_FORMAT = "{prefix} {text}"
VAL_FRAGMENT_REQUIRED = "{label} is a required {context} parameter."
VAL_FRAGMENT_SOURCE_FORBIDDEN = "{label} contains a Source Field value."
VAL_FRAGMENT_SOURCE_REQUIRED = "{label} must be a Source Field value."
VAL_FRAGMENT_INVALID = "Invalid {label} provided."
RES_VAL_01 = "Ensure that the {label} is provided."
RES_VAL_02 = "Ensure that a valid {label} is provided."
RES_ACT_02_STATIC = (
    "Ensure that {label} is selected from the Static Field dropdown."
)
RES_ACT_02_SOURCE = (
    "Ensure that {label} is selected from the Source Field dropdown."
)
ERR_VAL_04 = (
    "Error occurred while validating configuration parameters. Invalid "
    "value provided for Custom Properties."
)
RES_VAL_04 = (
    "Ensure that Custom Properties only has Custom Property 1 to Custom "
    "Property 65 and Additional Custom Property selected."
)
ERR_VAL_05_NAMES = (
    "Error occurred while validating configuration parameters. Invalid "
    "value provided for Custom Property Name."
)
RES_VAL_05_NAMES = (
    "Ensure that Custom Property Name is a comma-separated list of "
    "Saviynt custom properties, each listed once, for example Custom "
    "Property 66, Custom Property 67."
)
ERR_VAL_06 = (
    "Error occurred while validating configuration parameters. Required "
    "field '{field}' is not mapped for the '{entity}' entity."
)
RES_VAL_06 = (
    "Ensure that the '{field}' field is mapped for the '{entity}' entity."
)
ERR_VAL_07 = (
    "Error occurred while validating configuration parameters. Unable to "
    "read users from Saviynt."
)
ERR_VAL_05 = (
    "Error occurred while validating configuration parameters. Invalid "
    "value provided for Pull Entitlement Risk Fields."
)
RES_VAL_05 = (
    "Ensure that Pull Entitlement Risk Fields is set to 'Yes' or 'No'."
)
ERR_VAL_08 = (
    "Error occurred while validating configuration parameters. Unable to "
    "read risky entitlements from Saviynt."
)
ERR_VAL_09 = (
    "Error occurred while validating configuration parameters. Unable to "
    "read risky entitlement assignments from Saviynt."
)
RES_VAL_07_ACCESS = RES_SAV_ROLE_ACCESS.format(endpoint=USERS_ENDPOINT)
RES_VAL_08_ACCESS = RES_SAV_ROLE_ACCESS.format(
    endpoint=GET_ENTITLEMENTS_ENDPOINT
)
RES_VAL_09_ACCESS = RES_SAV_ROLE_ACCESS.format(endpoint=ENT_DETAILS_ENDPOINT)
RES_VAL_07_RETRY = "Ensure that Saviynt is reachable and try again."

# ----------------------------------------------------------------------
# Info and debug messages (after the log prefix)
# ----------------------------------------------------------------------
VALIDATION_SUCCESS_MESSAGE = "Validation successful for CRE Saviynt plugin."
ACTION_VALIDATION_SUCCESS_MESSAGE = (
    "Validation successful for the action '{label}'."
)
MSG_RETRY = (
    "Received {reason} while {logger_msg}. Retrying after {wait:g} "
    "seconds. {remaining} retries remaining."
)
MSG_TOKEN_REJECTED = (
    "Received 401 while {logger_msg}, hence the access token is renewed "
    "and the request is sent once more."
)
MSG_REFRESH_FAILED = (
    "Unable to renew the access token with the refresh token, hence "
    "logging in to Saviynt again."
)
MSG_PULL_COMPLETE = "Successfully pulled {count} user(s) from Saviynt."
MSG_USERS_PAGE = (
    "Successfully pulled {count} user(s) from page {page}. Total users "
    "pulled: {total}."
)
MSG_ENTITLEMENTS_PAGE = (
    "Successfully pulled {count} risky entitlement(s) from page {page}. "
    "Total risky entitlements pulled: {total}."
)
MSG_ASSIGNMENTS_PAGE = (
    "Successfully pulled {count} risky entitlement assignment(s) from page "
    "{page}. Total assignments pulled: {total}."
)
MSG_RISKY_ENTITLEMENTS_TRIMMED = (
    "{count} user(s) have more than {limit} risky entitlement assignment(s), "
    "hence only the {limit} highest-risk entries are stored in 'Risky "
    "Entitlements' for them."
)
MSG_SOURCE_FIELD_DEFERRED = (
    "'{label}' contains a Source Field value, hence it will be validated "
    "when the action is executed."
)
MSG_CREDENTIALS_MISSING = (
    "Tenant URL, Username or Password is not provided, hence the {objects} "
    "cannot be pulled from Saviynt."
)
MSG_USER_GROUP_REUSED = (
    "User group '{group}' already exists in Saviynt, hence it is used for "
    "the action '{label}'."
)
MSG_USER_GROUP_CREATED = (
    "Successfully created the user group '{group}' in Saviynt."
)
MSG_GROUP_RESEND = (
    "Saviynt rejected the request for the user group '{group}' while "
    "{action_context} because {count} user(s) were not found, hence the "
    "other {remaining} user(s) are sent again."
)
MSG_REMAINING_NOT_SENT = (
    "Unable to continue {action_context}, hence {count} record(s) were not "
    "sent to Saviynt."
)
MSG_GROUP_SUMMARY = {
    UPDATE_TYPE_ADD: (
        "Successfully added {count} user(s) to the user group '{group}'."
    ),
    UPDATE_TYPE_REMOVE: (
        "Successfully removed {count} user(s) from the user group "
        "'{group}'."
    ),
}
# Outcome of one slice of a user group with more than one slice.
MSG_GROUP_SLICE_SUMMARY = {
    UPDATE_TYPE_ADD: (
        "Successfully added {count} user(s) in batch {batch} of {total} "
        "to the user group '{group}'."
    ),
    UPDATE_TYPE_REMOVE: (
        "Successfully removed {count} user(s) in batch {batch} of {total} "
        "from the user group '{group}'."
    ),
}
MSG_SLICE_FAILED_CLAUSE = " {failed} user(s) of the batch failed."
# Summary of a revert, keyed by the operation sent to Saviynt.
MSG_GROUP_REVERT_SUMMARY = {
    UPDATE_TYPE_REMOVE: (
        "Successfully reverted the action '{label}' for {count} user(s) by "
        "removing them from the user group '{group}'."
    ),
    UPDATE_TYPE_ADD: (
        "Successfully reverted the action '{label}' for {count} user(s) by "
        "adding them to the user group '{group}'."
    ),
}
# Summary of a revert, keyed by the operation sent to Saviynt.
MSG_CUSTOM_PROPERTY_SUMMARY = {
    CUSTOM_PROPERTY_OP_ADD: (
        "Successfully added the value of the custom property '{name}' for "
        "{count} user(s)."
    ),
    CUSTOM_PROPERTY_OP_REMOVE: (
        "Successfully removed the value of the custom property '{name}' for "
        "{count} user(s)."
    ),
}
# Failure clause of a summary, added only when users failed.
MSG_FAILED_CLAUSE = " {failed} user(s) were not {outcome}."
FAILED_OUTCOME_ADDED = "added"
FAILED_OUTCOME_REMOVED = "removed"
FAILED_OUTCOME_UPDATED = "updated"
# Outcome named in the failure clause of a forward user group summary.
GROUP_FAILED_OUTCOME = {
    UPDATE_TYPE_ADD: FAILED_OUTCOME_ADDED,
    UPDATE_TYPE_REMOVE: FAILED_OUTCOME_REMOVED,
}
MSG_NO_ACTIONS = "No action was received, hence nothing was executed."
MSG_MESSAGE_SEPARATOR = " "
DEBUG_NO_ACTION = (
    "Performed the 'No Action' action for {count} record(s). No API call "
    "was made."
)
DEBUG_MIXED_REVERT = (
    "Received {forward} action(s) to perform and {revert} action(s) to "
    "revert in one batch, hence they are processed separately."
)
DEBUG_API_REQUEST = "API request for {logger_msg}. Endpoint: {method} {url}."
DEBUG_API_RESPONSE = (
    "Received API response for {logger_msg}. Status code: {status_code}."
)
DEBUG_TOKEN_REUSED = "Using the cached access token."
DEBUG_TOKEN_GENERATED = (
    "Generated a new access token, valid for {expires_in:g} seconds."
)
DETAILS_FAILED_USERNAMES_KEY = "failed_usernames"
DETAILS_USERNAME_KEY = "username"
# Per-user errors collected for one user group, role or custom property
# and logged once (E-ACT-05, E-ACT-06, E-ACT-11), keyed by kind.
USER_ERROR_REJECTED = "rejected_users"
USER_ERROR_INVALID_USER_NAME = "invalid_user_names"
USER_ERROR_INVALID_VALUE = "invalid_values"
DETAILS_MESSAGE_KEY = "message"
DETAILS_PROBLEM_KEY = "problem"
# Order, message and resolution of the collected per-user errors.
USER_ERROR_LOGS = (
    (USER_ERROR_INVALID_USER_NAME, ERR_ACT_06, RES_ACT_06),
    (USER_ERROR_INVALID_VALUE, ERR_ACT_11, RES_ACT_11),
    (USER_ERROR_REJECTED, ERR_ACT_05, RES_ACT_05),
)
DETAILS_RESPONSE_KEY = "response"
