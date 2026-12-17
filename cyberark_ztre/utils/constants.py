"""CRE Palo Alto Networks IDIRA plugin constants.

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
PLUGIN_NAME = "Palo Alto Networks IDIRA"
PLATFORM_NAME = "Palo Alto Networks IDIRA"
PLUGIN_VERSION = "2.0.0"
LOG_PREFIX_FORMAT = "{module} {plugin}"
LOG_PREFIX_NAME_FORMAT = "{prefix} [{name}]"
METADATA_NAME_KEY = "name"
METADATA_VERSION_KEY = "version"

# ----------------------------------------------------------------------
# Configuration parameters
# ----------------------------------------------------------------------
CONFIG_TENANT_URL = "url"
CONFIG_USERNAME = "service_user"
CONFIG_PASSWORD = "service_password"
CONFIG_PULL_ADDITIONAL_ATTRIBUTES = "pull_additional_attributes"
CONFIG_LABELS = {
    CONFIG_TENANT_URL: "Tenant URL",
    CONFIG_USERNAME: "Username",
    CONFIG_PASSWORD: "Password",
    CONFIG_PULL_ADDITIONAL_ATTRIBUTES: "Pull Additional Attributes",
}
PULL_YES = "yes"
PULL_NO = "no"
PULL_VALUES = (PULL_YES, PULL_NO)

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

# Keys of a configuration or action parameter definition.
FIELD_LABEL_KEY = "label"
FIELD_KEY_KEY = "key"
FIELD_TYPE_KEY = "type"
FIELD_CHOICES_KEY = "choices"
FIELD_DEFAULT_KEY = "default"
FIELD_MANDATORY_KEY = "mandatory"
FIELD_DESCRIPTION_KEY = "description"
FIELD_TYPE_TEXT = "text"
FIELD_TYPE_CHOICE = "choice"
FIELD_TYPE_MULTICHOICE = "multichoice"
CHOICE_KEY = "key"
CHOICE_VALUE = "value"

# ----------------------------------------------------------------------
# Tenant URL
# ----------------------------------------------------------------------
URL_PATH_SEPARATOR = "/"

# ----------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------
URL_FORMAT = "{base_url}{endpoint}"
METHOD_POST = "POST"
TOKEN_ENDPOINT = "/oauth2/platformtoken"
GET_USER_INFO_ENDPOINT = "/UserMgmt/GetUserInfo"
REDROCK_QUERY_ENDPOINT = "/RedRock/query"
GET_SCHEMA_ENDPOINT = "/ExtData/GetSchema"
SET_COLUMNS_ENDPOINT = "/ExtData/SetColumns"
STORE_ROLE_ENDPOINT = "/Roles/StoreRole"
ADD_TO_ROLE_ENDPOINT = "/SaasManage/AddUsersAndGroupsToRole"
REMOVE_FROM_ROLE_ENDPOINT = "/SaasManage/RemoveUsersAndGroupsFromRole"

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
TOKEN_ERROR_STATUS_CODES = (BAD_REQUEST_STATUS, UNAUTHORIZED_STATUS)

# Log redaction.
MAX_RESPONSE_TEXT_LENGTH = 500
MAX_API_MESSAGE_LENGTH = 300
MAX_LOGGED_VALUE_LENGTH = 100
JWT_REDACTION_PATTERN = r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
BEARER_REDACTION_PATTERN = r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+"
ACCESS_TOKEN_REDACTION_PATTERN = r'("access_token"\s*:\s*")[^"]*(")'
ACCESS_TOKEN_REDACTION_REPLACEMENT = r"\1[REDACTED]\2"
CLIENT_SECRET_REDACTION_PATTERN = r"(client_secret=)[^&\s]*"
CLIENT_SECRET_REDACTION_REPLACEMENT = r"\1[REDACTED]"
REDACTED = "[REDACTED]"
MESSAGE_END_CHARACTER = "."
WORD_SEPARATOR = " "

# ----------------------------------------------------------------------
# Access token
# ----------------------------------------------------------------------
GRANT_TYPE_CLIENT_CREDENTIALS = "client_credentials"
TOKEN_GRANT_TYPE_KEY = "grant_type"
TOKEN_CLIENT_ID_KEY = "client_id"
TOKEN_CLIENT_SECRET_KEY = "client_secret"
ACCESS_TOKEN_KEY = "access_token"
EXPIRES_IN_KEY = "expires_in"
DEFAULT_TOKEN_EXPIRES_IN = 900
# A cached token is renewed when less than this many seconds remain.
TOKEN_REFRESH_MARGIN = 60
STORAGE_ACCESS_TOKEN = "access_token"
STORAGE_TOKEN_EXPIRY = "token_expiry"
STORAGE_CREDENTIALS_HASH = "credentials_hash"

# ----------------------------------------------------------------------
# IDIRA responses
# ----------------------------------------------------------------------
RESPONSE_SUCCESS_KEY = "success"
RESPONSE_RESULT_KEY = "Result"
RESPONSE_RESULTS_KEY = "Results"
RESPONSE_ROW_KEY = "Row"
RESPONSE_FULL_COUNT_KEY = "FullCount"
RESPONSE_COLUMNS_KEY = "Columns"
RESPONSE_MESSAGE_KEY = "Message"
RESPONSE_MESSAGE_ID_KEY = "MessageID"
RESPONSE_ERROR_ID_KEY = "ErrorID"
DETAILS_API_ERROR_FORMAT = (
    "MessageID: {message_id}, ErrorID: {error_id}, Response: {response}"
)
DEFAULT_API_MESSAGE = "No error message was returned"

# MessageIDs of "success": false answers handled by the plugin.
MSG_ID_UNAUTHORIZED = "_I18N_System.UnauthorizedAccessException"
MSG_ID_PRINCIPAL_UNKNOWN = "_I18N_PrincipalUnknown"
MSG_ID_READ_ONLY_ROLE = "_I18N_AddMembersToReadOnlyRole"
MSG_ID_UI_STORAGE = "_I18N_UIStorage"
# Passed as handled_message_ids when the caller logs every
# "success": false answer itself.
HANDLE_ALL_MESSAGE_IDS = "*"

# Administrative rights named in the E-ACT-12 resolution.
RIGHT_ROLE_MANAGEMENT = "Role Management"
RIGHT_USER_MANAGEMENT = "User Management"

# ----------------------------------------------------------------------
# RedRock queries
# ----------------------------------------------------------------------
USERS_PAGE_SIZE = 10000
ROLES_PAGE_SIZE = 1000
ACTION_BATCH_SIZE = 50
VALIDATION_PAGE_SIZE = 1
FIRST_PAGE = 1
# Safety net: a RedRock query never reads more pages than this, even if
# the tenant keeps returning full pages (ERR_API_PAGE_LIMIT is logged).
MAX_REDROCK_PAGES = 1000
CACHING_LIVE = -1
REDROCK_SCRIPT_KEY = "Script"
REDROCK_ARGS_KEY = "args"
REDROCK_PAGE_NUMBER_KEY = "PageNumber"
REDROCK_PAGE_SIZE_KEY = "PageSize"
REDROCK_LIMIT_KEY = "Limit"
REDROCK_CACHING_KEY = "Caching"
REDROCK_SORT_BY_KEY = "SortBy"
REDROCK_DIRECTION_KEY = "direction"
REDROCK_DIRECTION_ASCENDING = True
REDROCK_USERS_SORT_COLUMN = "Username"
COLUMN_SEPARATOR = ", "
QUOTE_CHARACTER = "'"
ESCAPED_QUOTE = "''"
USERS_SELECT_SCRIPT = "Select {columns} from Users ORDER BY Username"
USERS_COUNT_SCRIPT = "Select ID from Users"
USERS_LOOKUP_SCRIPT = "select ID from Users where ID IN ({ids})"
STATIC_ROLES_SCRIPT = (
    "Select ID, Name, RoleType, ReadOnly from Role where RoleType = "
    "{role_type} ORDER BY Name"
)
ROLE_BY_NAME_SCRIPT = "select ID, Name from Role where Name = {name}"
COLUMN_NAME_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]*$"
UUID_PATTERN = (
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{12}$"
)
COLUMN_ID = "ID"
ROLE_ID_COLUMN = "ID"
ROLE_NAME_COLUMN = "Name"
ROLE_TYPE_COLUMN = "RoleType"
ROLE_READ_ONLY_COLUMN = "ReadOnly"
ROLE_TYPE_STATIC = "PrincipalList"
ROLE_ID_KEY = "id"
ROLE_NAME_KEY = "name"
TRUE_TEXT = "true"
FALSE_TEXT = "false"

# ----------------------------------------------------------------------
# Additional attributes (ExtData)
# ----------------------------------------------------------------------
SCHEMA_TABLE_KEY = "Table"
SCHEMA_TABLE_USERS = "users"
SCHEMA_ID_KEY = "ID"
SCHEMA_COLUMNS_KEY = "Columns"
ATTRIBUTE_NAME_KEY = "Name"
ATTRIBUTE_TYPE_KEY = "Type"
ATTRIBUTE_TYPE_TEXT = "Text"
ATTRIBUTE_TYPE_INTEGER = "Integer"
ATTRIBUTE_TYPE_DOUBLE = "Double"
ATTRIBUTE_TYPE_BOOL = "Bool"
ATTRIBUTE_TYPE_DATETIME = "DateTime"
ATTRIBUTE_CHOICE_FORMAT = "{name} ({type})"
ATTRIBUTE_LIST_SEPARATOR = ", "
INTEGER_VALUE_PATTERN = r"^[+-]?\d+$"
# ISO 8601 date (YYYY-MM-DD) or date-time (YYYY-MM-DDTHH:MM[:SS[.fff]])
# with an optional 'Z' or +/-HH:MM offset. Week dates, ordinal dates,
# the basic format (20261209) and a space instead of 'T' do not match.
# Groups: year, month, day, hour, minute, second, offset hour, offset
# minute.
ISO_DATETIME_PATTERN = (
    r"^(\d{4})-(\d{2})-(\d{2})"
    r"(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?"
    r"(?:Z|[+-](\d{2}):(\d{2}))?)?$"
)
# Text of the E-ACT-11 resolution, per attribute type.
ATTRIBUTE_EXPECTED_FORMATS = {
    ATTRIBUTE_TYPE_TEXT: "a non-empty text",
    ATTRIBUTE_TYPE_INTEGER: "a whole number, for example 42",
    ATTRIBUTE_TYPE_DOUBLE: "a number, for example 12.5",
    ATTRIBUTE_TYPE_BOOL: "'true' or 'false'",
    ATTRIBUTE_TYPE_DATETIME: (
        "an ISO 8601 date or date-time, for example 2026-12-09 or "
        "2026-12-09T10:00:00Z"
    ),
}
DEFAULT_ATTRIBUTE_EXPECTED_FORMAT = "a non-empty text"

# ----------------------------------------------------------------------
# Users entity
# ----------------------------------------------------------------------
# Version 2.0.0 computes no CE score: the 'Netskope Normalized Score'
# field and the risk-level normalization of version 1.0.0 are removed,
# and the IDIRA risk fields are pulled unchanged.
ENTITY_USERS = "Users"
ENTITY_USERS_LABEL = "Users"
FIELD_USER_ID = "User ID"
FIELD_EMAIL = "Email"
REQUIRED_ENTITY_FIELDS = (FIELD_USER_ID, FIELD_EMAIL)
FIELD_TYPE_STRING = "string"
FIELD_TYPE_NUMBER = "number"
FIELD_TYPE_BOOLEAN = "boolean"
FIELD_TYPE_DATETIME = "datetime"
MAPPING_COLUMN = "column"
MAPPING_TYPE = "type"
MAPPING_DESCRIPTION = "description"
# Entity field -> RedRock column of the Users table, field type and field
# description, in the order of the entity. CE 7.0 shows the description;
# CE 6.1 ignores it.
USERS_FIELD_MAPPING = {
    FIELD_USER_ID: {
        MAPPING_COLUMN: "ID",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: (
            "Unique ID of the user in Palo Alto Networks IDIRA. The actions "
            "use it to identify the user."
        ),
    },
    "Display Name": {
        MAPPING_COLUMN: "DisplayName",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: "Display name of the user.",
    },
    "Username": {
        MAPPING_COLUMN: "Username",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: (
            "Full login name of the user, including the login suffix. "
            "Example: user@cyberark.cloud.12345."
        ),
    },
    "Login Name": {
        MAPPING_COLUMN: "LoginName",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: "Login name of the user without the suffix.",
    },
    FIELD_EMAIL: {
        MAPPING_COLUMN: "Email",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: (
            "Email address of the user. It can be empty or shared by more "
            "than one user."
        ),
    },
    "Status": {
        MAPPING_COLUMN: "Status",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: (
            "Account status of the user, such as Active or Not Invited."
        ),
    },
    "Status Enum": {
        MAPPING_COLUMN: "StatusEnum",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: (
            "Account status code of the user, such as Active or Created."
        ),
    },
    "Risk Level": {
        MAPPING_COLUMN: "RiskLevel",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: (
            "Risk level of the user from IDIRA, such as No Risk, Low, "
            "Medium or High. Empty when IDIRA has not assessed the user."
        ),
    },
    "Risk Level Localized": {
        MAPPING_COLUMN: "RiskLevelLocalized",
        MAPPING_TYPE: FIELD_TYPE_STRING,
        MAPPING_DESCRIPTION: (
            "Risk level of the user as shown in the IDIRA portal. Unknown "
            "when IDIRA has not assessed the user."
        ),
    },
    "Risk Level Rank": {
        MAPPING_COLUMN: "RiskLevelRank",
        MAPPING_TYPE: FIELD_TYPE_NUMBER,
        MAPPING_DESCRIPTION: (
            "Numeric rank of the risk level of the user. A lower value "
            "means a higher risk."
        ),
    },
}
ATTRIBUTE_FIELD_DESCRIPTION = (
    "Value of the additional attribute '{name}' of the user in Palo Alto "
    "Networks IDIRA."
)
ATTRIBUTE_FIELD_PREFIX = "Attribute - "
# IDIRA attribute type -> entity field type; any other type is a string.
ATTRIBUTE_TYPE_TO_FIELD_TYPE = {
    ATTRIBUTE_TYPE_TEXT: FIELD_TYPE_STRING,
    ATTRIBUTE_TYPE_INTEGER: FIELD_TYPE_NUMBER,
    ATTRIBUTE_TYPE_DOUBLE: FIELD_TYPE_NUMBER,
    ATTRIBUTE_TYPE_BOOL: FIELD_TYPE_BOOLEAN,
    ATTRIBUTE_TYPE_DATETIME: FIELD_TYPE_DATETIME,
}
# IDIRA dates are returned as '/Date(<milliseconds since epoch>)/'.
IDIRA_DATE_PATTERN = r"^/Date\((-?\d+)\)/$"
MILLISECONDS_PER_SECOND = 1000

# ----------------------------------------------------------------------
# Actions
# ----------------------------------------------------------------------
ACTION_NO_ACTION = "generate"
ACTION_ADD_TO_ROLE = "add"
ACTION_REMOVE_FROM_ROLE = "remove"
ACTION_ATTRIBUTE = "add_remove_additional_attribute_value"
ACTION_LABELS = {
    ACTION_NO_ACTION: "No Action",
    ACTION_ADD_TO_ROLE: "Add to Role",
    ACTION_REMOVE_FROM_ROLE: "Remove from Role",
    ACTION_ATTRIBUTE: "Add/Remove Additional Attribute Value",
}
SUPPORTED_ACTIONS = (
    ACTION_ADD_TO_ROLE,
    ACTION_REMOVE_FROM_ROLE,
    ACTION_ATTRIBUTE,
    ACTION_NO_ACTION,
)
ROLE_ACTIONS = (ACTION_ADD_TO_ROLE, ACTION_REMOVE_FROM_ROLE)
# Operation that reverts a role action.
REVERT_OPERATION = {
    ACTION_ADD_TO_ROLE: ACTION_REMOVE_FROM_ROLE,
    ACTION_REMOVE_FROM_ROLE: ACTION_ADD_TO_ROLE,
}
ROLE_OPERATION_ENDPOINTS = {
    ACTION_ADD_TO_ROLE: ADD_TO_ROLE_ENDPOINT,
    ACTION_REMOVE_FROM_ROLE: REMOVE_FROM_ROLE_ENDPOINT,
}
ACTION_PARAMS_KEY = "params"
ACTION_ID_KEY = "id"
ACTION_PERFORM_REVERT_ATTRIBUTE = "performRevert"
ACTION_VALUE_ATTRIBUTE = "value"
ACTION_LABEL_ATTRIBUTE = "label"
ACTION_PARAMETERS_ATTRIBUTE = "parameters"

# Action parameters.
PARAM_USER_ID = "user_id"
PARAM_ROLE = "role"
PARAM_NEW_ROLE_NAME = "new_role_name"
PARAM_ATTRIBUTE_ACTION = "attribute_action"
PARAM_ATTRIBUTE = "attribute"
PARAM_VALUE = "value"
PARAM_LABELS = {
    PARAM_USER_ID: "User ID",
    PARAM_ROLE: "Role",
    PARAM_NEW_ROLE_NAME: "New Role Name",
    PARAM_ATTRIBUTE_ACTION: "Attribute Action",
    PARAM_ATTRIBUTE: "Attribute",
    PARAM_VALUE: "Value",
}
CREATE_NEW_ROLE_VALUE = "create_new_role"
CREATE_NEW_ROLE_LABEL = "Create New Role"
NO_STATIC_ROLES_VALUE = "no_static_roles"
NO_STATIC_ROLES_LABEL = "No static roles found"
NO_ATTRIBUTES_VALUE = "no_attributes"
NO_ATTRIBUTES_LABEL = "No additional attributes found"
MAX_ROLE_NAME_LENGTH = 256
ROLE_DESCRIPTION = "Created from Netskope CE"
STORE_ROLE_NAME_KEY = "Name"
STORE_ROLE_DESCRIPTION_KEY = "Description"
ROLE_MEMBERS_NAME_KEY = "Name"
ROLE_MEMBERS_USERS_KEY = "Users"
ATTRIBUTE_OP_ADD = "add"
ATTRIBUTE_OP_REMOVE = "remove"
ATTRIBUTE_OPERATIONS = (ATTRIBUTE_OP_ADD, ATTRIBUTE_OP_REMOVE)
ATTRIBUTE_OPERATION_CHOICES = [
    {CHOICE_KEY: "Add", CHOICE_VALUE: ATTRIBUTE_OP_ADD},
    {CHOICE_KEY: "Remove", CHOICE_VALUE: ATTRIBUTE_OP_REMOVE},
]
# Value sent to clear an attribute.
ATTRIBUTE_CLEAR_VALUE = ""
# Keys of the per-user and per-action entries built by execute_actions().
ENTRY_KEY = "key"
ENTRY_USER_ID = "user_id"
ENTRY_ACTION_ID = "action_id"
ENTRY_ACTION_IDS = "action_ids"
ENTRY_VALUE = "value"
ROLE_GROUP_BY_ID = "role_id"
ROLE_GROUP_CREATE = "create_new_role"

# Action parameter descriptions.
DESC_USER_ID_ADD = (
    "Palo Alto Networks IDIRA user ID of the user to add to the role. "
    "Select the 'User ID' field of the 'Users' entity from the Source "
    "Field dropdown. Source field only."
)
DESC_USER_ID_REMOVE = (
    "Palo Alto Networks IDIRA user ID of the user to remove from the role. "
    "Select the 'User ID' field of the 'Users' entity from the Source "
    "Field dropdown. Source field only."
)
DESC_USER_ID_ATTRIBUTE = (
    "Palo Alto Networks IDIRA user ID of the user to update. Select the "
    "'User ID' field of the 'Users' entity from the Source Field dropdown. "
    "Source field only."
)
DESC_ROLE_ADD = (
    "Palo Alto Networks IDIRA role to add the user to. Choices are the "
    "tenant's static roles, sorted alphabetically (case-insensitive), "
    "followed by 'Create New Role' (value create_new_role). Each choice "
    "stores the role ID. Static field only."
)
DESC_ROLE_REMOVE = (
    "Palo Alto Networks IDIRA role to remove the user from. Choices are the "
    "tenant's static roles, sorted alphabetically (case-insensitive). Each "
    "choice stores the role ID. Static field only."
)
DESC_NEW_ROLE_NAME = (
    "Name of the role to create. Required only when 'Create New Role' is "
    "selected in Role. If a static role with this name already exists, "
    "that role is used. Static field only."
)
DESC_ATTRIBUTE_ACTION = (
    "Select 'Add' to set the value of the attribute on the user, or "
    "'Remove' to clear it. Options: Add (add), Remove (remove). Static "
    "field only."
)
DESC_ATTRIBUTE = (
    "Palo Alto Networks IDIRA additional attribute to update. Choices are "
    "the tenant's additional attributes from Setup > Settings > Additional "
    "attributes, shown as '<name> (<type>)' and sorted alphabetically "
    "(case-insensitive). Static field only."
)
DESC_VALUE = (
    "Value to set on the attribute. Required when Attribute Action is "
    "'Add', and ignored when it is 'Remove'. The value must match the "
    "attribute type. Source or static field."
)

# ----------------------------------------------------------------------
# Operations used in the log messages ("while <operation>")
# ----------------------------------------------------------------------
LOGGER_MSG_TOKEN = "generating the access token"
LOGGER_MSG_USER_INFO = "validating the credentials"
LOGGER_MSG_COUNT_USERS = "checking the user read access"
LOGGER_MSG_PULL = "pulling users"
LOGGER_MSG_PULL_PAGE = "pulling users from page {page}"
LOGGER_MSG_SCHEMA = "pulling additional attributes"
LOGGER_MSG_ROLES_PAGE = "pulling roles from page {page}"
LOGGER_MSG_ROLES = "pulling roles from Palo Alto Networks IDIRA"
LOGGER_MSG_FIND_ROLE = "finding the role '{name}'"
LOGGER_MSG_CREATE_ROLE = "creating the role '{name}'"
LOGGER_MSG_LOOKUP_USERS = "looking up {count} user(s) for the action '{label}'"
LOGGER_MSG_ROLE_MEMBERS = {
    ACTION_ADD_TO_ROLE: "adding {count} user(s) to the role '{role}'",
    ACTION_REMOVE_FROM_ROLE: (
        "removing {count} user(s) from the role '{role}'"
    ),
}
LOGGER_MSG_SET_ATTRIBUTE = (
    "updating additional attribute '{name}' for user '{user_id}'"
)
LOGGER_MSG_VALIDATE = "validating the configuration"
LOGGER_MSG_VALIDATE_ACTION = "validating the action '{label}'"
LOGGER_MSG_EXECUTE_ACTION = "executing the action '{label}'"
LOGGER_MSG_ROLE_GROUP = "{action_context} for the role '{role}'"
LOGGER_MSG_ATTRIBUTE_GROUP = (
    "executing the action '{label}' for the attribute '{name}'"
)
LOGGER_MSG_REVERT_ACTION = "reverting the action '{label}'"
# What the plugin is doing with an action, keyed by the revert flag. It
# fills the {action_context} of the messages, so that the messages
# logged while reverting say "reverting the action '<label>'".
ACTION_CONTEXT = {
    False: LOGGER_MSG_EXECUTE_ACTION,
    True: LOGGER_MSG_REVERT_ACTION,
}
# A role call made to revert an action, for example "reverting the
# action 'Add to Role' by removing 50 user(s) from the role 'X'".
REVERT_OPERATION_FORMAT = "{action_context} by {operation}"
LOGGER_MSG_LOAD_ATTRIBUTES = "pulling the additional attributes"
LOGGER_MSG_PLUGIN_INFO = "getting the plugin details"
ROLE_OPERATION_TEXT = {
    ACTION_ADD_TO_ROLE: "adding users to",
    ACTION_REMOVE_FROM_ROLE: "removing users from",
}

# ----------------------------------------------------------------------
# Error messages (after the log prefix) and resolutions
# ----------------------------------------------------------------------
ERR_GEN_UNEXPECTED = "Error occurred while {logger_msg}. Error: {error}"

ERR_API_01 = (
    "Error occurred while {logger_msg}. Rate limit reached and the request "
    "was retried {retries} times."
)
ERR_API_02 = (
    "Error occurred while {logger_msg}. Palo Alto Networks IDIRA returned a "
    "server error ({status_code})."
)
ERR_API_03 = (
    "Error occurred while {logger_msg}. Unable to connect to Palo Alto "
    "Networks IDIRA."
)
RES_API_03 = (
    "Ensure that the Tenant URL is reachable from Cloud Exchange and that "
    "the proxy configuration is correct."
)
ERR_API_04 = (
    "Error occurred while {logger_msg}. Palo Alto Networks IDIRA rejected "
    "the request as invalid (400)."
)
ERR_API_05 = "Error occurred while {logger_msg}. Access is forbidden (403)."
RES_API_05 = (
    "Ensure that the service user's role has the administrative rights "
    "listed in the plugin guide."
)
ERR_API_06 = (
    "Error occurred while {logger_msg}. The API endpoint was not found "
    "(404)."
)
RES_IDENTITY_TENANT_URL = (
    "Ensure that the Tenant URL is the Identity tenant URL, for example "
    "https://<identity_id>.id.cyberark.cloud."
)
RES_API_06 = RES_IDENTITY_TENANT_URL
ERR_API_07 = (
    "Error occurred while {logger_msg}. Palo Alto Networks IDIRA returned "
    "status {status_code}."
)
ERR_API_08 = (
    "Error occurred while {logger_msg}. Invalid JSON response received."
)
RES_API_08 = RES_IDENTITY_TENANT_URL
ERR_API_09 = (
    "Error occurred while {logger_msg}. Palo Alto Networks IDIRA returned "
    "an error: {api_message}."
)
ERR_API_PAGE_LIMIT = (
    "Error occurred while {logger_msg}. The limit of {max_pages} pages was "
    "reached, hence the remaining pages were not pulled."
)
# Status code -> (message, resolution) of a failed data call.
API_ERRORS = {
    BAD_REQUEST_STATUS: (ERR_API_04, None),
    FORBIDDEN_STATUS: (ERR_API_05, RES_API_05),
    NOT_FOUND_STATUS: (ERR_API_06, RES_API_06),
}

# The token errors name the operation: "validating the credentials"
# when validate() requests the token, else "generating the access token".
ERR_AUTH_01 = (
    "Error occurred while {logger_msg}. Invalid credentials provided."
)
RES_AUTH_CONFIGURATION = (
    "Ensure that the Tenant URL, Username and Password are correct."
)
RES_AUTH_01 = (
    "Ensure that the Tenant URL, Username and Password are correct and "
    "that the service user has 'Is OAuth confidential client' selected."
)
ERR_AUTH_02 = (
    "Error occurred while {logger_msg}. Invalid response received from "
    "Palo Alto Networks IDIRA."
)
RES_AUTH_02 = RES_AUTH_CONFIGURATION
ERR_AUTH_03 = (
    "Error occurred while {logger_msg}. Unable to connect to Palo Alto "
    "Networks IDIRA."
)
RES_AUTH_03 = RES_AUTH_CONFIGURATION
ERR_AUTH_05 = (
    "Error occurred while {logger_msg}. The access token was rejected "
    "after it was renewed."
)
RES_AUTH_05 = (
    "Ensure that the service user is active and still has 'Is OAuth "
    "confidential client' selected."
)

ERR_PUL_01 = "Error occurred while pulling users."
ERR_PUL_02 = "Error occurred while pulling additional attributes."
ERR_PUL_03 = (
    "Error occurred while pulling additional attribute '{name}'. Its name "
    "cannot be used in a Palo Alto Networks IDIRA query, hence it was "
    "skipped."
)
RES_PUL_03 = (
    "Ensure that the attribute name in Setup > Settings > Additional "
    "attributes contains only letters, digits and underscores, and starts "
    "with a letter."
)
ERR_PUL_04 = (
    "Error occurred while processing {count} user(s) on page {page}. They "
    "were skipped because the user ID is missing."
)
ERR_PUL_05 = (
    "Error occurred while pulling records. Entity '{entity}' is not "
    "supported; only 'Users' is supported."
)

ERR_ACT_01 = (
    "Error occurred while validating the action. Unsupported action "
    "'{action}' provided."
)
RES_ACT_01 = "Ensure that a supported action is selected."
ERR_ACT_03 = (
    "Error occurred while {action_context}. Role '{role}' was not found "
    "or is not a static role in Palo Alto Networks IDIRA."
)
RES_ACT_03 = (
    "Ensure that the role exists in Palo Alto Networks IDIRA and is a "
    "static role, and select it again in the action configuration."
)
ERR_ACT_04 = (
    "Error occurred while creating the role '{name}' in Palo Alto Networks "
    "IDIRA."
)
ERR_ACT_05 = (
    "Error occurred while {action_context}. {count} user(s) were not "
    "found in Palo Alto Networks IDIRA, hence the action was skipped for "
    "them."
)
RES_ACT_05 = (
    "Ensure that the User ID field contains the ID of an existing Palo Alto "
    "Networks IDIRA user."
)
ERR_ACT_06 = (
    "Error occurred while {action_context}. Invalid User ID '{value}' "
    "provided."
)
RES_ACT_06 = (
    "Ensure that the User ID field contains a Palo Alto Networks IDIRA user "
    "ID, for example 568ca5b0-dd25-4dae-bcbf-a4d2066fc5d8."
)
ERR_ACT_07 = (
    "Error occurred while {operation} the role '{role}' for {count} "
    "user(s). Palo Alto Networks IDIRA returned an error: {api_message}."
)
ERR_ACT_08 = (
    "Error occurred while updating additional attribute '{name}' for user "
    "'{user_id}'. Palo Alto Networks IDIRA returned an error: "
    "{api_message}."
)
RES_ACT_08 = "Ensure that the Value matches the attribute type '{type}'."
ERR_ACT_09 = (
    "Error occurred while reverting the action '{label}'. Reverting is not "
    "supported, hence {count} record(s) were not sent to "
    f"{PLATFORM_NAME}."
)
RES_ACT_09 = (
    "Ensure that the 'Add/Remove Additional Attribute Value' action with "
    "Attribute Action 'Remove' is used to clear the attribute value "
    "instead of reverting."
)
ERR_ACT_10 = (
    "Error occurred while executing the action '{label}'. Additional "
    "attribute '{name}' was not found in Palo Alto Networks IDIRA."
)
RES_ACT_10 = (
    "Ensure that the attribute exists in Setup > Settings > Additional "
    "attributes, and select it again in the action configuration."
)
ERR_INVALID_USER_ID = (
    "Error occurred while validating the action. Invalid User ID '{value}' "
    "provided."
)
ERR_INVALID_VALUE = (
    "Error occurred while validating the action. Value '{value}' is not "
    "valid for the {type} attribute."
)
ERR_ACT_11 = (
    "Error occurred while executing the action '{label}'. Value '{value}' "
    "is not valid for the {type} attribute '{name}'."
)
RES_ACT_11 = "Ensure that the Value is {expected}."
ERR_ACT_12 = (
    "Error occurred while {action_context}. The service user is not "
    "authorized to perform this operation."
)
RES_ACT_12 = (
    "Ensure that the service user's role has the '{right}' administrative "
    "right."
)
ERR_ACT_13 = (
    "Error occurred while pulling roles from Palo Alto Networks IDIRA."
)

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
    "value provided for Pull Additional Attributes."
)
RES_VAL_04 = (
    "Ensure that 'Yes' or 'No' is selected for Pull Additional Attributes."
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
    "validate the credentials with Palo Alto Networks IDIRA."
)
RES_VAL_07 = (
    "Ensure that the Username and Password belong to an active service "
    "user with 'Is OAuth confidential client' selected."
)
ERR_VAL_08 = (
    "Error occurred while validating configuration parameters. The service "
    "user cannot read users."
)
RES_VAL_08 = (
    "Ensure that the service user's role has the 'Read Only User "
    "Management' administrative right."
)

# ----------------------------------------------------------------------
# Info and debug messages (after the log prefix)
# ----------------------------------------------------------------------
VALIDATION_SUCCESS_MESSAGE = (
    "Validation successful for CRE Palo Alto Networks IDIRA plugin."
)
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
MSG_PULL_COMPLETE = (
    "Successfully pulled {count} user(s) from Palo Alto Networks IDIRA."
)
MSG_SOURCE_FIELD_DEFERRED = (
    "'{label}' contains a Source Field value, hence it will be validated "
    "when the action is executed."
)
MSG_CREDENTIALS_MISSING = (
    "Tenant URL, Username or Password is not provided, hence the additional "
    "attributes cannot be pulled from Palo Alto Networks IDIRA."
)
MSG_ATTRIBUTES_UNAVAILABLE = (
    "Unable to pull the additional attributes from Palo Alto Networks "
    "IDIRA, hence no additional attribute is listed."
)
MSG_ATTRIBUTE_STOPPED = (
    "Unable to reach Palo Alto Networks IDIRA while updating the attribute "
    "'{name}', hence it was not sent for the remaining user(s) of the "
    "action '{label}'."
)
MSG_ROLE_STOPPED = (
    "Unable to reach Palo Alto Networks IDIRA while {action_context}, "
    "hence the remaining user(s) of the role '{role}' were not sent."
)
MSG_ROLE_GROUPS_STOPPED = (
    "Unable to reach Palo Alto Networks IDIRA while {action_context}, "
    "hence {count} record(s) of the remaining role(s) were not sent."
)
MSG_ROLE_REUSED = (
    "Static role '{name}' already exists in Palo Alto Networks IDIRA, hence "
    "it is used for the action '{label}'."
)
MSG_ROLE_CREATED = (
    "Successfully created the role '{name}' in Palo Alto Networks IDIRA."
)
MSG_PRINCIPAL_FALLBACK = (
    "Palo Alto Networks IDIRA rejected {count} user(s) for the role "
    "'{role}' because one of them is unknown, hence each user is sent on "
    "its own."
)
MSG_PRINCIPAL_FALLBACK_REVERT = (
    "Palo Alto Networks IDIRA rejected {count} user(s) for the role "
    "'{role}' while reverting the action '{label}' because one of them is "
    "unknown, hence each user is sent on its own."
)
MSG_ROLE_SUMMARY = {
    ACTION_ADD_TO_ROLE: (
        "Successfully added {count} user(s) to the role '{role}'. "
        "{skipped} user(s) were skipped."
    ),
    ACTION_REMOVE_FROM_ROLE: (
        "Successfully removed {count} user(s) from the role '{role}'. "
        "{skipped} user(s) were skipped."
    ),
}
# Summary of a revert, keyed by the action that is reverted.
MSG_ROLE_REVERT_SUMMARY = {
    ACTION_ADD_TO_ROLE: (
        "Successfully reverted the action '{label}' for {count} user(s) by "
        "removing them from the role '{role}'. {skipped} user(s) were "
        "skipped."
    ),
    ACTION_REMOVE_FROM_ROLE: (
        "Successfully reverted the action '{label}' for {count} user(s) by "
        "adding them to the role '{role}'. {skipped} user(s) were skipped."
    ),
}
MSG_ATTRIBUTE_SUMMARY = {
    ATTRIBUTE_OP_ADD: (
        "Successfully added the value of the attribute '{name}' for "
        "{count} user(s). {skipped} user(s) were skipped."
    ),
    ATTRIBUTE_OP_REMOVE: (
        "Successfully removed the value of the attribute '{name}' for "
        "{count} user(s). {skipped} user(s) were skipped."
    ),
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
MSG_PAGE_FETCHED = (
    "Successfully pulled {count} user(s) from page {page}. Total users "
    "pulled: {total}."
)
DETAILS_IDS_KEY = "user_ids"
DETAILS_FAILED_IDS_KEY = "failed_user_ids"
