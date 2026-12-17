"""CRE Delinea Plugin constants.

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


PLATFORM_NAME = "Delinea"
PLUGIN_NAME = "Delinea"
MODULE_NAME = "CRE"
PLUGIN_VERSION = "1.0.0"

# Entity and action values.
USERS_ENTITY = "Users"
ACTION_GROUP_MANAGEMENT = "group_management"
ACTION_GENERATE = "generate"
SUPPORTED_ACTIONS = (ACTION_GROUP_MANAGEMENT, ACTION_GENERATE)
ACTION_LABELS = {
    ACTION_GROUP_MANAGEMENT: "User Group Management",
    ACTION_GENERATE: "No Action",
}

# Operations of the User Group Management action.
OPERATION_ADD = "add"
OPERATION_REMOVE = "remove"
OPERATION_LABELS = {
    OPERATION_ADD: "Add to Group",
    OPERATION_REMOVE: "Remove from Group",
}

# Parameter types used by the validation helper.
CONFIGURATION = "configuration"
ACTION = "action"

# Configuration keys and labels.
CONFIG_URL = "url"
CONFIG_USERNAME = "username"
CONFIG_PASSWORD = "password"
CONFIG_FETCH_DETAILS = "fetch_additional_details"
URL_LABEL = "Tenant URL"
USERNAME_LABEL = "Username"
PASSWORD_LABEL = "Password"
FETCH_DETAILS_LABEL = "Fetch Additional Details"

# Action parameter keys and labels.
PARAM_USER_ID = "user_id"
PARAM_OPERATION = "operation"
PARAM_GROUP = "group"
PARAM_NEW_GROUP_NAME = "new_group_name"
USER_ID_LABEL = "User ID"
OPERATION_LABEL = "Operation"
GROUP_LABEL = "Group"
NEW_GROUP_NAME_LABEL = "New Group Name"
CREATE_GROUP_LABEL = "Create New Group"
CREATE_GROUP_ID = "create"
CREATE_BUCKET_PREFIX = "create:"

# API endpoints. All paths are relative to the Tenant URL.
TOKEN_ENDPOINT = "/identity/api/oauth2/token/xpmplatform"
GET_USERS_ENDPOINT = "/identity/api/CDirectoryService/GetUsers"
LOCAL_GROUPS_ENDPOINT = "/identity/api/entities/localgroups"
CREATE_GROUP_ENDPOINT = "/identity/api/LocalGroups/StoreLocalGroup"
TENANT_DETAILS_ENDPOINT = "/tenantprofile/api/Tenant/{tenant_id}"
GROUP_MEMBERS_ENDPOINT = (
    "/identity/api/LocalGroups/GetPagedLocalGroupMembers"
)
ADD_USERS_ENDPOINT = (
    "/identity/api/LocalGroups/AddUsersAndGroupsToLocalGroup"
)
REMOVE_USERS_ENDPOINT = (
    "/identity/api/LocalGroups/RemoveUsersAndGroupsFromLocalGroup"
)
GROUP_ENDPOINTS = {
    OPERATION_ADD: ADD_USERS_ENDPOINT,
    OPERATION_REMOVE: REMOVE_USERS_ENDPOINT,
}

# Authentication.
TOKEN_GRANT_TYPE = "client_credentials"
TOKEN_SCOPE = "xpmheadless"
DEFAULT_TOKEN_EXPIRY = 3600
TOKEN_EXPIRY_MARGIN = 60

# Retry handling.
MAX_API_CALLS = 4
DEFAULT_WAIT_TIME = 60
MAX_WAIT_TIME = 300

# Group action batching.
BATCH_SIZE = 100

# Group membership.
GROUP_MEMBERSHIP_LABEL = "Group Membership"
DETAIL_GROUP_MEMBERSHIP = "user_group_membership"
FETCH_DETAIL_LABELS = {
    DETAIL_GROUP_MEMBERSHIP: "User Group Membership",
}
MEMBERS_PAGE_SIZE = 100
MEMBER_TYPE_USER = "User"

# A name that matches no group. It keeps the validation call small.

# User fields.
USER_ID_FIELD = "User ID"
# The tenant id is the first label of the host, so
# https://netskope.delinea.app gives 'netskope'.
TENANT_ID_REGEX = r"^(?P<tenant_id>[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)\."
UUID_REGEX = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
TRANSFORMATION_LOWERCASE = "lowercase"
USERS_FIELD_MAPPING = {
    "User ID": {"key": "Uuid"},
    "Username": {"key": "Name"},
    "Display Name": {"key": "DisplayName"},
    "Email": {"key": "Mail", "transformation": TRANSFORMATION_LOWERCASE},
    "Reports To": {"key": "ReportsTo"},
}

# Messages.
INVALID_ENTITY_MESSAGE = (
    "Invalid entity found. Delinea only supports Users entity."
)
EMPTY_ERROR_MESSAGE = "{field_name} is a required {parameter_type} parameter."
INVALID_ERROR_MESSAGE = (
    "Invalid {field_name} provided in the {parameter_type} parameters."
)
UNSUPPORTED_ACTION_MESSAGE = "Unsupported action provided."
INVALID_USER_ID_MESSAGE = "User ID must be a valid Delinea user ID (UUID)."
GROUP_NOT_STATIC_MESSAGE = (
    "Group must be selected from the Static field dropdown."
)
OPERATION_NOT_STATIC_MESSAGE = (
    "Operation must be selected from the Static field dropdown."
)
INVALID_FETCH_DETAILS_MESSAGE = (
    "Fetch Additional Details must only hold the values offered in the "
    "configuration."
)
INVALID_OPERATION_MESSAGE = (
    "Operation must be 'Add to Group' or 'Remove from Group'."
)
CREATE_GROUP_OPERATION_MESSAGE = (
    "Create New Group can only be used with the 'Add to Group' operation."
)
REVERT_GROUP_NOT_FOUND_MESSAGE = (
    "Could not revert: the group '{group_name}' does not exist, so there "
    "is nothing to undo."
)
GROUP_NOT_FOUND_MESSAGE = "Group must reference an existing local group."
NEW_GROUP_NAME_REQUIRED_MESSAGE = (
    "New Group Name is required when Create New Group is selected."
)
NEW_GROUP_NAME_NOT_STATIC_MESSAGE = (
    "New Group Name must be provided as a Static field."
)
UNEXPECTED_VALIDATION_MESSAGE = "Unexpected error. Check logs."
VALIDATION_SUCCESS_MESSAGE = "Validation successful."

# HTTP error text. The validation text points to the configuration.
ERROR_REASONS = {
    400: "The request was not valid.",
    401: "Delinea did not accept the access token.",
    403: "The service user does not have the needed permission.",
    404: "The requested item was not found.",
    429: "Delinea received too many requests.",
}
VALIDATION_ERROR_REASONS = {
    400: "Check the values in the configuration parameters.",
    401: "Check the Username and the Password.",
    403: "The service user does not have the needed permission.",
    404: "Check the Tenant URL.",
    429: "Delinea received too many requests.",
}
ERROR_RESOLUTIONS = {
    400: "Check the values sent to Delinea and try again.",
    401: "Check the Username, Password and Tenant URL.",
    403: "Give the permissions listed in the plugin guide to the "
    "service user in Delinea.",
    404: "Check the Tenant URL and that the item exists in Delinea.",
    429: "Wait a few minutes and try again.",
}
SERVER_ERROR_RESOLUTION = (
    "Check that the Delinea service is running and try again later."
)
UNEXPECTED_STATUS_RESOLUTION = (
    "Check the Tenant URL and the permissions of the service user in "
    "Delinea, then try again."
)
NOT_JSON_RESOLUTION = (
    "Check that the Tenant URL points to your Delinea tenant and not to a "
    "login page or a proxy page."
)
GROUP_PERMISSION_RESOLUTION = (
    "Check that the service user has the group-management permission in "
    "Delinea."
)
USER_READ_RESOLUTION = (
    "Check that the service user has the user read permission in Delinea."
)
SUCCESS_FALSE_RESOLUTION = (
    "Check the message from Delinea and the permissions of the service user."
)
UNKNOWN_USER_RESOLUTION = (
    "One or more User IDs in this batch are not in Delinea. Delinea "
    "fails the whole batch when any one of them is unknown. Check the "
    "'Last Updated' field of the records and pull the users again."
)
GROUP_ACTION_RESOLUTION = (
    "Select an existing group or 'Create New Group' in the action, and "
    "check that the service user can manage groups in Delinea."
)
BAD_USER_ID_RESOLUTION = (
    "Map the User ID to the 'User ID' field of the 'Users' entity."
)
BAD_GROUP_RESOLUTION = (
    "Select a group from the Static dropdown. For 'Create New Group', "
    "enter a 'New Group Name'."
)
FETCH_DETAILS_RESOLUTION = (
    "Select 'User Group Membership' in the 'Fetch Additional Details' "
    "configuration parameter, or leave it empty."
)
TENANT_RESOLUTION = (
    "Check the Tenant URL. It must be the URL of your Delinea Platform "
    "tenant, for example https://<tenant>.delinea.app."
)
MEMBERSHIP_RESOLUTION = (
    "Check that the service user can read the members of the group in "
    "Delinea. The Group Membership field keeps its stored value until "
    "every group can be read."
)
BAD_OPERATION_RESOLUTION = (
    "Select 'Add to Group' or 'Remove from Group' in the 'Operation' "
    "field of the action."
)
ENTITY_RESOLUTION = "Use the 'Users' entity with the Delinea plugin."
ACTION_RESOLUTION = "Use 'User Group Management' or 'No Action'."

# Texts for request errors: message, resolution, and the text added to the
# message and the resolution when the call is made by the validation.
REQUEST_ERRORS = {
    "timeout": (
        "The request timed out while {logger_msg}.",
        "Check the network access to Delinea and try again.",
        " Check the Tenant URL.",
        "Check that the Tenant URL is correct and that Cloud Exchange can "
        "reach it.",
    ),
    "proxy": (
        "Proxy error while {logger_msg}.",
        "Check the proxy settings in Cloud Exchange.",
        " Check the proxy settings.",
        "Check the proxy settings in Cloud Exchange and that the proxy can "
        "reach the Tenant URL.",
    ),
    "connection": (
        "Could not connect to Delinea while {logger_msg}.",
        "Check the network access to Delinea.",
        " Check the Tenant URL.",
        "Check that the Tenant URL is correct and that Cloud Exchange can "
        "reach it.",
    ),
    "http": (
        "An HTTP error occurred while {logger_msg}.",
        "Check that the Delinea service is running and try again.",
        " Check the Tenant URL.",
        "Check that the Tenant URL is correct and try again.",
    ),
    "request": (
        "The request failed while {logger_msg}.",
        "Check the Tenant URL and try again.",
        " Check the Tenant URL.",
        "Check that the Tenant URL is correct, starts with https:// and "
        "try again.",
    ),
}
INVALID_CREDENTIALS_MESSAGE = (
    "Invalid Username, Password or Tenant URL provided in the "
    "configuration parameters."
)

# Words used in the group action logs.
ACTION_WORDS = {
    OPERATION_ADD: {
        "past": "Added",
        "ing": "adding",
        "base": "add",
        "to": "to",
    },
    OPERATION_REMOVE: {
        "past": "Removed",
        "ing": "removing",
        "base": "remove",
        "to": "from",
    },
}
