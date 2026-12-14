"""
BSD 3-Clause License.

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

CTO Freshservice Plugin constants.
"""
import re

MODULE_NAME = "CTO"
PLATFORM_NAME = "Freshservice"
PLUGIN_VERSION = "1.0.0"

# --- Configuration keys (manifest key = label in snake_case) ----------------
AUTH_STEP = "auth"
PARAMS_STEP = "params"
URL_KEY = "freshservice_url"
URL_LABEL = "Freshservice URL"
API_KEY_KEY = "api_key"
API_KEY_LABEL = "API Key"
REQUESTER_EMAIL_KEY = "requester_email"
REQUESTER_EMAIL_LABEL = "Requester Email"

# --- HTTP / retry behaviour -------------------------------------------------
REQUEST_TIMEOUT = 60  # seconds
# Characters of an API response kept in the details of an error log.
MAX_LOG_RESPONSE_CHARS = 1000
DEFAULT_WAIT_TIME = 60  # used when a 429 has no usable Retry-After header
SERVER_ERROR_WAIT_TIME = 10  # base back-off (seconds) for 5xx on safe methods
MAX_API_CALLS = 4
MAX_RETRY_AFTER = 300  # never sleep longer than 5 minutes
# Methods that can be re-sent after a 5xx without risking a duplicate write.
# POST is deliberately excluded (create ticket / add note could duplicate).
RETRYABLE_SERVER_ERROR_METHODS = ("GET", "PUT")
JSON_HEADERS = {
    "Accept": "application/json",
    "Content-Type": "application/json",
}
# Freshservice expects the API key as the user name and any password.
BASIC_AUTH_PASSWORD = "X"

# --- Pagination -------------------------------------------------------------
# Freshservice: per_page default 30, max 100; avoid page numbers above 500.
PER_PAGE = 100
MAX_PAGES = 500

# --- Storage cache ----------------------------------------------------------
CACHE_TTL_SECONDS = 3600
CACHE_KEY = "cache"
# Hash of the Freshservice URL and API key the storage was filled with. When
# it changes, the cache and the sync state are cleared.
CONFIG_HASH_KEY = "config_hash"
CONFIG_HASH_LENGTH = 16
CACHE_AGENTS_BY_EMAIL = "agents_by_email"
CACHE_AGENTS_BY_ID = "agents_by_id"

# --- URL / value validation -------------------------------------------------
HTTPS_SCHEME = "https"
FRESHSERVICE_DOMAIN_SUFFIX = ".freshservice.com"
HOSTNAME_REGEX = re.compile(
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$"
)
EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")

# --- Endpoints (relative to https://<domain>.freshservice.com) -------------
ENDPOINTS = {
    "TICKETS": "/api/v2/tickets",
    "TICKET": "/api/v2/tickets/{ticket_id}",
    "TICKET_NOTES": "/api/v2/tickets/{ticket_id}/notes",
    "TICKET_FORM_FIELDS": "/api/v2/ticket_form_fields",
    "WORKSPACES": "/api/v2/workspaces",
    "GROUPS": "/api/v2/groups",
    "AGENTS": "/api/v2/agents",
    "AGENT": "/api/v2/agents/{agent_id}",
    "REQUESTERS": "/api/v2/requesters",
}
# Requesters lookup that also returns agents (an agent can be a requester).
INCLUDE_AGENTS_PARAMS = {"include_agents": "true"}
TICKET_LINK = "{base_url}/a/tickets/{ticket_id}"
# Tags are only returned by "View a Ticket" when they are included.
INCLUDE_TAGS_PARAMS = {"include": "tags"}

# --- Sync -------------------------------------------------------------------
# Tickets of every workspace are listed with workspace_id=0.
ALL_WORKSPACES_PARAMS = {"workspace_id": 0}
DELETED_FILTER_PARAMS = {"filter": "deleted"}
UPDATED_SINCE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
# Marker of the next page in the "link" response header of list endpoints.
NEXT_PAGE_REL = 'rel="next"'
SYNC_STATE_KEY = "sync_state"
SYNC_CHECKPOINT = "checkpoint"
SYNC_LAST_FULL = "last_full_sync"
# A full pass stopped by the rate limit resumes after this ticket id, and
# its start time becomes the checkpoint once it completes.
SYNC_FULL_CURSOR = "full_sync_cursor"
SYNC_FULL_STARTED = "full_sync_started"
# Tickets that could not be read; they are read again in the next cycle.
SYNC_RETRY_IDS = "retry_ids"
# Changes are listed from the last checkpoint minus this overlap, so that
# tickets updated while a cycle runs, or a small clock skew, are not missed.
SYNC_OVERLAP_SECONDS = 300
# Every ticket is read one by one on the first sync and then once a day.
# This catches tickets purged from the trash, which no list returns.
FULL_SYNC_INTERVAL_SECONDS = 86400

# --- Workspaces (queues) ----------------------------------------------------
# Only active workspaces are offered as queues; draft or inactive ones
# cannot receive tickets.
WORKSPACE_ACTIVE_STATE = "active"

# --- Enumerations (id -> name) ---------------------------------------------
# Source: Freshservice API v2 ticket properties.
STATUS_MAP = {2: "Open", 3: "Pending", 4: "Resolved", 5: "Closed"}
PRIORITY_MAP = {1: "Low", 2: "Medium", 3: "High", 4: "Urgent"}
# Urgency and Impact: Low 1, Medium 2, High 3.
URGENCY_MAP = {1: "Low", 2: "Medium", 3: "High"}
IMPACT_MAP = {1: "Low", 2: "Medium", 3: "High"}
# Documented sources, with the names shown on Freshservice. Like a custom
# status, any other source of the account is mapped by its numeric ID.
SOURCE_MAP = {
    1: "Email",
    2: "Portal",
    3: "Phone",
    4: "Chat",
    5: "Feedback Widget",
    6: "Yammer",
    7: "AWS CloudWatch",
    8: "PagerDuty",
    9: "Walk-up",
    10: "Slack",
    11: "Chatbot",
    12: "Workplace",
    13: "Employee Onboarding",
    14: "Alerts",
    15: "MS Teams",
    18: "Employee Offboarding",
}
# Ticket types accepted by the Create/Update Ticket API (case sensitive).
TICKET_TYPES = ["Incident", "Service Request", "Major Incident"]

# --- Mapping fields ---------------------------------------------------------
NOTE_FIELD = "note"
REQUESTER_FIELD = "email"
GROUP_FIELD = "group_id"
RESPONDER_FIELD = "responder_id"
# (label, API key, updateAble). These keys map 1:1 to the documented ticket
# create/update request attributes. Custom ticket fields are discovered
# dynamically from the ticket form fields of every active workspace.
CORE_FIELDS = [
    ("Subject", "subject", False),
    ("Description", "description", False),
    ("Requester Email", REQUESTER_FIELD, False),
    ("Status", "status", False),
    ("Priority", "priority", False),
    ("Urgency", "urgency", False),
    ("Impact", "impact", False),
    ("Source", "source", False),
    ("Type", "type", False),
    ("Group (Name or ID)", GROUP_FIELD, False),
    ("Assigned Agent (Email or ID)", RESPONDER_FIELD, False),
    ("Department ID", "department_id", False),
    ("Category", "category", False),
    ("Sub-Category", "sub_category", False),
    ("Item", "item_category", False),
    ("Tags", "tags", False),
    ("CC Emails", "cc_emails", False),
    ("Resolution Notes", "resolution_notes", False),
    ("Note", NOTE_FIELD, True),
]
CORE_FIELD_KEYS = [field[1] for field in CORE_FIELDS]
# Levels of the standard Category field. They are ticket attributes, not
# custom fields, and a lower level needs the level above it.
CATEGORY_FIELDS = ("category", "sub_category", "item_category")

# --- Default mappings -------------------------------------------------------
DEFAULT_SUBJECT = (
    "Netskope $appCategory alert name: $alertName, Event Name: $alert_name"
)
DEFAULT_DESCRIPTION = (
    "Alert/Event ID: $id\nAlert/Event App: $app\n"
    "Alert/Event User: $user\n\n"
    "Alert Name: $alertName\nAlert Type: $alertType\n"
    "Alert App Category: $appCategory\n\n"
    "Event Name: $alert_name\nEvent Type: $eventType"
)
# Default values of the fields Freshservice requires on create. Other
# fields (e.g. Urgency and Impact) are not mapped by default.
DEFAULT_FIELD_VALUES = [
    ("status", "Open"),
    ("priority", "Medium"),
]
# Key of the Deduplication mappings in the queue default mappings.
DEDUP_MAPPINGS_KEY = "dedup"
DEFAULT_DEDUP_NOTE = (
    "Received new alert/event with Alert/Event ID: $id and Alert Name: "
    "$alertName, Event Name: $alert_name in Cloud Exchange."
)
# Responses of an update for a ticket that no longer exists: 404 when it
# was deleted permanently, 405 when it is in the trash (only GET allowed).
TICKET_GONE_CODES = (404, 405)
# Fields not sent when an incident duplicate updates its ticket. They are
# set on create (Status and Priority only because Freshservice requires
# them), and an analyst may have changed them since.
UPSERT_SKIPPED_FIELDS = (
    "subject",
    "description",
    "status",
    "priority",
    "resolution_notes",
)
# Note added for a duplicate when no Note is mapped.
FALLBACK_DEDUP_NOTE = (
    "Received new {event_type} with Alert/Event ID: {alert_id} in Cloud "
    "Exchange."
)
# Default Status mapping: CE status -> Freshservice status name. A synced
# status that is not in the mapping is returned as "other", which maps to
# Other, because Cloud Exchange would otherwise show it as New.
MAPPING_CONFIG_KEY = "mapping_config"
OTHER_VALUE = "other"
DEFAULT_STATUS_MAPPINGS = [
    ("New", "Open"),
    ("In Progress", ""),
    ("On Hold", "Pending"),
    ("Closed", "Closed"),
    ("Deleted", ""),
    ("Other", OTHER_VALUE),
]

# --- Resolutions ------------------------------------------------------------
RESOLUTION_URL = (
    f"Ensure that the {URL_LABEL} is correct, in the format "
    "https://<domain>.freshservice.com."
)
RESOLUTION_API_KEY = (
    "Ensure that the API Key is valid and enabled for the agent. An "
    "Account Admin can enable it from Admin > User Management > Agents > "
    "agent > Permissions."
)
RESOLUTION_PERMISSIONS = (
    "Ensure that the agent of the API Key has a role in the selected "
    "workspace that can view, create and edit tickets and view agents and "
    "groups."
)
RESOLUTION_FORBIDDEN = (
    "Ensure that the API Key is valid and enabled for the agent, and the "
    "agent has a role in the selected workspace that allows this action."
)
RESOLUTION_BAD_REQUEST = (
    "Ensure that the values mapped in the queue configuration are valid for "
    "the selected workspace on Freshservice. The reason is in the API "
    "response."
)
RESOLUTION_NOT_FOUND = (
    f"Ensure that the {URL_LABEL} is correct and the ticket or record still "
    "exists on Freshservice."
)
RESOLUTION_CONFLICT = (
    "Ensure that the ticket is not changed by another request at the same "
    "time, and retry."
)
RESOLUTION_RATE_LIMIT = (
    "Ensure that the API rate limit of the Freshservice account is not used "
    "up by other integrations, or reduce the number of tickets processed."
)
RESOLUTION_SERVER_ERROR = (
    "Ensure that the Freshservice server is reachable and responding, and "
    "retry after some time."
)
RESOLUTION_READ_TIMEOUT = (
    "Ensure that the Freshservice server is reachable and responds within "
    f"{REQUEST_TIMEOUT} seconds."
)
RESOLUTION_PROXY = (
    "Ensure that the proxy configuration of Cloud Exchange is correct and "
    "the proxy server is reachable."
)
RESOLUTION_CONNECTION = (
    f"Ensure that the {URL_LABEL} is correct and the Freshservice server is "
    "reachable from Cloud Exchange, directly or through the configured "
    "proxy."
)
RESOLUTION_INVALID_RESPONSE = (
    f"Ensure that the {URL_LABEL} points to your Freshservice account, e.g. "
    "https://<domain>.freshservice.com."
)
RESOLUTION_UNEXPECTED = (
    "Ensure that the plugin configuration is correct. If the error "
    "persists, check the details of this log."
)
RESOLUTION_PLUGIN_INFO = (
    "Ensure that the manifest.json file of the plugin is present and valid."
)
RESOLUTION_TICKET_RESPONSE = (
    "Ensure that the ticket was created on Freshservice. If it was, the "
    "next alert matching it will be added to a new ticket."
)
RESOLUTION_NOTE = (
    "Ensure that the ticket exists on Freshservice and the agent of the API "
    "Key can add notes to it."
)
RESOLUTION_TICKET_READ = (
    "Ensure that the agent of the API Key can view the ticket on "
    "Freshservice."
)
RESOLUTION_FIELDS = (
    "Ensure that the agent of the API Key can view the ticket fields of the "
    "active workspaces on Freshservice."
)
RESOLUTION_FIELD_VALUE = (
    "Ensure that the {label} is mapped to one of: {valid}."
)
RESOLUTION_MANDATORY_FIELD = (
    "Ensure that the {label} is mapped in the queue configuration."
)
RESOLUTION_VALID_VALUE = (
    "Ensure that the {label} is mapped in the queue configuration to one "
    "of: {valid}."
)
RESOLUTION_MAPPINGS = (
    "Ensure that the queue configuration has the field mappings for the "
    "ticket."
)
RESOLUTION_REQUESTER_MAPPING = (
    "Ensure that the Requester Email is mapped to a valid email address, or "
    f"the {REQUESTER_EMAIL_LABEL} configuration parameter is a valid email "
    "address."
)
RESOLUTION_QUEUE = (
    "Ensure that the queue is a workspace listed in the queue "
    "configuration. Reselect the queue if the workspace was removed on "
    "Freshservice."
)
RESOLUTION_REQUESTER = (
    f"Ensure that the {REQUESTER_EMAIL_LABEL} is the email address of an "
    "active requester or agent on Freshservice."
)
RESOLUTION_REQUESTER_LOOKUP = (
    "Ensure that the agent of the API Key can view requesters on "
    "Freshservice."
)
RESOLUTION_WORKSPACES = (
    "Ensure that the agent of the API Key can view workspaces on "
    "Freshservice."
)
RESOLUTION_PAGE_LIMIT = (
    "Ensure that the number of records to read from Freshservice is within "
    f"the limit of {MAX_PAGES * PER_PAGE} record(s)."
)
RESOLUTION_SYNC_RATE_LIMIT = (
    "Ensure that the API rate limit of the Freshservice account is not used "
    "up by other integrations. The remaining tickets are synced in the next "
    "cycle."
)
RESOLUTION_CONFIGURATION = (
    "Ensure that the configuration parameters are provided and valid."
)
# Resolution per HTTP status code of a failed API call.
STATUS_RESOLUTIONS = {
    400: RESOLUTION_BAD_REQUEST,
    401: RESOLUTION_API_KEY,
    403: RESOLUTION_FORBIDDEN,
    404: RESOLUTION_NOT_FOUND,
    409: RESOLUTION_CONFLICT,
    429: RESOLUTION_RATE_LIMIT,
}
# Validation calls only reach the tickets list, so a 400/404 there means
# the URL is wrong and a 401/403 means the API key is.
VALIDATION_STATUS_RESOLUTIONS = {
    400: RESOLUTION_URL,
    401: RESOLUTION_API_KEY,
    403: RESOLUTION_API_KEY,
    404: RESOLUTION_URL,
    429: RESOLUTION_RATE_LIMIT,
}

# --- API error fields -------------------------------------------------------
# Field reported when the Assigned Agent is not a member of the Group.
AGENT_GROUP_ERROR_FIELD = "agent_group_id"

# --- Error messages ---------------------------------------------------------
# Reason logged with the exit code of a failed API call.
HTTP_ERROR_REASONS = {
    400: "Bad Request",
    401: "Unauthorized access",
    403: "Forbidden",
    404: "Resource not found",
    409: "Conflict",
    429: "API rate limit exceeded",
}
# Messages shown on the configuration screen when validation fails.
VALIDATION_ERROR_MESSAGES = {
    400: (
        f"Received exit code 400, Bad Request. Verify the {URL_LABEL} "
        "provided in the Authentication parameters."
    ),
    401: (
        "Received exit code 401, Unauthorized access. Verify the API Key "
        "provided in the Authentication parameters."
    ),
    403: (
        "Received exit code 403, Forbidden. Verify that the API Key is valid "
        "and enabled for the agent, and that the agent has permission to "
        "view tickets."
    ),
    404: (
        f"Received exit code 404, Resource not found. Verify the {URL_LABEL} "
        "provided in the Authentication parameters."
    ),
    429: (
        "Received exit code 429, API rate limit exceeded. Retry after some "
        "time."
    ),
}
VALIDATION_TIMEOUT_MESSAGE = (
    f"Read timeout error occurred while connecting to {PLATFORM_NAME}. "
    f"Verify the {URL_LABEL} provided and that {PLATFORM_NAME} is reachable."
)
VALIDATION_PROXY_MESSAGE = (
    "Proxy error occurred. Verify the proxy configuration provided in the "
    "Cloud Exchange settings."
)
VALIDATION_CONNECTION_MESSAGE = (
    f"Unable to establish connection with {PLATFORM_NAME}. Verify the "
    f"{URL_LABEL} provided in the Authentication parameters."
)
VALIDATION_INVALID_RESPONSE_MESSAGE = (
    f"Invalid response received from {PLATFORM_NAME}. Verify the "
    f"{URL_LABEL} provided in the Authentication parameters."
)
VALIDATION_UNEXPECTED_MESSAGE = (
    f"Unexpected error occurred while connecting to {PLATFORM_NAME}. Check "
    "the logs for more details."
)
RESOLUTION_REQUESTER_FORMAT = (
    f"Ensure that the {REQUESTER_EMAIL_LABEL} is a valid email address, "
    "e.g. netskope-ce@example.com."
)
