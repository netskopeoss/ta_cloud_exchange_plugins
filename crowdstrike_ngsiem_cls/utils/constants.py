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

CrowdStrike Next-Gen SIEM Constants.
"""

MODULE_NAME = "CLS"
PLATFORM_NAME = "CrowdStrike Next-Gen SIEM"
PLUGIN_VERSION = "1.1.0"

# Cloud Exchange hint: logs handed to transform/push at a time.
CHUNK_SIZE = 5000

# Retries. Rate limit (429) and server errors (5xx) are retried.
MAX_RETRIES = 3
RETRY_SLEEP_TIME = 60  # seconds
MAX_WAIT_TIME = 120  # seconds
SOFT_TIME_LIMIT_ERROR_NAME = "SoftTimeLimitExceeded"

# CrowdStrike Next-Gen SIEM limits: an event is at most 1 MB, and a request
# should hold at most 5000 events and 5 MB (uncompressed).
MAX_EVENT_SIZE_IN_BYTES = 1024 * 1024
MAX_PAYLOAD_CHUNK_SIZE_IN_BYTES = 5000000
MAX_EVENTS_PER_REQUEST = 5000
ENCODING = "utf-8"
RECORD_SEPARATOR = "\n"

HTTP_METHOD_POST = "POST"
HEADER_AUTHORIZATION = "Authorization"
HEADER_CONTENT_TYPE = "Content-Type"
CONTENT_TYPE_JSON = "application/json"

DATA_TYPE_WEBTX = "webtx"

CE_LOG_SOURCE = "netskope-ce"
TAG_LOG_SOURCE = "#ce_log_source"
TAG_LOG_SOURCE_IDENTIFIER = "#ce_log_source_identifier"
TAG_TENANT_NAME = "#ce_tenant_name"

# Configuration keys.
CONFIG_API_URL = "api_url"
CONFIG_TOKEN = "token"
CONFIG_LOG_SOURCE_IDENTIFIER = "log_source_identifier"
CONFIG_TRANSFORM_DATA = "transformData"
FORMAT_JSON = "json"

LABEL_API_URL = "API URL"
LABEL_TOKEN = "API Token"
LABEL_LOG_SOURCE_IDENTIFIER = "Log Source Identifier"

# Mapping file.
MAPPING_TAXONOMY = "taxonomy"
MAPPING_JSON = "json"
MAPPING_JSON_DATA = "jsonData"
NESTED_FIELD_SEPARATOR = "."
MAPPING_SCHEMA = {
    "type": "object",
    "properties": {
        MAPPING_TAXONOMY: {
            "type": "object",
            "properties": {
                MAPPING_JSON: {
                    "type": "object",
                    "patternProperties": {
                        ".*": {
                            "type": "object",
                            "patternProperties": {
                                ".*": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                }
                            },
                        }
                    },
                }
            },
            "required": [MAPPING_JSON],
        }
    },
    "required": [MAPPING_TAXONOMY],
}

# Event time. Alerts and events have "timestamp" (epoch seconds). WebTx has
# the UTC "date" (YYYY-MM-DD) and "time" (HH:MM:SS) fields instead.
TIMESTAMP_FIELDS = ("timestamp", "x-cs-timestamp")
WEBTX_DATE_FIELD = "date"
WEBTX_TIME_FIELD = "time"
MILLISECONDS_THRESHOLD = 1e11  # larger epoch values are milliseconds

# URL.
HEC_PATH = "/services/collector"
CROWDSTRIKE_DOMAIN = ".crowdstrike.com"

# Log messages.
LOG_MESSAGE_TEMPLATE = "{}: {}"
VALIDATION_ERROR_MESSAGE = "Validation error occurred."
VALIDATION_LOG_TEMPLATE = "{}: {} {}"
PLUGIN_INFO_MESSAGE = "Error occurred while getting plugin details."

REQUIRED_FIELD_MESSAGE = "{field} is a required configuration parameter."
REQUIRED_FIELD_RESOLUTION = (
    "Ensure that {field} value is provided in the configuration parameters."
)
INVALID_FIELD_MESSAGE = (
    "Invalid value provided for the configuration parameter '{field}'."
)
INVALID_FIELD_RESOLUTION = (
    "Ensure that valid value for {field} is provided in the configuration "
    "parameters."
)
INVALID_URL_MESSAGE = (
    "Invalid value provided for the configuration parameter '{field}'. It "
    "must be a valid URL, for example "
    "https://<Unique Identifier>.ingest.<Region>.crowdstrike.com"
    "/services/collector"
)
INVALID_URL_RESOLUTION = (
    "Ensure that the API URL is copied from Next-Gen SIEM > Data onboarding "
    "> Data connections > Add connection > HEC / HTTP Event Connector page "
    "in CrowdStrike Next-Gen SIEM. Its path must be exactly "
    "/services/collector."
)
UNKNOWN_HOST_WARNING = (
    "The host of the API URL does not end with '.crowdstrike.com'. The "
    "plugin will continue as it may be a private or government cloud URL."
)

FORMAT_NOT_SUPPORTED_MESSAGE = (
    "The plugin only supports sharing raw JSON logs. Select 'JSON' as the "
    "log format in the Basic plugin configuration."
)
FORMAT_NOT_SUPPORTED_RESOLUTION = (
    "Ensure that JSON is selected as the log format in the Basic plugin "
    "configuration."
)

MAPPING_INVALID_JSON_MESSAGE = (
    "Invalid JSON found in the mapping file provided."
)
MAPPING_INVALID_JSON_RESOLUTION = (
    "Ensure that the mapping file contains a valid JSON object."
)
MAPPING_INVALID_MESSAGE = (
    "Invalid {platform} attribute mapping found. Error: {error}"
)
MAPPING_RESOLUTION = (
    "Ensure that the mapping has a 'taxonomy' > 'json' object, where each "
    "data type has subtypes whose value is a list of Netskope field names."
)
MAPPING_VALIDATION_SUCCESS = "Mapping validation successful."
TRANSFORM_MAPPING_MESSAGE = (
    "[{data_type}][{subtype}] Error occurred while reading the mapping "
    "file. Transformation will be skipped."
)
TRANSFORM_MAPPING_RESOLUTION = (
    "Ensure that the selected mapping file is valid and try again."
)
TRANSFORM_SUBTYPE_MAPPING_RESOLUTION = (
    "Ensure that the mapping file contains the mappings for the "
    "'{data_type}' data type and the '{subtype}' subtype under 'taxonomy' "
    "> 'json'."
)
TRANSFORM_RECORD_MESSAGE = (
    "[{data_type}][{subtype}] Error occurred while transforming the "
    "log(s). Transformation of the current record(s) will be skipped."
)
TRANSFORM_RECORD_RESOLUTION = (
    "Ensure that the data pulled from Netskope is a valid JSON object and "
    "the mappings provided in the mapping file are valid. Check the "
    "details for more information."
)
TRANSFORM_SKIPPED_MESSAGE = (
    "[{data_type}][{subtype}] Plugin couldn't process {count} records "
    "because they either had no data or contained invalid/missing fields "
    "according to the configured mapping. Therefore, the transformation "
    "and ingestion for those records were skipped."
)
TIME_FALLBACK_MESSAGE = (
    "[{data_type}][{subtype}] {count} log(s) had no valid timestamp. The "
    "current time was used for them."
)

PUSH_START_MESSAGE = (
    "Initializing the sharing of {count} [{data_type}]:[{subtype}] logs to "
    "the {platform} server. UUID: {uid}"
)
PUSH_NO_DATA_MESSAGE = (
    "[{data_type}] [{subtype}] Received empty transformed data hence the "
    "ingestion of the log(s) will be skipped."
)
PUSH_BATCH_LOGGER_MESSAGE = (
    "ingesting {count} log(s) of data type '{data_type}' and subtype "
    "'{subtype}' in batch {batch} into {platform} having UUID '{uid}'"
)
PUSH_BATCH_MESSAGE = (
    "[{data_type}] [{subtype}] Successfully ingested {count} log(s) in "
    "batch {batch}. Total log(s) pushed: {total}. UUID: {uid}"
)
PUSH_SUCCESS_MESSAGE = (
    "[{data_type}] [{subtype}] Successfully ingested {count} log(s) to "
    "{platform} server."
)
PUSH_SKIPPED_MESSAGE = (
    " Skipped the ingestion of {count} log(s) because they were larger than "
    "the 1 MB event limit, could not be converted to JSON or were rejected "
    "by {platform}."
)
PUSH_REJECTED_MESSAGE = (
    "[{data_type}][{subtype}] Error occurred while ingesting {count} "
    "log(s) in batch {batch}. {platform} rejected the request, so these "
    "log(s) were skipped."
)
PUSH_ALL_REJECTED_MESSAGE = (
    "[{data_type}][{subtype}] Error occurred while ingesting data to "
    "{platform} server. Every request was rejected."
)
PUSH_FAILED_MESSAGE = (
    "[{data_type}][{subtype}] Error occurred while ingesting data to "
    "{platform} server. {count} log(s) failed to be ingested."
)
PUSH_UNEXPECTED_MESSAGE = (
    "[{data_type}][{subtype}] Unexpected error occurred while ingesting "
    "data to {platform} server."
)
PUSH_RESOLUTION = (
    "Ensure that the API URL and API Token are valid and that "
    f"{PLATFORM_NAME} is reachable from Cloud Exchange. Cloud Exchange will "
    "retry the logs that were not ingested."
)
REJECTED_RESOLUTION = (
    f"Ensure that the API URL is the HEC / HTTP Event Connector URL of "
    f"{PLATFORM_NAME} and that the connector accepts JSON data."
)

# Validation.
VALIDATION_SENDING_MESSAGE = (
    "Sending a validation event to {host} to verify the API URL and API "
    "Token. The event is only used for validation and can be ignored."
)
VALIDATION_SUCCESS = (
    f"Validation successful for {MODULE_NAME} {PLATFORM_NAME} plugin."
)
VALIDATION_SUCCESS_LOG = (
    "Validation successful. A validation event was ingested into "
    f"{PLATFORM_NAME}; it can be ignored."
)
VALIDATION_LOGGER_MESSAGE = "validating the configuration parameters"
VALIDATION_EVENT_MESSAGE = (
    "Netskope Cloud Exchange validation event. This event was sent by the "
    "{platform} plugin ({module}, v{version}) for the configuration "
    "'{config_name}' to verify the API URL and API Token. It can be safely "
    "ignored."
)
VALIDATION_EVENT_TYPE = "validation"
UNEXPECTED_ERROR_MESSAGE = "Error occurred while {logger_msg}."
UNEXPECTED_ERROR_RESOLUTION = (
    "Ensure that the configuration parameters are valid and check the "
    "details for more information."
)

# Responses.
HTTP_STATUS_REASONS = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    413: "Payload Too Large",
    429: "Too Many Requests",
}
VALIDATION_HINTS = {
    400: (
        "Verify the API URL and API Token provided in the configuration "
        "parameters."
    ),
    401: "Verify the API Token provided in the configuration parameters.",
    403: "Verify the API Token has permission to ingest data.",
    404: "Verify the API URL provided in the configuration parameters.",
    413: "The validation event was too large. This should not happen.",
    429: "The rate limit was reached. Try again in a few minutes.",
}
RESOLUTIONS = {
    400: (
        "Ensure that the API URL and API Token are valid and that the HEC "
        "/ HTTP Event Connector accepts JSON data."
    ),
    401: (
        "Ensure that the API Token provided in the configuration "
        "parameters is valid, or generate a new one from the HEC / HTTP "
        "Event Connector page."
    ),
    403: (
        "Ensure that the API Token has the permission to ingest data into "
        "the HEC / HTTP Event Connector."
    ),
    404: (
        "Ensure that the API URL provided in the configuration parameters "
        "is correct and ends with /services/collector."
    ),
    413: (
        "Ensure that the data pulled from Netskope does not have logs with "
        "very large fields."
    ),
    429: (
        "Ensure that the rate of the requests is within the limit of "
        f"{PLATFORM_NAME}, wait for a few minutes and try again."
    ),
}
SERVER_ERROR_RESOLUTION = (
    f"Ensure that {PLATFORM_NAME} is available and try again later."
)
CLIENT_ERROR_RESOLUTION = (
    "Ensure that the configuration parameters provided are valid and try "
    "again."
)
RETRY_MESSAGE = (
    "Received status code {status_code} while {logger_msg}. Retrying "
    "after {wait_time} second(s). {remaining} retries remaining."
)
RETRY_EXCEEDED_MESSAGE = (
    "Error occurred while {logger_msg}. Received status code "
    "{status_code} and the maximum retries were exceeded."
)
RETRY_EXCEEDED_RESOLUTION = (
    f"Ensure that {PLATFORM_NAME} is available and try again later."
)
RETRY_AFTER_EXCEEDED_MESSAGE = (
    "Error occurred while {logger_msg}. {platform} asked to wait {seconds} "
    "second(s), which is longer than the {maximum} second(s) limit."
)
RETRY_AFTER_EXCEEDED_RESOLUTION = (
    "Cloud Exchange will retry this push. If it keeps happening, ensure "
    f"that {PLATFORM_NAME} is available and the volume of data sent is "
    "within its limits."
)
INVALID_RESPONSE_MESSAGE = (
    "Error occurred while {logger_msg}. Invalid JSON response received "
    "from {platform}."
)
INVALID_RESPONSE_RESOLUTION = (
    "Ensure that the API URL points to the HEC / HTTP Event Connector of "
    f"{PLATFORM_NAME}."
)
