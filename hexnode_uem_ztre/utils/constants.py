"""
BSD 3-Clause License

Copyright (c) 2021, Netskope OSS
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.

CRE Hexnode UEM plugin constants.
"""

MODULE_NAME = "CRE"
PLATFORM_NAME = "Hexnode UEM"
PLUGIN_NAME = "Hexnode UEM"
PLUGIN_VERSION = "1.0.0"

# API paths. Every endpoint is built as f"{base_url}{API_VERSION_PATH}{path}".
API_VERSION_PATH = "/api/v1"
DEVICES_ENDPOINT = "/devices/"
DEVICE_DETAIL_ENDPOINT = "/devices/{id}/"
USERS_ENDPOINT = "/users/"
USER_DETAIL_ENDPOINT = "/users/{id}/"
DEVICE_GROUPS_ENDPOINT = "/devicegroups/"
DEVICE_GROUP_ENDPOINT = "/devicegroups/{id}/"
USER_GROUPS_ENDPOINT = "/usergroups/"
USER_GROUP_ENDPOINT = "/usergroups/{id}/"
POLICIES_ENDPOINT = "/policy/"
ASSOCIATE_POLICY_ENDPOINT = "/actions/associate_policy/"
REMOVE_POLICY_ENDPOINT = "/actions/remove_policy/"
SCAN_DEVICE_ENDPOINT = "/actions/scan_device/"

# Paging. PAGE_SIZE is the only page size used by every list call.
PAGE_SIZE = 250

# Retry rules.
MAX_API_CALLS = 4
DEFAULT_WAIT_TIME = 60
MAX_WAIT_TIME = 300
# HTTP 429 and every 5xx status code are retried.
RETRY_STATUS_CODE = 429
MIN_SERVER_ERROR_CODE = 500
MAX_SERVER_ERROR_CODE = 599

# Actions.
DEFAULT_ACTION_BATCH_SIZE = 100
MIN_ACTION_BATCH_SIZE = 1
MAX_ACTION_BATCH_SIZE = 1000
MAX_GROUP_NAME_LENGTH = 250
MAX_HEXNODE_ID = 2**63 - 1
GROUP_DESCRIPTION = "Created by Netskope Cloud Exchange"
CREATE_NEW_GROUP_VALUE = "create_new_group"
CREATE_NEW_GROUP_LABEL = "Create New Group"
UPDATE_PROGRESS_INTERVAL = 100

# Entities and configuration values.
DEVICES_ENTITY = "Devices"
USERS_ENTITY = "Users"
SUPPORTED_ENTITIES = (DEVICES_ENTITY, USERS_ENTITY)
DEVICE_DETAILS = "device_details"
USER_DETAILS = "user_details"
FETCH_DETAILS_CHOICES = {
    DEVICE_DETAILS: "Device Details",
    USER_DETAILS: "User Details",
}
ENTITY_DETAILS_OPTION = {
    DEVICES_ENTITY: DEVICE_DETAILS,
    USERS_ENTITY: USER_DETAILS,
}
THROTTLE_TIME_KEY = "throttle_api_call_time"
THROTTLE_TIME_LABEL = "API Sleep Time"
MIN_THROTTLE_TIME = 0
MAX_THROTTLE_TIME = 10
BATCH_SIZE_CHOICES = ("Yes", "No")
BATCH_SIZE_PARAMS = {
    "device_group_batch_size": "Device Group Action Batch Size",
    "user_group_batch_size": "User Group Action Batch Size",
    "policy_batch_size": "Policy Action Batch Size",
    "scan_device_batch_size": "Scan Device Action Batch Size",
}
ACTION_BATCH_SIZE_KEYS = {
    "device_group_management": "device_group_batch_size",
    "user_group_management": "user_group_batch_size",
    "device_policy_management": "policy_batch_size",
    "user_policy_management": "policy_batch_size",
    "scan_device": "scan_device_batch_size",
}

# ID field and required fields for each entity.
ENTITY_ID_FIELD = {
    DEVICES_ENTITY: "Device ID",
    USERS_ENTITY: "User ID",
}
REQUIRED_FIELDS = {
    DEVICES_ENTITY: ("Device ID", "Device Serial Number"),
    USERS_ENTITY: ("User ID", "Email Address"),
}
ENTITY_LIST_ENDPOINT = {
    DEVICES_ENTITY: DEVICES_ENDPOINT,
    USERS_ENTITY: USERS_ENDPOINT,
}
ENTITY_DETAIL_ENDPOINT = {
    DEVICES_ENTITY: DEVICE_DETAIL_ENDPOINT,
    USERS_ENTITY: USER_DETAIL_ENDPOINT,
}
ENTITY_SINGULAR = {
    DEVICES_ENTITY: "device",
    USERS_ENTITY: "user",
}

# Entity labels, shown in the CE mapping page.
ENTITY_LABELS = {
    DEVICES_ENTITY: "Devices",
    USERS_ENTITY: "Users",
}

# Entity fields: (name, EntityFieldType member name, required, description).
# The name is also used as the field label.
DEVICE_LIST_FIELDS = [
    (
        "Device ID",
        "STRING",
        True,
        "Hexnode ID of the device. Used as the unique key of the record.",
    ),
    ("Device Serial Number", "STRING", True, "Serial number of the device."),
    ("Device Name", "STRING", False, "Name of the device in Hexnode."),
    ("Model", "STRING", False, "Model name of the device."),
    (
        "Operating System",
        "STRING",
        False,
        "Name of the operating system, for example Microsoft Windows 11"
        " Pro.",
    ),
    ("OS Version", "STRING", False, "Version of the operating system."),
    (
        "Device Type",
        "STRING",
        False,
        "Type of the device as reported by Hexnode, for example pc or"
        " laptop.",
    ),
    (
        "Enrollment Status",
        "STRING",
        False,
        "Enrollment status of the device in Hexnode, for example enrolled.",
    ),
    (
        "Last Reported",
        "DATETIME",
        False,
        "Time the device last reported to Hexnode.",
    ),
    (
        "Compliance Status",
        "STRING",
        False,
        "Compliance of the device in Hexnode: 'Compliant' or"
        " 'Non-Compliant'.",
    ),
    (
        "User ID",
        "REFERENCE",
        False,
        "Hexnode ID of the user the device is assigned to. Links to the"
        " User ID of the Users entity.",
    ),
    ("UDID", "STRING", False, "Unique device identifier (UDID)."),
    (
        "MAC Address",
        "LIST",
        False,
        "MAC addresses of the device. The device list gives the Wi-Fi MAC"
        " address; with 'Device Details' selected, the Wi-Fi, Ethernet"
        " and Bluetooth MAC addresses from the device details are added."
        " Duplicate values are removed.",
    ),
    (
        "IMEI",
        "LIST",
        False,
        "IMEI numbers of the device. With 'Device Details' selected, the"
        " IMEI numbers from the device details are added. Duplicate values"
        " are removed.",
    ),
    ("Asset Tag", "STRING", False, "Asset tag of the device."),
]
DEVICE_DETAIL_FIELDS = [
    (
        "Platform",
        "STRING",
        False,
        "Platform of the device, for example windows or macos.",
    ),
    (
        "User Email Address",
        "STRING",
        False,
        "Email address of the user the device is assigned to.",
    ),
    (
        "IP Address",
        "LIST",
        False,
        "IP addresses reported by the device. Duplicate values are"
        " removed.",
    ),
    (
        "Public IP Address",
        "STRING",
        False,
        "Public IP address of the device.",
    ),
    ("Manufacturer", "STRING", False, "Manufacturer of the device."),
    (
        "OS Build Version",
        "STRING",
        False,
        "Build version of the operating system.",
    ),
    (
        "Supervised",
        "STRING",
        False,
        "Whether the device is supervised: 'Yes' or 'No'.",
    ),
    (
        "Agent Active",
        "STRING",
        False,
        "Whether the Hexnode agent on the device is active: 'Yes' or"
        " 'No'.",
    ),
    (
        "Lost Mode",
        "STRING",
        False,
        "Lost Mode of the device: 'Enabled' or 'Disabled'.",
    ),
    (
        "Last Scanned",
        "DATETIME",
        False,
        "Time the device was last scanned by Hexnode.",
    ),
    (
        "Last Notified",
        "DATETIME",
        False,
        "Time the device was last notified by Hexnode.",
    ),
    (
        "Device Groups",
        "LIST",
        False,
        "Names of the device groups the device is in.",
    ),
    (
        "Policies",
        "LIST",
        False,
        "Names of the policies associated with the device.",
    ),
    (
        "Blacklisted Apps",
        "LIST",
        False,
        "Names of the apps on the device that are blacklisted in Hexnode.",
    ),
]
USER_LIST_FIELDS = [
    (
        "User ID",
        "STRING",
        True,
        "Hexnode ID of the user. Used as the unique key of the record.",
    ),
    ("User Name", "STRING", False, "Name of the user."),
    ("Email Address", "STRING", True, "Email address of the user."),
    (
        "User Principal Name",
        "STRING",
        False,
        "User principal name (UPN) of the user.",
    ),
    (
        "Domain",
        "STRING",
        False,
        "Domain of the user in Hexnode, for example active directory.",
    ),
    ("Department", "STRING", False, "Department of the user."),
    (
        "Total Devices",
        "NUMBER",
        False,
        "Number of devices assigned to the user.",
    ),
]
USER_DETAIL_FIELDS = [
    (
        "Non-Compliant Devices",
        "NUMBER",
        False,
        "Number of the user's devices that are not compliant.",
    ),
    (
        "Inactive Devices",
        "NUMBER",
        False,
        "Number of the user's devices that are inactive.",
    ),
    (
        "Last Reported",
        "DATETIME",
        False,
        "Last reported time of the user in Hexnode.",
    ),
    (
        "User Groups",
        "LIST",
        False,
        "Names of the user groups the user is in.",
    ),
    (
        "Policies",
        "LIST",
        False,
        "Names of the policies associated with the user.",
    ),
]

# Field mappings: field name -> (transformation, [API keys in dot notation]).
# The "_list." prefix reads values taken from the device list call.
DEVICE_LIST_MAPPING = {
    "Device ID": ("id", ["id"]),
    "Device Serial Number": ("text", ["serial_number"]),
    "Device Name": ("text", ["device_name"]),
    "Model": ("text", ["model_name"]),
    "Operating System": ("text", ["os_name"]),
    "OS Version": ("text", ["os_version"]),
    "Device Type": ("text", ["device_type"]),
    "Enrollment Status": ("text", ["enrollment_status"]),
    "Last Reported": ("datetime", ["last_reported"]),
    "Compliance Status": ("compliance", ["compliant"]),
    "User ID": ("id", ["user.id"]),
    "UDID": ("text", ["udid"]),
    "MAC Address": ("mac_list", ["wifi_mac"]),
    "IMEI": ("list", ["imei"]),
    "Asset Tag": ("text", ["asset_tag"]),
}
DEVICE_DETAIL_MAPPING = {
    "Platform": ("text", ["platform"]),
    "User Email Address": ("text", ["user.email"]),
    "MAC Address": (
        "mac_list",
        [
            "_list.wifi_mac",
            "device.wifi_mac",
            "network.ethernet_mac",
            "network.bluetooth_mac",
            "network.win_ethernet_mac_add1",
        ],
    ),
    "IP Address": (
        "list",
        [
            "device.ipaddress",
            "network.ipaddress",
            "network.win_associated_wifi_ip",
        ],
    ),
    "Public IP Address": ("text", ["network.public_ip_address"]),
    "IMEI": ("list", ["_list.imei", "device.imei_1", "device.imei_2"]),
    "Manufacturer": ("text", ["device.manufacture"]),
    "OS Build Version": ("text", ["device.build_version"]),
    "Supervised": ("yes_no", ["device.is_supervised"]),
    "Agent Active": ("yes_no", ["agent_active"]),
    "Lost Mode": ("lost_mode", ["lostmode"]),
    "Last Scanned": ("datetime", ["lastscanned"]),
    "Last Notified": ("datetime", ["lastnotified"]),
    "Device Groups": ("names", ["device_groups"]),
    "Policies": ("names", ["policies"]),
    "Blacklisted Apps": ("blacklisted", ["applications"]),
}
USER_LIST_MAPPING = {
    "User ID": ("id", ["id"]),
    "User Name": ("text", ["name"]),
    "Email Address": ("text", ["email"]),
    "User Principal Name": ("text", ["upn"]),
    "Domain": ("text", ["domain"]),
    "Department": ("text", ["department"]),
    "Total Devices": ("number", ["total_devices"]),
}
USER_DETAIL_MAPPING = {
    "Non-Compliant Devices": ("number", ["non_compliant_count"]),
    "Inactive Devices": ("number", ["inactive_count"]),
    "Last Reported": ("datetime", ["last_reported"]),
    "User Groups": ("names", ["groups"]),
    "Policies": ("names", ["policies"]),
}
ENTITY_LIST_MAPPING = {
    DEVICES_ENTITY: DEVICE_LIST_MAPPING,
    USERS_ENTITY: USER_LIST_MAPPING,
}
ENTITY_DETAIL_MAPPING = {
    DEVICES_ENTITY: DEVICE_DETAIL_MAPPING,
    USERS_ENTITY: USER_DETAIL_MAPPING,
}

# Actions: value -> label.
ACTION_LABELS = {
    "device_group_management": "Device Group Management",
    "user_group_management": "User Group Management",
    "device_policy_management": "Device Policy Management",
    "user_policy_management": "User Policy Management",
    "scan_device": "Scan Device",
    "generate": "No Action",
}
# Action value -> (target kind, member type).
ACTION_OPERATIONS = {
    "device_group_management": ("device_group", "device"),
    "user_group_management": ("user_group", "user"),
    "device_policy_management": ("policy", "device"),
    "user_policy_management": ("policy", "user"),
    "scan_device": ("scan", "device"),
}
# Member type -> ID parameter, request body keys and group endpoint.
# 'body_key' is the ID list key of the policy and scan requests. It is also
# the key of the member list in the group returned by the group endpoint.
MEMBER_TYPES = {
    "device": {
        "id_param": "device_id",
        "id_label": "Device ID",
        "body_key": "devices",
        "add_key": "add_devices",
        "remove_key": "remove_devices",
        "group_endpoint": DEVICE_GROUP_ENDPOINT,
    },
    "user": {
        "id_param": "user_id",
        "id_label": "User ID",
        "body_key": "users",
        "add_key": "add_users",
        "remove_key": "remove_users",
        "group_endpoint": USER_GROUP_ENDPOINT,
    },
}
REVERSE_OPERATION = {
    "add": "remove",
    "remove": "add",
    "associate": "remove_policy",
    "remove_policy": "associate",
}
# Choice value -> label of the 'Action' parameter.
GROUP_ACTIONS = {"add": "Add", "remove": "Remove"}
POLICY_ACTIONS = {"associate": "Associate Policy", "remove": "Remove Policy"}
# Choice value -> operation used for buckets and logs.
GROUP_OPERATIONS = {"add": "add", "remove": "remove"}
POLICY_OPERATIONS = {"associate": "associate", "remove": "remove_policy"}
USER_POLICY_NOTE = (
    " A policy given to a user is also listed on that user's devices, and"
    " removing it from the user removes it from those devices."
)

# Target kind -> settings used to list, resolve and create targets.
GROUP_KINDS = {
    "device_group": {
        "label": "device group",
        "title": "Device group",
        "list_endpoint": DEVICE_GROUPS_ENDPOINT,
        "name_param": "device_group_name",
        "id_param": "device_id",
        "id_label": "Device ID",
        "member": "device",
    },
    "user_group": {
        "label": "user group",
        "title": "User group",
        "list_endpoint": USER_GROUPS_ENDPOINT,
        "name_param": "user_group_name",
        "id_param": "user_id",
        "id_label": "User ID",
        "member": "user",
    },
}

# Log text for each (kind, operation). "{verb}" is filled with a verb form.
ACTION_LOG_TEXT = {
    ("device_group", "add"): "{verb} {n} device(s) to device group '{name}'",
    ("device_group", "remove"): (
        "{verb} {n} device(s) from device group '{name}'"
    ),
    ("user_group", "add"): "{verb} {n} user(s) to user group '{name}'",
    ("user_group", "remove"): "{verb} {n} user(s) from user group '{name}'",
    ("policy", "associate"): (
        "{verb} policy '{name}' with {n} {member}(s)"
    ),
    ("policy", "remove_policy"): (
        "{verb} policy '{name}' from {n} {member}(s)"
    ),
    ("scan", "scan"): "{verb} {n} device(s)",
}
# Operation -> short text for the bucket summary log.
SUMMARY_OPERATION_TEXT = {
    "add": "add to",
    "remove": "remove from",
    "associate": "associate",
    "remove_policy": "remove",
}
ACTION_VERBS = {
    "add": ("adding", "add", "added"),
    "remove": ("removing", "remove", "removed"),
    "associate": ("associating", "associate", "associated"),
    "remove_policy": ("removing", "remove", "removed"),
    "scan": ("scanning", "scan", "scanned"),
}

# Common messages and resolutions.
INVALID_ENTITY_MSG = (
    "Invalid entity found. Hexnode UEM plugin only supports 'Devices'"
    " and 'Users' entities."
)
INVALID_API_KEY_MSG = "Invalid API Key provided."
API_KEY_RESOLUTION = (
    "Verify the API key under Admin → API in the Hexnode portal."
)
FETCH_ACCESS_RESOLUTION = "Verify the API key and its access in Hexnode."
INVALID_BASE_URL_MSG = "Invalid Base URL. Unable to reach the Hexnode UEM API."
BASE_URL_RESOLUTION = (
    "Verify the Base URL is the address you use to sign in to the"
    " Hexnode portal."
)
NETWORK_RESOLUTION = "Verify network access and proxy settings."
SSL_RESOLUTION = "Verify the SSL certificate or the SSL validation setting."
RETRY_RESOLUTION = "Wait a few minutes and try again."
LIST_RESOLUTION = "Verify the Base URL, API Key and network connectivity."
SCAN_REVERT_MSG = (
    "Revert action is not supported for 'Scan Device' action in Hexnode"
    " UEM plugin."
)
BATCH_FAILURE_RESOLUTION = "Check that the IDs exist in Hexnode and try again."
GROUP_MEMBER_RESOLUTION = (
    "Check that the IDs exist in Hexnode and that the group is not a"
    " dynamic group, then try again."
)
BATCH_ERROR_RESOLUTION = "Check the log details for the cause, then try again."
CREATE_GROUP_RESOLUTION = (
    "Check the group name and the API key permissions, then try again."
)
OTHER_ERROR_RESOLUTION = "Check the Base URL and API key, then try again."
REPEATED_PAGE_RESOLUTION = "Try again later."
