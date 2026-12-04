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

Netskope ITSM constants.
"""

IGNORED_RAW_KEYS = [
    "_id",
    "alert_name",
    "alert_type",
    "app",
    "appcategory",
    "type",
    "file_type",
    "user",
    "timestamp",
]
# Events have no dedicated app/appCategory/type model fields (unlike Alert),
# so those must stay in rawData to remain usable by mappings and business
# rules. file_type is kept out here since it is already carried on the
# Event model via the fileType field.
EVENT_IGNORED_RAW_KEYS = [
    "_id",
    "alert_name",
    "alert_type",
    "file_type",
    "user",
    "timestamp",
]
REQUEST_RATE_LIMIT_DELAY = 30
REQUEST_RATE_LIMIT_DELAY_ON_ERROR = 2
MAX_API_CALLS = 4
INCIDENT_UPDATE_API = "{}/api/v2/incidents/update"
INCIDENT_DETAILS_LINK = "{tenant_url}/ns#/incmgmt?view=detail&incidentId={dlp_incident_id}"
MODULE_NAME = "CTO"
PLUGIN_NAME = "Netskope CTO"
PLATFORM_NAME = "Netskope"
PLUGIN_VERSION = "2.6.0"
DEFAULT_STATUS_VALUE_MAP = {
    "New": "new",
    "In Progress": "in_progress",
    "Resolved": "closed"
}
VALID_SEVERITY_VALUES = [
    "Low", "Medium", "High", "Critical"
]
INCIDENT_BATCH_SIZE = 10
