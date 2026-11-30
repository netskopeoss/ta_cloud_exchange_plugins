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

CTO Jira Plugin constants.
"""
MODULE_NAME = "CTO"
PLATFORM_NAME = "Jira"
PLUGIN_VERSION = "2.4.0"
DEFAULT_WAIT_TIME = 60
MAX_API_CALLS = 4
LIMIT = 50
USERS_PER_PAGE = 1000

# Authentication method (manifest key: auth_method). A single, one-level
# choice instead of auth_identity_type gating credential_type, so switching
# methods can never leave a hidden field's stale value gating another
# field's visibility.
AUTH_METHOD_USER_API_TOKEN = "user_api_token"
AUTH_METHOD_SERVICE_ACCOUNT_API_TOKEN = "service_account_api_token"
AUTH_METHOD_SERVICE_ACCOUNT_OAUTH2 = "service_account_oauth2"

# Internal identity/credential labels returned by _resolve_auth_method.
# Not manifest keys; auth_method is resolved to one of these pairs.
IDENTITY_USER = "user"
IDENTITY_SERVICE_ACCOUNT = "service_account"
CRED_API_TOKEN = "api_token"
CRED_OAUTH2 = "oauth2"

# Atlassian OAuth 2.0 (client credentials) token endpoint. Returns a Bearer
# token; no refresh token is issued, so an expired token is re-minted by the
# 401 force-mint-and-retry-once path (no time based expiry tracking).
OAUTH_TOKEN_URL = "https://auth.atlassian.com/oauth/token"

# Service account credentials (both scoped API token and OAuth 2.0) must call
# Jira through this gateway instead of the site domain, hence the Cloud ID.
OAUTH_API_BASE = "https://api.atlassian.com/ex/jira/{cloud_id}"

# Unauthenticated endpoint on the site domain returning {"cloudId": "..."}.
TENANT_INFO_ENDPOINT = "/_edge/tenant_info"
JIRA_ENDPOINTS = {
   "GET_ISSUE": "/rest/api/3/issue/{issue_id}",
   "GET_PROJECTS": "/rest/api/3/project/search",
   "SET_ISSUE_STATUS": "/rest/api/3/issue/{task_id}/transitions",
   "GET_ISSUE_FIELDS": (
      "/rest/api/3/issue/createmeta/{project_id}/issuetypes/{issue_type}"
   ),
   "GET_EDIT_ISSUE_FIELDS": "/rest/api/3/issue/{issue_id}/editmeta",
   "CREATE_ISSUE": "/rest/api/3/issue",
   "SEARCH_JQL": "/rest/api/3/search/jql",
   "UPDATE_ISSUE": "/rest/api/3/issue/{task_id}",
   "VALIDATE_CONNECTIVITY": "/rest/api/3/myself",
   "GET_AVAILABLE_FIELDS": "/rest/api/3/field",
   "GET_USERS": "/rest/api/3/users/search",
}
