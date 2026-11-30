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

CTO Jira plugin.
"""
import hashlib
import json
import re
import traceback
from typing import List, Dict, Tuple, Union
from urllib.parse import urlparse

from netskope.integrations.itsm.plugin_base import (
    PluginBase,
    ValidationResult,
    MappingField,
)
from netskope.integrations.itsm.models import (
    FieldMapping,
    Queue,
    Task,
    TaskStatus,
    Alert,
    Event,
    UpdatedTaskValues,
    CustomFieldsSectionWithMappings,
    CustomFieldMapping
)

from .utils.constants import (
    AUTH_METHOD_SERVICE_ACCOUNT_API_TOKEN,
    AUTH_METHOD_SERVICE_ACCOUNT_OAUTH2,
    AUTH_METHOD_USER_API_TOKEN,
    CRED_API_TOKEN,
    CRED_OAUTH2,
    IDENTITY_SERVICE_ACCOUNT,
    IDENTITY_USER,
    LIMIT,
    OAUTH_API_BASE,
    PLATFORM_NAME,
    PLUGIN_VERSION,
    MODULE_NAME,
    USERS_PER_PAGE,
    JIRA_ENDPOINTS,
)
from .utils.helper import (
    JiraITSMPluginHelper,
    JiraITSMPluginException,
)


class JiraPlugin(PluginBase):
    """Jira CTO plugin implementation."""

    def __init__(
        self,
        name,
        *args,
        **kwargs,
    ):
        """Jira plugin initializer.

        Args:
            name (str): Plugin configuration name.
        """
        super().__init__(
            name,
            *args,
            **kwargs,
        )
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{MODULE_NAME} {self.plugin_name} [{name}]"
        self.jira_helper = JiraITSMPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
        )

    def _get_plugin_info(self) -> Tuple:
        """Get plugin name and version from manifest.

        Returns:
            tuple: Tuple of plugin's name and version fetched from manifest.
        """
        try:
            manifest_json = JiraPlugin.metadata
            plugin_name = manifest_json.get("name", PLATFORM_NAME)
            plugin_version = manifest_json.get("version", PLUGIN_VERSION)
            return plugin_name, plugin_version
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{MODULE_NAME} {PLATFORM_NAME}: Error occurred while "
                    f"getting plugin details. Error: {exp}"
                ),
                details=traceback.format_exc(),
            )
        return (PLATFORM_NAME, PLUGIN_VERSION)

    def _get_storage(self) -> Dict:
        """Get the plugin storage object.

        Note: core persists plugin.storage back to the configuration
        document after both the create and update flows, including
        validation, not only from the ITSM plugin base methods
        (pull_alerts, create_task, update_task, sync_states,
        sync_incidents, get_queues, process_webhooks). A mutation made
        here during validation is therefore not purely in-memory.

        Returns:
            Dict: Plugin storage dictionary.
        """
        return self.storage if self.storage is not None else {}

    def _create_configuration_hash(self, configuration: Dict) -> str:
        """Create a SHA-256 digest of the authentication parameters.

        The digest is stored under its own key alongside each of the cached
        Cloud ID and access token, so each cache is invalidated
        independently. Any change to the authentication parameters, the
        instance URL included, changes the digest and invalidates both
        caches, so a changed base URL can never be served from a stale
        Cloud ID, and changed Client ID/Secret can never be served from a
        stale access token.

        Args:
            configuration (Dict): Configuration dictionary.

        Returns:
            str: SHA-256 hexdigest of the authentication parameters.
        """
        auth_params = configuration.get("auth", {})
        config = {
            key: auth_params.get(key, "")
            for key in (
                "url",
                "auth_method",
                "email",
                "api_token",
                "service_account_email",
                "service_account_api_token",
                "client_id",
                "client_secret",
            )
        }
        return hashlib.sha256(
            json.dumps(config, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def _resolve_auth_method(self, configuration: Dict) -> Tuple:
        """Resolve the configured authentication method.

        The manifest exposes a single auth_method choice instead of
        auth_identity_type gating credential_type, so a method switch can
        never leave a hidden field's stale value gating another field's
        visibility. A configuration saved before v2.4.0 has no auth_method
        key and therefore resolves to the user identity using the same
        "email"/"api_token" keys as v2.3.0, preserving the existing
        behaviour on upgrade.

        Args:
            configuration (Dict): Configuration dictionary.

        Returns:
            Tuple: Tuple of identity type and credential type. The credential
            type is None for the user identity.
        """
        auth_params = (configuration or {}).get("auth", {})
        auth_method = (
            auth_params.get("auth_method") or AUTH_METHOD_USER_API_TOKEN
        )
        if auth_method == AUTH_METHOD_SERVICE_ACCOUNT_OAUTH2:
            return IDENTITY_SERVICE_ACCOUNT, CRED_OAUTH2
        if auth_method == AUTH_METHOD_SERVICE_ACCOUNT_API_TOKEN:
            return IDENTITY_SERVICE_ACCOUNT, CRED_API_TOKEN
        return IDENTITY_USER, None

    def _get_cloud_id(
        self, configuration: Dict = None, is_validation: bool = False
    ) -> str:
        """Get the Cloud ID of the configured Jira Cloud instance.

        During validation the Cloud ID is always derived afresh so a changed
        instance URL is picked up immediately. Everywhere else the cached
        value is reused, and re-derived only when it is absent or when the
        authentication parameters have changed.

        Args:
            configuration (Dict): Configuration dictionary. Defaults to the
            plugin configuration.
            is_validation (bool): Is this a validation call? Defaults to
            False.

        Returns:
            str: Cloud ID of the Jira Cloud instance.
        """
        configuration = configuration or self.configuration
        auth_params = configuration.get("auth", {})
        url = auth_params.get("url", "").strip().strip("/")
        storage = self._get_storage()
        current_hash = self._create_configuration_hash(configuration)

        if not is_validation:
            cloud_id = storage.get("cloud_id")
            if cloud_id and storage.get("cloud_id_hash") == current_hash:
                return cloud_id

        cloud_id = self.jira_helper.get_cloud_id(
            url=url,
            verify=self.ssl_validation,
            proxies=self.proxy,
            is_validation=is_validation,
        )
        storage["cloud_id"] = cloud_id
        storage["cloud_id_hash"] = current_hash
        return cloud_id

    def _get_oauth_headers(
        self,
        configuration: Dict = None,
        force: bool = False,
        is_validation: bool = False,
    ) -> Dict:
        """Get the Authorization header for the OAuth 2.0 credential.

        The access token is cached in the plugin storage without any expiry
        tracking. It is re-minted when it is absent, when the authentication
        parameters have changed, when force is True (how the 401 handler in
        the API helper recovers from an expired or revoked token), or when
        is_validation is True, so a connectivity check actually exercises
        the Client ID and Client Secret that were entered instead of a
        token minted under a previous credential.

        Args:
            configuration (Dict): Configuration dictionary. Defaults to the
            plugin configuration.
            force (bool): Mint a new access token even when one is cached.
            Defaults to False.
            is_validation (bool): Is this a validation call? Defaults to
            False.

        Returns:
            Dict: Headers containing the Bearer token.
        """
        configuration = configuration or self.configuration
        auth_params = configuration.get("auth", {})
        storage = self._get_storage()
        current_hash = self._create_configuration_hash(configuration)

        if not (force or is_validation):
            access_token = storage.get("access_token")
            if access_token and storage.get("token_hash") == current_hash:
                return self.jira_helper.bearer_auth(access_token)

        access_token = self.jira_helper.get_oauth_token(
            client_id=auth_params.get("client_id", "").strip(),
            client_secret=auth_params.get("client_secret", ""),
            verify=self.ssl_validation,
            proxies=self.proxy,
            is_validation=is_validation,
        )
        storage["access_token"] = access_token
        storage["token_hash"] = current_hash
        return self.jira_helper.bearer_auth(access_token)

    def _auth_context(
        self, configuration: Dict = None, is_validation: bool = False
    ) -> Tuple:
        """Resolve the base URL and Authorization header to use.

        The base URL and the Authorization header vary independently across
        the three supported authentication methods:

          * user API token: Basic header against the site domain.
          * service account API token: Basic header against the
            api.atlassian.com gateway, since it is a scoped token.
          * service account OAuth 2.0: Bearer header against the gateway.

        Args:
            configuration (Dict): Configuration dictionary. Defaults to the
            plugin configuration.
            is_validation (bool): Is this a validation call? Defaults to
            False.

        Returns:
            Tuple: Tuple of base URL and headers.
        """
        configuration = configuration or self.configuration
        auth_params = configuration.get("auth", {})
        url = auth_params.get("url", "").strip().strip("/")
        identity, credential_type = self._resolve_auth_method(configuration)

        if identity == IDENTITY_USER:
            return url, self.jira_helper.basic_auth(
                email=auth_params.get("email", "").strip(),
                api_token=auth_params.get("api_token", ""),
            )

        base_url = OAUTH_API_BASE.format(
            cloud_id=self._get_cloud_id(
                configuration=configuration, is_validation=is_validation
            )
        )
        if credential_type == CRED_OAUTH2:
            return base_url, self._get_oauth_headers(
                configuration=configuration, is_validation=is_validation
            )
        return base_url, self.jira_helper.basic_auth(
            email=auth_params.get("service_account_email", "").strip(),
            api_token=auth_params.get("service_account_api_token", ""),
        )

    def _oauth_retry_kwargs(
        self, configuration: Dict = None, is_validation: bool = False
    ) -> Dict:
        """Get the api_helper kwargs enabling the 401 token regeneration.

        Only the OAuth 2.0 method has an access token to regenerate. For the
        two API token methods a 401 is a genuine credential error, so the
        regeneration path stays disabled and the error surfaces as is.

        Args:
            configuration (Dict): Configuration dictionary. Defaults to the
            plugin configuration.
            is_validation (bool): Is this a validation call? Defaults to
            False. Passed on to the refresher so that a failed re-mint
            reports a validation error rather than a runtime one.

        Returns:
            Dict: Keyword arguments for the API helper.
        """
        configuration = configuration or self.configuration or {}
        _, credential_type = self._resolve_auth_method(configuration)
        if credential_type != CRED_OAUTH2:
            return {}
        return {
            "regenerate_auth_token": True,
            "auth_refresher": lambda: self._get_oauth_headers(
                configuration=configuration,
                force=True,
                is_validation=is_validation,
            ),
        }

    def _api_call(self, configuration: Dict = None, **kwargs):
        """Perform an API call with OAuth token regeneration enabled.

        Thin wrapper over the helper's API call that adds the 401
        regeneration arguments for the OAuth 2.0 method only. For the two API
        token methods it forwards the call unchanged.

        Args:
            configuration (Dict): Configuration dictionary to resolve the
            authentication method from. Defaults to the plugin
            configuration. It must be supplied on the validation path, where
            the plugin is instantiated without a configuration and the
            configuration under validation is only available to the caller.
            **kwargs: Keyword arguments forwarded to the API helper.

        Returns:
            Response|Response JSON: Whatever the API helper returns.
        """
        _, credential_type = self._resolve_auth_method(
            configuration or self.configuration or {}
        )
        return self.jira_helper.api_helper(
            **kwargs,
            is_oauth=credential_type == CRED_OAUTH2,
            **self._oauth_retry_kwargs(
                configuration, kwargs.get("is_validation", False)
            ),
        )

    def _handle_error(
        self,
        resp,
        logger_msg: str,
        is_validation: bool = False,
    ):
        """Delegate to the helper's handle_error with the active credential.

        Thin wrapper that resolves whether the OAuth 2.0 method is active,
        so the 401/403 resolution message names Client ID and Client Secret
        instead of Email Address and API Token.

        Args:
            resp: Response object returned from the API call.
            logger_msg (str): Logger message.
            is_validation (bool): Is this a validation call? Defaults to
            False.

        Returns:
            dict: Returns the dictionary of response JSON
            when the response code is 200.
        """
        _, credential_type = self._resolve_auth_method(
            self.configuration or {}
        )
        return self.jira_helper.handle_error(
            resp=resp,
            logger_msg=logger_msg,
            is_validation=is_validation,
            is_oauth=credential_type == CRED_OAUTH2,
        )

    def _get_issue(self, issue_id):
        """Fetch the issue details with given ID from Jira.

        Args:
            issue_id (str): ID of the issue.

        Returns:
            dict: Dictionary containing issue details.
        """
        url, headers = self._auth_context()
        endpoint = url + JIRA_ENDPOINTS.get('GET_ISSUE').format(
            issue_id=issue_id
        )
        log_msg = (
            f"details of the ticket with ID '{issue_id}' from {PLATFORM_NAME}"
        )
        self.logger.debug(
            f"{self.log_prefix}: Fetching {log_msg}."
        )
        try:
            response = self._api_call(
                url=endpoint,
                method="GET",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                logger_msg=f"fetching {log_msg}",
            )
            return response
        except JiraITSMPluginException:
            raise
        except Exception as error:
            error_message = "Unexpected error occurred"
            err_msg = (
                f"{error_message} while getting mapping "
                f"fields from {PLATFORM_NAME}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}"
            )
            raise JiraITSMPluginException(err_msg)

    def _get_atlassian_document(self, text):
        """
        Return Atlassian document format.

        Args:
            text (str): Text to be converted into Atlassian document format.

        Returns:
            dict: Dictionary containing Atlassian document format.
        """
        return {
            "type": "doc",
            "version": 1,
            "content": [
                {
                    "type": "paragraph",
                    "content": [{"text": text, "type": "text"}],
                }
            ],
        }

    def _get_project_issues(
        self,
        log_msg: str,
        configuration: dict,
        is_validation: bool = False,
    ):
        """Get issues of all projects from Jira.

        Args:
            log_msg (str): Log message.
            configuration (dict): Configuration parameters dictionary.
            is_validation (bool): Is this a validation call? Defaults to
            False. Forwarded to `_auth_context` so the Cloud ID lookup and
            OAuth 2.0 token minting it triggers for a service account use
            the validation error wording and skip the runtime retry-on-
            429/5xx loop, which would otherwise block the params-step
            validation request for minutes.

        Returns:
            list: List of projects with issues.
        """
        start_at, is_last = 0, False
        projects = []

        url, headers = self._auth_context(
            configuration, is_validation=is_validation
        )
        endpoint = url + JIRA_ENDPOINTS.get('GET_PROJECTS')

        while not is_last:
            try:
                params = {
                    "startAt": start_at,
                    "maxResults": LIMIT,
                    "expand": "issueTypes"
                }
                response = self._api_call(
                    configuration=configuration,
                    url=endpoint,
                    method="GET",
                    headers=headers,
                    params=params,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    logger_msg=log_msg,
                    is_validation=True
                )
                page_projects = response.get("values", [])
                projects.extend(page_projects)

                is_last = response.get("isLast", False)
                start_at += LIMIT
            except JiraITSMPluginException:
                raise
            except Exception as error:
                err_msg = (
                    f"Error occurred while {log_msg}."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg} Error: {error}",
                    details=str(traceback.format_exc())
                )
                raise JiraITSMPluginException(err_msg)
        self.logger.debug(
            f"{self.log_prefix}: Successfully fetched "
            f"{len(projects)} project(s) from the {PLATFORM_NAME}."
        )
        return projects

    def _filter_mappings(self, issue_fields, mappings):
        """
        Filter mappings based on project and issue type.

        Args:
            issue_fields (list): List of issue fields returned by Jira.
            mappings (dict): Dictionary of the mapped fields.

        Returns:
            dict: Filtered mappings which only contains the on-screen \
                attributes.
        """
        # First get screen fields for given project and issue type
        fields = []
        for field in issue_fields:
            fields.append(field.get("key", ""))

        # Create new mapping which only contains the on-screen attributes
        # That implies removing mappings which are not available in given
        # project and issue type create screen

        filtered_mappings = {}
        for attr in mappings.keys():
            if attr in fields:
                try:
                    filtered_mappings[attr] = json.loads(mappings[attr])
                except json.decoder.JSONDecodeError:
                    filtered_mappings[attr] = mappings[attr]

        return filtered_mappings

    def _make_body(
        self,
        mappings,
        project_id="",
        issue_type_id="",
        is_update=False
    ):
        """Create body for Jira issue creation/update.

        Args:
            mappings (dict): Dictionary of the mapped fields.
            project_id (str): Project id.
            issue_type_id (str): Issue type id.
            is_update (bool): True if update else False.

        Returns:
            dict: Body for Jira issue creation/update.
        """
        body = {"fields": mappings}
        # Set fields with nested structure
        if not is_update:
            body["fields"]["issuetype"] = {"id": issue_type_id}
            body["fields"]["project"] = {"id": project_id}

        if "summary" in mappings:
            summary = str(
                body.get("fields", {}).get("summary", "")
            ).replace("\n", " ")
            body["fields"]["summary"] = summary
        if "description" in mappings and not isinstance(
            mappings["description"], dict
        ):
            body["fields"]["description"] = self._get_atlassian_document(
                str(mappings.get("description", ""))
            )
        if "labels" in mappings:
            labels = mappings.get("labels", "")
            if isinstance(labels, str):
                body["fields"]["labels"] = [
                    label.strip() for label in labels.split(",")
                ]
            elif not isinstance(labels, list):
                self.logger.error(
                    f"{self.log_prefix}: Invalid input provided for Labels. "
                    "Valid input: comma-separated values or a list of values "
                    '(e.g., label1, label2 or ["label1", "label2"])'
                )
        if "assignee" in mappings:
            body["fields"]["assignee"] = {"id": mappings.get("assignee", "")}

        return body

    def _update_task_details(self, task: Task, jira_data: dict):
        """Update task fields with ServiceNow data.

        Args:
            task (Task): CE task.
            jira_data (dict): Updated data from Jira.
        """
        if task.updatedValues:
            task.updatedValues.oldAssignee = task.dataItem.rawData.get(
                "assignee", None
            )
        else:
            # Status and Severity are managed from core
            task.updatedValues = UpdatedTaskValues(
                assignee=None,
                oldAssignee=task.dataItem.rawData.get("assignee", None),
            )

        if jira_data["assignee"]:
            task.updatedValues.assignee = jira_data["assignee"]

        task.status = jira_data.get("status", TaskStatus.OTHER)
        return task

    def _set_jira_status(self, task_id: str, jira_status: str):
        """Set Jira ticket status(transition).

        Args:
            task_id (str): Jira ticket id.
            jira_status (str): Jira status.
        """
        logger_message = f"Jira ticket '{task_id}'"

        url, headers = self._auth_context()
        endpoint = url + JIRA_ENDPOINTS.get('SET_ISSUE_STATUS').format(
            task_id=task_id
        )

        try:
            response = self._api_call(
                url=endpoint,
                method="GET",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                logger_msg=(
                    f"fetching available transitions for {logger_message}"
                ),
            )
            transitions = response.get("transitions", [])
            if not transitions:
                self.logger.info(
                    f"{self.log_prefix}: Transitions are not found "
                    f"for {logger_message}. "
                    f"Hence, skipping setting status for {logger_message}."
                )
                return
            for transition in transitions:
                if (
                    transition.get("name", "") ==
                    jira_status
                ):
                    payload = {
                        "transition": {
                            "id": transition.get("id", "")
                        }
                    }
                    response = self._api_call(
                        url=endpoint,
                        method="POST",
                        headers=headers,
                        json=payload,
                        verify=self.ssl_validation,
                        proxies=self.proxy,
                        logger_msg=(
                            f"setting '{jira_status}' status for "
                            f"{logger_message}"
                        ),
                        is_handle_error_required=False
                    )
                    if response.status_code == 204:
                        self.logger.debug(
                            f"{self.log_prefix}: Successfully set "
                            f"'{jira_status}' status for {logger_message}."
                        )
                        return
                    else:
                        self._handle_error(
                            resp=response,
                            logger_msg=(
                                f"setting status for {logger_message}."
                            )
                        )
        except JiraITSMPluginException:
            raise
        except Exception as exp:
            err_msg = (
                f"Error occurred while setting status for {logger_message}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=str(traceback.format_exc()),
            )
            raise JiraITSMPluginException(err_msg)

        return jira_status

    def _get_issue_fields(
        self,
        project_id,
        project_name,
        issue_type,
        issue_name,
        base_url,
        auth_headers
    ):
        """Get issue fields for a given project and issue type.

        Args:
            project_id (str): Project id.
            project_name (str): Project name.
            issue_type (str): Issue type.
            issue_name (str): Issue name.
            base_url (str): Base URL.
            auth_headers (dict): Authentication headers.

        Returns:
            list: List of issue fields.
        """
        logger_message = (
            f"fields for project '{project_name}' and issue type "
            f"'{issue_name}' from {PLATFORM_NAME} platform"
        )
        self.logger.debug(
            f"{self.log_prefix}: Fetching {logger_message}."
        )
        endpoint = base_url + JIRA_ENDPOINTS.get('GET_ISSUE_FIELDS').format(
            project_id=project_id,
            issue_type=issue_type
        )
        max_results = 200
        params = {"startAt": 0, "maxResults": max_results}
        total_fields = []

        while True:
            try:
                response = self._api_call(
                    url=endpoint,
                    method="GET",
                    params=params,
                    headers=auth_headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    logger_msg=(
                        f"fetching {logger_message}"
                    ),
                    is_handle_error_required=False
                )
                if response.status_code == 200:
                    resp_json = self.jira_helper.parse_response(
                        response, f"fetching {logger_message}"
                    )
                    fields = resp_json.get("fields", [{}])
                    total_fields.extend(fields)
                    if len(fields) < max_results:
                        break
                    params["startAt"] += max_results
                elif response.status_code == 404:
                    err_msg = (
                        f"Could not create {PLATFORM_NAME} ticket. "
                        f"Project '{project_name}' or issue "
                        f"type '{issue_name}' "
                        f"may not exist on {PLATFORM_NAME} platform."
                    )
                    self.logger.error(
                        f"{self.log_prefix}: {err_msg}"
                    )
                    raise JiraITSMPluginException(err_msg)
                else:
                    self._handle_error(
                        resp=response,
                        logger_msg=f"fetching {logger_message}",
                    )
            except JiraITSMPluginException:
                raise
            except Exception as exp:
                err_msg = (
                    f"Error occurred while fetching {logger_message}."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                    details=str(traceback.format_exc()),
                )
                raise JiraITSMPluginException(err_msg)

        self.logger.debug(
            f"{self.log_prefix}: Successfully fetched {len(total_fields)} "
            f"{logger_message}."
        )
        return total_fields

    def _get_edit_issue_fields(self, issue_id):
        """Get edit issue fields for given issue id.

        Args:
            issue_id (str): Issue id.

        Returns:
            list: List of issue fields.
        """
        logger_message = (
            f"edit fields for ticket '{issue_id}' "
            f"from {PLATFORM_NAME} platform"
        )
        self.logger.debug(
            f"{self.log_prefix}: Fetching {logger_message}."
        )
        url, headers = self._auth_context()
        endpoint = url + JIRA_ENDPOINTS.get('GET_EDIT_ISSUE_FIELDS').format(
            issue_id=issue_id
        )

        try:
            response = self._api_call(
                url=endpoint,
                method="GET",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                logger_msg=(
                    f"fetching {logger_message}"
                ),
                is_handle_error_required=False
            )
            if response.status_code == 200:
                resp_json = self.jira_helper.parse_response(
                    response,
                    f"fetching {logger_message}"
                )
                fields = resp_json.get("fields", {})
                edit_fields = list(fields.values())

            elif response.status_code == 404:
                return []
            else:
                self._handle_error(
                    resp=response,
                    logger_msg=f"fetching {logger_message}",
                )
        except JiraITSMPluginException:
            raise
        except Exception as exp:
            err_msg = (
                f"Error occurred while fetching {logger_message}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=str(traceback.format_exc()),
            )
            raise JiraITSMPluginException(err_msg)

        return edit_fields

    def create_task(self, alert, mappings: Dict, queue: Queue) -> Task:
        """Create an incident/issue on ServiceNow platform.

        Args:
            alert (Alert/Event): Alert/Event object.
            mappings (Dict): Field mappings.
            queue (Queue): Queue object.

        Returns:
            Task: Task object.
        """
        if not mappings:
            err_msg = (
                "No mappings found in Queue Configuration."
            )
            self.logger.error(
                f"{self.log_prefix}: {err_msg} Queue mapping "
                f"is required to create a ticket on {PLATFORM_NAME}."
            )
            raise JiraITSMPluginException(err_msg)
        if (
            "summary" not in mappings or
            not mappings.get("summary", "").strip()
        ):
            err_msg = (
                "Summary is required to create a ticket on "
                f"{PLATFORM_NAME}. Summary cannot be empty "
                "or cannot be mapped to empty field."
            )
            self.logger.error(
                f"{self.log_prefix}: {err_msg}"
            )
            raise JiraITSMPluginException(err_msg)

        event_type = "Alert"
        if "eventType" in alert.model_dump():
            event_type = "Event"

        logger_message = (
            f"a Jira ticket for {event_type} ID '{alert.id}' "
            f"on {PLATFORM_NAME} platform"
        )
        self.logger.info(
            f"{self.log_prefix}: Creating {logger_message}."
        )

        project_id, issue_type_id = queue.value.split(":")
        project_name, issue_name = re.match(r"(.*) - (.*)$", queue.label).groups()  # noqa

        jira_comment = {}
        jira_status = ""
        if "comment" in mappings:
            jira_comment["comment_while_create"] = mappings.get("comment", "")
        if "status" in mappings:
            jira_status = mappings.get("status", "")

        url, headers = self._auth_context()
        endpoint = url + JIRA_ENDPOINTS.get('CREATE_ISSUE')
        instance_url = (
            self.configuration.get("auth", {})
            .get("url", "")
            .strip()
            .strip("/")
        )

        if "assignee" in mappings:
            assignee = mappings.get("assignee", "").strip()
            user_id = self._get_jira_users(
                url=url,
                headers=headers,
                assignee_email_id=assignee,
            )
            if user_id:
                mappings["assignee"] = user_id
            else:
                log_msg = (
                    f"Assignee '{assignee}' not found in {PLATFORM_NAME}. "
                    "Hence, creating ticket without assignee."
                )
                self.logger.info(
                    f"{self.log_prefix}: {log_msg}"
                )
                mappings.pop("assignee")
        issue_fields = self._get_issue_fields(
            project_id,
            project_name,
            issue_type_id,
            issue_name,
            url,
            headers
        )

        mappings = self._filter_mappings(issue_fields, mappings)
        body = self._make_body(mappings, project_id, issue_type_id)

        headers.update({
            "Accept": "application/json",
            "Content-Type": "application/json",
        })

        try:
            response = self._api_call(
                url=endpoint,
                method="POST",
                json=body,
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                logger_msg=(
                    f"creating {logger_message}"
                ),
                is_handle_error_required=False
            )
            if response.status_code == 201:
                resp_json = self.jira_helper.parse_response(
                    response,
                    f"creating {logger_message}"
                )

                issue_key = resp_json.get("key", "")
                status = getattr(alert, "rawData").get(
                    "status", TaskStatus.OTHER
                )
                task = Task(
                    id=issue_key,
                    status=(
                        status if status else TaskStatus.OTHER
                    ),
                    link=f"{instance_url}/browse/{issue_key}",
                    dataItem=alert
                )
                if jira_comment:
                    self.update_task(task, alert, jira_comment, queue)
                if jira_status:
                    self._set_jira_status(task.id, jira_status)
                # Fetch the recently created issue
                issue = self._get_issue(issue_key)
                issue_status = str(
                    issue.get("fields", {}).get("status", {}).get("name", "")
                )
                assignee = issue.get("fields", {}).get("assignee", {})
                if isinstance(assignee, dict):
                    issue_assignee = assignee.get("emailAddress", None)
                else:
                    issue_assignee = None
                task = self._update_task_details(task, {
                    "status": issue_status,
                    "assignee": issue_assignee
                })
                self.logger.info(
                    f"{self.log_prefix}: Successfully created a Jira ticket "
                    f"with ID '{issue_key}' for {event_type} ID "
                    f"'{alert.id}' on {PLATFORM_NAME}."
                )
                return task
            elif response.status_code == 400:
                resp_json = self.jira_helper.parse_response(
                    response,
                    f"creating {logger_message}"
                )
                errors = list(resp_json.get("errors", {}).values())
                errorMessages = list(resp_json.get("errorMessages", []))
                errors.extend(errorMessages)

                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Error occurred while creating "
                        f"{logger_message}. Error: {'; '.join(errors)}"
                    ),
                    details=f"Received response: {response.text}",
                )
                raise JiraITSMPluginException(
                    f"Error occurred while creating {logger_message}."
                )
            else:
                _ = self._handle_error(
                    resp=response,
                    logger_msg=f"creating {logger_message}"
                )
        except JiraITSMPluginException:
            raise
        except Exception as exp:
            err_msg = (
                f"Error occurred while creating {logger_message}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=str(traceback.format_exc()),
            )
            raise JiraITSMPluginException(err_msg)

    def sync_states(self, tasks: List[Task]) -> List[Task]:
        """Sync States.

        Args:
            tasks (List[Task]): Task list received from Core.

        Returns:
            List[Task]: Task List with updated status.
        """
        self.logger.info(
            f"{self.log_prefix}: Syncing status for {len(tasks)} "
            f"ticket(s) with {PLATFORM_NAME}."
        )
        url, headers = self._auth_context()
        endpoint = url + JIRA_ENDPOINTS.get('SEARCH_JQL')

        task_ids = [task.id for task in tasks]
        task_statuses = {}
        skip, size = 0, 100
        batch_count = 1
        total_count = 0
        next_page_token = None
        while True:
            log_msg = (
                f"getting ticket(s) for batch {batch_count} "
                f"from {PLATFORM_NAME}"
            )
            try:
                if not task_ids:
                    break

                body = {
                    "jql": f"key IN ({','.join(task_ids)})",
                    "maxResults": size,
                    "fields": ["status", "assignee"],
                    "nextPageToken": next_page_token,
                }

                response = self._api_call(
                    url=endpoint,
                    method="POST",
                    json=body,
                    headers=headers,
                    verify=self.ssl_validation,
                    proxies=self.proxy,
                    logger_msg=log_msg,
                )
                issues = response.get("issues", [])
                next_page_token = response.get("nextPageToken")

                for issue in issues:
                    assignee = issue.get("fields", {}).get("assignee", {})
                    if isinstance(assignee, dict):
                        issue_assignee = assignee.get("emailAddress", "")
                    else:
                        issue_assignee = None
                    task_statuses[issue.get("key", "")] = {
                        "status": (
                            issue.get("fields", {}).get("status", {})
                            .get("name", "")
                        ),
                        "assignee": issue_assignee
                    }

                issue_count = len(issues)
                total_count += issue_count
                self.logger.debug(
                    f"{self.log_prefix}: Successfully synced {issue_count} "
                    f"ticket(s) from {PLATFORM_NAME} in batch {batch_count}. "
                    f"Total ticket(s) synced: {total_count}."
                )

                skip += size
                batch_count += 1

                if not next_page_token:
                    break
            except JiraITSMPluginException:
                raise
            except Exception as exp:
                err_msg = (
                    "Error occurred while syncing status for ticket(s) "
                    f"from {PLATFORM_NAME}."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                    details=str(traceback.format_exc()),
                )
                raise JiraITSMPluginException(err_msg)

        for task in tasks:
            if task_statuses.get(task.id, ""):
                task = self._update_task_details(
                    task, task_statuses.get(task.id)
                )
            else:
                if (
                    task.updatedValues.status and
                    task.updatedValues.status != TaskStatus.DELETED
                ):
                    task.updatedValues.oldStatus, task.updatedValues.status = (
                        task.updatedValues.status, TaskStatus.DELETED
                    )
                else:
                    task.updatedValues.oldStatus, task.updatedValues.status = (
                        TaskStatus.DELETED, TaskStatus.DELETED
                    )
                task.status = TaskStatus.DELETED
        self.logger.info(
            f"{self.log_prefix}: Successfully synced "
            f"{len(tasks)} ticket(s) with the {PLATFORM_NAME}."
        )
        return tasks

    def update_task(
        self,
        task: Task,
        alert: Union[Alert, Event],
        mappings: Dict,
        queue: Queue,
        upsert_task=False
    ) -> Task:
        """Add a comment in existing Jira incident/issue.

        Args:
            task (Task): Existing task/ticket created in Tickets page.
            alert (Union[Alert, Event]): Alert or Event received from tenant.
            mappings (Dict): Dictionary of the mapped fields.
            queue (Queue): Selected queue configuration.

        Returns:
            Task: Task containing ticket ID and status.
        """
        body = {"fields": {}}
        jira_status = ""
        event_type = "Alert"
        if "eventType" in alert.model_dump():
            event_type = "Event"

        if mappings.get("comment_while_create", None):
            comment_data = mappings.pop("comment_while_create")
        elif mappings.get("comment", None):
            comment_data = mappings.pop("comment")
        else:
            comment_data = (
                f"New {event_type.lower()} with ID '{alert.id}' received "
                f"at {str(alert.timestamp)}."
            )
        url, headers = self._auth_context()

        if upsert_task:
            if "issuekey" in mappings:
                mappings.pop("issuekey")  # special field; do not allow overriding  # noqa
            for key, value in list(mappings.items()):
                if type(value) is not str:
                    mappings[key] = str(value)
            if "status" in mappings:
                jira_status = mappings.pop("status")
            if "assignee" in mappings:
                assignee = mappings.get("assignee", "").strip()
                user_id = self._get_jira_users(
                    url=url,
                    headers=headers,
                    assignee_email_id=assignee
                )
                if user_id:
                    mappings["assignee"] = user_id
                else:
                    log_msg = (
                        f"Assignee '{assignee}' not found in {PLATFORM_NAME}. "
                        "Hence, updating ticket without assignee."
                    )
                    self.logger.info(
                        f"{self.log_prefix}: {log_msg}"
                    )
                    mappings.pop("assignee")

            edit_issue_fields = self._get_edit_issue_fields(issue_id=task.id)
            mappings = self._filter_mappings(edit_issue_fields, mappings)
            body = self._make_body(mappings, is_update=True)

        try:
            comment_data = json.loads(comment_data)
        except json.decoder.JSONDecodeError:
            pass
        if not isinstance(comment_data, dict):
            body.update(
                {
                    "update": {
                        "comment": [
                            {
                                "add": {
                                    "body": self._get_atlassian_document(
                                        str(comment_data)
                                    )
                                }
                            }
                        ]
                    }
                }
            )
        else:
            body.update(
                {
                    "update": {
                        "comment": [
                            {
                                "add": {"body": comment_data}
                            }
                        ]
                    }
                }
            )

        endpoint = url + JIRA_ENDPOINTS.get('UPDATE_ISSUE').format(
            task_id=task.id
        )
        log_msg = (
            f"updating ticket with ID '{task.id}' on {PLATFORM_NAME} platform"
        )

        try:
            response = self._api_call(
                url=endpoint,
                method="PUT",
                json=body,
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                is_handle_error_required=False,
                logger_msg=log_msg,
            )

            if response.status_code in [200, 201, 204]:
                if jira_status:
                    self._set_jira_status(task.id, jira_status)
                # Fetch the recently created issue
                issue = self._get_issue(task.id)
                issue_status = str(
                    issue.get("fields", {}).get("status", {}).get("name", "")
                )
                assignee = issue.get("fields", {}).get("assignee", {})
                if isinstance(assignee, dict):
                    issue_assignee = assignee.get("emailAddress", None)
                else:
                    issue_assignee = None
                task.dataItem = alert
                task = self._update_task_details(task, {
                    "status": issue_status,
                    "assignee": issue_assignee
                })
                self.logger.info(
                    f"{self.log_prefix}: Successfully updated ticket with "
                    f"ID {task.id} on {PLATFORM_NAME} platform."
                )
                return task
            elif response.status_code == 404:
                if (
                    task.updatedValues.status and
                    task.updatedValues.status != TaskStatus.DELETED
                ):
                    task.updatedValues.oldStatus, task.updatedValues.status = (
                        task.updatedValues.status, TaskStatus.DELETED
                    )
                else:
                    task.updatedValues.oldStatus, task.updatedValues.status = (
                        TaskStatus.DELETED, TaskStatus.DELETED
                    )
                task.status = TaskStatus.DELETED
                self.logger.info(
                    f"{self.log_prefix}: Ticket with ID '{task.id}' "
                    f"no longer exists on {PLATFORM_NAME} platform."
                )
                return task
            else:
                self._handle_error(
                    response,
                    log_msg,
                    False
                )
        except JiraITSMPluginException:
            raise
        except Exception as exp:
            err_msg = f"Error occurred while {log_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=str(traceback.format_exc()),
            )
            raise JiraITSMPluginException(err_msg)

    def _validate_connectivity(
        self,
        configuration: Dict,
    ) -> ValidationResult:
        """Validate connectivity with Jira server.

        The base URL and the Authorization header are resolved from the
        configured authentication method. For both service account methods
        the Cloud ID is derived afresh here, so a changed instance URL is
        always picked up at validation time, and the OAuth 2.0 method mints
        an access token as part of the check.

        Args:
            configuration (Dict): Configuration dictionary.

        Returns:
            ValidationResult: Validation Result.
        """
        try:
            logger_msg = (
                f"connectivity with {PLATFORM_NAME} server"
            )
            self.logger.debug(
                f"{self.log_prefix}: Validating {logger_msg}."
            )
            url, headers = self._auth_context(
                configuration=configuration, is_validation=True
            )

            api_endpoint = url + JIRA_ENDPOINTS.get('VALIDATE_CONNECTIVITY')
            self._api_call(
                configuration=configuration,
                url=api_endpoint,
                method="GET",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                logger_msg=(
                    f"validating {logger_msg}"
                ),
                is_validation=True,
            )

            self.logger.debug(
                f"{self.log_prefix}: Successfully validated "
                f"{logger_msg}."
            )
            return ValidationResult(
                success=True,
                message=(
                    f"Validation successful for {MODULE_NAME} "
                    f"{self.plugin_name} plugin configuration."
                ),
            )
        except JiraITSMPluginException as exp:
            return ValidationResult(
                success=False,
                message=f"{str(exp)}"
            )
        except Exception as exp:
            err_msg = (
                f"Unexpected validation error occurred "
                f"while validating {logger_msg}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=str(traceback.format_exc()),
            )
            return ValidationResult(
                success=False,
                message=f"{err_msg} Check logs for more details.",
            )

    def _validate_url(self, url: str) -> bool:
        """Validate the given URL.

        Args:
            url (str): URL to validate.

        Returns:
            bool: True if URL is valid else False.
        """
        parsed = urlparse(url.strip())
        return parsed.scheme and parsed.netloc

    def _validate_auth(self, configuration):
        """Validate plugin authentication parameters.

        The identity type is resolved first and only the fields of the
        selected branch are validated, so the two unused branches never block
        a save. Connectivity is then checked using that method.

        Args:
            configuration (Dict): Configuration dictionary.

        Returns:
            ValidationResult: Validation result.
        """
        auth_params = configuration.get("auth", {})
        validation_error = "Validation error occurred."

        # Validate URL
        url = auth_params.get("url", "").strip().strip("/")
        if not url:
            err_msg = (
                "Jira Cloud Instance URL is required Authentication parameter."
            )
            self.logger.error(
                f"{self.log_prefix}: {validation_error} {err_msg}"
            )
            return ValidationResult(success=False, message=err_msg)
        elif not (
            isinstance(url, str) and self._validate_url(url)
        ):
            err_msg = (
                "Invalid Jira Cloud Instance URL provided in "
                "Authentication parameters."
            )
            self.logger.error(
                f"{self.log_prefix}: {validation_error} {err_msg}"
            )
            return ValidationResult(success=False, message=err_msg)

        # Validate Authentication Method
        raw_auth_method = auth_params.get("auth_method")
        if raw_auth_method and raw_auth_method not in (
            AUTH_METHOD_USER_API_TOKEN,
            AUTH_METHOD_SERVICE_ACCOUNT_API_TOKEN,
            AUTH_METHOD_SERVICE_ACCOUNT_OAUTH2,
        ):
            err_msg = (
                "Invalid Authentication Method provided in "
                "Authentication parameters."
            )
            self.logger.error(
                f"{self.log_prefix}: {validation_error} {err_msg}"
            )
            return ValidationResult(success=False, message=err_msg)

        identity, credential_type = self._resolve_auth_method(configuration)

        # Only the fields belonging to the selected authentication method are
        # validated, mirroring the conditionally rendered Authentication step.
        if identity == IDENTITY_USER:
            required_fields = (
                ("email", "Email Address"),
                ("api_token", "API Token"),
            )
        elif credential_type == CRED_OAUTH2:
            required_fields = (
                ("client_id", "Client ID"),
                ("client_secret", "Client Secret"),
            )
        else:
            required_fields = (
                ("service_account_email", "Service Account Email"),
                ("service_account_api_token", "Service Account API Token"),
            )

        for key, label in required_fields:
            value = auth_params.get(key)
            if not value:
                err_msg = f"{label} is required Authentication parameter."
                self.logger.error(
                    f"{self.log_prefix}: {validation_error} {err_msg}"
                )
                return ValidationResult(success=False, message=err_msg)
            elif not isinstance(value, str):
                err_msg = (
                    f"Invalid {label} provided in Authentication parameters."
                )
                self.logger.error(
                    f"{self.log_prefix}: {validation_error} {err_msg}"
                )
                return ValidationResult(success=False, message=err_msg)

        # Validate connectivity with the Jira server.
        return self._validate_connectivity(configuration)

    def _get_valid_issue_types(self, configuration):
        """Fetch valid issue types for all projects \
            for configured Jira instance.

        Args:
            configuration (Dict): Configuration dictionary.

        Returns:
            List[str]: List of valid issue types.
        """
        log_msg = (
            f"fetching list of valid issue types from {PLATFORM_NAME} platform"
        )
        projects_issues = self._get_project_issues(
            log_msg=log_msg,
            configuration=configuration,
            is_validation=True,
        )
        valid_issue_types = [
            issue_type.get("name", "") for project in projects_issues
            for issue_type in project.get("issueTypes", [])
        ]
        return valid_issue_types

    def _validate_params(self, configuration):
        """Validate plugin configuration parameters.

        Args:
            configuration (Dict): Configuration dictionary.

        Returns:
            ValidationResult: Validation result with success flag and message.
        """
        logger_msg = (
            "Jira Issue Type(s) provided in Configuration parameters"
        )
        self.logger.debug(
            f"{self.log_prefix}: Validating {logger_msg}."
        )
        params = configuration.get("params", {})
        validation_error = "Validation error occurred."

        # Validate Issue Type
        issue_type = params.get("issue_type", "").strip()
        if not issue_type:
            err_msg = "Jira Issue Type is required Configuration parameter."
            self.logger.error(
                f"{self.log_prefix}: {validation_error} {err_msg}"
            )
            return ValidationResult(success=False, message=err_msg)
        elif not isinstance(issue_type, str):
            err_msg = (
                "Invalid Jira Issue Type provided in Configuration parameters."
            )
            self.logger.error(
                f"{self.log_prefix}: {validation_error} {err_msg}"
            )
            return ValidationResult(success=False, message=err_msg)

        # split the CSVs
        configured_issue_types = [x.strip() for x in issue_type.split(",")]
        valid_issue_types = self._get_valid_issue_types(
            configuration=configuration
        )
        invalid_issue_types = list(
            set(configured_issue_types) - set(valid_issue_types)
        )

        if invalid_issue_types:
            return ValidationResult(
                success=False,
                message=(
                    f"Invalid Jira issue type(s) found: "
                    f"{', '.join(invalid_issue_types)}"
                ),
            )
        self.logger.debug(
            f"{self.log_prefix}: Successfully validated {logger_msg}."
        )
        return ValidationResult(success=True, message="Validation successful.")

    def validate_step(
        self, name: str, configuration: dict
    ) -> ValidationResult:
        """Validate a given configuration step.

        Args:
            name (str): Configuration step name.
            configuration (dict): Configuration parameters dictionary.

        Returns:
            ValidationResult: Validation result with success flag and message.
        """
        if name == "auth":
            return self._validate_auth(configuration)
        elif name == "params":
            return self._validate_params(configuration)
        else:
            return ValidationResult(
                success=True, message="Validation successful."
            )

    def get_available_fields(self, configuration: dict) -> List[MappingField]:
        """Get list of all the available fields for tickets.

        Args:
            configuration (dict): Configuration parameters dictionary.

        Returns:
            List[MappingField]: List of mapping fields.
        """
        url, headers = self._auth_context()
        endpoint = url + JIRA_ENDPOINTS.get('GET_AVAILABLE_FIELDS')
        log_msg = (
            f"fetching list of all the available fields "
            f"for tickets from {PLATFORM_NAME}"
        )
        try:
            response = self._api_call(
                url=endpoint,
                method="GET",
                headers=headers,
                verify=self.ssl_validation,
                proxies=self.proxy,
                logger_msg=log_msg,
                is_validation=True
            )
        except JiraITSMPluginException:
            raise
        except Exception as error:
            err_msg = (
                f"Unexpected error occurred while getting mapping "
                f"fields from {PLATFORM_NAME}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}"
            )
            raise JiraITSMPluginException(err_msg)

        if response:
            return list(
                map(
                    lambda item: MappingField(
                        label=item.get("name", ""), value=item.get("id", ""),
                    )
                    if item.get("id") not in ["comment"]
                    else MappingField(
                        label=item.get("name", ""),
                        value=item.get("id", ""),
                        updateAble=True,
                    ),
                    response,
                )
            )
        else:
            err_msg = (
                "Error occurred while getting "
                f"fields from {PLATFORM_NAME}"
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}.",
            )
            raise JiraITSMPluginException(err_msg)

    def get_default_mappings(
        self,
        configuration: dict
    ) -> Dict[str, List[FieldMapping]]:
        """Get default mappings.

        Args:
            configuration (dict): Configuration parameters dictionary.

        Returns:
            dict: Default mappings.
        """
        return {
            "mappings": [
                FieldMapping(
                    extracted_field="custom_message",
                    destination_field="summary",
                    custom_message=(
                        "Netskope $appCategory alert name: $alertName, "
                        "Event Name: $alert_name"
                    )
                ),
                FieldMapping(
                    extracted_field="custom_message",
                    destination_field="description",
                    custom_message=(
                        "Alert/Event ID: $id\nAlert/Event App: $app\n"
                        "Alert/Event User: $user\n\n"
                        "Alert Name: $alertName\nAlert Type: $alertType\n"
                        "Alert App Category: $appCategory\n\n"
                        "Event Name: $alert_name\nEvent Type: $eventType"
                    ),
                ),
            ],
            "dedup": [
                FieldMapping(
                    extracted_field="custom_message",
                    destination_field="comment",
                    custom_message=(
                        "Received new alert/event with Alert/Event ID: $id "
                        "and Alert Name: $alertName, Event Name: $alert_name "
                        "in Cloud Exchange."
                    ),
                ),
            ],
        }

    def get_queues(self) -> List[Queue]:
        """Get list of Jira projects as queues.

        Returns:
            List[Queue]: List of queues.
        """
        log_msg = f"fetching list of {PLATFORM_NAME} projects as queues"
        queues = []

        projects_list = self._get_project_issues(
            log_msg=log_msg,
            configuration=self.configuration
        )

        issue_types = self.configuration.get("params", {}).get(
            "issue_type", ""
        )
        issue_types = [x.strip() for x in issue_types.split(",")]

        for project in projects_list:
            if not project:
                continue
            for issue_type in project.get("issueTypes", []):
                # Value of queue is defined as
                # "project_id:issue_type_id" string
                if issue_type.get("name", "") not in issue_types:
                    continue
                queues.append(
                    Queue(
                        label=(
                            f"{project.get('name', '')} - "
                            f"{issue_type.get('name', '')}"
                        ),
                        value=(
                            f"{project.get('id', '')}:"
                            f"{issue_type.get('id', '')}"
                        ),
                    )
                )

        return queues

    def _validate_email(self, email: str) -> bool:
        """Validate email.

        Args:
            email (str): Email address.

        Returns:
            bool: True if email is valid else False.
        """
        email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        valid = re.match(email_regex, email)
        return valid

    def _get_jira_users(
        self,
        url: str,
        headers: dict,
        assignee_email_id: str
    ) -> Dict:
        """Get list of Jira users.

        Args:
            headers (dict): Dictionary containing \
                headers for any request.

        Returns:
            list: List of users.
        """
        storage = self._get_storage()
        is_email_valid = self._validate_email(assignee_email_id)
        if not is_email_valid:
            return assignee_email_id

        if assignee_email_id in storage.get("users", {}):
            return storage.get("users", {}).get(assignee_email_id, "")
        else:
            logger_message = (
                f"users with email from {PLATFORM_NAME} platform"
            )
            self.logger.debug(
                f"{self.log_prefix}: Fetching {logger_message}."
            )
            endpoint = url + JIRA_ENDPOINTS.get('GET_USERS')
            params = {"startAt": 0, "maxResults": USERS_PER_PAGE}
            users_with_ids = {}
            next_page = True

            while next_page:
                try:
                    response = self._api_call(
                        url=endpoint,
                        method="GET",
                        params=params,
                        headers=headers,
                        verify=self.ssl_validation,
                        proxies=self.proxy,
                        logger_msg=(
                            f"fetching {logger_message}"
                        ),
                    )
                    for user in response:
                        user_email = user.get("emailAddress", "")
                        if user_email:
                            user_id = user.get("accountId", "")
                            users_with_ids[user_email] = user_id
                    if len(response) < USERS_PER_PAGE:
                        next_page = False
                    params["startAt"] += USERS_PER_PAGE
                except JiraITSMPluginException:
                    return None
                except Exception as exp:
                    err_msg = (
                        f"Error occurred while fetching {logger_message}."
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                        details=str(traceback.format_exc()),
                    )
                    return None

            self.logger.debug(
                f"{self.log_prefix}: Successfully fetched "
                f"{len(users_with_ids)} {logger_message}."
            )
            storage.update(
                {
                    "users": users_with_ids
                }
            )
            if assignee_email_id in storage.get("users", {}):
                return storage.get("users", {}).get(assignee_email_id, "")
            else:
                return None

    def get_default_custom_mappings(self) -> list[
        CustomFieldsSectionWithMappings
    ]:
        """
        Get default custom field mappings with values for Netskope ITSM plugin.

        Returns:
            list[CustomFieldsSectionWithMappings]: List of sections with \
                field-to-value mappings
        """
        return [
            CustomFieldsSectionWithMappings(
                section="status",
                event_field="status",
                destination_label="Jira",
                field_mappings=[
                    CustomFieldMapping(
                        name="New",
                        mapped_value="New",
                        is_default=True
                    ),
                    CustomFieldMapping(
                        name="In Progress",
                        mapped_value="In Progress",
                        is_default=True
                    ),
                    CustomFieldMapping(
                        name="On Hold",
                        mapped_value="",
                        is_default=True
                    ),
                    CustomFieldMapping(
                        name="Closed",
                        mapped_value="Closed",
                        is_default=True
                    ),
                    CustomFieldMapping(
                        name="Deleted",
                        mapped_value="",
                        is_default=True
                    ),
                    CustomFieldMapping(
                        name="Other",
                        mapped_value="",
                        is_default=True
                    ),
                ]
            )
        ]
