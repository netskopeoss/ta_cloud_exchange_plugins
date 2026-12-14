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

CTO Freshservice plugin.
"""
import hashlib
import time
import traceback
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple, Union
from urllib.parse import quote

from netskope.integrations.itsm.models import (
    Alert,
    CustomFieldMapping,
    CustomFieldsSectionWithMappings,
    Event,
    FieldMapping,
    Queue,
    Task,
    TaskStatus,
    UpdatedTaskValues,
)
from netskope.integrations.itsm.plugin_base import (
    MappingField,
    PluginBase,
    ValidationResult,
)

from .utils import constants as CONST
from .utils.exceptions import FreshserviceITSMPluginException
from .utils.helper import (
    FreshserviceITSMPluginHelper,
    coerce_custom_value,
    get_mapped_values,
    is_valid_email,
    normalize_url,
    parse_list_value,
    resolve_enum,
    to_html,
)


class FreshservicePlugin(PluginBase):
    """Freshservice CTO plugin implementation.

    Queues are the active Freshservice workspaces: a ticket is created in
    the workspace selected as the queue. The agent group is a mapping
    field (name or ID), resolved within that workspace.
    """

    def __init__(self, name, *args, **kwargs):
        """Freshservice plugin initializer.

        Args:
            name (str): Plugin configuration name.
        """
        super().__init__(name, *args, **kwargs)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{CONST.MODULE_NAME} {self.plugin_name}"
        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"
        self.fs_helper = FreshserviceITSMPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
        )

    # ------------------------------------------------------------------
    # Generic plumbing
    # ------------------------------------------------------------------
    def _get_plugin_info(self) -> Tuple[str, str]:
        """Get plugin name and version from manifest.

        Returns:
            tuple: Plugin name and version fetched from the manifest.
        """
        try:
            manifest_json = FreshservicePlugin.metadata
            plugin_name = manifest_json.get("name", CONST.PLATFORM_NAME)
            plugin_version = manifest_json.get(
                "version", CONST.PLUGIN_VERSION
            )
            return plugin_name, plugin_version
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{CONST.MODULE_NAME} {CONST.PLATFORM_NAME}: Error "
                    f"occurred while getting plugin details. Error: {exp}"
                ),
                details=traceback.format_exc(),
                resolution=CONST.RESOLUTION_PLUGIN_INFO,
            )
        return CONST.PLATFORM_NAME, CONST.PLUGIN_VERSION

    def _get_storage(self) -> Dict:
        """Return the plugin storage (an empty dict if not initialised).

        The cache (ids of groups, agents, statuses) and the sync state
        belong to one Freshservice account and API agent. When the URL or
        the API key of the configuration changes, they are cleared.
        """
        if self.storage is None:
            return {}
        config_hash = self._config_hash()
        if (
            config_hash
            and self.storage.get(CONST.CONFIG_HASH_KEY) != config_hash
        ):
            self.storage.pop(CONST.CACHE_KEY, None)
            self.storage.pop(CONST.SYNC_STATE_KEY, None)
            self.storage[CONST.CONFIG_HASH_KEY] = config_hash
        return self.storage

    def _config_hash(self) -> Optional[str]:
        """Return a hash of the Freshservice URL and API key (None if the
        configuration is not valid). The API key itself is not stored."""
        try:
            base_url, api_key = self.fs_helper.get_auth_params(
                self.configuration or {}
            )
        except FreshserviceITSMPluginException:
            return None
        if not base_url or not api_key:
            return None
        digest = hashlib.sha256(f"{base_url}\n{api_key}".encode()).hexdigest()
        return digest[:CONST.CONFIG_HASH_LENGTH]

    def _cache_get(self, bucket: str, key: str):
        """Read a non-expired value from the storage cache."""
        entry = (
            self._get_storage()
            .get(CONST.CACHE_KEY, {})
            .get(bucket, {})
            .get(key)
        )
        if (
            isinstance(entry, dict)
            and time.time() - entry.get("ts", 0)
            < entry.get("ttl", CONST.CACHE_TTL_SECONDS)
        ):
            return entry.get("value")
        return None

    def _cache_set(
        self,
        bucket: str,
        key: str,
        value,
        ttl: int = CONST.CACHE_TTL_SECONDS,
    ) -> None:
        """Write a value to the storage cache for ``ttl`` seconds."""
        storage = self._get_storage()
        storage.setdefault(CONST.CACHE_KEY, {}).setdefault(bucket, {})[
            key
        ] = {"value": value, "ts": time.time(), "ttl": ttl}

    @staticmethod
    def _response_keys(body) -> str:
        """Keys of a response body (the values may hold ticket data)."""
        if isinstance(body, dict):
            ticket = body.get("ticket")
            keys = sorted(map(str, body))
            if isinstance(ticket, dict):
                keys += [f"ticket.{key}" for key in sorted(map(str, ticket))]
            return ", ".join(keys) or "none"
        return type(body).__name__

    @staticmethod
    def _email_key(email: str) -> str:
        """Storage-safe key for an email (no dots or special characters)."""
        return hashlib.sha256(email.strip().lower().encode()).hexdigest()[:32]

    def _api(
        self,
        logger_msg: str,
        endpoint: str,
        method: str = "GET",
        params: Optional[Dict] = None,
        json=None,
        configuration: Optional[Dict] = None,
        is_handle_error_required: bool = True,
        is_validation: bool = False,
        retry_server_errors: Optional[bool] = None,
        retry: bool = True,
    ):
        """Call a Freshservice endpoint using the plugin configuration.

        ``retry=False`` is used for calls made from the CE UI, which must
        fail at once instead of waiting on a retry.
        """
        configuration = configuration or self.configuration
        base_url, api_key = self.fs_helper.get_auth_params(configuration)
        headers = self.fs_helper.basic_auth(api_key)
        headers.update(CONST.JSON_HEADERS)
        return self.fs_helper.api_helper(
            logger_msg=logger_msg,
            url=f"{base_url}{endpoint}",
            method=method,
            params=params,
            headers=headers,
            json=json,
            verify=self.ssl_validation,
            proxies=self.proxy,
            is_handle_error_required=is_handle_error_required,
            is_validation=is_validation,
            retry_server_errors=retry_server_errors,
            retry=retry,
        )

    @staticmethod
    def _get_requester_email(configuration: Dict) -> str:
        """Return the stripped Requester Email configuration parameter."""
        params = configuration.get(CONST.PARAMS_STEP, {}) or {}
        return str(params.get(CONST.REQUESTER_EMAIL_KEY, "") or "").strip()

    def _paginate(
        self,
        logger_msg: str,
        endpoint: str,
        key: str,
        params: Optional[Dict] = None,
        configuration: Optional[Dict] = None,
        retry: bool = True,
    ) -> List[Dict]:
        """Fetch all pages of a list endpoint.

        Args:
            logger_msg (str): Logger message.
            endpoint (str): Endpoint path.
            key (str): Key of the response holding the list.
            params (Optional[Dict]): Extra query parameters.
            configuration (Optional[Dict]): Configuration to use.
            retry (bool): False for calls made from the CE UI.

        Returns:
            List[Dict]: All records.
        """
        results: List[Dict] = []
        seen_ids = set()
        for page in range(1, CONST.MAX_PAGES + 1):
            self.logger.debug(
                f"{self.log_prefix}: Fetching page {page} while "
                f"{logger_msg}."
            )
            query = dict(params or {})
            query.update({"page": page, "per_page": CONST.PER_PAGE})
            response = self._api(
                logger_msg=f"{logger_msg} (page {page})",
                endpoint=endpoint,
                params=query,
                configuration=configuration,
                retry=retry,
            )
            items = response.get(key, []) if isinstance(response, dict) else []
            new_items = [
                item
                for item in items
                if isinstance(item, dict)
                and (item.get("id") is None or item.get("id") not in seen_ids)
            ]
            seen_ids.update(
                item["id"] for item in new_items if item.get("id") is not None
            )
            results.extend(new_items)
            # Stop on a short page, or when the page only repeats records
            # already received (the endpoint ignored the page parameter).
            if len(items) < CONST.PER_PAGE or not new_items:
                break
        else:
            self._log_page_limit(logger_msg, len(results))
        return results

    def _log_page_limit(self, logger_msg: str, count: int) -> None:
        """Log that a list was cut at the maximum page limit."""
        self.logger.error(
            message=(
                f"{self.log_prefix}: Error occurred while {logger_msg}. "
                f"Reached the maximum page limit of {CONST.MAX_PAGES}. "
                f"Only the first {count} record(s) will be used."
            ),
            resolution=CONST.RESOLUTION_PAGE_LIMIT,
        )

    @staticmethod
    def _get_event_type(alert: Union[Alert, Event]) -> str:
        """Return 'Event' for events and 'Alert' for alerts."""
        try:
            return "Event" if "eventType" in alert.model_dump() else "Alert"
        except Exception:
            return "Event" if hasattr(alert, "eventType") else "Alert"

    @staticmethod
    def _queue_workspace_id(queue: Optional[Queue]) -> Optional[int]:
        """Return the workspace id held by a queue, or None."""
        value = str(getattr(queue, "value", "") or "").strip()
        return int(value) if value.isdigit() else None

    # ------------------------------------------------------------------
    # Freshservice lookups
    # ------------------------------------------------------------------
    def _get_workspaces(
        self, configuration: Optional[Dict] = None, retry: bool = True
    ) -> List[Dict]:
        """Fetch the active workspaces (GET /api/v2/workspaces).

        Draft or inactive workspaces are left out, because tickets can
        only be worked on in active workspaces.
        """
        workspaces = self._paginate(
            logger_msg=f"fetching workspaces from {CONST.PLATFORM_NAME}",
            endpoint=CONST.ENDPOINTS["WORKSPACES"],
            key="workspaces",
            configuration=configuration,
            retry=retry,
        )
        return [
            workspace
            for workspace in workspaces
            if workspace.get("id") is not None
            and workspace.get("name")
            and str(workspace.get("state", "")).lower()
            == CONST.WORKSPACE_ACTIVE_STATE
        ]

    def _get_form_fields(
        self,
        workspace_id: Optional[int] = None,
        configuration: Optional[Dict] = None,
        retry_server_errors: Optional[bool] = None,
        retry: bool = True,
    ) -> List[Dict]:
        """Fetch the ticket form fields of a workspace.

        GET /api/v2/ticket_form_fields. Without a workspace the primary
        workspace is used by Freshservice.
        """
        params = {}
        target = "the primary workspace"
        if workspace_id is not None:
            params["workspace_id"] = workspace_id
            target = f"workspace '{workspace_id}'"
        logger_msg = (
            f"fetching ticket fields of {target} from {CONST.PLATFORM_NAME}"
        )
        self.logger.debug(
            f"{self.log_prefix}: Fetching ticket fields of {target} from "
            f"{CONST.PLATFORM_NAME}."
        )
        response = self._api(
            logger_msg=logger_msg,
            endpoint=CONST.ENDPOINTS["TICKET_FORM_FIELDS"],
            params=params,
            configuration=configuration,
            retry_server_errors=retry_server_errors,
            retry=retry,
        )
        fields = (
            response.get("ticket_fields", [])
            if isinstance(response, dict)
            else []
        )
        fields = [field for field in fields if isinstance(field, dict)]
        self.logger.debug(
            f"{self.log_prefix}: Successfully fetched {len(fields)} ticket "
            f"field(s) of {target} from {CONST.PLATFORM_NAME}."
        )
        return fields

    def _get_groups(self, workspace_id: Optional[int]) -> Dict[int, str]:
        """Return {group id: group name} of the groups of a workspace.

        GET /api/v2/groups?workspace_id=<id>. Read for every ticket that has
        a Group mapped, so groups added or renamed on Freshservice are used
        at once.
        """
        params = {}
        target = "the primary workspace"
        if workspace_id is not None:
            params["workspace_id"] = workspace_id
            target = f"workspace '{workspace_id}'"
        groups = self._paginate(
            logger_msg=(
                f"fetching agent groups of {target} from "
                f"{CONST.PLATFORM_NAME}"
            ),
            endpoint=CONST.ENDPOINTS["GROUPS"],
            key="groups",
            params=params,
        )
        result = {
            int(group["id"]): str(group.get("name") or "")
            for group in groups
            if str(group.get("id", "")).isdigit()
        }
        self.logger.debug(
            f"{self.log_prefix}: Successfully fetched {len(result)} agent "
            f"group(s) of {target} from {CONST.PLATFORM_NAME}."
        )
        return result

    def _resolve_group_id(
        self, value, workspace_id: Optional[int], logger_msg: str
    ) -> Optional[int]:
        """Resolve a Group name or ID to a group id of the workspace.

        Freshservice rejects the whole ticket (400 "Invalid group_id") when
        the group does not belong to the ticket's workspace, so the value
        is checked against the workspace's groups first. A name is matched
        case-insensitively.

        Raises:
            FreshserviceITSMPluginException: When no group of the workspace
                matches.
        """
        text = str(value).strip() if value is not None else ""
        if not text:
            return None
        groups = self._get_groups(workspace_id)
        if text.isdigit() and int(text) in groups:
            return int(text)
        lowered = text.lower()
        for group_id, name in groups.items():
            if name.strip().lower() == lowered:
                return group_id
        self._raise_invalid_value("Group", text, groups, logger_msg)

    def _resolve_agent_id(self, value) -> Optional[int]:
        """Resolve an agent id from an agent id or email.

        Returns None (after logging) when the agent cannot be found.
        """
        text = str(value).strip() if value is not None else ""
        if not text:
            return None
        if text.isdigit():
            return int(text)
        if not is_valid_email(text):
            self.logger.info(
                f"{self.log_prefix}: Assigned Agent '{text}' is not an "
                "email address or a numeric agent ID. Hence, the Assigned "
                "Agent will not be set on the ticket."
            )
            return None
        key = self._email_key(text)
        cached = self._cache_get(CONST.CACHE_AGENTS_BY_EMAIL, key)
        if cached:
            return int(cached)
        logger_msg = (
            f"fetching agent with email '{text}' from {CONST.PLATFORM_NAME}"
        )
        self.logger.debug(
            f"{self.log_prefix}: Fetching agent with email '{text}' from "
            f"{CONST.PLATFORM_NAME}."
        )
        try:
            response = self._api(
                logger_msg=logger_msg,
                endpoint=CONST.ENDPOINTS["AGENTS"],
                params={"email": text},
                retry_server_errors=False,
            )
        except FreshserviceITSMPluginException:
            return None
        agents = (
            response.get("agents", []) if isinstance(response, dict) else []
        )
        for agent in agents:
            if (
                str(agent.get("email", "")).strip().lower() == text.lower()
                and agent.get("active", True) is not False
            ):
                agent_id = agent.get("id")
                if agent_id is not None:
                    self._cache_set(
                        CONST.CACHE_AGENTS_BY_EMAIL, key, int(agent_id)
                    )
                    self._cache_set(
                        CONST.CACHE_AGENTS_BY_ID, str(agent_id), text.lower()
                    )
                    self.logger.debug(
                        f"{self.log_prefix}: Successfully fetched agent "
                        f"'{agent_id}' with email '{text}' from "
                        f"{CONST.PLATFORM_NAME}."
                    )
                    return int(agent_id)
        self.logger.info(
            f"{self.log_prefix}: Assigned Agent '{text}' not found or "
            f"inactive on {CONST.PLATFORM_NAME}. Hence, the Assigned Agent "
            "will not be set on the ticket."
        )
        return None

    def _agent_email(self, agent_id) -> Optional[str]:
        """Return the email of an agent id (cached), or None."""
        if agent_id is None or not str(agent_id).strip().isdigit():
            return None
        agent_id = str(agent_id).strip()
        cached = self._cache_get(CONST.CACHE_AGENTS_BY_ID, agent_id)
        if cached:
            return cached
        logger_msg = (
            f"fetching agent '{agent_id}' from {CONST.PLATFORM_NAME}"
        )
        self.logger.debug(
            f"{self.log_prefix}: Fetching agent '{agent_id}' from "
            f"{CONST.PLATFORM_NAME}."
        )
        try:
            response = self._api(
                logger_msg=logger_msg,
                endpoint=CONST.ENDPOINTS["AGENT"].format(agent_id=agent_id),
                is_handle_error_required=False,
                retry_server_errors=False,
            )
            if response.status_code != 200:
                return None
            body = self.fs_helper.parse_response(response, logger_msg)
        except FreshserviceITSMPluginException:
            return None
        agent = body.get("agent", body) if isinstance(body, dict) else {}
        email = str(agent.get("email") or "").strip().lower()
        if email:
            self._cache_set(CONST.CACHE_AGENTS_BY_ID, agent_id, email)
            self.logger.debug(
                f"{self.log_prefix}: Successfully fetched agent "
                f"'{agent_id}' from {CONST.PLATFORM_NAME}."
            )
            return email
        return None

    def _get_ticket(
        self, ticket_id: str, include_tags: bool = False
    ) -> Optional[Dict]:
        """Fetch a ticket. Returns None when it no longer exists.

        A ticket is considered gone when the API answers 404 or flags it
        as ``deleted`` (a ticket in the trash still answers 200).

        Args:
            ticket_id (str): Ticket id.
            include_tags (bool): Also return the ticket's tags (they are
                only part of the response when requested).
        """
        logger_msg = (
            f"fetching details of the ticket with ID '{ticket_id}' from "
            f"{CONST.PLATFORM_NAME}"
        )
        self.logger.debug(
            f"{self.log_prefix}: Fetching details of the ticket with ID "
            f"'{ticket_id}' from {CONST.PLATFORM_NAME}."
        )
        response = self._api(
            logger_msg=logger_msg,
            endpoint=CONST.ENDPOINTS["TICKET"].format(
                ticket_id=quote(str(ticket_id), safe="")
            ),
            params=dict(CONST.INCLUDE_TAGS_PARAMS) if include_tags else None,
            is_handle_error_required=False,
        )
        if response.status_code == 404:
            return None
        body = self.fs_helper.handle_error(response, logger_msg)
        ticket = body.get("ticket", body) if isinstance(body, dict) else {}
        if ticket.get("deleted") is True:
            return None
        self.logger.debug(
            f"{self.log_prefix}: Successfully fetched details of the ticket "
            f"with ID '{ticket_id}' from {CONST.PLATFORM_NAME}."
        )
        return ticket

    # ------------------------------------------------------------------
    # Task helpers
    # ------------------------------------------------------------------
    def _ticket_link(self, ticket_id: str) -> str:
        """Return the agent-portal link of a ticket."""
        base_url, _ = self.fs_helper.get_auth_params(self.configuration)
        return CONST.TICKET_LINK.format(base_url=base_url, ticket_id=ticket_id)

    @staticmethod
    def _mark_deleted(task: Task) -> Task:
        """Mark a CE task as DELETED (ticket no longer on Freshservice)."""
        if (
            task.updatedValues
            and task.updatedValues.status
            and task.updatedValues.status != TaskStatus.DELETED
        ):
            task.updatedValues.oldStatus = task.updatedValues.status
            task.updatedValues.status = TaskStatus.DELETED
        else:
            old_status = (
                task.updatedValues.status
                if task.updatedValues and task.updatedValues.status
                else TaskStatus.DELETED
            )
            task.updatedValues = UpdatedTaskValues(
                status=TaskStatus.DELETED, oldStatus=old_status
            )
        task.status = TaskStatus.DELETED
        return task

    @staticmethod
    def _set_assignee(
        task: Task, assignee: Optional[str], clear: bool = False
    ) -> None:
        """Record the previous and the new assignee on the task.

        Args:
            task (Task): CE task.
            assignee (Optional[str]): Email of the agent of the ticket.
            clear (bool): True when the ticket has no agent: the assignee
                is cleared. Otherwise an empty value (lookup failed) keeps
                the stored assignee.
        """
        old_assignee = None
        try:
            if task.dataItem and task.dataItem.rawData:
                old_assignee = task.dataItem.rawData.get("assignee", None)
        except Exception:
            old_assignee = None
        if task.updatedValues:
            task.updatedValues.oldAssignee = old_assignee
        else:
            task.updatedValues = UpdatedTaskValues(
                assignee=None, oldAssignee=old_assignee
            )
        if assignee:
            task.updatedValues.assignee = assignee
        elif clear:
            task.updatedValues.assignee = None

    def _apply_ticket_values(self, task: Task, ticket: Dict) -> Task:
        """Copy status and assignee of a ticket onto a task.

        The status is the Freshservice status name of the ticket's
        workspace; Cloud Exchange core converts it to a CE status with the
        Status mapping. A status that is not in the mapping is returned as
        "other", because CE would show it as New. The severity of the task
        is not changed: Freshservice has no severity.
        """
        workspace_id = ticket.get("workspace_id")
        workspace_id = (
            int(workspace_id) if str(workspace_id).isdigit() else None
        )
        status_map = CONST.STATUS_MAP
        raw_status = ticket.get("status")
        status_name = None
        if str(raw_status).isdigit():
            status_name = status_map.get(int(raw_status), str(raw_status))
        task.status = self._to_mapped_value(
            status_name, "status", TaskStatus.OTHER, ticket.get("id")
        )

        responder_id = ticket.get(CONST.RESPONDER_FIELD)
        if responder_id is None:
            # Nobody is assigned on Freshservice.
            self._set_assignee(task, None, clear=True)
        else:
            self._set_assignee(task, self._agent_email(responder_id))
        return task

    def _get_mapping_config(self) -> Dict:
        """Return the Mapping Configuration saved with the plugin."""
        mapping_config = (self.configuration or {}).get(
            CONST.MAPPING_CONFIG_KEY
        )
        return mapping_config if isinstance(mapping_config, dict) else {}

    def _to_mapped_value(
        self,
        value: Optional[str],
        event_field: str,
        other: TaskStatus,
        ticket_id=None,
    ):
        """Return a synced value as spelled in the mapping section.

        The value is matched case-insensitively against the Freshservice
        values of the mapping. An empty value, or one that is not in the
        mapping, is returned as ``other``. Without a saved mapping the value
        is returned unchanged, as Cloud Exchange then maps it by its own
        names.
        """
        if not value:
            return other
        mapped_values = get_mapped_values(
            self._get_mapping_config(), event_field
        )
        if not mapped_values:
            return value
        lowered = str(value).strip().lower()
        for mapped_value in mapped_values:
            if str(mapped_value).strip().lower() == lowered:
                return mapped_value
        self.logger.debug(
            f"{self.log_prefix}: The {event_field} '{value}' of ticket "
            f"'{ticket_id}' is not in the {event_field.capitalize()} "
            "mapping. Setting it to Other."
        )
        return other

    def _log_invalid_value(
        self, label: str, value, valid: List[str], fallback: str = ""
    ) -> None:
        """Log an error for an unsupported value of a mapping field."""
        action = (
            f"Hence, using '{fallback}' instead."
            if fallback
            else f"Hence, skipping {label}."
        )
        self.logger.error(
            message=(
                f"{self.log_prefix}: Error occurred while mapping the "
                f"{label} field. Invalid value '{value}' provided. {action}"
            ),
            resolution=CONST.RESOLUTION_FIELD_VALUE.format(
                label=label, valid=", ".join(valid)
            ),
        )

    def _raise_invalid_value(
        self, label: str, value, id_to_name: Dict[int, str], logger_msg: str
    ) -> None:
        """Log and raise an error for an invalid value of a mapping field.

        Used for fields that Freshservice rejects the whole ticket for, so
        the ticket is not sent with a value that would be rejected.

        Raises:
            FreshserviceITSMPluginException: Always.
        """
        err_msg = (
            f"Error occurred while {logger_msg}. Invalid value '{value}' "
            f"provided for {label}."
        )
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            resolution=CONST.RESOLUTION_VALID_VALUE.format(
                label=label,
                valid=", ".join(self._enum_choices(id_to_name)),
            ),
        )
        raise FreshserviceITSMPluginException(err_msg)

    @staticmethod
    def _enum_choices(id_to_name: Dict[int, str]) -> List[str]:
        """Return 'Name (id)' strings of an enumeration for log messages."""
        return [f"{name} ({key})" for key, name in sorted(id_to_name.items())]

    def _resolve_ticket_type(self, value) -> Optional[str]:
        """Return the exact ticket type name for a value (case-insensitive).

        The API only accepts 'Incident', 'Service Request' and
        'Major Incident' with that exact casing.
        """
        lowered = str(value).strip().lower()
        for ticket_type in CONST.TICKET_TYPES:
            if ticket_type.lower() == lowered:
                return ticket_type
        self._log_invalid_value("Type", value, CONST.TICKET_TYPES)
        return None

    def _build_payload(
        self, mappings: Dict, workspace_id: Optional[int], logger_msg: str
    ) -> Dict:
        """Convert mapped values into a Freshservice ticket payload.

        ``note`` and ``email`` (requester) are handled by the callers.
        Unknown keys are treated as custom ticket fields. The Priority must
        be one of the Freshservice priorities, the Source a documented
        source name or a numeric ID, and the Group a group of the workspace;
        any other value raises, so the ticket is not created or updated.

        Args:
            mappings (Dict): Mapped values.
            workspace_id (Optional[int]): Workspace of the ticket, used to
                resolve the Group.
            logger_msg (str): Operation, e.g. "creating a ticket for ...".

        Returns:
            Dict: Ticket payload.

        Raises:
            FreshserviceITSMPluginException: When the Priority, the Source
                or the Group is invalid.
        """
        payload: Dict = {}
        custom_fields: Dict = {}
        enums = {
            "urgency": ("Urgency", CONST.URGENCY_MAP),
            "impact": ("Impact", CONST.IMPACT_MAP),
        }

        for key, raw_value in mappings.items():
            if key in (CONST.NOTE_FIELD, CONST.REQUESTER_FIELD):
                continue
            if raw_value is None:
                continue
            if isinstance(raw_value, (list, dict)):
                value = raw_value
            else:
                value = str(raw_value).strip()
            if value in ("", [], {}):
                continue

            if key == "subject":
                payload["subject"] = " ".join(str(value).split())
            elif key in ("description", "resolution_notes"):
                payload[key] = to_html(value)
            elif key == "status":
                # A custom status is sent by its numeric ID; Freshservice
                # validates it.
                resolved = resolve_enum(
                    value, CONST.STATUS_MAP, allow_unknown_ids=True
                )
                if resolved is None:
                    self._log_invalid_value(
                        "Status", value, self._enum_choices(CONST.STATUS_MAP)
                    )
                else:
                    payload["status"] = resolved
            elif key == "priority":
                resolved = resolve_enum(value, CONST.PRIORITY_MAP)
                if resolved is None:
                    self._raise_invalid_value(
                        "Priority", value, CONST.PRIORITY_MAP, logger_msg
                    )
                payload["priority"] = resolved
            elif key == "source":
                # As for Status: a source of the account that is not in the
                # list is sent by its numeric ID; Freshservice validates it.
                resolved = resolve_enum(
                    value, CONST.SOURCE_MAP, allow_unknown_ids=True
                )
                if resolved is None:
                    self._raise_invalid_value(
                        "Source", value, CONST.SOURCE_MAP, logger_msg
                    )
                payload["source"] = resolved
            elif key in enums:
                label, id_to_name = enums[key]
                resolved = resolve_enum(value, id_to_name)
                if resolved is None:
                    self._log_invalid_value(
                        label, value, self._enum_choices(id_to_name)
                    )
                else:
                    payload[key] = resolved
            elif key == "type":
                ticket_type = self._resolve_ticket_type(value)
                if ticket_type:
                    payload["type"] = ticket_type
            elif key == CONST.GROUP_FIELD:
                group_id = self._resolve_group_id(
                    value, workspace_id, logger_msg
                )
                if group_id is not None:
                    payload[CONST.GROUP_FIELD] = group_id
            elif key == CONST.RESPONDER_FIELD:
                agent_id = self._resolve_agent_id(value)
                if agent_id is not None:
                    payload[CONST.RESPONDER_FIELD] = agent_id
            elif key in CONST.CATEGORY_FIELDS:
                payload[key] = str(value)
            elif key == "department_id":
                if str(value).isdigit():
                    payload["department_id"] = int(value)
                else:
                    self._log_invalid_value(
                        "Department ID", value, ["a numeric department ID"]
                    )
            elif key == "tags":
                tags = parse_list_value(value)
                if tags:
                    payload["tags"] = tags
            elif key == "cc_emails":
                valid, invalid = [], []
                for email in parse_list_value(value):
                    (valid if is_valid_email(email) else invalid).append(email)
                if invalid:
                    self._log_invalid_value(
                        "CC Emails",
                        ", ".join(invalid),
                        ["valid email addresses"],
                    )
                if valid:
                    payload["cc_emails"] = valid
            else:
                custom_fields[key] = coerce_custom_value(value)

        if custom_fields:
            payload["custom_fields"] = custom_fields
        return payload

    def _check_required_values(
        self,
        payload: Dict,
        workspace_id: Optional[int],
        logger_message: str,
    ) -> None:
        """Check Status and Priority, which Freshservice requires on create.

        They are not defaulted: when one is not mapped, or its mapped value
        is invalid (already logged by _build_payload), the ticket is not
        created and the task fails with the reason.

        Raises:
            FreshserviceITSMPluginException: When a value is missing.
        """
        required = (
            ("status", "Status", CONST.STATUS_MAP),
            ("priority", "Priority", CONST.PRIORITY_MAP),
        )
        for key, label, id_to_name in required:
            if key in payload:
                continue
            err_msg = (
                f"Error occurred while creating {logger_message}. {label} "
                f"is required by {CONST.PLATFORM_NAME} and is not mapped "
                "to a valid value."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution=CONST.RESOLUTION_VALID_VALUE.format(
                    label=label, valid=", ".join(id_to_name.values())
                ),
            )
            raise FreshserviceITSMPluginException(err_msg)

    def _send_ticket(
        self, method: str, endpoint: str, payload: Dict, logger_msg: str
    ):
        """Send a create (POST) or update (PUT) ticket request.

        Freshservice rejects the whole request (400, field
        ``agent_group_id``) when the Assigned Agent is not a member of the
        Group. The request is then sent once more without the assignee, so
        that the ticket is still created or updated.

        Returns:
            requests.Response: Raw response; the caller handles it.
        """
        response = self._api(
            logger_msg=logger_msg,
            endpoint=endpoint,
            method=method,
            json=payload,
            is_handle_error_required=False,
        )
        if (
            response.status_code == 400
            and CONST.RESPONDER_FIELD in payload
            and CONST.AGENT_GROUP_ERROR_FIELD
            in self.fs_helper.get_error_fields(response)
        ):
            self.logger.info(
                f"{self.log_prefix}: Assigned Agent "
                f"'{payload[CONST.RESPONDER_FIELD]}' is not a member of "
                f"Group '{payload.get(CONST.GROUP_FIELD)}' on "
                f"{CONST.PLATFORM_NAME}. Hence, retrying {logger_msg} "
                "without the Assigned Agent."
            )
            payload = dict(payload)
            payload.pop(CONST.RESPONDER_FIELD, None)
            response = self._api(
                logger_msg=logger_msg,
                endpoint=endpoint,
                method=method,
                json=payload,
                is_handle_error_required=False,
            )
        return response

    def _add_note(self, ticket_id: str, note: str) -> bool:
        """Add a private note to a ticket.

        Returns:
            bool: False if the ticket no longer exists (404), else True.

        Raises:
            FreshserviceITSMPluginException: For any other API error.
        """
        logger_msg = (
            f"adding a note to ticket '{ticket_id}' on {CONST.PLATFORM_NAME}"
        )
        response = self._api(
            logger_msg=logger_msg,
            endpoint=CONST.ENDPOINTS["TICKET_NOTES"].format(
                ticket_id=quote(str(ticket_id), safe="")
            ),
            method="POST",
            json={"body": to_html(note), "private": True},
            is_handle_error_required=False,
        )
        if response.status_code == 404:
            return False
        self.fs_helper.handle_error(response, logger_msg)
        return True

    # ------------------------------------------------------------------
    # CTO plugin interface: tickets
    # ------------------------------------------------------------------
    def create_task(
        self, alert: Union[Alert, Event], mappings: Dict, queue: Queue
    ) -> Task:
        """Create a ticket on Freshservice.

        Args:
            alert (Union[Alert, Event]): Alert/Event object.
            mappings (Dict): Field mappings.
            queue (Queue): Queue object (value is the workspace id).

        Returns:
            Task: Task object.
        """
        event_type = self._get_event_type(alert)
        create_msg = (
            f"Error occurred while creating a ticket for {event_type} ID "
            f"'{alert.id}' on {CONST.PLATFORM_NAME}."
        )
        if not mappings:
            err_msg = (
                f"{create_msg} No mappings found in the queue configuration."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution=CONST.RESOLUTION_MAPPINGS,
            )
            raise FreshserviceITSMPluginException(err_msg)
        mappings = dict(mappings)

        workspace_id = self._queue_workspace_id(queue)
        if workspace_id is None:
            err_msg = (
                f"{create_msg} Invalid queue "
                f"'{getattr(queue, 'label', '')}' selected. The queue must "
                f"be a {CONST.PLATFORM_NAME} workspace."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution=CONST.RESOLUTION_QUEUE,
            )
            raise FreshserviceITSMPluginException(err_msg)
        logger_message = (
            f"a ticket for {event_type} ID '{alert.id}' in workspace "
            f"'{workspace_id}' on {CONST.PLATFORM_NAME}"
        )

        subject = " ".join(str(mappings.get("subject") or "").split())
        description = str(mappings.get("description") or "").strip()
        requester = str(mappings.get(CONST.REQUESTER_FIELD) or "").strip()
        requester = requester or self._get_requester_email(self.configuration)
        note = str(mappings.get(CONST.NOTE_FIELD) or "").strip()

        required = (("Subject", subject), ("Description", description))
        for label, value in required:
            if not value:
                err_msg = (
                    f"Error occurred while creating {logger_message}. "
                    f"{label} is required and cannot be empty or mapped to "
                    "an empty field."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    resolution=CONST.RESOLUTION_MANDATORY_FIELD.format(
                        label=label
                    ),
                )
                raise FreshserviceITSMPluginException(err_msg)
        if not is_valid_email(requester):
            err_msg = (
                f"Error occurred while creating {logger_message}. A valid "
                "requester email is required."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution=CONST.RESOLUTION_REQUESTER_MAPPING,
            )
            raise FreshserviceITSMPluginException(err_msg)

        self.logger.info(f"{self.log_prefix}: Creating {logger_message}.")

        try:
            payload = self._build_payload(
                mappings, workspace_id, f"creating {logger_message}"
            )
            self._check_required_values(
                payload, workspace_id, logger_message
            )
            payload[CONST.REQUESTER_FIELD] = requester
            payload["workspace_id"] = workspace_id

            logger_msg = f"creating {logger_message}"
            response = self._send_ticket(
                "POST", CONST.ENDPOINTS["TICKETS"], payload, logger_msg
            )
            body = self.fs_helper.handle_error(response, logger_msg)
            ticket = body.get("ticket", body) if isinstance(body, dict) else {}
            ticket_id = str(ticket.get("id", "")).strip()
            if not ticket_id:
                err_msg = (
                    f"Error occurred while {logger_msg}. Ticket ID was not "
                    f"found in the response received from "
                    f"{CONST.PLATFORM_NAME}."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    details=(
                        "Keys in the API response: "
                        f"{self._response_keys(body)}"
                    ),
                    resolution=CONST.RESOLUTION_TICKET_RESPONSE,
                )
                raise FreshserviceITSMPluginException(err_msg)

            task = Task(
                id=ticket_id,
                status=TaskStatus.OTHER,
                link=self._ticket_link(ticket_id),
                dataItem=alert,
            )
            # The ticket exists from here on. Nothing below may raise,
            # otherwise Cloud Exchange would lose the ticket id and create
            # a duplicate on retry.
            if note:
                try:
                    if not self._add_note(ticket_id, note):
                        self.logger.info(
                            f"{self.log_prefix}: Ticket '{ticket_id}' was "
                            "not found while adding the note on "
                            f"{CONST.PLATFORM_NAME}."
                        )
                except Exception as exp:
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Error occurred while adding "
                            f"the note to ticket '{ticket_id}' on "
                            f"{CONST.PLATFORM_NAME}. The ticket was created "
                            f"successfully. Error: {exp}"
                        ),
                        details=traceback.format_exc(),
                        resolution=CONST.RESOLUTION_NOTE,
                    )
            try:
                self._apply_ticket_values(task, ticket)
            except Exception as exp:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Error occurred while reading "
                        f"the status of ticket '{ticket_id}' on "
                        f"{CONST.PLATFORM_NAME}. The ticket was created "
                        f"successfully. Error: {exp}"
                    ),
                    details=traceback.format_exc(),
                    resolution=CONST.RESOLUTION_TICKET_READ,
                )
            self.logger.info(
                f"{self.log_prefix}: Successfully created a ticket with "
                f"ID '{ticket_id}' for {event_type} ID '{alert.id}' in "
                f"workspace '{workspace_id}' on {CONST.PLATFORM_NAME}."
            )
            return task
        except FreshserviceITSMPluginException:
            raise
        except Exception as exp:
            err_msg = f"Error occurred while creating {logger_message}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
                resolution=CONST.RESOLUTION_UNEXPECTED,
            )
            raise FreshserviceITSMPluginException(err_msg)

    def _get_note_text(
        self,
        mappings: Dict,
        alert: Union[Alert, Event],
        queue: Queue,
        upsert_task: bool,
    ) -> str:
        """Return the note added to a ticket for a duplicate alert or event.

        For a duplicate, CE passes the Deduplication mappings of the queue,
        so the mapped Note is used. For a duplicate incident, CE passes the
        create mappings instead (upsert_task=True), which have no Note; the
        Note of the queue's Deduplication mappings is then resolved here,
        so the same note is added for every duplicate. When no Note is
        mapped, a short default note is added, so that the duplicate is
        still visible on the ticket.

        Args:
            mappings (Dict): Mapped values received from CE.
            alert (Union[Alert, Event]): Duplicate alert or event.
            queue (Queue): Queue of the ticket.
            upsert_task (bool): True when CE passed the create mappings.

        Returns:
            str: Note text.
        """
        note = ""
        if upsert_task:
            note = self._map_dedup_note(alert, queue)
        if not note:
            note = str(mappings.get(CONST.NOTE_FIELD) or "").strip()
        if not note:
            note = CONST.FALLBACK_DEDUP_NOTE.format(
                event_type=self._get_event_type(alert).lower(),
                alert_id=alert.id,
            )
        return note

    def _map_dedup_note(
        self, alert: Union[Alert, Event], queue: Queue
    ) -> str:
        """Resolve the Deduplication Note mapping for an alert or event.

        The values are resolved by CE ($variables of the alert or event),
        exactly as for the other mapped fields.

        Args:
            alert (Union[Alert, Event]): Alert or event.
            queue (Queue): Queue whose Note mapping is used.

        Returns:
            str: Note text, or "" when no Note is mapped or it is empty.
        """
        dedup = (getattr(queue, "defaultMappings", None) or {}).get(
            CONST.DEDUP_MAPPINGS_KEY
        ) or []
        note_mappings = [
            FieldMapping(**mapping) if isinstance(mapping, dict) else mapping
            for mapping in dedup
            if (
                mapping.get("destination_field")
                if isinstance(mapping, dict)
                else getattr(mapping, "destination_field", None)
            )
            == CONST.NOTE_FIELD
        ]
        if not note_mappings:
            return ""
        try:
            # Same resolution CE uses for every mapping of the queue.
            from netskope.integrations.itsm.utils.tickets import _map_values

            mapped = _map_values(alert, note_mappings)
        except Exception as exp:
            self.logger.debug(
                f"{self.log_prefix}: Unable to resolve the Deduplication "
                f"Note mapping. Error: {exp}"
            )
            return ""
        return str(mapped.get(CONST.NOTE_FIELD) or "").strip()

    def update_task(
        self,
        task: Task,
        alert: Union[Alert, Event],
        mappings: Dict,
        queue: Queue,
        upsert_task: bool = False,
    ) -> Task:
        """Add a note to, or update, an existing Freshservice ticket.

        Args:
            task (Task): Existing task/ticket.
            alert (Union[Alert, Event]): Alert or Event received.
            mappings (Dict): Mapped fields.
            queue (Queue): Selected queue (workspace of the ticket, used to
                resolve the Group and the statuses).
            upsert_task (bool): True to also update the mapped fields
                (group, assignee, urgency, tags, custom fields, ...), False
                to only add a note. Subject, Description, Status, Priority
                and Resolution Notes are never updated.

        Returns:
            Task: Task containing ticket id and status.
        """
        mappings = dict(mappings or {})
        task.dataItem = alert
        if self._is_deleted(task):
            # The ticket was deleted on Freshservice. Freshservice still
            # accepts notes on a deleted ticket, so nothing is sent.
            return self._ticket_gone(task)
        note = self._get_note_text(mappings, alert, queue, upsert_task)
        log_msg = (
            f"ticket with ID '{task.id}' on {CONST.PLATFORM_NAME} platform"
        )

        try:
            ticket = None
            if upsert_task:
                # The requester and the workspace of a ticket are not
                # changed by an update, and neither are the fields set on
                # create (Subject, Description, Status, Priority), so the
                # changes of an analyst are kept.
                mappings.pop(CONST.REQUESTER_FIELD, None)
                for key in CONST.UPSERT_SKIPPED_FIELDS:
                    mappings.pop(key, None)
                payload = self._build_payload(
                    mappings,
                    self._queue_workspace_id(queue),
                    f"updating {log_msg}",
                )
                if "tags" in payload:
                    # Freshservice replaces the tag list on update, so
                    # merge with the tags the ticket already has.
                    current = self._get_ticket(task.id, include_tags=True)
                    if current is None:
                        return self._ticket_gone(task)
                    existing = [str(t) for t in current.get("tags") or []]
                    payload["tags"] = existing + [
                        t for t in payload["tags"] if t not in existing
                    ]
                if payload:
                    logger_msg = f"updating {log_msg}"
                    response = self._send_ticket(
                        "PUT",
                        CONST.ENDPOINTS["TICKET"].format(
                            ticket_id=quote(str(task.id), safe="")
                        ),
                        payload,
                        logger_msg,
                    )
                    if response.status_code in CONST.TICKET_GONE_CODES:
                        return self._ticket_gone(task)
                    body = self.fs_helper.handle_error(response, logger_msg)
                    ticket = (
                        body.get("ticket", body)
                        if isinstance(body, dict)
                        else None
                    )

            if not self._add_note(task.id, note):
                return self._ticket_gone(task)

            if ticket:
                self._apply_ticket_values(task, ticket)
            self.logger.info(
                f"{self.log_prefix}: Successfully "
                f"{'updated' if ticket else 'added a note to'} {log_msg}."
            )
            return task
        except FreshserviceITSMPluginException:
            raise
        except Exception as exp:
            err_msg = f"Error occurred while updating {log_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
                resolution=CONST.RESOLUTION_UNEXPECTED,
            )
            raise FreshserviceITSMPluginException(err_msg)

    def _ticket_gone(self, task: Task) -> Task:
        """Log and mark a task whose ticket no longer exists."""
        self.logger.info(
            f"{self.log_prefix}: Ticket with ID '{task.id}' no longer "
            f"exists on {CONST.PLATFORM_NAME} platform."
        )
        return self._mark_deleted(task)

    @staticmethod
    def _is_deleted(task: Task) -> bool:
        """Check whether a task is already marked deleted (any case)."""
        status = getattr(task.status, "value", task.status)
        return str(status or "").lower() == TaskStatus.DELETED.value

    @staticmethod
    def _keep_deleted(task: Task) -> Task:
        """Return an already deleted task with the DELETED status.

        CE stores the mapped label ("Deleted"); the enum is returned so
        that CE maps it to Deleted again.
        """
        task.status = TaskStatus.DELETED
        if task.updatedValues:
            task.updatedValues.status = TaskStatus.DELETED
        return task

    @staticmethod
    def _parse_time(value) -> Optional[datetime]:
        """Parse a stored UTC timestamp, or return None."""
        try:
            return datetime.strptime(
                str(value), CONST.UPDATED_SINCE_FORMAT
            ).replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            return None

    def _list_tickets(
        self, params: Dict, logger_msg: str, ticket_kind: str
    ) -> List[Dict]:
        """List tickets of all workspaces, following the next-page link.

        GET /api/v2/tickets?workspace_id=0&page=N&per_page=100. The next
        page is announced by a ``link`` header with ``rel="next"``; it is
        missing on the last page.

        Args:
            params (Dict): Query parameters of the list.
            logger_msg (str): Operation, used in error logs.
            ticket_kind (str): "updated" or "deleted", used in the page log.
        """
        tickets: List[Dict] = []
        for page in range(1, CONST.MAX_PAGES + 1):
            page_msg = f"{logger_msg} (page {page})"
            query = dict(CONST.ALL_WORKSPACES_PARAMS)
            query.update(params)
            query.update({"page": page, "per_page": CONST.PER_PAGE})
            response = self._api(
                logger_msg=page_msg,
                endpoint=CONST.ENDPOINTS["TICKETS"],
                params=query,
                is_handle_error_required=False,
            )
            body = self.fs_helper.handle_error(response, page_msg)
            items = body.get("tickets", []) if isinstance(body, dict) else []
            tickets.extend(item for item in items if isinstance(item, dict))
            self.logger.debug(
                f"{self.log_prefix}: Fetched {len(items)} {ticket_kind} "
                f"ticket(s) in page {page}. Total {ticket_kind} ticket(s) "
                f"fetched: {len(tickets)}."
            )
            next_link = str(response.headers.get("link") or "")
            if not items or CONST.NEXT_PAGE_REL not in next_link:
                break
        else:
            self._log_page_limit(logger_msg, len(tickets))
        return tickets

    def _sync_each(
        self, tasks: List[Task], result: Dict[str, Task]
    ) -> Tuple[List[str], Optional[int]]:
        """Read tickets one by one (GET /api/v2/tickets/{id}).

        A ticket that can not be read is skipped and the others are still
        read. A 403 (the API agent may not view that ticket) is skipped as
        well, after one check that the API key still works: Freshservice
        also answers 403 for an invalid or disabled key, which stops the
        cycle, as does a 401. When the rate
        limit is still exceeded after the retries, the remaining tickets
        are left for the next cycle.

        Args:
            tasks (List[Task]): Tasks to read.
            result (Dict[str, Task]): Synced tasks, by ticket id (updated).

        Returns:
            Tuple[List[str], Optional[int]]: Ids of the tickets to read
                again in the next cycle, and the index at which the rate
                limit stopped the reads (None when every ticket was tried).
        """
        total = len(tasks)
        retry_ids: List[str] = []
        forbidden = 0
        access_checked = False
        stopped_at = None
        for index, task in enumerate(tasks):
            try:
                ticket = self._get_ticket(task.id)
                if ticket is None:
                    self._ticket_gone(task)
                else:
                    self._apply_ticket_values(task, ticket)
                result[str(task.id)] = task
            except FreshserviceITSMPluginException as exp:
                if exp.status_code == 401:
                    raise
                if exp.status_code == 429:
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Error occurred while syncing "
                            f"ticket(s) from {CONST.PLATFORM_NAME}. API rate "
                            "limit is still exceeded. Hence, skipping "
                            f"{total - index} remaining ticket(s). They will "
                            "be read in the next sync cycle."
                        ),
                        resolution=CONST.RESOLUTION_SYNC_RATE_LIMIT,
                    )
                    stopped_at = index
                    break
                if exp.status_code == 403:
                    if not access_checked:
                        self._check_ticket_access()
                        access_checked = True
                    # Already logged. Read again by the daily full pass,
                    # not every cycle, until the permission is fixed.
                    forbidden += 1
                else:
                    retry_ids.append(str(task.id))
            except Exception as exp:
                retry_ids.append(str(task.id))
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Error occurred while syncing "
                        f"ticket '{task.id}' from "
                        f"{CONST.PLATFORM_NAME}. Error: {exp}"
                    ),
                    details=traceback.format_exc(),
                    resolution=CONST.RESOLUTION_TICKET_READ,
                )
        if retry_ids or forbidden:
            self.logger.info(
                f"{self.log_prefix}: Failed to sync "
                f"{len(retry_ids) + forbidden} ticket(s) with "
                f"{CONST.PLATFORM_NAME}. They will be read again in a later "
                "sync cycle."
            )
        return retry_ids, stopped_at

    def _check_ticket_access(self) -> None:
        """Raise if the API key can not list tickets (401 or 403).

        Used after a 403 on one ticket, to tell a ticket the API agent may
        not view from an invalid or disabled API key.
        """
        try:
            self._api(
                logger_msg=(
                    f"checking access to tickets on {CONST.PLATFORM_NAME}"
                ),
                endpoint=CONST.ENDPOINTS["TICKETS"],
                params={"per_page": 1},
            )
        except FreshserviceITSMPluginException as exp:
            if exp.status_code in (401, 403):
                raise

    @staticmethod
    def _ticket_number(task: Task) -> int:
        """Return the numeric ticket id of a task (0 if not numeric)."""
        text = str(task.id or "").strip()
        return int(text) if text.isdigit() else 0

    def _sync_changed(
        self,
        tasks_by_id: Dict[str, Task],
        result: Dict[str, Task],
        since: datetime,
    ) -> bool:
        """Sync the tickets changed or deleted since a time, in bulk.

        Lists ``updated_since`` and the deleted tickets of all workspaces
        (100 tickets per call) and applies the tickets that belong to a
        task. Tickets that did not change are not read at all.

        Returns:
            bool: True when both lists were read completely.
        """
        since_text = since.strftime(CONST.UPDATED_SINCE_FORMAT)
        try:
            changed = self._list_tickets(
                {"updated_since": since_text},
                f"listing tickets updated since {since_text} on "
                f"{CONST.PLATFORM_NAME}",
                "updated",
            )
            deleted = self._list_tickets(
                {**CONST.DELETED_FILTER_PARAMS, "updated_since": since_text},
                f"listing tickets deleted since {since_text} on "
                f"{CONST.PLATFORM_NAME}",
                "deleted",
            )
        except FreshserviceITSMPluginException as exp:
            if exp.status_code in (401, 403):
                raise
            self.logger.info(
                f"{self.log_prefix}: Failed to list the changed ticket(s) "
                f"from {CONST.PLATFORM_NAME}. They will be read again in the "
                "next sync cycle."
            )
            return False

        for ticket in changed:
            task = tasks_by_id.get(str(ticket.get("id")))
            if task is None:
                continue
            if ticket.get("deleted") is True:
                self._ticket_gone(task)
            else:
                self._apply_ticket_values(task, ticket)
            result[str(task.id)] = task
        for ticket in deleted:
            task = tasks_by_id.get(str(ticket.get("id")))
            if task is not None and ticket.get("deleted") is True:
                result[str(task.id)] = self._ticket_gone(task)
        return True

    def sync_states(self, tasks: List[Task]) -> List[Task]:
        """Sync status and assignee of tickets from Freshservice.

        * Bulk: the tickets changed or deleted since the last sync are
          listed for all workspaces (100 per call), and only the tasks of
          those tickets are returned.
        * Full: on the first sync and then once a day every ticket is read
          one by one, which also catches tickets purged from the trash.

        Tasks that were not read are not returned, so CE keeps their stored
        values. An authentication error, or a permission error while
        listing tickets, aborts the cycle; a ticket that can not be read is
        skipped and read again later.

        Args:
            tasks (List[Task]): Tasks received from Cloud Exchange.

        Returns:
            List[Task]: Tasks with updated values.
        """
        cycle_start = datetime.now(timezone.utc).replace(microsecond=0)
        storage = self._get_storage()
        state = dict(storage.get(CONST.SYNC_STATE_KEY) or {})
        checkpoint = self._parse_time(state.get(CONST.SYNC_CHECKPOINT))
        last_full = self._parse_time(state.get(CONST.SYNC_LAST_FULL))

        result: Dict[str, Task] = {}
        tasks_by_id: Dict[str, Task] = {}
        active: List[Task] = []
        for task in tasks:
            if not task.id:
                continue
            tasks_by_id[str(task.id)] = task
            if self._is_deleted(task):
                result[str(task.id)] = self._keep_deleted(task)
            else:
                active.append(task)
        if not active:
            self.logger.info(
                f"{self.log_prefix}: No ticket(s) to sync with "
                f"{CONST.PLATFORM_NAME}."
            )
            return list(result.values())

        cursor = state.get(CONST.SYNC_FULL_CURSOR)
        full_sync = (
            cursor is not None
            or checkpoint is None
            or last_full is None
            or (cycle_start - last_full).total_seconds()
            >= CONST.FULL_SYNC_INTERVAL_SECONDS
        )
        self.logger.info(
            f"{self.log_prefix}: Syncing status for {len(active)} ticket(s) "
            f"with {CONST.PLATFORM_NAME}."
        )
        self.logger.debug(
            f"{self.log_prefix}: Sync mode: "
            f"{'full (each ticket)' if full_sync else 'changed tickets'}."
        )
        now_text = cycle_start.strftime(CONST.UPDATED_SINCE_FORMAT)
        if full_sync:
            rate_limited = self._sync_full(active, result, state, now_text)
        else:
            since = checkpoint - timedelta(
                seconds=CONST.SYNC_OVERLAP_SECONDS
            )
            if self._sync_changed(tasks_by_id, result, since):
                state[CONST.SYNC_CHECKPOINT] = now_text
            rate_limited = self._sync_retries(active, result, state)
        storage[CONST.SYNC_STATE_KEY] = state

        active_ids = {str(task.id) for task in active}
        synced = len(active_ids.intersection(result))
        self.logger.info(
            f"{self.log_prefix}: Successfully synced {synced} ticket(s) "
            f"with {CONST.PLATFORM_NAME}."
        )
        if not result and active and not rate_limited:
            # Nothing changed. CE treats an empty result as a failed sync
            # and does not save the storage, so one ticket is read.
            self._sync_each(active[:1], result)
        return list(result.values())

    def _sync_full(
        self,
        active: List[Task],
        result: Dict[str, Task],
        state: Dict,
        now_text: str,
    ) -> bool:
        """Read every ticket one by one (first sync, then once a day).

        Tickets are read in id order. If the rate limit stops the pass,
        the next cycle resumes after the last ticket read. When the pass
        completes, the checkpoint moves to the time the pass started, even
        if some tickets failed: those are read again in the next cycle.

        Args:
            active (List[Task]): Tasks that are not deleted.
            result (Dict[str, Task]): Synced tasks, by ticket id (updated).
            state (Dict): Sync state saved in the storage (updated).
            now_text (str): Start time of this cycle.

        Returns:
            bool: True if the rate limit stopped the pass.
        """
        cursor = state.get(CONST.SYNC_FULL_CURSOR)
        started = (
            state.get(CONST.SYNC_FULL_STARTED) or now_text
            if cursor is not None
            else now_text
        )
        pending = sorted(active, key=self._ticket_number)
        if cursor is not None:
            pending = [
                task
                for task in pending
                if self._ticket_number(task) > int(cursor)
            ]
        retry_ids, stopped_at = self._sync_each(pending, result)
        previous = [
            ticket_id
            for ticket_id in state.get(CONST.SYNC_RETRY_IDS) or []
            if ticket_id not in result
        ]
        if stopped_at is not None:
            if stopped_at > 0:
                state[CONST.SYNC_FULL_CURSOR] = self._ticket_number(
                    pending[stopped_at - 1]
                )
            elif cursor is None:
                state[CONST.SYNC_FULL_CURSOR] = 0
            state[CONST.SYNC_FULL_STARTED] = started
            self._set_retry_ids(state, set(previous) | set(retry_ids))
            return True
        state[CONST.SYNC_CHECKPOINT] = started
        state[CONST.SYNC_LAST_FULL] = started
        state.pop(CONST.SYNC_FULL_CURSOR, None)
        state.pop(CONST.SYNC_FULL_STARTED, None)
        self._set_retry_ids(state, set(previous) | set(retry_ids))
        return False

    @staticmethod
    def _set_retry_ids(state: Dict, retry_ids) -> None:
        """Save the ids to read again (removed from the state if none)."""
        if retry_ids:
            state[CONST.SYNC_RETRY_IDS] = sorted(retry_ids)
        else:
            state.pop(CONST.SYNC_RETRY_IDS, None)

    def _sync_retries(
        self, active: List[Task], result: Dict[str, Task], state: Dict
    ) -> bool:
        """Read again the tickets that could not be read before.

        Their changes may be older than the checkpoint, so they are read
        one by one. Tickets that fail again stay in the list.

        Args:
            active (List[Task]): Tasks that are not deleted.
            result (Dict[str, Task]): Synced tasks, by ticket id (updated).
            state (Dict): Sync state saved in the storage (updated).

        Returns:
            bool: True if the rate limit stopped the reads.
        """
        by_id = {str(task.id): task for task in active}
        retry = [
            by_id[ticket_id]
            for ticket_id in state.get(CONST.SYNC_RETRY_IDS) or []
            if ticket_id in by_id and ticket_id not in result
        ]
        if not retry:
            state.pop(CONST.SYNC_RETRY_IDS, None)
            return False
        retry_ids, stopped_at = self._sync_each(retry, result)
        if stopped_at is not None:
            retry_ids += [str(task.id) for task in retry[stopped_at:]]
        self._set_retry_ids(state, set(retry_ids))
        return stopped_at is not None

    # ------------------------------------------------------------------
    # CTO plugin interface: configuration
    # ------------------------------------------------------------------
    def _validation_error(
        self, message: str, resolution: str = CONST.RESOLUTION_CONFIGURATION
    ) -> ValidationResult:
        """Log a validation error and return the failed result.

        Args:
            message (str): Message shown on the configuration screen.
            resolution (str): Resolution shown with the log.

        Returns:
            ValidationResult: Failed validation result.
        """
        self.logger.error(
            message=(
                f"{self.log_prefix}: Error occurred while validating the "
                f"configuration parameters. {message}"
            ),
            resolution=resolution,
        )
        return ValidationResult(success=False, message=message)

    def _validate_auth(self, configuration: Dict) -> ValidationResult:
        """Validate the Authentication parameters."""
        auth_params = configuration.get(CONST.AUTH_STEP, {}) or {}

        _, error = normalize_url(auth_params.get(CONST.URL_KEY, ""))
        if error:
            return self._validation_error(error, CONST.RESOLUTION_URL)

        api_key = auth_params.get(CONST.API_KEY_KEY)
        if not api_key or not isinstance(api_key, str) or not api_key.strip():
            return self._validation_error(
                f"{CONST.API_KEY_LABEL} is a required Authentication "
                "parameter.",
                CONST.RESOLUTION_API_KEY,
            )

        logger_msg = f"connectivity with {CONST.PLATFORM_NAME} server"
        try:
            self._api(
                logger_msg=f"validating {logger_msg}",
                endpoint=CONST.ENDPOINTS["TICKETS"],
                params={"per_page": 1},
                configuration=configuration,
                is_validation=True,
            )
            self.logger.debug(
                f"{self.log_prefix}: Validation completed successfully."
            )
            return ValidationResult(
                success=True,
                message=(
                    f"Validation successful for {CONST.MODULE_NAME} "
                    f"{self.plugin_name} plugin configuration."
                ),
            )
        except FreshserviceITSMPluginException as exp:
            return ValidationResult(success=False, message=str(exp))
        except Exception as exp:
            err_msg = f"Error occurred while validating {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
                resolution=CONST.RESOLUTION_UNEXPECTED,
            )
            return ValidationResult(
                success=False,
                message=f"{err_msg} Check logs for more details.",
            )

    def _validate_params(self, configuration: Dict) -> ValidationResult:
        """Validate the Configuration Parameters."""
        requester_email = self._get_requester_email(configuration)
        err_msg = None
        if not requester_email:
            err_msg = (
                f"{CONST.REQUESTER_EMAIL_LABEL} is a required configuration "
                "parameter."
            )
        elif not is_valid_email(requester_email):
            err_msg = f"Invalid {CONST.REQUESTER_EMAIL_LABEL} provided."
        if err_msg:
            return self._validation_error(
                err_msg, CONST.RESOLUTION_REQUESTER_FORMAT
            )
        return self._validate_requester(configuration, requester_email)

    def _validate_requester(
        self, configuration: Dict, requester_email: str
    ) -> ValidationResult:
        """Check that the Requester Email is an active requester or agent.

        GET /api/v2/requesters?email=<email>&include_agents=true. Without
        this check an unknown address would only be noticed when the first
        ticket is created.
        """
        label = CONST.REQUESTER_EMAIL_LABEL
        logger_msg = (
            f"validating {label} '{requester_email}' on "
            f"{CONST.PLATFORM_NAME}"
        )
        try:
            response = self._api(
                logger_msg=logger_msg,
                endpoint=CONST.ENDPOINTS["REQUESTERS"],
                params={
                    "email": requester_email,
                    **CONST.INCLUDE_AGENTS_PARAMS,
                },
                configuration=configuration,
                retry=False,  # Called from the CE UI.
            )
        except FreshserviceITSMPluginException as exp:
            return self._validation_error(
                f"Unable to validate the {label}. {exp}",
                CONST.RESOLUTION_REQUESTER_LOOKUP,
            )
        except Exception as exp:
            err_msg = f"Error occurred while {logger_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
                resolution=CONST.RESOLUTION_UNEXPECTED,
            )
            return ValidationResult(
                success=False,
                message=f"{err_msg} Check logs for more details.",
            )

        requesters = (
            response.get("requesters", [])
            if isinstance(response, dict)
            else []
        )
        matches = [
            requester
            for requester in requesters
            if isinstance(requester, dict)
        ]
        err_msg = None
        if not matches:
            err_msg = (
                f"{label} '{requester_email}' was not found on "
                f"{CONST.PLATFORM_NAME}."
            )
        elif not any(m.get("active", True) is not False for m in matches):
            err_msg = (
                f"{label} '{requester_email}' is deactivated on "
                f"{CONST.PLATFORM_NAME}."
            )
        if err_msg:
            return self._validation_error(err_msg, CONST.RESOLUTION_REQUESTER)
        self.logger.debug(
            f"{self.log_prefix}: Validation completed successfully."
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
            ValidationResult: Validation result.
        """
        if name == CONST.AUTH_STEP:
            return self._validate_auth(configuration)
        if name == CONST.PARAMS_STEP:
            return self._validate_params(configuration)
        return ValidationResult(success=True, message="Validation successful.")

    def _get_custom_fields(self, configuration: Dict) -> List[MappingField]:
        """Return the custom ticket fields of every active workspace.

        Custom fields can differ per workspace, and the mapping fields are
        not queue specific, so the fields of all active workspaces are
        listed once each (by field name). Standard fields, and the nested
        levels of a standard field (e.g. Sub-Category and Item of
        Category), are ticket attributes and are skipped.
        """
        # Called from the CE UI: no retries, and a failure is raised.
        workspace_ids = [
            int(workspace["id"])
            for workspace in self._get_workspaces(configuration, retry=False)
        ]

        seen = set(CONST.CORE_FIELD_KEYS)
        fields: List[MappingField] = []
        for workspace_id in workspace_ids:
            for field in self._get_form_fields(
                workspace_id, configuration, retry=False
            ):
                if field.get("default_field"):
                    continue
                candidates = [field] + [
                    nested
                    for nested in field.get("nested_fields") or []
                    if isinstance(nested, dict)
                ]
                for candidate in candidates:
                    name = str(candidate.get("name") or "").strip()
                    if not name or name in seen:
                        continue
                    seen.add(name)
                    fields.append(
                        MappingField(
                            label=str(candidate.get("label") or name),
                            value=name,
                        )
                    )
        return fields

    def get_available_fields(self, configuration: dict) -> List[MappingField]:
        """Get the fields available for ticket mapping.

        The documented ticket attributes are always returned. Custom
        (non system) ticket fields are added from the ticket form fields of
        the active workspaces.

        Args:
            configuration (dict): Configuration parameters dictionary.

        Returns:
            List[MappingField]: List of mapping fields.
        """
        fields = []
        for label, value, update_able in CONST.CORE_FIELDS:
            if update_able:
                fields.append(
                    MappingField(label=label, value=value, updateAble=True)
                )
            else:
                fields.append(MappingField(label=label, value=value))
        try:
            custom_fields = self._get_custom_fields(configuration)
        except FreshserviceITSMPluginException:
            raise  # Already logged by the API helper.
        except Exception as exp:
            err_msg = (
                "Error occurred while fetching the custom ticket fields "
                f"from {CONST.PLATFORM_NAME}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
                resolution=CONST.RESOLUTION_FIELDS,
            )
            raise FreshserviceITSMPluginException(err_msg)
        fields.extend(custom_fields)
        self.logger.info(
            f"{self.log_prefix}: Successfully fetched "
            f"{len(custom_fields)} custom field(s) from "
            f"{CONST.PLATFORM_NAME} for the queue mapping."
        )
        return fields

    def get_default_mappings(
        self, configuration: dict
    ) -> Dict[str, List[FieldMapping]]:
        """Get the default mappings.

        Args:
            configuration (dict): Configuration parameters dictionary.

        Returns:
            dict: Default mappings.
        """
        mappings = [
            FieldMapping(
                extracted_field="custom_message",
                destination_field="subject",
                custom_message=CONST.DEFAULT_SUBJECT,
            ),
            FieldMapping(
                extracted_field="custom_message",
                destination_field="description",
                custom_message=CONST.DEFAULT_DESCRIPTION,
            ),
        ]
        mappings.extend(
            FieldMapping(
                extracted_field="custom_message",
                destination_field=field,
                custom_message=value,
            )
            for field, value in CONST.DEFAULT_FIELD_VALUES
        )
        return {
            "mappings": mappings,
            CONST.DEDUP_MAPPINGS_KEY: [
                FieldMapping(
                    extracted_field="custom_message",
                    destination_field=CONST.NOTE_FIELD,
                    custom_message=CONST.DEFAULT_DEDUP_NOTE,
                ),
            ],
        }

    def get_queues(self) -> List[Queue]:
        """Get the active Freshservice workspaces as queues.

        The queue value is the workspace id; tickets are created in the
        workspace of the selected queue.

        Returns:
            List[Queue]: List of queues, sorted by workspace name.
        """
        log_msg = (
            f"fetching list of {CONST.PLATFORM_NAME} workspaces as queues"
        )
        try:
            # Called from the CE UI: no retries.
            workspaces = self._get_workspaces(retry=False)
        except FreshserviceITSMPluginException:
            raise  # Already logged by the API helper.
        except Exception as exp:
            err_msg = f"Error occurred while {log_msg}."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
                resolution=CONST.RESOLUTION_WORKSPACES,
            )
            raise FreshserviceITSMPluginException(err_msg)
        queues = sorted(
            (
                Queue(
                    label=str(workspace["name"]),
                    value=str(workspace["id"]),
                )
                for workspace in workspaces
            ),
            key=lambda queue: queue.label.lower(),
        )
        self.logger.info(
            f"{self.log_prefix}: Successfully fetched {len(queues)} "
            f"workspace(s) as queues from {CONST.PLATFORM_NAME}."
        )
        return queues

    def get_default_custom_mappings(
        self,
    ) -> List[CustomFieldsSectionWithMappings]:
        """Return the default Status mapping.

        The Freshservice values are status names (Open, Pending, Resolved,
        Closed or a custom status of a workspace). Cloud Exchange uses them
        to turn the synced status of a ticket into a CE status. Users can
        change them in the Mapping Configuration. There is no Severity
        section: Freshservice has no severity.

        Returns:
            List[CustomFieldsSectionWithMappings]: Status section.
        """
        return [
            CustomFieldsSectionWithMappings(
                section="status",
                event_field="status",
                destination_label=CONST.PLATFORM_NAME,
                field_mappings=[
                    CustomFieldMapping(
                        name=name, mapped_value=value, is_default=True
                    )
                    for name, value in CONST.DEFAULT_STATUS_MAPPINGS
                ],
            )
        ]
