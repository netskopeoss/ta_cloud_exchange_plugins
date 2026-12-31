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

CRE Hexnode UEM plugin.
"""

import traceback
from typing import Any, Callable, Dict, List, Optional, Tuple

from netskope.integrations.crev2.models import Action, ActionWithoutParams
from netskope.integrations.crev2.plugin_base import (
    ActionResult,
    Entity,
    EntityField,
    EntityFieldType,
    PluginBase,
    ValidationResult,
)

from .utils.constants import (
    ACTION_LABELS,
    ACTION_OPERATIONS,
    BATCH_SIZE_CHOICES,
    BATCH_SIZE_PARAMS,
    CREATE_NEW_GROUP_LABEL,
    CREATE_NEW_GROUP_VALUE,
    DEVICES_ENTITY,
    DEVICE_DETAILS,
    DEVICE_DETAIL_FIELDS,
    DEVICE_LIST_FIELDS,
    ENTITY_DETAILS_OPTION,
    ENTITY_ID_FIELD,
    ENTITY_LABELS,
    FETCH_DETAILS_CHOICES,
    GROUP_ACTIONS,
    GROUP_KINDS,
    INVALID_ENTITY_MSG,
    LIST_RESOLUTION,
    MAX_GROUP_NAME_LENGTH,
    MEMBER_TYPES,
    MODULE_NAME,
    PLATFORM_NAME,
    PLUGIN_VERSION,
    POLICY_ACTIONS,
    SCAN_REVERT_MSG,
    SUPPORTED_ENTITIES,
    THROTTLE_TIME_KEY,
    THROTTLE_TIME_LABEL,
    USERS_ENTITY,
    USER_DETAILS,
    USER_DETAIL_FIELDS,
    USER_LIST_FIELDS,
)
from .utils.exceptions import HexnodeUEMPluginException
from .utils.action_helper import HexnodeUEMActionHelper
from .utils.helper import HexnodeUEMPluginHelper
from .utils.parser import HexnodeUEMParser


class HexnodeUEMPlugin(PluginBase):
    """Hexnode UEM CRE plugin class."""

    def __init__(self, name, *args, **kwargs):
        """Initialize the plugin.

        Args:
            name (str): Plugin configuration name.
        """
        super().__init__(name, *args, **kwargs)
        self.log_prefix = self._build_log_prefix(PLATFORM_NAME, name)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = self._build_log_prefix(self.plugin_name, name)
        self.hexnode_helper = HexnodeUEMPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
        )
        self.action_helper = HexnodeUEMActionHelper(self.hexnode_helper)
        self.provide_action_id = True

    @staticmethod
    def _build_log_prefix(plugin_name: str, name: Optional[str]) -> str:
        """Build the log prefix.

        Args:
            plugin_name (str): Plugin name.
            name (Optional[str]): Plugin configuration name.

        Returns:
            str: Log prefix, for example 'CRE Hexnode UEM [Config]'.
        """
        log_prefix = f"{MODULE_NAME} {plugin_name}"
        if name:
            log_prefix = f"{log_prefix} [{name}]"
        return log_prefix

    def _get_plugin_info(self) -> Tuple[str, str]:
        """Get the plugin name and version from the manifest.

        Returns:
            Tuple[str, str]: Plugin name and version.
        """
        try:
            manifest_json = HexnodeUEMPlugin.metadata
            plugin_name = manifest_json.get("name", PLATFORM_NAME)
            plugin_version = manifest_json.get("version", PLUGIN_VERSION)
            return plugin_name, plugin_version
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while"
                    f" getting plugin details. Error: {exp}"
                ),
                details=traceback.format_exc(),
            )
        return PLATFORM_NAME, PLUGIN_VERSION

    def _get_context(self, configuration: Optional[Dict] = None) -> Dict:
        """Build the request context for API calls.

        Args:
            configuration (Optional[Dict]): Configuration to use. The
                saved configuration is used when None.

        Returns:
            Dict: Request context.
        """
        if configuration is None:
            configuration = getattr(self, "configuration", None)
        return self.hexnode_helper.build_context(
            configuration, self.ssl_validation, self.proxy
        )

    @staticmethod
    def _build_fields(fields: List[Tuple[str, str, bool, str]]) -> List:
        """Build EntityField objects.

        Args:
            fields (List[Tuple[str, str, bool, str]]): (name, type,
                required, description). The name is also the label.

        Returns:
            List: EntityField objects.
        """
        return [
            EntityField(
                name=name,
                label=name,
                type=getattr(EntityFieldType, field_type),
                required=required,
                description=description,
            )
            for name, field_type, required, description in fields
        ]

    def get_entities(self) -> List:
        """Get the Devices and Users entities.

        Detail-level fields are added only when they are selected in
        'Fetch Additional Details'.

        Returns:
            List: Entity objects.
        """
        details = self.hexnode_helper.get_fetch_details(
            getattr(self, "configuration", None)
        )
        device_fields = list(DEVICE_LIST_FIELDS)
        if DEVICE_DETAILS in details:
            device_fields += DEVICE_DETAIL_FIELDS
        user_fields = list(USER_LIST_FIELDS)
        if USER_DETAILS in details:
            user_fields += USER_DETAIL_FIELDS
        return [
            Entity(
                name=DEVICES_ENTITY,
                label=ENTITY_LABELS[DEVICES_ENTITY],
                fields=self._build_fields(device_fields),
            ),
            Entity(
                name=USERS_ENTITY,
                label=ENTITY_LABELS[USERS_ENTITY],
                fields=self._build_fields(user_fields),
            ),
        ]

    def _validate_entity(self, entity: str):
        """Raise an error for an unsupported entity.

        Args:
            entity (str): Entity name.

        Raises:
            HexnodeUEMPluginException: When the entity is not supported.
        """
        if entity not in SUPPORTED_ENTITIES:
            self.logger.error(
                message=f"{self.log_prefix}: {INVALID_ENTITY_MSG}",
                resolution="Select the Devices or Users entity.",
            )
            raise HexnodeUEMPluginException(INVALID_ENTITY_MSG)

    def fetch_records(self, entity: str) -> List[Dict]:
        """Fetch Devices or Users records from Hexnode UEM.

        Args:
            entity (str): 'Devices' or 'Users'.

        Returns:
            List[Dict]: Records with the list-level fields.
        """
        self._validate_entity(entity)
        self.logger.info(
            f"{self.log_prefix}: Fetching {entity} records from"
            f" {PLATFORM_NAME}."
        )
        try:
            records, skipped = self.hexnode_helper.fetch_entity_records(
                entity, self._get_context()
            )
        except HexnodeUEMPluginException:
            raise
        except Exception as exp:
            err_msg = (
                f"Unexpected error occurred while fetching {entity}"
                f" records from {PLATFORM_NAME}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
            )
            raise HexnodeUEMPluginException(err_msg)
        if not records and not skipped:
            self.logger.info(
                f"{self.log_prefix}: No {entity} records found in"
                f" {PLATFORM_NAME}."
            )
            return []
        message = (
            f"{self.log_prefix}: Successfully fetched {len(records)}"
            f" {entity} record(s) from {PLATFORM_NAME}."
        )
        if skipped:
            message += f" Skipped {skipped} record(s) without an ID."
        self.logger.info(message)
        return records

    def update_records(self, entity: str, records: List[Dict]) -> List[Dict]:
        """Add the detail-level fields to the stored records.

        Runs only for the entities selected in 'Fetch Additional
        Details'. Only the records whose detail call worked are
        returned, with '_id', the required fields and the detail fields.

        Args:
            entity (str): 'Devices' or 'Users'.
            records (List[Dict]): Records from CE.

        Returns:
            List[Dict]: Updated records.

        Raises:
            HexnodeUEMPluginException: On an unexpected error.
        """
        self._validate_entity(entity)
        records = records or []
        self.logger.info(
            f"{self.log_prefix}: Updating {len(records)} {entity}"
            f" record(s) from {PLATFORM_NAME}."
        )
        option = ENTITY_DETAILS_OPTION[entity]
        details = self.hexnode_helper.get_fetch_details(
            getattr(self, "configuration", None)
        )
        if option not in details:
            self.logger.info(
                f"{self.log_prefix}: Skipped fetching additional details"
                f" for {entity}. Select '{FETCH_DETAILS_CHOICES[option]}'"
                " in 'Fetch Additional Details' to enable."
            )
            return []
        try:
            output, counts = self.hexnode_helper.enrich_records(
                entity,
                records,
                self._get_context(),
                self.hexnode_helper.get_throttle_time(
                    getattr(self, "configuration", None)
                ),
            )
        except HexnodeUEMPluginException:
            raise
        except Exception as exp:
            err_msg = (
                f"Unexpected error occurred while updating {entity}"
                f" records from {PLATFORM_NAME}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
            )
            raise HexnodeUEMPluginException(err_msg)
        self._log_update_summary(entity, counts)
        return output

    def _log_update_summary(self, entity: str, counts: Dict[str, int]):
        """Log the result of update_records.

        Each count is added only when it is above 0. When no record was
        updated and some failed, the summary is an error.

        Args:
            entity (str): 'Devices' or 'Users'.
            counts (Dict[str, int]): Updated, not found, failed and
                skipped counts.
        """
        updated, failed = counts["updated"], counts["failed"]
        clauses = ""
        if counts["not_found"]:
            clauses += (
                f" {counts['not_found']} record(s) were not found in"
                f" {PLATFORM_NAME}."
            )
        if counts["skipped"]:
            clauses += (
                f" Skipped {counts['skipped']} record(s) as they do not"
                f" have the '{ENTITY_ID_FIELD[entity]}' field."
            )
        if not updated and failed:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Failed to update {failed} {entity}"
                    f" record(s).{clauses}"
                ),
                resolution=(
                    "Check the earlier logs for the reason, then try again."
                ),
            )
            return
        if failed:
            clauses += f" Failed to update {failed} record(s)."
        if updated:
            message = (
                f"Successfully updated {updated} {entity} record(s)."
            )
        else:
            message = f"No {entity} records were updated."
        self.logger.info(f"{self.log_prefix}: {message}{clauses}")

    def get_actions(self) -> List[ActionWithoutParams]:
        """Get the supported actions.

        Returns:
            List[ActionWithoutParams]: Supported actions.
        """
        return [
            ActionWithoutParams(label=label, value=value)
            for value, label in ACTION_LABELS.items()
        ]

    def get_action_params(self, action: Action) -> List[Dict]:
        """Get the parameters of an action.

        Args:
            action (Action): Action object.

        Returns:
            List[Dict]: Parameter definitions.
        """
        if action.value == "generate":
            return []
        return self.hexnode_helper.get_action_params(
            action.value, self._get_context()
        )

    def _validation_failure(
        self, err_msg: str, resolution: str
    ) -> ValidationResult:
        """Log a validation error and return a failed result.

        Args:
            err_msg (str): Message returned to CE.
            resolution (str): Resolution text for the log.

        Returns:
            ValidationResult: Failed result.
        """
        self.logger.error(
            message=f"{self.log_prefix}: Validation error occurred. {err_msg}",
            resolution=resolution,
        )
        return ValidationResult(success=False, message=err_msg)

    def _validate_parameters(
        self,
        field_name: str,
        field_value: Any,
        field_type: Any,
        parameter_type: str,
        is_required: bool = True,
        allowed_values: Optional[Dict] = None,
        custom_validation_func: Optional[Callable] = None,
        check_dollar: bool = False,
        static_only: Optional[str] = None,
        strip: bool = True,
        required_msg: Optional[str] = None,
        required_resolution: Optional[str] = None,
        invalid_resolution: Optional[str] = None,
        allowed_resolution: Optional[str] = None,
    ) -> Optional[ValidationResult]:
        """Validate a configuration or action parameter.

        Args:
            field_name (str): Parameter label.
            field_value (Any): Parameter value.
            field_type (Any): Expected type or tuple of types.
            parameter_type (str): 'configuration' or 'action'.
            is_required (bool): Whether an empty value fails.
            allowed_values (Optional[Dict]): Allowed value -> label.
            custom_validation_func (Optional[Callable]): Extra check.
            check_dollar (bool): Skip a source field value ('$').
            static_only (Optional[str]): 'choice' or 'text' when the
                parameter takes a static value only; a source field value
                ('$...') then fails.
            strip (bool): Strip string values before the checks.
            required_msg (Optional[str]): Message for an empty value.
            required_resolution (Optional[str]): Resolution for an empty
                value.
            invalid_resolution (Optional[str]): Resolution for a wrong
                value.
            allowed_resolution (Optional[str]): Resolution for a value
                that is not allowed.

        Returns:
            Optional[ValidationResult]: Failed result, or None when valid.
        """
        if check_dollar and isinstance(field_value, str) and (
            "$" in field_value
        ):
            self.logger.info(
                f"{self.log_prefix}: '{field_name}' uses a source field,"
                " so it will be checked when the action runs."
            )
            return None
        if static_only and self._is_source_field(field_value):
            resolution = (
                f"Please select {field_name} from the Static Field dropdown"
                " only."
                if static_only == "choice"
                else f"Please provide {field_name} as a Static Field only."
            )
            return self._validation_failure(
                f"{field_name} contains the Source Field.", resolution
            )
        value = field_value
        if strip and isinstance(value, str):
            value = value.strip()
        invalid_msg = (
            f"Invalid value provided for the {parameter_type} parameter"
            f" '{field_name}'."
        )
        invalid_resolution = invalid_resolution or (
            f"Please provide a valid value for {field_name} field."
        )
        if value is None or (isinstance(value, (str, list)) and not value):
            if not is_required:
                return None
            return self._validation_failure(
                required_msg
                or f"{field_name} is a required {parameter_type} parameter.",
                required_resolution
                or f"Please provide some value for field {field_name}.",
            )
        if isinstance(value, bool) or not isinstance(value, field_type):
            return self._validation_failure(invalid_msg, invalid_resolution)
        if allowed_values is not None:
            values = value if isinstance(value, list) else [value]
            if not all(
                isinstance(item, str) and item in allowed_values
                for item in values
            ):
                labels = ", ".join(f"'{v}'" for v in allowed_values.values())
                return self._validation_failure(
                    f"{invalid_msg} Allowed values are {labels}.",
                    allowed_resolution or invalid_resolution,
                )
        if custom_validation_func and not custom_validation_func(value):
            return self._validation_failure(invalid_msg, invalid_resolution)
        return None

    @staticmethod
    def _is_source_field(value: Any) -> bool:
        """Check whether a parameter value is a source field.

        CE stores a source field value as '$' followed by the field name.

        Args:
            value (Any): Parameter value.

        Returns:
            bool: True for a source field value.
        """
        return isinstance(value, str) and value.strip().startswith("$")

    @staticmethod
    def _is_valid_group_name(value: Any) -> bool:
        """Check a group name: not blank and at most 250 characters.

        Args:
            value (Any): Group name.

        Returns:
            bool: True when valid.
        """
        return (
            isinstance(value, str)
            and 0 < len(value.strip()) <= MAX_GROUP_NAME_LENGTH
        )

    def _validate_id_param(
        self, field_name: str, value: Any, resolution: str
    ) -> Optional[ValidationResult]:
        """Validate a Hexnode ID action parameter.

        Args:
            field_name (str): Parameter label.
            value (Any): Parameter value.
            resolution (str): Resolution for an invalid ID.

        Returns:
            Optional[ValidationResult]: Failed result or None.
        """
        return self._validate_parameters(
            field_name,
            value,
            str,
            "action",
            check_dollar=True,
            custom_validation_func=lambda v: (
                HexnodeUEMParser.to_positive_id(v) is not None
            ),
            invalid_resolution=resolution,
        )

    def _validate_dynamic_group(self, name: str) -> Optional[ValidationResult]:
        """Fail when a device group name is a dynamic group.

        Args:
            name (str): Device group name.

        Returns:
            Optional[ValidationResult]: Failed result or None.
        """
        try:
            is_dynamic = self.hexnode_helper.is_dynamic_device_group(
                name.strip(), self._get_context()
            )
        except HexnodeUEMPluginException as err:
            return self._validation_failure(str(err), LIST_RESOLUTION)
        if is_dynamic:
            return self._validation_failure(
                f"Device group '{name.strip()}' is a dynamic group. Only"
                " custom device groups can be used.",
                "Select a custom device group.",
            )
        return None

    def _validate_action_type(
        self, params: Dict, choices: Dict, resolution: str
    ) -> Optional[ValidationResult]:
        """Validate the 'Action' choice parameter.

        Args:
            params (Dict): Action parameters.
            choices (Dict): Allowed value -> label.
            resolution (str): Resolution for a wrong value.

        Returns:
            Optional[ValidationResult]: Failed result or None.
        """
        labels = ", ".join(f"'{v}'" for v in choices.values())
        return self._validate_parameters(
            "Action",
            params.get("action_type"),
            str,
            "action",
            allowed_values=choices,
            static_only="choice",
            required_msg=(
                "Invalid value provided for the action parameter 'Action'."
                f" Allowed values are {labels}."
            ),
            required_resolution=resolution,
            invalid_resolution=resolution,
        )

    def _validate_group_params(
        self, kind: str, params: Dict
    ) -> Optional[ValidationResult]:
        """Validate the parameters of a group management action.

        Args:
            kind (str): 'device_group' or 'user_group'.
            params (Dict): Action parameters.

        Returns:
            Optional[ValidationResult]: Failed result or None.
        """
        info = GROUP_KINDS[kind]
        if result := self._validate_action_type(
            params, GROUP_ACTIONS, "Select Add or Remove."
        ):
            return result
        if result := self._validate_id_param(
            info["id_label"],
            params.get(info["id_param"]),
            f"Provide the numeric Hexnode {info['member']} ID.",
        ):
            return result
        name = params.get(info["name_param"])
        resolution = f"Please select a valid {info['label']}."
        if result := self._validate_parameters(
            f"{info['title']} Name".title(),
            name,
            str,
            "action",
            static_only="choice",
            custom_validation_func=lambda v: (
                v == CREATE_NEW_GROUP_VALUE or self._is_valid_group_name(v)
            ),
            required_resolution=resolution,
            invalid_resolution=resolution,
        ):
            return result
        if name == CREATE_NEW_GROUP_VALUE:
            if params.get("action_type").strip() != "add":
                return self._validation_failure(
                    f"'{CREATE_NEW_GROUP_LABEL}' can be used only with the"
                    " Add action.",
                    f"Select an existing {info['label']}.",
                )
            create_resolution = (
                f"Enter the name of the {info['label']} to create."
            )
            return self._validate_parameters(
                "Create Group Name",
                params.get("create_group_name"),
                str,
                "action",
                static_only="text",
                custom_validation_func=self._is_valid_group_name,
                required_msg=(
                    "Create Group Name is a required action parameter"
                    " when 'Create New Group' is selected."
                ),
                required_resolution=create_resolution,
                invalid_resolution=create_resolution,
            )
        if kind == "device_group":
            return self._validate_dynamic_group(name)
        return None

    def _validate_policy_params(
        self, member: str, params: Dict
    ) -> Optional[ValidationResult]:
        """Validate the parameters of a policy management action.

        Args:
            member (str): 'device' or 'user'.
            params (Dict): Action parameters.

        Returns:
            Optional[ValidationResult]: Failed result or None.
        """
        if result := self._validate_action_type(
            params,
            POLICY_ACTIONS,
            "Select Associate Policy or Remove Policy.",
        ):
            return result
        member_info = MEMBER_TYPES[member]
        if result := self._validate_id_param(
            member_info["id_label"],
            params.get(member_info["id_param"]),
            f"Provide the numeric Hexnode {member} ID.",
        ):
            return result
        name = params.get("policy_name")
        if result := self._validate_parameters(
            "Policy Name",
            name,
            str,
            "action",
            static_only="choice",
            required_resolution="Please select a policy.",
            invalid_resolution="Please select a policy.",
        ):
            return result
        try:
            exists = self.hexnode_helper.policy_exists(
                name.strip(), self._get_context()
            )
        except HexnodeUEMPluginException as err:
            return self._validation_failure(str(err), LIST_RESOLUTION)
        if not exists:
            return self._validation_failure(
                f"Policy '{name.strip()}' was not found in Hexnode.",
                "Select an existing, non-archived policy.",
            )
        return None

    def validate_action(self, action: Action) -> ValidationResult:
        """Validate an action configuration.

        Args:
            action (Action): Action object.

        Returns:
            ValidationResult: Validation result.
        """
        action_value = action.value
        params = getattr(action, "parameters", None) or {}
        if action_value not in ACTION_LABELS:
            return self._validation_failure(
                "Unsupported action provided.",
                "Select one of the supported actions.",
            )
        result = None
        if action_value in ACTION_OPERATIONS:
            kind, member = ACTION_OPERATIONS[action_value]
            if kind == "policy":
                result = self._validate_policy_params(member, params)
            elif kind == "scan":
                result = self._validate_id_param(
                    "Device ID",
                    params.get("device_id"),
                    "Provide the numeric Hexnode device ID.",
                )
            else:
                result = self._validate_group_params(kind, params)
        if result:
            return result
        success_msg = (
            "Successfully validated action configuration for"
            f" '{ACTION_LABELS[action_value]}'."
        )
        self.logger.debug(f"{self.log_prefix}: {success_msg}")
        return ValidationResult(success=True, message=success_msg)

    @staticmethod
    def _is_revert_entry(entry: Dict, revert: bool) -> bool:
        """Return whether one action entry is a revert.

        Args:
            entry (Dict): Action entry {'params': Action, 'id': str}.
            revert (bool): Revert flag passed by CE.

        Returns:
            bool: True for a revert entry.
        """
        flag = getattr(entry.get("params"), "performRevert", None)
        return revert if flag is None else bool(flag)

    def _run_no_action(self, entries: List[Tuple], action_label: str):
        """Log the result of 'No Action'.

        Args:
            entries (List[Tuple]): (action id, params, is_revert) items.
            action_label (str): Action label.
        """
        reverted = sum(1 for entry in entries if entry[2])
        executed = len(entries) - reverted
        if executed:
            self.logger.info(
                f"{self.log_prefix}: Successfully executed"
                f" '{action_label}' action on {executed} record(s)."
            )
        if reverted:
            self.logger.info(
                f"{self.log_prefix}: Successfully reverted"
                f" '{action_label}' action on {reverted} record(s)."
            )

    def _split_scan_reverts(
        self, entries: List[Tuple]
    ) -> Tuple[List[Tuple], List]:
        """Remove the revert entries of 'Scan Device'.

        Args:
            entries (List[Tuple]): (action id, params, is_revert) items.

        Returns:
            Tuple[List[Tuple], List]: Forward entries and the failed
                revert action IDs.

        Raises:
            NotImplementedError: When every entry is a revert.
        """
        reverts = [entry[0] for entry in entries if entry[2]]
        if not reverts:
            return entries, []
        resolution = "Scan Device cannot be reverted."
        if len(reverts) == len(entries):
            self.logger.error(
                message=f"{self.log_prefix}: {SCAN_REVERT_MSG}",
                resolution=resolution,
            )
            raise NotImplementedError(SCAN_REVERT_MSG)
        self.logger.error(
            message=(
                f"{self.log_prefix}: {SCAN_REVERT_MSG} Marked"
                f" {len(reverts)} revert record(s) as failed."
            ),
            resolution=resolution,
        )
        return [entry for entry in entries if not entry[2]], reverts

    def execute_actions(
        self, actions: List[Dict], revert: bool = False
    ) -> Optional[ActionResult]:
        """Execute actions in bulk, or revert them.

        Args:
            actions (List[Dict]): Entries {'params': Action, 'id': str}.
            revert (bool): Revert flag from CE. Each entry can also set
                'performRevert'.

        Returns:
            Optional[ActionResult]: None when every entry succeeded,
                otherwise the failed action IDs.

        Raises:
            NotImplementedError: When every entry reverts 'Scan Device'.
        """
        if not actions:
            return None
        first_action = actions[0].get("params")
        action_value = first_action.value
        action_label = ACTION_LABELS.get(
            action_value, getattr(first_action, "label", action_value)
        )
        entries = [
            (
                entry.get("id"),
                dict(getattr(entry.get("params"), "parameters", None) or {}),
                self._is_revert_entry(entry, revert),
            )
            for entry in actions
        ]
        if action_value == "generate":
            self._run_no_action(entries, action_label)
            return None
        if action_value not in ACTION_OPERATIONS:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unsupported action"
                    f" '{action_value}' provided."
                ),
                resolution="Select one of the supported actions.",
            )
            return ActionResult(
                success=False,
                message="Unsupported action provided.",
                failed_action_ids=[entry[0] for entry in entries],
            )
        failed = []
        if action_value == "scan_device":
            entries, failed = self._split_scan_reverts(entries)
        try:
            failed += self.action_helper.execute_bucketed_actions(
                action_value,
                action_label,
                entries,
                self._get_context(),
                self.hexnode_helper.get_batch_size(
                    getattr(self, "configuration", None), action_value
                ),
            )
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while"
                    f" executing '{action_label}' action. Error: {exp}"
                ),
                details=traceback.format_exc(),
            )
            failed += [entry[0] for entry in entries]
        failed = [item for item in dict.fromkeys(failed) if item is not None]
        if not failed:
            return None
        return ActionResult(
            success=True,
            message=(
                f"Executed '{action_label}' action. Failed {len(failed)}"
                f" of {len(actions)} record(s)."
            ),
            failed_action_ids=failed,
        )

    def _validate_base_url(self, base_url: Any) -> Optional[ValidationResult]:
        """Validate the Base URL.

        Args:
            base_url (Any): Base URL from the configuration.

        Returns:
            Optional[ValidationResult]: Failed result or None.
        """
        normalize = self.hexnode_helper.normalize_base_url
        if result := self._validate_parameters(
            "Base URL", base_url, str, "configuration"
        ):
            return result
        if result := self._validate_parameters(
            "Base URL",
            base_url,
            str,
            "configuration",
            custom_validation_func=lambda v: normalize(v)[1] != "scheme",
            invalid_resolution=(
                "Provide the portal address starting with http:// or"
                " https://, for example https://<portal>.uem.hexnode.com."
            ),
        ):
            return result
        return self._validate_parameters(
            "Base URL",
            base_url,
            str,
            "configuration",
            custom_validation_func=lambda v: not normalize(v)[1],
            invalid_resolution=(
                "Provide the host only. Remove any path from the Base URL."
            ),
        )

    def _validate_batch_sizes(
        self, configuration: Dict
    ) -> Optional[ValidationResult]:
        """Validate the action batch size parameters.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Optional[ValidationResult]: Failed result or None.
        """
        choice = configuration.get("configure_action_batch_sizes")
        if result := self._validate_parameters(
            "Configure Action Batch Sizes",
            choice,
            str,
            "configuration",
            is_required=False,
            custom_validation_func=lambda v: v in BATCH_SIZE_CHOICES,
            invalid_resolution="Select Yes or No.",
        ):
            return result
        if not isinstance(choice, str) or choice.strip() != "Yes":
            return None
        for key, label in BATCH_SIZE_PARAMS.items():
            if result := self._validate_parameters(
                label,
                configuration.get(key),
                (int, float),
                "configuration",
                custom_validation_func=self.hexnode_helper.is_valid_batch_size,
                required_msg=(
                    "Invalid value provided for the configuration"
                    f" parameter '{label}'."
                ),
                required_resolution="Enter a value between 1 and 1000.",
                invalid_resolution="Enter a value between 1 and 1000.",
            ):
                return result
        return None

    def _validate_required_field_in_entity_mappings(
        self,
    ) -> Optional[ValidationResult]:
        """Check that the required fields are mapped for each entity.

        Returns:
            Optional[ValidationResult]: Failed result or None.
        """
        missing = self.hexnode_helper.find_unmapped_required_field(
            getattr(self, "mappedEntities", None)
        )
        if not missing:
            return None
        entity, field = missing
        return self._validation_failure(
            f"Required field '{field}' is not mapped for the '{entity}'"
            " entity.",
            f"Map the '{field}' field in the entity mapping.",
        )

    def _validate_connectivity(self, configuration: Dict) -> ValidationResult:
        """Check the Users and/or Devices API based on the mapping.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            ValidationResult: Validation result.
        """
        names = self.hexnode_helper.get_mapped_entity_names(
            getattr(self, "mappedEntities", None)
        )
        selected = [e for e in (USERS_ENTITY, DEVICES_ENTITY) if e in names]
        reason = f"Mapped entities: {', '.join(selected)}."
        if not selected:
            selected = [USERS_ENTITY, DEVICES_ENTITY]
            reason = "No entity mapping found."
        self.logger.debug(
            f"{self.log_prefix}: Validating connectivity with the"
            f" {PLATFORM_NAME} {' and '.join(selected)} API. {reason}"
        )
        context = self._get_context(configuration)
        try:
            for entity in selected:
                self.hexnode_helper.check_connectivity(entity, context)
        except HexnodeUEMPluginException as err:
            return ValidationResult(success=False, message=str(err))
        except Exception as exp:
            err_msg = (
                "Unexpected error occurred while validating the"
                " configuration."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
            )
            return ValidationResult(
                success=False,
                message=f"{err_msg} Check logs for more details.",
            )
        self.logger.debug(
            f"{self.log_prefix}: Validation completed successfully."
        )
        return ValidationResult(success=True, message="Validation successful.")

    def validate(self, configuration: Dict) -> ValidationResult:
        """Validate the plugin configuration.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            ValidationResult: Validation result.
        """
        configuration = configuration or {}
        if result := self._validate_base_url(configuration.get("base_url")):
            return result
        if result := self._validate_parameters(
            "API Key",
            configuration.get("api_key"),
            str,
            "configuration",
            strip=False,
            custom_validation_func=lambda key: not any(
                char.isspace() for char in key
            ),
            invalid_resolution=(
                "Provide the API key exactly as copied from Admin → API."
            ),
        ):
            return result
        fetch_details = configuration.get("fetch_additional_details")
        if isinstance(fetch_details, str):
            fetch_details = [fetch_details.strip()] if (
                fetch_details.strip()
            ) else []
        if result := self._validate_parameters(
            "Fetch Additional Details",
            fetch_details,
            list,
            "configuration",
            is_required=False,
            allowed_values=FETCH_DETAILS_CHOICES,
            invalid_resolution=(
                "Select the additional details from the available options."
            ),
            allowed_resolution="Select only the available options.",
        ):
            return result
        if result := self._validate_parameters(
            THROTTLE_TIME_LABEL,
            configuration.get(THROTTLE_TIME_KEY),
            (str, int, float),
            "configuration",
            is_required=False,
            custom_validation_func=self.hexnode_helper.is_valid_throttle_time,
            invalid_resolution=(
                "Enter a value from 0 to 10 seconds, or leave it empty."
            ),
        ):
            return result
        if result := self._validate_batch_sizes(configuration):
            return result
        if result := self._validate_required_field_in_entity_mappings():
            return result
        return self._validate_connectivity(configuration)
