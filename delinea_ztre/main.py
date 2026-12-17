"""CRE Delinea Plugin.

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


import json
import traceback
from typing import Any, Callable, Dict, List, Optional, Tuple

from netskope.integrations.crev2.models import Action, ActionWithoutParams
from netskope.integrations.crev2.plugin_base import (
    Entity,
    EntityField,
    EntityFieldType,
    PluginBase,
    ValidationResult,
)
from .utils.constants import (
    ACTION,
    ACTION_RESOLUTION,
    ACTION_GENERATE,
    ACTION_GROUP_MANAGEMENT,
    ACTION_LABELS,
    USERNAME_LABEL,
    PASSWORD_LABEL,
    CONFIG_USERNAME,
    CONFIG_FETCH_DETAILS,
    CONFIG_PASSWORD,
    CONFIG_URL,
    CONFIGURATION,
    CREATE_GROUP_ID,
    CREATE_GROUP_LABEL,
    CREATE_GROUP_OPERATION_MESSAGE,
    DETAIL_GROUP_MEMBERSHIP,
    EMPTY_ERROR_MESSAGE,
    FETCH_DETAIL_LABELS,
    FETCH_DETAILS_LABEL,
    FETCH_DETAILS_RESOLUTION,
    ENTITY_RESOLUTION,
    GROUP_LABEL,
    GROUP_MEMBERSHIP_LABEL,
    GROUP_NOT_FOUND_MESSAGE,
    GROUP_NOT_STATIC_MESSAGE,
    MEMBERSHIP_RESOLUTION,
    INVALID_ENTITY_MESSAGE,
    INVALID_ERROR_MESSAGE,
    INVALID_FETCH_DETAILS_MESSAGE,
    INVALID_OPERATION_MESSAGE,
    MODULE_NAME,
    NEW_GROUP_NAME_LABEL,
    NEW_GROUP_NAME_NOT_STATIC_MESSAGE,
    NEW_GROUP_NAME_REQUIRED_MESSAGE,
    OPERATION_ADD,
    OPERATION_LABEL,
    OPERATION_LABELS,
    OPERATION_NOT_STATIC_MESSAGE,
    PARAM_GROUP,
    PARAM_NEW_GROUP_NAME,
    PARAM_OPERATION,
    PARAM_USER_ID,
    PLATFORM_NAME,
    PLUGIN_VERSION,
    SUPPORTED_ACTIONS,
    UNEXPECTED_VALIDATION_MESSAGE,
    UNSUPPORTED_ACTION_MESSAGE,
    URL_LABEL,
    USER_ID_FIELD,
    USER_ID_LABEL,
    USERS_ENTITY,
    VALIDATION_SUCCESS_MESSAGE,
)
from .utils.exceptions import (
    DelineaPluginException,
    DelineaValidationException,
)
from .utils.helper import DelineaPluginHelper


class DelineaPlugin(PluginBase):
    """Delinea plugin implementation."""

    def __init__(self, name: str, *args, **kwargs) -> None:
        """Initialize the plugin.

        Args:
            name (str): Name of the plugin configuration.
        """
        super().__init__(name, *args, **kwargs)
        # The prefix is built first so that every log has it. It is built
        # again when the manifest gives another plugin name.
        self.log_prefix = self._build_log_prefix(PLATFORM_NAME, name)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        if self.plugin_name != PLATFORM_NAME:
            self.log_prefix = self._build_log_prefix(self.plugin_name, name)
        self.helper = DelineaPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
            ssl_validation=self.ssl_validation,
            proxy=self.proxy,
            storage=self._get_storage(),
        )
        # Each action log entry gets its own result in execute_actions.
        self.provide_action_id = True

    @staticmethod
    def _build_log_prefix(plugin_name: str, name: str) -> str:
        """Build the prefix of the log messages.

        Args:
            plugin_name (str): Name of the plugin.
            name (str): Name of the plugin configuration.

        Returns:
            str: Prefix, for example 'CRE Delinea [My Config]'.
        """
        prefix = f"{MODULE_NAME} {plugin_name}"
        return f"{prefix} [{name}]" if name else prefix

    def _get_plugin_info(self) -> tuple:
        """Get the plugin name and version from the manifest.

        Returns:
            tuple: Plugin name and plugin version.
        """
        try:
            metadata = DelineaPlugin.metadata
            return (
                metadata.get("name", PLATFORM_NAME),
                metadata.get("version", PLUGIN_VERSION),
            )
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while "
                    f"getting the plugin details. Error: {exp}"
                ),
                details=traceback.format_exc(),
            )
        return (PLATFORM_NAME, PLUGIN_VERSION)

    def _get_storage(self) -> Dict:
        """Get the plugin storage.

        Returns:
            Dict: Plugin storage. An empty dict when there is none.
        """
        return self.storage if self.storage is not None else {}

    def _ensure_users_entity(self, entity: str) -> None:
        """Check that the entity is Users.

        Args:
            entity (str): Entity name given by Cloud Exchange.

        Raises:
            DelineaValidationException: When the entity is not Users.
        """
        if str(entity).lower() == USERS_ENTITY.lower():
            return
        self.logger.error(
            message=f"{self.log_prefix}: {INVALID_ENTITY_MESSAGE}",
            details=f"Entity received: '{entity}'.",
            resolution=ENTITY_RESOLUTION,
        )
        raise DelineaValidationException(INVALID_ENTITY_MESSAGE)

    def _raise_unexpected(self, logger_msg: str, exp: Exception) -> None:
        """Log an unexpected error and raise a plugin exception.

        Args:
            logger_msg (str): Short text about what the plugin was doing.
            exp (Exception): The unexpected error.

        Raises:
            DelineaPluginException: Always.
        """
        err_msg = f"Unexpected error occurred while {logger_msg}."
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg} Error: {exp}",
            details=traceback.format_exc(),
        )
        raise DelineaPluginException(err_msg)

    # ------------------------------------------------------------------
    # Entities and records
    # ------------------------------------------------------------------

    def get_entities(self) -> List[Entity]:
        """Get the entities of the plugin.

        Returns:
            List[Entity]: The Users entity.
        """
        string_type = EntityFieldType.STRING
        return [
            Entity(
                name=USERS_ENTITY,
                fields=[
                    EntityField(
                        name="User ID",
                        label="User ID",
                        type=string_type,
                        required=True,
                        description=(
                            "Delinea Platform user ID (Uuid). It is the "
                            "key of the record and the value the group "
                            "actions send to Delinea."
                        ),
                    ),
                    EntityField(
                        name="Email",
                        label="Email",
                        type=string_type,
                        required=True,
                        description=(
                            "Email address of the user."
                        ),
                    ),
                    EntityField(
                        name="Username",
                        label="Username",
                        type=string_type,
                        description=(
                            "Login name of the user on the Delinea "
                            "Platform."
                        ),
                    ),
                    EntityField(
                        name="Display Name",
                        label="Display Name",
                        type=string_type,
                        description="Full name shown for the user.",
                    ),
                    EntityField(
                        name="Reports To",
                        label="Reports To",
                        type=string_type,
                        description="Manager of the user in Delinea.",
                    ),
                    EntityField(
                        name=GROUP_MEMBERSHIP_LABEL,
                        label=GROUP_MEMBERSHIP_LABEL,
                        type=EntityFieldType.LIST,
                        description=(
                            "Names of the Delinea local groups the user "
                            "belongs to. Filled only when 'User Group "
                            "Membership' is selected in "
                            f"'{FETCH_DETAILS_LABEL}'."
                        ),
                    ),
                ],
            )
        ]

    def fetch_records(self, entity: str) -> List[Dict]:
        """Fetch all Users records from Delinea.

        Args:
            entity (str): Entity name.

        Returns:
            List[Dict]: Users records.
        """
        self._ensure_users_entity(entity)
        logger_msg = "fetching users records"
        try:
            self.logger.info(
                f"{self.log_prefix}: Fetching users record(s) from "
                f"{PLATFORM_NAME}."
            )
            rows = self.helper.get_users(self.configuration)
            records, skipped = self.helper.build_user_records(rows)
            message = (
                f"Successfully fetched {len(records)} users record(s) "
                f"from {PLATFORM_NAME}."
            )
            if skipped:
                message += (
                    f" Skipped {skipped} record(s) without a 'User ID'."
                )
            self.logger.info(f"{self.log_prefix}: {message}")
            return records
        except DelineaPluginException:
            raise
        except Exception as exp:
            self._raise_unexpected(logger_msg, exp)

    def _build_membership_records(
        self, users: List[Dict]
    ) -> List[Dict]:
        """Build one record per stored user, with the group membership.

        A group whose members could not be read makes every user's
        membership incomplete, because any user could be in it. Cloud
        Exchange overwrites a list field with whatever is returned, so
        no record is returned at all in that case and the stored values
        are kept.

        Args:
            users (List[Dict]): Stored users from _get_stored_users.
                Each one holds the User ID as stored and, when Cloud
                Exchange sent it, the record '_id'.

        Returns:
            List[Dict]: Records with the User ID, the record '_id' when
                there was one, and the group names. An empty list when
                the membership is incomplete.
        """
        membership, failed = self.helper.build_group_membership(
            self.configuration
        )
        if failed:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Could not read the members of "
                    f"{len(failed)} group(s), so "
                    f"'{GROUP_MEMBERSHIP_LABEL}' was not updated for any "
                    "user."
                ),
                details=json.dumps({"groups": failed}),
                resolution=MEMBERSHIP_RESOLUTION,
            )
            return []
        records = []
        in_a_group = 0
        for user in users:
            groups = membership.get(user[USER_ID_FIELD].lower(), [])
            records.append({**user, GROUP_MEMBERSHIP_LABEL: groups})
            if groups:
                in_a_group += 1
        self.logger.info(
            f"{self.log_prefix}: Fetched group membership for "
            f"{in_a_group} user(s) out of {len(records)} user(s)."
        )
        return records

    @staticmethod
    def _get_stored_users(records: List[Dict]) -> Tuple[List[Dict], int]:
        """Collect the users of the stored records that have a User ID.

        Email is a required field of the Users entity, so Cloud Exchange
        also sends records that have an Email but no User ID. They come
        from another source, Delinea knows nothing about them, and they
        are skipped here.

        The record '_id' is kept with the User ID. Cloud Exchange matches
        a returned record by '_id' when it is there, and otherwise by
        the unique field of the entity, which may be the Email. An Email
        can be empty (service users have none), so matching on it could
        land on the wrong record.

        Args:
            records (List[Dict]): Records stored in Cloud Exchange.

        Returns:
            Tuple[List[Dict], int]: The users, each with the User ID as
                stored and the '_id' when the record had one, and the
                number of records skipped because they have no usable
                User ID. A user listed twice for the same record is
                kept once.
        """
        users: List[Dict] = []
        seen = set()
        skipped = 0
        for record in records:
            user_id = record.get(USER_ID_FIELD)
            if not isinstance(user_id, str) or not user_id.strip():
                skipped += 1
                continue
            user_id = user_id.strip()
            key = (user_id.lower(), repr(record.get("_id")))
            if key in seen:
                continue
            seen.add(key)
            user = {USER_ID_FIELD: user_id}
            if record.get("_id") is not None:
                user["_id"] = record["_id"]
            users.append(user)
        return users, skipped

    def update_records(self, entity: str, records: List[Dict]) -> List[Dict]:
        """Add the group membership to the stored Users records.

        Only the fields that change are returned. Cloud Exchange finds
        each record by its '_id', or by the unique field of the entity
        when there is no '_id', and leaves every field that is not in
        the returned record as it was, so the users API is not called
        here: the User ID already comes from the stored record.

        Email is a required field, so Cloud Exchange sends every record
        that has a User ID or an Email. A record with no User ID is not
        a Delinea user and is skipped.

        Args:
            entity (str): Entity name.
            records (List[Dict]): Records stored in Cloud Exchange. Each
                one has the User ID, the Email or both, and the '_id'.

        Returns:
            List[Dict]: One record per user, with the User ID, the '_id'
                when there was one, and the Group Membership. Never
                None.
        """
        self._ensure_users_entity(entity)
        logger_msg = "updating users records"
        try:
            if not self._fetches_detail(DETAIL_GROUP_MEMBERSHIP):
                self.logger.info(
                    f"{self.log_prefix}: Nothing is selected in "
                    f"'{FETCH_DETAILS_LABEL}', so no users record is "
                    f"updated from {PLATFORM_NAME}."
                )
                return []
            self.logger.info(
                f"{self.log_prefix}: Updating {len(records)} users "
                f"record(s) from {PLATFORM_NAME}."
            )
            users, skipped = self._get_stored_users(records)
            skip_text = (
                f" Skipped {skipped} record(s) without a 'User ID'."
                if skipped
                else ""
            )
            if not users:
                self.logger.info(
                    f"{self.log_prefix}: Successfully updated 0 users "
                    f"record(s) out of {len(records)} from "
                    f"{PLATFORM_NAME}.{skip_text}"
                )
                return []
            updated = self._build_membership_records(users)
            self.logger.info(
                f"{self.log_prefix}: Successfully updated {len(updated)} "
                f"users record(s) out of {len(records)} from "
                f"{PLATFORM_NAME}.{skip_text}"
            )
            return updated
        except DelineaPluginException:
            raise
        except Exception as exp:
            self._raise_unexpected(logger_msg, exp)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def get_actions(self) -> List[ActionWithoutParams]:
        """Get the actions of the plugin.

        Returns:
            List[ActionWithoutParams]: User Group Management and
                No action.
        """
        return [
            ActionWithoutParams(label=label, value=value)
            for value, label in ACTION_LABELS.items()
        ]

    def get_action_params(self, action: Action) -> List[Dict]:
        """Get the fields of an action. The groups are read from Delinea.

        Args:
            action (Action): Action to get the fields for.

        Returns:
            List[Dict]: Action fields. Empty for No action.

        Raises:
            DelineaPluginException: When the groups cannot be loaded.
        """
        if action.value != ACTION_GROUP_MANAGEMENT:
            return []
        try:
            # The dropdown is built in the Cloud Exchange API process,
            # so the call is sent once instead of waiting on retries.
            groups = self.helper.get_local_groups(
                self.configuration, retry=False
            )
        except DelineaPluginException:
            raise
        except Exception as exp:
            self._raise_unexpected("getting local groups", exp)
        choices = self.helper.build_group_choices(groups)
        return self._build_action_fields(choices)

    def _build_action_fields(self, choices: List[Dict]) -> List[Dict]:
        """Build the fields of the User Group Management action.

        Args:
            choices (List[Dict]): Group choices from Delinea.

        Returns:
            List[Dict]: Action fields.
        """
        choices = choices + [
            {
                "key": CREATE_GROUP_LABEL,
                "value": json.dumps({"id": CREATE_GROUP_ID}),
            }
        ]
        operation_choices = [
            {"key": label, "value": value}
            for value, label in OPERATION_LABELS.items()
        ]
        return [
            {
                "label": USER_ID_LABEL,
                "key": PARAM_USER_ID,
                "type": "text",
                "default": "",
                "placeholder": "00000000-0000-0000-0000-000000000000",
                "mandatory": True,
                "description": (
                    "Delinea Platform user ID (Uuid) of the user to add "
                    "to or remove from the group. Map it to the User ID "
                    "field of the Users entity."
                ),
            },
            {
                "label": OPERATION_LABEL,
                "key": PARAM_OPERATION,
                "type": "choice",
                "choices": operation_choices,
                "default": operation_choices[0]["value"],
                "mandatory": True,
                "description": (
                    "Operation to perform on the group. Select it from "
                    "the Static field dropdown only."
                ),
            },
            {
                "label": GROUP_LABEL,
                "key": PARAM_GROUP,
                "type": "choice",
                "choices": choices,
                "default": choices[0]["value"],
                "mandatory": True,
                "description": (
                    "Local group to add the users to or remove them "
                    "from. Create New Group can only be used with the "
                    "Add to Group operation. Select it from the Static "
                    "field dropdown only."
                ),
            },
            {
                "label": NEW_GROUP_NAME_LABEL,
                "key": PARAM_NEW_GROUP_NAME,
                "type": "text",
                "default": "",
                "placeholder": "Cloud Exchange Managed Users",
                "mandatory": False,
                "description": (
                    "Name of the local group to create when Create New "
                    "Group is selected. Static field only."
                ),
            },
        ]

    @staticmethod
    def _operation_text(actions: List[Dict]) -> str:
        """Name the operation(s) chosen in a batch, for the logs.

        Cloud Exchange batches the action log by configuration and
        action, not by operation, so one batch can hold both Add to
        Group and Remove from Group. Every operation in the batch is
        named, so the log never claims the wrong one.

        Args:
            actions (List[Dict]): Entries of the batch.

        Returns:
            str: ' (Add to Group)', ' (Add to Group, Remove from
                Group)', or an empty string when no entry has a valid
                operation.
        """
        labels = []
        for item in actions:
            params = getattr(item.get("params"), "parameters", None)
            value = (params or {}).get(PARAM_OPERATION)
            label = OPERATION_LABELS.get(value)
            if label and label not in labels:
                labels.append(label)
        if not labels:
            return ""
        return f" ({', '.join(sorted(labels))})"

    @staticmethod
    def _split_by_direction(
        actions: List[Dict], revert: bool
    ) -> Tuple[List[Dict], List[Dict]]:
        """Split the entries into the forward part and the revert part.

        Cloud Exchange picks up the scheduled entries and the entries
        marked for revert together, and batches them by configuration
        and action only, so one call can hold both. Each entry carries
        its own 'performRevert', which is what decides its direction.
        The argument is used only for an entry that does not have the
        attribute at all.

        Args:
            actions (List[Dict]): Entries of the batch.
            revert (bool): Direction Cloud Exchange passed for the
                batch.

        Returns:
            Tuple[List[Dict], List[Dict]]: Forward entries and revert
                entries, each in the order they arrived.
        """
        forward: List[Dict] = []
        backward: List[Dict] = []
        for item in actions:
            flag = getattr(item.get("params"), "performRevert", None)
            is_revert = revert if flag is None else bool(flag)
            (backward if is_revert else forward).append(item)
        return forward, backward

    @staticmethod
    def _direction_word(has_forward: bool, has_revert: bool) -> str:
        """Name what was done to a batch.

        Args:
            has_forward (bool): True when the batch ran entries
                forward.
            has_revert (bool): True when the batch reverted entries.

        Returns:
            str: 'performed', 'reverted', or 'performed and reverted'.
        """
        if has_forward and has_revert:
            return "performed and reverted"
        return "reverted" if has_revert else "performed"

    def execute_actions(
        self, actions: List[Dict], revert: bool = False
    ) -> Optional[Any]:
        """Run an action for a batch of action log entries.

        Cloud Exchange reads the 'revert' argument from this signature
        to decide whether the action can be reverted from the action
        log. A batch can hold scheduled entries and entries marked for
        revert at the same time, so each entry is routed by its own
        'performRevert' and the two parts are run separately.

        Args:
            actions (List[Dict]): Entries with the action log 'id' and
                the Action in 'params'.
            revert (bool): Direction for an entry that carries no
                'performRevert' of its own.

        Returns:
            Optional[ActionResult]: None when every entry worked.
                Otherwise the result with the failed action ids.
        """
        if not actions:
            return None
        first_action = actions[0].get("params")
        action_value = first_action.value
        action_label = ACTION_LABELS.get(action_value, first_action.label)
        forward, backward = self._split_by_direction(actions, revert)
        if action_value == ACTION_GENERATE:
            for part, part_revert in ((forward, False), (backward, True)):
                if not part:
                    continue
                done = "reverted" if part_revert else "performed"
                self.logger.info(
                    f"{self.log_prefix}: Successfully {done} action "
                    f"'{action_label}'. No change was made in "
                    f"{PLATFORM_NAME}."
                )
            return None
        if action_value not in SUPPORTED_ACTIONS:
            self.logger.error(
                message=f"{self.log_prefix}: {UNSUPPORTED_ACTION_MESSAGE}",
                details=f"Action received: '{action_value}'.",
                resolution=ACTION_RESOLUTION,
            )
            raise DelineaValidationException(UNSUPPORTED_ACTION_MESSAGE)
        total = len(actions)
        failed_ids: List = []
        summary: Dict[str, int] = {}
        for part, part_revert in ((forward, False), (backward, True)):
            if not part:
                continue
            doing = "Reverting" if part_revert else "Executing"
            self.logger.info(
                f"{self.log_prefix}: {doing} action '{action_label}'"
                f"{self._operation_text(part)} on {len(part)} record(s)."
            )
            running = ("reverting" if part_revert else "running") + (
                f" action '{action_label}'"
            )
            try:
                part_failed, part_summary = self.helper.run_group_action(
                    self.configuration, part, part_revert
                )
            except DelineaPluginException:
                raise
            except Exception as exp:
                self._raise_unexpected(running, exp)
            failed_ids.extend(part_failed)
            for key, count in part_summary.items():
                summary[key] = summary.get(key, 0) + count
        failed_ids = list(dict.fromkeys(failed_ids))
        done = self._direction_word(bool(forward), bool(backward))
        operation_text = self._operation_text(actions)
        if not failed_ids:
            self.logger.info(
                message=(
                    f"{self.log_prefix}: Successfully {done} action "
                    f"'{action_label}'{operation_text} on "
                    f"{total} record(s)."
                ),
                details=json.dumps(summary),
            )
            return None
        message = (
            f"{done.capitalize()} action '{action_label}' with "
            f"{len(failed_ids)} failed record(s) out of {total}."
        )
        self.logger.info(
            message=f"{self.log_prefix}: {message}",
            details=json.dumps(summary),
        )
        from netskope.integrations.crev2.plugin_base import ActionResult

        return ActionResult(
            success=True, message=message, failed_action_ids=failed_ids
        )

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def _fail_validation(
        self, err_msg: str, resolution: str, details: Optional[str] = None
    ) -> ValidationResult:
        """Log a validation failure and build the result.

        Args:
            err_msg (str): Error message. It has no log prefix.
            resolution (str): Steps to fix the error.
            details (Optional[str]): What was received. It never holds
                the value of a secret.

        Returns:
            ValidationResult: Failed result.
        """
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            details=details,
            resolution=resolution,
        )
        return ValidationResult(success=False, message=err_msg)

    def _validate_parameters(
        self,
        field_name: str,
        field_value: Any,
        field_type: type,
        parameter_type: str = CONFIGURATION,
        custom_validation_func: Optional[Callable] = None,
        is_required: bool = True,
        check_dollar: bool = False,
        strip_value: bool = True,
        empty_message: Optional[str] = None,
    ) -> Optional[ValidationResult]:
        """Validate a configuration or an action parameter.

        Args:
            field_name (str): Label of the parameter.
            field_value: Value of the parameter.
            field_type (type): Expected type.
            parameter_type (str): 'configuration' or 'action'.
            custom_validation_func (Optional[Callable]): Check that
                returns True, or an error message when the value is bad.
            is_required (bool): False to allow an empty value.
            check_dollar (bool): True to skip the checks when the value
                has a '$' (a Source field). The action checks it later.
            strip_value (bool): False for secrets.
            empty_message (Optional[str]): Message for an empty value.

        Returns:
            Optional[ValidationResult]: Failed result, or None when the
                value is valid.
        """
        if strip_value and isinstance(field_value, str):
            field_value = field_value.strip()
        if check_dollar and isinstance(field_value, str) and (
            "$" in field_value
        ):
            self.logger.debug(
                f"{self.log_prefix}: '{field_name}' is a Source field. "
                "It is checked when the action runs."
            )
            return None
        if not field_value:
            if not is_required:
                return None
            return self._fail_validation(
                empty_message
                or EMPTY_ERROR_MESSAGE.format(
                    field_name=field_name, parameter_type=parameter_type
                ),
                f"Provide a value for '{field_name}'.",
                f"Parameter: '{field_name}'. Received type: "
                f"{type(field_value).__name__}.",
            )
        invalid_message = INVALID_ERROR_MESSAGE.format(
            field_name=field_name, parameter_type=parameter_type
        )
        resolution = f"Provide a valid value for '{field_name}'."
        details = (
            f"Parameter: '{field_name}'. Received type: "
            f"{type(field_value).__name__}."
        )
        if not isinstance(field_value, field_type):
            return self._fail_validation(invalid_message, resolution, details)
        if custom_validation_func:
            outcome = custom_validation_func(field_value)
            if outcome is not True:
                err_msg = outcome if isinstance(outcome, str) else (
                    invalid_message
                )
                return self._fail_validation(err_msg, resolution, details)
        return None

    def _validate_auth_params(self, configuration: Dict) -> ValidationResult:
        """Check the credentials with the calls the plugin makes.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            ValidationResult: Result of the check.
        """
        try:
            self.helper.validate_connectivity(configuration)
        except DelineaPluginException as exp:
            return ValidationResult(success=False, message=str(exp))
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while "
                    f"validating the configuration. Error: {exp}"
                ),
                details=traceback.format_exc(),
            )
            return ValidationResult(
                success=False, message=UNEXPECTED_VALIDATION_MESSAGE
            )
        self.logger.debug(
            f"{self.log_prefix}: Validation successful for "
            f"{MODULE_NAME} {PLATFORM_NAME} plugin."
        )
        return ValidationResult(
            success=True, message=VALIDATION_SUCCESS_MESSAGE
        )

    def validate(self, configuration: Dict) -> ValidationResult:
        """Validate the plugin configuration.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            ValidationResult: Result of the validation.
        """
        url = configuration.get(CONFIG_URL, "")
        if isinstance(url, str):
            url = url.strip().rstrip("/")
        if result := self._validate_parameters(
            URL_LABEL,
            url,
            str,
            CONFIGURATION,
            custom_validation_func=self.helper.is_valid_url,
        ):
            return result
        if result := self._validate_parameters(
            USERNAME_LABEL,
            configuration.get(CONFIG_USERNAME, ""),
            str,
            CONFIGURATION,
        ):
            return result
        if result := self._validate_parameters(
            PASSWORD_LABEL,
            configuration.get(CONFIG_PASSWORD),
            str,
            CONFIGURATION,
            strip_value=False,
        ):
            return result
        if result := self._validate_fetch_details(configuration):
            return result
        return self._validate_auth_params(configuration)

    def _validate_fetch_details(
        self, configuration: Dict
    ) -> Optional[ValidationResult]:
        """Check the Fetch Additional Details parameter.

        The parameter is optional. An empty value means that no extra
        detail is fetched.

        Args:
            configuration (Dict): Plugin configuration.

        Returns:
            Optional[ValidationResult]: Failed result, or None when the
                value is valid.
        """
        details = configuration.get(CONFIG_FETCH_DETAILS)
        if details in (None, ""):
            return None
        if not isinstance(details, list):
            return self._fail_validation(
                INVALID_ERROR_MESSAGE.format(
                    field_name=FETCH_DETAILS_LABEL,
                    parameter_type=CONFIGURATION,
                ),
                FETCH_DETAILS_RESOLUTION,
                f"Value received: '{details}'.",
            )
        unknown = [
            value for value in details if value not in FETCH_DETAIL_LABELS
        ]
        if unknown:
            return self._fail_validation(
                INVALID_FETCH_DETAILS_MESSAGE,
                FETCH_DETAILS_RESOLUTION,
                f"Values received: {', '.join(map(str, unknown))}.",
            )
        return None

    def _fetches_detail(self, detail: str) -> bool:
        """Say whether a detail is selected in the configuration.

        Args:
            detail (str): Value of the detail, for example
                'user_group_membership'.

        Returns:
            bool: True when the detail is selected.
        """
        details = self.configuration.get(CONFIG_FETCH_DETAILS)
        return isinstance(details, list) and detail in details

    def validate_action(self, action: Action) -> ValidationResult:
        """Validate an action and its parameters.

        Args:
            action (Action): Action to validate.

        Returns:
            ValidationResult: Result of the validation.
        """
        if action.value not in SUPPORTED_ACTIONS:
            return self._fail_validation(
                UNSUPPORTED_ACTION_MESSAGE,
                ACTION_RESOLUTION,
                f"Action received: '{action.value}'.",
            )
        if action.value != ACTION_GENERATE:
            if result := self._validate_group_action(action):
                return result
        self.logger.debug(
            f"{self.log_prefix}: Validation successful for action "
            f"'{ACTION_LABELS[action.value]}'."
        )
        return ValidationResult(
            success=True, message=VALIDATION_SUCCESS_MESSAGE
        )

    def _validate_group_action(
        self, action: Action
    ) -> Optional[ValidationResult]:
        """Validate the parameters of User Group Management.

        Args:
            action (Action): Action to validate.

        Returns:
            Optional[ValidationResult]: Failed result, or None when the
                parameters are valid.
        """
        params = action.parameters
        if not isinstance(params, dict):
            params = {}
        if result := self._validate_parameters(
            USER_ID_LABEL,
            params.get(PARAM_USER_ID, ""),
            str,
            ACTION,
            custom_validation_func=self.helper.check_user_id,
            check_dollar=True,
        ):
            return result
        operation = params.get(PARAM_OPERATION, "")
        if result := self._validate_parameters(
            OPERATION_LABEL,
            operation,
            str,
            ACTION,
            custom_validation_func=self.helper.reject_source_field(
                OPERATION_NOT_STATIC_MESSAGE
            ),
        ):
            return result
        if operation not in OPERATION_LABELS:
            return self._fail_validation(
                INVALID_OPERATION_MESSAGE,
                "Select the operation from the Static field dropdown.",
                f"Operation received: '{operation}'.",
            )
        group = params.get(PARAM_GROUP, "")
        if result := self._validate_parameters(
            GROUP_LABEL,
            group,
            str,
            ACTION,
            custom_validation_func=self.helper.reject_source_field(
                GROUP_NOT_STATIC_MESSAGE
            ),
        ):
            return result
        group_id = self._parse_group_id(group)
        if group_id == CREATE_GROUP_ID and operation != OPERATION_ADD:
            return self._fail_validation(
                CREATE_GROUP_OPERATION_MESSAGE,
                "Select an existing local group, or set the operation "
                "to 'Add to Group'.",
                f"Operation received: '{operation}'.",
            )
        if result := self._validate_group_exists(operation, group_id):
            return result
        if operation == OPERATION_ADD and group_id == CREATE_GROUP_ID:
            return self._validate_parameters(
                NEW_GROUP_NAME_LABEL,
                params.get(PARAM_NEW_GROUP_NAME, ""),
                str,
                ACTION,
                custom_validation_func=self.helper.reject_source_field(
                    NEW_GROUP_NAME_NOT_STATIC_MESSAGE
                ),
                empty_message=NEW_GROUP_NAME_REQUIRED_MESSAGE,
            )
        return None

    @staticmethod
    def _parse_group_id(group: str) -> Optional[str]:
        """Read the group id from the stored Group value.

        Args:
            group (str): JSON string of the Group parameter.

        Returns:
            Optional[str]: Group id, or None when the value is not valid.
        """
        try:
            info = json.loads(group)
        except (TypeError, ValueError):
            return None
        group_id = info.get("id") if isinstance(info, dict) else None
        if isinstance(group_id, str) and group_id.strip():
            return group_id
        return None

    def _validate_group_exists(
        self, operation: str, group_id: Optional[str]
    ) -> Optional[ValidationResult]:
        """Check that the selected group is still in Delinea.

        Create New Group is not checked for the Add to Group operation.

        Args:
            operation (str): 'add' or 'remove'.
            group_id (Optional[str]): Group id from the Group value.

        Returns:
            Optional[ValidationResult]: Failed result, or None when the
                group is valid.
        """
        resolution = "Select an existing local group from the dropdown."
        if group_id is None:
            return self._fail_validation(
                GROUP_NOT_FOUND_MESSAGE,
                resolution,
                "The Group value has no valid group id.",
            )
        if operation == OPERATION_ADD and group_id == CREATE_GROUP_ID:
            return None
        try:
            found = self.helper.group_exists(self.configuration, group_id)
        except DelineaPluginException as exp:
            return ValidationResult(success=False, message=str(exp))
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred while "
                    f"validating the group. Error: {exp}"
                ),
                details=traceback.format_exc(),
            )
            return ValidationResult(
                success=False, message=UNEXPECTED_VALIDATION_MESSAGE
            )
        if not found:
            return self._fail_validation(
                GROUP_NOT_FOUND_MESSAGE,
                resolution,
                f"Group id received: '{group_id}'.",
            )
        return None
