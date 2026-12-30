"""CRE Saviynt plugin.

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

import copy
import functools
import json
import traceback
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from netskope.integrations.crev2.models import Action, ActionWithoutParams
from netskope.integrations.crev2.plugin_base import (
    ActionResult,
    Entity,
    EntityField,
    EntityFieldType,
    PluginBase,
    ValidationResult,
)

from .utils import constants as CONST
from .utils.exceptions import (
    SaviyntAuthenticationException,
    SaviyntPluginException,
)
from .utils.helper import SaviyntPluginHelper


def ui_call(method: Callable) -> Callable:
    """Send the Saviynt requests of a UI-driven method once, no retry.

    Cloud Exchange calls these methods while the user waits in the UI, so
    a request is never retried or delayed there. Pull and action
    execution keep their retries.

    Args:
        method (Callable): Plugin method.

    Returns:
        Callable: Method that runs in the helper's single_attempt() mode.
    """
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        """Run the UI call with single-attempt requests."""
        with self.saviynt_helper.single_attempt():
            return method(self, *args, **kwargs)
    return wrapper


class SaviyntPlugin(PluginBase):
    """Saviynt CRE plugin implementation."""

    def __init__(self, name, *args, **kwargs):
        """Initialize the plugin.

        Args:
            name (str): Plugin configuration name.
        """
        super().__init__(name, *args, **kwargs)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = self._build_log_prefix(self.plugin_name)
        # execute_actions() receives the id of every action, so a failed
        # user is reported for its own action only.
        self.provide_action_id = True
        self.saviynt_helper = SaviyntPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
            # Read on every request: Cloud Exchange reuses this instance
            # for actions, so a proxy change applies to the next call.
            ssl_validation_getter=lambda: self.ssl_validation,
            proxy_getter=lambda: self.proxy,
        )
        # Token cache used when Cloud Exchange passes no storage.
        self._fallback_storage = {}
        # Batch state of one execute_actions() call.
        self._saviynt_unreachable = False
        # Per-user errors of the target being processed (E-ACT-05/06/11).
        self._user_errors = {}
        self._target_text = ""

    def _build_log_prefix(self, plugin_name: str) -> str:
        """Build the prefix of the log messages.

        Args:
            plugin_name (str): Plugin name.

        Returns:
            str: 'CRE <plugin name> [<configuration name>]', without the
                configuration name when there is none.
        """
        log_prefix = CONST.LOG_PREFIX_FORMAT.format(
            module=CONST.MODULE_NAME, plugin=plugin_name
        )
        if self.name:
            log_prefix = CONST.LOG_PREFIX_NAME_FORMAT.format(
                prefix=log_prefix, name=self.name
            )
        return log_prefix

    def _get_plugin_info(self) -> Tuple[str, str]:
        """Get the plugin name and version from the manifest.

        Returns:
            Tuple[str, str]: Plugin name and version.
        """
        try:
            metadata = SaviyntPlugin.metadata
            return (
                metadata.get(CONST.METADATA_NAME_KEY, CONST.PLUGIN_NAME),
                metadata.get(CONST.METADATA_VERSION_KEY, CONST.PLUGIN_VERSION),
            )
        except Exception as error:
            log_prefix = self._build_log_prefix(CONST.PLUGIN_NAME)
            message = CONST.ERR_GEN_UNEXPECTED.format(
                logger_msg=CONST.LOGGER_MSG_PLUGIN_INFO, error=error
            )
            self.logger.error(
                message=f"{log_prefix}: {message}",
                details=traceback.format_exc(),
            )
        return CONST.PLUGIN_NAME, CONST.PLUGIN_VERSION

    def _get_storage(self) -> Dict:
        """Get the storage holding the token cache.

        Returns:
            Dict: Plugin storage, or an instance dict when there is none.
        """
        if self.storage is None:
            return self._fallback_storage
        return self.storage

    def _get_configuration(self) -> Dict:
        """Get the configuration of the plugin.

        Returns:
            Dict: Configuration parameters; {} when there are none.
        """
        return self.configuration or {}

    @ui_call
    def get_dynamic_fields(self) -> List[Dict]:
        """Get the fields shown after Custom Properties.

        Custom Properties is the only trigger in manifest.json. Cloud
        Exchange renders the returned fields after the manifest fields,
        in order, so Pull Entitlement Risk Fields is returned here too, to
        be shown below Custom Property Name.

        Returns:
            List[Dict]: [Custom Property Name,] Pull Entitlement Risk
                Fields; Custom Property Name only when 'Additional Custom
                Property' is selected.
        """
        fields = []
        if self.saviynt_helper.has_additional_custom_property(
            self.configuration or {}
        ):
            fields.append(copy.deepcopy(CONST.CUSTOM_PROPERTY_NAMES_FIELD))
        fields.append(copy.deepcopy(CONST.PULL_ENTITLEMENT_RISK_FIELD))
        return fields

    # ------------------------------------------------------------------
    # Entities and records
    # ------------------------------------------------------------------
    def get_entities(self) -> List[Entity]:
        """Get the Users entity.

        No API call is made: the attribute fields come from Additional
        User Attributes, and the entitlement risk fields are listed only
        when Pull Entitlement Risk Fields is 'Yes'.

        Returns:
            List[Entity]: The Users entity with the standard fields, the
                derived entitlement risk fields (Pull Entitlement Risk
                Fields 'Yes') and one 'Attribute - <name>' field per
                Additional User Attribute.
        """
        configuration = self._get_configuration()
        fields = [
            EntityField(
                name=field_name,
                label=field_name,
                type=EntityFieldType(spec[CONST.MAPPING_TYPE]),
                required=field_name in CONST.REQUIRED_ENTITY_FIELDS,
                description=spec[CONST.MAPPING_DESCRIPTION],
            )
            for field_name, spec in CONST.USERS_FIELD_MAPPING.items()
        ]
        if self.saviynt_helper.is_entitlement_risk_enabled(configuration):
            fields.extend(
                EntityField(
                    name=field_name,
                    label=field_name,
                    type=EntityFieldType(spec[CONST.MAPPING_TYPE]),
                    description=spec[CONST.MAPPING_DESCRIPTION],
                )
                for field_name, spec in CONST.DERIVED_FIELDS.items()
            )
        for name in self.saviynt_helper.get_additional_attributes(
            configuration
        ):
            fields.append(
                EntityField(
                    name=self.saviynt_helper.get_attribute_field_name(name),
                    label=self.saviynt_helper.get_attribute_field_name(name),
                    type=EntityFieldType.STRING,
                    description=CONST.ATTRIBUTE_FIELD_DESCRIPTION.format(
                        name=self.saviynt_helper.get_attribute_field_name(
                            name
                        )[len(CONST.ATTRIBUTE_FIELD_PREFIX):]
                    ),
                )
            )
        return [
            Entity(
                name=CONST.ENTITY_USERS,
                label=CONST.ENTITY_USERS_LABEL,
                fields=fields,
            )
        ]

    def _check_entity(self, entity: str):
        """Check that the entity is Users.

        Args:
            entity (str): Entity name.

        Raises:
            SaviyntPluginException: Unsupported entity (E-PUL-05).
        """
        if entity == CONST.ENTITY_USERS:
            return
        message = CONST.ERR_PUL_05.format(
            entity=self.saviynt_helper.format_value(entity)
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            resolution=CONST.RES_PUL_05,
        )
        raise SaviyntPluginException(message, resolution=CONST.RES_PUL_05)

    def fetch_records(self, entity: str) -> List[Dict]:
        """Pull every user that is not expired, with its entitlement risk.

        If any page fails after its retries, the whole pull fails and no
        record is returned, so that a partial user list is never stored.

        Args:
            entity (str): Entity name.

        Returns:
            List[Dict]: One record per user.
        """
        self._check_entity(entity)
        configuration = self._get_configuration()
        attributes = self.saviynt_helper.get_additional_attributes(
            configuration
        )
        try:
            records = self._pull_users(configuration, attributes)
        except SaviyntPluginException as error:
            self.logger.error(
                message=f"{self.log_prefix}: {CONST.ERR_PUL_01}",
                details=error.details or str(error),
                resolution=error.resolution or CONST.RES_PUL_01,
            )
            raise
        except Exception as error:
            self._raise_unexpected_error(error, CONST.LOGGER_MSG_PULL)
        message = CONST.MSG_PULL_COMPLETE.format(count=len(records))
        self.logger.info(message=f"{self.log_prefix}: {message}")
        return records

    def _pull_users(
        self, configuration: Dict, attributes: List[str]
    ) -> List[Dict]:
        """Pull the users and, when enabled, their entitlement risk.

        The risky entitlements and their assignments are read only when
        Pull Entitlement Risk Fields is 'Yes'.

        Args:
            configuration (Dict): Configuration parameters.
            attributes (List[str]): Additional User Attributes.

        Returns:
            List[Dict]: Records; with the derived entitlement risk fields
                when Pull Entitlement Risk Fields is 'Yes'.
        """
        helper = self.saviynt_helper
        storage = self._get_storage()
        records = {}
        for page, users in helper.iter_user_pages(configuration, storage):
            pulled = 0
            skipped = 0
            for user in users:
                record = helper.build_user_record(user, attributes)
                if record is None:
                    skipped += 1
                    continue
                records[record[CONST.FIELD_USER_NAME]] = record
                pulled += 1
            if skipped:
                message = CONST.ERR_PUL_04.format(count=skipped, page=page)
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    resolution=CONST.RES_PUL_04,
                )
            info_msg = CONST.MSG_USERS_PAGE.format(
                count=pulled, page=page, total=len(records)
            )
            self.logger.info(message=f"{self.log_prefix}: {info_msg}")

        if helper.is_entitlement_risk_enabled(configuration):
            self._add_entitlement_risk(configuration, records)
        return list(records.values())

    def _add_entitlement_risk(
        self, configuration: Dict, records: Dict[str, Dict]
    ):
        """Add the derived entitlement risk fields to the user records.

        Reads the risky entitlements, then the risky entitlement
        assignments, and joins them in memory.

        Args:
            configuration (Dict): Configuration parameters.
            records (Dict[str, Dict]): User records by username; updated
                here.
        """
        helper = self.saviynt_helper
        storage = self._get_storage()
        entitlements = []
        for page, items in helper.iter_risky_entitlement_pages(
            configuration, storage
        ):
            entitlements.extend(items)
            info_msg = CONST.MSG_ENTITLEMENTS_PAGE.format(
                count=len(items), page=page, total=len(entitlements)
            )
            self.logger.info(message=f"{self.log_prefix}: {info_msg}")
        risk_map = helper.build_risk_map(entitlements)

        aggregates = {}
        if risk_map:
            pulled = 0
            for page, rows in helper.iter_assignment_pages(
                configuration,
                storage,
                CONST.ENT_QUERY_RISKY,
                CONST.LOGGER_MSG_ASSIGNMENTS_PAGE,
            ):
                helper.add_assignment_rows(aggregates, rows, risk_map)
                pulled += len(rows)
                info_msg = CONST.MSG_ASSIGNMENTS_PAGE.format(
                    count=len(rows), page=page, total=pulled
                )
                self.logger.info(message=f"{self.log_prefix}: {info_msg}")

        # Rows of users that were not pulled (expired users) are ignored.
        trimmed = 0
        for username, record in records.items():
            entries = aggregates.get(username)
            record.update(helper.get_derived_fields(entries))
            if entries and len(entries) > CONST.MAX_RISKY_ENTITLEMENTS:
                trimmed += 1
        if trimmed:
            message = CONST.MSG_RISKY_ENTITLEMENTS_TRIMMED.format(
                count=trimmed, limit=CONST.MAX_RISKY_ENTITLEMENTS
            )
            self.logger.info(message=f"{self.log_prefix}: {message}")

    def update_records(
        self, entity: str, records: List[Dict]
    ) -> List[Dict]:
        """Return no updates; fetch_records already pulls every field.

        Cloud Exchange calls this method right after fetch_records in
        the same cycle. fetch_records pulls every user with every field,
        and no score is computed, so reading the users again would only
        double the Saviynt API calls.

        Args:
            entity (str): Entity name.
            records (List[Dict]): Stored records.

        Returns:
            List[Dict]: Always [].
        """
        self._check_entity(entity)
        return []

    def _raise_unexpected_error(self, error: Exception, logger_msg: str):
        """Log an unexpected error and raise it as a plugin exception.

        Args:
            error (Exception): Unexpected error.
            logger_msg (str): Operation, used in the message.

        Raises:
            SaviyntPluginException: Always.
        """
        message = CONST.ERR_GEN_UNEXPECTED.format(
            logger_msg=logger_msg, error=error
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            details=traceback.format_exc(),
        )
        raise SaviyntPluginException(message)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def get_actions(self) -> List[ActionWithoutParams]:
        """Get the supported actions.

        Returns:
            List[ActionWithoutParams]: The Saviynt actions and 'No Action'.
        """
        return [
            ActionWithoutParams(label=CONST.ACTION_LABELS[value], value=value)
            for value in CONST.SUPPORTED_ACTIONS
        ]

    def _load_choices(
        self,
        loader: Callable[[Dict, Optional[Dict]], List[Any]],
        objects: str,
    ) -> Optional[List[Any]]:
        """Read the choices of a parameter without raising.

        Args:
            loader (Callable[[Dict, Optional[Dict]], List[Any]]): Helper
                method that reads the list.
            objects (str): Objects read, for example 'user groups'.

        Returns:
            Optional[List[Any]]: Choices, or None when they cannot be
                read (E-ACT-13 is logged).
        """
        configuration = self._get_configuration()
        if not self.saviynt_helper.has_credentials(configuration):
            info_msg = CONST.MSG_CREDENTIALS_MISSING.format(objects=objects)
            self.logger.info(message=f"{self.log_prefix}: {info_msg}")
            return None
        try:
            with self.saviynt_helper.quiet_errors():
                return loader(configuration, self._get_storage())
        except SaviyntPluginException as error:
            self._log_lookup_failed(objects, error)
        except Exception as error:
            message = CONST.ERR_GEN_UNEXPECTED.format(
                logger_msg=CONST.LOGGER_MSG_LOAD_CHOICES.format(
                    objects=objects
                ),
                error=error,
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=traceback.format_exc(),
            )
        return None

    @ui_call
    def get_action_params(self, action: Action) -> List[Dict]:
        """Get the parameters of an action.

        Args:
            action (Action): Action.

        Returns:
            List[Dict]: Parameter definitions; [] for 'No Action'.
        """
        helper = self.saviynt_helper
        value = action.value
        if value in CONST.USER_GROUP_ACTIONS:
            return helper.build_user_group_action_params(
                value,
                self._load_choices(
                    helper.list_user_groups, CONST.OBJECTS_USER_GROUPS
                ),
            )
        if value == CONST.ACTION_CUSTOM_PROPERTY:
            return helper.build_custom_property_action_params()
        return []

    def _get_action_label(self, action: Any) -> str:
        """Get the label of an action.

        Args:
            action (Any): Action.

        Returns:
            str: Label of the action value, else the action's own label.
        """
        value = getattr(action, CONST.ACTION_VALUE_ATTRIBUTE, None)
        return CONST.ACTION_LABELS.get(value) or str(
            getattr(action, CONST.ACTION_LABEL_ATTRIBUTE, None) or value
        )

    @ui_call
    def validate_action(self, action: Action) -> ValidationResult:
        """Validate an action and its static parameters.

        Parameters from a Source Field are checked when the action is
        executed. The selected user group is read from Saviynt
        once, without retry.

        Args:
            action (Action): Action to validate.

        Returns:
            ValidationResult: Validation result.
        """
        if action.value not in CONST.SUPPORTED_ACTIONS:
            return self._validation_failure(
                CONST.ERR_ACT_01.format(
                    action=self.saviynt_helper.format_value(action.value)
                ),
                CONST.RES_ACT_01,
            )
        label = self._get_action_label(action)
        validators = {
            CONST.ACTION_ADD_TO_USER_GROUP: self._validate_user_group_action,
            CONST.ACTION_REMOVE_FROM_USER_GROUP: (
                self._validate_user_group_action
            ),
            CONST.ACTION_CUSTOM_PROPERTY: (
                self._validate_custom_property_action
            ),
        }
        validator = validators.get(action.value)
        if validator is not None:
            try:
                result = validator(action, label)
            except Exception as error:
                message = CONST.ERR_GEN_UNEXPECTED.format(
                    logger_msg=CONST.LOGGER_MSG_VALIDATE_ACTION.format(
                        label=label
                    ),
                    error=error,
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=traceback.format_exc(),
                )
                return ValidationResult(success=False, message=message)
            if result:
                return result
        message = CONST.ACTION_VALIDATION_SUCCESS_MESSAGE.format(label=label)
        self.logger.debug(message=f"{self.log_prefix}: {message}")
        return ValidationResult(success=True, message=message)

    def _validate_user_name_param(
        self, params: Dict
    ) -> Optional[ValidationResult]:
        """Check the User Name (a Source Field or a static username).

        Args:
            params (Dict): Action parameters.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        return self.saviynt_helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_USER_NAME],
            params.get(CONST.PARAM_USER_NAME),
            CONST.CONTEXT_ACTION,
            source_field=CONST.SOURCE_FIELD_ALLOWED,
        )

    def _check_object_exists(
        self,
        find: Callable[[Dict, Optional[Dict], str], Optional[Dict]],
        name: str,
        object_name: str,
        objects: str,
        label: str,
    ) -> Optional[ValidationResult]:
        """Check that a user group exists in Saviynt.

        Args:
            find (Callable[[Dict, Optional[Dict], str], Optional[Dict]]):
                Helper method that looks up the object by name.
            name (str): Name of the object.
            object_name (str): OBJECT_USER_GROUP.
            objects (str): Objects named in E-ACT-13.
            label (str): Action label.

        Returns:
            Optional[ValidationResult]: Failure (E-ACT-03, or E-ACT-13
                when the lookup fails), or None when it exists.
        """
        try:
            with self.saviynt_helper.quiet_errors():
                found = find(
                    self._get_configuration(), self._get_storage(), name
                )
        except SaviyntPluginException as error:
            message = self._log_lookup_failed(objects, error)
            return ValidationResult(success=False, message=message)
        if found is None:
            return self._validation_failure(
                self._not_found_message(object_name, name, label, False),
                CONST.RES_ACT_03.format(object=object_name.lower()),
            )
        return None

    def _log_lookup_failed(
        self, objects: str, error: SaviyntPluginException
    ) -> str:
        """Log E-ACT-13 for a failed lookup.

        The lookups run with quiet_errors, so the failure is logged once,
        here, with the error and its details. A failure already logged
        (login or token renewal) is not repeated in the details.

        Args:
            objects (str): Objects read, for example "user groups".
            error (SaviyntPluginException): Error of the lookup.

        Returns:
            str: E-ACT-13 message.
        """
        message = CONST.ERR_ACT_13.format(objects=objects)
        if error.is_logged:
            details = str(error)
        else:
            details = CONST.DETAILS_ERROR_FORMAT.format(
                error=str(error), details=error.details or ""
            ).strip()
        self.logger.error(
            message=f"{self.log_prefix}: {message}", details=details
        )
        return message

    def _not_found_message(
        self, object_name: str, name: Any, label: str, is_revert: bool
    ) -> str:
        """Build the E-ACT-03 message.

        Args:
            object_name (str): OBJECT_USER_GROUP.
            name (Any): Name of the object.
            label (str): Action label.
            is_revert (bool): The action is reverted.

        Returns:
            str: Message.
        """
        return CONST.ERR_ACT_03.format(
            action_context=self._action_context(label, is_revert),
            object=object_name,
            name=self.saviynt_helper.format_value(name),
        )

    def _validate_user_group_action(
        self, action: Action, label: str
    ) -> Optional[ValidationResult]:
        """Validate Add to User Group or Remove from User Group.

        Args:
            action (Action): Action to validate.
            label (str): Action label.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        helper = self.saviynt_helper
        params = action.parameters or {}
        is_add = action.value == CONST.ACTION_ADD_TO_USER_GROUP
        if result := self._validate_user_name_param(params):
            return result
        group = params.get(CONST.PARAM_USER_GROUP)
        if result := helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_USER_GROUP],
            group,
            CONST.CONTEXT_ACTION,
            check=lambda value: self._is_selectable_group(value, is_add),
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        ):
            return result
        group = group.strip()
        if is_add and group == CONST.CREATE_NEW_USER_GROUP_VALUE:
            if result := helper.validate_parameter(
                CONST.PARAM_LABELS[CONST.PARAM_NEW_USER_GROUP_NAME],
                helper.blank_to_none(
                    params.get(CONST.PARAM_NEW_USER_GROUP_NAME)
                ),
                CONST.CONTEXT_ACTION,
                check=helper.is_valid_user_group_name,
                source_field=CONST.SOURCE_FIELD_FORBIDDEN,
                strip=False,
            ):
                return result
            return self._validate_group_description(params)
        return self._check_object_exists(
            helper.find_user_group,
            group,
            CONST.OBJECT_USER_GROUP,
            CONST.OBJECTS_USER_GROUPS,
            label,
        )

    def _validate_group_description(
        self, params: Dict
    ) -> Optional[ValidationResult]:
        """Check the optional New User Group Description.

        Args:
            params (Dict): Action parameters.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        helper = self.saviynt_helper
        return helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_NEW_USER_GROUP_DESCRIPTION],
            params.get(CONST.PARAM_NEW_USER_GROUP_DESCRIPTION),
            CONST.CONTEXT_ACTION,
            is_required=False,
            check=helper.is_valid_user_group_description,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        )

    def _group_description(self, actions: List[Dict]) -> str:
        """Get the description of a user group to create.

        Args:
            actions (List[Dict]): Actions of the group; the first one
                gives the description.

        Returns:
            str: Trimmed New User Group Description, or
                USER_GROUP_DESCRIPTION when it is empty.
        """
        params = self.saviynt_helper.get_action_parameters(actions[0])
        description = params.get(CONST.PARAM_NEW_USER_GROUP_DESCRIPTION)
        if isinstance(description, str) and description.strip():
            return description.strip()
        return CONST.USER_GROUP_DESCRIPTION

    def _is_selectable_group(self, value: str, is_add: bool) -> bool:
        """Check that a User Group value is not a placeholder.

        Args:
            value (str): Trimmed User Group value.
            is_add (bool): The action is Add to User Group.

        Returns:
            bool: False for 'no_user_groups', and for
                'create_new_user_group' outside Add to User Group.
        """
        if value == CONST.NO_USER_GROUPS_VALUE:
            return False
        return is_add or value != CONST.CREATE_NEW_USER_GROUP_VALUE

    def _validate_custom_property_action(
        self, action: Action, label: str
    ) -> Optional[ValidationResult]:
        """Validate Add/Remove Custom Property Value.

        Args:
            action (Action): Action to validate.
            label (str): Action label.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        helper = self.saviynt_helper
        params = action.parameters or {}
        operation = params.get(CONST.PARAM_CUSTOM_PROPERTY_ACTION)
        if result := self._check_custom_property_operation(operation):
            return result
        if result := self._validate_user_name_param(params):
            return result
        if result := self._check_custom_property_param(
            params.get(CONST.PARAM_CUSTOM_PROPERTY)
        ):
            return result
        if result := self._check_new_field_name_param(params):
            return result
        if operation.strip() != CONST.CUSTOM_PROPERTY_OP_ADD:
            # Remove clears the custom property; Value is ignored.
            return None
        # A static Value is a text that is not blank and has at most 255
        # characters; a Source Field value is checked when the action
        # runs (E-ACT-11).
        return helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_VALUE],
            params.get(CONST.PARAM_VALUE),
            CONST.CONTEXT_ACTION,
            check=helper.is_valid_custom_property_value,
            source_field=CONST.SOURCE_FIELD_ALLOWED,
            strip=False,
        )

    def _check_custom_property_operation(
        self, operation: Any
    ) -> Optional[ValidationResult]:
        """Check the static Custom Property Action value.

        Args:
            operation (Any): Custom Property Action parameter.

        Returns:
            Optional[ValidationResult]: Failure (E-ACT-02), or None.
        """
        return self.saviynt_helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_CUSTOM_PROPERTY_ACTION],
            operation,
            CONST.CONTEXT_ACTION,
            allowed_values=CONST.CUSTOM_PROPERTY_OPERATIONS,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        )

    def _check_custom_property_param(
        self, custom_property: Any
    ) -> Optional[ValidationResult]:
        """Check the static Custom Property value.

        Args:
            custom_property (Any): Custom Property parameter.

        Returns:
            Optional[ValidationResult]: Failure (E-ACT-02), or None.
        """
        return self.saviynt_helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_CUSTOM_PROPERTY],
            custom_property,
            CONST.CONTEXT_ACTION,
            allowed_values=CONST.CUSTOM_PROPERTIES
            + (CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE,),
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        )

    def _check_new_field_name_param(
        self, params: Dict
    ) -> Optional[ValidationResult]:
        """Check Additional Custom Property Name when 'Additional Custom Property' is selected.

        Args:
            params (Dict): Action parameters.

        Returns:
            Optional[ValidationResult]: Failure (E-ACT-02), or None.
        """
        if (
            params.get(CONST.PARAM_CUSTOM_PROPERTY)
            != CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE
        ):
            return None
        return self.saviynt_helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_NEW_FIELD_NAME],
            params.get(CONST.PARAM_NEW_FIELD_NAME),
            CONST.CONTEXT_ACTION,
            check=lambda value: (
                self.saviynt_helper.normalize_custom_property_name(value)
                is not None
            ),
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        )

    # ------------------------------------------------------------------
    # Action execution
    # ------------------------------------------------------------------
    def execute_actions(
        self, actions: List[Dict], revert: bool = False
    ) -> ActionResult:
        """Execute or revert a batch of actions.

        Cloud Exchange sets revert from the first entry only, so each
        entry is routed by its own performRevert. The entries are grouped
        by revert flag and action value, and the results are merged.

        Args:
            actions (List[Dict]): Actions as {'id', 'params'} entries.
            revert (bool): Revert the actions: the user group actions are
                reverted with the opposite operation. The other actions
                cannot be reverted.

        Returns:
            ActionResult: success is always True; the failed action ids
                are listed in failed_action_ids.
        """
        helper = self.saviynt_helper
        actions = [action for action in actions or [] if action]
        if not actions:
            return self._build_action_result(CONST.MSG_NO_ACTIONS, [])
        groups = {}
        for action_dict in actions:
            is_revert = helper.is_revert_action(action_dict, revert)
            value = getattr(
                helper.get_action(action_dict),
                CONST.ACTION_VALUE_ATTRIBUTE,
                None,
            )
            groups.setdefault((is_revert, value), []).append(action_dict)
        revert_count = sum(
            len(part) for (is_revert, _), part in groups.items() if is_revert
        )
        if 0 < revert_count < len(actions):
            debug_msg = CONST.DEBUG_MIXED_REVERT.format(
                forward=len(actions) - revert_count, revert=revert_count
            )
            self.logger.debug(message=f"{self.log_prefix}: {debug_msg}")
        self._reset_batch_state()
        try:
            results = [
                self._execute_group_safely(part, value, is_revert)
                for (is_revert, value), part in groups.items()
            ]
        finally:
            self._reset_batch_state()
        return self._merge_action_results(results)

    def _reset_batch_state(self):
        """Forget the state of an execute_actions() call.

        Clears the flag set when Saviynt cannot be reached and the
        per-user errors of the target being processed.
        """
        self._saviynt_unreachable = False
        self._user_errors = {}
        self._target_text = ""

    def _merge_action_results(
        self, results: List[ActionResult]
    ) -> ActionResult:
        """Merge the results of the groups of a batch.

        Args:
            results (List[ActionResult]): Result of each group.

        Returns:
            ActionResult: One result with every failed action id.
        """
        if len(results) == 1:
            return results[0]
        failed_ids = [
            action_id
            for result in results
            for action_id in (result.failed_action_ids or [])
        ]
        message = CONST.MSG_MESSAGE_SEPARATOR.join(
            result.message for result in results if result.message
        )
        return self._build_action_result(message, failed_ids)

    def _build_action_result(
        self, message: str, failed_ids: List[Any]
    ) -> ActionResult:
        """Build the result of a batch.

        success stays True: Cloud Exchange fails every action of the
        batch when success is False, and only the listed ids failed.

        Args:
            message (str): Summary of the batch.
            failed_ids (List[Any]): Ids of the failed actions.

        Returns:
            ActionResult: Result with the distinct failed action ids.
        """
        failed_ids = list(
            dict.fromkeys(
                action_id for action_id in failed_ids if action_id is not None
            )
        )
        return ActionResult(
            success=True, message=message, failed_action_ids=failed_ids
        )

    def _action_context(self, label: str, is_revert: bool) -> str:
        """Describe what is done with an action, for the log messages.

        Args:
            label (str): Action label.
            is_revert (bool): The action is reverted.

        Returns:
            str: "executing the action '<label>'", or "reverting the
                action '<label>'" for a revert.
        """
        return CONST.ACTION_CONTEXT[is_revert].format(label=label)

    def _execute_group_safely(
        self, actions: List[Dict], action_value: Any, is_revert: bool
    ) -> ActionResult:
        """Execute a group of actions, failing it on an unexpected error.

        Args:
            actions (List[Dict]): Actions with the same value and revert
                flag.
            action_value (Any): Action value.
            is_revert (bool): Revert the actions.

        Returns:
            ActionResult: Result of the group.
        """
        label = self._get_action_label(
            self.saviynt_helper.get_action(actions[0])
        )
        try:
            return self._execute_group(actions, action_value, label, is_revert)
        except Exception as error:
            message = CONST.ERR_GEN_UNEXPECTED.format(
                logger_msg=self._action_context(label, is_revert),
                error=error,
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=traceback.format_exc(),
            )
            return self._build_action_result(
                message, self.saviynt_helper.get_action_ids(actions)
            )

    def _execute_group(
        self,
        actions: List[Dict],
        action_value: Any,
        label: str,
        is_revert: bool,
    ) -> ActionResult:
        """Execute a group of actions with the same value and revert flag.

        Args:
            actions (List[Dict]): Actions of the group.
            action_value (Any): Action value.
            label (str): Action label.
            is_revert (bool): Revert the actions.

        Returns:
            ActionResult: Result of the group.
        """
        action_ids = self.saviynt_helper.get_action_ids(actions)
        if action_value == CONST.ACTION_NO_ACTION and not is_revert:
            message = CONST.DEBUG_NO_ACTION.format(count=len(actions))
            self.logger.debug(message=f"{self.log_prefix}: {message}")
            return self._build_action_result(message, [])
        if action_value not in CONST.SUPPORTED_ACTIONS:
            message = CONST.ERR_ACT_01.format(
                action=self.saviynt_helper.format_value(action_value)
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                resolution=CONST.RES_ACT_01,
            )
            return self._build_action_result(message, action_ids)
        if is_revert and action_value not in CONST.REVERTIBLE_ACTIONS:
            message = CONST.ERR_ACT_09.format(label=label, count=len(actions))
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                resolution=CONST.RES_ACT_09,
            )
            return self._build_action_result(message, action_ids)
        if action_value in CONST.USER_GROUP_ACTIONS:
            return self._execute_user_group_actions(
                actions, action_value, label, is_revert
            )
        return self._execute_custom_property_actions(actions, label)

    def _run_targets(
        self,
        targets: Dict[Any, List[Dict]],
        process: Callable[[Any, List[Dict], List[Any], Set[Any]], str],
        target_text: Callable[[Any], str],
        label: str,
        is_revert: bool,
    ) -> ActionResult:
        """Process each target (user group, custom property) of a batch.

        A target that fails does not stop the others. Once Saviynt
        cannot be reached, the remaining targets are not sent.

        Args:
            targets (Dict[Any, List[Dict]]): Actions per target.
            process (Callable[[Any, List[Dict], List[Any], Set[Any]],
                str]): Processes the actions of one target and returns
                its summary.
            target_text (Callable[[Any], str]): Describes a target, for
                the unexpected error message.
            label (str): Action label.
            is_revert (bool): The actions are reverted.

        Returns:
            ActionResult: Result of the actions.
        """
        helper = self.saviynt_helper
        failed_ids = []
        succeeded_ids = set()
        messages = []
        not_sent = []
        for target, group in targets.items():
            if self._saviynt_unreachable:
                not_sent.extend(group)
                continue
            self._user_errors = {}
            self._target_text = target_text(target)
            try:
                messages.append(
                    process(target, group, failed_ids, succeeded_ids)
                )
            except Exception as error:
                self._flush_user_errors()
                message = CONST.ERR_GEN_UNEXPECTED.format(
                    logger_msg=target_text(target), error=error
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=traceback.format_exc(),
                )
                failed_ids.extend(
                    action_id
                    for action_id in helper.get_action_ids(group)
                    if action_id not in succeeded_ids
                )
                messages.append(message)
            # Targets that stop before their summary.
            self._flush_user_errors()
        if not_sent:
            failed_ids.extend(helper.get_action_ids(not_sent))
            messages.append(
                self._log_not_sent(label, is_revert, len(not_sent))
            )
        return self._build_action_result(
            CONST.MSG_MESSAGE_SEPARATOR.join(messages), failed_ids
        )

    def _log_not_sent(self, label: str, is_revert: bool, count: int) -> str:
        """Log the records that were not sent to Saviynt.

        Args:
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            count (int): Number of records not sent.

        Returns:
            str: Logged message.
        """
        message = CONST.MSG_REMAINING_NOT_SENT.format(
            action_context=self._action_context(label, is_revert),
            count=count,
        )
        self.logger.info(message=f"{self.log_prefix}: {message}")
        return message

    def _as_text(self, value: Any) -> Optional[str]:
        """Trim a text parameter.

        Args:
            value (Any): Parameter value.

        Returns:
            Optional[str]: Trimmed text, or None when it is not a text.
        """
        return value.strip() if isinstance(value, str) else None

    def _collect_users(
        self,
        actions: List[Dict],
        failed_ids: List[Any],
    ) -> Tuple[Dict[str, List[Any]], int]:
        """Collect the valid User Names of a group of actions.

        Args:
            actions (List[Dict]): Actions of the group.
            failed_ids (List[Any]): Failed action ids; actions with an
                invalid User Name are added (E-ACT-06).

        Returns:
            Tuple[Dict[str, List[Any]], int]: Action ids per username, in
                action order; and the number of actions with an invalid
                User Name.
        """
        helper = self.saviynt_helper
        users = {}
        invalid_count = 0
        for action_dict in actions:
            action_id = action_dict.get(CONST.ACTION_ID_KEY)
            username = helper.extract_user_name(
                helper.get_action_parameters(action_dict).get(
                    CONST.PARAM_USER_NAME
                )
            )
            if not helper.is_valid_user_name(username):
                self._record_invalid_user_name(username)
                failed_ids.append(action_id)
                invalid_count += 1
                continue
            users.setdefault(username, []).append(action_id)
        return users, invalid_count

    def _record_user_error(self, kind: str, entry: Any):
        """Keep a per-user error of the current target.

        The errors are logged once per target by _flush_user_errors(), so
        that the usernames are in the details and not in the message.

        Args:
            kind (str): USER_ERROR_REJECTED, USER_ERROR_INVALID_USER_NAME
                or USER_ERROR_INVALID_VALUE.
            entry (Any): What is logged in the details for the user.
        """
        self._user_errors.setdefault(kind, []).append(entry)

    def _record_invalid_user_name(self, value: Any):
        """Keep an invalid run-time User Name (E-ACT-06).

        Args:
            value (Any): User Name of the action.
        """
        self._record_user_error(CONST.USER_ERROR_INVALID_USER_NAME, value)

    def _record_user_rejected(self, username: str, api_message: str):
        """Keep a user that Saviynt rejected (E-ACT-05).

        Args:
            username (str): Username.
            api_message (str): What Saviynt answered for the user.
        """
        self._record_user_error(
            CONST.USER_ERROR_REJECTED,
            {
                CONST.DETAILS_USERNAME_KEY: username,
                CONST.DETAILS_MESSAGE_KEY: api_message,
            },
        )

    def _flush_user_errors(self):
        """Log the per-user errors of the current target, one per kind.

        E-ACT-06, E-ACT-11 and E-ACT-05 name the number of users in the
        message and the usernames in the details.
        """
        errors, self._user_errors = self._user_errors, {}
        for kind, template, resolution in CONST.USER_ERROR_LOGS:
            entries = errors.get(kind)
            if not entries:
                continue
            message = template.format(
                action_context=self._target_text, count=len(entries)
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=json.dumps({kind: entries}, default=str),
                resolution=resolution,
            )

    def _finish_users(
        self,
        users: Dict[str, List[Any]],
        status: Dict[str, bool],
        failed_ids: List[Any],
        succeeded_ids: Set[Any],
    ) -> Tuple[List[str], List[str]]:
        """Record the outcome of each user of a target.

        Args:
            users (Dict[str, List[Any]]): Action ids per username.
            status (Dict[str, bool]): Outcome per username; a missing
                user failed.
            failed_ids (List[Any]): Failed action ids; extended here.
            succeeded_ids (Set[Any]): Succeeded action ids; extended here.

        Returns:
            Tuple[List[str], List[str]]: Usernames that succeeded, and
                usernames that failed.
        """
        succeeded = []
        failed = []
        for username, action_ids in users.items():
            if status.get(username):
                succeeded.append(username)
                succeeded_ids.update(action_ids)
            else:
                failed.append(username)
                failed_ids.extend(action_ids)
        return succeeded, failed

    def _add_failed_clause(
        self, message: str, failed_count: int, outcome: str
    ) -> str:
        """Add the failure clause to a summary when users failed.

        Args:
            message (str): Summary of the succeeded users.
            failed_count (int): Users that failed or were skipped.
            outcome (str): FAILED_OUTCOME_ADDED, FAILED_OUTCOME_REMOVED or
                FAILED_OUTCOME_UPDATED.

        Returns:
            str: The summary, with ' <n> user(s) were not <outcome>.' when
                n > 0.
        """
        if not failed_count:
            return message
        return message + CONST.MSG_FAILED_CLAUSE.format(
            failed=failed_count, outcome=outcome
        )

    def _log_summary(self, message: str, failed_usernames: List[str]):
        """Log the summary of a target.

        Args:
            message (str): Summary message.
            failed_usernames (List[str]): Usernames that were not
                updated; added to the details when there are any. Users
                with an invalid User Name are logged separately (E-ACT-06).
        """
        self._flush_user_errors()
        if not failed_usernames:
            self.logger.info(message=f"{self.log_prefix}: {message}")
            return
        self.logger.info(
            message=f"{self.log_prefix}: {message}",
            details=json.dumps(
                {CONST.DETAILS_FAILED_USERNAMES_KEY: failed_usernames}
            ),
        )

    def _handle_user_call_error(
        self,
        error: SaviyntPluginException,
        label: str,
        is_revert: bool,
        username: str,
        endpoint: str,
    ) -> bool:
        """Log a failed per-user call.

        Args:
            error (SaviyntPluginException): Error of the call.
            label (str): Action label.
            is_revert (bool): The action is reverted.
            username (str): Username of the call.
            endpoint (str): Endpoint path, named in the E-ACT-12
                resolution.

        Returns:
            bool: True when the remaining users must not be sent
                (Saviynt cannot be reached, the token is rejected, or
                the API user is not allowed to call the endpoint).
        """
        if error.is_transport_error or isinstance(
            error, SaviyntAuthenticationException
        ):
            # Already logged (E-API-01/02/03 or E-AUTH-xx).
            self._saviynt_unreachable = True
            return True
        if error.status_code == CONST.FORBIDDEN_STATUS:
            self._log_not_authorized(label, is_revert, endpoint, error)
            return True
        if not error.is_logged:
            self._record_user_rejected(
                username, self.saviynt_helper.describe_error(error)
            )
        return False

    def _log_not_authorized(
        self,
        label: str,
        is_revert: bool,
        endpoint: str,
        error: SaviyntPluginException,
    ):
        """Log that the API user cannot call an endpoint (E-ACT-12).

        Args:
            label (str): Action label.
            is_revert (bool): The action is reverted.
            endpoint (str): Endpoint path.
            error (SaviyntPluginException): Error of the call.
        """
        message = CONST.ERR_ACT_12.format(
            action_context=self._action_context(label, is_revert)
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            details=error.details,
            resolution=CONST.RES_ACT_12.format(endpoint=endpoint),
        )

    # ------------------------------------------------------------------
    # User group actions
    # ------------------------------------------------------------------
    def _execute_user_group_actions(
        self,
        actions: List[Dict],
        action_value: str,
        label: str,
        is_revert: bool,
    ) -> ActionResult:
        """Add users to their user groups, or remove them.

        Args:
            actions (List[Dict]): User group actions.
            action_value (str): ACTION_ADD_TO_USER_GROUP or
                ACTION_REMOVE_FROM_USER_GROUP.
            label (str): Action label.
            is_revert (bool): The actions are reverted.

        Returns:
            ActionResult: Result of the actions.
        """
        update_type = CONST.USER_GROUP_OPERATION[action_value]
        if is_revert:
            update_type = CONST.REVERT_UPDATE_TYPE[update_type]
        # A missing group is created only by a forward Add to User Group
        # with 'Create New User Group'; a revert never creates a group.
        can_create = (
            action_value == CONST.ACTION_ADD_TO_USER_GROUP and not is_revert
        )
        targets = self._group_by_user_group(actions, action_value)

        def process(target, group, failed_ids, succeeded_ids):
            """Run the actions of one user group."""
            name, is_create_choice = target
            return self._execute_user_group(
                group,
                name,
                is_create_choice,
                can_create and is_create_choice,
                update_type,
                label,
                is_revert,
                failed_ids,
                succeeded_ids,
            )

        return self._run_targets(
            targets,
            process,
            lambda target: CONST.LOGGER_MSG_GROUP_TARGET.format(
                action_context=self._action_context(label, is_revert),
                group=self.saviynt_helper.format_value(target[0]),
            ),
            label,
            is_revert,
        )

    def _group_by_user_group(
        self, actions: List[Dict], action_value: str
    ) -> Dict[Tuple[Any, bool], List[Dict]]:
        """Group the user group actions by target group name.

        'Create New User Group' is keyed by New User Group Name, also for
        a revert, which then finds the group by that name.

        Args:
            actions (List[Dict]): User group actions.
            action_value (str): Action value.

        Returns:
            Dict[Tuple[Any, bool], List[Dict]]: Actions per (group name,
                'Create New User Group' selected).
        """
        groups = {}
        for action_dict in actions:
            params = self.saviynt_helper.get_action_parameters(action_dict)
            group = self._as_text(params.get(CONST.PARAM_USER_GROUP))
            if (
                action_value == CONST.ACTION_ADD_TO_USER_GROUP
                and group == CONST.CREATE_NEW_USER_GROUP_VALUE
            ):
                key = (params.get(CONST.PARAM_NEW_USER_GROUP_NAME), True)
            else:
                key = (group, False)
            groups.setdefault(key, []).append(action_dict)
        return groups

    def _execute_user_group(
        self,
        actions: List[Dict],
        name: Any,
        is_create_choice: bool,
        can_create: bool,
        update_type: str,
        label: str,
        is_revert: bool,
        failed_ids: List[Any],
        succeeded_ids: Set[Any],
    ) -> str:
        """Resolve one user group, then add or remove its users.

        Args:
            actions (List[Dict]): Actions of the group.
            name (Any): User group name (New User Group Name for 'Create
                New User Group').
            is_create_choice (bool): 'Create New User Group' is selected.
            can_create (bool): Create the group when it is missing.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            failed_ids (List[Any]): Failed action ids; extended here.
            succeeded_ids (Set[Any]): Succeeded action ids; extended here.

        Returns:
            str: Summary of the group, or the logged error message.
        """
        helper = self.saviynt_helper
        action_ids = helper.get_action_ids(actions)
        if is_create_choice:
            result = helper.validate_parameter(
                CONST.PARAM_LABELS[CONST.PARAM_NEW_USER_GROUP_NAME],
                helper.blank_to_none(name),
                CONST.CONTEXT_ACTION,
                check=helper.is_valid_user_group_name,
                source_field=CONST.SOURCE_FIELD_FORBIDDEN,
                strip=False,
            ) or self._validate_group_description(
                helper.get_action_parameters(actions[0])
            )
        else:
            result = helper.validate_parameter(
                CONST.PARAM_LABELS[CONST.PARAM_USER_GROUP],
                name,
                CONST.CONTEXT_ACTION,
                check=lambda value: self._is_selectable_group(value, False),
                source_field=CONST.SOURCE_FIELD_FORBIDDEN,
            )
        if result:
            failed_ids.extend(action_ids)
            return result.message
        users, invalid_count = self._collect_users(actions, failed_ids)
        status = {}
        if users:
            exists, error_message = self._resolve_user_group(
                name, can_create, label, is_revert
            )
            if exists is None:
                failed_ids.extend(
                    action_id
                    for ids in users.values()
                    for action_id in ids
                )
                return error_message
            self._send_user_group_slices(
                list(users),
                name,
                update_type,
                None if exists else self._group_description(actions),
                label,
                is_revert,
                status,
            )
        succeeded, failed = self._finish_users(
            users, status, failed_ids, succeeded_ids
        )
        failed_count = len(failed) + invalid_count
        if is_revert:
            message = CONST.MSG_GROUP_REVERT_SUMMARY[update_type].format(
                label=label, count=len(succeeded), group=name
            )
            outcome = CONST.FAILED_OUTCOME_UPDATED
        else:
            message = CONST.MSG_GROUP_SUMMARY[update_type].format(
                count=len(succeeded), group=name
            )
            outcome = CONST.GROUP_FAILED_OUTCOME[update_type]
        message = self._add_failed_clause(message, failed_count, outcome)
        self._log_summary(message, failed)
        return message

    def _resolve_user_group(
        self, name: str, can_create: bool, label: str, is_revert: bool
    ) -> Tuple[Optional[bool], Optional[str]]:
        """Check whether a user group exists.

        Args:
            name (str): User group name.
            can_create (bool): A missing group may be created.
            label (str): Action label.
            is_revert (bool): The actions are reverted.

        Returns:
            Tuple[Optional[bool], Optional[str]]: True when it exists,
                False when it is missing and will be created, or None and
                the logged error message.
        """
        helper = self.saviynt_helper
        try:
            group = helper.find_user_group(
                self._get_configuration(), self._get_storage(), name
            )
        except SaviyntPluginException as error:
            # Logged by api_helper.
            if error.is_transport_error or isinstance(
                error, SaviyntAuthenticationException
            ):
                self._saviynt_unreachable = True
            return None, error.message
        if group is not None:
            if can_create:
                info_msg = CONST.MSG_USER_GROUP_REUSED.format(
                    group=helper.format_value(name), label=label
                )
                self.logger.info(message=f"{self.log_prefix}: {info_msg}")
            return True, None
        if can_create:
            return False, None
        message = self._not_found_message(
            CONST.OBJECT_USER_GROUP, name, label, is_revert
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            resolution=CONST.RES_ACT_03.format(
                object=CONST.OBJECT_USER_GROUP.lower()
            ),
        )
        return None, message

    def _group_members_text(
        self,
        update_type: str,
        count: int,
        name: str,
        label: str,
        is_revert: bool,
    ) -> str:
        """Describe a user group call, for the log messages.

        Args:
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            count (int): Number of users of the call.
            name (str): User group name.
            label (str): Action label.
            is_revert (bool): The call reverts the action.

        Returns:
            str: For example "adding 50 user(s) to the user group 'X'",
                prefixed with "reverting the action '<label>' by" for a
                revert.
        """
        text = CONST.LOGGER_MSG_GROUP_MEMBERS[update_type].format(
            count=count, group=self.saviynt_helper.format_value(name)
        )
        if not is_revert:
            return text
        return CONST.REVERT_OPERATION_FORMAT.format(
            action_context=self._action_context(label, is_revert),
            operation=text,
        )

    def _send_user_group_slices(
        self,
        usernames: List[str],
        name: str,
        update_type: str,
        description: Optional[str],
        label: str,
        is_revert: bool,
        status: Dict[str, bool],
    ):
        """Send the users of a user group in slices of 50.

        Args:
            usernames (List[str]): Usernames.
            name (str): User group name.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            description (Optional[str]): Description of a group to
                create, sent until a slice confirms a user (the group
                then exists).
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            status (Dict[str, bool]): Outcome per username; updated here.
        """
        helper = self.saviynt_helper
        slices = list(helper.chunk(usernames, CONST.ACTION_BATCH_SIZE))
        for index, keys in enumerate(slices):
            try:
                stop = self._process_group_slice(
                    keys,
                    name,
                    update_type,
                    description,
                    label,
                    is_revert,
                    status,
                )
            except Exception as error:
                message = CONST.ERR_GEN_UNEXPECTED.format(
                    logger_msg=self._group_members_text(
                        update_type, len(keys), name, label, is_revert
                    ),
                    error=error,
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=traceback.format_exc(),
                )
                stop = False
            if any(status.get(key) for key in keys):
                # The group exists now: later slices only add users.
                description = None
            if len(slices) > 1 and not stop:
                self._log_slice_summary(
                    keys, index, len(slices), name, update_type, status
                )
            if stop:
                remaining = sum(len(part) for part in slices[index + 1:])
                if remaining:
                    self._log_not_sent(label, is_revert, remaining)
                return

    def _log_slice_summary(
        self,
        keys: List[str],
        index: int,
        total: int,
        name: str,
        update_type: str,
        status: Dict[str, bool],
    ):
        """Log the outcome of one user group slice.

        The failure clause and the failed usernames are added only when
        users of the slice failed.

        Args:
            keys (List[str]): Usernames of the slice.
            index (int): Index of the slice.
            total (int): Number of slices of the group.
            name (str): User group name.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            status (Dict[str, bool]): Outcome per username.
        """
        failed = [key for key in keys if not status.get(key)]
        message = CONST.MSG_GROUP_SLICE_SUMMARY[update_type].format(
            count=len(keys) - len(failed),
            batch=index + 1,
            total=total,
            group=self.saviynt_helper.format_value(name),
        )
        if not failed:
            self.logger.info(message=f"{self.log_prefix}: {message}")
            return
        message += CONST.MSG_SLICE_FAILED_CLAUSE.format(failed=len(failed))
        self.logger.info(
            message=f"{self.log_prefix}: {message}",
            details=json.dumps(
                {CONST.DETAILS_FAILED_USERNAMES_KEY: failed}
            ),
        )

    def _process_group_slice(
        self,
        keys: List[str],
        name: str,
        update_type: str,
        description: Optional[str],
        label: str,
        is_revert: bool,
        status: Dict[str, bool],
    ) -> bool:
        """Send one slice of users to createUpdateUserGroup.

        Users already in the target state count as success. Users that
        Saviynt names as not found fail (E-ACT-05) and the others are
        sent again in one call, because Saviynt then rejects the whole
        slice. Any other error fails the whole slice (E-ACT-07); no user
        is sent on its own.

        Args:
            keys (List[str]): Usernames of the slice.
            name (str): User group name.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            description (Optional[str]): Description of a group to create.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            status (Dict[str, bool]): Outcome per username; updated here.

        Returns:
            bool: True when the remaining slices must not be sent.
        """
        helper = self.saviynt_helper
        try:
            response = helper.update_user_group_members(
                self._get_configuration(),
                self._get_storage(),
                name,
                keys,
                update_type,
                description,
                self._group_members_text(
                    update_type, len(keys), name, label, is_revert
                ),
            )
        except SaviyntPluginException as error:
            return self._handle_group_slice_error(
                error, keys, name, update_type, description, label,
                is_revert, status,
            )
        if helper.is_success_reply(response):
            self._log_group_created(name, description)
            for key in keys:
                status[key] = True
            return False
        api_message = helper.get_api_message(response) or (
            CONST.DEFAULT_API_MESSAGE
        )
        details = helper.sanitize_text(json.dumps(response, default=str))
        raw_message = helper.get_raw_api_message(response)
        not_found, only_not_found = helper.parse_not_found_notes(
            raw_message, keys
        )
        if only_not_found:
            return self._retry_without_unknown_users(
                keys,
                not_found,
                name,
                update_type,
                description,
                label,
                is_revert,
                status,
            )
        _, opposite, other_problem = helper.parse_group_notes(
            raw_message, keys, update_type
        )
        if other_problem:
            stop = bool(description) and not self._group_created_anyway(
                name, description, details
            )
            self._fail_group_slice(
                keys, name, update_type, status, api_message, details
            )
            return stop
        # Saviynt applied the slice and named some users with a note.
        self._log_group_created(name, description)
        for key in keys:
            status[key] = key not in opposite
            if key in opposite:
                self._record_user_rejected(key, api_message)
        return False

    def _retry_without_unknown_users(
        self,
        keys: List[str],
        not_found: Set[str],
        name: str,
        update_type: str,
        description: Optional[str],
        label: str,
        is_revert: bool,
        status: Dict[str, bool],
    ) -> bool:
        """Fail the users Saviynt does not know, then resend the others.

        Saviynt rejects the whole slice when it names an unknown user, so
        the other users are sent again in one call.

        Args:
            keys (List[str]): Usernames of the slice.
            not_found (Set[str]): Usernames Saviynt named as not found.
            name (str): User group name.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            description (Optional[str]): Description of a group to create.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            status (Dict[str, bool]): Outcome per username; updated here.

        Returns:
            bool: True when the remaining slices must not be sent.
        """
        helper = self.saviynt_helper
        for key in keys:
            if key in not_found:
                status[key] = False
                self._record_user_rejected(
                    key, CONST.GROUP_NOT_FOUND_MESSAGE
                )
        remaining = [key for key in keys if key not in not_found]
        if not remaining:
            return False
        info_msg = CONST.MSG_GROUP_RESEND.format(
            group=helper.format_value(name),
            action_context=self._action_context(label, is_revert),
            count=len(keys) - len(remaining),
            remaining=len(remaining),
        )
        self.logger.info(message=f"{self.log_prefix}: {info_msg}")
        return self._process_group_slice(
            remaining,
            name,
            update_type,
            description,
            label,
            is_revert,
            status,
        )

    def _fail_group_slice(
        self,
        keys: List[str],
        name: str,
        update_type: str,
        status: Dict[str, bool],
        api_message: str,
        details: Optional[str],
    ):
        """Fail every user of a slice (E-ACT-07).

        Args:
            keys (List[str]): Usernames of the slice.
            name (str): User group name.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            status (Dict[str, bool]): Outcome per username; updated here.
            api_message (str): What Saviynt answered to the slice.
            details (Optional[str]): Details of that answer.
        """
        for key in keys:
            status[key] = False
        message = CONST.ERR_ACT_07.format(
            operation=CONST.GROUP_OPERATION_TEXT[update_type],
            group=self.saviynt_helper.format_value(name),
            count=len(keys),
            api_message=api_message,
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            details=json.dumps(
                {
                    CONST.DETAILS_FAILED_USERNAMES_KEY: keys,
                    CONST.DETAILS_RESPONSE_KEY: details,
                }
            ),
            resolution=CONST.RES_ACT_07,
        )

    def _log_group_created(self, name: str, description: Optional[str]):
        """Log the creation of a user group.

        Args:
            name (str): User group name.
            description (Optional[str]): Description sent; set only when
                the group was created.
        """
        if not description:
            return
        info_msg = CONST.MSG_USER_GROUP_CREATED.format(
            group=self.saviynt_helper.format_value(name)
        )
        self.logger.info(message=f"{self.log_prefix}: {info_msg}")

    def _handle_group_slice_error(
        self,
        error: SaviyntPluginException,
        keys: List[str],
        name: str,
        update_type: str,
        description: Optional[str],
        label: str,
        is_revert: bool,
        status: Dict[str, bool],
    ) -> bool:
        """Handle a failed createUpdateUserGroup call of a slice.

        The slice fails. When Saviynt cannot be reached, the API user is
        not allowed (E-ACT-12) or the group to create does not exist, the
        remaining slices are not sent either.

        Args:
            error (SaviyntPluginException): Error of the call.
            keys (List[str]): Usernames of the slice.
            name (str): User group name.
            update_type (str): UPDATE_TYPE_ADD or UPDATE_TYPE_REMOVE.
            description (Optional[str]): Description of a group to create.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            status (Dict[str, bool]): Outcome per username; updated here.

        Returns:
            bool: True when the remaining slices must not be sent.
        """
        for key in keys:
            status[key] = False
        if error.is_transport_error or isinstance(
            error, SaviyntAuthenticationException
        ):
            # Already logged (E-API-01/02/03 or E-AUTH-xx).
            self._saviynt_unreachable = True
        if self._saviynt_unreachable:
            if description:
                self._log_create_group_failed(name, error.details)
            return True
        if error.status_code == CONST.FORBIDDEN_STATUS:
            self._log_not_authorized(
                label,
                is_revert,
                CONST.CREATE_UPDATE_USER_GROUP_ENDPOINT,
                error,
            )
            return True
        stop = bool(description) and not self._group_created_anyway(
            name, description, error.details
        )
        self._fail_group_slice(
            keys,
            name,
            update_type,
            status,
            self.saviynt_helper.describe_error(error),
            error.details,
        )
        return stop

    def _group_created_anyway(
        self, name: str, description: str, details: Optional[str]
    ) -> bool:
        """Check a user group again after its creating call failed.

        When the group exists now, its creation is logged. Otherwise
        E-ACT-04 is logged.

        Args:
            name (str): User group name.
            description (str): Description sent with the creating call.
            details (Optional[str]): Cleaned error or response text of
                the creating call.

        Returns:
            bool: True when the group exists.
        """
        try:
            group = self.saviynt_helper.find_user_group(
                self._get_configuration(), self._get_storage(), name
            )
        except SaviyntPluginException as error:
            # Logged by api_helper.
            if error.is_transport_error or isinstance(
                error, SaviyntAuthenticationException
            ):
                self._saviynt_unreachable = True
            group = None
        if group is None:
            self._log_create_group_failed(name, details)
            return False
        self._log_group_created(name, description)
        return True

    def _log_create_group_failed(self, name: str, details: Optional[str]):
        """Log that a user group could not be created (E-ACT-04).

        Args:
            name (str): User group name.
            details (Optional[str]): Cleaned error or response text.
        """
        message = CONST.ERR_ACT_04.format(
            name=self.saviynt_helper.format_value(name)
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            details=details,
            resolution=CONST.RES_ACT_04,
        )

    # ------------------------------------------------------------------
    # Add/Remove Custom Property Value
    # ------------------------------------------------------------------
    def _execute_custom_property_actions(
        self, actions: List[Dict], label: str
    ) -> ActionResult:
        """Set or clear a custom property of users.

        The actions are grouped by Custom Property and Custom Property
        Action. They cannot be reverted.

        Args:
            actions (List[Dict]): Add/Remove Custom Property Value actions.
            label (str): Action label.

        Returns:
            ActionResult: Result of the actions.
        """
        helper = self.saviynt_helper
        targets = {}
        for action_dict in actions:
            params = helper.get_action_parameters(action_dict)
            key = tuple(
                self._as_text(value) if isinstance(value, str) else value
                for value in (
                    self._resolve_custom_property(params),
                    params.get(CONST.PARAM_CUSTOM_PROPERTY_ACTION),
                )
            )
            targets.setdefault(key, []).append(action_dict)

        def process(target, group, failed_ids, succeeded_ids):
            """Run the actions of one custom property and operation."""
            custom_property, operation = target
            return self._process_custom_property_group(
                group,
                custom_property,
                operation,
                label,
                failed_ids,
                succeeded_ids,
            )

        return self._run_targets(
            targets,
            process,
            lambda target: CONST.LOGGER_MSG_CUSTOM_PROPERTY_TARGET.format(
                action_context=self._action_context(label, False),
                name=helper.format_value(target[0]),
            ),
            label,
            False,
        )

    def _resolve_custom_property(self, params: Dict) -> Any:
        """Get the Saviynt field to update.

        Args:
            params (Dict): Action parameters.

        Returns:
            Any: The backend key of the Custom Property (customproperty1,
                ...), or the Additional Custom Property Name converted to
                a key when 'Additional Custom Property' is selected.
        """
        custom_property = params.get(CONST.PARAM_CUSTOM_PROPERTY)
        if custom_property == CONST.ADDITIONAL_CUSTOM_PROPERTY_VALUE:
            # 'Custom Property 66' is sent to Saviynt as 'customproperty66'.
            new_name = params.get(CONST.PARAM_NEW_FIELD_NAME)
            return (
                self.saviynt_helper.normalize_custom_property_name(new_name)
                or new_name
            )
        return custom_property

    def _check_resolved_custom_property(
        self, field: Any
    ) -> Optional[ValidationResult]:
        """Check the resolved field of an action at run time.

        Args:
            field (Any): Backend key or Additional Custom Property Name.

        Returns:
            Optional[ValidationResult]: Failure (E-ACT-02), or None.
        """
        return self.saviynt_helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_NEW_FIELD_NAME]
            if field not in CONST.CUSTOM_PROPERTIES
            else CONST.PARAM_LABELS[CONST.PARAM_CUSTOM_PROPERTY],
            field,
            CONST.CONTEXT_ACTION,
            check=lambda value: (
                self.saviynt_helper.normalize_custom_property_name(value)
                is not None
            ),
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        )

    def _custom_property_value(
        self,
        params: Dict,
        operation: str,
        username: str,
    ) -> Optional[str]:
        """Get the text to write for one action.

        Args:
            params (Dict): Action parameters.
            operation (str): CUSTOM_PROPERTY_OP_ADD or
                CUSTOM_PROPERTY_OP_REMOVE.
            username (str): Username, for the error details.

        Returns:
            Optional[str]: The Value for Add, '' for Remove, or None when
                the Value of an Add is empty or too long (E-ACT-11, kept
                for the error of the custom property).
        """
        helper = self.saviynt_helper
        if operation == CONST.CUSTOM_PROPERTY_OP_REMOVE:
            return CONST.CUSTOM_PROPERTY_CLEAR_VALUE
        value = helper.to_custom_property_value(params.get(CONST.PARAM_VALUE))
        if not value.strip():
            problem = CONST.VALUE_PROBLEM_EMPTY
        elif len(value) > CONST.MAX_CUSTOM_PROPERTY_VALUE_LENGTH:
            problem = CONST.VALUE_PROBLEM_TOO_LONG
        else:
            return value
        self._record_user_error(
            CONST.USER_ERROR_INVALID_VALUE,
            {
                CONST.DETAILS_USERNAME_KEY: username,
                CONST.DETAILS_PROBLEM_KEY: problem,
            },
        )
        return None

    def _process_custom_property_group(
        self,
        actions: List[Dict],
        custom_property: Any,
        operation: Any,
        label: str,
        failed_ids: List[Any],
        succeeded_ids: Set[Any],
    ) -> str:
        """Set or clear one custom property for the users of a group.

        Each action is sent with its own Value, so two Add actions on the
        same user are both written, in order.

        Args:
            actions (List[Dict]): Actions of the group.
            custom_property (Any): Custom property name.
            operation (Any): CUSTOM_PROPERTY_OP_ADD or
                CUSTOM_PROPERTY_OP_REMOVE.
            label (str): Action label.
            failed_ids (List[Any]): Failed action ids; extended here.
            succeeded_ids (Set[Any]): Succeeded action ids; extended here.

        Returns:
            str: Summary of the group, or the logged error message.
        """
        helper = self.saviynt_helper
        if result := self._check_custom_property_operation(
            operation
        ) or self._check_resolved_custom_property(custom_property):
            failed_ids.extend(helper.get_action_ids(actions))
            return result.message
        user_status = {}
        invalid_count = 0
        stop = False
        not_sent = 0
        for action_dict in actions:
            action_id = action_dict.get(CONST.ACTION_ID_KEY)
            params = helper.get_action_parameters(action_dict)
            username = helper.extract_user_name(
                params.get(CONST.PARAM_USER_NAME)
            )
            if not helper.is_valid_user_name(username):
                self._record_invalid_user_name(username)
                failed_ids.append(action_id)
                invalid_count += 1
                continue
            if stop or self._saviynt_unreachable:
                failed_ids.append(action_id)
                user_status.setdefault(username, False)
                not_sent += 1
                continue
            value = self._custom_property_value(
                params, operation, username
            )
            if value is None:
                failed_ids.append(action_id)
                user_status.setdefault(username, False)
                continue
            try:
                helper.update_custom_property(
                    self._get_configuration(),
                    self._get_storage(),
                    username,
                    custom_property,
                    value,
                    CONST.LOGGER_MSG_UPDATE_USER[operation].format(
                        name=custom_property
                    ),
                )
            except SaviyntPluginException as error:
                failed_ids.append(action_id)
                user_status.setdefault(username, False)
                stop = self._handle_user_call_error(
                    error,
                    label,
                    False,
                    username,
                    CONST.UPDATE_USER_ENDPOINT,
                )
                continue
            succeeded_ids.add(action_id)
            # A user counts as updated when any of its actions succeeded.
            user_status[username] = True
        if not_sent:
            self._log_not_sent(label, False, not_sent)
        failed = [name for name, ok in user_status.items() if not ok]
        message = CONST.MSG_CUSTOM_PROPERTY_SUMMARY[operation].format(
            name=custom_property, count=len(user_status) - len(failed)
        )
        message = self._add_failed_clause(
            message,
            len(failed) + invalid_count,
            CONST.FAILED_OUTCOME_UPDATED,
        )
        self._log_summary(message, failed)
        return message

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    def _validation_failure(
        self, message: str, resolution: Optional[str] = None
    ) -> ValidationResult:
        """Log a validation error and build the failed result.

        Args:
            message (str): Message, without the log prefix.
            resolution (Optional[str]): Resolution for the user.

        Returns:
            ValidationResult: Failed result with the message.
        """
        self.saviynt_helper.log_error(message, resolution=resolution)
        return ValidationResult(success=False, message=message)

    def _validate_required_field_in_entity_mappings(
        self,
    ) -> Optional[ValidationResult]:
        """Check that the required fields are mapped for Users.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        mapped_entities = (
            getattr(self, CONST.MAPPED_ENTITIES_ATTRIBUTE, None) or []
        )
        for mapped_entity in mapped_entities:
            if not isinstance(mapped_entity, dict) or (
                mapped_entity.get(CONST.MAPPING_ENTITY_KEY)
                != CONST.ENTITY_USERS
            ):
                continue
            sources = {
                field.get(CONST.MAPPING_SOURCE_KEY)
                for field in mapped_entity.get(CONST.MAPPING_FIELDS_KEY) or []
                if isinstance(field, dict)
            }
            for field_name in CONST.REQUIRED_ENTITY_FIELDS:
                if field_name not in sources:
                    return self._validation_failure(
                        CONST.ERR_VAL_06.format(
                            field=field_name, entity=CONST.ENTITY_USERS
                        ),
                        CONST.RES_VAL_06.format(
                            field=field_name, entity=CONST.ENTITY_USERS
                        ),
                    )
        return None

    @ui_call
    def validate(self, configuration: Dict) -> ValidationResult:
        """Validate the configuration parameters and the credentials.

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            ValidationResult: Validation result.
        """
        helper = self.saviynt_helper
        labels = CONST.CONFIG_LABELS
        context = CONST.CONTEXT_CONFIGURATION
        configuration = configuration or {}
        # The Tenant URL is not checked for a scheme or a host: a wrong
        # URL fails the API request, whose actual error is logged.
        if result := helper.validate_parameter(
            labels[CONST.CONFIG_TENANT_URL],
            configuration.get(CONST.CONFIG_TENANT_URL),
            context,
        ):
            return result
        if result := helper.validate_parameter(
            labels[CONST.CONFIG_USERNAME],
            configuration.get(CONST.CONFIG_USERNAME),
            context,
        ):
            return result
        if result := helper.validate_parameter(
            labels[CONST.CONFIG_PASSWORD],
            configuration.get(CONST.CONFIG_PASSWORD),
            context,
            strip=False,
        ):
            return result
        if result := helper.validate_parameter(
            labels[CONST.CONFIG_ADDITIONAL_ATTRIBUTES],
            configuration.get(CONST.CONFIG_ADDITIONAL_ATTRIBUTES),
            context,
            expected_type=list,
            is_required=False,
            check=lambda value: (
                helper.get_selected_custom_properties(configuration)
                is not None
            ),
            resolution=CONST.RES_VAL_04,
            message=CONST.ERR_VAL_04,
        ):
            return result
        if helper.has_additional_custom_property(configuration) and (
            result := helper.validate_parameter(
                labels[CONST.CONFIG_CUSTOM_PROPERTY_NAMES],
                configuration.get(CONST.CONFIG_CUSTOM_PROPERTY_NAMES),
                context,
                check=helper.is_valid_custom_property_names,
                resolution=CONST.RES_VAL_05_NAMES,
                message=CONST.ERR_VAL_05_NAMES,
            )
        ):
            return result
        if result := self._validate_pull_entitlement_risk(configuration):
            return result
        if result := self._validate_required_field_in_entity_mappings():
            return result
        return self._validate_auth_params(configuration)

    def _validate_pull_entitlement_risk(
        self, configuration: Dict
    ) -> Optional[ValidationResult]:
        """Validate Pull Entitlement Risk Fields.

        A missing value means 'No'.

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        value = configuration.get(CONST.CONFIG_PULL_ENTITLEMENT_RISK)
        if value is None:
            value = CONST.PULL_NO
        return self.saviynt_helper.validate_parameter(
            CONST.CONFIG_LABELS[CONST.CONFIG_PULL_ENTITLEMENT_RISK],
            value,
            CONST.CONTEXT_CONFIGURATION,
            allowed_values=CONST.PULL_VALUES,
            resolution=CONST.RES_VAL_05,
            message=CONST.ERR_VAL_05,
        )

    def _validate_auth_params(self, configuration: Dict) -> ValidationResult:
        """Log in and read one record of each endpoint, once each.

        The users are always read. The risky entitlements and their
        assignments are read too when Pull Entitlement Risk Fields is
        'Yes', so that a missing SAV role access fails here and not in
        every pull. No call uses the token cache or a retry.

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            ValidationResult: Validation result.
        """
        helper = self.saviynt_helper
        try:
            token = helper.login(configuration, is_validation=True)
            reads = [
                (
                    helper.check_user_read,
                    CONST.ERR_VAL_07,
                    CONST.RES_VAL_07_ACCESS,
                )
            ]
            if helper.is_entitlement_risk_enabled(configuration):
                reads.extend(
                    [
                        (
                            helper.check_entitlement_read,
                            CONST.ERR_VAL_08,
                            CONST.RES_VAL_08_ACCESS,
                        ),
                        (
                            helper.check_assignment_read,
                            CONST.ERR_VAL_09,
                            CONST.RES_VAL_09_ACCESS,
                        ),
                    ]
                )
            for read, message, access_resolution in reads:
                try:
                    read(configuration, token.access_token)
                except SaviyntPluginException as error:
                    self.logger.error(
                        message=f"{self.log_prefix}: {message}",
                        details=error.details or str(error),
                        **self._read_resolution(error, access_resolution),
                    )
                    return ValidationResult(success=False, message=message)
        except SaviyntPluginException as error:
            return ValidationResult(success=False, message=str(error))
        except Exception as error:
            message = CONST.ERR_GEN_UNEXPECTED.format(
                logger_msg=CONST.LOGGER_MSG_VALIDATE, error=error
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=traceback.format_exc(),
            )
            return ValidationResult(success=False, message=message)
        self.logger.debug(
            message=f"{self.log_prefix}: {CONST.VALIDATION_SUCCESS_MESSAGE}"
        )
        return ValidationResult(
            success=True, message=CONST.VALIDATION_SUCCESS_MESSAGE
        )

    def _read_resolution(
        self, error: SaviyntPluginException, access_resolution: str
    ) -> Dict[str, str]:
        """Choose the resolution of a failed validation read.

        Used for E-VAL-07 (users), E-VAL-08 (risky entitlements) and
        E-VAL-09 (risky entitlement assignments).

        Args:
            error (SaviyntPluginException): Error of the read.
            access_resolution (str): Resolution naming the endpoint the
                SAV role must allow.

        Returns:
            Dict[str, str]: {'resolution': ...}, or {} when the user
                cannot fix the cause.
        """
        if error.is_transport_error:
            return {CONST.RESOLUTION_KEY: CONST.RES_VAL_07_RETRY}
        if error.status_code in (
            CONST.UNAUTHORIZED_STATUS,
            CONST.FORBIDDEN_STATUS,
        ) or (error.status_code is None and error.api_message):
            return {CONST.RESOLUTION_KEY: access_resolution}
        return {}
