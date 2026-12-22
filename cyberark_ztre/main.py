"""CRE Palo Alto Networks IDIRA plugin.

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
from .utils.exceptions import PaloAltoNetworksIDIRAPluginException
from .utils.helper import PaloAltoNetworksIDIRAPluginHelper


def ui_call(method: Callable) -> Callable:
    """Send the IDIRA requests of a UI-driven method once, without retry.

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
        with self.idira_helper.single_attempt():
            return method(self, *args, **kwargs)
    return wrapper


class PaloAltoNetworksIDIRAPlugin(PluginBase):
    """Palo Alto Networks IDIRA CRE plugin implementation."""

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
        self.idira_helper = PaloAltoNetworksIDIRAPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
            ssl_validation=self.ssl_validation,
            proxy=self.proxy,
        )
        # Additional attributes of the tenant, read once per plugin
        # instance (one pull or one action batch).
        self._attributes = None
        # Static roles read once per execute_actions() call and shared by
        # its forward and revert groups; None when they cannot be read.
        self._batch_roles = None
        self._batch_roles_loaded = False
        # Token cache used when Cloud Exchange passes no storage.
        self._fallback_storage = {}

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
            metadata = PaloAltoNetworksIDIRAPlugin.metadata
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

    # ------------------------------------------------------------------
    # Additional attributes
    # ------------------------------------------------------------------
    def _get_attributes(self, configuration: Dict) -> List[Dict]:
        """Get the additional attributes of the tenant, read once.

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            List[Dict]: {'Name', 'Type'} of each attribute.
        """
        if self._attributes is None:
            self._attributes = self.idira_helper.get_schema(
                configuration, self._get_storage()
            )
        return self._attributes

    def _load_attributes(self, configuration: Dict) -> Optional[List[Dict]]:
        """Get the additional attributes without raising.

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            Optional[List[Dict]]: Attributes, or None when they cannot be
                read (the reason is logged).
        """
        if not self.idira_helper.has_credentials(configuration):
            self.logger.info(
                message=f"{self.log_prefix}: {CONST.MSG_CREDENTIALS_MISSING}"
            )
            return None
        try:
            return self._get_attributes(configuration)
        except PaloAltoNetworksIDIRAPluginException as error:
            self.logger.info(
                message=(
                    f"{self.log_prefix}: {CONST.MSG_ATTRIBUTES_UNAVAILABLE}"
                ),
                details=error.details or str(error),
            )
        except Exception as error:
            message = CONST.ERR_GEN_UNEXPECTED.format(
                logger_msg=CONST.LOGGER_MSG_LOAD_ATTRIBUTES, error=error
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=traceback.format_exc(),
            )
        return None

    def _get_pull_attributes(
        self, attributes: List[Dict], log_skipped: bool
    ) -> List[Dict]:
        """Get the attributes that can be pulled, sorted by name.

        An attribute whose name cannot be used as a RedRock column is
        skipped (E-PUL-03 when log_skipped is True).

        Args:
            attributes (List[Dict]): Attributes from GetSchema.
            log_skipped (bool): Log each skipped attribute.

        Returns:
            List[Dict]: Attributes with a valid column name.
        """
        helper = self.idira_helper
        result = []
        for attribute in helper.sort_attributes(attributes):
            name = attribute[CONST.ATTRIBUTE_NAME_KEY]
            if helper.is_valid_column_name(name):
                result.append(attribute)
            elif log_skipped:
                message = CONST.ERR_PUL_03.format(
                    name=helper.format_value(name)
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    resolution=CONST.RES_PUL_03,
                )
        return result

    def _resolve_attributes(self, configuration: Dict) -> List[Dict]:
        """Get the additional attributes to pull.

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            List[Dict]: Every additional attribute of the tenant when Pull
                Additional Attributes is 'Yes', else [].

        Raises:
            PaloAltoNetworksIDIRAPluginException: The attributes cannot
                be read (E-PUL-02).
        """
        if not self.idira_helper.is_pull_attributes_enabled(configuration):
            return []
        try:
            schema = self._get_attributes(configuration)
        except PaloAltoNetworksIDIRAPluginException as error:
            self.logger.error(
                message=f"{self.log_prefix}: {CONST.ERR_PUL_02}",
                details=error.details or str(error),
            )
            raise
        return self._get_pull_attributes(schema, log_skipped=True)

    # ------------------------------------------------------------------
    # Entities and records
    # ------------------------------------------------------------------
    @ui_call
    def get_entities(self) -> List[Entity]:
        """Get the Users entity.

        Returns:
            List[Entity]: The Users entity with the standard fields and,
                when Pull Additional Attributes is 'Yes', one field per
                additional attribute of the tenant.
        """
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
        fields.extend(self._get_attribute_fields())
        return [
            Entity(
                name=CONST.ENTITY_USERS,
                label=CONST.ENTITY_USERS_LABEL,
                fields=fields,
            )
        ]

    def _get_attribute_fields(self) -> List[EntityField]:
        """Build one entity field per additional attribute of the tenant.

        The attributes and their types are read from IDIRA when Pull
        Additional Attributes is 'Yes'. When they cannot be read, the
        reason is logged and only the standard fields are returned.

        Returns:
            List[EntityField]: Additional attribute fields.
        """
        configuration = self._get_configuration()
        helper = self.idira_helper
        if not helper.is_pull_attributes_enabled(configuration):
            return []
        schema = self._load_attributes(configuration)
        if not schema:
            return []
        fields = []
        for attribute in self._get_pull_attributes(schema, log_skipped=False):
            name = attribute[CONST.ATTRIBUTE_NAME_KEY]
            fields.append(
                EntityField(
                    name=CONST.ATTRIBUTE_FIELD_PREFIX + name,
                    label=CONST.ATTRIBUTE_FIELD_PREFIX + name,
                    type=EntityFieldType(
                        helper.get_attribute_field_type(attribute)
                    ),
                    description=CONST.ATTRIBUTE_FIELD_DESCRIPTION.format(
                        name=name
                    ),
                )
            )
        return fields

    def _check_entity(self, entity: str):
        """Check that the entity is Users.

        Args:
            entity (str): Entity name.

        Raises:
            PaloAltoNetworksIDIRAPluginException: Unsupported entity.
        """
        if entity == CONST.ENTITY_USERS:
            return
        message = CONST.ERR_PUL_05.format(
            entity=self.idira_helper.format_value(entity)
        )
        self.logger.error(message=f"{self.log_prefix}: {message}")
        raise PaloAltoNetworksIDIRAPluginException(message)

    def fetch_records(self, entity: str) -> List[Dict]:
        """Pull every user, with the additional attributes when enabled.

        Args:
            entity (str): Entity name.

        Returns:
            List[Dict]: One record per user.
        """
        self._check_entity(entity)
        configuration = self._get_configuration()
        try:
            attributes = self._resolve_attributes(configuration)
            records = self._pull_users(configuration, attributes)
        except PaloAltoNetworksIDIRAPluginException as error:
            self.logger.error(
                message=f"{self.log_prefix}: {CONST.ERR_PUL_01}",
                details=error.details or str(error),
            )
            raise
        except Exception as error:
            self._raise_unexpected_error(error, CONST.LOGGER_MSG_PULL)
        message = CONST.MSG_PULL_COMPLETE.format(count=len(records))
        self.logger.info(message=f"{self.log_prefix}: {message}")
        return records

    def _pull_users(
        self, configuration: Dict, attributes: List[Dict]
    ) -> List[Dict]:
        """Pull every page of users.

        Args:
            configuration (Dict): Configuration parameters.
            attributes (List[Dict]): Resolved additional attributes.

        Returns:
            List[Dict]: Records.
        """
        helper = self.idira_helper
        script = helper.build_select_script(
            helper.get_users_columns(attributes)
        )
        records = []
        for page, rows in helper.iter_redrock_pages(
            configuration,
            self._get_storage(),
            script,
            CONST.USERS_PAGE_SIZE,
            CONST.LOGGER_MSG_PULL_PAGE,
            sort_by=CONST.REDROCK_USERS_SORT_COLUMN,
        ):
            page_records, skipped = helper.build_records(rows, attributes)
            if skipped:
                message = CONST.ERR_PUL_04.format(count=skipped, page=page)
                self.logger.error(message=f"{self.log_prefix}: {message}")
            records.extend(page_records)
            info_msg = CONST.MSG_PAGE_FETCHED.format(
                count=len(page_records), page=page, total=len(records)
            )
            self.logger.info(message=f"{self.log_prefix}: {info_msg}")
        return records

    def update_records(
        self, entity: str, records: List[Dict]
    ) -> List[Dict]:
        """Return no updates; fetch_records already pulls every field.

        Cloud Exchange calls this method right after fetch_records in
        the same cycle. fetch_records pulls every user with every field,
        and no score is computed, so reading the users again would only
        double the IDIRA API calls.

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
            PaloAltoNetworksIDIRAPluginException: Always.
        """
        message = CONST.ERR_GEN_UNEXPECTED.format(
            logger_msg=logger_msg, error=error
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            details=traceback.format_exc(),
        )
        raise PaloAltoNetworksIDIRAPluginException(message)

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def get_actions(self) -> List[ActionWithoutParams]:
        """Get the supported actions.

        Returns:
            List[ActionWithoutParams]: 'Add to Role', 'Remove from Role',
                'Add/Remove Additional Attribute Value' and 'No Action'.
        """
        return [
            ActionWithoutParams(label=CONST.ACTION_LABELS[value], value=value)
            for value in CONST.SUPPORTED_ACTIONS
        ]

    def _load_static_roles(self) -> Optional[List[Dict]]:
        """Get the static roles without raising.

        Returns:
            Optional[List[Dict]]: Roles, or None when they cannot be read
                (E-ACT-13 is logged).
        """
        try:
            return self.idira_helper.list_static_roles(
                self._get_configuration(), self._get_storage()
            )
        except PaloAltoNetworksIDIRAPluginException as error:
            self.logger.error(
                message=f"{self.log_prefix}: {CONST.ERR_ACT_13}",
                details=error.details or str(error),
            )
        except Exception as error:
            message = CONST.ERR_GEN_UNEXPECTED.format(
                logger_msg=CONST.LOGGER_MSG_ROLES, error=error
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
        helper = self.idira_helper
        if action.value in CONST.ROLE_ACTIONS:
            return helper.build_role_action_params(
                action.value, self._load_static_roles()
            )
        if action.value == CONST.ACTION_ATTRIBUTE:
            return helper.build_attribute_action_params(
                self._load_attributes(self._get_configuration())
            )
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
        executed.

        Args:
            action (Action): Action to validate.

        Returns:
            ValidationResult: Validation result.
        """
        if action.value not in CONST.SUPPORTED_ACTIONS:
            return self._validation_failure(
                CONST.ERR_ACT_01.format(
                    action=self.idira_helper.format_value(action.value)
                ),
                CONST.RES_ACT_01,
            )
        label = self._get_action_label(action)
        if action.value != CONST.ACTION_NO_ACTION:
            try:
                if action.value in CONST.ROLE_ACTIONS:
                    result = self._validate_role_action(action)
                else:
                    result = self._validate_attribute_action(action, label)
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

    def _validate_role_action(
        self, action: Action
    ) -> Optional[ValidationResult]:
        """Validate Add to Role or Remove from Role.

        Args:
            action (Action): Action to validate.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        helper = self.idira_helper
        labels = CONST.PARAM_LABELS
        params = action.parameters or {}
        if result := helper.validate_parameter(
            labels[CONST.PARAM_USER_ID],
            params.get(CONST.PARAM_USER_ID),
            CONST.CONTEXT_ACTION,
            source_field=CONST.SOURCE_FIELD_REQUIRED,
        ):
            return result
        role_value = params.get(CONST.PARAM_ROLE)
        if result := helper.validate_parameter(
            labels[CONST.PARAM_ROLE],
            role_value,
            CONST.CONTEXT_ACTION,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        ):
            return result
        role_value = role_value.strip()
        roles = self._load_static_roles()
        if roles is None:
            return ValidationResult(success=False, message=CONST.ERR_ACT_13)
        is_create = (
            action.value == CONST.ACTION_ADD_TO_ROLE
            and role_value == CONST.CREATE_NEW_ROLE_VALUE
        )
        if not is_create:
            if self._find_role_by_id(roles, role_value) is None:
                return self._validation_failure(
                    CONST.ERR_ACT_03.format(
                        action_context=self._action_context(
                            self._get_action_label(action), False
                        ),
                        role=helper.format_value(role_value),
                    ),
                    CONST.RES_ACT_03,
                )
            return None
        return helper.validate_parameter(
            labels[CONST.PARAM_NEW_ROLE_NAME],
            params.get(CONST.PARAM_NEW_ROLE_NAME),
            CONST.CONTEXT_ACTION,
            check=helper.is_valid_role_name,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        )

    def _validate_attribute_action(
        self, action: Action, label: str
    ) -> Optional[ValidationResult]:
        """Validate Add/Remove Additional Attribute Value.

        Args:
            action (Action): Action to validate.
            label (str): Action label.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        helper = self.idira_helper
        labels = CONST.PARAM_LABELS
        params = action.parameters or {}
        operation = params.get(CONST.PARAM_ATTRIBUTE_ACTION)
        if result := helper.validate_parameter(
            labels[CONST.PARAM_ATTRIBUTE_ACTION],
            operation,
            CONST.CONTEXT_ACTION,
            allowed_values=CONST.ATTRIBUTE_OPERATIONS,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        ):
            return result
        if result := helper.validate_parameter(
            labels[CONST.PARAM_USER_ID],
            params.get(CONST.PARAM_USER_ID),
            CONST.CONTEXT_ACTION,
            source_field=CONST.SOURCE_FIELD_REQUIRED,
        ):
            return result
        name = params.get(CONST.PARAM_ATTRIBUTE)
        if result := helper.validate_parameter(
            labels[CONST.PARAM_ATTRIBUTE],
            name,
            CONST.CONTEXT_ACTION,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        ):
            return result
        try:
            schema = self._get_attributes(self._get_configuration())
        except PaloAltoNetworksIDIRAPluginException as error:
            self.logger.error(
                message=f"{self.log_prefix}: {CONST.ERR_PUL_02}",
                details=error.details or str(error),
            )
            return ValidationResult(success=False, message=CONST.ERR_PUL_02)
        attribute = helper.find_attribute(schema, name)
        if attribute is None:
            return self._validation_failure(
                CONST.ERR_ACT_10.format(
                    label=label, name=helper.format_value(name)
                ),
                CONST.RES_ACT_10,
            )
        if operation.strip() != CONST.ATTRIBUTE_OP_ADD:
            return None
        value = params.get(CONST.PARAM_VALUE)
        # Any type passes here, so that a static Value that is not a text
        # gets the type mismatch message (E-ACT-11) below.
        if result := helper.validate_parameter(
            labels[CONST.PARAM_VALUE],
            value,
            CONST.CONTEXT_ACTION,
            expected_type=object,
            source_field=CONST.SOURCE_FIELD_ALLOWED,
        ):
            return result
        if helper.is_source_value(value):
            return None
        return self._validate_attribute_value(
            label, attribute, value, text_only=True
        )

    def _validate_attribute_value(
        self,
        label: str,
        attribute: Dict,
        value: Any,
        text_only: bool = False,
    ) -> Optional[ValidationResult]:
        """Check a Value against the type of its attribute (E-ACT-11).

        Args:
            label (str): Action label.
            attribute (Dict): Attribute from GetSchema.
            value (Any): Value of the action.
            text_only (bool): Only a text is valid (a static Value, which
                Cloud Exchange always sends as text). A Source Field
                value keeps its record type, for example a datetime.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        helper = self.idira_helper
        attribute_type = attribute[CONST.ATTRIBUTE_TYPE_KEY]
        return helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_VALUE],
            value,
            CONST.CONTEXT_ACTION,
            expected_type=object,
            check=lambda item: (
                isinstance(item, str) or not text_only
            ) and helper.is_valid_action_value(item, attribute_type),
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
            resolution=CONST.RES_ACT_11.format(
                expected=helper.get_expected_format(attribute_type)
            ),
            message=CONST.ERR_ACT_11.format(
                label=label,
                value=helper.format_value(value),
                type=attribute_type,
                name=attribute[CONST.ATTRIBUTE_NAME_KEY],
            ),
        )

    def _validate_runtime_user_id(
        self, user_id: Any, label: str, is_revert: bool
    ) -> Optional[ValidationResult]:
        """Check the User ID of an action when it runs (E-ACT-06).

        Args:
            user_id (Any): User ID of the action.
            label (str): Action label.
            is_revert (bool): The action is reverted.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        helper = self.idira_helper
        return helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_USER_ID],
            user_id,
            CONST.CONTEXT_ACTION,
            check=helper.is_valid_user_id,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
            resolution=CONST.RES_ACT_06,
            message=CONST.ERR_ACT_06.format(
                action_context=self._action_context(label, is_revert),
                value=helper.format_value(user_id),
            ),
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
        by revert flag and action value, and the results are merged. The
        static roles are read at most once per call, for every group.

        Args:
            actions (List[Dict]): Actions as {'id', 'params'} entries.
            revert (bool): Revert the actions: 'Add to Role' removes the
                users from the role and 'Remove from Role' adds them
                back. The other actions cannot be reverted.

        Returns:
            ActionResult: success is always True; the failed action ids
                are listed in failed_action_ids.
        """
        helper = self.idira_helper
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
        self._reset_batch_roles()
        try:
            results = [
                self._execute_group_safely(part, value, is_revert)
                for (is_revert, value), part in groups.items()
            ]
        finally:
            self._reset_batch_roles()
        return self._merge_action_results(results)

    def _reset_batch_roles(self):
        """Forget the batch state of an execute_actions() call.

        Clears the static roles read for the call and the flag set when
        IDIRA could not be reached by a role action.
        """
        self._batch_roles = None
        self._batch_roles_loaded = False
        self._idira_unreachable = False

    def _get_batch_roles(self) -> Optional[List[Dict]]:
        """Get the static roles, read once per execute_actions() call.

        A failed read is not repeated either: every role group of the
        call then fails with E-ACT-13.

        Returns:
            Optional[List[Dict]]: Roles, or None when they cannot be read.
        """
        if not self._batch_roles_loaded:
            self._batch_roles = self._load_static_roles()
            self._batch_roles_loaded = True
        return self._batch_roles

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

    def _role_operation_text(
        self, text: str, label: str, is_revert: bool
    ) -> str:
        """Name the revert in the text of a role operation.

        Args:
            text (str): Role operation, for example "removing users from".
            label (str): Label of the action.
            is_revert (bool): The operation reverts the action.

        Returns:
            str: The text, prefixed with "reverting the action '<label>'
                by" for a revert.
        """
        if not is_revert:
            return text
        return CONST.REVERT_OPERATION_FORMAT.format(
            action_context=self._action_context(label, is_revert),
            operation=text,
        )

    def _role_members_text(
        self,
        operation: str,
        count: int,
        role: Dict,
        label: str,
        is_revert: bool,
    ) -> str:
        """Describe a role call, for the log messages.

        Args:
            operation (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE.
            count (int): Number of users of the call.
            role (Dict): {'id', 'name'} of the role.
            label (str): Action label.
            is_revert (bool): The call reverts the action.

        Returns:
            str: For example "removing 50 user(s) from the role 'X'".
        """
        return self._role_operation_text(
            CONST.LOGGER_MSG_ROLE_MEMBERS[operation].format(
                count=count, role=role[CONST.ROLE_NAME_KEY]
            ),
            label,
            is_revert,
        )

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
            self.idira_helper.get_action(actions[0])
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
                message, self.idira_helper.get_action_ids(actions)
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
        action_ids = self.idira_helper.get_action_ids(actions)
        if action_value == CONST.ACTION_NO_ACTION and not is_revert:
            message = CONST.DEBUG_NO_ACTION.format(count=len(actions))
            self.logger.debug(message=f"{self.log_prefix}: {message}")
            return self._build_action_result(message, [])
        if is_revert and action_value not in CONST.ROLE_ACTIONS:
            message = CONST.ERR_ACT_09.format(label=label, count=len(actions))
            if action_value == CONST.ACTION_ATTRIBUTE:
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    resolution=CONST.RES_ACT_09,
                )
            else:
                self.logger.error(message=f"{self.log_prefix}: {message}")
            return self._build_action_result(message, action_ids)
        if action_value in CONST.ROLE_ACTIONS:
            operation = (
                CONST.REVERT_OPERATION[action_value]
                if is_revert
                else action_value
            )
            return self._execute_role_actions(
                actions, label, operation, is_revert
            )
        if action_value == CONST.ACTION_ATTRIBUTE:
            return self._execute_attribute_actions(actions, label)
        message = CONST.ERR_ACT_01.format(
            action=self.idira_helper.format_value(action_value)
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            resolution=CONST.RES_ACT_01,
        )
        return self._build_action_result(message, action_ids)

    # ------------------------------------------------------------------
    # Role actions
    # ------------------------------------------------------------------
    def _execute_role_actions(
        self,
        actions: List[Dict],
        label: str,
        operation: str,
        is_revert: bool,
    ) -> ActionResult:
        """Add users to their roles, or remove them.

        Args:
            actions (List[Dict]): Role actions.
            label (str): Action label.
            operation (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE, already swapped for a revert.
            is_revert (bool): The actions are reverted.

        Returns:
            ActionResult: Result of the actions.
        """
        helper = self.idira_helper
        roles = self._get_batch_roles()
        if roles is None:
            return self._build_action_result(
                CONST.ERR_ACT_13, helper.get_action_ids(actions)
            )
        failed_ids = []
        succeeded_ids = set()
        messages = []
        # Create New Role is a role name only for a forward Add to Role
        # (create or reuse) and for a revert (find by name, never
        # create). A forward Remove from Role keeps 'create_new_role' as
        # a role ID, which is never listed, so it fails with E-ACT-03.
        by_name = is_revert or operation == CONST.ACTION_ADD_TO_ROLE
        not_sent = []
        for role_key, group in self._group_by_role(actions, by_name).items():
            if self._idira_unreachable:
                # A connection error, timeout, 429 or 5xx already used up
                # the retries; the other roles would wait the same way.
                not_sent.extend(group)
                continue
            messages.append(
                self._process_group_safely(
                    functools.partial(
                        self._execute_role_group,
                        group,
                        role_key,
                        roles,
                        operation,
                        label,
                        is_revert,
                        failed_ids,
                        succeeded_ids,
                    ),
                    group,
                    CONST.LOGGER_MSG_ROLE_GROUP.format(
                        action_context=self._action_context(label, is_revert),
                        role=helper.format_value(role_key[1]),
                    ),
                    failed_ids,
                    succeeded_ids,
                )
            )
        if not_sent:
            failed_ids.extend(helper.get_action_ids(not_sent))
            info_msg = CONST.MSG_ROLE_GROUPS_STOPPED.format(
                action_context=self._action_context(label, is_revert),
                count=len(not_sent),
            )
            self.logger.info(message=f"{self.log_prefix}: {info_msg}")
            messages.append(info_msg)
        return self._build_action_result(
            CONST.MSG_MESSAGE_SEPARATOR.join(messages), failed_ids
        )

    def _process_group_safely(
        self,
        process: Callable[[], str],
        actions: List[Dict],
        logger_msg: str,
        failed_ids: List[Any],
        succeeded_ids: Set[Any],
    ) -> str:
        """Run one role or attribute group, isolating unexpected errors.

        On an unexpected error, only the action ids of this group that
        have not succeeded are failed; the other groups still run.

        Args:
            process (Callable[[], str]): Runs the group and returns its
                summary.
            actions (List[Dict]): Actions of the group.
            logger_msg (str): Operation, used in the error message.
            failed_ids (List[Any]): Failed action ids; extended here.
            succeeded_ids (Set[Any]): Action ids that already succeeded.

        Returns:
            str: Summary of the group, or the logged error message.
        """
        try:
            return process()
        except Exception as error:
            message = CONST.ERR_GEN_UNEXPECTED.format(
                logger_msg=logger_msg, error=error
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=traceback.format_exc(),
            )
            failed_ids.extend(
                action_id
                for action_id in self.idira_helper.get_action_ids(actions)
                if action_id not in succeeded_ids
            )
            return message

    def _execute_role_group(
        self,
        actions: List[Dict],
        role_key: Tuple[str, Optional[str]],
        roles: List[Dict],
        operation: str,
        label: str,
        is_revert: bool,
        failed_ids: List[Any],
        succeeded_ids: Set[Any],
    ) -> str:
        """Resolve the role of a group, then add or remove its users.

        Args:
            actions (List[Dict]): Actions of the role.
            role_key (Tuple[str, Optional[str]]): Group key.
            roles (List[Dict]): Static roles; a created role is added.
            operation (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            failed_ids (List[Any]): Failed action ids; extended here.
            succeeded_ids (Set[Any]): Succeeded action ids; extended here.

        Returns:
            str: Summary of the role, or the logged error message.
        """
        role, error_message = self._resolve_role(
            role_key, roles, label, is_revert
        )
        if role is None:
            failed_ids.extend(self.idira_helper.get_action_ids(actions))
            return error_message
        return self._process_role_group(
            actions,
            role,
            operation,
            label,
            is_revert,
            failed_ids,
            succeeded_ids,
        )

    def _group_by_role(
        self, actions: List[Dict], by_name: bool
    ) -> Dict[Tuple[str, Optional[str]], List[Dict]]:
        """Group the role actions by selected role.

        Args:
            actions (List[Dict]): Role actions.
            by_name (bool): Key 'Create New Role' by New Role Name; when
                False it is kept as a role ID.

        Returns:
            Dict[Tuple[str, Optional[str]], List[Dict]]: Actions per
                (ROLE_GROUP_BY_ID, role ID) or (ROLE_GROUP_CREATE, New
                Role Name).
        """
        groups = {}
        for action_dict in actions:
            params = self.idira_helper.get_action_parameters(action_dict)
            role_value = self._as_text(params.get(CONST.PARAM_ROLE))
            if by_name and role_value == CONST.CREATE_NEW_ROLE_VALUE:
                key = (
                    CONST.ROLE_GROUP_CREATE,
                    self._as_text(params.get(CONST.PARAM_NEW_ROLE_NAME)),
                )
            else:
                key = (CONST.ROLE_GROUP_BY_ID, role_value)
            groups.setdefault(key, []).append(action_dict)
        return groups

    def _as_text(self, value: Any) -> Optional[str]:
        """Trim a text parameter.

        Args:
            value (Any): Parameter value.

        Returns:
            Optional[str]: Trimmed text, or None when it is not a text.
        """
        return value.strip() if isinstance(value, str) else None

    def _find_role_by_id(
        self, roles: List[Dict], role_id: Optional[str]
    ) -> Optional[Dict]:
        """Find a static role by ID.

        Args:
            roles (List[Dict]): Static roles.
            role_id (Optional[str]): Role ID.

        Returns:
            Optional[Dict]: The role, or None when it is not listed.
        """
        if not role_id:
            return None
        for role in roles:
            if role[CONST.ROLE_ID_KEY].lower() == role_id.lower():
                return role
        return None

    def _find_role_by_name(
        self, roles: List[Dict], name: str
    ) -> Optional[Dict]:
        """Find a static role by name, exact match first.

        Args:
            roles (List[Dict]): Static roles.
            name (str): Role name.

        Returns:
            Optional[Dict]: The role, or None when it is not listed.
        """
        for role in roles:
            if role[CONST.ROLE_NAME_KEY] == name:
                return role
        for role in roles:
            if role[CONST.ROLE_NAME_KEY].lower() == name.lower():
                return role
        return None

    def _resolve_role(
        self,
        role_key: Tuple[str, Optional[str]],
        roles: List[Dict],
        label: str,
        is_revert: bool,
    ) -> Tuple[Optional[Dict], Optional[str]]:
        """Resolve the role of a group, creating it when requested.

        A ROLE_GROUP_CREATE key reaches this method only for a forward
        Add to Role or a revert (see _execute_role_actions()); a revert
        never creates a role.

        Args:
            role_key (Tuple[str, Optional[str]]): Group key.
            roles (List[Dict]): Static roles; a created role is added.
            label (str): Action label.
            is_revert (bool): The actions are reverted.

        Returns:
            Tuple[Optional[Dict], Optional[str]]: The role, or None and
                the logged error message.
        """
        helper = self.idira_helper
        kind, value = role_key
        if kind == CONST.ROLE_GROUP_BY_ID:
            role = self._find_role_by_id(roles, value)
            if role:
                return role, None
            return None, self._log_role_not_found(label, is_revert, value)
        if result := helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_NEW_ROLE_NAME],
            value,
            CONST.CONTEXT_ACTION,
            check=helper.is_valid_role_name,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        ):
            return None, result.message
        role = self._find_role_by_name(roles, value)
        if role:
            if not is_revert:
                info_msg = CONST.MSG_ROLE_REUSED.format(
                    name=role[CONST.ROLE_NAME_KEY], label=label
                )
                self.logger.info(message=f"{self.log_prefix}: {info_msg}")
            return role, None
        if is_revert:
            return None, self._log_role_not_found(label, is_revert, value)
        return self._create_role(value, label, roles)

    def _log_role_not_found(
        self, label: str, is_revert: bool, role: Any
    ) -> str:
        """Log that a role is missing or not static (E-ACT-03).

        Args:
            label (str): Action label.
            is_revert (bool): The action is reverted.
            role (Any): Role name or ID.

        Returns:
            str: Logged message.
        """
        message = CONST.ERR_ACT_03.format(
            action_context=self._action_context(label, is_revert),
            role=self.idira_helper.format_value(role),
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            resolution=CONST.RES_ACT_03,
        )
        return message

    def _create_role(
        self, name: str, label: str, roles: List[Dict]
    ) -> Tuple[Optional[Dict], Optional[str]]:
        """Create a static role and read its ID.

        Args:
            name (str): New Role Name.
            label (str): Action label.
            roles (List[Dict]): Static roles; the new role is added.

        Returns:
            Tuple[Optional[Dict], Optional[str]]: The role, or None and
                the logged error message.
        """
        helper = self.idira_helper
        configuration = self._get_configuration()
        storage = self._get_storage()
        role_name = helper.format_value(name)
        try:
            helper.create_role(configuration, storage, name)
            role_id = helper.find_role_by_name(configuration, storage, name)
        except PaloAltoNetworksIDIRAPluginException as error:
            if error.message_id == CONST.MSG_ID_UNAUTHORIZED:
                message = CONST.ERR_ACT_12.format(
                    action_context=self._action_context(label, False)
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=error.details,
                    resolution=CONST.RES_ACT_12.format(
                        right=CONST.RIGHT_ROLE_MANAGEMENT
                    ),
                )
                return None, message
            message = CONST.ERR_ACT_04.format(name=role_name)
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=error.details or str(error),
            )
            return None, message
        if not role_id:
            message = CONST.ERR_ACT_04.format(name=role_name)
            self.logger.error(message=f"{self.log_prefix}: {message}")
            return None, message
        role = {CONST.ROLE_ID_KEY: role_id, CONST.ROLE_NAME_KEY: name}
        roles.append(role)
        info_msg = CONST.MSG_ROLE_CREATED.format(name=role_name)
        self.logger.info(message=f"{self.log_prefix}: {info_msg}")
        return role, None

    def _collect_users(
        self,
        actions: List[Dict],
        label: str,
        is_revert: bool,
        failed_ids: List[Any],
    ) -> Tuple[Dict[str, Dict], int]:
        """Collect the valid User IDs of a group of actions.

        Args:
            actions (List[Dict]): Actions of the group.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            failed_ids (List[Any]): Failed action ids; actions with an
                invalid User ID are added (E-ACT-06).

        Returns:
            Tuple[Dict[str, Dict], int]: Users per lower-case ID, each
                with its ID and action ids, in action order; and the
                number of actions with an invalid User ID.
        """
        helper = self.idira_helper
        users = {}
        invalid_count = 0
        for action_dict in actions:
            action_id = action_dict.get(CONST.ACTION_ID_KEY)
            user_id = helper.extract_user_id(
                helper.get_action_parameters(action_dict).get(
                    CONST.PARAM_USER_ID
                )
            )
            if self._validate_runtime_user_id(user_id, label, is_revert):
                failed_ids.append(action_id)
                invalid_count += 1
                continue
            entry = users.setdefault(
                user_id.lower(),
                {CONST.ENTRY_USER_ID: user_id, CONST.ENTRY_ACTION_IDS: []},
            )
            entry[CONST.ENTRY_ACTION_IDS].append(action_id)
        return users, invalid_count

    def _lookup_users(
        self,
        keys: List[str],
        users: Dict[str, Dict],
        label: str,
        is_revert: bool,
        status: Dict[str, bool],
    ) -> List[str]:
        """Look up a slice of users; mark the missing ones as failed.

        Args:
            keys (List[str]): Lower-case user IDs of the slice.
            users (Dict[str, Dict]): Users per lower-case ID.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            status (Dict[str, bool]): Outcome per user; users that are
                not found, or the whole slice when the lookup fails, are
                set to False.

        Returns:
            List[str]: Keys of the users that exist, in slice order.
        """
        helper = self.idira_helper
        user_ids = [users[key][CONST.ENTRY_USER_ID] for key in keys]
        try:
            found = helper.lookup_user_ids(
                self._get_configuration(), self._get_storage(), user_ids, label
            )
        except PaloAltoNetworksIDIRAPluginException as error:
            # The error was logged by api_helper; the slice fails. On a
            # connection error, timeout, 429 or 5xx the other slices are
            # not sent, as they would wait through the same retries.
            for key in keys:
                status[key] = False
            if error.is_transport_error:
                self._idira_unreachable = True
            return []
        missing = [key for key in keys if key not in found]
        if missing:
            self._log_users_not_found(label, is_revert, missing, users)
            for key in missing:
                status[key] = False
        return [key for key in keys if key in found]

    def _log_users_not_found(
        self,
        label: str,
        is_revert: bool,
        keys: List[str],
        users: Dict[str, Dict],
    ):
        """Log the users that do not exist in IDIRA (E-ACT-05).

        Args:
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            keys (List[str]): Lower-case IDs of the users.
            users (Dict[str, Dict]): Users per lower-case ID.
        """
        message = CONST.ERR_ACT_05.format(
            action_context=self._action_context(label, is_revert),
            count=len(keys),
        )
        self.logger.error(
            message=f"{self.log_prefix}: {message}",
            details=json.dumps(
                {
                    CONST.DETAILS_IDS_KEY: [
                        users[key][CONST.ENTRY_USER_ID] for key in keys
                    ]
                }
            ),
            resolution=CONST.RES_ACT_05,
        )

    def _process_role_group(
        self,
        actions: List[Dict],
        role: Dict,
        operation: str,
        label: str,
        is_revert: bool,
        failed_ids: List[Any],
        succeeded_ids: Set[Any],
    ) -> str:
        """Add or remove the users of one role, in slices.

        Args:
            actions (List[Dict]): Actions of the role.
            role (Dict): {'id', 'name'} of the role.
            operation (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE, already swapped for a revert.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            failed_ids (List[Any]): Failed action ids; extended here.
            succeeded_ids (Set[Any]): Succeeded action ids; extended
                after each slice.

        Returns:
            str: Summary of the role, also logged.
        """
        helper = self.idira_helper
        users, invalid_count = self._collect_users(
            actions, label, is_revert, failed_ids
        )
        status = {}
        stop = False
        for keys in helper.chunk(list(users), CONST.ACTION_BATCH_SIZE):
            if stop:
                if self._idira_unreachable:
                    info_msg = CONST.MSG_ROLE_STOPPED.format(
                        action_context=self._action_context(label, is_revert),
                        role=role[CONST.ROLE_NAME_KEY],
                    )
                    self.logger.info(message=f"{self.log_prefix}: {info_msg}")
                break
            try:
                stop = self._process_role_slice(
                    keys, users, role, operation, label, is_revert, status
                )
            except Exception as error:
                message = CONST.ERR_GEN_UNEXPECTED.format(
                    logger_msg=self._role_members_text(
                        operation, len(keys), role, label, is_revert
                    ),
                    error=error,
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=traceback.format_exc(),
                )
            succeeded_ids.update(
                action_id
                for key in keys
                if status.get(key)
                for action_id in users[key][CONST.ENTRY_ACTION_IDS]
            )
        succeeded = 0
        # '<m> user(s) were skipped' counts action entries: every skipped
        # action id counts once, also when one user has several actions.
        skipped = invalid_count
        failed_user_ids = []
        for key, entry in users.items():
            if status.get(key):
                succeeded += 1
            else:
                failed_ids.extend(entry[CONST.ENTRY_ACTION_IDS])
                skipped += len(entry[CONST.ENTRY_ACTION_IDS])
                failed_user_ids.append(entry[CONST.ENTRY_USER_ID])
        if is_revert:
            # REVERT_OPERATION swaps back to the action that is reverted.
            message = CONST.MSG_ROLE_REVERT_SUMMARY[
                CONST.REVERT_OPERATION[operation]
            ].format(
                label=label,
                count=succeeded,
                role=role[CONST.ROLE_NAME_KEY],
                skipped=skipped,
            )
        else:
            message = CONST.MSG_ROLE_SUMMARY[operation].format(
                count=succeeded,
                role=role[CONST.ROLE_NAME_KEY],
                skipped=skipped,
            )
        self._log_summary(message, failed_user_ids)
        return message

    def _process_role_slice(
        self,
        keys: List[str],
        users: Dict[str, Dict],
        role: Dict,
        operation: str,
        label: str,
        is_revert: bool,
        status: Dict[str, bool],
    ) -> bool:
        """Look up a slice of users and send the confirmed ones.

        Args:
            keys (List[str]): Lower-case user IDs of the slice.
            users (Dict[str, Dict]): Users per lower-case ID.
            role (Dict): {'id', 'name'} of the role.
            operation (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            status (Dict[str, bool]): Outcome per user; updated here.

        Returns:
            bool: True when the remaining slices must not be sent (the
                role is read-only, the right is missing or IDIRA cannot
                be reached).
        """
        confirmed = self._lookup_users(keys, users, label, is_revert, status)
        if not confirmed:
            return self._idira_unreachable
        try:
            self.idira_helper.update_role_members(
                self._get_configuration(),
                self._get_storage(),
                operation,
                role,
                [users[key][CONST.ENTRY_USER_ID] for key in confirmed],
                self._role_members_text(
                    operation, len(confirmed), role, label, is_revert
                ),
            )
        except PaloAltoNetworksIDIRAPluginException as error:
            if error.message_id == CONST.MSG_ID_PRINCIPAL_UNKNOWN:
                if len(confirmed) == 1:
                    # The slice is this one user: nothing to send again.
                    status[confirmed[0]] = False
                    self._log_users_not_found(
                        label, is_revert, confirmed, users
                    )
                    return False
                return self._send_role_users_one_by_one(
                    confirmed,
                    users,
                    role,
                    operation,
                    label,
                    is_revert,
                    status,
                )
            for key in confirmed:
                status[key] = False
            return self._log_role_error(
                error, role, operation, label, is_revert, len(confirmed)
            )
        for key in confirmed:
            status[key] = True
        return False

    def _send_role_users_one_by_one(
        self,
        keys: List[str],
        users: Dict[str, Dict],
        role: Dict,
        operation: str,
        label: str,
        is_revert: bool,
        status: Dict[str, bool],
    ) -> bool:
        """Send each user of a rejected slice on its own.

        IDIRA rejects a whole slice when one user is unknown
        (_I18N_PrincipalUnknown), for example a user deleted after the
        lookup. Only the users rejected on their own fail (E-ACT-05).

        Args:
            keys (List[str]): Lower-case user IDs confirmed by the lookup.
            users (Dict[str, Dict]): Users per lower-case ID.
            role (Dict): {'id', 'name'} of the role.
            operation (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE.
            label (str): Action label.
            is_revert (bool): The actions are reverted.
            status (Dict[str, bool]): Outcome per user; updated here.

        Returns:
            bool: True when the remaining slices must not be sent.
        """
        info_msg = (
            CONST.MSG_PRINCIPAL_FALLBACK_REVERT
            if is_revert
            else CONST.MSG_PRINCIPAL_FALLBACK
        ).format(
            count=len(keys), role=role[CONST.ROLE_NAME_KEY], label=label
        )
        self.logger.info(message=f"{self.log_prefix}: {info_msg}")
        unknown = []
        stop = False
        for key in keys:
            if stop:
                status[key] = False
                continue
            try:
                self.idira_helper.update_role_members(
                    self._get_configuration(),
                    self._get_storage(),
                    operation,
                    role,
                    [users[key][CONST.ENTRY_USER_ID]],
                    self._role_members_text(
                        operation, 1, role, label, is_revert
                    ),
                )
                status[key] = True
            except PaloAltoNetworksIDIRAPluginException as error:
                status[key] = False
                if error.message_id == CONST.MSG_ID_PRINCIPAL_UNKNOWN:
                    unknown.append(key)
                else:
                    stop = self._log_role_error(
                        error, role, operation, label, is_revert, 1
                    )
        if unknown:
            self._log_users_not_found(label, is_revert, unknown, users)
        return stop

    def _log_role_error(
        self,
        error: PaloAltoNetworksIDIRAPluginException,
        role: Dict,
        operation: str,
        label: str,
        is_revert: bool,
        count: int,
    ) -> bool:
        """Log a failed role call by its IDIRA MessageID.

        Transport and HTTP errors were already logged by api_helper.

        Args:
            error (PaloAltoNetworksIDIRAPluginException): Error.
            role (Dict): {'id', 'name'} of the role.
            operation (str): ACTION_ADD_TO_ROLE or
                ACTION_REMOVE_FROM_ROLE.
            label (str): Action label.
            is_revert (bool): The call reverts the action.
            count (int): Number of users of the failed call.

        Returns:
            bool: True when the other slices of the role must not be
                sent (read-only role, missing right, or IDIRA cannot be
                reached).
        """
        if error.is_transport_error:
            # Logged by api_helper (E-API-01/02/03). The other slices
            # would each wait through the same retries.
            self._idira_unreachable = True
            return True
        if error.message_id == CONST.MSG_ID_READ_ONLY_ROLE:
            self._log_role_not_found(
                label, is_revert, role[CONST.ROLE_NAME_KEY]
            )
            return True
        if error.message_id == CONST.MSG_ID_UNAUTHORIZED:
            message = CONST.ERR_ACT_12.format(
                action_context=self._action_context(label, is_revert)
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=error.details,
                resolution=CONST.RES_ACT_12.format(
                    right=CONST.RIGHT_ROLE_MANAGEMENT
                ),
            )
            return True
        if error.api_message is not None:
            message = CONST.ERR_ACT_07.format(
                operation=self._role_operation_text(
                    CONST.ROLE_OPERATION_TEXT[operation], label, is_revert
                ),
                role=role[CONST.ROLE_NAME_KEY],
                count=count,
                api_message=error.api_message,
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                details=error.details,
            )
        return False

    # ------------------------------------------------------------------
    # Additional attribute action
    # ------------------------------------------------------------------
    def _execute_attribute_actions(
        self, actions: List[Dict], label: str
    ) -> ActionResult:
        """Set or clear additional attributes of users.

        Args:
            actions (List[Dict]): Attribute actions.
            label (str): Action label.

        Returns:
            ActionResult: Result of the actions.
        """
        helper = self.idira_helper
        try:
            schema = self._get_attributes(self._get_configuration())
        except PaloAltoNetworksIDIRAPluginException as error:
            self.logger.error(
                message=f"{self.log_prefix}: {CONST.ERR_PUL_02}",
                details=error.details or str(error),
            )
            return self._build_action_result(
                CONST.ERR_PUL_02, helper.get_action_ids(actions)
            )
        groups = {}
        for action_dict in actions:
            params = helper.get_action_parameters(action_dict)
            key = (
                self._as_text(params.get(CONST.PARAM_ATTRIBUTE)),
                self._as_text(params.get(CONST.PARAM_ATTRIBUTE_ACTION)),
            )
            groups.setdefault(key, []).append(action_dict)
        failed_ids = []
        succeeded_ids = set()
        messages = [
            self._process_group_safely(
                functools.partial(
                    self._process_attribute_group,
                    group,
                    schema,
                    name,
                    operation,
                    label,
                    failed_ids,
                    succeeded_ids,
                ),
                group,
                CONST.LOGGER_MSG_ATTRIBUTE_GROUP.format(
                    label=label, name=helper.format_value(name)
                ),
                failed_ids,
                succeeded_ids,
            )
            for (name, operation), group in groups.items()
        ]
        return self._build_action_result(
            CONST.MSG_MESSAGE_SEPARATOR.join(messages), failed_ids
        )

    def _process_attribute_group(
        self,
        actions: List[Dict],
        schema: List[Dict],
        name: Optional[str],
        operation: Optional[str],
        label: str,
        failed_ids: List[Any],
        succeeded_ids: Set[Any],
    ) -> str:
        """Set or clear one attribute for the users of a group.

        Args:
            actions (List[Dict]): Actions of the group.
            schema (List[Dict]): Attributes from GetSchema.
            name (Optional[str]): Attribute name.
            operation (Optional[str]): ATTRIBUTE_OP_ADD or
                ATTRIBUTE_OP_REMOVE.
            label (str): Action label.
            failed_ids (List[Any]): Failed action ids; extended here.
            succeeded_ids (Set[Any]): Succeeded action ids; extended as
                each value is written.

        Returns:
            str: Summary of the group, or the error message.
        """
        helper = self.idira_helper
        action_ids = helper.get_action_ids(actions)
        if result := helper.validate_parameter(
            CONST.PARAM_LABELS[CONST.PARAM_ATTRIBUTE_ACTION],
            operation,
            CONST.CONTEXT_ACTION,
            allowed_values=CONST.ATTRIBUTE_OPERATIONS,
            source_field=CONST.SOURCE_FIELD_FORBIDDEN,
        ):
            failed_ids.extend(action_ids)
            return result.message
        attribute = helper.find_attribute(schema, name)
        if attribute is None:
            message = CONST.ERR_ACT_10.format(
                label=label, name=helper.format_value(name)
            )
            self.logger.error(
                message=f"{self.log_prefix}: {message}",
                resolution=CONST.RES_ACT_10,
            )
            failed_ids.extend(action_ids)
            return message
        entries, users, invalid_count = self._collect_attribute_entries(
            actions, attribute, operation, label, failed_ids
        )
        succeeded, written = self._write_attribute_entries(
            entries, users, attribute, label, succeeded_ids
        )
        failed_user_ids = []
        for index, entry in enumerate(entries):
            if index not in written:
                failed_ids.append(entry[CONST.ENTRY_ACTION_ID])
                if entry[CONST.ENTRY_USER_ID] not in failed_user_ids:
                    failed_user_ids.append(entry[CONST.ENTRY_USER_ID])
        # '<m> user(s) were skipped' counts action entries: every skipped
        # action id counts once, also when one user has several actions.
        message = CONST.MSG_ATTRIBUTE_SUMMARY[operation].format(
            name=attribute[CONST.ATTRIBUTE_NAME_KEY],
            count=len(succeeded),
            skipped=invalid_count + len(entries) - len(written),
        )
        self._log_summary(message, failed_user_ids)
        return message

    def _log_summary(self, message: str, failed_user_ids: List[str]):
        """Log the summary of a role or attribute group.

        Args:
            message (str): Summary message.
            failed_user_ids (List[str]): IDs of the users that were not
                updated; added to the details when there are any. Users
                with an invalid User ID are logged separately (E-ACT-06).
        """
        if not failed_user_ids:
            self.logger.info(message=f"{self.log_prefix}: {message}")
            return
        self.logger.info(
            message=f"{self.log_prefix}: {message}",
            details=json.dumps(
                {CONST.DETAILS_FAILED_IDS_KEY: failed_user_ids}
            ),
        )

    def _collect_attribute_entries(
        self,
        actions: List[Dict],
        attribute: Dict,
        operation: str,
        label: str,
        failed_ids: List[Any],
    ) -> Tuple[List[Dict], Dict[str, Dict], int]:
        """Check the User ID and Value of each attribute action.

        Args:
            actions (List[Dict]): Actions of the group.
            attribute (Dict): Attribute from GetSchema.
            operation (str): ATTRIBUTE_OP_ADD or ATTRIBUTE_OP_REMOVE.
            label (str): Action label.
            failed_ids (List[Any]): Failed action ids; actions with an
                invalid User ID (E-ACT-06) or Value (E-ACT-11) are added.

        Returns:
            Tuple[List[Dict], Dict[str, Dict], int]: Valid entries in
                action order (user, action id, value to send), the users
                of those entries per lower-case ID, and the number of
                actions skipped because of an invalid User ID or Value.
        """
        helper = self.idira_helper
        entries = []
        users = {}
        invalid_count = 0
        for action_dict in actions:
            action_id = action_dict.get(CONST.ACTION_ID_KEY)
            params = helper.get_action_parameters(action_dict)
            user_id = helper.extract_user_id(params.get(CONST.PARAM_USER_ID))
            if self._validate_runtime_user_id(user_id, label, False):
                failed_ids.append(action_id)
                invalid_count += 1
                continue
            key = user_id.lower()
            value = CONST.ATTRIBUTE_CLEAR_VALUE
            if operation == CONST.ATTRIBUTE_OP_ADD:
                raw_value = params.get(CONST.PARAM_VALUE)
                if self._validate_attribute_value(
                    label, attribute, raw_value
                ):
                    failed_ids.append(action_id)
                    invalid_count += 1
                    continue
                value = helper.coerce_action_value(
                    raw_value, attribute[CONST.ATTRIBUTE_TYPE_KEY]
                )
            entries.append(
                {
                    CONST.ENTRY_KEY: key,
                    CONST.ENTRY_USER_ID: user_id,
                    CONST.ENTRY_ACTION_ID: action_id,
                    CONST.ENTRY_VALUE: value,
                }
            )
            users.setdefault(
                key,
                {CONST.ENTRY_USER_ID: user_id, CONST.ENTRY_ACTION_IDS: []},
            )[CONST.ENTRY_ACTION_IDS].append(action_id)
        return entries, users, invalid_count

    def _write_attribute_entries(
        self,
        entries: List[Dict],
        users: Dict[str, Dict],
        attribute: Dict,
        label: str,
        succeeded_ids: Set[Any],
    ) -> Tuple[Set[str], Set[int]]:
        """Look up the users in slices and write their attribute values.

        Entries of the same user are written in action order, so the
        last value wins.

        Args:
            entries (List[Dict]): Valid entries, in action order.
            users (Dict[str, Dict]): Users per lower-case ID.
            attribute (Dict): Attribute from GetSchema.
            label (str): Action label.
            succeeded_ids (Set[Any]): Succeeded action ids; extended here.

        Returns:
            Tuple[Set[str], Set[int]]: Users with at least one value
                written, and the indexes of the written entries.
        """
        succeeded = set()
        written = set()
        stop = False
        for keys in self.idira_helper.chunk(
            list(users), CONST.ACTION_BATCH_SIZE
        ):
            if stop:
                break
            try:
                confirmed = set(
                    self._lookup_users(keys, users, label, False, {})
                )
                for index, entry in enumerate(entries):
                    if entry[CONST.ENTRY_KEY] not in confirmed:
                        continue
                    is_written, stop = self._set_attribute_value(
                        entry, attribute, label
                    )
                    if is_written:
                        written.add(index)
                        succeeded.add(entry[CONST.ENTRY_KEY])
                        succeeded_ids.add(entry[CONST.ENTRY_ACTION_ID])
                    if stop:
                        break
            except Exception as error:
                message = CONST.ERR_GEN_UNEXPECTED.format(
                    logger_msg=CONST.LOGGER_MSG_EXECUTE_ACTION.format(
                        label=label
                    ),
                    error=error,
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=traceback.format_exc(),
                )
        return succeeded, written

    def _set_attribute_value(
        self, entry: Dict, attribute: Dict, label: str
    ) -> Tuple[bool, bool]:
        """Write the attribute value of one entry.

        Args:
            entry (Dict): Entry with the user ID and the value.
            attribute (Dict): Attribute from GetSchema.
            label (str): Action label.

        Returns:
            Tuple[bool, bool]: Whether the value was written, and whether
                the other entries must not be sent (the attribute is
                gone, the right is missing, or IDIRA could not be reached
                after the retries).
        """
        name = attribute[CONST.ATTRIBUTE_NAME_KEY]
        try:
            self.idira_helper.set_attribute(
                self._get_configuration(),
                self._get_storage(),
                entry[CONST.ENTRY_USER_ID],
                name,
                entry[CONST.ENTRY_VALUE],
            )
            return True, False
        except PaloAltoNetworksIDIRAPluginException as error:
            if error.message_id == CONST.MSG_ID_UI_STORAGE:
                message = CONST.ERR_ACT_10.format(label=label, name=name)
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=error.details,
                    resolution=CONST.RES_ACT_10,
                )
                return False, True
            if error.message_id == CONST.MSG_ID_UNAUTHORIZED:
                message = CONST.ERR_ACT_12.format(
                    action_context=self._action_context(label, False)
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=error.details,
                    resolution=CONST.RES_ACT_12.format(
                        right=CONST.RIGHT_USER_MANAGEMENT
                    ),
                )
                return False, True
            if error.is_transport_error:
                # Logged by api_helper (E-API-01/02/03). The other users
                # would each wait through the same retries.
                info_msg = CONST.MSG_ATTRIBUTE_STOPPED.format(
                    name=name, label=label
                )
                self.logger.info(message=f"{self.log_prefix}: {info_msg}")
                return False, True
            if error.api_message is not None:
                message = CONST.ERR_ACT_08.format(
                    name=name,
                    user_id=entry[CONST.ENTRY_USER_ID],
                    api_message=error.api_message,
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {message}",
                    details=error.details,
                    resolution=CONST.RES_ACT_08.format(
                        type=attribute[CONST.ATTRIBUTE_TYPE_KEY]
                    ),
                )
            return False, False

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
        self.idira_helper.log_error(message, resolution=resolution)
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
        helper = self.idira_helper
        labels = CONST.CONFIG_LABELS
        context = CONST.CONTEXT_CONFIGURATION
        # The Tenant URL is not checked for a scheme or a host: a wrong
        # URL fails the token request, which logs the error returned
        # with a resolution about the Tenant URL, Username and Password.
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
        if result := self._validate_attribute_parameters(configuration):
            return result
        if result := self._validate_required_field_in_entity_mappings():
            return result
        return self._validate_auth_params(configuration)

    def _validate_attribute_parameters(
        self, configuration: Dict
    ) -> Optional[ValidationResult]:
        """Validate Pull Additional Attributes.

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            Optional[ValidationResult]: Failure, or None when valid.
        """
        helper = self.idira_helper
        labels = CONST.CONFIG_LABELS
        pull_value = configuration.get(CONST.CONFIG_PULL_ADDITIONAL_ATTRIBUTES)
        if pull_value is None:
            pull_value = CONST.PULL_NO
        if result := helper.validate_parameter(
            labels[CONST.CONFIG_PULL_ADDITIONAL_ATTRIBUTES],
            pull_value,
            CONST.CONTEXT_CONFIGURATION,
            allowed_values=CONST.PULL_VALUES,
            resolution=CONST.RES_VAL_04,
            message=CONST.ERR_VAL_04,
        ):
            return result
        return None

    def _validate_auth_params(self, configuration: Dict) -> ValidationResult:
        """Check the credentials, the token and the user read access.

        A fresh token is requested; every call is sent once, without
        retry and without the token cache.

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            ValidationResult: Validation result.
        """
        helper = self.idira_helper
        try:
            access_token, _ = helper.request_token(
                configuration, is_validation=True
            )
            try:
                helper.get_user_info(configuration, access_token)
            except PaloAltoNetworksIDIRAPluginException as error:
                self.logger.error(
                    message=f"{self.log_prefix}: {CONST.ERR_VAL_07}",
                    details=error.details or str(error),
                    resolution=CONST.RES_VAL_07,
                )
                return ValidationResult(
                    success=False, message=CONST.ERR_VAL_07
                )
            if not helper.count_users(configuration, access_token):
                return self._validation_failure(
                    CONST.ERR_VAL_08, CONST.RES_VAL_08
                )
        except PaloAltoNetworksIDIRAPluginException as error:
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
