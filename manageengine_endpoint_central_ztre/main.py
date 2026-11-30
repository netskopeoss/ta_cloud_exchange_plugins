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

CRE ManageEngine Endpoint Central Plugin.
"""

import time
import traceback
from typing import Any, Dict, List, Optional, Tuple

from netskope.integrations.crev2.models import Action, ActionWithoutParams
from netskope.integrations.crev2.plugin_base import (
    ActionResult,
    Entity,
    EntityField,
    EntityFieldType,
    PluginBase,
    ValidationResult,
)
from netskope.integrations.crev2.utils import get_latest_values

from .utils.constants import (
    ACTION,
    ACTION_DEVICE_GROUP,
    ACTION_GROUP_TYPES,
    ACTION_ISOLATE,
    ACTION_LABELS,
    ACTION_NO_ACTION,
    ACTION_PARAM_LABELS,
    ACTION_REMOVE_CUSTOM_FIELD,
    ACTION_UPSERT_CUSTOM_FIELD,
    ACTION_USER_GROUP,
    ADDITIONAL_DETAIL_VALUES,
    ALLOWED_REGIONS,
    BOOLEAN_FALSE_VALUES,
    BOOLEAN_RESET_EMPTY_MESSAGE,
    BOOLEAN_TRUE_VALUES,
    BOOLEAN_VALUE_MESSAGE,
    CATEGORY_FIELDS,
    CONFIG_ADDITIONAL_DETAILS,
    CONFIG_AUTH_CODE,
    CONFIG_FIELD_LABELS,
    CONFIG_CLIENT_ID,
    CONFIG_CLIENT_SECRET,
    CONFIG_CUSTOM_ACCOUNTS_URL,
    CONFIG_CUSTOM_BASE_URL,
    CONFIG_LIVE_ONLY,
    CONFIG_REGION,
    CONFIG_CONFIGURE_PAGINATION_LIMITS,
    CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE,
    CONFIG_VULNERABILITY_PULL_PAGE_SIZE,
    CONFIGURATION,
    CORE_ENTITY_FIELDS,
    CREATE_NEW_FIELD_LABEL,
    CREATE_NEW_FIELD_VALUE,
    CREATE_NEW_GROUP_LABEL,
    CREATE_NEW_GROUP_VALUE,
    CUSTOM_FIELD_BATCH_SIZE,
    CUSTOM_FIELDS_ENDPOINT,
    CUSTOM_FIELD_CHOICES_ERROR_MESSAGE,
    CUSTOM_FIELD_CHOICES_ERROR_RESOLUTION,
    CUSTOM_FIELD_GONE_MESSAGE,
    CUSTOM_FIELD_NO_DEFAULT_MESSAGE,
    CUSTOM_FIELD_NO_VALUE_SENTINEL,
    CUSTOM_FIELD_REVERT_NOT_SUPPORTED_MESSAGE,
    CUSTOM_REGION_VALUE,
    DATA_TYPE_BOOLEAN,
    DATA_TYPE_INTEGER,
    DATA_TYPES,
    DATA_TYPE_MESSAGE,
    DETAIL_CUSTOM_FIELDS,
    DETAIL_EDR,
    DETAIL_FIREWALL,
    DETAIL_LABELS,
    DETAIL_MISCONFIGURATIONS,
    DETAIL_PATCH_COMPLIANCE,
    DETAIL_PROHIBITED_SOFTWARE,
    DETAIL_USER_DETAILS,
    DETAIL_VULNERABILITIES,
    DEVICES_ENTITY,
    EDR_DEVICE_FIELD_MAPPING,
    EDR_DEVICES_ENDPOINT,
    ENTITY_FIELD_SPECS,
    FIELD_CUSTOM_FIELDS,
    FIELD_NAME_CHARS_MESSAGE,
    FIELD_NAME_LENGTH_MESSAGE,
    FIELD_RESOURCE_ID,
    FIREWALL_ENDPOINT,
    HOST_MISCONFIGURATIONS_ENDPOINT,
    HOST_VULNERABILITIES_ENDPOINT,
    FIELD_SERIAL_NUMBER,
    FIREWALL_FIELD_MAPPING,
    FORBIDDEN_GROUP_NAME_CHARS,
    GROUP_EXISTS_MESSAGE,
    GROUP_MEMBER_BATCH_SIZE,
    GROUP_CHOICES_ERROR_MESSAGE,
    GROUP_CHOICES_ERROR_RESOLUTION,
    GROUP_NAME_CHARS_MESSAGE,
    GROUP_NAME_EMPTY_MESSAGE,
    GROUP_NAME_LENGTH_MESSAGE,
    GROUP_OPERATION_ADD,
    GROUP_OPERATIONS,
    GROUP_TYPE_MISMATCH_MESSAGE,
    ID_FORMAT_MESSAGE,
    INVALID_OPERATION_MESSAGE,
    INVALID_TARGET_GROUP_MESSAGE,
    INTEGER_FIELD_MAX,
    INTEGER_FIELD_MIN,
    INTEGER_RANGE_MESSAGE,
    ISOLATION_BATCH_SIZE,
    ISOLATION_MODE_QUARANTINE,
    ISOLATION_MODES,
    MAX_CUSTOM_FIELD_NAME_LENGTH,
    MAX_CUSTOM_FIELD_SIZE,
    MAX_GROUP_NAME_LENGTH,
    MAX_PAGE_SIZE,
    MDM_DEVICE_FIELD_MAPPING,
    MIN_CUSTOM_FIELD_SIZE,
    MIN_PAGE_SIZE,
    MISCONFIGURATION_STATUS_OPEN,
    MDM_DEVICES_ENDPOINT,
    MDM_SERVICE_PARAM,
    MODULE_NAME,
    NO_GROUP_FOR_REMOVE_MESSAGE,
    PARAM_COMPONENT_ID,
    PARAM_CUSTOM_FIELD,
    PARAM_CUSTOM_FIELD_BOOLEAN_VALUE,
    PARAM_CUSTOM_FIELD_INTEGER_VALUE,
    PARAM_CUSTOM_FIELD_VALUE,
    PARAM_DATA_TYPE,
    PARAM_DEVICE_ID,
    PARAM_GROUP_DESCRIPTION,
    PARAM_GROUP_OPERATION,
    PARAM_IS_PII,
    PARAM_ISOLATION_MODE,
    PARAM_NEW_FIELD_NAME,
    PARAM_NEW_GROUP_NAME,
    PARAM_REMARKS,
    PARAM_RESET_MODE,
    PARAM_RESOURCE_ID,
    PARAM_SIZE,
    PAGE_SIZE_CONFIG_MAP,
    PARAM_TARGET_GROUP,
    PARAM_USER_ID,
    PLATFORM_NAME,
    PLUGIN_NAME,
    PROHIBITED_SOFTWARE_ENDPOINT,
    PROHIBITED_SOFTWARE_TOOL_ID,
    PLUGIN_VERSION,
    REQUIRED_ENTITY_FIELDS,
    RESET_MODE_DEFAULT,
    RESET_MODE_EMPTY,
    RESET_MODES,
    REVERT_GROUP_NOT_FOUND_MESSAGE,
    SOM_FIELD_MAPPING,
    STORAGE_ACCESS_TOKEN,
    STORAGE_CONFIG_HASH,
    STORAGE_REFRESH_TOKEN,
    STORAGE_TOKEN_ISSUED_AT,
    SYSTEM_COMPLIANCE_ENDPOINT,
    SERVER_PROPERTIES_ENDPOINT,
    SOM_COMPUTERS_ENDPOINT,
    STATIC_FIELD_ERROR_MESSAGE,
    SUPPORTED_ACTIONS,
    SUPPORTED_ENTITIES,
    SYSTEM_COMPLIANCE_FIELD_MAPPING,
    THREAT_MAX_PAGE_SIZE,
    TOGGLE_NO,
    TOGGLE_VALUES,
    UNMAPPED_CATEGORY_MESSAGE,
    UNMAPPED_CATEGORY_RESOLUTION,
    TOGGLE_YES,
    UNRESOLVED_RESOURCES_MESSAGE,
    VALUE_LENGTH_MESSAGE,
    VALIDATION_ERROR_MESSAGE,
    VALUE_REQUIRED_FOR_TYPE_MESSAGE,
    VALUE_TYPE_MISMATCH_MESSAGE,
)
from .utils.exceptions import (
    ManageEngineEndpointCentralAuthenticationException,
    ManageEngineEndpointCentralPluginException,
    ManageEngineEndpointCentralRateLimitException,
    ManageEngineEndpointCentralResourceGoneException,
)
from .utils.helper import ManageEngineEndpointCentralPluginHelper
from .utils.parser import ManageEngineEndpointCentralParser

ENTITY_FIELD_TYPES = {
    "STRING": EntityFieldType.STRING,
    "NUMBER": EntityFieldType.NUMBER,
    "LIST": EntityFieldType.LIST,
    "DATETIME": EntityFieldType.DATETIME,
}


class ManageEngineEndpointCentralPlugin(PluginBase):
    """CRE plugin for ManageEngine Endpoint Central Cloud."""

    def __init__(self, name, *args, **kwargs):
        """Initialize the plugin.

        Args:
            name (str): Plugin configuration name.
        """
        super().__init__(name, *args, **kwargs)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{MODULE_NAME} {self.plugin_name}"
        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"
        self.parser = ManageEngineEndpointCentralParser(
            logger=self.logger,
            log_prefix=self.log_prefix,
        )
        self.manageengine_helper = (
            ManageEngineEndpointCentralPluginHelper(
                logger=self.logger,
                log_prefix=self.log_prefix,
                plugin_name=self.plugin_name,
                plugin_version=self.plugin_version,
                parser=self.parser,
            )
        )
        # Ask the platform to hand execute_actions() the action IDs so
        # a failure on one device is reported for that device alone.
        self.provide_action_id = True

    def _get_plugin_info(self) -> Tuple[str, str]:
        """Read the plugin name and version from the manifest.

        Returns:
            Tuple[str, str]: Plugin name and plugin version.
        """
        try:
            metadata = ManageEngineEndpointCentralPlugin.metadata
            return (
                metadata.get("name", PLUGIN_NAME),
                metadata.get("version", PLUGIN_VERSION),
            )
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{MODULE_NAME} {PLUGIN_NAME}: Unexpected error"
                    " occurred while getting the plugin details."
                    f" Error: {exp}"
                ),
                details=traceback.format_exc(),
            )
        return (PLUGIN_NAME, PLUGIN_VERSION)

    def _get_storage(self) -> Dict:
        """Read the plugin storage safely.

        Returns:
            Dict: Plugin storage, or an empty dictionary.
        """
        return self.storage if self.storage is not None else {}

    def _action_label(self, action_value: str) -> str:
        """Return the display label of an action.

        Args:
            action_value (str): Action value.

        Returns:
            str: Action label, or the value when it is unknown.
        """
        return ACTION_LABELS.get(action_value, action_value)

    def _param_label(self, param_key: str) -> str:
        """Return the display label of an action parameter.

        Args:
            param_key (str): Action parameter key.

        Returns:
            str: Parameter label, or the key when it is unknown.
        """
        return ACTION_PARAM_LABELS.get(param_key, param_key)

    def _selected_categories(
        self, configuration: Optional[Dict] = None
    ) -> List[str]:
        """Read the selected 'Fetch Additional Details' categories.

        The categories are returned in their documented order rather
        than the order the admin happened to tick them, so the entity
        schema is stable.

        Args:
            configuration (Dict): Plugin configuration. Defaults to
                the configuration of this plugin instance.

        Returns:
            List[str]: Selected category values.
        """
        if configuration is None:
            configuration = self.configuration or {}
        selected = configuration.get(CONFIG_ADDITIONAL_DETAILS) or []
        if isinstance(selected, str):
            selected = [selected]
        return [
            category
            for category in ADDITIONAL_DETAIL_VALUES
            if category in selected
        ]

    def _get_access_token(
        self, configuration: Dict, is_validation: bool = False
    ) -> str:
        """Read a usable access token, reusing the cached one.

        The Auth Code is a single use grant code, so it is traded
        for an access token and a refresh token exactly once and
        both are kept in the plugin storage against a hash of the
        credentials. Editing any of them invalidates the hash and
        the next Auth Code is traded in its turn; everything else
        is renewed from the stored refresh token.

        Args:
            configuration (Dict): Plugin configuration.
            is_validation (bool): Called from validate().

        Returns:
            str: Access token.
        """
        storage = self._get_storage()
        helper = self.manageengine_helper
        (
            accounts_url,
            base_url,
            client_id,
            client_secret,
            auth_code,
            _,
            _,
        ) = helper.get_config_params(configuration)
        config_hash = helper.hash_string(
            f"{accounts_url}{base_url}{client_id}{client_secret}"
            f"{auth_code}"
        )
        if (
            storage.get(STORAGE_ACCESS_TOKEN)
            and storage.get(STORAGE_REFRESH_TOKEN)
            and storage.get(STORAGE_CONFIG_HASH) == config_hash
        ):
            return storage[STORAGE_ACCESS_TOKEN]
        access_token, refresh_token = (
            helper.access_token_operation(
                configuration=configuration,
                ssl_validation=self.ssl_validation,
                proxy=self.proxy,
                is_validation=is_validation,
            )
        )
        storage.update(
            {
                STORAGE_ACCESS_TOKEN: access_token,
                STORAGE_REFRESH_TOKEN: refresh_token,
                STORAGE_CONFIG_HASH: config_hash,
                STORAGE_TOKEN_ISSUED_AT: time.time(),
            }
        )
        return access_token

    def _get_context(
        self,
        configuration: Optional[Dict] = None,
        is_validation: bool = False,
    ) -> Dict:
        """Build the request context every API call needs.

        Args:
            configuration (Dict): Plugin configuration. Defaults to
                the configuration of this plugin instance.
            is_validation (bool): Called from validate().

        Returns:
            Dict: Request context.
        """
        if configuration is None:
            configuration = self.configuration or {}
        access_token = self._get_access_token(
            configuration=configuration, is_validation=is_validation
        )
        return self.manageengine_helper.build_context(
            configuration=configuration,
            access_token=access_token,
            ssl_validation=self.ssl_validation,
            proxy=self.proxy,
            storage=self._get_storage(),
        )

    # ------------------------------------------------------------------
    # Entities
    # ------------------------------------------------------------------

    def get_entities(self) -> List[Entity]:
        """Return the entities this plugin provides.

        The core identity fields are always present. Every other
        field belongs to a 'Fetch Additional Details' category and is
        exposed only when that category is selected, so the schema
        always matches what update_records actually populates.

        Returns:
            List[Entity]: The Devices entity and its fields.
        """
        field_names = list(CORE_ENTITY_FIELDS)
        for category in self._selected_categories():
            field_names.extend(CATEGORY_FIELDS.get(category, []))
        fields = []
        for field_name in field_names:
            field_type, description = ENTITY_FIELD_SPECS[field_name]
            fields.append(
                EntityField(
                    name=field_name,
                    type=ENTITY_FIELD_TYPES[field_type],
                    required=field_name in REQUIRED_ENTITY_FIELDS,
                    label=field_name,
                    description=description,
                )
            )
        return [Entity(name=DEVICES_ENTITY, fields=fields)]

    def fetch_records(self, entity: str) -> List[Dict]:
        """Pull the managed computers from Endpoint Central.

        Only the Scope of Management computer list is called here.
        Every other field is pulled by update_records, behind the
        'Fetch Additional Details' configuration parameter.

        Args:
            entity (str): Entity to pull.

        Returns:
            List[Dict]: Device records.

        Raises:
            ManageEngineEndpointCentralPluginException: When the pull
                fails.
        """
        helper = self.manageengine_helper
        helper.validate_entity(entity, SUPPORTED_ENTITIES)
        self.logger.info(
            f"{self.log_prefix}: Fetching {entity} record(s) from"
            f" {PLATFORM_NAME} platform."
        )
        logger_msg = (
            f"fetching {entity} record(s) from {PLATFORM_NAME}"
            " platform"
        )
        records = []
        skip_count = 0
        try:
            context = self._get_context()
            _, _, _, _, _, _, live_only = helper.get_config_params(
                self.configuration
            )
            for rows, page in helper.fetch_computers(
                context=context, live_only=live_only
            ):
                page_count = 0
                for row in rows:
                    record = self.parser.extract_entity_fields(
                        event=row, mapping=SOM_FIELD_MAPPING
                    )
                    if record.get(FIELD_RESOURCE_ID):
                        records.append(record)
                        page_count += 1
                    else:
                        skip_count += 1
                self.logger.info(
                    f"{self.log_prefix}: Successfully fetched"
                    f" {page_count} device record(s) for page {page}."
                    f" Total device record(s) fetched: {len(records)}."
                )
        except ManageEngineEndpointCentralPluginException:
            raise
        except Exception as exp:
            err_msg = (
                f"Unexpected error occurred while {logger_msg}."
                f" Error: {exp}"
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                details=traceback.format_exc(),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)
        if skip_count > 0:
            self.logger.info(
                f"{self.log_prefix}: Skipped {skip_count} device"
                " record(s) because they had no Resource ID."
            )
        self.logger.info(
            f"{self.log_prefix}: Successfully fetched {len(records)}"
            f" {entity} record(s) from {PLATFORM_NAME} platform."
        )
        return records

    def update_records(
        self, entity: str, records: List[Dict]
    ) -> List[Dict]:
        """Add the selected extra details to the device records.

        Every selected category is pulled as a full snapshot and
        replaces the previous values, so a finding that has been
        fixed in Endpoint Central drops off on the next pull. A
        category that fails is skipped on its own and does not stop
        the others.

        Args:
            entity (str): Entity being updated.
            records (List[Dict]): Records from the platform. Only the
                fields marked required in get_entities() are present.

        Returns:
            List[Dict]: Records carrying the extra fields. Empty when
                there is nothing to update.

        Raises:
            ManageEngineEndpointCentralPluginException: When the
                update cannot start.
        """
        helper = self.manageengine_helper
        helper.validate_entity(entity, SUPPORTED_ENTITIES)
        self.logger.info(
            f"{self.log_prefix}: Updating {len(records)} {entity}"
            f" record(s) from {PLATFORM_NAME} platform."
        )
        categories = self._selected_categories()
        if not categories:
            self.logger.info(
                f"{self.log_prefix}: No 'Fetch Additional Details'"
                " category is selected, hence no record is updated."
            )
            return []
        categories = self._categories_to_pull(categories)
        if not categories:
            self.logger.info(
                f"{self.log_prefix}: No field of any selected"
                " 'Fetch Additional Details' category is mapped on"
                f" the {DEVICES_ENTITY} entity, hence no record is"
                " updated."
            )
            return []
        targets, skip_count = self._build_update_targets(records)
        if skip_count > 0:
            self.logger.info(
                f"{self.log_prefix}: Skipped {skip_count} record(s)"
                f" because they had no '{FIELD_RESOURCE_ID}' field."
            )
        if not targets:
            self.logger.info(
                f"{self.log_prefix}: No {entity} record(s) to update"
                f" from {PLATFORM_NAME} platform."
            )
            return []
        logger_msg = (
            f"updating {entity} record(s) from {PLATFORM_NAME}"
            " platform"
        )
        try:
            context = self._get_context()
        except ManageEngineEndpointCentralPluginException:
            raise
        except Exception as exp:
            err_msg = (
                f"Unexpected error occurred while {logger_msg}."
                f" Error: {exp}"
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                details=traceback.format_exc(),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)
        state = {"mdm_devices": None, "groups": None}
        for category in categories:
            self._run_category(category, context, targets, state)
        self.logger.info(
            f"{self.log_prefix}: Successfully updated"
            f" {len(targets)} {entity} record(s) out of"
            f" {len(records)} record(s) from {PLATFORM_NAME} platform."
        )
        return list(targets.values())

    def _mapped_device_fields(self) -> set:
        """Read the Devices fields this configuration maps.

        Returns:
            set: Field names mapped on the Devices entity. Empty
                when the platform supplied no mapping for it,
                which is not the same as mapping nothing.
        """
        mapped_entities = (
            self.mappedEntities
            if hasattr(self, "mappedEntities")
            else []
        )
        mapped_fields = set()
        for mapped_entity in mapped_entities or []:
            if not isinstance(mapped_entity, dict):
                continue
            if mapped_entity.get("entity") != DEVICES_ENTITY:
                continue
            for field in mapped_entity.get("fields") or []:
                if isinstance(field, dict) and field.get("source"):
                    mapped_fields.add(field["source"])
        return mapped_fields

    def _is_field_mapped(self, field_name: str) -> bool:
        """Check whether one Devices field is worth fetching.

        A field that costs an API call of its own is only fetched
        when the configuration maps it. No mapping at all means the
        platform supplied no information rather than an empty
        mapping, so everything is fetched in that case.

        Args:
            field_name (str): Entity field name to look for.

        Returns:
            bool: True when the field should be fetched.
        """
        mapped_fields = self._mapped_device_fields()
        return not mapped_fields or field_name in mapped_fields

    def _categories_to_pull(self, categories: List[str]) -> List[str]:
        """Drop the categories whose fields nobody mapped.

        A category that is selected but has no mapped field costs
        API calls on every pull and writes values the business
        rules cannot read, so it is skipped and said so. When the
        platform supplied no mapping at all, nothing is skipped,
        because no mapping means no information rather than an
        empty mapping.

        Args:
            categories (List[str]): Selected categories.

        Returns:
            List[str]: Categories worth pulling.
        """
        mapped_fields = self._mapped_device_fields()
        if not mapped_fields:
            return categories
        to_pull = []
        for category in categories:
            fields = CATEGORY_FIELDS.get(category) or []
            if mapped_fields.intersection(fields):
                to_pull.append(category)
                continue
            label = DETAIL_LABELS.get(category, category)
            self.logger.info(
                message=(
                    f"{self.log_prefix}:"
                    f" {UNMAPPED_CATEGORY_MESSAGE.format(label=label)}"
                ),
                details=UNMAPPED_CATEGORY_RESOLUTION.format(
                    label=label,
                    entity=DEVICES_ENTITY,
                    fields=", ".join(
                        f"'{field}'" for field in fields
                    ),
                ),
            )
        return to_pull

    def _build_update_targets(
        self, records: List[Dict]
    ) -> Tuple[Dict, int]:
        """Key the incoming records by Resource ID.

        Args:
            records (List[Dict]): Records from the platform.

        Returns:
            Tuple[Dict, int]: Records keyed by Resource ID, and the
                number of records that had none.
        """
        targets = {}
        skip_count = 0
        for record in records:
            resource_id = self.parser.clean_text(
                record.get(FIELD_RESOURCE_ID)
            )
            if not resource_id:
                skip_count += 1
                continue
            fields = {FIELD_RESOURCE_ID: resource_id}
            serial = self.parser.clean_text(
                record.get(FIELD_SERIAL_NUMBER)
            )
            if serial:
                fields[FIELD_SERIAL_NUMBER] = serial
            targets[resource_id] = fields
        return targets, skip_count

    def _merge_fields(
        self, targets: Dict, resource_id: str, fields: Dict
    ) -> bool:
        """Merge one host's extra fields into its record.

        Args:
            targets (Dict): Records keyed by Resource ID.
            resource_id (str): Resource ID of the host.
            fields (Dict): Fields to merge.

        Returns:
            bool: True when the host was one of the records.
        """
        record = targets.get(resource_id)
        if record is None:
            return False
        for field_name, value in fields.items():
            self.parser.add_field(record, field_name, value)
        return True

    def _run_category(
        self,
        category: str,
        context: Dict,
        targets: Dict,
        state: Dict,
    ) -> None:
        """Pull one category, keeping its failures to itself.

        Args:
            category (str): Category value.
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        handlers = {
            DETAIL_PATCH_COMPLIANCE: self._enrich_patch_compliance,
            DETAIL_VULNERABILITIES: self._enrich_vulnerabilities,
            DETAIL_MISCONFIGURATIONS: self._enrich_misconfigurations,
            DETAIL_CUSTOM_FIELDS: self._enrich_custom_fields,
            DETAIL_FIREWALL: self._enrich_firewall,
            DETAIL_PROHIBITED_SOFTWARE: (
                self._enrich_prohibited_software
            ),
            DETAIL_USER_DETAILS: self._enrich_user_details,
            DETAIL_EDR: self._enrich_edr,
        }
        label = DETAIL_LABELS.get(category, category)
        handler = handlers.get(category)
        if handler is None:
            return
        try:
            handler(context, targets, state)
        except ManageEngineEndpointCentralPluginException as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Skipping the '{label}'"
                    " details on this pull because they could not be"
                    f" fetched. Error: {exp}"
                ),
                resolution=(
                    f"Verify that the '{label}' module is licensed on"
                    " the tenant and that its OAuth scope is granted."
                    " The other details are not affected."
                ),
            )
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unexpected error occurred"
                    f" while fetching the '{label}' details on this"
                    f" pull. Error: {exp}"
                ),
                details=traceback.format_exc(),
            )

    # ------------------------------------------------------------------
    # Enrichment categories
    # ------------------------------------------------------------------

    def _enrich_patch_compliance(
        self, context: Dict, targets: Dict, state: Dict
    ) -> None:
        """Add the patch compliance fields.

        The compliance report carries the Resource ID directly, so
        no separate computer-list call or name/MAC join is needed.
        Patch health (systemHealth) was dropped from this category:
        it has no Resource ID of its own, so it could only be
        joined by computer name or MAC address, which required its
        own full computer-list pull on every run and a join that
        silently loses rows on duplicate or renamed hosts (common on
        re-imaged machines and VDI clones) for comparatively little
        enrichment value.

        Args:
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        helper = self.manageengine_helper
        compliance_count = 0
        for rows, _ in helper.fetch_system_compliance(context):
            for row in rows:
                resource_id = self.parser.clean_text(
                    row.get("ResourceId")
                )
                if not resource_id:
                    continue
                fields = self.parser.extract_entity_fields(
                    event=row,
                    mapping=SYSTEM_COMPLIANCE_FIELD_MAPPING,
                )
                if self._merge_fields(targets, resource_id, fields):
                    compliance_count += 1
        self.logger.info(
            f"{self.log_prefix}: Successfully updated"
            f" {compliance_count} device(s) with patch compliance,"
            f" out of {len(targets)} device(s)."
        )

    def _enrich_vulnerabilities(
        self, context: Dict, targets: Dict, state: Dict
    ) -> None:
        """Add the vulnerability counts and lists.

        The zero/None 'no vulnerabilities' default is applied only
        once every page of the real pull has come back, never
        speculatively beforehand. A host already seen when a later
        page fails keeps its real data; a host not yet reached gets
        nothing at all rather than a fabricated zero.

        Args:
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        helper = self.manageengine_helper
        per_host = {}
        try:
            for rows, _ in helper.fetch_host_vulnerabilities(context):
                for row in rows:
                    resource_id = self.parser.clean_text(
                        row.get("resource_id")
                    )
                    if not resource_id or resource_id not in targets:
                        continue
                    per_host[resource_id] = (
                        self.parser.aggregate_host_vulnerabilities(
                            row.get("vulnerabilities")
                        )
                    )
        except ManageEngineEndpointCentralPluginException:
            for resource_id, fields in per_host.items():
                self._merge_fields(targets, resource_id, fields)
            raise
        # Reached only once every page above has succeeded.
        defaults = self.parser.aggregate_host_vulnerabilities([])
        updated_count = 0
        for resource_id in targets:
            fields = per_host.get(resource_id) or dict(defaults)
            if self._merge_fields(targets, resource_id, fields):
                updated_count += 1
        self.logger.info(
            f"{self.log_prefix}: Successfully updated"
            f" {updated_count} device(s) with vulnerability details,"
            f" out of {len(targets)} device(s)."
        )

    def _enrich_misconfigurations(
        self, context: Dict, targets: Dict, state: Dict
    ) -> None:
        """Add the open misconfiguration count and titles.

        The zero 'no open misconfigurations' default is applied only
        once every page of the real pull has come back, never
        speculatively beforehand. A host already seen when a later
        page fails keeps its real data; a host not yet reached gets
        nothing at all rather than a fabricated zero.

        Args:
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        helper = self.manageengine_helper
        catalog = {}
        for rows, _ in helper.fetch_misconfiguration_catalog(context):
            for row in rows:
                misconfiguration_id = self.parser.clean_text(
                    row.get("misconfigid")
                )
                if misconfiguration_id:
                    catalog[misconfiguration_id] = row
        per_host = {}
        try:
            for rows, _ in helper.fetch_host_misconfigurations(context):
                for row in rows:
                    resource_id = self.parser.clean_text(
                        row.get("resource_id")
                    )
                    if not resource_id or resource_id not in targets:
                        continue
                    open_ids = self._open_misconfiguration_ids(row)
                    per_host[resource_id] = (
                        self.parser.build_misconfiguration_fields(
                            open_ids, catalog
                        )
                    )
        except ManageEngineEndpointCentralPluginException:
            for resource_id, fields in per_host.items():
                self._merge_fields(targets, resource_id, fields)
            raise
        # Reached only once every page above has succeeded.
        defaults = self.parser.build_misconfiguration_fields([], {})
        updated_count = 0
        for resource_id in targets:
            fields = per_host.get(resource_id) or dict(defaults)
            if self._merge_fields(targets, resource_id, fields):
                updated_count += 1
        self.logger.info(
            f"{self.log_prefix}: Successfully updated"
            f" {updated_count} device(s) with misconfiguration"
            f" details, out of {len(targets)} device(s)."
        )

    def _open_misconfiguration_ids(self, row: Dict) -> List[str]:
        """Read the open misconfiguration IDs of one host.

        Args:
            row (Dict): Per host misconfiguration row.

        Returns:
            List[str]: Open misconfiguration IDs.
        """
        open_ids = []
        for item in row.get("systemmisconfigurations") or []:
            if not isinstance(item, dict):
                continue
            status = self.parser.clean_text(
                item.get("misconfig_status")
            )
            if (
                status or ""
            ).lower() != MISCONFIGURATION_STATUS_OPEN:
                continue
            misconfiguration_id = self.parser.clean_text(
                item.get("misconfigid")
            )
            if misconfiguration_id:
                open_ids.append(misconfiguration_id)
        return open_ids

    def _enrich_custom_fields(
        self, context: Dict, targets: Dict, state: Dict
    ) -> None:
        """Add the custom field values of every host.

        One call per host, which is why this category is off by
        default.

        Args:
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        helper = self.manageengine_helper
        updated_count = 0
        gone_count = 0
        failed_ids = []
        for resource_id in list(targets):
            try:
                definitions = helper.fetch_host_custom_fields(
                    context=context, resource_id=resource_id
                )
            except ManageEngineEndpointCentralResourceGoneException:
                gone_count += 1
                continue
            except (
                ManageEngineEndpointCentralAuthenticationException,
                ManageEngineEndpointCentralRateLimitException,
            ):
                # Rate-limit exhaustion means every remaining host
                # would fail the same way after its own back off, so
                # the category is stopped here rather than paying
                # that cost host by host.
                raise
            except ManageEngineEndpointCentralPluginException:
                failed_ids.append(resource_id)
                continue
            values = self.parser.build_custom_field_values(definitions)
            self._merge_fields(
                targets, resource_id, {FIELD_CUSTOM_FIELDS: values}
            )
            updated_count += 1
        self._log_per_host_result(
            "custom field values",
            updated_count,
            gone_count,
            failed_ids,
            len(targets),
        )

    def _enrich_firewall(
        self, context: Dict, targets: Dict, state: Dict
    ) -> None:
        """Add the Windows firewall profile fields.

        One call per host, which is why this category is off by
        default.

        Args:
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        helper = self.manageengine_helper
        updated_count = 0
        gone_count = 0
        failed_ids = []
        for resource_id in list(targets):
            try:
                rows = helper.fetch_host_firewall(
                    context=context, resource_id=resource_id
                )
            except ManageEngineEndpointCentralResourceGoneException:
                gone_count += 1
                continue
            except (
                ManageEngineEndpointCentralAuthenticationException,
                ManageEngineEndpointCentralRateLimitException,
            ):
                # Rate-limit exhaustion means every remaining host
                # would fail the same way after its own back off, so
                # the category is stopped here rather than paying
                # that cost host by host.
                raise
            except ManageEngineEndpointCentralPluginException:
                failed_ids.append(resource_id)
                continue
            if not rows or not isinstance(rows[0], dict):
                continue
            fields = self.parser.extract_entity_fields(
                event=rows[0], mapping=FIREWALL_FIELD_MAPPING
            )
            if self._merge_fields(targets, resource_id, fields):
                updated_count += 1
        self._log_per_host_result(
            "firewall details",
            updated_count,
            gone_count,
            failed_ids,
            len(targets),
        )

    def _log_per_host_result(
        self,
        detail_label: str,
        updated_count: int,
        gone_count: int,
        failed_ids: List[str],
        total: int,
    ) -> None:
        """Log the outcome of a per host enrichment pull.

        Args:
            detail_label (str): What was pulled, used in the message.
            updated_count (int): Hosts that were updated.
            gone_count (int): Hosts Endpoint Central no longer has.
            failed_ids (List[str]): Hosts whose call failed.
            total (int): Devices the pull was attempted on.
        """
        self.logger.info(
            f"{self.log_prefix}: Successfully updated"
            f" {updated_count} device(s) with {detail_label}, out of"
            f" {total} device(s)."
        )
        if gone_count > 0:
            self.logger.info(
                f"{self.log_prefix}: Skipped the {detail_label} of"
                f" {gone_count} device(s) because Endpoint Central no"
                " longer has them."
            )
        if failed_ids:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Could not read the"
                    f" {detail_label} of {len(failed_ids)} device(s)."
                ),
                details=f"Resource ID(s): {', '.join(failed_ids)}",
                resolution=(
                    "Check the API responses in the logs. The other"
                    " devices are not affected."
                ),
            )

    def _enrich_prohibited_software(
        self, context: Dict, targets: Dict, state: Dict
    ) -> None:
        """Add the prohibited software count and names.

        Endpoint Central has no per device prohibited software
        endpoint, so the per device view is built by inverting two
        organisation wide grids. The grids return one row per logged
        on user, so the names are de-duplicated per device.

        Args:
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        helper = self.manageengine_helper
        software_rows = []
        for rows, _ in helper.fetch_prohibited_software(context):
            software_rows.extend(rows)
        names_by_resource = {}
        for software in software_rows:
            if not isinstance(software, dict):
                continue
            software_id = self.parser.clean_text(
                software.get("software_id")
            ) or self.parser.clean_text(software.get("managed_sw_id"))
            software_name = self.parser.clean_text(
                software.get("software_name")
            )
            if not software_id:
                continue
            for rows, _ in helper.fetch_computers_by_software(
                context=context,
                software_id=software_id,
                software_name=software_name or software_id,
            ):
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    resource_id = self.parser.clean_text(
                        row.get("computer_resource_id")
                    )
                    name = (
                        self.parser.clean_text(row.get("software_name"))
                        or software_name
                    )
                    if resource_id and name:
                        names_by_resource.setdefault(
                            resource_id, set()
                        ).add(name)
        updated_count = 0
        for resource_id in targets:
            fields = self.parser.build_prohibited_software_fields(
                names_by_resource.get(resource_id)
            )
            if self._merge_fields(targets, resource_id, fields):
                updated_count += 1
        self.logger.info(
            f"{self.log_prefix}: Successfully updated"
            f" {updated_count} device(s) with prohibited software"
            f" details, out of {len(targets)} device(s), from"
            f" {len(software_rows)} prohibited application(s)."
        )

    def _load_mdm_devices(self, context: Dict, state: Dict) -> Dict:
        """Read the MDM device list once per run.

        Args:
            context (Dict): Request context.
            state (Dict): Data shared between categories.

        Returns:
            Dict: MDM device rows keyed by normalized serial number.
        """
        if state.get("mdm_devices") is not None:
            return state["mdm_devices"]
        devices = {}
        for rows, _ in self.manageengine_helper.fetch_mdm_devices(
            context
        ):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                serial = self.parser.normalize_serial_number(
                    row.get("serial_number")
                )
                if serial:
                    devices[serial] = row
        state["mdm_devices"] = devices
        return devices

    def _enrich_user_details(
        self, context: Dict, targets: Dict, state: Dict
    ) -> None:
        """Add the assigned user's email and the MDM IDs.

        Endpoint Central and MDM are separate products with separate
        ID namespaces, so the join is on the serial number. Computers
        that are not enrolled in MDM keep whatever these fields
        already held.

        Args:
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        devices = self._load_mdm_devices(context, state)
        updated_count = 0
        for resource_id, record in targets.items():
            serial = self.parser.normalize_serial_number(
                record.get(FIELD_SERIAL_NUMBER)
            )
            row = devices.get(serial) if serial else None
            if not row:
                continue
            fields = self.parser.extract_entity_fields(
                event=row, mapping=MDM_DEVICE_FIELD_MAPPING
            )
            if self._merge_fields(targets, resource_id, fields):
                updated_count += 1
        self.logger.info(
            f"{self.log_prefix}: Successfully updated"
            f" {updated_count} device(s) with MDM user details, out"
            f" of {len(targets)} device(s)."
        )

    def _enrich_edr(
        self, context: Dict, targets: Dict, state: Dict
    ) -> None:
        """Add the EDR isolation status, alert count and component ID.

        Only computers enrolled in EDR have a row, and the ones that
        do not keep whatever these fields already held.

        Args:
            context (Dict): Request context.
            targets (Dict): Records keyed by Resource ID.
            state (Dict): Data shared between categories.
        """
        helper = self.manageengine_helper
        updated_count = 0
        for rows, _ in helper.fetch_edr_devices(context):
            for row in rows:
                if not isinstance(row, dict):
                    continue
                resource_id = self.parser.clean_text(
                    row.get("resource_id")
                )
                if not resource_id:
                    continue
                fields = self.parser.extract_entity_fields(
                    event=row, mapping=EDR_DEVICE_FIELD_MAPPING
                )
                if self._merge_fields(targets, resource_id, fields):
                    updated_count += 1
        self.logger.info(
            f"{self.log_prefix}: Successfully updated"
            f" {updated_count} device(s) with EDR details, out of"
            f" {len(targets)} device(s)."
        )

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def get_actions(self) -> List[ActionWithoutParams]:
        """Return the actions this plugin supports.

        Returns:
            List[ActionWithoutParams]: Supported actions.
        """
        return [
            ActionWithoutParams(
                label=self._action_label(action_value),
                value=action_value,
            )
            for action_value in SUPPORTED_ACTIONS
        ]

    def get_action_params(self, action: Action) -> List:
        """Return the parameter fields of an action.

        Args:
            action (Action): Selected action.

        Returns:
            List: Parameter field definitions for the platform UI.
        """
        action_value = action.value
        if action_value == ACTION_NO_ACTION:
            return []
        if action_value == ACTION_ISOLATE:
            return self._isolate_params()
        if action_value == ACTION_UPSERT_CUSTOM_FIELD:
            return self._custom_field_params()
        if action_value == ACTION_REMOVE_CUSTOM_FIELD:
            return self._remove_custom_field_params()
        if action_value in (ACTION_DEVICE_GROUP, ACTION_USER_GROUP):
            return self._group_params(action_value)
        return []

    def _isolate_params(self) -> List[Dict]:
        """Build the parameters of the EDR network quarantine action.

        Returns:
            List[Dict]: Parameter field definitions.
        """
        return [
            {
                "label": self._param_label(PARAM_COMPONENT_ID),
                "key": PARAM_COMPONENT_ID,
                "type": "text",
                "default": "",
                "mandatory": True,
                "description": (
                    "EDR Component ID of the device to quarantine or"
                    " unblock. Select 'EDR Component ID' from the"
                    " Source Field dropdown, or provide static comma"
                    " separated IDs. This is not the same value as the"
                    " Resource ID, and sending a Resource ID here"
                    " quarantines nothing."
                ),
            },
            {
                "label": self._param_label(PARAM_ISOLATION_MODE),
                "key": PARAM_ISOLATION_MODE,
                "type": "choice",
                "choices": [
                    {"key": mode, "value": mode}
                    for mode in ISOLATION_MODES
                ],
                "default": ISOLATION_MODE_QUARANTINE,
                "mandatory": True,
                "description": (
                    "Whether to place the device in network quarantine"
                    " or to unblock it. Select value from Static"
                    " dropdown."
                ),
            },
            {
                "label": self._param_label(PARAM_REMARKS),
                "key": PARAM_REMARKS,
                "type": "text",
                "default": "",
                "mandatory": False,
                "description": (
                    "Reason recorded in Endpoint Central against the"
                    " network quarantine or unblock."
                ),
            },
        ]

    def _custom_field_params(self) -> List[Dict]:
        """Build the parameters of the custom field action.

        Endpoint Central has no tenant level listing of custom
        fields, so the dropdown is filled from the definitions of any
        one managed computer. The definitions are tenant wide, so any
        computer gives the same list.

        Returns:
            List[Dict]: Parameter field definitions.
        """
        choices = self._custom_field_choices()
        choices.append(
            {
                "key": CREATE_NEW_FIELD_LABEL,
                "value": CREATE_NEW_FIELD_VALUE,
            }
        )
        return [
            {
                "label": self._param_label(PARAM_RESOURCE_ID),
                "key": PARAM_RESOURCE_ID,
                "type": "text",
                "default": "",
                "mandatory": True,
                "description": (
                    "Resource ID of the device to write the value"
                    " onto. Select 'Resource ID' from the Source Field"
                    " dropdown, or provide static comma separated IDs."
                ),
            },
            {
                "label": self._param_label(PARAM_CUSTOM_FIELD),
                "key": PARAM_CUSTOM_FIELD,
                "type": "choice",
                "choices": choices,
                "default": choices[0]["value"],
                "mandatory": True,
                "description": (
                    "Custom field to write the value into. Pick an"
                    f" existing field, or pick '{CREATE_NEW_FIELD_LABEL}'"
                    " to have the plugin create one. Select value from"
                    " Static dropdown."
                ),
            },
            {
                "label": self._param_label(PARAM_NEW_FIELD_NAME),
                "key": PARAM_NEW_FIELD_NAME,
                "type": "text",
                "default": "",
                "mandatory": False,
                "description": (
                    "Name of the custom field to create. Used only"
                    f" when '{CREATE_NEW_FIELD_LABEL}' is selected. If"
                    " a field of this name already exists, that field"
                    " is used as it is and the type, size and PII"
                    " settings below are ignored. Letters, digits and"
                    " spaces only, up to"
                    f" {MAX_CUSTOM_FIELD_NAME_LENGTH} characters."
                    " Provide static value only."
                ),
            },
            {
                "label": self._param_label(PARAM_DATA_TYPE),
                "key": PARAM_DATA_TYPE,
                "type": "choice",
                "choices": [
                    {"key": data_type, "value": data_type}
                    for data_type in DATA_TYPES
                ],
                "default": DATA_TYPE_INTEGER,
                "mandatory": False,
                "description": (
                    "Type of the custom field to create. Used only"
                    f" when '{CREATE_NEW_FIELD_LABEL}' is selected and"
                    " no field of that name exists. Select value from"
                    " Static dropdown."
                ),
            },
            {
                "label": self._param_label(PARAM_SIZE),
                "key": PARAM_SIZE,
                "type": "number",
                "default": 10,
                "mandatory": False,
                "description": (
                    "Maximum number of characters allowed in the"
                    " custom field value. Applicable only when a new"
                    " field it to be created. For Integer field the"
                    " number indicates the maximum number of digits"
                    " the custom field allows. This field does not"
                    " affect BOOLEAN data type. Provide static value"
                    " only."
                ),
            },
            {
                "label": self._param_label(PARAM_IS_PII),
                "key": PARAM_IS_PII,
                "type": "choice",
                "choices": [
                    {"key": toggle, "value": toggle}
                    for toggle in TOGGLE_VALUES
                ],
                "default": TOGGLE_NO,
                "mandatory": False,
                "description": (
                    "Whether the custom field to create holds personal"
                    " data. Used only when"
                    f" '{CREATE_NEW_FIELD_LABEL}' is selected and no"
                    " field of that name exists. Select value from"
                    " Static dropdown."
                ),
            },
            {
                "label": self._param_label(PARAM_CUSTOM_FIELD_VALUE),
                "key": PARAM_CUSTOM_FIELD_VALUE,
                "type": "text",
                "default": "",
                "mandatory": False,
                "description": (
                    "Value to write when the target custom field is of"
                    " type CHAR. Select a field from the Source Field"
                    " dropdown, or provide a static value. A text"
                    " Source Field dropdown only offers STRING/LIST"
                    " entity fields, so an INTEGER or BOOLEAN source"
                    " field cannot be selected here; use 'Integer"
                    " Value' or 'Boolean Value' below for those. Used,"
                    " and may be left blank to clear the field, only"
                    " when the target field's type is CHAR; ignored"
                    " for INTEGER and BOOLEAN targets."
                ),
            },
            {
                "label": self._param_label(
                    PARAM_CUSTOM_FIELD_INTEGER_VALUE
                ),
                "key": PARAM_CUSTOM_FIELD_INTEGER_VALUE,
                "type": "number",
                "default": "",
                "mandatory": False,
                "description": (
                    "Value to write when the target custom field is of"
                    " type INTEGER. A number-type Source Field dropdown"
                    " offers NUMBER entity fields, which do not appear"
                    " in the 'Value' field's dropdown above. Required"
                    " when the target field's type is INTEGER; ignored"
                    " for CHAR and BOOLEAN targets."
                ),
            },
            {
                "label": self._param_label(
                    PARAM_CUSTOM_FIELD_BOOLEAN_VALUE
                ),
                "key": PARAM_CUSTOM_FIELD_BOOLEAN_VALUE,
                "type": "boolean",
                "default": True,
                "mandatory": False,
                "description": (
                    "Value to write when the target custom field is of"
                    " type BOOLEAN. A boolean-type Source Field"
                    " dropdown offers BOOLEAN entity fields, which do"
                    " not appear in the 'Value' field's dropdown"
                    " above. Required when the target field's type is"
                    " BOOLEAN; ignored for CHAR and INTEGER targets."
                ),
            },
        ]

    def _remove_custom_field_params(self) -> List[Dict]:
        """Build the parameters of the remove-custom-field-value action.

        Only existing fields are offered: there is nothing to clear
        on a field that does not exist yet, so unlike the
        Add/Update action this dropdown has no 'Create new field'
        choice.

        Returns:
            List[Dict]: Parameter field definitions.
        """
        choices = self._custom_field_choices()
        return [
            {
                "label": self._param_label(PARAM_RESOURCE_ID),
                "key": PARAM_RESOURCE_ID,
                "type": "text",
                "default": "",
                "mandatory": True,
                "description": (
                    "Resource ID of the device to clear the value"
                    " on. Select 'Resource ID' from the Source Field"
                    " dropdown, or provide static comma separated"
                    " IDs."
                ),
            },
            {
                "label": self._param_label(PARAM_CUSTOM_FIELD),
                "key": PARAM_CUSTOM_FIELD,
                "type": "choice",
                "choices": choices,
                "default": choices[0]["value"] if choices else "",
                "mandatory": True,
                "description": (
                    "Custom field to clear the value of. Select value"
                    " from Static dropdown."
                ),
            },
            {
                "label": self._param_label(PARAM_RESET_MODE),
                "key": PARAM_RESET_MODE,
                "type": "choice",
                "choices": [
                    {"key": mode, "value": mode}
                    for mode in RESET_MODES
                ],
                "default": RESET_MODE_DEFAULT,
                "mandatory": True,
                "description": (
                    "What to set the field to. 'Default' writes the"
                    " field's own default value, configured in the"
                    " Endpoint Central console; this fails if the"
                    " field has no default set there. 'Empty' writes"
                    " a blank value, and is not offered for a"
                    " BOOLEAN field, which the live API refuses to"
                    " set to empty — use 'Default' for those"
                    " instead. Select value from Static dropdown."
                ),
            },
        ]

    def _custom_field_choices(self) -> List[Dict]:
        """Read the custom field dropdown choices.

        A failed lookup is reported and swallowed rather than
        propagated, so 'Create new field' is still offered and the
        action can still be configured.

        Returns:
            List[Dict]: Choices sorted by field name, or empty when
                the live lookup failed.
        """
        context = self._get_context()
        try:
            definitions = (
                self.manageengine_helper.fetch_custom_field_definitions(
                    context
                )
            )
        except ManageEngineEndpointCentralPluginException as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}:"
                    f" {CUSTOM_FIELD_CHOICES_ERROR_MESSAGE} Error:"
                    f" {exp}"
                ),
                resolution=CUSTOM_FIELD_CHOICES_ERROR_RESOLUTION,
            )
            return []
        choices = []
        for definition in definitions or []:
            if not isinstance(definition, dict):
                continue
            display_name = self.parser.clean_text(
                definition.get("displayName")
            )
            column_name = self.parser.clean_text(
                definition.get("columnName")
            )
            if not display_name or not column_name:
                continue
            choices.append(
                {
                    "key": display_name,
                    "value": self.parser.build_choice_value(
                        column_name,
                        display_name,
                        definition.get("dataType"),
                        definition.get("maxAllowedSize"),
                    ),
                }
            )
        return sorted(choices, key=lambda item: item["key"].lower())

    def _group_params(self, action_value: str) -> List[Dict]:
        """Build the parameters of an MDM group action.

        Args:
            action_value (str): Device group or user group action.

        Returns:
            List[Dict]: Parameter field definitions.
        """
        is_device = action_value == ACTION_DEVICE_GROUP
        id_param = PARAM_DEVICE_ID if is_device else PARAM_USER_ID
        member_label = "device" if is_device else "user"
        choices = self._group_choices(action_value)
        choices.append(
            {
                "key": CREATE_NEW_GROUP_LABEL,
                "value": CREATE_NEW_GROUP_VALUE,
            }
        )
        return [
            {
                "label": self._param_label(id_param),
                "key": id_param,
                "type": "text",
                "default": "",
                "mandatory": True,
                "description": (
                    f"MDM ID of the {member_label} to add or remove."
                    f" Select '{self._param_label(id_param)}' from the"
                    " Source Field dropdown, or provide static comma"
                    " separated IDs. Devices that are not enrolled in"
                    " MDM have no such ID and are skipped."
                ),
            },
            {
                "label": self._param_label(PARAM_GROUP_OPERATION),
                "key": PARAM_GROUP_OPERATION,
                "type": "choice",
                "choices": [
                    {"key": operation, "value": operation}
                    for operation in GROUP_OPERATIONS
                ],
                "default": GROUP_OPERATION_ADD,
                "mandatory": True,
                "description": (
                    f"Whether to add the {member_label} to the group"
                    " or remove it. Select value from Static dropdown."
                ),
            },
            {
                "label": self._param_label(PARAM_TARGET_GROUP),
                "key": PARAM_TARGET_GROUP,
                "type": "choice",
                "choices": choices,
                "default": choices[0]["value"],
                "mandatory": True,
                "description": (
                    f"MDM {member_label} group to act on. Pick an"
                    " existing group, or pick"
                    f" '{CREATE_NEW_GROUP_LABEL}' to have the plugin"
                    " create one. Select value from Static dropdown."
                ),
            },
            {
                "label": self._param_label(PARAM_NEW_GROUP_NAME),
                "key": PARAM_NEW_GROUP_NAME,
                "type": "text",
                "default": "",
                "mandatory": False,
                "description": (
                    "Name of the group to create. Used only when"
                    f" '{CREATE_NEW_GROUP_LABEL}' is selected. The"
                    " name must be unique in the tenant and can be up"
                    f" to {MAX_GROUP_NAME_LENGTH} characters."
                    " Provide static value only."
                ),
            },
            {
                "label": self._param_label(PARAM_GROUP_DESCRIPTION),
                "key": PARAM_GROUP_DESCRIPTION,
                "type": "text",
                "default": "",
                "mandatory": False,
                "description": (
                    "Description of the group to create. Used only"
                    f" when '{CREATE_NEW_GROUP_LABEL}' is selected."
                    " Provide static value only."
                ),
            },
        ]

    def _group_choices(self, action_value: str) -> List[Dict]:
        """Read the MDM group dropdown choices of one action.

        A failed lookup is reported and swallowed rather than
        propagated, so 'Create new group' is still offered and the
        action can still be configured.

        Args:
            action_value (str): Device group or user group action.

        Returns:
            List[Dict]: Choices sorted by group name, or empty when
                the live lookup failed.
        """
        group_type = ACTION_GROUP_TYPES[action_value]
        context = self._get_context()
        try:
            groups = self.manageengine_helper.fetch_mdm_groups(context)
        except ManageEngineEndpointCentralPluginException as exp:
            self.logger.error(
                message=(
                    f"{self.log_prefix}:"
                    f" {GROUP_CHOICES_ERROR_MESSAGE} Error: {exp}"
                ),
                resolution=GROUP_CHOICES_ERROR_RESOLUTION,
            )
            return []
        choices = []
        for group in groups or []:
            if not isinstance(group, dict):
                continue
            if self.parser.clean_text(
                group.get("group_type")
            ) != group_type:
                continue
            group_id = self.parser.clean_text(group.get("group_id"))
            name = self.parser.clean_text(group.get("name"))
            if not group_id or not name:
                continue
            choices.append(
                {
                    "key": name,
                    "value": self.parser.build_choice_value(
                        group_id, name, group_type
                    ),
                }
            )
        return sorted(choices, key=lambda item: item["key"].lower())

    # ------------------------------------------------------------------
    # Action validation
    # ------------------------------------------------------------------

    def validate_action(self, action: Action) -> ValidationResult:
        """Validate the configuration of an action.

        Every constraint Endpoint Central enforces is checked here,
        so the admin sees what is wrong before the action runs rather
        than an opaque vendor error code afterwards.

        Args:
            action (Action): Action with its parameters.

        Returns:
            ValidationResult: Success or failure with a message.
        """
        action_value = action.value
        if action_value not in SUPPORTED_ACTIONS:
            supported = ", ".join(
                f"'{self._action_label(value)}'"
                for value in SUPPORTED_ACTIONS
            )
            err_msg = (
                f"Unsupported action '{action_value}' provided in the"
                f" action configuration. Supported actions are"
                f" {supported}."
            )
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {VALIDATION_ERROR_MESSAGE}"
                    f" {err_msg}"
                ),
                resolution=(
                    "Select an action from the list of supported"
                    " actions in the action configuration."
                ),
            )
            return ValidationResult(success=False, message=err_msg)
        if action_value == ACTION_NO_ACTION:
            return self._validation_success(action)
        if action_value == ACTION_ISOLATE:
            result = self._validate_isolate_params(action)
        elif action_value == ACTION_UPSERT_CUSTOM_FIELD:
            result = self._validate_custom_field_params(action)
        elif action_value == ACTION_REMOVE_CUSTOM_FIELD:
            result = self._validate_remove_custom_field_params(action)
        else:
            result = self._validate_group_params(action)
        if result:
            return result
        return self._validation_success(action)

    def _validation_success(self, action: Action) -> ValidationResult:
        """Log and build the success result of a validated action.

        Args:
            action (Action): Validated action.

        Returns:
            ValidationResult: Successful result.
        """
        self.logger.debug(
            f"{self.log_prefix}: Successfully validated the action"
            f" configuration for"
            f" '{self._action_label(action.value)}'."
        )
        return ValidationResult(
            success=True, message="Validation successful."
        )

    def _stripped(self, parameters: Dict, key: str) -> str:
        """Read one action parameter as trimmed text.

        Args:
            parameters (Dict): Action parameters.
            key (str): Parameter key.

        Returns:
            str: Trimmed value, empty when there is none.
        """
        value = (parameters or {}).get(key)
        if value is None:
            return ""
        return str(value).strip()

    def _validate_action_param(
        self,
        action: Action,
        param_key: str,
        allowed_values: Optional[List] = None,
        custom_validation_func=None,
        check_dollar: bool = False,
        is_required: bool = True,
    ) -> Optional[ValidationResult]:
        """Validate one action parameter.

        Args:
            action (Action): Action with its parameters.
            param_key (str): Parameter key to validate.
            allowed_values (List): Values the parameter may hold.
            custom_validation_func: Extra check for the value.
            check_dollar (bool): Leave a Source Field value for
                execution time.
            is_required (bool): Whether the parameter is mandatory.

        Returns:
            ValidationResult: On failure, else None.
        """
        return self.manageengine_helper.validate_parameters(
            field_name=self._param_label(param_key),
            field_value=self._stripped(action.parameters, param_key),
            field_type=str,
            parameter_type=ACTION,
            allowed_values=allowed_values,
            custom_validation_func=custom_validation_func,
            check_dollar=check_dollar,
            is_required=is_required,
        )

    def _validate_static_param(
        self,
        action: Action,
        param_key: str,
        allowed_values: Optional[List] = None,
        custom_validation_func=None,
        is_required: bool = True,
    ) -> Optional[ValidationResult]:
        """Validate a parameter that must hold a static value.

        A parameter that names or defines something shared by every
        device, such as a group or a custom field, cannot come from a
        source field: whichever record ran first would decide it for
        all the others.

        Args:
            action (Action): Action with its parameters.
            param_key (str): Parameter key to validate.
            allowed_values (List): Values the parameter may hold.
            custom_validation_func: Extra check for the value.
            is_required (bool): Whether the parameter is mandatory.

        Returns:
            ValidationResult: On failure, else None.
        """
        field_name = self._param_label(param_key)
        value = self._stripped(action.parameters, param_key)
        if value.startswith("$"):
            err_msg = STATIC_FIELD_ERROR_MESSAGE.format(
                field_name=field_name
            )
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {VALIDATION_ERROR_MESSAGE}"
                    f" {err_msg}"
                ),
                resolution=(
                    f"Select a static value for the '{field_name}'"
                    " action parameter."
                ),
            )
            return ValidationResult(success=False, message=err_msg)
        return self._validate_action_param(
            action,
            param_key,
            allowed_values=allowed_values,
            custom_validation_func=custom_validation_func,
            is_required=is_required,
        )

    def _id_list_validator(self, param_key: str):
        """Build an ID check that names the parameter it guards.

        Args:
            param_key (str): Parameter key being validated.

        Returns:
            Callable: Check returning True, or an error message that
                names the parameter.
        """
        field_name = self._param_label(param_key)

        def _check(value):
            """Check one ID parameter value."""
            return self._is_valid_id_list(value, field_name)

        return _check

    def _is_valid_id_list(self, value: str, field_name: str) -> Any:
        """Check that an ID parameter holds numeric IDs.

        Args:
            value (str): Value to check.
            field_name (str): Parameter label used in the message.

        Returns:
            bool or str: True when valid, else an error message.
        """
        segments = [part.strip() for part in str(value).split(",")]
        if all(segment.isdigit() for segment in segments if segment):
            if any(segment for segment in segments):
                return True
        return ID_FORMAT_MESSAGE.format(field_name=field_name)

    def _is_valid_group_name(self, value: str) -> Any:
        """Check a new group name against the vendor's rules.

        Args:
            value (str): Value to check.

        Returns:
            bool or str: True when valid, else an error message.
        """
        name = str(value).strip()
        if not name:
            return GROUP_NAME_EMPTY_MESSAGE
        if len(name) > MAX_GROUP_NAME_LENGTH:
            return GROUP_NAME_LENGTH_MESSAGE
        if any(char in name for char in FORBIDDEN_GROUP_NAME_CHARS):
            return GROUP_NAME_CHARS_MESSAGE
        return True

    def _is_valid_field_name(self, value: str) -> Any:
        """Check a new custom field name against the vendor's rules.

        Args:
            value (str): Value to check.

        Returns:
            bool or str: True when valid, else an error message.
        """
        name = str(value).strip()
        if not name:
            return FIELD_NAME_CHARS_MESSAGE
        if len(name) > MAX_CUSTOM_FIELD_NAME_LENGTH:
            return FIELD_NAME_LENGTH_MESSAGE
        if not all(char.isalnum() or char == " " for char in name):
            return FIELD_NAME_CHARS_MESSAGE
        return True

    def _is_valid_data_type(self, value: str) -> Any:
        """Check the custom field type parameter.

        Args:
            value (str): Value to check.

        Returns:
            bool or str: True when valid, else an error message.
        """
        if str(value).strip().upper() in DATA_TYPES:
            return True
        return DATA_TYPE_MESSAGE

    def _is_valid_size(self, value: int) -> Any:
        """Check the custom field size parameter.

        Args:
            value (int): Value to check.

        Returns:
            bool or str: True when valid, else an error message.
        """
        if MIN_CUSTOM_FIELD_SIZE <= value <= MAX_CUSTOM_FIELD_SIZE:
            return True
        return (
            "Field Size must be between"
            f" {MIN_CUSTOM_FIELD_SIZE} and {MAX_CUSTOM_FIELD_SIZE}."
        )

    def _check_value_for_type(
        self,
        value: str,
        data_type: Optional[str],
        size: Optional[int],
    ) -> Any:
        """Check a value against a custom field's type and size.

        An out of range INTEGER is accepted by Endpoint Central and
        silently stored as 0, so the range is enforced here instead.

        Args:
            value (str): Value to write.
            data_type (str): CHAR, INTEGER or BOOLEAN.
            size (int): Maximum number of characters.

        Returns:
            bool or str: True when valid, else an error message.
        """
        text = str(value).strip()
        upper_type = (data_type or "").strip().upper()
        if upper_type == DATA_TYPE_INTEGER:
            number = self.parser.to_int(text)
            if number is None or not text.lstrip("-").isdigit():
                return INTEGER_RANGE_MESSAGE
            if not INTEGER_FIELD_MIN <= number <= INTEGER_FIELD_MAX:
                return INTEGER_RANGE_MESSAGE
        elif upper_type == DATA_TYPE_BOOLEAN:
            allowed = BOOLEAN_TRUE_VALUES + BOOLEAN_FALSE_VALUES
            if text.lower() not in allowed:
                return BOOLEAN_VALUE_MESSAGE
            # A boolean is stored as "1" or "0", so the length of the
            # word the admin typed is not what has to fit the field.
            text = self._boolean_value(text)
        if size and len(text) > size:
            return VALUE_LENGTH_MESSAGE.format(size=size)
        return True

    def _validate_isolate_params(
        self, action: Action
    ) -> Optional[ValidationResult]:
        """Validate the parameters of the EDR network quarantine action.

        Args:
            action (Action): Action with its parameters.

        Returns:
            ValidationResult: On failure, else None.
        """
        if result := self._validate_action_param(
            action,
            PARAM_COMPONENT_ID,
            check_dollar=True,
            custom_validation_func=self._id_list_validator(PARAM_COMPONENT_ID),
        ):
            return result
        if result := self._validate_static_param(
            action,
            PARAM_ISOLATION_MODE,
            allowed_values=ISOLATION_MODES,
        ):
            return result
        return self._validate_action_param(
            action,
            PARAM_REMARKS,
            check_dollar=True,
            is_required=False,
        )

    def _validate_custom_field_params(
        self, action: Action
    ) -> Optional[ValidationResult]:
        """Validate the parameters of the custom field action.

        Args:
            action (Action): Action with its parameters.

        Returns:
            ValidationResult: On failure, else None.
        """
        self.logger.warn(f"{self.log_prefix}: CUSTOM FIELD", details=f"{action}")
        if result := self._validate_action_param(
            action,
            PARAM_RESOURCE_ID,
            check_dollar=True,
            custom_validation_func=self._id_list_validator(PARAM_RESOURCE_ID),
        ):
            return result
        if result := self._validate_static_param(
            action, PARAM_CUSTOM_FIELD
        ):
            return result
        parameters = action.parameters or {}
        custom_field = self._stripped(parameters, PARAM_CUSTOM_FIELD)
        data_type = None
        size = None
        if custom_field == CREATE_NEW_FIELD_VALUE:
            if result := self._validate_static_param(
                action,
                PARAM_NEW_FIELD_NAME,
                custom_validation_func=self._is_valid_field_name,
            ):
                return result
            if result := self._validate_static_param(
                action,
                PARAM_DATA_TYPE,
                custom_validation_func=self._is_valid_data_type,
            ):
                return result
            if result := self._validate_size_param(action):
                return result
            if result := self._validate_static_param(
                action, PARAM_IS_PII, allowed_values=TOGGLE_VALUES
            ):
                return result
            data_type = self._stripped(parameters, PARAM_DATA_TYPE)
            size = self.parser.to_int(parameters.get(PARAM_SIZE))
        else:
            _, _, data_type, raw_size = (
                self.parser.split_choice_value(custom_field, 4)
            )
            size = self.parser.to_int(raw_size)
        value_param = self._value_param_for_data_type(data_type)
        if result := self._validate_action_param(
            action, value_param, check_dollar=True, is_required=False
        ):
            return result
        value = self._stripped(parameters, value_param)
        if value.startswith("$"):
            return None
        if not value:
            if (data_type or "").strip().upper() in (
                DATA_TYPE_INTEGER,
                DATA_TYPE_BOOLEAN,
            ):
                return self._action_validation_failure(
                    VALUE_REQUIRED_FOR_TYPE_MESSAGE.format(
                        data_type=data_type,
                        field_name=self._param_label(value_param),
                    ),
                    self._param_label(value_param),
                )
            return None
        if not data_type:
            return None
        outcome = self._check_value_for_type(value, data_type, size)
        if outcome is not True:
            return self._action_validation_failure(
                outcome, self._param_label(value_param)
            )
        return None

    def _validate_remove_custom_field_params(
        self, action: Action
    ) -> Optional[ValidationResult]:
        """Validate the parameters of the remove-custom-field action.

        Whether the field still exists, and whether a 'Default'
        selection has a default to fall back on, are both checked at
        execution time instead (`_resolve_existing_custom_field`,
        `_reset_value_for_mode`): neither is known from the choice
        value alone, and a live lookup here would make validation
        make its own API call, unlike every other validated field.

        Args:
            action (Action): Action with its parameters.

        Returns:
            ValidationResult: On failure, else None.
        """
        self.logger.warn(f"{self.log_prefix}: CUSTOM FIELD", details=f"{action}")
        if result := self._validate_action_param(
            action,
            PARAM_RESOURCE_ID,
            check_dollar=True,
            custom_validation_func=self._id_list_validator(PARAM_RESOURCE_ID),
        ):
            return result
        if result := self._validate_static_param(
            action, PARAM_CUSTOM_FIELD
        ):
            return result
        if result := self._validate_static_param(
            action, PARAM_RESET_MODE, allowed_values=RESET_MODES
        ):
            return result
        parameters = action.parameters or {}
        custom_field = self._stripped(parameters, PARAM_CUSTOM_FIELD)
        reset_mode = self._stripped(parameters, PARAM_RESET_MODE)
        _, display_name, data_type, _ = (
            self.parser.split_choice_value(custom_field, 4)
        )
        if (
            reset_mode == RESET_MODE_EMPTY
            and (data_type or "").strip().upper() == DATA_TYPE_BOOLEAN
        ):
            return self._action_validation_failure(
                BOOLEAN_RESET_EMPTY_MESSAGE.format(
                    field_name=display_name
                ),
                self._param_label(PARAM_RESET_MODE),
            )
        return None

    def _value_param_for_data_type(
        self, data_type: Optional[str]
    ) -> str:
        """Pick which 'Value' parameter holds the custom field value.

        CE's Source Field dropdown for a text action parameter only
        offers STRING/LIST entity fields, so an INTEGER or BOOLEAN
        source field can never be selected for 'Value'. Dedicated
        number- and boolean-typed parameters exist so those entity
        fields remain selectable; this picks the one matching the
        target custom field's type.

        Args:
            data_type (str): Target custom field's data type.

        Returns:
            str: Parameter key holding the value to write.
        """
        return {
            DATA_TYPE_INTEGER: PARAM_CUSTOM_FIELD_INTEGER_VALUE,
            DATA_TYPE_BOOLEAN: PARAM_CUSTOM_FIELD_BOOLEAN_VALUE,
        }.get((data_type or "").strip().upper(), PARAM_CUSTOM_FIELD_VALUE)

    def _validate_size_param(
        self, action: Action
    ) -> Optional[ValidationResult]:
        """Validate the custom field size parameter.

        Args:
            action (Action): Action with its parameters.

        Returns:
            ValidationResult: On failure, else None.
        """
        raw_size = (action.parameters or {}).get(PARAM_SIZE)
        size = self.parser.to_int(raw_size)
        return self.manageengine_helper.validate_parameters(
            field_name=self._param_label(PARAM_SIZE),
            field_value=size if size is not None else raw_size,
            field_type=int,
            parameter_type=ACTION,
            custom_validation_func=self._is_valid_size,
        )

    def _validate_group_params(
        self, action: Action
    ) -> Optional[ValidationResult]:
        """Validate the parameters of an MDM group action.

        Args:
            action (Action): Action with its parameters.

        Returns:
            ValidationResult: On failure, else None.
        """
        is_device = action.value == ACTION_DEVICE_GROUP
        id_param = PARAM_DEVICE_ID if is_device else PARAM_USER_ID
        if result := self._validate_action_param(
            action,
            id_param,
            check_dollar=True,
            custom_validation_func=self._id_list_validator(id_param),
        ):
            return result
        if result := self._validate_static_param(
            action,
            PARAM_GROUP_OPERATION,
            allowed_values=GROUP_OPERATIONS,
        ):
            return result
        if result := self._validate_static_param(
            action, PARAM_TARGET_GROUP
        ):
            return result
        parameters = action.parameters or {}
        target_group = self._stripped(parameters, PARAM_TARGET_GROUP)
        operation = self._stripped(parameters, PARAM_GROUP_OPERATION)
        if target_group == CREATE_NEW_GROUP_VALUE:
            if operation != GROUP_OPERATION_ADD:
                return self._action_validation_failure(
                    NO_GROUP_FOR_REMOVE_MESSAGE,
                    self._param_label(PARAM_TARGET_GROUP),
                )
            if result := self._validate_static_param(
                action,
                PARAM_NEW_GROUP_NAME,
                custom_validation_func=self._is_valid_group_name,
            ):
                return result
            return self._validate_static_param(
                action, PARAM_GROUP_DESCRIPTION, is_required=False
            )
        group_id, _, group_type = self.parser.split_choice_value(
            target_group, 3
        )
        if not group_id:
            return self._action_validation_failure(
                INVALID_TARGET_GROUP_MESSAGE.format(
                    field_name=self._param_label(PARAM_TARGET_GROUP)
                ),
                self._param_label(PARAM_TARGET_GROUP),
            )
        expected_type = ACTION_GROUP_TYPES[action.value]
        if group_type != expected_type:
            return self._action_validation_failure(
                GROUP_TYPE_MISMATCH_MESSAGE.format(
                    expected_label=(
                        "device" if is_device else "user"
                    )
                ),
                self._param_label(PARAM_TARGET_GROUP),
            )
        return None

    def _action_validation_failure(
        self, err_msg: str, field_name: str
    ) -> ValidationResult:
        """Log an action validation failure and build its result.

        Args:
            err_msg (str): Error message shown to the user.
            field_name (str): Parameter the failure belongs to.

        Returns:
            ValidationResult: Failure result carrying err_msg.
        """
        self.logger.error(
            message=(
                f"{self.log_prefix}: {VALIDATION_ERROR_MESSAGE}"
                f" {err_msg}"
            ),
            resolution=(
                f"Correct the '{field_name}' action parameter in the"
                " action configuration."
            ),
        )
        return ValidationResult(success=False, message=err_msg)

    # ------------------------------------------------------------------
    # Action execution
    # ------------------------------------------------------------------

    def execute_actions(
        self, actions: List[Action], revert: bool = False
    ) -> ActionResult:
        """Run a batch of actions against Endpoint Central.

        CE detects revert support by inspecting this method's own
        signature for a 'revert' parameter, so keeping it here is
        what makes every action type in this plugin eligible to be
        offered for revert from the action log, not just the three
        that actually implement it.

        Args:
            actions (List[Action]): Actions from the platform, each
                one a dictionary holding the action and its log ID.
            revert (bool): True to undo a previously executed batch.
                One call is always either every record forward or
                every record revert, never mixed, so this one flag
                is applied to the whole batch.

        Returns:
            ActionResult: Result carrying the failed action IDs.
        """
        try:
            return self._execute_actions(actions, revert)
        except Exception as exp:
            err_msg = (
                "Unexpected error occurred while performing the"
                " action."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
            )
            return ActionResult(
                success=False,
                message=err_msg,
                failed_action_ids=[
                    action.get("id") for action in actions or []
                ],
            )

    def _execute_actions(
        self, actions: List, revert: bool = False
    ) -> ActionResult:
        """Run the batch once the action type has been checked.

        Args:
            actions (List): Actions from the platform.
            revert (bool): True to undo a previously executed batch.

        Returns:
            ActionResult: Result carrying the failed action IDs.
        """
        if not actions:
            return self._action_result([], "No action to perform.")
        action_value = actions[0].get("params").value
        action_label = self._action_label(action_value)
        if action_value == ACTION_NO_ACTION:
            verb = "reverted" if revert else "performed"
            self.logger.info(
                f"{self.log_prefix}: Successfully {verb} action"
                f" '{action_label}' on {len(actions)} record(s)."
                " Note: No processing will be done from plugin for"
                f" the '{action_label}' action."
            )
            return self._action_result([], "Action completed.")
        if action_value not in SUPPORTED_ACTIONS:
            err_msg = (
                f"Unsupported action '{action_value}' provided in the"
                " action configuration."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution=(
                    "Select an action from the list of supported"
                    " actions in the action configuration."
                ),
            )
            return ActionResult(
                success=False,
                message=err_msg,
                failed_action_ids=[
                    action.get("id") for action in actions
                ],
            )
        verb = "Reverting" if revert else "Performing"
        self.logger.info(
            f"{self.log_prefix}: {verb} '{action_label}'"
            f" action on {len(actions)} record(s)."
        )
        if revert and action_value in (
            ACTION_UPSERT_CUSTOM_FIELD,
            ACTION_REMOVE_CUSTOM_FIELD,
        ):
            # Reverting either of these would need the value every
            # device held before the write, which the plugin does
            # not store: recording and cleaning that up is real,
            # ongoing overhead for a feature nothing else needs, so
            # it is deliberately left unsupported.
            return self._reject_unsupported_revert(
                action_label, actions
            )
        context = self._get_context()
        if action_value == ACTION_ISOLATE:
            return self._execute_isolate(context, actions, revert)
        if action_value == ACTION_UPSERT_CUSTOM_FIELD:
            return self._execute_custom_field(context, actions)
        if action_value == ACTION_REMOVE_CUSTOM_FIELD:
            return self._execute_remove_custom_field(context, actions)
        return self._execute_group(
            context, actions, action_value, revert
        )

    def _reject_unsupported_revert(
        self, action_label: str, actions: List
    ) -> ActionResult:
        """Fail every record of a revert this plugin cannot perform.

        Args:
            action_label (str): Label of the action being reverted.
            actions (List): Actions from the platform.

        Returns:
            ActionResult: Every record marked failed.
        """
        err_msg = CUSTOM_FIELD_REVERT_NOT_SUPPORTED_MESSAGE.format(
            action_label=action_label
        )
        self.logger.error(
            message=f"{self.log_prefix}: {err_msg}",
            resolution=(
                "Run the 'Add/Update Custom Field Value' action again"
                " with the value to restore, if one is needed."
            ),
        )
        failed_action_ids = [action.get("id") for action in actions]
        return self._action_result(failed_action_ids, err_msg)

    def _action_result(
        self, failed_action_ids: List, message: str
    ) -> ActionResult:
        """Build the result returned after a batch has run.

        The result is reported as successful even when some actions
        failed, because the platform treats an unsuccessful result as
        a failure of every action in the batch.

        Args:
            failed_action_ids (List): IDs of the actions that failed.
            message (str): Result message shown to the user.

        Returns:
            ActionResult: Result carrying the failed action IDs.
        """
        return ActionResult(
            success=True,
            message=message,
            failed_action_ids=list(dict.fromkeys(failed_action_ids)),
        )

    def _log_action_summary(
        self, action_label: str, total: int, failed: int
    ) -> str:
        """Log the final tally of one action execution.

        Args:
            action_label (str): Action label used in the message.
            total (int): Devices the action was attempted on.
            failed (int): Devices the action failed on.

        Returns:
            str: The summary message, reused as the result message so
                the toast and the log agree.
        """
        message = (
            f"'{action_label}' action completed. Successfully"
            f" processed {total - failed} device(s)."
        )
        details = f"Success: {total - failed}"
        if failed > 0:
            message += f" Failed to process {failed} device(s)."
            details += f", Fail: {failed}"
        self.logger.info(
            message=(
                f"{self.log_prefix}: Completed execution of"
                f" '{action_label}' action. Expand the log to"
                " view action stats."
            ),
            details=details,
        )
        # The counts stay in the returned message because that
        # one is surfaced on the action result, which has no
        # details pane to expand.
        return message

    def _parse_target_ids(self, value: Any) -> List[str]:
        """Read the target IDs out of an ID parameter.

        The value is a list when it came from a source field and a
        comma separated string when the admin typed it.

        Args:
            value (Any): Raw parameter value.

        Returns:
            List[str]: Target IDs, in the order they appear.
        """
        if value is None:
            return []
        parts = value if isinstance(value, list) else str(value).split(",")
        target_ids = []
        for part in parts:
            target_id = self.parser.clean_text(part)
            if target_id and not target_id.startswith("$"):
                target_ids.append(target_id)
        return target_ids

    def _grouping_value(
        self,
        parameters: Dict,
        resolved_parameters: Dict,
        param_key: str,
    ) -> Any:
        """Read one parameter's value for the grouping key.

        The three custom field value parameters (Value, Integer
        Value, Boolean Value) are kept as a raw ordered tuple when
        the source field maps to a LIST, so the custom-field write
        can join and truncate it against the target field's own
        character limit once that is known. Every other parameter
        uses its latest-value form.

        Args:
            parameters (Dict): Raw action parameters.
            resolved_parameters (Dict): Parameters with LIST values
                collapsed to their latest element.
            param_key (str): Parameter key to read.

        Returns:
            Any: Tuple of cleaned text when the raw value of one of
                the custom field value parameters is a list, else the
                stripped text value.
        """
        if param_key in (
            PARAM_CUSTOM_FIELD_VALUE,
            PARAM_CUSTOM_FIELD_INTEGER_VALUE,
            PARAM_CUSTOM_FIELD_BOOLEAN_VALUE,
        ):
            raw = parameters.get(param_key)
            if isinstance(raw, list):
                return tuple(
                    cleaned
                    for cleaned in (
                        self.parser.clean_text(item) for item in raw
                    )
                    if cleaned
                )
        return self._stripped(resolved_parameters, param_key)

    def _join_within_limit(
        self, values: List[str], max_size: Optional[int]
    ) -> str:
        """Comma-join list values up to a field's character limit.

        Values are added one at a time, in order. The first value
        that would push the joined text past max_size, and every
        value after it, is dropped rather than truncated mid-value.

        Args:
            values (List[str]): Cleaned text values, in order.
            max_size (Optional[int]): Field's maximum character
                count, or None when it is not known.

        Returns:
            str: Comma-joined text that fits within max_size.
        """
        joined = ""
        for value in values:
            candidate = f"{joined},{value}" if joined else value
            if max_size is not None and len(candidate) > max_size:
                break
            joined = candidate
        return joined

    def _group_actions(
        self,
        actions: List,
        id_param: str,
        param_keys: List[str],
        action_label: str,
    ) -> Tuple[Dict, List]:
        """Group a batch by parameter values and target ID.

        A source field mapped to a LIST entity field (for example
        'CVEs' or 'Logged On Users') arrives as a Python list, not a
        string. With `id_param`'s raw value left alone, the custom
        field value is kept as an ordered tuple of its list elements
        (see `_grouping_value`) rather than collapsed, so the write
        can later join and truncate it against the target field's own
        character limit; every other parameter is read through
        `get_latest_values` so a list there collapses to its latest
        element instead of being stringified into a literal
        "['a', 'b']" by `_stripped`.

        Args:
            actions (List): Actions from the platform.
            id_param (str): Parameter holding the target ID.
            param_keys (List[str]): Parameters that identify a group.
            action_label (str): Action label used in log messages.

        Returns:
            Tuple[Dict, List]: Grouped actions and the IDs of the
                actions whose target could not be resolved.
        """
        grouped = {}
        failed_action_ids = []
        for action in actions:
            action_id = action.get("id")
            parameters = action.get("params").parameters or {}
            target_ids = self._parse_target_ids(
                parameters.get(id_param)
            )
            resolved_parameters = get_latest_values(parameters)
            key = tuple(
                self._grouping_value(
                    parameters, resolved_parameters, param_key
                )
                for param_key in param_keys
            )
            if not target_ids:
                failed_action_ids.append(action_id)
                continue
            for target_id in target_ids:
                grouped.setdefault(key, {}).setdefault(
                    target_id, []
                ).append(action_id)
        if failed_action_ids:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Skipped the"
                    f" '{action_label}' action on"
                    f" {len(failed_action_ids)} record(s) because"
                    f" their '{self._param_label(id_param)}' was"
                    " empty."
                ),
                resolution=(
                    "Ensure the mapped source field holds a value on"
                    " the matched records, or provide a static value"
                    " in the action configuration."
                ),
            )
        return grouped, failed_action_ids

    def _collect_action_ids(
        self, id_map: Dict, target_ids: Any
    ) -> List:
        """Collect the action IDs of the given targets.

        Args:
            id_map (Dict): Target ID to the action IDs targeting it.
            target_ids (Any): Target IDs to collect.

        Returns:
            List: Action IDs of those targets.
        """
        action_ids = []
        for target_id in target_ids:
            action_ids.extend(id_map.get(target_id, []))
        return action_ids

    def _chunk(self, items: List, size: int) -> List[List]:
        """Split a list into chunks of at most size items.

        Args:
            items (List): Items to split.
            size (int): Maximum chunk size.

        Returns:
            List[List]: Chunks of items.
        """
        return [
            items[index: index + size]
            for index in range(0, len(items), size)
        ]

    def _execute_isolate(
        self, context: Dict, actions: List, revert: bool = False
    ) -> ActionResult:
        """Place devices in network quarantine, or unblock them,
        through the EDR add-on.

        Reverting flips the operation: undoing a network quarantine
        unblocks the device, and undoing an unblock re-quarantines
        it.

        Args:
            context (Dict): Request context.
            actions (List): Actions from the platform.
            revert (bool): True to perform the opposite operation.

        Returns:
            ActionResult: Result carrying the failed action IDs.
        """
        action_label = self._action_label(ACTION_ISOLATE)
        grouped, failed_action_ids = self._group_actions(
            actions,
            PARAM_COMPONENT_ID,
            [PARAM_ISOLATION_MODE, PARAM_REMARKS],
            action_label,
        )
        total = 0
        total_failed = 0
        for (mode, remarks), id_map in grouped.items():
            component_ids = list(id_map)
            total += len(component_ids)
            if mode not in ISOLATION_MODES:
                # Never infer the operation from an unexpected value:
                # the wrong guess releases a device the admin asked to
                # isolate, and reports it as a success.
                total_failed += len(component_ids)
                failed_action_ids.extend(
                    self._collect_action_ids(id_map, component_ids)
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Skipped the"
                        f" '{action_label}' action on"
                        f" {len(component_ids)} device(s)."
                        " " + INVALID_OPERATION_MESSAGE.format(
                            value=mode,
                            field_name=self._param_label(
                                PARAM_ISOLATION_MODE
                            ),
                            allowed_values=ISOLATION_MODES,
                        )
                    ),
                    resolution=(
                        "Select the operation again in the action"
                        " configuration."
                    ),
                )
                continue
            is_isolation = mode == ISOLATION_MODE_QUARANTINE
            if revert:
                is_isolation = not is_isolation
            verb = "Quarantined" if is_isolation else "Unblocked"
            for index, batch in enumerate(
                self._chunk(component_ids, ISOLATION_BATCH_SIZE), 1
            ):
                try:
                    response = (
                        self.manageengine_helper.isolate_devices(
                            context=context,
                            component_ids=batch,
                            is_isolation=is_isolation,
                            remarks=remarks,
                        )
                    )
                    actioned, batch_failed = (
                        self.parser.parse_isolation_response(
                            response, batch
                        )
                    )
                except ManageEngineEndpointCentralPluginException as exp:
                    actioned, batch_failed = [], list(batch)
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Could not run the"
                            f" '{action_label}' action on"
                            f" {len(batch)} device(s) in batch"
                            f" {index}. Error: {exp}"
                        ),
                        resolution=(
                            "Verify that the EDR add-on is enabled and"
                            " that the EDR write scope is granted."
                        ),
                    )
                total_failed += len(batch_failed)
                failed_action_ids.extend(
                    self._collect_action_ids(id_map, batch_failed)
                )
                if actioned:
                    self.logger.info(
                        message=(
                            f"{self.log_prefix}: Successfully"
                            f" executed '{action_label}'"
                            f" ({verb.lower()}) on"
                            f" {len(actioned)} device(s) for"
                            f" batch {index}."
                        ),
                        details=(
                            "EDR Component ID(s):"
                            f" {', '.join(str(i) for i in actioned)}"
                        ),
                    )
                if batch_failed:
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Failed to execute"
                            f" '{action_label}' action on"
                            f" {len(batch_failed)} device(s) for"
                            f" batch {index}."
                        ),
                        details=(
                            "EDR Component ID(s) not actioned:"
                            f" {', '.join(str(i) for i in batch_failed)}"
                        ),
                        resolution=(
                            "Verify that the EDR Component ID is"
                            " the one Endpoint Central reports for"
                            " the device, not its Resource ID, and"
                            " that the device is enrolled in EDR."
                        ),
                    )
        summary = self._log_action_summary(
            action_label, total, total_failed
        )
        return self._action_result(failed_action_ids, summary)

    def _execute_custom_field(
        self, context: Dict, actions: List
    ) -> ActionResult:
        """Write a value into a custom field on the devices.

        Args:
            context (Dict): Request context.
            actions (List): Actions from the platform.

        Returns:
            ActionResult: Result carrying the failed action IDs.
        """
        action_label = self._action_label(ACTION_UPSERT_CUSTOM_FIELD)
        grouped, failed_action_ids = self._group_actions(
            actions,
            PARAM_RESOURCE_ID,
            [
                PARAM_CUSTOM_FIELD,
                PARAM_NEW_FIELD_NAME,
                PARAM_DATA_TYPE,
                PARAM_SIZE,
                PARAM_IS_PII,
                PARAM_CUSTOM_FIELD_VALUE,
                PARAM_CUSTOM_FIELD_INTEGER_VALUE,
                PARAM_CUSTOM_FIELD_BOOLEAN_VALUE,
            ],
            action_label,
        )
        state = {}
        total = 0
        total_failed = 0
        for key, id_map in grouped.items():
            resource_ids = list(id_map)
            total += len(resource_ids)
            try:
                definition = self._resolve_custom_field(
                    context, key, state
                )
                raw_value = self._select_custom_value(key, definition)
                if isinstance(raw_value, tuple):
                    raw_value = self._join_within_limit(
                        list(raw_value),
                        self.parser.to_int(
                            definition.get("maxAllowedSize")
                        ),
                    )
                value = self._normalize_custom_value(
                    raw_value, definition
                )
            except ManageEngineEndpointCentralPluginException as exp:
                total_failed += len(resource_ids)
                failed_action_ids.extend(
                    self._collect_action_ids(id_map, resource_ids)
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Could not run the"
                        f" '{action_label}' action on"
                        f" {len(resource_ids)} device(s). Error:"
                        f" {exp}"
                    ),
                    resolution=(
                        "Correct the custom field settings in the"
                        " action configuration."
                    ),
                )
                continue
            failed = self._write_custom_field_batches(
                context, definition, value, id_map, action_label
            )
            total_failed += len(failed)
            failed_action_ids.extend(
                self._collect_action_ids(id_map, failed)
            )
        summary = self._log_action_summary(
            action_label, total, total_failed
        )
        return self._action_result(failed_action_ids, summary)

    def _write_custom_field_batches(
        self,
        context: Dict,
        definition: Dict,
        value: str,
        id_map: Dict,
        action_label: str,
    ) -> List[str]:
        """Write one value onto every device of one group.

        Args:
            context (Dict): Request context.
            definition (Dict): Custom field definition to write to.
            value (str): Value to write.
            id_map (Dict): Resource ID to the action IDs.
            action_label (str): Action label used in log messages.

        Returns:
            List[str]: Resource IDs the write failed on.
        """
        column_name = self.parser.clean_text(
            definition.get("columnName")
        )
        field_name = self.parser.clean_text(
            definition.get("displayName")
        )
        resource_ids = list(id_map)
        all_failed = []
        for index, batch in enumerate(
            self._chunk(resource_ids, CUSTOM_FIELD_BATCH_SIZE), 1
        ):
            try:
                response = (
                    self.manageengine_helper.write_custom_field_value(
                        context=context,
                        column_name=column_name,
                        field_name=field_name,
                        value=value,
                        resource_ids=batch,
                    )
                )
                written, batch_failed = (
                    self.parser.parse_custom_field_write_response(
                        response, batch
                    )
                )
            except ManageEngineEndpointCentralPluginException as exp:
                written, batch_failed = [], list(batch)
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Could not run the"
                        f" '{action_label}' action on {len(batch)}"
                        f" device(s) in batch {index}. Error: {exp}"
                    ),
                    resolution=(
                        f"{UNRESOLVED_RESOURCES_MESSAGE} Verify that"
                        " the devices still exist in Endpoint"
                        " Central."
                    ),
                )
            all_failed.extend(batch_failed)
            if written:
                self.logger.info(
                    message=(
                        f"{self.log_prefix}: Successfully executed"
                        f" '{action_label}' on {len(written)}"
                        f" device(s) for batch {index} (custom field"
                        f" '{field_name}' set to '{value}')."
                    ),
                    details=(
                        f"Resource ID(s): {', '.join(written)}"
                    ),
                )
            if batch_failed:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Failed to execute"
                        f" '{action_label}' action on"
                        f" {len(batch_failed)} device(s) for batch"
                        f" {index} (custom field '{field_name}' set"
                        f" to '{value}')."
                    ),
                    details=(
                        "Resource ID(s) not written:"
                        f" {', '.join(batch_failed)}"
                    ),
                )
        return all_failed

    def _execute_remove_custom_field(
        self, context: Dict, actions: List
    ) -> ActionResult:
        """Clear a custom field's value on the devices.

        Args:
            context (Dict): Request context.
            actions (List): Actions from the platform.

        Returns:
            ActionResult: Result carrying the failed action IDs.
        """
        action_label = self._action_label(ACTION_REMOVE_CUSTOM_FIELD)
        grouped, failed_action_ids = self._group_actions(
            actions,
            PARAM_RESOURCE_ID,
            [PARAM_CUSTOM_FIELD, PARAM_RESET_MODE],
            action_label,
        )
        state = {}
        total = 0
        total_failed = 0
        for key, id_map in grouped.items():
            resource_ids = list(id_map)
            total += len(resource_ids)
            try:
                definition = self._resolve_existing_custom_field(
                    context, key, state
                )
                value = self._reset_value_for_mode(key, definition)
            except ManageEngineEndpointCentralPluginException as exp:
                total_failed += len(resource_ids)
                failed_action_ids.extend(
                    self._collect_action_ids(id_map, resource_ids)
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Could not run the"
                        f" '{action_label}' action on"
                        f" {len(resource_ids)} device(s). Error:"
                        f" {exp}"
                    ),
                    resolution=(
                        "Correct the custom field settings in the"
                        " action configuration."
                    ),
                )
                continue
            failed = self._write_custom_field_batches(
                context, definition, value, id_map, action_label
            )
            total_failed += len(failed)
            failed_action_ids.extend(
                self._collect_action_ids(id_map, failed)
            )
        summary = self._log_action_summary(
            action_label, total, total_failed
        )
        return self._action_result(failed_action_ids, summary)

    def _resolve_existing_custom_field(
        self, context: Dict, key: Tuple, state: Dict
    ) -> Dict:
        """Find the custom field an action clears the value of.

        Unlike `_resolve_custom_field`, there is no 'create new
        field' branch here: a field that does not exist has no value
        to clear.

        Args:
            context (Dict): Request context.
            key (Tuple): Grouped parameter values of the action.
            state (Dict): Data shared between action groups.

        Returns:
            Dict: Custom field definition to clear.

        Raises:
            ManageEngineEndpointCentralPluginException: When the
                field cannot be found.
        """
        custom_field, _ = key
        _, display_name, _, _ = self.parser.split_choice_value(
            custom_field, 4
        )
        definitions = self._load_custom_field_definitions(
            context, state
        )
        definition = self._find_definition(definitions, display_name)
        if definition:
            return definition
        raise ManageEngineEndpointCentralPluginException(
            CUSTOM_FIELD_GONE_MESSAGE.format(field_name=display_name)
        )

    def _reset_value_for_mode(
        self, key: Tuple, definition: Dict
    ) -> str:
        """Pick the value to write for the selected Reset To mode.

        Both checks here repeat what `validate_action` already
        checked (BOOLEAN cannot be Empty) or could not check (a
        field's own default is only known once its live definition
        has been resolved), so both are enforced again here rather
        than assumed from validation having passed.

        Args:
            key (Tuple): Grouped parameter values of the action.
            definition (Dict): Custom field definition being cleared.

        Returns:
            str: Value to write.

        Raises:
            ManageEngineEndpointCentralPluginException: When 'Empty'
                is selected on a BOOLEAN field, or 'Default' is
                selected but the field has no default configured.
        """
        _, reset_mode = key
        field_name = self.parser.clean_text(
            definition.get("displayName")
        )
        data_type = (
            self.parser.clean_text(definition.get("dataType")) or ""
        ).upper()
        if reset_mode == RESET_MODE_EMPTY:
            if data_type == DATA_TYPE_BOOLEAN:
                raise ManageEngineEndpointCentralPluginException(
                    BOOLEAN_RESET_EMPTY_MESSAGE.format(
                        field_name=field_name
                    )
                )
            return ""
        default_value = self.parser.clean_text(
            definition.get("defaultValue")
        )
        if (
            not default_value
            or default_value == CUSTOM_FIELD_NO_VALUE_SENTINEL
        ):
            raise ManageEngineEndpointCentralPluginException(
                CUSTOM_FIELD_NO_DEFAULT_MESSAGE.format(
                    field_name=field_name
                )
            )
        return default_value

    def _load_custom_field_definitions(
        self, context: Dict, state: Dict, reload_definitions: bool = False
    ) -> List:
        """Read the tenant's custom field definitions once.

        Args:
            context (Dict): Request context.
            state (Dict): Data shared between action groups.
            reload_definitions (bool): Read them again even when they
                are already cached.

        Returns:
            List: Custom field definitions.
        """
        if reload_definitions or state.get("definitions") is None:
            state["definitions"] = (
                self.manageengine_helper
                .fetch_custom_field_definitions(context)
            )
        return state["definitions"] or []

    def _find_definition(
        self, definitions: List, display_name: str
    ) -> Optional[Dict]:
        """Find a custom field definition by its display name.

        A display name resolves to exactly one field or to none,
        because Endpoint Central rejects a duplicate name even when
        the type differs.

        Args:
            definitions (List): Custom field definitions.
            display_name (str): Name to look for.

        Returns:
            Dict: The matching definition, or None.
        """
        target = (display_name or "").strip().lower()
        if not target:
            return None
        for definition in definitions or []:
            if not isinstance(definition, dict):
                continue
            name = self.parser.clean_text(
                definition.get("displayName")
            )
            if name and name.lower() == target:
                return definition
        return None

    def _select_custom_value(self, key: Tuple, definition: Dict) -> Any:
        """Pick the raw value matching the resolved field's type.

        The grouping key carries all three value parameters (Value,
        Integer Value, Boolean Value), since which one is the real
        payload is only known once the target field's own type is
        resolved (`_value_param_for_data_type` picks the same way
        during validation, from the action's configured type instead
        of the resolved definition).

        Args:
            key (Tuple): Grouped parameter values of the action.
            definition (Dict): Resolved custom field definition.

        Returns:
            Any: Raw value for that field, a tuple when it came from
                a LIST source field.
        """
        data_type = (
            self.parser.clean_text(definition.get("dataType")) or ""
        ).upper()
        index = {
            DATA_TYPE_INTEGER: 6,
            DATA_TYPE_BOOLEAN: 7,
        }.get(data_type, 5)
        return key[index]

    def _resolve_custom_field(
        self, context: Dict, key: Tuple, state: Dict
    ) -> Dict:
        """Find or create the custom field an action writes to.

        An existing field always wins: when a field of the requested
        name is already there, it is used as it is and the action's
        own type, size and PII settings are ignored. A field
        definition is shared by every device in the tenant, so
        changing one would rewrite what is stored for every other
        computer that uses it.

        Args:
            context (Dict): Request context.
            key (Tuple): Grouped parameter values of the action.
            state (Dict): Data shared between action groups.

        Returns:
            Dict: Custom field definition to write to.

        Raises:
            ManageEngineEndpointCentralPluginException: When the
                field cannot be found or created.
        """
        custom_field, new_name, data_type, size, is_pii, _, _, _ = key
        definitions = self._load_custom_field_definitions(
            context, state
        )
        if custom_field != CREATE_NEW_FIELD_VALUE:
            _, display_name, _, _ = self.parser.split_choice_value(
                custom_field, 4
            )
            definition = self._find_definition(
                definitions, display_name
            )
            if definition:
                return definition
            raise ManageEngineEndpointCentralPluginException(
                CUSTOM_FIELD_GONE_MESSAGE.format(
                    field_name=display_name
                )
            )
        definition = self._find_definition(definitions, new_name)
        if definition:
            return definition
        create_error = None
        try:
            self._create_custom_field(
                context, new_name, data_type, size, is_pii
            )
        except ManageEngineEndpointCentralPluginException as exp:
            # Another admin, or another configuration, may have
            # created the same name a moment earlier. That is the
            # same outcome as the check above finding it, so it is
            # resolved by reading the list again rather than being
            # reported as an unexplained failure.
            create_error = exp
        definitions = self._load_custom_field_definitions(
            context, state, reload_definitions=True
        )
        definition = self._find_definition(definitions, new_name)
        if definition:
            if create_error is not None:
                self.logger.info(
                    f"{self.log_prefix}: The custom field"
                    f" '{new_name}' already existed, hence it is used"
                    " as it is."
                )
            return definition
        if create_error is not None:
            raise create_error
        raise ManageEngineEndpointCentralPluginException(
            CUSTOM_FIELD_GONE_MESSAGE.format(field_name=new_name)
        )

    def _create_custom_field(
        self,
        context: Dict,
        field_name: str,
        data_type: str,
        size: Any,
        is_pii: str,
    ) -> None:
        """Create one custom field, tolerating a racing admin.

        The vendor API's size limit is a character-count cap on the
        value's string form, enforced for INTEGER fields too, not
        only CHAR (confirmed live: size 1 only accepts a single digit
        0-9) - so the action's own Field Size parameter is honoured
        for INTEGER the same as CHAR. BOOLEAN is the one exception:
        confirmed live that maxAllowedSize is not enforced on it at
        all ("true"/"false" write successfully even at size 1), so
        the action's Field Size value is ignored for a BOOLEAN field
        and the fixed minimum is sent instead, rather than depending
        on an admin-configured number that has no effect anyway.

        Args:
            context (Dict): Request context.
            field_name (str): Display name of the field.
            data_type (str): INTEGER or BOOLEAN.
            size (Any): Maximum number of characters. Ignored for
                BOOLEAN.
            is_pii (str): Yes or No.

        Raises:
            ManageEngineEndpointCentralPluginException: When the
                field cannot be created.
        """
        upper_type = (data_type or DATA_TYPE_INTEGER).upper()
        resolved_size = (
            MIN_CUSTOM_FIELD_SIZE
            if upper_type == DATA_TYPE_BOOLEAN
            else self.parser.to_int(size) or MIN_CUSTOM_FIELD_SIZE
        )
        self.manageengine_helper.create_custom_field(
            context=context,
            field_name=field_name,
            data_type=upper_type,
            size=resolved_size,
            is_pii=str(is_pii).strip() == TOGGLE_YES,
        )

    def _normalize_custom_value(
        self, value: str, definition: Dict
    ) -> str:
        """Check a value against a field and format it for the API.

        Every value in the write body is a string: a JSON boolean is
        rejected by the endpoint's schema with a 415.

        Args:
            value (str): Value from the action configuration.
            definition (Dict): Custom field definition to write to.

        Returns:
            str: Value ready to send.

        Raises:
            ManageEngineEndpointCentralPluginException: When the
                value does not fit the field.
        """
        data_type = (
            self.parser.clean_text(definition.get("dataType")) or ""
        ).upper()
        max_size = self.parser.to_int(
            definition.get("maxAllowedSize")
        )
        field_name = (
            self.parser.clean_text(definition.get("displayName")) or ""
        )
        outcome = self._check_value_for_type(
            value, data_type, max_size
        )
        if outcome is not True:
            raise ManageEngineEndpointCentralPluginException(
                VALUE_TYPE_MISMATCH_MESSAGE.format(
                    field_name=field_name,
                    data_type=data_type or "unknown",
                    size=(
                        max_size if max_size is not None else "unknown"
                    ),
                )
            )
        text = str(value).strip()
        if data_type == DATA_TYPE_BOOLEAN:
            return self._boolean_value(text)
        return text

    def _boolean_value(self, text: str) -> str:
        """Turn a boolean value into the string the API wants.

        A JSON boolean is rejected by the endpoint's schema with a
        415, so the value is sent as "1" or "0".

        Args:
            text (str): Value from the action configuration.

        Returns:
            str: "1" when the value is true, else "0".
        """
        return "1" if text.strip().lower() in BOOLEAN_TRUE_VALUES else "0"

    def _execute_group(
        self,
        context: Dict,
        actions: List,
        action_value: str,
        revert: bool = False,
    ) -> ActionResult:
        """Add members to, or remove them from, an MDM group.

        Reverting flips the operation: undoing an add removes the
        members, and undoing a remove adds them back. A 'Create new
        group' target is never created on revert, only looked up by
        name, since a group the forward run did not actually create
        has no members to undo.

        Args:
            context (Dict): Request context.
            actions (List): Actions from the platform.
            action_value (str): Device group or user group action.
            revert (bool): True to perform the opposite operation.

        Returns:
            ActionResult: Result carrying the failed action IDs.
        """
        action_label = self._action_label(action_value)
        is_device = action_value == ACTION_DEVICE_GROUP
        id_param = PARAM_DEVICE_ID if is_device else PARAM_USER_ID
        grouped, failed_action_ids = self._group_actions(
            actions,
            id_param,
            [
                PARAM_TARGET_GROUP,
                PARAM_NEW_GROUP_NAME,
                PARAM_GROUP_DESCRIPTION,
                PARAM_GROUP_OPERATION,
            ],
            action_label,
        )
        state = {}
        total = 0
        total_failed = 0
        for key, id_map in grouped.items():
            member_ids = list(id_map)
            total += len(member_ids)
            target_group, new_name, description, operation = key
            try:
                if operation not in GROUP_OPERATIONS:
                    # Never infer the operation from an unexpected
                    # value: the wrong guess removes members the admin
                    # asked to add.
                    raise ManageEngineEndpointCentralPluginException(
                        INVALID_OPERATION_MESSAGE.format(
                            value=operation,
                            field_name=self._param_label(
                                PARAM_GROUP_OPERATION
                            ),
                            allowed_values=GROUP_OPERATIONS,
                        )
                    )
                group_id, group_name = self._resolve_group(
                    context,
                    action_value,
                    target_group,
                    new_name,
                    description,
                    state,
                    revert=revert,
                )
                is_add = operation == GROUP_OPERATION_ADD
                if revert:
                    is_add = not is_add
                failed_members = self._apply_group_membership(
                    context=context,
                    group_id=group_id,
                    group_name=group_name,
                    member_ids=member_ids,
                    is_add=is_add,
                )
            except ManageEngineEndpointCentralPluginException as exp:
                total_failed += len(member_ids)
                failed_action_ids.extend(
                    self._collect_action_ids(id_map, member_ids)
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Could not run the"
                        f" '{action_label}' action on"
                        f" {len(member_ids)} record(s). Error: {exp}"
                    ),
                    resolution=(
                        "Verify that the MDM module is enabled and"
                        " that the MDM group scopes are granted."
                    ),
                )
                continue
            total_failed += len(failed_members)
            failed_action_ids.extend(
                self._collect_action_ids(id_map, failed_members)
            )
        summary = self._log_action_summary(
            action_label, total, total_failed
        )
        return self._action_result(failed_action_ids, summary)

    def _apply_group_membership(
        self,
        context: Dict,
        group_id: str,
        group_name: str,
        member_ids: List[str],
        is_add: bool,
    ) -> List[str]:
        """Bring one group's membership to the wanted state.

        Adding a member that is already in the group is rejected by
        Endpoint Central, so the current membership is read first and
        members that are already in the wanted state are left alone
        and counted as done. The membership is read again afterwards,
        because the HTTP status alone does not prove the change
        happened.

        Args:
            context (Dict): Request context.
            group_id (str): MDM group ID.
            group_name (str): MDM group name.
            member_ids (List[str]): Members to add or remove.
            is_add (bool): True to add, False to remove.

        Returns:
            List[str]: Members the operation failed on.
        """
        helper = self.manageengine_helper
        current = set(
            helper.fetch_group_members(
                context=context,
                group_id=group_id,
                group_name=group_name,
            )
        )
        if is_add:
            pending = [
                member for member in member_ids
                if member not in current
            ]
        else:
            pending = [
                member for member in member_ids if member in current
            ]
        already_done = len(member_ids) - len(pending)
        self._change_group_members(
            context, group_id, group_name, pending, is_add
        )
        try:
            final = set(
                helper.fetch_group_members(
                    context=context,
                    group_id=group_id,
                    group_name=group_name,
                )
            )
        except ManageEngineEndpointCentralPluginException as exp:
            # Without the read back there is no proof of what changed,
            # so the members that were touched are reported as failed
            # rather than assumed done.
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Could not confirm the"
                    f" membership of the group '{group_name}' after"
                    f" the change. Error: {exp}"
                ),
                resolution=(
                    "Check the membership of the group in the"
                    " Endpoint Central console."
                ),
            )
            return list(pending)
        failed = [
            member
            for member in member_ids
            if (member in final) is not is_add
        ]
        verb = "Added" if is_add else "Removed"
        preposition = "to" if is_add else "from"
        state = "in" if is_add else "out of"
        # Members that were already in the wanted state were
        # never written, so they are reported apart from the ones
        # this action actually changed.
        changed = len(member_ids) - len(failed) - already_done
        failure_clause = (
            f" Failed on {len(failed)} member(s)." if failed else ""
        )
        if changed <= 0 and not failed:
            summary = (
                f"{self.log_prefix}: No change was needed for the"
                f" group '{group_name}': all {already_done}"
                f" member(s) were already {state} it."
            )
        else:
            already_clause = (
                f" {already_done} member(s) were already {state}"
                " it." if already_done else ""
            )
            summary = (
                f"{self.log_prefix}: {verb} {changed} member(s)"
                f" {preposition} the group"
                f" '{group_name}'.{already_clause}"
                f"{failure_clause}"
            )
        self.logger.info(
            message=summary,
            details=(
                f"Member(s) already done: {already_done}."
                f" Member ID(s): {', '.join(member_ids)}"
            ),
        )
        return failed

    def _change_group_members(
        self,
        context: Dict,
        group_id: str,
        group_name: str,
        pending: List[str],
        is_add: bool,
    ) -> None:
        """Add or remove the members that are not already done.

        A chunk that fails is logged and left behind, so the chunks
        that follow still run and the read back still decides the
        real outcome.

        Args:
            context (Dict): Request context.
            group_id (str): MDM group ID.
            group_name (str): MDM group name.
            pending (List[str]): Members that still need the change.
            is_add (bool): True to add, False to remove.
        """
        helper = self.manageengine_helper
        failed_members = []
        last_error = None
        if is_add:
            batches = self._chunk(pending, GROUP_MEMBER_BATCH_SIZE)
        else:
            batches = [[member] for member in pending]
        for batch in batches:
            try:
                if is_add:
                    helper.add_group_members(
                        context=context,
                        group_id=group_id,
                        group_name=group_name,
                        member_ids=batch,
                    )
                else:
                    helper.remove_group_member(
                        context=context,
                        group_id=group_id,
                        group_name=group_name,
                        member_id=batch[0],
                    )
            except ManageEngineEndpointCentralPluginException as exp:
                failed_members.extend(batch)
                last_error = exp
        if failed_members:
            verb = "add" if is_add else "remove"
            preposition = "to" if is_add else "from"
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Could not {verb}"
                    f" {len(failed_members)} member(s) {preposition}"
                    f" the group '{group_name}'. Error: {last_error}"
                ),
                details=f"Member ID(s): {', '.join(failed_members)}",
                resolution=(
                    "Verify that the MDM group scopes are granted."
                    " Removing a member needs a different scope from"
                    " adding one."
                ),
            )

    def _resolve_group(
        self,
        context: Dict,
        action_value: str,
        target_group: str,
        new_name: str,
        description: str,
        state: Dict,
        revert: bool = False,
    ) -> Tuple[str, str]:
        """Find or create the MDM group an action acts on.

        A 'Create new group' target is only ever looked up by name
        while reverting, never created: a group the forward run
        never actually created has no members on it to undo, so
        creating one here would just add an empty group and report
        the revert as done.

        Args:
            context (Dict): Request context.
            action_value (str): Device group or user group action.
            target_group (str): Selected group value.
            new_name (str): Name of the group to create.
            description (str): Description of the group to create.
            state (Dict): Data shared between action groups.
            revert (bool): True to never create the group.

        Returns:
            Tuple[str, str]: Group ID and group name.

        Raises:
            ManageEngineEndpointCentralPluginException: When the
                group cannot be found or created.
        """
        group_type = ACTION_GROUP_TYPES[action_value]
        if target_group != CREATE_NEW_GROUP_VALUE:
            group_id, group_name, _ = (
                self.parser.split_choice_value(target_group, 3)
            )
            return group_id, group_name
        existing = self._find_group_by_name(
            context, new_name, group_type, state
        )
        if existing:
            return existing
        if revert:
            raise ManageEngineEndpointCentralPluginException(
                REVERT_GROUP_NOT_FOUND_MESSAGE.format(
                    group_name=new_name
                )
            )
        try:
            response = self.manageengine_helper.create_mdm_group(
                context=context,
                name=new_name,
                group_type=group_type,
                description=description,
            )
        except ManageEngineEndpointCentralPluginException:
            existing = self._find_group_by_name(
                context, new_name, group_type, state, reload_groups=True
            )
            if existing:
                return existing
            raise ManageEngineEndpointCentralPluginException(
                GROUP_EXISTS_MESSAGE.format(group_name=new_name)
            )
        group_id = self.parser.clean_text(
            (response or {}).get("group_id")
        )
        if not group_id:
            raise ManageEngineEndpointCentralPluginException(
                GROUP_EXISTS_MESSAGE.format(group_name=new_name)
            )
        state["groups"] = None
        return group_id, new_name

    def _find_group_by_name(
        self,
        context: Dict,
        name: str,
        group_type: str,
        state: Dict,
        reload_groups: bool = False,
    ) -> Optional[Tuple[str, str]]:
        """Find an MDM group by name and type.

        Args:
            context (Dict): Request context.
            name (str): Group name to look for.
            group_type (str): 6 for a device group, 7 for a user one.
            state (Dict): Data shared between action groups.
            reload_groups (bool): Read the groups again even when they
                are already cached.

        Returns:
            Tuple[str, str]: Group ID and name, or None.
        """
        if reload_groups or state.get("groups") is None:
            state["groups"] = (
                self.manageengine_helper.fetch_mdm_groups(context)
            )
        target = (name or "").strip().lower()
        for group in state["groups"] or []:
            if not isinstance(group, dict):
                continue
            group_name = self.parser.clean_text(group.get("name"))
            if not group_name or group_name.lower() != target:
                continue
            if self.parser.clean_text(
                group.get("group_type")
            ) != group_type:
                continue
            group_id = self.parser.clean_text(group.get("group_id"))
            if group_id:
                return group_id, group_name
        return None

    # ------------------------------------------------------------------
    # Configuration validation
    # ------------------------------------------------------------------

    def validate(self, configuration: dict) -> ValidationResult:
        """Validate the plugin configuration.

        Args:
            configuration (dict): Plugin configuration.

        Returns:
            ValidationResult: Success or failure with a message.
        """
        helper = self.manageengine_helper
        (
            _,
            _,
            client_id,
            client_secret,
            auth_code,
            additional_details,
            live_only,
        ) = helper.get_config_params(configuration)
        (
            region,
            custom_base_url,
            custom_accounts_url,
        ) = helper.get_url_params(configuration)
        if result := helper.validate_parameters(
            field_name=CONFIG_FIELD_LABELS[CONFIG_REGION],
            field_value=region,
            field_type=str,
            parameter_type=CONFIGURATION,
            allowed_values=ALLOWED_REGIONS,
        ):
            return result
        # The two URL parameters are hidden unless the region is
        # Custom, so values left behind by an earlier selection
        # are ignored rather than validated.
        is_custom_region = region == CUSTOM_REGION_VALUE
        for config_key, value in (
            (CONFIG_CUSTOM_BASE_URL, custom_base_url),
            (CONFIG_CUSTOM_ACCOUNTS_URL, custom_accounts_url),
        ):
            if result := helper.validate_parameters(
                field_name=CONFIG_FIELD_LABELS[config_key],
                field_value=value,
                field_type=str,
                parameter_type=CONFIGURATION,
                custom_validation_func=(
                    helper.is_valid_url if is_custom_region else None
                ),
                is_required=is_custom_region,
            ):
                return result
        if result := helper.validate_parameters(
            field_name=CONFIG_FIELD_LABELS[CONFIG_CLIENT_ID],
            field_value=client_id,
            field_type=str,
            parameter_type=CONFIGURATION,
        ):
            return result
        if result := helper.validate_parameters(
            field_name=CONFIG_FIELD_LABELS[CONFIG_CLIENT_SECRET],
            field_value=client_secret,
            field_type=str,
            parameter_type=CONFIGURATION,
        ):
            return result
        if result := helper.validate_parameters(
            field_name=CONFIG_FIELD_LABELS[CONFIG_AUTH_CODE],
            field_value=auth_code,
            field_type=str,
            parameter_type=CONFIGURATION,
        ):
            return result
        if result := helper.validate_parameters(
            field_name=CONFIG_FIELD_LABELS[CONFIG_ADDITIONAL_DETAILS],
            field_value=additional_details,
            field_type=list,
            parameter_type=CONFIGURATION,
            allowed_values=ADDITIONAL_DETAIL_VALUES,
            is_required=False,
        ):
            return result
        if result := helper.validate_parameters(
            field_name=CONFIG_FIELD_LABELS[CONFIG_LIVE_ONLY],
            field_value=live_only,
            field_type=str,
            parameter_type=CONFIGURATION,
            allowed_values=TOGGLE_VALUES,
            is_required=False,
        ):
            return result
        configure_pagination_limits = configuration.get(
            CONFIG_CONFIGURE_PAGINATION_LIMITS, TOGGLE_NO
        )
        if result := helper.validate_parameters(
            field_name=CONFIG_FIELD_LABELS[
                CONFIG_CONFIGURE_PAGINATION_LIMITS
            ],
            field_value=configure_pagination_limits,
            field_type=str,
            parameter_type=CONFIGURATION,
            allowed_values=TOGGLE_VALUES,
            is_required=False,
        ):
            return result
        # The seven page-size parameters are hidden in the UI unless
        # this toggle is 'Yes', so a value left behind by an earlier
        # toggle is range-checked only while the toggle actually shows
        # it.
        pagination_limits_enabled = (
            configure_pagination_limits == TOGGLE_YES
        )

        for config_key, _ in PAGE_SIZE_CONFIG_MAP:
            # Vulnerability Pull Page Size and Misconfiguration Pull
            # Page Size each drive an endpoint that rejects anything
            # above 500, so those two are capped there instead of at
            # MAX_PAGE_SIZE.
            max_page_size = (
                THREAT_MAX_PAGE_SIZE
                if config_key
                in (
                    CONFIG_VULNERABILITY_PULL_PAGE_SIZE,
                    CONFIG_MISCONFIGURATION_PULL_PAGE_SIZE,
                )
                else MAX_PAGE_SIZE
            )

            def _validate_page_size(value: int, max_page_size=max_page_size):
                if MIN_PAGE_SIZE <= value <= max_page_size:
                    return True
                return (
                    f"Enter a value between {MIN_PAGE_SIZE} and"
                    f" {max_page_size}."
                )

            if result := helper.validate_parameters(
                field_name=CONFIG_FIELD_LABELS[config_key],
                field_value=configuration.get(config_key),
                field_type=int,
                parameter_type=CONFIGURATION,
                custom_validation_func=(
                    _validate_page_size
                    if pagination_limits_enabled
                    else None
                ),
                is_required=False,
            ):
                return result
        if result := self._validate_required_field_in_entity_mappings():
            return result
        return self._validate_auth_params(configuration)

    def _validate_required_field_in_entity_mappings(
        self,
    ) -> Optional[ValidationResult]:
        """Check that the required fields are mapped on the entity.

        Returns:
            ValidationResult: On failure, else None.
        """
        mapped_entities = getattr(self, "mappedEntities", None) or []
        for mapped_entity in mapped_entities:
            if not isinstance(mapped_entity, dict):
                continue
            if mapped_entity.get("entity") != DEVICES_ENTITY:
                continue
            mapped_fields = set()
            for field in mapped_entity.get("fields") or []:
                if isinstance(field, dict) and field.get("source"):
                    mapped_fields.add(field.get("source"))
            missing = [
                field_name
                for field_name in REQUIRED_ENTITY_FIELDS
                if field_name not in mapped_fields
            ]
            if missing:
                names = ", ".join(f"'{name}'" for name in missing)
                err_msg = (
                    f"Missing required field(s) {names} in the entity"
                    f" mappings of the {DEVICES_ENTITY} entity."
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}:"
                        f" {VALIDATION_ERROR_MESSAGE} {err_msg}"
                    ),
                    resolution=(
                        "Map the required fields in the entity"
                        " mappings of the plugin configuration."
                    ),
                )
                return ValidationResult(
                    success=False, message=err_msg
                )
        return None

    def _validate_auth_params(
        self, configuration: dict
    ) -> ValidationResult:
        """Check the credentials and the selected categories.

        Two calls must work for the plugin to run at all, and they
        are made in the order that makes a failure easiest to read:
        the server properties call answers "can this token reach
        this tenant at all", and the computer list answers "is the
        SOM scope granted". A selected category that cannot be read
        is reported but does not fail the configuration, because
        the plugin skips such a category on every pull and still
        returns the devices.

        Args:
            configuration (dict): Plugin configuration.

        Returns:
            ValidationResult: Success or failure with a message.
        """
        helper = self.manageengine_helper
        logger_msg = (
            f"validating the connectivity with {PLATFORM_NAME}"
        )
        try:
            access_token = self._get_access_token(
                configuration=configuration, is_validation=True
            )
            context = helper.build_context(
                configuration=configuration,
                access_token=access_token,
                ssl_validation=self.ssl_validation,
                proxy=self.proxy,
                storage=self._get_storage(),
            )
            base_url = context["base_url"]
            self._validation_call(
                context=context,
                logger_msg=logger_msg,
                url=SERVER_PROPERTIES_ENDPOINT.format(
                    base_url=base_url
                ),
                params={},
            )
            self._validation_call(
                context=context,
                logger_msg="validating the computer list access",
                url=SOM_COMPUTERS_ENDPOINT.format(base_url=base_url),
                params={"pagelimit": 1},
            )
            self._check_selected_categories(context, configuration)
            self.logger.debug(
                f"{self.log_prefix}: Successfully validated the"
                " configuration parameters."
            )
            return ValidationResult(
                success=True, message="Validation successful."
            )
        except ManageEngineEndpointCentralPluginException as exp:
            return ValidationResult(success=False, message=str(exp))
        except Exception as exp:
            err_msg = (
                f"Unexpected error occurred while {logger_msg}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
            )
            return ValidationResult(success=False, message=err_msg)

    def _validation_call(
        self,
        context: Dict,
        logger_msg: str,
        url: str,
        params: Dict,
    ):
        """Make one small API call during validation.

        Args:
            context (Dict): Request context.
            logger_msg (str): What the call is doing, used in logs.
            url (str): Request URL.
            params (Dict): Query parameters.

        Returns:
            Dict: Parsed response body.
        """
        return self.manageengine_helper.api_helper(
            logger_msg=logger_msg,
            url=url,
            ssl_validation=self.ssl_validation,
            proxy=self.proxy,
            params=params,
            headers=self.manageengine_helper.context_headers(
                context
            ),
            configuration=context.get("configuration"),
            storage=context.get("storage"),
            is_validation=True,
        )

    def _check_selected_categories(
        self, context: Dict, configuration: dict
    ) -> None:
        """Check that every selected category can be read.

        Each category is probed on its own endpoint, so a missing
        scope or an unlicensed module is reported here rather than
        turning up as a skipped category on the first pull. A failing
        probe does not fail the configuration: the plugin skips that
        category and still returns the devices.

        Args:
            context (Dict): Request context.
            configuration (dict): Plugin configuration.
        """
        categories = self._selected_categories(configuration)
        if not categories:
            return
        sample_id = None
        if {DETAIL_CUSTOM_FIELDS, DETAIL_FIREWALL} & set(categories):
            sample_id = self._sample_resource_id(context)
        probes = self._category_probes(
            context["base_url"], sample_id
        )
        for category in categories:
            probe = probes.get(category)
            if not probe:
                continue
            label = DETAIL_LABELS.get(category, category)
            try:
                self._validation_call(
                    context=context,
                    logger_msg=(
                        f"validating access to the '{label}' details"
                    ),
                    url=probe[0],
                    params=probe[1],
                )
            except ManageEngineEndpointCentralPluginException as exp:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: The '{label}' details"
                        " cannot be read with this configuration."
                        f" Error: {exp}"
                    ),
                    resolution=(
                        f"Grant the OAuth scope of the '{label}'"
                        " details and verify that the module is"
                        " licensed on the tenant. The plugin skips"
                        " these details until then, and still pulls"
                        " the devices."
                    ),
                )

    def _sample_resource_id(self, context: Dict) -> Optional[str]:
        """Read the Resource ID of any one computer, if there is one.

        Args:
            context (Dict): Request context.

        Returns:
            str: A Resource ID, or None when none could be read.
        """
        try:
            return self.manageengine_helper.fetch_sample_resource_id(
                context
            )
        except ManageEngineEndpointCentralPluginException:
            return None

    def _category_probes(
        self, base_url: str, sample_id: Optional[str]
    ) -> Dict:
        """Build the one small call that checks each category.

        Args:
            base_url (str): Endpoint Central URL.
            sample_id (str): Resource ID used by the per device
                probes, or None when none could be read.

        Returns:
            Dict: Category to the URL and parameters of its probe.
        """
        probes = {
            DETAIL_PATCH_COMPLIANCE: (
                SYSTEM_COMPLIANCE_ENDPOINT.format(base_url=base_url),
                {"pageLimit": 1},
            ),
            DETAIL_VULNERABILITIES: (
                HOST_VULNERABILITIES_ENDPOINT.format(
                    base_url=base_url
                ),
                {"pageLimit": 1},
            ),
            DETAIL_MISCONFIGURATIONS: (
                HOST_MISCONFIGURATIONS_ENDPOINT.format(
                    base_url=base_url
                ),
                {"pageLimit": 1},
            ),
            DETAIL_PROHIBITED_SOFTWARE: (
                PROHIBITED_SOFTWARE_ENDPOINT.format(
                    base_url=base_url
                ),
                {
                    "toolID": PROHIBITED_SOFTWARE_TOOL_ID,
                    "pageLimit": 1,
                },
            ),
            DETAIL_USER_DETAILS: (
                MDM_DEVICES_ENDPOINT.format(base_url=base_url),
                dict(MDM_SERVICE_PARAM, limit=1),
            ),
            DETAIL_EDR: (
                EDR_DEVICES_ENDPOINT.format(base_url=base_url),
                {"pageLimit": 1},
            ),
        }
        if sample_id:
            probes[DETAIL_CUSTOM_FIELDS] = (
                CUSTOM_FIELDS_ENDPOINT.format(
                    base_url=base_url, resource_id=sample_id
                ),
                {},
            )
            probes[DETAIL_FIREWALL] = (
                FIREWALL_ENDPOINT.format(
                    base_url=base_url, resource_id=sample_id
                ),
                {},
            )
        return probes
