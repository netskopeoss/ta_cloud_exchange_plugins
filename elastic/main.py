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

Elastic plugin.
"""

import json
import traceback
from typing import Dict, List, Tuple, Union

from jsonpath import jsonpath

from netskope.common.utils import AlertsHelper
from netskope.integrations.cls.plugin_base import (
    PluginBase,
    ValidationResult,
    PushResult,
)
from .utils.client import (
    ElasticClient,
)
from .utils.helper import (
    get_elastic_mappings,
    validate_elastic_mappings,
)
from .utils.ecs_generator import (
    ECSGenerator,
)
from .utils.validator import (
    ElasticValidator,
)
from .utils.exceptions import (
    MappingValidationError,
    EmptyExtensionError,
    FieldNotFoundError,
    ElasticPluginException,
)
from .utils.constants import (
    BATCH_SIZE,
    DEFAULT_CHUNK_SIZE,
    MODULE_NAME,
    PLATFORM_NAME,
    PLUGIN_NAME,
    PLUGIN_VERSION,
    POSSIBLE_HEADERS,
    VALIDATION_ERROR_MESSAGE,
)


class ElasticPlugin(PluginBase):
    """The Elastic plugin implementation class."""

    def __init__(self, name, *args, **kwargs):
        """Elastic plugin initializer.

        Args:
           name (str): Plugin configuration name.
        """
        super().__init__(name, *args, **kwargs)
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{MODULE_NAME} {self.plugin_name}"

        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"

    def _get_plugin_info(self) -> Tuple:
        """Get plugin name and version from manifest.

        Returns:
            tuple: Tuple of plugin's name and version pulled from manifest.
        """
        try:
            manifest_json = ElasticPlugin.metadata
            plugin_name = manifest_json.get("name", PLUGIN_NAME)
            plugin_version = manifest_json.get("version", PLUGIN_VERSION)
            return plugin_name, plugin_version
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{MODULE_NAME} {PLUGIN_NAME}: Error occurred while"
                    f" getting plugin details. Error: {exp}"
                ),
                details=str(traceback.format_exc()),
            )

        return PLUGIN_NAME, PLUGIN_VERSION

    def _is_json_format(self, configuration: Dict) -> bool:
        """Check whether the JSON format is selected for the configuration.

        The manifest declares "format_options", so the core hands over
        "transformData" as the selected format value ("ecs"/"json") rather
        than a boolean.

        Any value other than "json" is treated as ECS on purpose: the CE
        6.0.0 migration rewrites every pre-existing transformed configuration
        to the literal "cef", regardless of the plugin's own format value.

        Args:
            configuration (Dict): Configuration dictionary.

        Returns:
            bool: True when the data has to be ingested in JSON format.
        """
        return configuration.get("transformData", "json") == "json"

    def _get_config_params(
        self, configuration: Dict, params_to_get: List[str] = None
    ):
        """Get the required configuration parameters.

        Args:
            configuration (Dict): Plugin configuration dictionary.
            params_to_get (List[str]): Subset of parameter keys to return.
                If None, all the parameters are returned as a tuple.

        Returns:
            tuple or single value of the requested parameters.
        """
        all_params = {
            "server_address": configuration.get("server_address", "").strip()
            if isinstance(configuration.get("server_address"), str)
            else configuration.get("server_address"),
            "server_port": configuration.get("server_port"),
            "transform_data_json": self._is_json_format(configuration),
        }

        if not params_to_get:
            return tuple(all_params.values())

        result = [all_params.get(param) for param in params_to_get]
        return result[0] if len(result) == 1 else tuple(result)

    def _validate_configuration_parameters(
        self,
        field_name: str,
        field_value: Union[str, List, bool, int],
        field_type: type,
        is_required: bool = True,
        allowed_values: list = None,
        validation_err_msg: str = VALIDATION_ERROR_MESSAGE,
        range_validation: bool = False,
        range_values: Tuple[int, int] = None,
        required_field_message: str = None,
    ) -> Union[ValidationResult, None]:
        """Validate a configuration field.

        Args:
            field_name (str): Name of the field to validate.
            field_value: Value of the field to validate.
            field_type (type): Expected type of the field.
            is_required (bool): Whether the field is required.
            allowed_values (list): List of allowed values for the field.
            validation_err_msg (str): Base validation error message.
            range_validation (bool): Whether to validate range for
                numeric fields.
            range_values (Tuple[int, int]): (min, max) for range validation.
            required_field_message (str): Custom message when the field is
                required but empty.

        Returns:
            ValidationResult on failure, None on success.
        """
        if field_type is str and isinstance(field_value, str):
            field_value = field_value.strip()

        if (
            is_required
            and not isinstance(field_value, int)
            and not field_value
        ):
            err_msg = (
                required_field_message
                if required_field_message
                else f"{field_name} is a required configuration parameter."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {validation_err_msg} {err_msg}",
                resolution=(
                    f"Ensure that {field_name} value is provided in the"
                    " configuration parameters."
                ),
            )
            return ValidationResult(success=False, message=err_msg)

        # Type check
        if field_value and not isinstance(field_value, field_type):
            err_msg = (
                "Invalid value provided for the configuration"
                f" parameter '{field_name}'."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {validation_err_msg} {err_msg}",
                resolution=(
                    f"Ensure that valid value for {field_name} is provided"
                    " in the configuration parameters."
                ),
            )
            return ValidationResult(success=False, message=err_msg)

        # Range validation for numeric fields
        if range_validation and range_values:
            if not (range_values[0] <= field_value <= range_values[1]):
                err_msg = (
                    "Invalid value provided for the configuration"
                    f" parameter '{field_name}'. It should be in range"
                    f" {str(range_values[0])} to {str(range_values[1])}."
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: {validation_err_msg} {err_msg}"
                    ),
                    resolution=(
                        f"Ensure that valid value for {field_name} is"
                        " provided in the configuration parameters and it"
                        f" should be in range {str(range_values[0])} to"
                        f" {str(range_values[1])}."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

        # Allowed values check
        if (
            allowed_values
            and field_type is str
            and field_value not in allowed_values
        ):
            err_msg = (
                "Invalid value provided for the configuration"
                f" parameter '{field_name}'. Allowed values are"
                f" {', '.join(str(value) for value in allowed_values)}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {validation_err_msg} {err_msg}",
                resolution=(
                    f"Ensure that valid value for {field_name} is provided"
                    " in the configuration parameters and it should be one"
                    f" of {', '.join(str(value) for value in allowed_values)}."
                ),
            )
            return ValidationResult(success=False, message=err_msg)

    def test_server_connectivity(self, configuration: Dict):
        """Tests whether the configured server is reachable or not.

        Args:
            configuration (Dict): Configuration dictionary.
        """
        elastic_client = ElasticClient(
            configuration, self.logger, self.log_prefix
        )
        try:
            # Elastic Client
            elastic_client.get_socket(is_validation=True)
        except ElasticPluginException:
            raise
        except Exception as err:
            err_msg = (
                f"Unable to establish connection with {PLATFORM_NAME} Server."
                " Verify the Server Address and Server Port provided in the"
                " configuration parameters."
            )
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {VALIDATION_ERROR_MESSAGE} {err_msg}"
                    f" Error: {err}"
                ),
                resolution=(
                    f"Ensure that the {PLATFORM_NAME} Agent is running and"
                    " listening on the configured Server Address and"
                    " Server Port."
                ),
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)
        finally:
            elastic_client.close(is_validation=True)

    def validate_mappings(self) -> ValidationResult:
        """Validate the Elastic mappings for all the data types.

        Invoked by the core whenever the mapping file is saved, with the
        plugin instantiated without a configuration. It must therefore not
        rely on self.configuration.

        Returns:
            ValidationResult: Result indicating the mapping validation
                outcome and message.
        """
        validation_err_msg = (
            f"{self.log_prefix}: Mapping validation error occurred."
        )
        err_msg = "Invalid attribute mapping provided."
        elastic_validator = ElasticValidator(self.logger, self.log_prefix)

        def _validate_json_data(json_string):
            """Validate that the jsonData should not be empty."""
            try:
                json_object = json.loads(json_string)
                if not bool(json_object):
                    raise ValueError("JSON data should not be empty.")
            except json.decoder.JSONDecodeError as err:
                raise ValueError(f"Invalid JSON: {err}")
            except Exception as err:
                raise ValueError(
                    f"Error occurred while validating JSON: {err}."
                )
            return json_object

        if not self.mappings:
            self.logger.error(
                message=f"{validation_err_msg} {err_msg}",
                resolution=(
                    "Ensure that a mapping file is selected in the"
                    " Basic Configuration of the plugin."
                ),
            )
            return ValidationResult(success=False, message=err_msg)

        try:
            mappings = _validate_json_data(self.mappings.get("jsonData"))
        except Exception as err:
            return ValidationResult(success=False, message=str(err))

        if not isinstance(
            mappings, dict
        ) or not elastic_validator.validate_elastic_map(mappings):
            self.logger.error(
                message=f"{validation_err_msg} {err_msg}",
                resolution=(
                    "Verify the mapping file provided in the"
                    " Basic Configuration of the plugin."
                ),
            )
            return ValidationResult(success=False, message=err_msg)

        for data_type in mappings.get("taxonomy", {}).keys():
            try:
                self.logger.info(
                    f"{self.log_prefix}: Validating the mappings for"
                    f" {PLATFORM_NAME} {data_type}."
                )
                validate_elastic_mappings(mappings, data_type)
            except MappingValidationError as mapping_validation_error:
                self.logger.error(
                    message=(
                        f"{validation_err_msg} {err_msg} Error:"
                        f" {mapping_validation_error}"
                    ),
                    resolution=(
                        "Verify the mapping file provided in the"
                        " Basic Configuration of the plugin."
                    ),
                    details=str(traceback.format_exc()),
                )
                return ValidationResult(success=False, message=err_msg)

        return ValidationResult(
            success=True, message="Mappings validation successful."
        )

    def validate(self, configuration: Dict) -> ValidationResult:
        """Validate the configuration parameters dict.

        Validation order:
          1. Server Address
          2. Server Port
          3. Connectivity with the Elastic Agent
          4. Mappings

        Args:
            configuration (Dict): Configuration parameters.

        Returns:
            ValidationResult: Validation result with flag and message.
        """
        validation_err_msg = VALIDATION_ERROR_MESSAGE

        server_address, server_port, _ = self._get_config_params(configuration)

        # Validate Server Address
        if address_result := self._validate_configuration_parameters(
            field_name="Server Address",
            field_value=server_address,
            field_type=str,
            is_required=True,
            validation_err_msg=validation_err_msg,
        ):
            return address_result

        if server_address in ["127.0.0.1", "0.0.0.0"]:
            err_msg = (
                "Invalid Server Address provided in the configuration"
                f" parameters. If the {PLATFORM_NAME} Agent is deployed on"
                " the same machine as Cloud Exchange, use the IP address of"
                " the machine as the Server Address."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {validation_err_msg} {err_msg}",
                resolution=(
                    "Provide the IP address of the machine instead of a"
                    " loopback or wildcard address as the Server Address."
                ),
            )
            return ValidationResult(success=False, message=err_msg)

        # Validate Server Port
        if port_result := self._validate_configuration_parameters(
            field_name="Server Port",
            field_value=server_port,
            field_type=int,
            is_required=True,
            range_validation=True,
            range_values=(0, 65535),
            validation_err_msg=validation_err_msg,
        ):
            return port_result

        # Validate connectivity with the Elastic Agent
        try:
            self.test_server_connectivity(configuration)
        except ElasticPluginException as exp:
            return ValidationResult(success=False, message=str(exp))
        except Exception as exp:
            err_msg = (
                f"Unable to establish connection with {PLATFORM_NAME} Server."
                " Verify the Server Address and Server Port provided in the"
                " configuration parameters."
            )
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {validation_err_msg} {err_msg}"
                    f" Error: {exp}"
                ),
                resolution=(
                    f"Ensure that the {PLATFORM_NAME} Agent is running and"
                    " listening on the configured Server Address and"
                    " Server Port."
                ),
                details=str(traceback.format_exc()),
            )
            return ValidationResult(success=False, message=err_msg)

        # Validate Mappings
        mappings_validation_result = self.validate_mappings()
        if not mappings_validation_result.success:
            return mappings_validation_result

        # The JSON format needs the "json" taxonomy, which the mapping schema
        # does not enforce as it is not required by the ECS format.
        if self._is_json_format(configuration):
            try:
                taxonomy = json.loads(self.mappings.get("jsonData")).get(
                    "taxonomy", {}
                )
            except Exception:
                taxonomy = {}
            if "json" not in taxonomy:
                err_msg = (
                    'The "json" taxonomy is required in the mapping file for'
                    " the JSON format."
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: {validation_err_msg} {err_msg}"
                    ),
                    resolution=(
                        'Ensure that the "json" taxonomy is present in the'
                        " mapping file provided in the Basic Configuration"
                        " of the plugin, or select the ECS format."
                    ),
                )
                return ValidationResult(success=False, message=err_msg)

        self.logger.info(
            f"{self.log_prefix}: Successfully validated"
            f" {PLATFORM_NAME} configuration."
        )
        return ValidationResult(success=True, message="Validation successful.")

    def push(self, transformed_data, data_type, subtype) -> PushResult:
        """Push the transformed_data to the 3rd party platform.

        Args:
            transformed_data (list): The transformed data to be ingested.
            data_type (str): The type of data to be ingested (alert/event)
            subtype (str): The subtype of data to be ingested (DLP,
            anomaly etc. in case of alerts)

        Returns:
            PushResult: Result indicating ingesting outcome and message
        """
        self.logger.info(
            f"{self.log_prefix}: [{data_type}][{subtype}] Ingesting"
            f" {len(transformed_data)} transformed log(s) to"
            f" {PLATFORM_NAME} server."
        )
        # Records consumed from transformed_data, i.e. everything before this
        # index has already been handled and must not be re-sent on a retry.
        processed_logs = 0
        successful_log_push_counter, skipped_logs = 0, 0
        elastic_client = ElasticClient(
            self.configuration, self.logger, self.log_prefix
        )
        try:
            # Elastic Client
            elastic_client.get_socket()
            for i in range(0, len(transformed_data), BATCH_SIZE):
                batch = transformed_data[i : i + BATCH_SIZE]  # noqa
                lines = [json.dumps(event) + "\n" for event in batch if event]
                try:
                    if lines:
                        elastic_client.push_data("".join(lines))
                except Exception as err:
                    # The socket carries a single stream, so a failed send
                    # leaves the connection unusable. Without an application
                    # level acknowledgement there is no way to know how much
                    # of the failed batch the server has received, so it is
                    # kept in full and re-attempted by the core, while the
                    # batches that were sent completely are dropped.
                    del transformed_data[:processed_logs]
                    err_msg = (
                        f"[{data_type}][{subtype}] Error occurred while"
                        f" ingesting data to {PLATFORM_NAME} server."
                        f" {successful_log_push_counter} log(s) were"
                        " ingested before the failure and"
                        f" {len(transformed_data)} log(s) failed to be"
                        " ingested."
                    )
                    self.logger.error(
                        message=f"{self.log_prefix}: {err_msg} Error: {err}",
                        resolution=(
                            f"Ensure that the {PLATFORM_NAME} Agent is"
                            " running and is able to accept the data on the"
                            " configured Server Address and Server Port."
                        ),
                        details=str(traceback.format_exc()),
                    )
                    raise ElasticPluginException(err_msg)

                processed_logs += len(batch)
                successful_log_push_counter += len(lines)
                skipped_logs += len(batch) - len(lines)

            # Finish the stream. A connection dropped by the server at this
            # point means that the delivery could not be confirmed, so it must
            # not be reported as a success.
            elastic_client.close()
            if elastic_client.close_error:
                err_msg = (
                    f"[{data_type}][{subtype}] Connection with"
                    f" {PLATFORM_NAME} server was dropped before the"
                    " ingestion of the data could be confirmed."
                )
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: {err_msg} Error:"
                        f" {elastic_client.close_error}"
                    ),
                    resolution=(
                        f"Ensure that the {PLATFORM_NAME} Agent is running"
                        " and is able to accept the data on the configured"
                        " Server Address and Server Port."
                    ),
                )
                raise ElasticPluginException(err_msg)

            if skipped_logs > 0:
                self.logger.debug(
                    f"{self.log_prefix}: [{data_type}][{subtype}] Received"
                    f" empty transformed data for {skipped_logs} log(s),"
                    " hence ingestion of those log(s) will be skipped."
                )
            log_msg = (
                f"[{data_type}][{subtype}] Successfully ingested"
                f" {successful_log_push_counter} log(s) to"
                f" {PLATFORM_NAME} server."
            )
            self.logger.info(f"{self.log_prefix}: {log_msg}")
            return PushResult(success=True, message=log_msg)
        except ElasticPluginException:
            raise
        except Exception as err:
            err_msg = (
                f"[{data_type}][{subtype}] Error occurred during"
                " data ingestion."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {err}",
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)
        finally:
            elastic_client.close()

    def get_mapping_value_from_json_path(self, data, json_path):
        """To Fetch the value from given JSON object using given JSON path.

        Args:
            data: JSON object from which the value is to be fetched
            json_path: JSON path indicating the path of the value in given JSON

        Returns:
            fetched value.
        """
        return jsonpath(data, json_path)

    @staticmethod
    def _has_value(value) -> bool:
        """Check whether a mapped value carries data.

        Numbers (including 0 and 0.0) and booleans are real values, so only
        None and empty strings/containers are treated as missing.
        """
        if isinstance(value, (bool, int, float)):
            return True
        return bool(value)

    def get_mapping_value_from_field(self, data, field):
        """To Fetch the value from given field.

        Args:
            data: JSON object from which the value is to be fetched
            field: Field whose value is to be fetched

        Returns:
            fetched value.
        """
        return (
            (data[field], True)
            if self._has_value(data[field])
            else (None, False)
        )

    def get_nested_field_value(self, data, field_path):
        """Extract value from a nested dictionary using dot notation.

        Args:
            data: The data dictionary.
            field_path: Dot separated field path
                (e.g. 'host_info.device_make').

        Returns:
            tuple: (value, exists) where exists is True if the field
                was found.
        """
        try:
            current_data = data
            for part in field_path.split("."):
                if isinstance(current_data, dict) and part in current_data:
                    current_data = current_data[part]
                else:
                    return None, False

            return current_data, True
        except Exception as exp:
            self.logger.debug(
                message=(
                    f"{self.log_prefix}: Error occurred while getting nested"
                    f" field value. Error: {exp}"
                ),
                details=str(traceback.format_exc()),
            )
            return None, False

    def get_subtype_mapping(self, mappings, subtype):
        """To Retrieve subtype mappings (mappings for subtypes of
        alerts/events) case insensitively.

        Args:
            mappings: Mapping JSON from which subtypes are to be retrieved
            subtype: Subtype (e.g. DLP for alerts) for which the mapping is
            to be fetched

        Returns:
            Fetched mapping JSON object

        Raises:
            KeyError: If no mapping is configured for the subtype.
        """
        mappings = {k.lower(): v for k, v in mappings.items()}
        return mappings[subtype.lower()]

    def get_headers(self, header_mappings, data, data_type, subtype):
        """To Create a dictionary of ECS headers from given header mappings
        for given Netskope alert/event record.

        Args:
            subtype: Subtype for which the headers are being transformed
            data_type: Data type for which the headers are being transformed
            header_mappings: ECS header mapping with Netskope fields
            data: The alert/event for which the ECS header is being generated

        Returns:
            header dict
        """
        headers = {}
        mapping_variables = {}
        if data_type != "webtx":
            # Resolving the tenant hits the database, so it is cached for the
            # lifetime of the plugin instance instead of being looked up once
            # per record.
            if not hasattr(self, "tenant"):
                helper = AlertsHelper()
                self.tenant = helper.get_tenant_cls(self.source)
            mapping_variables = {"$tenant_name": self.tenant.name}

        missing_fields = []
        mapped_field_flag = False
        # Iterate over mapped headers
        for ecs_header, header_mapping in header_mappings.items():
            try:
                field_value, mapped_field = self.get_field_value_from_data(
                    header_mapping, data, data_type, subtype, False
                )

                if mapped_field:
                    mapped_field_flag = mapped_field

                # Handle variable mappings
                if (
                    isinstance(field_value, str)
                    and field_value.lower() in mapping_variables
                ):
                    field_value = mapping_variables[field_value.lower()]

                # A header that resolves to nothing is left out rather than
                # stored as None: the ECS generator skips absent headers, but
                # would fail to sanitize a None and drop the field anyway.
                if field_value is not None:
                    headers[ecs_header] = field_value
            except FieldNotFoundError as err:
                missing_fields.append(str(err))

        return headers, mapped_field_flag

    def get_extensions(self, extension_mappings, data, data_type, subtype):
        """Fetch extensions from given mappings.

        Args:
            subtype: Subtype for which the headers are being transformed
            data_type: Data type for which the headers are being transformed
            extension_mappings: Mapping of extensions
            data: The data to be transformed

        Returns:
            extensions (dict)
        """
        extension = {}
        missing_fields = []
        mapped_field_flag = False

        # Iterate over mapped extensions
        for ecs_extension, extension_mapping in extension_mappings.items():
            try:
                field_value, mapped_field = self.get_field_value_from_data(
                    extension_mapping,
                    data,
                    data_type,
                    subtype,
                    is_json_path="is_json_path" in extension_mapping,
                )
                if field_value is not None:
                    extension[ecs_extension] = field_value
                if mapped_field:
                    mapped_field_flag = mapped_field
            except FieldNotFoundError as err:
                missing_fields.append(str(err))

        return extension, mapped_field_flag

    def get_field_value_from_data(
        self, extension_mapping, data, data_type, subtype, is_json_path=False
    ):
        """To Fetch the value of extension based on "mapping" and "default"
          fields.

        Args:
            extension_mapping: Dict containing "mapping" and "default" fields
            data: Data instance retrieved from Netskope
            subtype: Subtype for which the extension are being transformed
            data_type: Data type for which the headers are being transformed
            is_json_path: Whether the mapped value is JSON path or direct
            field name

        Returns:
            Fetched values of extension

        ---------------------------------------------------------------------
             Mapping          |    Response    |    Retrieved Value
        ----------------------|                |
        default  |  Mapping   |                |
        ---------------------------------------------------------------------
           P     |     P      |        P       |           Mapped
           P     |     P      |        NP      |           Default
           P     |     NP     |        P       |           Default
           NP    |     P      |        P       |           Mapped
           P     |     NP     |        NP      |           Default
           NP    |     P      |        NP      |           -
           NP    |     NP     |        P       |           - (Not possible)
           NP    |     NP     |        NP      |           - (Not possible)
        -----------------------------------------------------------------------
        """
        mapped_field = False
        if (
            "mapping_field" in extension_mapping
            and extension_mapping["mapping_field"]
        ):
            if is_json_path:
                # mapped_field will be returned as true only if the value
                # returned is using the mapping_field and not default_value
                value = self.get_mapping_value_from_json_path(
                    data, extension_mapping["mapping_field"]
                )
                if value:
                    mapped_field = True
                    return ",".join([str(val) for val in value]), mapped_field
                else:
                    raise FieldNotFoundError(
                        extension_mapping["mapping_field"]
                    )
            else:
                # If mapping is present in data, map that field, else skip by
                # raising exception
                if (
                    extension_mapping["mapping_field"] in data
                ):  # case #1 and case #4
                    if (
                        extension_mapping.get("transformation") == "Time Stamp"
                        and data[extension_mapping["mapping_field"]]
                    ):
                        try:
                            mapped_field = True
                            return (
                                int(data[extension_mapping["mapping_field"]]),
                                mapped_field,
                            )
                        except Exception:
                            pass
                    value, mapped_field = self.get_mapping_value_from_field(
                        data, extension_mapping["mapping_field"]
                    )
                    if (
                        not mapped_field
                        and "default_value" in extension_mapping
                    ):
                        # Field is present but empty, use the default (case #2)
                        return extension_mapping["default_value"], False
                    return value, mapped_field

                # Fall back to a nested lookup using dot notation, so that
                # fields such as "host_info.device_make" can be mapped.
                nested_value, field_exists = self.get_nested_field_value(
                    data, extension_mapping["mapping_field"]
                )
                if field_exists:
                    if (
                        extension_mapping.get("transformation") == "Time Stamp"
                        and nested_value
                    ):
                        try:
                            mapped_field = True
                            return int(nested_value), mapped_field
                        except Exception:
                            pass

                    if self._has_value(nested_value):
                        return nested_value, True
                    if "default_value" in extension_mapping:
                        return extension_mapping["default_value"], False
                    return None, False
                elif "default_value" in extension_mapping:
                    # If mapped value is not found in response and default is \
                    # mapped, map the default value (case #2)
                    return extension_mapping["default_value"], mapped_field
                else:  # case #6
                    raise FieldNotFoundError(
                        extension_mapping["mapping_field"]
                    )
        else:
            # If mapping is not present, 'default_value' must be there because
            # of validation (case #3 and case #5)
            return extension_mapping["default_value"], mapped_field

    def map_json_data(self, mappings, data):
        """Filter the raw data and returns the filtered data.

        Args:
            mappings (Dict): List of fields to be pushed.
            data: Data to be mapped (retrieved from Netskope).

        Returns:
            mapped_dict (Dict): Mapped data.
        """
        if mappings == [] or not data:
            return data

        mapped_dict = {}
        for key in mappings:
            if key in data:
                mapped_dict[key] = data[key]
            else:
                value, field_exists = self.get_nested_field_value(data, key)
                if field_exists:
                    mapped_dict[key] = value

        return mapped_dict

    def _get_validated_mappings(self, data_type, subtype):
        """Fetch the ECS version and the taxonomy for the given data type.

        No jsonschema validation happens here: the core invokes
        validate_mappings() whenever the mapping file is saved, so revalidating
        every subtype on every batch would be pure overhead.

        Args:
            data_type (str): Data type being transformed.
            subtype (str): Subtype being transformed.

        Returns:
            tuple: ecs_version and the elastic taxonomy.
        """
        try:
            return get_elastic_mappings(self.mappings)
        except KeyError as err:
            err_msg = (
                f"[{data_type}][{subtype}] An error occurred while"
                " fetching the mappings."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {err}",
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)
        except MappingValidationError as err:
            err_msg = (
                f"[{data_type}][{subtype}] An error occurred while"
                " validating the mapping file."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} {err}",
                resolution=(
                    "Verify the mapping file provided in the"
                    " Basic Configuration of the plugin."
                ),
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)
        except Exception as err:
            err_msg = (
                f"[{data_type}][{subtype}] An error occurred while mapping"
                " data using given json mappings."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {err}",
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)

    def _transform_json(self, raw_data, data_type, subtype) -> List:
        """Transform the raw data by applying the JSON field filters.

        Args:
            raw_data (list): The raw data to be transformed.
            data_type (str): The type of data to be ingested (alert/event)
            subtype (str): The subtype of data to be ingested

        Returns:
            List: list of transformed data.
        """
        if data_type not in ["alerts", "events"]:
            return raw_data

        _, elastic_mappings = self._get_validated_mappings(data_type, subtype)

        # The JSON format cannot work at all without the "json" taxonomy, so
        # that is a configuration error and not a reason to skip the batch.
        if "json" not in elastic_mappings:
            err_msg = (
                f"[{data_type}][{subtype}] The mapping file does not"
                ' contain the "json" taxonomy required for the JSON'
                " ingestion format."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                resolution=(
                    'Ensure that the "json" taxonomy is present in the'
                    " mapping file provided in the Basic Configuration of"
                    " the plugin, or select the ECS format."
                ),
            )
            raise ElasticPluginException(err_msg)

        # Same as the ECS format, a data type/subtype that is not present in
        # the mapping file is skipped instead of failing the whole batch.
        try:
            subtype_mapping = self.get_subtype_mapping(
                elastic_mappings["json"][data_type], subtype
            )
        except KeyError:
            self.logger.info(
                f"{self.log_prefix}: [{data_type}][{subtype}] Unable to"
                " find the mapping in the mapping file. Transformation of"
                " the current batch will be skipped."
            )
            return []
        except Exception as err:
            err_msg = (
                f"[{data_type}][{subtype}] Error occurred while retrieving"
                " the mappings. Transformation of the current batch will"
                " be skipped."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {err}",
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)

        count = 0
        transformed_data = []
        for data in raw_data:
            mapped_dict = self.map_json_data(subtype_mapping, data)
            if mapped_dict:
                transformed_data.append(mapped_dict)
            else:
                count += 1

        self._log_skipped_records(count, data_type, subtype)
        return transformed_data

    def _transform_ecs(self, raw_data, data_type, subtype) -> List:
        """Transform the raw data into ECS compliant documents.

        Args:
            raw_data (list): The raw data to be transformed.
            data_type (str): The type of data to be ingested (alert/event)
            subtype (str): The subtype of data to be ingested

        Returns:
            List: list of transformed data.
        """
        ecs_version, elastic_mappings = self._get_validated_mappings(
            data_type, subtype
        )

        ecs_generator = ECSGenerator(
            self.mappings,
            ecs_version,
            self.logger,
            self.log_prefix,
        )

        # First retrieve the mapping of subtype being transformed
        try:
            subtype_mapping = self.get_subtype_mapping(
                elastic_mappings[data_type], subtype
            )
        except KeyError:
            self.logger.info(
                f"{self.log_prefix}: [{data_type}][{subtype}] Unable to"
                " find the mapping in the mapping file. Transformation of"
                " the current batch will be skipped."
            )
            return []
        except Exception:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: [{data_type}][{subtype}] Error"
                    " occurred while retrieving the mappings. Transformation"
                    " of the current batch will be skipped."
                ),
                details=str(traceback.format_exc()),
            )
            return []

        # Configuration level problem, reported once per batch.
        if isinstance(subtype_mapping.get("header"), dict):
            ecs_generator.log_invalid_header(
                POSSIBLE_HEADERS, subtype_mapping["header"], data_type, subtype
            )

        count = 0
        failed_count = 0
        transformed_data = []
        for data in raw_data:
            if not data:
                count += 1
                continue

            # Generating the ECS header
            try:
                header, mapped_flag_header = self.get_headers(
                    subtype_mapping["header"], data, data_type, subtype
                )
            except Exception as err:
                self.logger.debug(
                    message=(
                        f"{self.log_prefix}: [{data_type}][{subtype}] Error"
                        f" occurred while creating ECS header: {err}."
                        " Transformation of the current log will"
                        " be skipped."
                    ),
                    details=str(traceback.format_exc()),
                )
                failed_count += 1
                continue

            try:
                extension, mapped_flag_extension = self.get_extensions(
                    subtype_mapping["extension"], data, data_type, subtype
                )
            except Exception as err:
                self.logger.debug(
                    message=(
                        f"{self.log_prefix}: [{data_type}][{subtype}] Error"
                        f" occurred while creating ECS extension: {err}."
                        " Transformation of the current log will"
                        " be skipped."
                    ),
                    details=str(traceback.format_exc()),
                )
                failed_count += 1
                continue

            try:
                if not (mapped_flag_header or mapped_flag_extension):
                    count += 1
                    continue
                ecs_generated_event = ecs_generator.get_ecs_event(
                    header, extension, data_type, subtype
                )
                if ecs_generated_event:
                    transformed_data.append(ecs_generated_event)

            except EmptyExtensionError:
                self.logger.debug(
                    message=(
                        f"{self.log_prefix}: [{data_type}][{subtype}] Got"
                        " empty extension during transformation."
                        " Transformation of the current log will"
                        " be skipped."
                    ),
                    details=str(traceback.format_exc()),
                )
                failed_count += 1
            except Exception as err:
                self.logger.debug(
                    message=(
                        f"{self.log_prefix}: [{data_type}][{subtype}] An"
                        " error occurred during transformation."
                        f" Error: {err}"
                    ),
                    details=str(traceback.format_exc()),
                )
                failed_count += 1

        self._log_skipped_records(count, data_type, subtype)
        self._log_failure_summary(
            failed_count, ecs_generator.failed_fields, data_type, subtype
        )
        return transformed_data

    def _log_skipped_records(self, count, data_type, subtype):
        """Log the number of records that could not be transformed.

        Args:
            count (int): Number of skipped records.
            data_type (str): The type of data being ingested.
            subtype (str): The subtype of data being ingested.
        """
        if count > 0:
            self.logger.debug(
                f"{self.log_prefix}: [{data_type}][{subtype}] Plugin"
                f" couldn't process {count} log(s) because they either had"
                " no data or contained invalid/missing fields according to"
                " the configured mapping. Therefore, the transformation and"
                " ingestion for those log(s) were skipped."
            )

    def _log_failure_summary(
        self, failed_records, failed_fields, data_type, subtype
    ):
        """Log a summary of the failures that happened during transformation.

        The individual failures are logged at debug level, since logging each
        of them would flood the logs for a configuration level problem.

        Args:
            failed_records (int): Number of records that could not be
                transformed.
            failed_fields (int): Number of field values that were ignored.
            data_type (str): The type of data being ingested.
            subtype (str): The subtype of data being ingested.
        """
        if not (failed_records or failed_fields):
            return
        msg = f"{self.log_prefix}: [{data_type}][{subtype}]"
        if failed_records:
            msg += (
                f" Failed to transform {failed_records} log(s), hence the"
                " ingestion of those log(s) will be skipped."
            )
        if failed_fields:
            msg += (
                f" {failed_fields} field value(s) could not be converted"
                " according to the configured mapping and were ignored."
            )
        msg += " Enable debug logs to see the details of each failure."
        self.logger.info(msg)

    def transform(self, raw_data, data_type, subtype) -> List:
        """Transform the raw netskope JSON data into target platform supported
          data formats.

        Args:
            raw_data (list): The raw data to be transformed.
            data_type (str): The type of data to be ingested (alert/event)
            subtype (str): The subtype of data to be ingested (DLP, anomaly
              etc. in case of alerts)

        Returns:
            List: list of transformed data.
        """
        self.logger.info(
            f"{self.log_prefix}: [{data_type}][{subtype}] Pulled"
            f" {len(raw_data)} log(s) for transformation."
        )

        if self._is_json_format(self.configuration):
            transformed_data = self._transform_json(
                raw_data, data_type, subtype
            )
        else:
            transformed_data = self._transform_ecs(
                raw_data, data_type, subtype
            )

        self.logger.info(
            f"{self.log_prefix}: [{data_type}][{subtype}] Transformed"
            f" {len(transformed_data)} out of {len(raw_data)} pulled"
            " log(s)."
        )
        return transformed_data

    @staticmethod
    def chunk_size() -> int:
        """Chunk size to be ingested per thread."""
        return DEFAULT_CHUNK_SIZE
