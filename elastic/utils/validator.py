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

Elastic Validator.
"""

import io
import csv
import traceback
from jsonschema import validate
from jsonschema.exceptions import ValidationError as JsonSchemaValidationError


class ElasticValidator(object):
    """Elastic validator class."""

    def __init__(self, logger, log_prefix):
        """Initialize."""
        super().__init__()
        self.logger = logger
        self.log_prefix = log_prefix

    def validate_server_port(self, server_port):
        """Validate server port.

        Args:
            server_port: the server port to be validated

        Returns:
            Whether the provided value is valid or not. True in case of valid
              value, False otherwise
        """
        if server_port or server_port == 0:
            try:
                elastic_port = int(server_port)
                if not (0 <= elastic_port <= 65535):
                    return False
                return True
            except Exception:
                return False
        else:
            return False

    def validate_taxonomy(self, instance):
        """Validate the schema of given taxonomy JSON.

        Args:
            instance: The JSON object to be validated

        Returns:
            True if the schema is valid, False otherwise
        """
        schema = {
            "type": "object",
            "properties": {
                "header": {"type": "object", "minProperties": 0},
                "extension": {"type": "object", "minProperties": 0},
            },
            "required": ["header", "extension"],
        }

        validate(instance=instance, schema=schema)

    def validate_json(self, instance):
        """Validate the schema of given taxonomy JSON.

        Args:
            instance: The JSON object to be validated

        Returns:
            True if the schema is valid, False otherwise
        """
        schema = {
            "type": "object",
            "patternProperties": {
                ".*": {
                    "type": "object",
                    "patternProperties": {
                        ".*": {
                            "type": "array",
                        }
                    },
                },
            },
        }

        validate(instance=instance, schema=schema)

    def validate_mapping_schema(self, mappings):
        """Validate mapping schema.

        Args:
            mappings (dict): Mapping file.
        """
        schema = {
            "type": "object",
            "properties": {
                "ecs_version": {"type": "string", "minLength": 1},
                "taxonomy": {
                    "type": "object",
                    "properties": {
                        "alerts": {"type": "object"},
                        "events": {"type": "object"},
                    },
                    "anyOf": [
                        {"required": ["alerts"]},
                        {"required": ["events"]},
                    ],
                },
            },
            "required": ["taxonomy", "ecs_version"],
        }

        # If no exception is raised by validate(), the instance is valid.
        try:
            validate(instance=mappings, schema=schema)
        except JsonSchemaValidationError as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Validation error "
                    f"occurred while validating JSON "
                    f"schema. Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )
            return False

        taxonomy = mappings.get("taxonomy", {})
        if not taxonomy:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Validation error occurred while"
                    " validating JSON schema. No taxonomy found in the"
                    " mapping file."
                ),
                resolution=(
                    "Ensure that the mapping file contains a non-empty"
                    ' "taxonomy" with the alerts and/or events data types.'
                ),
            )
            return False

        # Validate the schema of all taxonomy
        for data_type, dtype_taxonomy in taxonomy.items():
            if data_type == "json":
                try:
                    self.validate_json(dtype_taxonomy)
                except JsonSchemaValidationError as err:
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Validation error occurred"
                            " while validating JSON schema for "
                            f'type "{data_type}". Error: {err}'
                        ),
                        resolution=(
                            "Ensure that the mapping file provided in the"
                            " Settings > Log Shipper > Mapping is valid."
                        ),
                        details=str(traceback.format_exc()),
                    )
                    return False
            else:
                for subtype, subtype_taxonomy in dtype_taxonomy.items():
                    try:
                        self.validate_taxonomy(subtype_taxonomy)
                    except JsonSchemaValidationError as err:
                        self.logger.error(
                            message=(
                                f"{self.log_prefix}: Validation error occurred"
                                " while validating JSON schema for "
                                f'type "{data_type}" and subtype "{subtype}". '
                                f"Error: {err}"
                            ),
                            resolution=(
                                "Ensure that the mapping file provided in the"
                                " Settings > Log Shipper > Mapping is valid."
                            ),
                            details=str(traceback.format_exc()),
                        )
                        return False

        return True

    def validate_elastic_map(self, mappings):
        """Validate field JSON mappings.

        Args:
            mappings: the JSON string to be validated

        Returns:
            Whether the provided value is valid or not. True in case of valid
            value, False otherwise
        """
        if mappings is None:
            return False
        try:
            if self.validate_mapping_schema(mappings):
                return True
        except Exception as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Validation "
                    f"error occurred. Error: {err}"
                ),
                details=str(traceback.format_exc()),
            )

        return False

    def validate_valid_extensions(self, valid_extensions):
        """Validate CSV extensions.

        Args:
            valid_extensions: the CSV string to be validated

        Returns:
            Whether the provided value is valid or not. True in case of valid
            value, False otherwise
        """
        try:
            csviter = csv.DictReader(
                io.StringIO(valid_extensions), strict=True
            )
            headers = next(csviter)

            if all(
                header in headers
                for header in ["ECS Key Name", "Length", "Data Type"]
            ):
                return True
        except Exception:
            return False

        return False
