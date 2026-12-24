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

CrowdStrike Next-Gen SIEM Plugin for Netskope
"""

import json
import time
import traceback
import uuid
from typing import List, Optional, Tuple, Union
from urllib.parse import urlparse

from netskope.common.utils import AlertsHelper
from netskope.integrations.cls.plugin_base import (
    PluginBase,
    PushResult,
    ValidationResult,
)

from .utils import constants as CONST
from .utils.exceptions import (
    CrowdStrikeNGSIEMException,
    CrowdStrikeNGSIEMRequestRejectedException,
    MappingValidationError,
)
from .utils.helper import (
    CrowdStrikeNGSIEMPluginHelper,
    build_validation_record,
    get_crowdstrike_ngsiem_mappings,
    get_nested_field_value,
    is_json_format,
    is_soft_time_limit,
    serialize_record,
    split_into_size,
)
from .utils.validator import CrowdStrikeNGSIEMValidator


class CrowdStrikeNGSIEMPlugin(PluginBase):
    """The CrowdStrike Next-Gen SIEM plugin implementation class."""

    def __init__(
        self,
        name,
        *args,
        **kwargs,
    ):
        """Initialize CrowdStrike Next-Gen SIEM plugin class."""
        super().__init__(
            name,
            *args,
            **kwargs,
        )
        self.config_name = name
        self.plugin_name, self.plugin_version = self._get_plugin_info()
        self.log_prefix = f"{CONST.MODULE_NAME} {self.plugin_name}"
        if name:
            self.log_prefix = f"{self.log_prefix} [{name}]"
        self.crowdstrike_ngsiem_helper = CrowdStrikeNGSIEMPluginHelper(
            logger=self.logger,
            log_prefix=self.log_prefix,
            plugin_name=self.plugin_name,
            plugin_version=self.plugin_version,
        )
        # Records rejected (400/413) by a push that then failed with a
        # retryable error: (data_type, subtype, records). They are reported
        # in failed_data by the retried push and never sent again.
        self._pending_rejected = None

    def _get_plugin_info(self) -> tuple:
        """Get plugin name and version from manifest.
        Returns:
            tuple: Tuple of plugin's name and version fetched from manifest.
        """
        try:
            manifest_json = CrowdStrikeNGSIEMPlugin.metadata
            plugin_name = manifest_json.get("name", CONST.PLATFORM_NAME)
            plugin_version = manifest_json.get("version", CONST.PLUGIN_VERSION)
            return plugin_name, plugin_version
        except Exception as exp:
            self.logger.error(
                message=(
                    f"{CONST.MODULE_NAME} {CONST.PLATFORM_NAME}: "
                    f"{CONST.PLUGIN_INFO_MESSAGE} Error: {exp}"
                ),
                details=str(traceback.format_exc()),
                resolution=CONST.UNEXPECTED_ERROR_RESOLUTION,
            )
        return CONST.PLATFORM_NAME, CONST.PLUGIN_VERSION

    def _log_error(
        self, message: str, resolution: str = None, details: str = None
    ):
        """Log an error with the log prefix and the current traceback.

        Args:
            message (str): Message.
            resolution (str): Resolution, when the user can fix the cause.
            details (str): Details; defaults to the current traceback.
        """
        log_kwargs = {
            "message": CONST.LOG_MESSAGE_TEMPLATE.format(
                self.log_prefix, message
            ),
            "details": (
                details
                if details is not None
                else str(traceback.format_exc())
            ),
        }
        if resolution:
            log_kwargs["resolution"] = resolution
        self.logger.error(**log_kwargs)

    @staticmethod
    def chunk_size() -> int:
        """Tell Cloud Exchange how many logs to hand over at a time.

        Only a hint: push() splits by size and count. It must stay a static
        method, as PluginBase.chunk_size is static.

        Returns:
            int: Logs per transform/push cycle.
        """
        return CONST.CHUNK_SIZE

    # ------------------------------------------------------------------
    # Transform
    # ------------------------------------------------------------------
    @staticmethod
    def get_subtype_mapping(mappings: dict, subtype: str) -> Optional[list]:
        """Return the field list of a subtype, case insensitively.

        Args:
            mappings (dict): Subtype keyed mapping of a data type.
            subtype (str): Subtype (e.g. DLP for alerts).

        Returns:
            Optional[list]: Field list, or None when the subtype is not in
                the mapping.
        """
        if not isinstance(mappings, dict) or not subtype:
            return None
        lowered = {
            key.lower(): value
            for key, value in mappings.items()
            if isinstance(key, str)
        }
        return lowered.get(subtype.lower())

    def map_json_data(self, mappings: list, data: dict) -> dict:
        """Keep only the fields listed in the mapping.

        Args:
            mappings (list): Field names, dot notation allowed. An empty
                list keeps every field.
            data (dict): Data to be mapped (retrieved from Netskope).

        Returns:
            dict: Mapped dictionary; empty when no field matched.
        """
        if not mappings or not data:
            return data

        mapped_dict = {}
        for key in mappings:
            if key in data:
                mapped_dict[key] = data[key]
                continue
            value, field_exist = get_nested_field_value(data, key)
            if field_exist:
                mapped_dict[key] = value
        return mapped_dict

    @staticmethod
    def _to_record(data) -> Optional[dict]:
        """Return a record as a dict.

        A record received as a JSON string is parsed.

        Args:
            data: Record.

        Returns:
            Optional[dict]: The record, or None when it is empty or not a
                JSON object.
        """
        if isinstance(data, str) and data.strip():
            data = json.loads(data)
        return data if isinstance(data, dict) and data else None

    def transform(self, raw_data: List, data_type: str, subtype: str) -> List:
        """Filter the raw data with the JSON mapping.

        Args:
            raw_data (List): Raw Data list pulled from tenant.
            data_type (str): Data type.
            subtype (str): Sub type.

        Returns:
            List: List of transformed logs.

        Different cases related mapping file:
            1. If the mapping of the subtype is empty, all the data will
            be ingested
            2. If the mapping has a few valid fields, only those fields
            will be considered for ingestion
            3. Fields which are not in Netskope response, but are present
            in the mapping will be ignored.
        """
        if not raw_data:
            return []
        if not is_json_format(self.configuration):
            self._log_error(
                CONST.FORMAT_NOT_SUPPORTED_MESSAGE,
                CONST.FORMAT_NOT_SUPPORTED_RESOLUTION,
                details="",
            )
            raise CrowdStrikeNGSIEMException(
                CONST.FORMAT_NOT_SUPPORTED_MESSAGE
            )
        try:
            taxonomy = get_crowdstrike_ngsiem_mappings(self.mappings)
        except MappingValidationError as err:
            message = CONST.TRANSFORM_MAPPING_MESSAGE.format(
                data_type=data_type, subtype=subtype
            )
            self._log_error(
                f"{message} Error: {err}", CONST.TRANSFORM_MAPPING_RESOLUTION
            )
            raise CrowdStrikeNGSIEMException(message) from err

        fields = self.get_subtype_mapping(taxonomy.get(data_type), subtype)
        if fields is None:
            message = CONST.TRANSFORM_MAPPING_MESSAGE.format(
                data_type=data_type, subtype=subtype
            )
            self._log_error(
                message,
                CONST.TRANSFORM_SUBTYPE_MAPPING_RESOLUTION.format(
                    data_type=data_type, subtype=subtype
                ),
                details="",
            )
            raise CrowdStrikeNGSIEMException(message)

        transformed_data, skipped, error_logged = [], 0, False
        for data in raw_data:
            try:
                record = self._to_record(data)
                mapped_data = (
                    self.map_json_data(fields, record) if record else None
                )
                if not mapped_data:
                    skipped += 1
                    continue
                transformed_data.append(mapped_data)
            except Exception as err:
                if is_soft_time_limit(err):
                    raise
                skipped += 1
                if not error_logged:
                    # One error log per batch, not one per record.
                    error_logged = True
                    message = CONST.TRANSFORM_RECORD_MESSAGE.format(
                        data_type=data_type, subtype=subtype
                    )
                    self._log_error(
                        f"{message} Error: {err}",
                        CONST.TRANSFORM_RECORD_RESOLUTION,
                    )
        if skipped:
            self.logger.debug(
                CONST.LOG_MESSAGE_TEMPLATE.format(
                    self.log_prefix,
                    CONST.TRANSFORM_SKIPPED_MESSAGE.format(
                        data_type=data_type, subtype=subtype, count=skipped
                    ),
                )
            )
        return transformed_data

    # ------------------------------------------------------------------
    # Push
    # ------------------------------------------------------------------
    def get_tenant_name(self, source) -> str:
        """Get Tenant Name.

        Args:
            source (str): Source configuration name.

        Returns:
            str: Tenant Name
        """
        helper = AlertsHelper()
        return str(helper.get_tenant_cls(source).name)

    @staticmethod
    def _keep_unsent_records(transformed_data, split_result, chunk):
        """Remove the sent records before the push is retried.

        The records before ``chunk`` were sent, except the skipped ones;
        those are put back, so the retried push skips them again and
        reports them in failed_data. The rejected records are not put back:
        they would be sent again, mixed with other records, so the caller
        keeps them in ``_pending_rejected`` instead.

        Args:
            transformed_data (list): Records of the push, changed in place.
            split_result (SplitResult): Result of split_into_size().
            chunk (Chunk): Request that failed.
        """
        skipped = [
            transformed_data[index]
            for index in split_result.skipped_indexes
            if index < chunk.start
        ]
        del transformed_data[: chunk.start]
        transformed_data[:0] = skipped

    def _log_success(
        self, data_type: str, subtype: str, count: int, skipped: int = 0
    ) -> str:
        """Log how many logs were ingested and skipped.

        Args:
            data_type (str): Data type.
            subtype (str): Subtype.
            count (int): Logs ingested.
            skipped (int): Logs skipped, which are not ingested.

        Returns:
            str: The message logged; empty when no log was ingested.
        """
        log_msg = ""
        if count > 0:
            log_msg = CONST.PUSH_SUCCESS_MESSAGE.format(
                data_type=data_type,
                subtype=subtype,
                count=count,
                platform=self.plugin_name,
            )
            if skipped:
                log_msg += CONST.PUSH_SKIPPED_MESSAGE.format(
                    count=skipped, platform=self.plugin_name
                )
            self.logger.info(
                CONST.LOG_MESSAGE_TEMPLATE.format(self.log_prefix, log_msg)
            )
        return log_msg

    def _raise_push_error(
        self, err, transformed_data, data_type, subtype, total, skipped
    ):
        """Log a failed push and raise it, so Cloud Exchange retries it.

        Args:
            err (Exception): Error of the failed request.
            transformed_data (list): Records left to send.
            data_type (str): Data type.
            subtype (str): Subtype.
            total (int): Records sent before the failure.
            skipped (int): Records skipped before the failure.

        Raises:
            CrowdStrikeNGSIEMException: Always.
        """
        # Log what was ingested before the failure, as the records that
        # were sent are removed from the data to be retried.
        self._log_success(data_type, subtype, total, skipped)
        if isinstance(err, CrowdStrikeNGSIEMException):
            message = CONST.PUSH_FAILED_MESSAGE.format(
                data_type=data_type,
                subtype=subtype,
                platform=self.plugin_name,
                count=len(transformed_data),
            )
        else:
            message = CONST.PUSH_UNEXPECTED_MESSAGE.format(
                data_type=data_type,
                subtype=subtype,
                platform=self.plugin_name,
            )
        self._log_error(f"{message} Error: {err}", CONST.PUSH_RESOLUTION)
        raise CrowdStrikeNGSIEMException(message) from err

    def push(self, transformed_data: List, data_type: str, subtype: str):
        """Push the transformed_data to the 3rd party platform.

        The logs are sent in requests of at most 5000 events and 5 MB. A
        log larger than 1 MB is skipped and a request that is rejected
        is skipped, both are reported in failed_data. When a request fails
        for another reason, the logs already sent and the rejected ones
        are removed from ``transformed_data`` and the error is raised, so
        Cloud Exchange retries only the remaining logs. The rejected logs
        are kept in ``_pending_rejected`` and reported in failed_data by
        the retried push.

        Args:
            transformed_data (List): Transformed data.
            data_type (str): Data Type.
            subtype (str): Subtype.

        Returns:
            PushResult: Result of the push.

        Raises:
            CrowdStrikeNGSIEMException: When the data can not be sent.
        """
        uid = uuid.uuid1()
        # Records rejected by the previous attempt of this push.
        carried = []
        pending, self._pending_rejected = self._pending_rejected, None
        if pending and pending[:2] == (data_type, subtype):
            carried = pending[2]
        self.logger.debug(
            CONST.LOG_MESSAGE_TEMPLATE.format(
                self.log_prefix,
                CONST.PUSH_START_MESSAGE.format(
                    data_type=data_type,
                    subtype=subtype,
                    count=len(transformed_data or []),
                    platform=self.plugin_name,
                    uid=uid,
                ),
            )
        )
        url, token, log_source_identifier, _ = self._get_config_params(
            self.configuration
        )
        log_fields = {CONST.TAG_LOG_SOURCE: CONST.CE_LOG_SOURCE}
        if log_source_identifier:
            log_fields[CONST.TAG_LOG_SOURCE_IDENTIFIER] = log_source_identifier
        if data_type != CONST.DATA_TYPE_WEBTX:
            log_fields[CONST.TAG_TENANT_NAME] = self.get_tenant_name(
                self.source
            )

        split_result = split_into_size(
            transformed_data or [], log_fields, data_type
        )
        if split_result.time_fallback:
            self.logger.info(
                CONST.LOG_MESSAGE_TEMPLATE.format(
                    self.log_prefix,
                    CONST.TIME_FALLBACK_MESSAGE.format(
                        data_type=data_type,
                        subtype=subtype,
                        count=split_result.time_fallback,
                    ),
                )
            )
        not_sent = split_result.not_sent + carried
        if not split_result.chunks:
            log_msg = CONST.PUSH_NO_DATA_MESSAGE.format(
                data_type=data_type, subtype=subtype
            )
            if not_sent:
                log_msg += CONST.PUSH_SKIPPED_MESSAGE.format(
                    count=len(not_sent), platform=self.plugin_name
                )
            self.logger.info(
                CONST.LOG_MESSAGE_TEMPLATE.format(self.log_prefix, log_msg)
            )
            return PushResult(
                success=True, message=log_msg, failed_data=not_sent
            )

        headers = {
            CONST.HEADER_AUTHORIZATION: f"Bearer {token}",
            CONST.HEADER_CONTENT_TYPE: CONST.CONTENT_TYPE_JSON,
        }
        total, rejected = 0, []
        for batch, chunk in enumerate(split_result.chunks, start=1):
            batch_start = time.time()
            try:
                self.crowdstrike_ngsiem_helper.api_helper(
                    url=url,
                    method=CONST.HTTP_METHOD_POST,
                    headers=dict(headers),
                    data=CONST.RECORD_SEPARATOR.join(chunk.records).encode(
                        CONST.ENCODING
                    ),
                    proxies=self.proxy,
                    verify=self.ssl_validation,
                    logger_msg=CONST.PUSH_BATCH_LOGGER_MESSAGE.format(
                        count=len(chunk.records),
                        data_type=data_type,
                        subtype=subtype,
                        batch=batch,
                        platform=CONST.PLATFORM_NAME,
                        uid=uid,
                    ),
                    show_data=False,
                )
            except CrowdStrikeNGSIEMRequestRejectedException:
                # The content of this request was refused; the helper
                # logged it. The other requests are still sent and its
                # records are reported in failed_data.
                rejected.extend(transformed_data[i] for i in chunk.indexes)
                self._log_error(
                    CONST.PUSH_REJECTED_MESSAGE.format(
                        count=len(chunk.records),
                        data_type=data_type,
                        subtype=subtype,
                        batch=batch,
                        platform=self.plugin_name,
                    ),
                    CONST.REJECTED_RESOLUTION,
                    details="",
                )
                continue
            except Exception as err:
                self._keep_unsent_records(transformed_data, split_result, chunk)
                self._pending_rejected = (data_type, subtype, rejected)
                if is_soft_time_limit(err):
                    raise
                self._raise_push_error(
                    err,
                    transformed_data,
                    data_type,
                    subtype,
                    total,
                    len(split_result.not_sent),
                )
            total += len(chunk.records)
            size = round(sum(len(r) for r in chunk.records) / 1000, 2)
            self.logger.debug(
                CONST.LOG_MESSAGE_TEMPLATE.format(
                    self.log_prefix,
                    f"[{data_type}] [{subtype}] - Ingested "
                    f"{len(chunk.records)} log(s) of size {size} KB in "
                    f"batch {batch} in "
                    f"{round(time.time() - batch_start, 2)} seconds. "
                    f"UUID: {uid}",
                )
            )
            self.logger.debug(
                CONST.LOG_MESSAGE_TEMPLATE.format(
                    self.log_prefix,
                    CONST.PUSH_BATCH_MESSAGE.format(
                        data_type=data_type,
                        subtype=subtype,
                        count=len(chunk.records),
                        batch=batch,
                        platform=self.plugin_name,
                        total=total,
                        uid=uid,
                    ),
                )
            )
        if rejected and not total:
            # A rejection is permanent for this content, so it is reported
            # in failed_data instead of raising: Cloud Exchange would
            # resend the same payload and get the same answer.
            self._log_error(
                CONST.PUSH_ALL_REJECTED_MESSAGE.format(
                    data_type=data_type,
                    subtype=subtype,
                    platform=self.plugin_name,
                ),
                CONST.REJECTED_RESOLUTION,
                details="",
            )

        # Cloud Exchange subtracts the failed records from the ingested
        # count. The oversized, unserializable and rejected records are not
        # retried.
        failed_data = not_sent + rejected
        message = self._log_success(
            data_type, subtype, total, len(failed_data)
        )
        return PushResult(
            success=True, message=message, failed_data=failed_data
        )

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    def _get_config_params(self, configuration: dict) -> Tuple:
        """Get the configuration parameters.

        Text values are stripped; the URL has no trailing slash.

        Args:
            configuration (dict): Plugin configuration.

        Returns:
            Tuple: API URL, API Token, Log Source Identifier and whether
                the JSON format is selected.
        """

        def _strip(value):
            """Strip a string value; other values are kept."""
            return value.strip() if isinstance(value, str) else value

        api_url = _strip(configuration.get(CONST.CONFIG_API_URL, ""))
        if isinstance(api_url, str):
            api_url = api_url.rstrip("/")
        return (
            api_url,
            configuration.get(CONST.CONFIG_TOKEN, ""),
            _strip(configuration.get(CONST.CONFIG_LOG_SOURCE_IDENTIFIER, "")),
            is_json_format(configuration),
        )

    def _validate_configuration_parameters(
        self,
        field_name: str,
        field_value: Union[str, list, bool, int],
        is_required: bool = True,
        is_url: bool = False,
    ) -> Union[ValidationResult, None]:
        """Validate a text configuration field.

        Args:
            field_name (str): Label of the field.
            field_value: Value of the field.
            is_required (bool): Whether the field is required.
            is_url (bool): Whether the value must be a HEC URL.

        Returns:
            ValidationResult on failure, None on success.
        """
        err_msg, resolution = None, None
        # Only the emptiness is checked on the stripped value; the value
        # itself is used as it is, so a secret is never modified.
        is_empty = not field_value or (
            isinstance(field_value, str) and not field_value.strip()
        )
        if is_required and is_empty:
            err_msg = CONST.REQUIRED_FIELD_MESSAGE.format(field=field_name)
            resolution = CONST.REQUIRED_FIELD_RESOLUTION.format(
                field=field_name
            )
        elif field_value and not isinstance(field_value, str):
            err_msg = CONST.INVALID_FIELD_MESSAGE.format(field=field_name)
            resolution = CONST.INVALID_FIELD_RESOLUTION.format(
                field=field_name
            )
        elif is_url and not CrowdStrikeNGSIEMValidator.validate_url(
            field_value
        ):
            err_msg = CONST.INVALID_URL_MESSAGE.format(field=field_name)
            resolution = CONST.INVALID_URL_RESOLUTION
        if err_msg:
            self.logger.error(
                message=CONST.VALIDATION_LOG_TEMPLATE.format(
                    self.log_prefix, CONST.VALIDATION_ERROR_MESSAGE, err_msg
                ),
                resolution=resolution,
            )
            return ValidationResult(success=False, message=err_msg)
        return None

    def validate_mappings(self) -> ValidationResult:
        """Validate the mapping file.

        Returns:
            ValidationResult: Result of the validation.
        """
        validator = CrowdStrikeNGSIEMValidator(self.logger, self.log_prefix)
        mappings = self.mappings or {}
        try:
            # Stored mapping files hold the mapping as a "jsonData" string;
            # the parsed mapping is also accepted.
            if CONST.MAPPING_JSON_DATA in mappings:
                mappings = json.loads(mappings[CONST.MAPPING_JSON_DATA])
            if not mappings or not isinstance(mappings, dict):
                raise ValueError(CONST.MAPPING_INVALID_JSON_MESSAGE)
        except (TypeError, ValueError):
            self._log_error(
                CONST.MAPPING_INVALID_JSON_MESSAGE,
                CONST.MAPPING_INVALID_JSON_RESOLUTION,
            )
            return ValidationResult(
                success=False, message=CONST.MAPPING_INVALID_JSON_MESSAGE
            )
        if not validator.validate_mappings(mappings):
            return ValidationResult(
                success=False,
                message=CONST.MAPPING_INVALID_MESSAGE.format(
                    platform=CONST.PLATFORM_NAME, error=validator.error
                ),
            )
        return ValidationResult(
            success=True, message=CONST.MAPPING_VALIDATION_SUCCESS
        )

    def validate_auth(
        self, url: str, token: str, log_source_identifier: str
    ) -> Union[ValidationResult, None]:
        """Send one informative event to verify the API URL and API Token.

        Next-Gen SIEM has no endpoint to check the credentials, so a
        validation event is ingested.

        Args:
            url (str): API URL.
            token (str): API Token.
            log_source_identifier (str): Log source identifier.

        Returns:
            ValidationResult on failure, None on success.
        """
        payload = build_validation_record(
            log_source_identifier, self.config_name, self.plugin_version
        )
        headers = {
            CONST.HEADER_AUTHORIZATION: f"Bearer {token}",
            CONST.HEADER_CONTENT_TYPE: CONST.CONTENT_TYPE_JSON,
        }
        self.logger.info(
            CONST.LOG_MESSAGE_TEMPLATE.format(
                self.log_prefix,
                CONST.VALIDATION_SENDING_MESSAGE.format(
                    host=urlparse(url).netloc
                ),
            )
        )
        try:
            self.crowdstrike_ngsiem_helper.api_helper(
                url=url,
                method=CONST.HTTP_METHOD_POST,
                headers=headers,
                data=serialize_record(payload).encode(CONST.ENCODING),
                proxies=self.proxy,
                verify=self.ssl_validation,
                logger_msg=CONST.VALIDATION_LOGGER_MESSAGE,
                is_validation=True,
            )
        except CrowdStrikeNGSIEMException as exp:
            # Already logged by the helper, with its resolution.
            return ValidationResult(success=False, message=str(exp))
        except Exception as exp:
            if is_soft_time_limit(exp):
                raise
            err_msg = "Unexpected validation error occurred."
            self._log_error(
                f"{err_msg} Error: {exp}", CONST.UNEXPECTED_ERROR_RESOLUTION
            )
            return ValidationResult(
                success=False,
                message=f"{err_msg} Check logs for more details.",
            )
        return None

    def validate(self, configuration: dict) -> ValidationResult:
        """Validate the configuration parameters.

        Validation order: the format (JSON only), API URL, API Token, Log
        Source Identifier, the mapping, and last the authentication
        parameters, by sending one validation event.

        Args:
            configuration (dict): Configuration parameters dictionary.

        Returns:
            ValidationResult: Validation Result with success flag and message.
        """
        url, token, log_source_identifier, is_json = self._get_config_params(
            configuration
        )

        if not is_json:
            self.logger.error(
                message=CONST.VALIDATION_LOG_TEMPLATE.format(
                    self.log_prefix,
                    CONST.VALIDATION_ERROR_MESSAGE,
                    CONST.FORMAT_NOT_SUPPORTED_MESSAGE,
                ),
                resolution=CONST.FORMAT_NOT_SUPPORTED_RESOLUTION,
            )
            return ValidationResult(
                success=False, message=CONST.FORMAT_NOT_SUPPORTED_MESSAGE
            )

        for label, value, is_required, is_url in (
            (CONST.LABEL_API_URL, url, True, True),
            (CONST.LABEL_TOKEN, token, True, False),
            (
                CONST.LABEL_LOG_SOURCE_IDENTIFIER,
                log_source_identifier,
                False,
                False,
            ),
        ):
            result = self._validate_configuration_parameters(
                field_name=label,
                field_value=value,
                is_required=is_required,
                is_url=is_url,
            )
            if result:
                return result

        if not CrowdStrikeNGSIEMValidator.is_known_host(url):
            self.logger.info(
                CONST.LOG_MESSAGE_TEMPLATE.format(
                    self.log_prefix, CONST.UNKNOWN_HOST_WARNING
                )
            )

        mappings_validation_result = self.validate_mappings()
        if not mappings_validation_result.success:
            return mappings_validation_result

        auth_result = self.validate_auth(url, token, log_source_identifier)
        if auth_result:
            return auth_result

        self.logger.info(
            CONST.LOG_MESSAGE_TEMPLATE.format(
                self.log_prefix, CONST.VALIDATION_SUCCESS_LOG
            )
        )
        return ValidationResult(success=True, message=CONST.VALIDATION_SUCCESS)
