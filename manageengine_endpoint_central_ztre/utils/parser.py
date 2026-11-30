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

CRE ManageEngine Endpoint Central Plugin parser module.
"""

import traceback
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from requests.models import Response

from .constants import (
    CHOICE_VALUE_SEPARATOR,
    EMPTY_MARKERS,
    FIELD_CVES,
    FIELD_HIGHEST_CVSS,
    FIELD_MISCONFIGURATION_COUNT,
    FIELD_MISCONFIGURATION_TITLES,
    FIELD_OPEN_VULNERABILITIES,
    FIELD_PROHIBITED_SOFTWARE,
    FIELD_PROHIBITED_SOFTWARE_COUNT,
    FIELD_VULNERABLE_SOFTWARE,
    ISOLATION_STATUS_MAP,
    LIVE_STATUS_MAP,
    MANAGED_STATUS_MAP,
    NON_JSON_RESPONSE_MESSAGE,
    VULNERABILITY_SEVERITY_FIELDS,
    VULNERABILITY_STATUS_OPEN,
)
from .exceptions import ManageEngineEndpointCentralPluginException


class ManageEngineEndpointCentralParser:
    """Turns Endpoint Central API responses into entity fields.

    Holds every transformation, aggregation and response body check
    the plugin needs, so the plugin class and the helper class stay
    short.
    """

    def __init__(self, logger, log_prefix: str):
        """Initialize the parser.

        Args:
            logger: Logger object.
            log_prefix (str): Log prefix used on every log message.
        """
        self.logger = logger
        self.log_prefix = log_prefix

    # ------------------------------------------------------------------
    # Field extraction
    # ------------------------------------------------------------------

    def add_field(
        self, fields: Dict, field_name: str, value: Any
    ) -> None:
        """Store one value in a field dictionary.

        Empty dictionaries and lists are stored as None so an empty
        container is never persisted. Numbers, including 0, and
        booleans, including False, are always stored.

        Args:
            fields (Dict): Dictionary to update.
            field_name (str): Field name to set.
            value (Any): Value to store.
        """
        if isinstance(value, bool):
            fields[field_name] = value
            return
        if isinstance(value, (dict, list)) and not value:
            fields[field_name] = None
            return
        if isinstance(value, (int, float)):
            fields[field_name] = value
            return
        if value:
            fields[field_name] = value

    def _extract_field_from_event(
        self,
        key: str,
        event: Dict,
        default: Any = None,
        transformation: Optional[str] = None,
    ) -> Any:
        """Read a dot separated key path out of a response row.

        Several Endpoint Central responses use a key that contains a
        dot but is not nested, such as
        "managedcomputerextn.service_tag", so the whole key is tried
        first and the path is only walked when there is no such key.

        Args:
            key (str): Dot separated key path.
            event (Dict): Response row.
            default (Any): Value returned when the key is missing.
            transformation (str): Name of a parser method, or one of
                string, integer and float.

        Returns:
            Any: Extracted value.
        """
        if isinstance(event, dict) and key in event:
            value = event.get(key)
        else:
            value = event
            for part in key.split("."):
                if not isinstance(value, dict) or part not in value:
                    return default
                value = value.get(part)
        if value is None:
            return default
        if transformation:
            if hasattr(self, transformation):
                return getattr(self, transformation)(value)
            if transformation == "string":
                return str(value)
            if transformation == "integer":
                return int(value)
            if transformation == "float":
                return float(value)
        return value

    def extract_entity_fields(self, event: Dict, mapping: Dict) -> Dict:
        """Map one API response row onto entity fields.

        Args:
            event (Dict): Response row.
            mapping (Dict): Entity field name to extraction details.

        Returns:
            Dict: Extracted entity fields.
        """
        extracted = {}
        for field_name, details in mapping.items():
            self.add_field(
                extracted,
                field_name,
                self._extract_field_from_event(
                    key=details.get("key"),
                    event=event,
                    default=details.get("default"),
                    transformation=details.get("transformation"),
                ),
            )
        return extracted

    def parse_response(
        self,
        response: Response,
        logger_msg: str,
        is_validation: bool = False,
    ) -> Dict:
        """Parse the JSON body of a response.

        Some Endpoint Central paths answer with an HTML page instead
        of JSON, so a decode failure is reported as a readable error
        rather than a stack trace.

        Args:
            response (Response): Response object.
            logger_msg (str): What the call was doing, used in logs.
            is_validation (bool): Called from validate().

        Returns:
            Dict: Parsed JSON body.

        Raises:
            ManageEngineEndpointCentralPluginException: When the body
                is not valid JSON.
        """
        try:
            return response.json()
        except ValueError as error:
            err_msg = NON_JSON_RESPONSE_MESSAGE.format(
                logger_msg=logger_msg
            )
            if is_validation:
                err_msg = (
                    "Endpoint Central returned a non JSON response."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=f"API response: {response.text}",
                resolution=(
                    "Verify the Endpoint Central URL provided in the"
                    " configuration parameters."
                ),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)
        except Exception as error:
            err_msg = (
                "Unexpected error occurred while parsing the response"
                f" received while {logger_msg}."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
            )
            raise ManageEngineEndpointCentralPluginException(err_msg)

    # ------------------------------------------------------------------
    # Value transformations
    # ------------------------------------------------------------------

    def clean_text(self, value: Any) -> Optional[str]:
        """Return a trimmed string, or None for the empty marker.

        Endpoint Central writes "--" where other APIs write null, so
        that marker is turned into no value at all.

        Args:
            value (Any): Raw value.

        Returns:
            str: Cleaned text, or None.
        """
        if value is None:
            return None
        text = str(value).strip()
        if text in EMPTY_MARKERS:
            return None
        return text

    def split_comma_values(self, value: Any) -> List[str]:
        """Split a comma separated value into a cleaned list.

        A multi-homed device reports more than one MAC/IP address as
        one comma separated string instead of a JSON array.

        Args:
            value (Any): Raw comma separated value.

        Returns:
            List[str]: Cleaned values, in order, empty markers and
                blank entries dropped.
        """
        text = self.clean_text(value)
        if text is None:
            return []
        values = (self.clean_text(part) for part in text.split(","))
        return [item for item in values if item]

    def to_str_or_none(self, value: Any) -> Optional[str]:
        """Return the value as a string, or None when it is empty.

        Args:
            value (Any): Raw value.

        Returns:
            str: String value, or None.
        """
        return self.clean_text(value)

    def to_int(self, value: Any) -> Optional[int]:
        """Return the value as an int, or None when it is not one.

        Every field this (or `percentage_to_int`/`alert_count_to_int`)
        is used on is a plain integer per the vendor API (confirmed
        against real captured responses, e.g. `CompliancePercentage:
        "61%"`) - never a decimal string. A `float()` round trip was
        tried here previously "just in case", but `float()` is
        IEEE-754 double precision, exact only up to 2**53-1 (~16
        digits), so it silently rounds a 17-digit Endpoint Central id
        (resource_id/component_id/device_id/user_id) to the nearest
        representable double and corrupts it (confirmed live:
        `int(float("43412000000341062"))` -> `43412000000341064`).
        Parsing straight with `int()` avoids that, and fails loudly
        (returns None) instead of silently rounding if anything
        genuinely non-integer ever shows up.

        Args:
            value (Any): Raw value.

        Returns:
            int: Integer value, or None.
        """
        text = self.clean_text(value)
        if text is None:
            return None
        try:
            return int(text)
        except ValueError:
            return None

    def to_float(self, value: Any) -> Optional[float]:
        """Return the value as a float, or None when it is not one.

        Args:
            value (Any): Raw value.

        Returns:
            float: Float value, or None.
        """
        text = self.clean_text(value)
        if text is None:
            return None
        try:
            return float(text)
        except (TypeError, ValueError):
            return None

    def percentage_to_int(self, value: Any) -> Optional[int]:
        """Turn a percentage string such as "61%" into 61.

        Args:
            value (Any): Raw value.

        Returns:
            int: Percentage as an int, or None.
        """
        text = self.clean_text(value)
        if text is None:
            return None
        return self.to_int(text.rstrip("%"))

    def alert_count_to_int(self, value: Any) -> Optional[int]:
        """Turn the EDR alert count into an int.

        The count is a string and "--" means no alerts, so it reads
        as 0 rather than as no value.

        Args:
            value (Any): Raw value.

        Returns:
            int: Alert count, or None when it cannot be read.
        """
        if value is None:
            return None
        if str(value).strip() in EMPTY_MARKERS:
            return 0
        return self.to_int(value)

    def decode_serial_number(self, value: Any) -> Optional[str]:
        """Decode the URL encoded service tag into a serial number.

        The service tag arrives percent encoded, for example
        "VMware-42%2012%200a". Left as is, it never matches the same
        machine as reported by MDM or by an IdP.

        Args:
            value (Any): Raw service tag.

        Returns:
            str: Decoded serial number, or None.
        """
        text = self.clean_text(value)
        if text is None:
            return None
        return self.clean_text(unquote(text))

    def normalize_serial_number(self, value: Any) -> Optional[str]:
        """Normalize a serial number for the SOM to MDM join.

        Args:
            value (Any): Serial number from either side of the join.

        Returns:
            str: Decoded, trimmed, upper cased serial, or None.
        """
        serial = self.decode_serial_number(value)
        if serial is None:
            return None
        return serial.upper()

    def split_logged_on_users(self, value: Any) -> List[str]:
        """Split the comma separated logged on user list.

        Args:
            value (Any): Raw value.

        Returns:
            List[str]: User names, empty when there are none.
        """
        text = self.clean_text(value)
        if text is None:
            return []
        users = [self.clean_text(part) for part in text.split(",")]
        return [user for user in users if user]

    def map_live_status(self, value: Any) -> Optional[str]:
        """Map the live status code to its readable name.

        Args:
            value (Any): Raw code.

        Returns:
            str: Mapped name, the raw code when it is not mapped, or
                None.
        """
        return self._map_code(value, LIVE_STATUS_MAP)

    def map_managed_status(self, value: Any) -> Optional[str]:
        """Map the managed status code to its readable name.

        Args:
            value (Any): Raw code.

        Returns:
            str: Mapped name, the raw code when it is not mapped, or
                None.
        """
        return self._map_code(value, MANAGED_STATUS_MAP)

    def map_isolation_status(self, value: Any) -> Optional[str]:
        """Map the EDR isolation status code to its readable name.

        A code outside the confirmed set is passed through as a raw
        string instead of being guessed at, so a bare number in this
        field is the signal that an unmapped state appeared. A missing
        or null value is handled upstream by the field mapping's
        default, not here.

        Args:
            value (Any): Raw code.

        Returns:
            str: Mapped name, the raw code when it is not mapped, or
                None.
        """
        return self._map_code(value, ISOLATION_STATUS_MAP)

    def _map_code(self, value: Any, code_map: Dict) -> Optional[str]:
        """Map a numeric code to a name, keeping unmapped codes.

        Args:
            value (Any): Raw code.
            code_map (Dict): Code to name map.

        Returns:
            str: Mapped name, the raw code when it is not mapped, or
                None.
        """
        text = self.clean_text(value)
        if text is None:
            return None
        return code_map.get(text, text)

    # ------------------------------------------------------------------
    # Choice value packing
    # ------------------------------------------------------------------

    def build_choice_value(self, *parts: Any) -> str:
        """Pack several values into one action choice value.

        Packing the name and type alongside the ID means execution
        time has them without another API call.

        Args:
            *parts (Any): Values to pack, in order.

        Returns:
            str: Packed choice value.
        """
        return CHOICE_VALUE_SEPARATOR.join(
            "" if part is None else str(part) for part in parts
        )

    def split_choice_value(self, value: Any, count: int) -> List[str]:
        """Unpack an action choice value.

        Args:
            value (Any): Packed choice value.
            count (int): Number of parts expected.

        Returns:
            List[str]: Exactly count parts, padded with empty strings.
        """
        text = "" if value is None else str(value)
        parts = text.split(CHOICE_VALUE_SEPARATOR)
        parts = [part.strip() for part in parts]
        while len(parts) < count:
            parts.append("")
        return parts[:count]

    # ------------------------------------------------------------------
    # Enrichment aggregation
    # ------------------------------------------------------------------

    def aggregate_host_vulnerabilities(
        self, vulnerabilities: List
    ) -> Dict:
        """Aggregate one host's vulnerabilities into entity fields.

        Only open vulnerabilities are counted. The list fields are
        deliberately uncapped: truncating them would hide risk
        context, and the volume is managed by leaving the whole
        category switched off instead.

        Args:
            vulnerabilities (List): The host's vulnerability rows.

        Returns:
            Dict: Vulnerability fields for the host.
        """
        counts = {severity: 0 for severity in VULNERABILITY_SEVERITY_FIELDS}
        open_count = 0
        highest_cvss = None
        cve_ids = set()
        software = set()
        for vulnerability in vulnerabilities or []:
            if not isinstance(vulnerability, dict):
                continue
            status = self.clean_text(
                vulnerability.get("vulnerability_status")
            )
            if (status or "").lower() != VULNERABILITY_STATUS_OPEN:
                continue
            open_count += 1
            severity = self.clean_text(vulnerability.get("severity"))
            if severity in counts:
                counts[severity] += 1
            score = self.to_float(vulnerability.get("cvss_3_score"))
            if score is not None and (
                highest_cvss is None or score > highest_cvss
            ):
                highest_cvss = score
            cve_ids.update(self._split_cve_ids(vulnerability.get("cveids")))
            label = self.build_software_label(
                vulnerability.get("filepath"),
                vulnerability.get("version"),
            )
            if label:
                software.add(label)
        fields = {
            FIELD_OPEN_VULNERABILITIES: open_count,
            FIELD_HIGHEST_CVSS: highest_cvss,
            FIELD_CVES: sorted(cve_ids),
            FIELD_VULNERABLE_SOFTWARE: sorted(software),
        }
        for severity, field_name in VULNERABILITY_SEVERITY_FIELDS.items():
            fields[field_name] = counts[severity]
        return fields

    def _split_cve_ids(self, value: Any) -> List[str]:
        """Split the comma separated CVE list of one vulnerability.

        Args:
            value (Any): Raw cveids value.

        Returns:
            List[str]: CVE IDs.
        """
        text = self.clean_text(value)
        if text is None:
            return []
        cve_ids = [self.clean_text(part) for part in text.split(",")]
        return [cve_id for cve_id in cve_ids if cve_id]

    def build_software_label(
        self, file_path: Any, version: Any
    ) -> Optional[str]:
        """Build one "Vulnerable Software" entry.

        Args:
            file_path (Any): Path of the vulnerable file.
            version (Any): Version of the vulnerable software.

        Returns:
            str: Label such as "libcrypto-3-x64.dll (3.2.1.0)", or
                None when there is no usable file name.
        """
        path = self.clean_text(file_path)
        name = None
        if path:
            segments = [
                segment
                for segment in path.replace("\\", "/").split("/")
                if segment.strip()
            ]
            name = segments[-1] if segments else None
        if not name:
            return None
        clean_version = self.clean_text(version)
        if clean_version:
            return f"{name} ({clean_version})"
        return name

    def build_misconfiguration_fields(
        self, misconfiguration_ids: List, catalog: Dict
    ) -> Dict:
        """Build the misconfiguration fields of one host.

        Args:
            misconfiguration_ids (List): Open misconfiguration IDs.
            catalog (Dict): Misconfiguration ID to name and severity.

        Returns:
            Dict: Misconfiguration fields for the host.
        """
        titles = set()
        for misconfiguration_id in misconfiguration_ids or []:
            row = catalog.get(misconfiguration_id) or {}
            name = self.clean_text(row.get("misconfig_name"))
            severity = self.clean_text(row.get("severity"))
            if not name:
                name = f"Misconfiguration {misconfiguration_id}"
            titles.add(f"{name} ({severity})" if severity else name)
        return {
            FIELD_MISCONFIGURATION_COUNT: len(misconfiguration_ids or []),
            FIELD_MISCONFIGURATION_TITLES: sorted(titles),
        }

    def build_prohibited_software_fields(
        self, software_names: Any
    ) -> Dict:
        """Build the prohibited software fields of one host.

        Args:
            software_names (Any): Distinct prohibited software names.

        Returns:
            Dict: Prohibited software fields for the host.
        """
        names = sorted(software_names or [])
        return {
            FIELD_PROHIBITED_SOFTWARE_COUNT: len(names),
            FIELD_PROHIBITED_SOFTWARE: names,
        }

    def build_custom_field_values(self, definitions: Any) -> List[str]:
        """Build the custom field list of one host.

        The display name is used, because that is the name the
        field has in the Endpoint Central console and in this
        plugin's own custom field action. The internal column
        name, "INTEGER1" and the like, is a backend identifier
        and is left out; it is still what the write action acts
        on, and it stays available on the action's own choice
        values. A field that somehow has no display name falls
        back to the column name so the value is not orphaned.

        Args:
            definitions (Any): Rows returned for the host.

        Returns:
            List[str]: One "Display Name: value" entry per
                filled field.
        """
        values = []
        for definition in definitions or []:
            if not isinstance(definition, dict):
                continue
            column_name = self.clean_text(definition.get("columnName"))
            display_name = self.clean_text(
                definition.get("displayName")
            )
            value = self.clean_text(definition.get("value"))
            if not column_name or value is None:
                continue
            label = display_name or column_name
            values.append(f"{label}: {value}")
        return sorted(values)

    # ------------------------------------------------------------------
    # Response body checks for the action calls
    # ------------------------------------------------------------------

    def parse_isolation_response(
        self, response: Any, component_ids: List
    ) -> Tuple[List, List]:
        """Read which devices the EDR isolate call actually actioned.

        Sending a real ID of the wrong kind returns HTTP 200,
        "status": "success" and an empty result map, having actioned
        nothing. The {component id: bool} map is therefore the only
        proof, and an ID missing from it is a failure.

        Args:
            response (Any): Parsed response body.
            component_ids (List): Component IDs that were sent.

        Returns:
            Tuple[List, List]: Actioned IDs and failed IDs.
        """
        status_map = {}
        if isinstance(response, dict):
            message = response.get("message")
            if isinstance(message, dict) and isinstance(
                message.get("status"), dict
            ):
                status_map = message["status"]
        actioned = []
        failed = []
        for component_id in component_ids:
            if status_map.get(str(component_id)) is True:
                actioned.append(component_id)
            else:
                failed.append(component_id)
        return actioned, failed

    def parse_custom_field_write_response(
        self, response: Any, resource_ids: List
    ) -> Tuple[List, List]:
        """Read which hosts the custom field write actually updated.

        The live response carries failedCount, successCount and
        validResources, not the status field the vendor documents, so
        the hosts listed in validResources are the written ones.

        Args:
            response (Any): Parsed response body.
            resource_ids (List): Resource IDs that were sent.

        Returns:
            Tuple[List, List]: Written IDs and failed IDs.
        """
        body = response if isinstance(response, dict) else {}
        valid_resources = body.get("validResources")
        if isinstance(valid_resources, list):
            written = {
                str(resource).strip() for resource in valid_resources
            }
            return (
                [
                    resource_id
                    for resource_id in resource_ids
                    if str(resource_id) in written
                ],
                [
                    resource_id
                    for resource_id in resource_ids
                    if str(resource_id) not in written
                ],
            )
        success_count = self.to_int(body.get("successCount"))
        failed_count = self.to_int(body.get("failedCount"))
        if success_count == len(resource_ids) and not failed_count:
            return list(resource_ids), []
        return [], list(resource_ids)

    def parse_group_member_ids(self, response: Any) -> List[str]:
        """Read the member IDs out of an MDM group members response.

        Args:
            response (Any): Parsed response body.

        Returns:
            List[str]: Member IDs as strings.
        """
        body = response if isinstance(response, dict) else {}
        member_ids = body.get("member_ids")
        if not isinstance(member_ids, list):
            return []
        cleaned = [self.clean_text(member) for member in member_ids]
        return [member for member in cleaned if member]
