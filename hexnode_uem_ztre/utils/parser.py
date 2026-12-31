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

CRE Hexnode UEM plugin parser module.
"""

import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from .constants import (
    ENTITY_DETAIL_MAPPING,
    ENTITY_ID_FIELD,
    ENTITY_LIST_MAPPING,
    MAX_HEXNODE_ID,
    REQUIRED_FIELDS,
)

_FRACTION_REGEX = re.compile(r"^(.*T\d{2}:\d{2}:\d{2})\.(\d+)(.*)$")
_DIGITS_REGEX = re.compile(r"^[0-9]+$")


class HexnodeUEMParser(object):
    """Turn Hexnode UEM API responses into CE records."""

    @staticmethod
    def extract_field(event: Dict, key: str) -> Any:
        """Read a value from a nested dict with dot notation.

        Args:
            event (Dict): API object.
            key (str): Key in dot notation, for example 'user.id'.

        Returns:
            Any: The value, or None when a part of the path is missing.
        """
        value = event
        for part in key.split("."):
            if not isinstance(value, dict):
                return None
            value = value.get(part)
        return value

    @staticmethod
    def to_text(value: Any) -> Optional[str]:
        """Return a string value, or None for empty values.

        Args:
            value (Any): Raw value.

        Returns:
            Optional[str]: Text value or None.
        """
        if isinstance(value, bool) or value is None:
            return None
        if isinstance(value, (int, float)):
            return str(value)
        if isinstance(value, str):
            return value if value.strip() else None
        return None

    @staticmethod
    def to_id(value: Any) -> Optional[str]:
        """Return an ID as a string, or None.

        Args:
            value (Any): Raw ID (int or str).

        Returns:
            Optional[str]: ID string or None.
        """
        if isinstance(value, bool) or value is None:
            return None
        text = str(value).strip()
        return text or None

    @staticmethod
    def to_number(value: Any) -> Optional[Any]:
        """Return an int or float value, keeping 0.

        Args:
            value (Any): Raw value.

        Returns:
            Optional[Any]: Number or None.
        """
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)):
            return value
        return None

    @staticmethod
    def to_datetime(value: Any) -> Optional[datetime]:
        """Parse an ISO-8601 string into a UTC datetime.

        Args:
            value (Any): ISO-8601 string such as '2026-12-16T10:45:32Z'.

        Returns:
            Optional[datetime]: Timezone-aware datetime, or None.
        """
        if not isinstance(value, str) or not value.strip():
            return None
        text = value.strip().replace("Z", "+00:00")
        match = _FRACTION_REGEX.match(text)
        if match:
            fraction = match.group(2)[:6].ljust(6, "0")
            text = f"{match.group(1)}.{fraction}{match.group(3)}"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed

    @staticmethod
    def to_bool_text(
        value: Any, true_text: str, false_text: str
    ) -> Optional[str]:
        """Convert a real boolean to text.

        Args:
            value (Any): Raw value.
            true_text (str): Text for True.
            false_text (str): Text for False.

        Returns:
            Optional[str]: Text or None when the value is not a boolean.
        """
        if value is True:
            return true_text
        if value is False:
            return false_text
        return None

    @staticmethod
    def merge_values(
        values: Iterable[Any], ignore_case: bool = False
    ) -> Optional[List[str]]:
        """Merge values into one list without empty or repeated values.

        Args:
            values (Iterable[Any]): Values in priority order.
            ignore_case (bool): Compare values without case.

        Returns:
            Optional[List[str]]: Merged list, or None when empty.
        """
        merged, seen = [], set()
        for value in values:
            if isinstance(value, bool) or value is None:
                continue
            if isinstance(value, (int, float)):
                value = str(value)
            if not isinstance(value, str) or not value.strip():
                continue
            value = value.strip()
            key = value.lower() if ignore_case else value
            if key not in seen:
                seen.add(key)
                merged.append(value)
        return merged or None

    @staticmethod
    def collect_names(
        items: Any, only_blacklisted: bool = False
    ) -> Optional[List[str]]:
        """Collect the 'name' values of a list of objects.

        Args:
            items (Any): List of dicts with a 'name' key.
            only_blacklisted (bool): Keep only black listed apps.

        Returns:
            Optional[List[str]]: Names, or None when empty.
        """
        if not isinstance(items, list):
            return None
        names = [
            item.get("name")
            for item in items
            if isinstance(item, dict)
            and (not only_blacklisted or item.get("black_listed") is True)
        ]
        return HexnodeUEMParser.merge_values(names)

    @classmethod
    def transform(cls, transformation: str, values: List[Any]) -> Any:
        """Apply a named transformation to the values of one field.

        Args:
            transformation (str): Transformation name from the mapping.
            values (List[Any]): Raw values, one per mapped API key.

        Returns:
            Any: The field value.
        """
        first = values[0] if values else None
        handlers = {
            "id": lambda: cls.to_id(first),
            "text": lambda: cls.to_text(first),
            "number": lambda: cls.to_number(first),
            "datetime": lambda: cls.to_datetime(first),
            "compliance": lambda: cls.to_bool_text(
                first, "Compliant", "Non-Compliant"
            ),
            "yes_no": lambda: cls.to_bool_text(first, "Yes", "No"),
            "lost_mode": lambda: cls.to_bool_text(
                first, "Enabled", "Disabled"
            ),
            "list": lambda: cls.merge_values(values),
            "mac_list": lambda: cls.merge_values(values, ignore_case=True),
            "names": lambda: cls.collect_names(first),
            "blacklisted": lambda: cls.collect_names(
                first, only_blacklisted=True
            ),
        }
        return handlers[transformation]()

    @classmethod
    def map_fields(cls, event: Dict, mapping: Dict) -> Dict:
        """Build a record from an API object with a field mapping.

        Every mapped field is present in the result, None when empty.

        Args:
            event (Dict): API object.
            mapping (Dict): Field name -> (transformation, [keys]).

        Returns:
            Dict: Record with every mapped field.
        """
        return {
            field: cls.transform(
                transformation,
                [cls.extract_field(event, key) for key in keys],
            )
            for field, (transformation, keys) in mapping.items()
        }

    @classmethod
    def parse_list_item(cls, entity: str, item: Any) -> Optional[Dict]:
        """Build a list-level record for one device or user.

        Args:
            entity (str): 'Devices' or 'Users'.
            item (Any): One item of the list call 'results'.

        Returns:
            Optional[Dict]: Record, or None when the item has no ID.
        """
        if not isinstance(item, dict):
            return None
        record = cls.map_fields(item, ENTITY_LIST_MAPPING[entity])
        if not record.get(ENTITY_ID_FIELD[entity]):
            return None
        return record

    @classmethod
    def parse_details(
        cls, entity: str, detail: Dict, list_values: Optional[Dict] = None
    ) -> Dict:
        """Build the detail-level fields of one device or user.

        Args:
            entity (str): 'Devices' or 'Users'.
            detail (Dict): Detail API response.
            list_values (Optional[Dict]): 'wifi_mac' and 'imei' from the
                device list call, used for the MAC Address and IMEI merge.

        Returns:
            Dict: Every detail-level field, None when empty.
        """
        event = dict(detail)
        event["_list"] = list_values or {}
        return cls.map_fields(event, ENTITY_DETAIL_MAPPING[entity])

    @staticmethod
    def keep_required(entity: str, record: Dict) -> Dict:
        """Return only '_id' and the required fields of a record.

        Args:
            entity (str): 'Devices' or 'Users'.
            record (Dict): Record received from CE.

        Returns:
            Dict: '_id' and the required fields that were received.
        """
        output = {}
        if "_id" in record:
            output["_id"] = record["_id"]
        for field in REQUIRED_FIELDS[entity]:
            if field in record:
                output[field] = record[field]
        return output

    @staticmethod
    def to_positive_id(value: Any) -> Optional[int]:
        """Return a valid Hexnode ID as int, or None.

        Args:
            value (Any): ID as str or int.

        Returns:
            Optional[int]: ID from 1 to 2**63-1, or None when invalid.
        """
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            number = value
        elif isinstance(value, str) and _DIGITS_REGEX.match(value.strip()):
            number = int(value.strip())
        else:
            return None
        if 0 < number <= MAX_HEXNODE_ID:
            return number
        return None
