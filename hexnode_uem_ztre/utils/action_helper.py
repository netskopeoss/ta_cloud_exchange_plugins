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

CRE Hexnode UEM plugin action execution module.
"""

import json
import traceback
from typing import Any, Dict, List, Optional, Tuple

from .constants import (
    ACTION_LOG_TEXT,
    ACTION_OPERATIONS,
    ACTION_VERBS,
    API_KEY_RESOLUTION,
    API_VERSION_PATH,
    ASSOCIATE_POLICY_ENDPOINT,
    BATCH_ERROR_RESOLUTION,
    BATCH_FAILURE_RESOLUTION,
    CREATE_GROUP_RESOLUTION,
    CREATE_NEW_GROUP_VALUE,
    GROUP_DESCRIPTION,
    GROUP_KINDS,
    GROUP_MEMBER_RESOLUTION,
    GROUP_OPERATIONS,
    INVALID_API_KEY_MSG,
    LIST_RESOLUTION,
    MEMBER_TYPES,
    POLICIES_ENDPOINT,
    POLICY_OPERATIONS,
    REMOVE_POLICY_ENDPOINT,
    REVERSE_OPERATION,
    SCAN_DEVICE_ENDPOINT,
    SUMMARY_OPERATION_TEXT,
)
from .exceptions import (
    HexnodeUEMAuthenticationException,
    HexnodeUEMPluginException,
)
from .helper import HexnodeUEMPluginHelper
from .parser import HexnodeUEMParser


class HexnodeUEMActionHelper(object):
    """Run Hexnode UEM actions in buckets and batches."""

    def __init__(self, helper: HexnodeUEMPluginHelper):
        """Initialize the action helper.

        Args:
            helper (HexnodeUEMPluginHelper): API helper used for calls.
        """
        self.helper = helper
        self.logger = helper.logger
        self.log_prefix = helper.log_prefix

    @staticmethod
    def _get_bucket_target(
        kind: str, params: Dict, is_revert: bool
    ) -> Optional[Tuple[str, str, bool]]:
        """Return the operation and target name of one action entry.

        Args:
            kind (str): Target kind.
            params (Dict): Action parameters.
            is_revert (bool): Whether the entry is a revert.

        Returns:
            Optional[Tuple[str, str, bool]]: (operation, target name,
                allow create), or None when the parameters are invalid.
        """
        if kind == "scan":
            return "scan", "", False
        allow_create = False
        action_type = params.get("action_type")
        operations = POLICY_OPERATIONS if kind == "policy" else (
            GROUP_OPERATIONS
        )
        operation = (
            operations.get(action_type.strip())
            if isinstance(action_type, str)
            else None
        )
        if kind == "policy":
            name = params.get("policy_name")
        else:
            name = params.get(GROUP_KINDS[kind]["name_param"])
            if name == CREATE_NEW_GROUP_VALUE:
                if operation == "remove" and not is_revert:
                    return None
                name = params.get("create_group_name")
                allow_create = operation == "add" and not is_revert
        if operation is None or not isinstance(name, str):
            return None
        if not name.strip():
            return None
        if is_revert:
            operation = REVERSE_OPERATION[operation]
        return operation, name.strip(), allow_create

    def _build_buckets(
        self, action_value: str, entries: List[Tuple]
    ) -> Tuple[Dict, List]:
        """Group action entries by direction, operation and target.

        Args:
            action_value (str): Action value.
            entries (List[Tuple]): (action id, params, is_revert) items.

        Returns:
            Tuple[Dict, List]: Buckets and the action IDs of entries with
                invalid parameters.
        """
        kind, member = ACTION_OPERATIONS[action_value]
        buckets, invalid = {}, []
        for action_id, params, is_revert in entries:
            target = self._get_bucket_target(kind, params, is_revert)
            if target is None:
                invalid.append(action_id)
                continue
            bucket_op, name, allow_create = target
            key = (is_revert, bucket_op, name, allow_create)
            bucket = buckets.setdefault(
                key,
                {
                    "kind": kind,
                    "member": member,
                    "operation": bucket_op,
                    "name": name,
                    "allow_create": allow_create,
                    "is_revert": is_revert,
                    "entries": [],
                },
            )
            bucket["entries"].append((action_id, params))
        return buckets, invalid

    @staticmethod
    def _entry_ids(id_param: str, params: Dict) -> Tuple[Optional[List], Any]:
        """Read the Hexnode IDs of one action entry.

        Args:
            id_param (str): Key of the ID parameter.
            params (Dict): Action parameters.

        Returns:
            Tuple[Optional[List], Any]: IDs, or None when invalid, and the
                raw value.
        """
        raw_value = params.get(id_param)
        values = raw_value if isinstance(raw_value, list) else [raw_value]
        ids = [HexnodeUEMParser.to_positive_id(value) for value in values]
        if not ids or None in ids:
            return None, raw_value
        return ids, raw_value

    def _collect_bucket_ids(
        self, bucket: Dict, action_label: str
    ) -> Tuple[Dict, List]:
        """Map the Hexnode IDs of a bucket to their action IDs.

        Args:
            bucket (Dict): Bucket of entries.
            action_label (str): Action label.

        Returns:
            Tuple[Dict, List]: ID -> action IDs, and the action IDs
                of entries with an invalid ID.
        """
        member_info = MEMBER_TYPES[bucket["member"]]
        id_map, failed, bad_values = {}, [], []
        for action_id, params in bucket["entries"]:
            ids, raw_value = self._entry_ids(member_info["id_param"], params)
            if ids is None:
                failed.append(action_id)
                bad_values.append(raw_value)
                continue
            for key in ids:
                id_map.setdefault(key, []).append(action_id)
        if failed:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Skipped {len(failed)} record(s)"
                    f" with an invalid ID for '{action_label}' action."
                ),
                details=json.dumps(bad_values, default=str),
                resolution=(
                    "Use the numeric Hexnode ID from the"
                    f" '{member_info['id_label']}' source field."
                ),
            )
        return id_map, failed

    def _get_targets(
        self, kind: str, run: Dict, refresh: bool = False
    ) -> List[Dict]:
        """Return the group or policy list, cached for one run.

        Args:
            kind (str): 'device_group', 'user_group' or 'policy'.
            run (Dict): Run state.
            refresh (bool): Read the list again.

        Returns:
            List[Dict]: List items.
        """
        cache = run["cache"]
        if refresh or kind not in cache:
            if kind == "policy":
                label, endpoint = "policies", POLICIES_ENDPOINT
            else:
                label = f"{GROUP_KINDS[kind]['label']}s"
                endpoint = GROUP_KINDS[kind]["list_endpoint"]
            cache[kind] = self.helper.list_all(label, endpoint, run["context"])
        return cache[kind]

    def _use_group(
        self, kind: str, name: str, status: str, group: Optional[Dict]
    ) -> Tuple[Optional[int], Optional[Tuple]]:
        """Turn a group lookup result into a group ID or an error.

        Args:
            kind (str): 'device_group' or 'user_group'.
            name (str): Group name.
            status (str): Lookup status.
            group (Optional[Dict]): Group found.

        Returns:
            Tuple[Optional[int], Optional[Tuple]]: Group ID and error.
        """
        info = GROUP_KINDS[kind]
        if status == "ambiguous":
            return None, (
                f"Found more than one {info['label']} named '{name}'"
                " with different letter case.",
                "Use the exact group name as shown in Hexnode.",
                None,
            )
        group_id = HexnodeUEMParser.to_positive_id(
            (group or {}).get("id")
        )
        if status != "found" or group_id is None:
            return None, (
                f"{info['title']} '{name}' was not found.",
                f"Select an existing {info['label']} in the action"
                " configuration.",
                None,
            )
        if kind == "device_group" and group.get("grouptype") == "dynamic":
            return None, (
                f"Device group '{name}' is a dynamic group. Only custom"
                " device groups can be used.",
                "Select a custom device group.",
                None,
            )
        return group_id, None

    def _create_group(
        self, kind: str, name: str, run: Dict
    ) -> Tuple[Optional[int], Optional[Tuple]]:
        """Create a group, or use it when it already exists.

        Args:
            kind (str): 'device_group' or 'user_group'.
            name (str): Group name.
            run (Dict): Run state.

        Returns:
            Tuple[Optional[int], Optional[Tuple]]: Group ID and error.
        """
        info, context = GROUP_KINDS[kind], run["context"]
        try:
            response = self.helper.api_helper(
                f"creating {info['label']} '{name}'",
                self.helper.build_url(
                    context["base_url"], info["list_endpoint"]
                ),
                method="POST",
                json_body={
                    "groupname": name,
                    "description": GROUP_DESCRIPTION,
                },
                headers=context["headers"],
                verify=context["verify"],
                proxy=context["proxy"],
                is_handle_error_required=False,
            )
        except HexnodeUEMPluginException as err:
            return None, (
                f"Unable to create {info['label']} '{name}'.",
                CREATE_GROUP_RESOLUTION,
                f"Error: {err}",
            )
        try:
            body = response.json()
        except ValueError:
            body = None
        status_code = response.status_code
        if 200 <= status_code < 300 and isinstance(body, dict):
            group_id = HexnodeUEMParser.to_positive_id(body.get("id"))
            if group_id is not None:
                self.logger.info(
                    f"{self.log_prefix}: Created {info['label']} '{name}'"
                    " in Hexnode UEM."
                )
                self._get_targets(kind, run).append(
                    {"id": group_id, "groupname": name, "grouptype": "custom"}
                )
                return group_id, None
        if 200 <= status_code < 300 or (
            status_code == 400
            and isinstance(body, dict)
            and "groupname" in body
        ):
            status, group = self.helper.resolve_group_name(
                self._get_targets(kind, run, refresh=True), name
            )
            group_id, error = self._use_group(kind, name, status, group)
            if group_id is not None:
                self.logger.info(
                    f"{self.log_prefix}: {info['title']} '{name}' already"
                    " exists. Using the existing group."
                )
                return group_id, None
            if status == "found":
                return group_id, error
        if status_code == 401:
            run["unauthorized"] = True
        return None, (
            f"Unable to create {info['label']} '{name}'.",
            CREATE_GROUP_RESOLUTION,
            f"API response: {response.text}",
        )

    def _resolve_target(
        self, bucket: Dict, run: Dict
    ) -> Tuple[Optional[int], Optional[Tuple]]:
        """Resolve the group or policy of a bucket to its ID.

        Args:
            bucket (Dict): Bucket of entries.
            run (Dict): Run state.

        Returns:
            Tuple[Optional[int], Optional[Tuple]]: Target ID and error
                (message, resolution, details).
        """
        kind, name = bucket["kind"], bucket["name"]
        if kind == "scan":
            return None, None
        try:
            if kind == "policy":
                policy = self.helper.resolve_policy(
                    self._get_targets(kind, run), name
                )
                policy_id = HexnodeUEMParser.to_positive_id(
                    (policy or {}).get("id")
                )
                if policy_id is None:
                    return None, (
                        f"Policy '{name}' was not found in Hexnode.",
                        "Select an existing policy in the action"
                        " configuration.",
                        None,
                    )
                return policy_id, None
            status, group = self.helper.resolve_group_name(
                self._get_targets(kind, run), name
            )
            if status == "not_found" and bucket["allow_create"]:
                return self._create_group(kind, name, run)
            group_id, error = self._use_group(kind, name, status, group)
            if group_id is not None and bucket["allow_create"]:
                self.logger.info(
                    f"{self.log_prefix}: {GROUP_KINDS[kind]['title']}"
                    f" '{name}' already exists. Using the existing group."
                )
            return group_id, error
        except HexnodeUEMAuthenticationException as err:
            run["unauthorized"] = True
            return None, (
                f"{INVALID_API_KEY_MSG} Stopped the remaining"
                f" '{run['label']}' action requests.",
                API_KEY_RESOLUTION,
                f"Error: {err}",
            )
        except HexnodeUEMPluginException as err:
            target = "policy" if kind == "policy" else "group"
            return None, (
                f"Unable to get {target} '{name}' from Hexnode UEM.",
                LIST_RESOLUTION,
                f"Error: {err}",
            )

    @staticmethod
    def _build_batch_request(
        bucket: Dict, target_id: Optional[int], batch: List, base_url: str
    ) -> Tuple[str, Dict]:
        """Build the URL and body of one action batch.

        Args:
            bucket (Dict): Bucket of entries.
            target_id (Optional[int]): Group or policy ID.
            batch (List): IDs of the batch.
            base_url (str): Normalized Base URL.

        Returns:
            Tuple[str, Dict]: Endpoint path and JSON body.
        """
        kind, operation = bucket["kind"], bucket["operation"]
        member_info = MEMBER_TYPES[bucket["member"]]
        if kind in GROUP_KINDS:
            # One endpoint adds and removes members. Both lists are sent;
            # the one not used by this operation is empty.
            endpoint = member_info["group_endpoint"].format(id=target_id)
            is_add = operation == "add"
            body = {
                member_info["add_key"]: batch if is_add else [],
                member_info["remove_key"]: [] if is_add else batch,
            }
        elif kind == "policy":
            endpoint = (
                ASSOCIATE_POLICY_ENDPOINT
                if operation == "associate"
                else REMOVE_POLICY_ENDPOINT
            )
            body = {
                "policies": [target_id],
                member_info["body_key"]: batch,
            }
        else:
            endpoint, body = SCAN_DEVICE_ENDPOINT, {"devices": batch}
        return f"{base_url}{API_VERSION_PATH}{endpoint}", body

    def _send_batch(
        self,
        bucket: Dict,
        target_id: Optional[int],
        batch: List,
        batch_no: int,
        run: Dict,
    ) -> List:
        """Send one action batch to Hexnode.

        Args:
            bucket (Dict): Bucket of entries.
            target_id (Optional[int]): Group or policy ID.
            batch (List): IDs of the batch.
            batch_no (int): Batch number, from 1.
            run (Dict): Run state.

        Returns:
            List: IDs of the batch that failed.
        """
        text = ACTION_LOG_TEXT[(bucket["kind"], bucket["operation"])]
        gerund, verb, past = ACTION_VERBS[bucket["operation"]]
        fill = {
            "n": len(batch),
            "name": bucket["name"],
            "member": bucket["member"],
        }
        ids_detail = "IDs: " + ", ".join(str(key) for key in batch)
        context = run["context"]
        url, body = self._build_batch_request(
            bucket, target_id, batch, context["base_url"]
        )
        try:
            response = self.helper.api_helper(
                f"{text.format(verb=gerund, **fill)} in batch {batch_no}",
                url,
                method="POST",
                json_body=body,
                headers=context["headers"],
                verify=context["verify"],
                proxy=context["proxy"],
                is_handle_error_required=False,
            )
        except HexnodeUEMPluginException as err:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Failed to"
                    f" {text.format(verb=verb, **fill)} in batch"
                    f" {batch_no}."
                ),
                details=f"{ids_detail}. Error: {err}",
                resolution=BATCH_ERROR_RESOLUTION,
            )
            return list(batch)
        status_code = response.status_code
        if 200 <= status_code < 300 and bucket["kind"] in GROUP_KINDS:
            return self._check_group_members(
                bucket, batch, batch_no, response
            )
        if 200 <= status_code < 300:
            self.logger.info(
                message=(
                    f"{self.log_prefix}: Successfully"
                    f" {text.format(verb=past, **fill)} in batch"
                    f" {batch_no}."
                ),
                details=ids_detail,
            )
            return []
        if status_code == 401:
            run["unauthorized"] = True
            self.logger.error(
                message=(
                    f"{self.log_prefix}: {INVALID_API_KEY_MSG} Stopped the"
                    f" remaining '{run['label']}' action requests."
                ),
                details=f"API response: {response.text}",
                resolution=API_KEY_RESOLUTION,
            )
            return list(batch)
        self.logger.error(
            message=(
                f"{self.log_prefix}: Failed to"
                f" {text.format(verb=verb, **fill)} in batch {batch_no}."
                f" Received exit code {status_code}."
            ),
            details=f"{ids_detail}. API response: {response.text}",
            resolution=BATCH_FAILURE_RESOLUTION,
        )
        return list(batch)

    def _check_group_members(
        self, bucket: Dict, batch: List, batch_no: int, response: Any
    ) -> List:
        """Find the IDs of a group batch that did not take effect.

        The group endpoint returns the group after the change, with the
        list of members that are in the group. An added ID must be in
        that list, and a removed ID must not be in it.

        Args:
            bucket (Dict): Bucket of entries.
            batch (List): IDs of the batch.
            batch_no (int): Batch number, from 1.
            response (Any): 2xx response of the group endpoint.

        Returns:
            List: IDs of the batch that failed.
        """
        text = ACTION_LOG_TEXT[(bucket["kind"], bucket["operation"])]
        _, verb, past = ACTION_VERBS[bucket["operation"]]
        member = bucket["member"]
        list_key = MEMBER_TYPES[member]["body_key"]
        try:
            group = response.json()
        except ValueError:
            group = None
        members = group.get(list_key) if isinstance(group, dict) else None
        if not isinstance(members, list):
            fill = {"n": len(batch), "name": bucket["name"]}
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Unable to confirm whether Hexnode"
                    f" UEM {text.format(verb=past, **fill)} in batch"
                    f" {batch_no}. The response did not include the list"
                    f" of {member}s in the group."
                ),
                details=(
                    "IDs: " + ", ".join(str(key) for key in batch)
                    + f". API response: {response.text}"
                ),
                resolution=(
                    f"Check the {member}s of the group in Hexnode UEM"
                    " and try again."
                ),
            )
            return list(batch)
        group_ids = {
            item.get("id") for item in members if isinstance(item, dict)
        }
        is_add = bucket["operation"] == "add"
        done, failed = [], []
        for key in batch:
            # An added ID must be in the group; a removed ID must not be.
            if (key in group_ids) == is_add:
                done.append(key)
            else:
                failed.append(key)
        reason = (
            f"These {member}s are not in the group."
            if is_add
            else f"These {member}s are still in the group."
        )
        name = bucket["name"]
        if done:
            self.logger.info(
                message=(
                    f"{self.log_prefix}: Successfully"
                    f" {text.format(verb=past, n=len(done), name=name)}"
                    f" in batch {batch_no}."
                ),
                details="IDs: " + ", ".join(str(key) for key in done),
            )
        if failed:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Failed to"
                    f" {text.format(verb=verb, n=len(failed), name=name)}"
                    f" in batch {batch_no}. {reason}"
                ),
                details="IDs: " + ", ".join(str(key) for key in failed),
                resolution=GROUP_MEMBER_RESOLUTION,
            )
        return failed

    def _run_batches(
        self, bucket: Dict, target_id: Optional[int], id_map: Dict,
        run: Dict,
    ) -> List:
        """Send the IDs of a bucket in batches.

        Args:
            bucket (Dict): Bucket of entries.
            target_id (Optional[int]): Group or policy ID.
            id_map (Dict): ID -> action IDs.
            run (Dict): Run state.

        Returns:
            List: Action IDs of the failed IDs.
        """
        keys, size, failed = list(id_map), run["batch_size"], []
        for start in range(0, len(keys), size):
            batch = keys[start:start + size]
            batch_no = start // size + 1
            if run["unauthorized"]:
                failed_keys = batch
            else:
                failed_keys = self._send_batch(
                    bucket, target_id, batch, batch_no, run
                )
            for key in failed_keys:
                failed.extend(id_map[key])
        return failed

    def _run_bucket(self, bucket: Dict, run: Dict) -> List:
        """Run every entry of one bucket.

        Args:
            bucket (Dict): Bucket of entries.
            run (Dict): Run state.

        Returns:
            List: Failed action IDs.
        """
        if run["unauthorized"]:
            return [action_id for action_id, _ in bucket["entries"]]
        id_map, failed = self._collect_bucket_ids(bucket, run["label"])
        if not id_map:
            return failed
        target_id, error = self._resolve_target(bucket, run)
        if error:
            err_msg, resolution, details = error
            log_kwargs = {"resolution": resolution}
            if details:
                log_kwargs["details"] = details
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}", **log_kwargs
            )
            for action_ids in id_map.values():
                failed.extend(action_ids)
            return failed
        return failed + self._run_batches(bucket, target_id, id_map, run)

    def _log_bucket_summary(
        self, bucket: Dict, action_label: str, failed: List
    ):
        """Log the result of one bucket.

        Args:
            bucket (Dict): Bucket of entries.
            action_label (str): Action label.
            failed (List): Failed action IDs of the bucket.
        """
        failed_count = len(set(failed))
        success_count = len(bucket["entries"]) - failed_count
        verb = "reverted" if bucket["is_revert"] else "executed"
        operation = SUMMARY_OPERATION_TEXT.get(bucket["operation"])
        target = f" ({operation} '{bucket['name']}')" if operation else ""
        details = {}
        if bucket["kind"] != "scan":
            details["target"] = bucket["name"]
        if failed:
            details["failed_action_ids"] = sorted(set(failed), key=str)
        log_kwargs = {}
        if details:
            log_kwargs["details"] = json.dumps(details, default=str)
        if not success_count:
            base_verb = "revert" if bucket["is_revert"] else "execute"
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Failed to {base_verb}"
                    f" '{action_label}' action{target} on {failed_count}"
                    " record(s)."
                ),
                resolution=(
                    "Check the earlier logs for the reason, then try again."
                ),
                **log_kwargs,
            )
            return
        message = (
            f"{self.log_prefix}: Successfully {verb} '{action_label}'"
            f" action{target} on {success_count} record(s)."
        )
        if failed_count:
            message += f" Failed on {failed_count} record(s)."
        self.logger.info(message=message, **log_kwargs)

    def execute_bucketed_actions(
        self,
        action_value: str,
        action_label: str,
        entries: List[Tuple],
        context: Dict,
        batch_size: int,
    ) -> List:
        """Run Hexnode actions in buckets and batches.

        Args:
            action_value (str): Action value.
            action_label (str): Action label.
            entries (List[Tuple]): (action id, params, is_revert) items.
            context (Dict): Request context.
            batch_size (int): IDs per request.

        Returns:
            List: Failed action IDs.
        """
        run = {
            "context": context,
            "cache": {},
            "unauthorized": False,
            "batch_size": max(int(batch_size), 1),
            "label": action_label,
        }
        buckets, failed = self._build_buckets(action_value, entries)
        if failed:
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Skipped {len(failed)} record(s)"
                    f" for '{action_label}' action because of missing or"
                    " invalid action parameters."
                ),
                resolution="Check the action parameters and try again.",
            )
        for bucket in buckets.values():
            try:
                bucket_failed = self._run_bucket(bucket, run)
            except Exception as exp:
                self.logger.error(
                    message=(
                        f"{self.log_prefix}: Unexpected error occurred"
                        f" while executing '{action_label}' action."
                        f" Error: {exp}"
                    ),
                    details=traceback.format_exc(),
                )
                bucket_failed = [a for a, _ in bucket["entries"]]
            self._log_bucket_summary(bucket, action_label, bucket_failed)
            failed.extend(bucket_failed)
        return failed
