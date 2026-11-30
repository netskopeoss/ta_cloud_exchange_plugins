"""
BSD 3-Clause License.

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

CTO Jira Plugin helper module.
"""

from base64 import b64encode
import json
import requests
import time
import traceback
from typing import Dict, Union

from netskope.common.utils import add_user_agent

from .constants import (
    DEFAULT_WAIT_TIME,
    MAX_API_CALLS,
    MODULE_NAME,
    OAUTH_TOKEN_URL,
    PLATFORM_NAME,
    TENANT_INFO_ENDPOINT
)


class JiraITSMPluginException(Exception):
    """ServiceNow plugin custom exception class."""

    pass


class JiraITSMPluginHelper(object):
    """JiraITSMPluginHelper class.

    Args:
        object (object): Object class.
    """

    def __init__(
        self, logger, log_prefix: str, plugin_name: str, plugin_version: str
    ):
        """Service Now Plugin Helper initializer.

        Args:
            logger (logger object): Logger object.
            log_prefix (str): log prefix.
            plugin_name (str): Plugin name.
            plugin_version (str): Plugin version.
        """
        self.log_prefix = log_prefix
        self.logger = logger
        self.plugin_name = plugin_name
        self.plugin_version = plugin_version

    def _add_user_agent(self, headers: Union[Dict, None] = None) -> Dict:
        """Add User-Agent in the headers for ServiceNow requests.

        Args:
            headers (Dict): Dictionary containing headers for any request.
        Returns:
            Dict: Dictionary after adding User-Agent.
        """
        if headers and "User-Agent" in headers:
            return headers
        headers = add_user_agent(headers)
        ce_added_agent = headers.get("User-Agent", "netskope-ce")
        user_agent = "{}-{}-{}-v{}".format(
            ce_added_agent,
            MODULE_NAME.lower(),
            self.plugin_name.lower().replace(" ", "-"),
            self.plugin_version,
        )
        headers.update({"User-Agent": user_agent})
        return headers

    def api_helper(
        self,
        logger_msg: str,
        url: str,
        method: str = "GET",
        params: Dict = {},
        data=None,
        files=None,
        headers: Dict = {},
        json=None,
        verify=True,
        proxies=None,
        is_handle_error_required=True,
        is_validation=False,
        regenerate_auth_token=False,
        auth_refresher=None,
        is_oauth=False,
    ):
        """API helper to perform API request on ThirdParty platform \
        and captures all the possible errors for requests.

        Args:
            logger_msg (str): Logger message.
            url (str): API Endpoint.
            method (str): Method for the endpoint.
            params (Dict, optional): Request parameters dictionary.
            Defaults to None.
            data (Any,optional): Data to be sent to API. Defaults to None.
            files (Any, optional): Files to be sent to API. Defaults to None.
            headers (Dict, optional): Headers for the request. Defaults to {}.
            json (optional): Json payload for request. Defaults to None.
            verify (bool, optional): Verify SSL. Defaults to True.
            proxies (Dict, optional): Proxies. Defaults to None.
            is_handle_error_required (bool, optional): Does the API helper
            should handle the status codes. Defaults to True.
            is_validation (bool, optional): Does this request coming from
            validate method?. Defaults to False.
            regenerate_auth_token (bool, optional): Should a 401 trigger an
            access token regeneration followed by a single retry? Only
            meaningful for the OAuth 2.0 authentication method.
            Defaults to False.
            auth_refresher (callable, optional): Callable returning a freshly
            minted Authorization header. Invoked only on a 401 when
            regenerate_auth_token is True. Defaults to None.
            is_oauth (bool, optional): Is the active credential the OAuth
            2.0 method? Tailors the 401/403 resolution message to Client ID
            and Client Secret. Defaults to False.

        Returns:
            dict: Response dictionary.
        """
        try:
            headers = self._add_user_agent(headers)

            debug_log_msg = (
                f"{self.log_prefix}: API Request for {logger_msg}. "
                f"Endpoint: {method} {url}"
            )
            if params:
                debug_log_msg += f", params: {params}."

            self.logger.debug(debug_log_msg)
            for retry_counter in range(MAX_API_CALLS):
                response = requests.request(
                    url=url,
                    method=method,
                    params=params,
                    data=data,
                    headers=headers,
                    verify=verify,
                    proxies=proxies,
                    json=json,
                    files=files,
                )
                status_code = response.status_code
                self.logger.debug(
                    f"{self.log_prefix}: Received API Response for "
                    f"{logger_msg}. Status Code={status_code}."
                )
                if (
                    status_code == 401
                    and regenerate_auth_token
                    and auth_refresher is not None
                ):
                    # OAuth 2.0 access tokens are cached without any expiry
                    # tracking, so an expired or revoked token surfaces here.
                    # Force-mint a new one and retry the request exactly once
                    # (regenerate_auth_token=False on the retry), so genuinely
                    # bad credentials surface as a 401 instead of looping.
                    #
                    # This runs on the validation path too. Enabling a
                    # configuration validates it, so skipping regeneration
                    # here would leave a configuration whose cached token has
                    # expired unable to be re-enabled at all: the token can
                    # only be refreshed by running, and running requires the
                    # validation that the stale token fails.
                    self.logger.info(
                        f"{self.log_prefix}: Received exit code 401 while "
                        f"{logger_msg}. Regenerating the access token and "
                        "retrying the request once."
                    )
                    headers.update(auth_refresher())
                    return self.api_helper(
                        logger_msg=logger_msg,
                        url=url,
                        method=method,
                        params=params,
                        data=data,
                        files=files,
                        headers=headers,
                        json=json,
                        verify=verify,
                        proxies=proxies,
                        is_handle_error_required=is_handle_error_required,
                        is_validation=is_validation,
                        regenerate_auth_token=False,
                        is_oauth=is_oauth,
                    )
                if (
                    status_code == 429
                    or 500 <= status_code <= 600
                ) and not is_validation:
                    api_err_msg = str(response.text)
                    if retry_counter == MAX_API_CALLS - 1:
                        err_msg = (
                            f"Received exit code {status_code}, "
                            "API rate limit "
                            f"exceeded while {logger_msg}. "
                            "Max retries for rate limit "
                            "handler exceeded hence returning status "
                            f"code {status_code}."
                        )
                        self.logger.error(
                            message=f"{self.log_prefix}: {err_msg}",
                            details=api_err_msg,
                        )
                        raise JiraITSMPluginException(err_msg)
                    retry_after = int(
                        response.headers.get("Retry-After", DEFAULT_WAIT_TIME)
                    )
                    if retry_after > 300:
                        err_msg = (
                            "'Retry-After' value received from response "
                            f"headers while {logger_msg} is "
                            "greater than 5 minutes hence"
                            f" returning status code {status_code}."
                        )
                        self.logger.error(f"{self.log_prefix}: {err_msg}")
                        raise JiraITSMPluginException(err_msg)
                    if status_code == 429:
                        log_err_msg = "API rate limit exceeded"
                    else:
                        log_err_msg = "HTTP server error occurred"
                    self.logger.error(
                        message=(
                            f"{self.log_prefix}: Received exit code "
                            f"{status_code}, {log_err_msg} "
                            f"while {logger_msg}. "
                            f"Retrying after {retry_after} seconds. "
                            f"{MAX_API_CALLS - 1 - retry_counter} "
                            "retries remaining."
                        ),
                        details=api_err_msg,
                    )
                    time.sleep(retry_after)
                else:
                    return (
                        self.handle_error(
                            response, logger_msg, is_validation, is_oauth
                        )
                        if is_handle_error_required
                        else response
                    )
        except JiraITSMPluginException:
            raise
        except requests.exceptions.ReadTimeout as error:
            err_msg = (
                f"Read Timeout error occurred while {logger_msg}."
            )
            if is_validation:
                err_msg = "Read Timeout error occurred."

            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
            )
            raise JiraITSMPluginException(err_msg)
        except requests.exceptions.ProxyError as error:
            err_msg = (
                f"Proxy error occurred while {logger_msg}. Verify the "
                "proxy configuration provided."
            )
            if is_validation:
                err_msg = (
                    "Proxy error occurred. Verify "
                    "the proxy configuration provided."
                )

            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
            )
            raise JiraITSMPluginException(err_msg)
        except requests.exceptions.ConnectionError as error:
            err_msg = (
                f"Unable to establish connection with {PLATFORM_NAME} "
                f"platform while {logger_msg}. Proxy server or "
                f"{PLATFORM_NAME} server is not reachable."
            )
            if is_validation:
                err_msg = (
                    f"Unable to establish connection with {PLATFORM_NAME} "
                    f"platform. Proxy server or {PLATFORM_NAME} "
                    "server is not reachable."
                )

            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {error}",
                details=traceback.format_exc(),
            )
            raise JiraITSMPluginException(err_msg)
        except requests.HTTPError as err:
            err_msg = f"HTTP error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "HTTP error occurred. Verify "
                    "configuration parameters provided."
                )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {err}",
                details=traceback.format_exc(),
            )
            raise JiraITSMPluginException(err_msg)
        except Exception as exp:
            err_msg = f"Unexpected error occurred while {logger_msg}."
            if is_validation:
                err_msg = (
                    "Unexpected error while performing "
                    f"API call to {PLATFORM_NAME}."
                )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                    details=traceback.format_exc(),
                )
                raise JiraITSMPluginException(err_msg)
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=traceback.format_exc(),
            )

    def parse_response(
        self,
        response: requests.models.Response,
        logger_msg,
        is_validation: bool = False
    ):
        """Parse Response will return JSON from response object.

        Args:
            response (response): Response object.
            logger_msg (str): Logger message
            is_validation: (bool): Check for validation

        Returns:
            Any: Response Json.
        """
        try:
            return response.json()
        except json.JSONDecodeError as err:
            err_msg = (
                f"Invalid JSON response received from API while {logger_msg}. "
                f"Error: {str(err)}"
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                details=f"API response: {response.text}",
            )
            if is_validation:
                err_msg = (
                    "Verify Jira Cloud Instance URL provided in the "
                    "Authentication parameters. Check logs for more details."
                )
            raise JiraITSMPluginException(err_msg)
        except Exception as exp:
            err_msg = (
                "Unexpected error occurred while parsing "
                f"json response while {logger_msg}. Error: {exp}"
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                details=f"API response: {response.text}",
            )
            if is_validation:
                err_msg = (
                    "Unexpected validation error occurred, "
                    "Verify Jira Cloud Instance URL provided in the "
                    "Authentication parameters. Check logs for more details."
                )
            raise JiraITSMPluginException(err_msg)

    def handle_error(
        self,
        resp: requests.models.Response,
        logger_msg: str,
        is_validation: bool = False,
        is_oauth: bool = False,
    ):
        """Handle the different HTTP response code.

        Args:
            resp (requests.models.Response): Response object
            returned from API call.
            logger_msg: logger message.
            is_validation : API call from validation method or not
            is_oauth (bool): Is the active credential the OAuth 2.0
            method? Defaults to False. Tailors the 401/403 resolution
            message to Client ID and Client Secret instead of Email
            Address and API Token.
        Returns:
            dict: Returns the dictionary of response JSON
            when the response code is 200.
        Raises:
            HTTPError: When the response code is not 200.
        """
        status_code = resp.status_code
        validation_msg = "Validation error occurred, "
        credential_fields = (
            "Client ID and Client Secret" if is_oauth
            else "Email Address and API Token"
        )
        error_dict = {
            400: "Received exit code 400, Bad Request",
            403: "Received exit code 403, Forbidden",
            401: "Received exit code 401, Unauthorized access",
            404: "Received exit code 404, Resource not found",
        }
        if is_validation:
            permission_subject = (
                "the Service Account associated with the Client ID"
                if is_oauth else "Email Address"
            )
            error_dict = {
                400: (
                    "Received exit code 400, Bad Request, "
                    "Verify the Jira Cloud Instance URL provided in "
                    "the Authentication parameters."
                ),
                401: (
                    "Received exit code 401, Unauthorized, "
                    f"Verify {credential_fields} provided in "
                    "the Authentication parameters."
                ),
                403: (
                    "Received exit code 403, Forbidden, "
                    f"Verify permission for {permission_subject} provided "
                    "in the Authentication parameters."
                ),
                404: (
                    "Received exit code 404, Resource not found, "
                    "Verify the Jira Cloud Instance URL provided in "
                    "the Authentication parameters."
                ),
            }

        if status_code in [200, 201]:
            return self.parse_response(
                response=resp,
                logger_msg=logger_msg,
                is_validation=is_validation
            )
        elif status_code == 204:
            return {}
        elif status_code in error_dict:
            err_msg = error_dict[status_code]
            if is_validation:
                log_err_msg = validation_msg + err_msg
                self.logger.error(
                    message=f"{self.log_prefix}: {log_err_msg}",
                    details=f"API response: {resp.text}",
                )
                raise JiraITSMPluginException(err_msg)
            else:
                err_msg = err_msg + " while " + logger_msg + "."
                if status_code == 401:
                    err_msg = (
                        f"{err_msg} Verify {credential_fields} "
                        "provided in Authentication parameters."
                    )
                self.logger.error(
                    message=f"{self.log_prefix}: {err_msg}",
                    details=f"API response: {resp.text}",
                )
                raise JiraITSMPluginException(err_msg)

        else:
            err_msg = (
                "HTTP Server Error"
                if (status_code >= 500 and status_code <= 600)
                else "HTTP Error"
            )
            self.logger.error(
                message=(
                    f"{self.log_prefix}: Received exit code {status_code}, "
                    f"{validation_msg+err_msg} while {logger_msg}."
                ),
                details=f"API response: {resp.text}",
            )
            raise JiraITSMPluginException(err_msg)

    def basic_auth(self, email, api_token):
        """Generate Basic Auth token.

        Args:
            email (str): Email.
            api_token (str): API Token.

        Returns:
            str: Basic Auth token.
        """
        try:
            token = b64encode(f"{email}:{api_token}".encode("utf-8")).decode(
                "ascii"
            )
            return {"Authorization": f"Basic {token}"}
        except Exception as exp:
            err_msg = "Error occurred while generating basic auth token."
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg} Error: {exp}",
                details=str(traceback.format_exc()),
            )
            raise JiraITSMPluginException(err_msg)

    def bearer_auth(self, access_token: str) -> Dict:
        """Generate the Authorization header for an OAuth 2.0 access token.

        Args:
            access_token (str): OAuth 2.0 access token.

        Returns:
            Dict: Headers containing the Bearer token.
        """
        return {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
        }

    def get_cloud_id(
        self,
        url: str,
        verify: bool = True,
        proxies: Dict = None,
        is_validation: bool = False,
    ) -> str:
        """Derive the Cloud ID of the Jira Cloud instance.

        Service account credentials (both the scoped API token and the OAuth
        2.0 credential) must reach Jira through the api.atlassian.com gateway,
        which is addressed by Cloud ID. It is resolved from the configured
        instance URL using the unauthenticated tenant info endpoint, so no
        user input is required.

        Args:
            url (str): Jira Cloud instance URL.
            verify (bool): Verify SSL. Defaults to True.
            proxies (Dict): Proxies. Defaults to None.
            is_validation (bool): Is this a validation call? Defaults to False.

        Returns:
            str: Cloud ID of the Jira Cloud instance.
        """
        response = self.api_helper(
            logger_msg=f"fetching Cloud ID from {PLATFORM_NAME}",
            url=url + TENANT_INFO_ENDPOINT,
            method="GET",
            verify=verify,
            proxies=proxies,
            is_handle_error_required=True,
            is_validation=is_validation,
        )
        cloud_id = (response or {}).get("cloudId", "")
        if not cloud_id:
            err_msg = (
                f"Unable to fetch the Cloud ID of the {PLATFORM_NAME} "
                "instance. Verify the Jira Cloud Instance URL provided in "
                "the Authentication parameters."
            )
            self.logger.error(
                message=f"{self.log_prefix}: {err_msg}",
                details=str(response),
            )
            raise JiraITSMPluginException(err_msg)
        return cloud_id

    def get_oauth_token(
        self,
        client_id: str,
        client_secret: str,
        verify: bool = True,
        proxies: Dict = None,
        is_validation: bool = False,
    ) -> str:
        """Generate an OAuth 2.0 access token using client credentials grant.

        The token response also carries an 'expires_in' value which is
        intentionally ignored: the token is cached without any expiry
        tracking and is re-minted by the 401 force-mint-and-retry-once path
        implemented in api_helper.

        Args:
            client_id (str): Client ID of the service account credential.
            client_secret (str): Client Secret of the service account
            credential.
            verify (bool): Verify SSL. Defaults to True.
            proxies (Dict): Proxies. Defaults to None.
            is_validation (bool): Is this a validation call? Defaults to False.

        Returns:
            str: OAuth 2.0 access token.
        """
        response = self.api_helper(
            logger_msg=f"generating access token for {PLATFORM_NAME}",
            url=OAUTH_TOKEN_URL,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "client_credentials",
            },
            verify=verify,
            proxies=proxies,
            is_handle_error_required=True,
            is_validation=is_validation,
            is_oauth=True,
        )
        access_token = (response or {}).get("access_token", "")
        if not access_token:
            # The response body is deliberately not logged, it carries the
            # access token when the call succeeds.
            err_msg = (
                f"Unable to generate the access token for {PLATFORM_NAME}. "
                "Verify the Client ID and Client Secret provided in the "
                "Authentication parameters."
            )
            self.logger.error(f"{self.log_prefix}: {err_msg}")
            raise JiraITSMPluginException(err_msg)
        return access_token
