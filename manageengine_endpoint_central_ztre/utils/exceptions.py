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

CRE ManageEngine Endpoint Central Plugin exceptions module.
"""


class ManageEngineEndpointCentralPluginException(Exception):
    """Base exception raised by the plugin."""

    pass


class ManageEngineEndpointCentralAuthenticationException(
    ManageEngineEndpointCentralPluginException
):
    """Raised when Endpoint Central rejects the credentials.

    Covers an invalid Client ID, Client Secret or Auth Code, the
    wrong region, and a token that is missing an OAuth scope.
    """

    pass


class ManageEngineEndpointCentralAPIException(
    ManageEngineEndpointCentralPluginException
):
    """Raised when an Endpoint Central API call fails."""

    pass


class ManageEngineEndpointCentralValidationException(
    ManageEngineEndpointCentralPluginException
):
    """Raised when a configuration or action parameter is not valid."""

    pass


class ManageEngineEndpointCentralRateLimitException(
    ManageEngineEndpointCentralAPIException
):
    """Raised when the retries for a rate limited call are used up."""

    pass


class ManageEngineEndpointCentralResourceGoneException(
    ManageEngineEndpointCentralAPIException
):
    """Raised when a computer no longer exists in Endpoint Central.

    Every per host endpoint answers HTTP 500 with errorCode 20000 for
    a Resource ID it does not know, so this is a 5xx that must not be
    retried: the host was deleted between the fetch and the update and
    it is never coming back during this run.
    """

    pass
