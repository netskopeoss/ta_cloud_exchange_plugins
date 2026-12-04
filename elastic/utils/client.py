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

CLS Elastic plugin client module.
"""

import errno
import socket
import traceback

from .constants import (
    PLATFORM_NAME,
    SOCKET_TIMEOUT,
    VALIDATION_ERROR_MESSAGE,
)
from .exceptions import ElasticPluginException


class ElasticClient:
    """Elastic plugin client class."""

    def __init__(self, configuration: dict, logger, log_prefix):
        """Initialize."""
        self.configuration = configuration
        self.logger = logger
        self.log_prefix = log_prefix
        self.sock = None
        # Set by close() when the server dropped the connection instead of
        # closing it gracefully, i.e. the delivery could not be confirmed.
        self.close_error = None

    def get_socket(self, is_validation=False):
        """To Get TCP socket.

        Args:
            is_validation (bool, optional): Is this request coming from
            validate method? Defaults to False.
        """
        # The prefix belongs in the log line only - the exception message is
        # surfaced verbatim in the UI, where it would read as duplication.
        log_prefix = f"{self.log_prefix}:"
        if is_validation:
            log_prefix = f"{log_prefix} {VALIDATION_ERROR_MESSAGE}"

        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            # Without an explicit timeout the socket stays in blocking mode
            # with no deadline, which makes connect() hang indefinitely
            # against a filtered address and blocks configuration validation.
            self.sock.settimeout(SOCKET_TIMEOUT)
            self.sock.connect(
                (
                    self.configuration.get("server_address", "").strip(),
                    self.configuration.get("server_port"),
                )
            )
        except socket.gaierror as err:
            err_msg = (
                f"Unable to establish connection with {PLATFORM_NAME} Server."
                " Verify the Server Address provided in the configuration"
                " parameters."
            )
            self.logger.error(
                message=f"{log_prefix} {err_msg} Error: {err}",
                resolution=(
                    "Ensure that the Server Address provided in the"
                    " configuration parameters is resolvable from the"
                    " Cloud Exchange host."
                ),
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)
        except socket.timeout as err:
            err_msg = (
                f"Connection timed out after {SOCKET_TIMEOUT} seconds while"
                f" connecting to the {PLATFORM_NAME} Server. Verify the"
                " Server Address and Server Port provided in the"
                " configuration parameters."
            )
            self.logger.error(
                message=f"{log_prefix} {err_msg} Error: {err}.",
                resolution=(
                    f"Ensure that the {PLATFORM_NAME} Agent is listening on"
                    " the configured Server Address and Server Port and"
                    " that no firewall is blocking the connection."
                ),
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)
        except (Exception, socket.error) as err:
            err_msg = (
                f"Unable to establish connection with {PLATFORM_NAME} Server."
                " Verify the Server Address and Server Port provided in the"
                " configuration parameters."
            )
            self.logger.error(
                message=f"{log_prefix} {err_msg} Error: {err}",
                resolution=(
                    "Ensure that the Server Address and Server Port provided"
                    " in the configuration parameters are correct and"
                    " reachable from the Cloud Exchange host, and that the"
                    f" {PLATFORM_NAME} Agent is running."
                ),
                details=str(traceback.format_exc()),
            )
            raise ElasticPluginException(err_msg)

    def push_data(self, data):
        """To Push the data to TCP server."""
        if self.sock is None:
            raise ElasticPluginException(
                f"Socket connection with {PLATFORM_NAME} server is not"
                " established."
            )
        try:
            self.sock.sendall(bytes(data, encoding="utf-8"))
        except Exception as exp:
            raise ElasticPluginException(exp)

    def close(self, is_validation=False):
        """To Close socket connection gracefully.

        This is best effort and never raises, as it is invoked from a
        ``finally`` block. A connection that was dropped by the server is
        recorded in ``close_error`` instead, so that the caller can decide
        whether the delivery has to be reported as failed.
        """
        if self.sock is None:
            return
        self.close_error = None
        try:
            if not is_validation:
                # Close writes
                self.sock.shutdown(socket.SHUT_WR)
                # Drain reads
                while True:
                    data = self.sock.recv(1024)
                    if not data:
                        break
        except Exception as err:
            if isinstance(err, ConnectionError) or (
                isinstance(err, OSError) and err.errno == errno.ENOTCONN
            ):
                self.close_error = err
            self.logger.debug(
                f"{self.log_prefix}: Error occurred while shutting down the"
                f" socket connection with {PLATFORM_NAME} server."
                f" Error: {err}"
            )
        finally:
            try:
                self.sock.close()
            except Exception as err:
                self.logger.debug(
                    f"{self.log_prefix}: Error occurred while closing the"
                    f" socket connection with {PLATFORM_NAME} server."
                    f" Error: {err}"
                )
            self.sock = None
