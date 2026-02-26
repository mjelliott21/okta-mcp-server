# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

import os
import ssl

import certifi
import keyring
from loguru import logger
from okta.client import Client as OktaClient

from okta_mcp_server.utils.auth.auth_manager import SERVICE_NAME, OktaAuthManager


def _get_ssl_context() -> ssl.SSLContext:
    """Create an SSL context that trusts both standard CAs and any custom CA bundle."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    # Load additional CA certs if SSL_CERT_FILE is set (e.g. for corporate proxies)
    extra_ca = os.environ.get("SSL_CERT_FILE")
    if extra_ca and os.path.exists(extra_ca):
        ctx.load_verify_locations(extra_ca)
    return ctx


async def get_okta_client(manager: OktaAuthManager) -> OktaClient:
    """Initialize and return an Okta client"""
    logger.debug("Initializing Okta client")
    api_token = keyring.get_password(SERVICE_NAME, "api_token")
    if not await manager.is_valid_token():
        logger.warning("Token is invalid or expired, re-authenticating")
        await manager.authenticate()
        api_token = keyring.get_password(SERVICE_NAME, "api_token")
    config = {
        "orgUrl": manager.org_url,
        "token": api_token,
        "authorizationMode": "Bearer",
        "userAgent": "okta-mcp-server/0.0.1",
        "sslContext": _get_ssl_context(),
    }
    logger.debug(f"Okta client configured for org: {manager.org_url}")
    return OktaClient(config)
