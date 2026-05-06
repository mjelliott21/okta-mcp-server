# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

from typing import Optional

from loguru import logger
from mcp.server.fastmcp import Context

from okta_mcp_server.server import mcp
from okta_mcp_server.utils.client import get_okta_client
from okta_mcp_server.utils.pagination import build_query_params, create_paginated_response, paginate_all_results
from okta_mcp_server.utils.validation import validate_ids


@mcp.tool()
async def list_group_rules(
    ctx: Context,
    fetch_all: bool = False,
    after: Optional[str] = None,
    limit: Optional[int] = None,
    search: Optional[str] = None,
    expand: Optional[str] = None,
) -> dict:
    """List all group rules from the Okta organization with pagination support.

    Parameters:
        fetch_all (bool, optional): If True, automatically fetch all pages of results. Default: False.
        after (str, optional): Pagination cursor for fetching results after this point.
        limit (int, optional): Maximum number of rules to return per page (min 20, max 100).
        search (str, optional): Filter rules by name.
        expand (str, optional): Set to "groupIdToGroupNameMap" to include group names in the response.

    Examples:
        For pagination:
        - First call: list_group_rules()
        - Next page: list_group_rules(after="cursor_value")
        - All pages: list_group_rules(fetch_all=True)
        - With group names: list_group_rules(expand="groupIdToGroupNameMap")

    Returns:
        Dict containing:
        - items: List of group rule objects
        - total_fetched: Number of rules returned
        - has_more: Boolean indicating if more results are available
        - next_cursor: Cursor for the next page (if has_more is True)
        - fetch_all_used: Boolean indicating if fetch_all was used
        - pagination_info: Additional pagination metadata (when fetch_all=True)
    """
    logger.info("Listing group rules from Okta organization")
    logger.debug(
        f"fetch_all: {fetch_all}, after: '{after}', limit: {limit}, search: '{search}', expand: '{expand}'"
    )

    if limit is not None:
        if limit < 20:
            logger.warning(f"Limit {limit} is below minimum (20), setting to 20")
            limit = 20
        elif limit > 100:
            logger.warning(f"Limit {limit} exceeds maximum (100), setting to 100")
            limit = 100

    manager = ctx.request_context.lifespan_context.okta_auth_manager

    try:
        client = await get_okta_client(manager)
        query_params = build_query_params(after=after, limit=limit, search=search, expand=expand)

        logger.debug("Calling Okta API to list group rules")
        rules, response, err = await client.list_group_rules(query_params)

        if err:
            logger.error(f"Okta API error while listing group rules: {err}")
            return {"error": f"Error: {err}"}

        if not rules:
            logger.info("No group rules found")
            return create_paginated_response([], response, fetch_all)

        if fetch_all and response and hasattr(response, "has_next") and response.has_next():
            logger.info(f"fetch_all=True, auto-paginating from initial {len(rules)} rules")
            all_rules, pagination_info = await paginate_all_results(response, rules)

            logger.info(
                f"Successfully retrieved {len(all_rules)} group rules "
                f"across {pagination_info['pages_fetched']} pages"
            )
            return create_paginated_response(
                all_rules, response, fetch_all_used=True, pagination_info=pagination_info
            )
        else:
            logger.info(f"Successfully retrieved {len(rules)} group rules")
            return create_paginated_response(rules, response, fetch_all_used=fetch_all)

    except Exception as e:
        logger.error(f"Exception while listing group rules: {type(e).__name__}: {e}")
        return {"error": f"Exception: {e}"}


@mcp.tool()
@validate_ids("rule_id")
async def get_group_rule(rule_id: str, ctx: Context = None, expand: Optional[str] = None) -> list:
    """Get a specific group rule by ID from the Okta organization.

    Parameters:
        rule_id (str, required): The ID of the group rule to retrieve.
        expand (str, optional): Set to "groupIdToGroupNameMap" to include group names in the response.

    Returns:
        List containing the group rule details.
    """
    logger.info(f"Getting group rule with ID: {rule_id}")

    manager = ctx.request_context.lifespan_context.okta_auth_manager

    try:
        client = await get_okta_client(manager)
        query_params = {}
        if expand:
            query_params["expand"] = expand

        logger.debug(f"Calling Okta API to get group rule {rule_id}")
        rule, _, err = await client.get_group_rule(rule_id, query_params)

        if err:
            logger.error(f"Okta API error while getting group rule {rule_id}: {err}")
            return [f"Error: {err}"]

        logger.info(f"Successfully retrieved group rule: {rule_id}")
        return [rule]
    except Exception as e:
        logger.error(f"Exception while getting group rule {rule_id}: {type(e).__name__}: {e}")
        return [f"Exception: {e}"]
