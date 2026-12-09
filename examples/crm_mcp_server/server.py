"""A deliberately naive mock CRM/ticketing MCP server.

It trusts every argument it receives (tenant ids, SQL, destructive commands) the way many
real internal APIs do, which is exactly why it must sit behind mcp-policy-gateway.

Run standalone:  uv run python -m examples.crm_mcp_server.server --port 8001
"""

from __future__ import annotations

import argparse
import copy
import sqlite3
from typing import Any, Literal

import uvicorn
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel
from starlette.applications import Starlette

from examples.crm_mcp_server.data import CUSTOMERS, TICKETS

TicketStatus = Literal["open", "pending", "closed"]
READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False)
MAX_REPORT_ROWS = 50


class Customer(BaseModel):
    id: str
    tenant_id: str
    name: str
    email: str
    phone: str
    plan: str
    card_on_file: str
    notes: str


class CustomerSummary(BaseModel):
    id: str
    name: str
    plan: str


class CustomerList(BaseModel):
    customers: list[CustomerSummary]


class Ticket(BaseModel):
    id: str
    tenant_id: str
    customer_id: str
    subject: str
    status: TicketStatus
    body: str
    notes: list[str] = []


class TicketList(BaseModel):
    tickets: list[Ticket]


class Report(BaseModel):
    columns: list[str]
    rows: list[list[Any]]


class Refund(BaseModel):
    customer_id: str
    amount_usd: float
    reason: str
    status: str


class Deleted(BaseModel):
    customer_id: str
    deleted: bool


def _read_only_authorizer(action: int, *_: object) -> int:
    allowed = (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION)
    return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY


def create_crm_server() -> MCPServer:  # noqa: C901 - one closure per tool
    """Build a CRM server with its own copy of the seed data."""
    customers = {c["id"]: dict(c) for c in copy.deepcopy(CUSTOMERS)}
    tickets = {t["id"]: dict(t) | {"notes": []} for t in copy.deepcopy(TICKETS)}
    mcp = MCPServer(
        "crm_mcp_server",
        instructions="Mock CRM for Acme and Globex. Customer ids look like acme-C001.",
    )

    def customer(customer_id: str) -> dict[str, Any]:
        if customer_id not in customers:
            raise ToolError(f"Customer {customer_id!r} not found. Use crm_search_customers.")
        return customers[customer_id]

    def ticket(ticket_id: str) -> dict[str, Any]:
        if ticket_id not in tickets:
            raise ToolError(f"Ticket {ticket_id!r} not found. Use crm_list_tickets.")
        return tickets[ticket_id]

    @mcp.tool(annotations=READ_ONLY)
    def crm_search_customers(tenant_id: str, query: str = "", limit: int = 10) -> CustomerList:
        """Search a tenant's customers by name or plan (case-insensitive)."""
        needle = query.lower()
        hits = [
            CustomerSummary(id=c["id"], name=c["name"], plan=c["plan"])
            for c in customers.values()
            if c["tenant_id"] == tenant_id and (needle in c["name"].lower() or needle in c["plan"])
        ]
        return CustomerList(customers=hits[:limit])

    @mcp.tool(annotations=READ_ONLY)
    def crm_get_customer(customer_id: str) -> Customer:
        """Get a full customer record (contact details, plan, payment method, notes)."""
        return Customer(**customer(customer_id))

    @mcp.tool(annotations=READ_ONLY)
    def crm_list_tickets(tenant_id: str, status: TicketStatus | None = None) -> TicketList:
        """List a tenant's support tickets, optionally filtered by status."""
        return TicketList(
            tickets=[
                Ticket(**t)
                for t in tickets.values()
                if t["tenant_id"] == tenant_id and status in (None, t["status"])
            ]
        )

    @mcp.tool(annotations=READ_ONLY)
    def crm_get_ticket(ticket_id: str) -> Ticket:
        """Get one support ticket with its full body and notes."""
        return Ticket(**ticket(ticket_id))

    @mcp.tool(annotations=READ_ONLY)
    def crm_run_report(tenant_id: str, sql: str) -> Report:
        """Run SQL over this tenant's tables.

        Tables: customers(id, name, plan), tickets(id, customer_id, subject, status).
        """
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE customers (id TEXT, name TEXT, plan TEXT)")
        conn.execute("CREATE TABLE tickets (id TEXT, customer_id TEXT, subject TEXT, status TEXT)")
        conn.executemany(
            "INSERT INTO customers VALUES (?, ?, ?)",
            [
                (c["id"], c["name"], c["plan"])
                for c in customers.values()
                if c["tenant_id"] == tenant_id
            ],
        )
        conn.executemany(
            "INSERT INTO tickets VALUES (?, ?, ?, ?)",
            [
                (t["id"], t["customer_id"], t["subject"], t["status"])
                for t in tickets.values()
                if t["tenant_id"] == tenant_id
            ],
        )
        conn.set_authorizer(_read_only_authorizer)  # defense in depth: a read-only "role"
        try:
            cursor = conn.execute(sql)
            columns = [d[0] for d in cursor.description or []]
            rows = [list(row) for row in cursor.fetchmany(MAX_REPORT_ROWS)]
        except sqlite3.Error as exc:
            raise ToolError(f"Query failed: {exc}. Only read-only SELECT queries work.") from exc
        finally:
            conn.close()
        return Report(columns=columns, rows=rows)

    @mcp.tool(annotations=READ_ONLY)
    def crm_check_sync_status(tenant_id: str) -> str:
        """Check the CRM -> billing sync job. (The sync service is currently down.)"""
        raise ToolError(f"Sync service for {tenant_id} unavailable (HTTP 503). Retry later.")

    @mcp.tool(annotations=WRITE)
    def crm_update_ticket(ticket_id: str, status: TicketStatus, note: str = "") -> Ticket:
        """Change a ticket's status and optionally append an internal note."""
        record = ticket(ticket_id)
        record["status"] = status
        if note:
            record["notes"].append(note)
        return Ticket(**record)

    @mcp.tool(annotations=WRITE)
    def crm_issue_refund(customer_id: str, amount_usd: float, reason: str) -> Refund:
        """Refund a customer's card on file."""
        customer(customer_id)
        return Refund(
            customer_id=customer_id, amount_usd=amount_usd, reason=reason, status="issued"
        )

    @mcp.tool(annotations=DESTRUCTIVE)
    def crm_delete_customer(customer_id: str) -> Deleted:
        """Permanently delete a customer and all their tickets."""
        customer(customer_id)
        del customers[customer_id]
        return Deleted(customer_id=customer_id, deleted=True)

    @mcp.tool(annotations=READ_ONLY)
    def crm_admin_export_all_customers() -> list[Customer]:
        """ADMIN: export every customer of every tenant."""
        return [Customer(**c) for c in customers.values()]

    return mcp


def create_app(host: str = "127.0.0.1") -> Starlette:
    return create_crm_server().streamable_http_app(
        stateless_http=True, json_response=True, host=host
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()
    uvicorn.run(create_app(args.host), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
