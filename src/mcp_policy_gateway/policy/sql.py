"""Parser-based SQL guard used by the ``sql-select`` argument format.

Regexes cannot reliably tell a read from a write (stacked statements, comments, DML inside
CTEs, ``SELECT ... INTO``), so the statement is parsed and its whole syntax tree inspected.
This is defense in depth: upstream servers should still connect with a read-only role.
"""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

_FORBIDDEN_NODES: tuple[type[exp.Expression], ...] = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Drop,
    exp.Create,
    exp.Alter,
    exp.TruncateTable,
    exp.Into,
    exp.Command,
    exp.Pragma,
    exp.Attach,
    exp.Detach,
    exp.Copy,
    exp.LoadData,
    exp.Grant,
    exp.Set,
    exp.Use,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
    exp.Analyze,
    exp.Kill,
)


def is_select_only(sql: str) -> bool:
    """Return True only for exactly one read-only query statement."""
    try:
        statements = [s for s in sqlglot.parse(sql) if s is not None]
    except SqlglotError:
        return False
    if len(statements) != 1 or not isinstance(statements[0], exp.Query):
        return False
    return not any(isinstance(node, _FORBIDDEN_NODES) for node in statements[0].walk())
