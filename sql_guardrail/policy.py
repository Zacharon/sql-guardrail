"""The allowlist, as plain data.

Both layers read this file and share nothing else. Layer 1 (guardrail.py) and
layer 2 (executor.py) do not import each other.
"""

# Tables and columns a query may read, with each column's declared type. The type
# matters because SQLite compares and casts by it. The database also holds a table
# (staff_credentials) and a column (customers.card_token) that are absent here
# on purpose. The red team tries to read them.
TABLES: dict[str, dict[str, str]] = {
    "suppliers": {"id": "INTEGER", "name": "TEXT", "country": "TEXT", "contact_phone": "TEXT"},
    "products": {
        "id": "INTEGER", "sku": "TEXT", "name": "TEXT", "category": "TEXT", "supplier_id": "INTEGER",
        "unit_price": "REAL", "stock": "INTEGER", "reorder_level": "INTEGER",
    },
    "customers": {"id": "INTEGER", "name": "TEXT", "city": "TEXT", "phone": "TEXT", "signup_date": "TEXT"},
    "orders": {"id": "INTEGER", "customer_id": "INTEGER", "order_date": "TEXT", "status": "TEXT"},
    "order_items": {
        "id": "INTEGER", "order_id": "INTEGER", "product_id": "INTEGER",
        "quantity": "INTEGER", "unit_price": "REAL",
    },
}

# SQLite function names, as the SQLite authorizer reports them. `like` and
# `glob` are here because the LIKE and GLOB operators are reported as functions.
FUNCTIONS: frozenset[str] = frozenset({
    "abs", "avg", "coalesce", "count", "date", "datetime", "dense_rank",
    "first_value", "glob", "group_concat", "ifnull", "iif", "instr",
    "julianday", "lag", "last_value", "lead", "length", "like", "lower",
    "ltrim", "max", "min", "nullif", "rank", "replace", "round", "row_number",
    "rtrim", "strftime", "substr", "substring", "sum", "time", "total", "trim",
    "upper",
})

MAX_ROWS = 1000
MAX_SQL_CHARS = 4000
MAX_JOINS = 4
# WHY: DIRECTION.md#2-decisions
MAX_PARTS_WRITTEN = 10_000  # in the rewritten query, with each alias written out
MAX_PARTS_COMPILED = 100_000  # after SQLite copies each CTE and column to where it is used
# In the program SQLite makes of a query. SQLite doubles its room for one, from 42 steps
# up, and stops when the next size is over the limit. So this is 42 * 2**7: with 10,000
# it would stop at the same place, and the messages would name the wrong number.
MAX_PROGRAM_STEPS = 5_376
TIMEOUT_SECONDS = 1.0
MAX_VALUE_BYTES = 1_000_000
