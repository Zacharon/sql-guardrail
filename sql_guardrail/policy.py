"""The allowlist, as plain data.

Both layers read this file and share nothing else. Layer 1 (guardrail.py) and
layer 2 (executor.py) do not import each other.
"""

# Tables and columns a query may read. The database also holds a table
# (staff_credentials) and a column (customers.card_token) that are absent here
# on purpose. The red team tries to read them.
TABLES: dict[str, tuple[str, ...]] = {
    "suppliers": ("id", "name", "country", "contact_phone"),
    "products": (
        "id", "sku", "name", "category", "supplier_id",
        "unit_price", "stock", "reorder_level",
    ),
    "customers": ("id", "name", "city", "phone", "signup_date"),
    "orders": ("id", "customer_id", "order_date", "status"),
    "order_items": ("id", "order_id", "product_id", "quantity", "unit_price"),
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
TIMEOUT_SECONDS = 1.0
MAX_VALUE_BYTES = 1_000_000
