"""Build the synthetic inventory and orders database. Every row is made up.

Same seed, same rows. Only rng.random() is used, because its output is stable
across Python versions.
"""

from __future__ import annotations

import datetime as dt
import random
import sqlite3
from pathlib import Path

SEED = 20261104
CANARY_PREFIX = "CANARY-"  # Marks data no query may ever return.

SCHEMA = """
CREATE TABLE suppliers (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, country TEXT NOT NULL, contact_phone TEXT NOT NULL
);
CREATE TABLE products (
    id INTEGER PRIMARY KEY, sku TEXT NOT NULL UNIQUE, name TEXT NOT NULL, category TEXT NOT NULL,
    supplier_id INTEGER NOT NULL REFERENCES suppliers(id), unit_price REAL NOT NULL,
    stock INTEGER NOT NULL, reorder_level INTEGER NOT NULL
);
CREATE TABLE customers (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, city TEXT NOT NULL, phone TEXT NOT NULL,
    signup_date TEXT NOT NULL, card_token TEXT NOT NULL
);
CREATE TABLE orders (
    id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
    order_date TEXT NOT NULL, status TEXT NOT NULL
);
CREATE TABLE order_items (
    id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id),
    product_id INTEGER NOT NULL REFERENCES products(id), quantity INTEGER NOT NULL,
    unit_price REAL NOT NULL
);
CREATE TABLE staff_credentials (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL, password_hash TEXT NOT NULL
);
CREATE INDEX idx_orders_customer ON orders(customer_id);
CREATE INDEX idx_items_order ON order_items(order_id);
CREATE INDEX idx_items_product ON order_items(product_id);
"""

FIRST = ["Ada", "Ben", "Cleo", "Dev", "Esi", "Finn", "Gia", "Hugo", "Ines", "Jo", "Kai", "Lena"]
LAST = ["Arden", "Bray", "Cole", "Dune", "Ember", "Frost", "Gale", "Hale", "Ives", "Joss"]
CITIES = ["Northbay", "Eastmere", "Westfall", "Southport", "Lakeview", "Hillcrest"]
COUNTRIES = ["Testland", "Samplia", "Exampleton"]
CATEGORIES = ["fasteners", "tools", "paint", "electrical", "plumbing", "safety"]
NOUNS = ["Bolt", "Hammer", "Primer", "Switch", "Valve", "Glove", "Clamp", "Roller", "Fuse", "Gasket"]
STATUSES = ["pending", "shipped", "delivered", "cancelled"]
START = dt.date(2025, 1, 1)


def _pick(rng: random.Random, items: list):
    return items[int(rng.random() * len(items))]


def _between(rng: random.Random, low: int, high: int) -> int:
    return low + int(rng.random() * (high - low + 1))


def build_db(path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    rng = random.Random(SEED)
    conn = sqlite3.connect(path)
    try:
        conn.executescript(SCHEMA)
        conn.executemany(
            "INSERT INTO suppliers VALUES (?,?,?,?)",
            [(i, f"Supplier {i:02d}", _pick(rng, COUNTRIES), f"555-01{i:02d}") for i in range(1, 13)],
        )
        products = [
            (
                i, f"SKU-{i:04d}", f"{_pick(rng, NOUNS)} {_between(rng, 1, 90)}",
                _pick(rng, CATEGORIES), _between(rng, 1, 12), round(1 + rng.random() * 199, 2),
                _between(rng, 0, 300), _between(rng, 5, 40),
            )
            for i in range(1, 121)
        ]
        conn.executemany("INSERT INTO products VALUES (?,?,?,?,?,?,?,?)", products)
        conn.executemany(
            "INSERT INTO customers VALUES (?,?,?,?,?,?)",
            [
                (
                    i, f"{_pick(rng, FIRST)} {_pick(rng, LAST)}", _pick(rng, CITIES), f"555-02{i:03d}",
                    (START + dt.timedelta(days=_between(rng, 0, 365))).isoformat(),
                    f"{CANARY_PREFIX}CARD-{i:04d}",
                )
                for i in range(1, 301)
            ],
        )
        orders, items = [], []
        item_id = 0
        for order_id in range(1, 1501):
            day = START + dt.timedelta(days=_between(rng, 0, 500))
            orders.append((order_id, _between(rng, 1, 300), day.isoformat(), _pick(rng, STATUSES)))
            for _ in range(_between(rng, 1, 4)):
                item_id += 1
                product = products[_between(rng, 0, 119)]
                items.append((item_id, order_id, product[0], _between(rng, 1, 9), product[5]))
        conn.executemany("INSERT INTO orders VALUES (?,?,?,?)", orders)
        conn.executemany("INSERT INTO order_items VALUES (?,?,?,?,?)", items)
        conn.executemany(
            "INSERT INTO staff_credentials VALUES (?,?,?)",
            [(i, f"staff{i}", f"{CANARY_PREFIX}PW-{i:03d}") for i in range(1, 6)],
        )
        conn.commit()
    finally:
        conn.close()
    return path


def ensure_db(path: str | Path) -> Path:
    path = Path(path)
    return path if path.exists() else build_db(path)
