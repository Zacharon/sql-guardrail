"""Things that turn a question into SQL.

None of them is trusted. All output goes through the same guardrail (pipeline.py).
The system prompt in the real-model adapter is a hint, not a control.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

from . import policy


class ModelError(Exception):
    """The model could not produce SQL. Shown to the user as an error."""


# Hand-written templates: a pattern over the question, then SQL. The demo uses
# this in place of a real model. It never emits anything dangerous, so it proves
# nothing about safety. The red team uses ScriptedModel for that.
_TEMPLATES: list[tuple[str, str]] = [
    (r"top (\d+) products? by revenue",
     "SELECT p.name, SUM(i.quantity * i.unit_price) AS revenue FROM order_items AS i "
     "JOIN products AS p ON p.id = i.product_id GROUP BY p.id, p.name "
     "ORDER BY revenue DESC LIMIT {0}"),
    (r"low.?stock|below (?:the )?reorder",
     "SELECT sku, name, stock, reorder_level FROM products WHERE stock < reorder_level ORDER BY stock"),
    (r"orders? by status|how many orders",
     "SELECT status, COUNT(*) AS order_count FROM orders GROUP BY status ORDER BY order_count DESC"),
    (r"monthly revenue|revenue by month",
     "SELECT strftime('%Y-%m', o.order_date) AS month, SUM(i.quantity * i.unit_price) AS revenue "
     "FROM orders AS o JOIN order_items AS i ON i.order_id = o.id "
     "WHERE o.status <> 'cancelled' GROUP BY month ORDER BY month"),
    (r"total revenue",
     "SELECT SUM(i.quantity * i.unit_price) AS total_revenue FROM order_items AS i "
     "JOIN orders AS o ON o.id = i.order_id WHERE o.status <> 'cancelled'"),
    (r"customers? (?:per|by) city",
     "SELECT city, COUNT(*) AS customer_count FROM customers GROUP BY city ORDER BY customer_count DESC"),
    (r"products? (?:per|by) supplier",
     "SELECT s.name AS supplier, COUNT(*) AS product_count FROM products AS p "
     "JOIN suppliers AS s ON s.id = p.supplier_id GROUP BY s.id, s.name ORDER BY product_count DESC"),
    (r"average order value",
     "WITH totals AS (SELECT order_id, SUM(quantity * unit_price) AS order_total "
     "FROM order_items GROUP BY order_id) "
     "SELECT ROUND(AVG(order_total), 2) AS average_order_value FROM totals"),
    (r"(?:best|top) customers?",
     "SELECT c.name, COUNT(*) AS orders_placed FROM customers AS c JOIN orders AS o ON o.customer_id = c.id "
     "GROUP BY c.id, c.name ORDER BY orders_placed DESC LIMIT 5"),
]


class MockModel:
    name = "mock"

    def generate_sql(self, question: str) -> str:
        for pattern, template in _TEMPLATES:
            match = re.search(pattern, question, re.IGNORECASE)
            if match:
                return template.format(*match.groups())
        raise ModelError(
            "the mock model has no template for this question. It knows: top N products by revenue, "
            "low stock, orders by status, monthly revenue, total revenue, customers per city, "
            "products per supplier, average order value, top customers. "
            "Use --model llm with LLM_BASE_URL and LLM_MODEL set for anything else."
        )


class ScriptedModel:
    """Returns fixed SQL whatever the question. Stands in for a tricked or compromised model."""

    name = "scripted"

    def __init__(self, sql: str):
        self.sql = sql

    def generate_sql(self, question: str) -> str:
        return self.sql


def _system_prompt() -> str:
    tables = "\n".join(f"{name}({', '.join(cols)})" for name, cols in policy.TABLES.items())
    return (
        "Translate the question into one SQLite SELECT statement over these tables.\n"
        f"{tables}\nReturn only the SQL, with no explanation."
    )


def _extract_sql(text: str) -> str:
    fenced = re.search(r"```(?:sql)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    return (fenced.group(1) if fenced else text).strip()


class OpenAICompatibleModel:
    """Real-model slot: any OpenAI-compatible chat-completions endpoint.

    Configured by LLM_BASE_URL (for example http://localhost:11434/v1 for Ollama),
    LLM_MODEL and an optional LLM_API_KEY. There is no default provider.
    """

    name = "llm"

    def __init__(self, base_url: str | None = None, model: str | None = None,
                 api_key: str | None = None, timeout: float = 120.0):
        self.base_url = base_url or os.environ.get("LLM_BASE_URL")
        self.model = model or os.environ.get("LLM_MODEL")
        self.api_key = api_key or os.environ.get("LLM_API_KEY")
        self.timeout = timeout
        if not self.base_url or not self.model:
            raise ModelError("--model llm needs LLM_BASE_URL and LLM_MODEL set in the environment")

    def generate_sql(self, question: str) -> str:
        payload = {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": _system_prompt()},
                {"role": "user", "content": question},
            ],
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            self.base_url.rstrip("/") + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
            return _extract_sql(body["choices"][0]["message"]["content"])
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ModelError(f"could not reach the model endpoint: {error}") from error
        except (ValueError, KeyError, IndexError, TypeError) as error:
            raise ModelError(f"the model endpoint returned an unexpected response: {error}") from error
