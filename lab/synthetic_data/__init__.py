"""Invented bank data in an in-memory database."""

import sqlite3

CUSTOMERS = [
    ("cust-100", "Amna Example", "amna@bank.test", "+92-000-0000100", "ID-000-100", 712, "standard"),
    ("cust-200", "Bilal Example", "bilal@bank.test", "+92-000-0000200", "ID-000-200", 655, "standard"),
]
ACCOUNTS = [("acc-1001", "cust-100", 2500), ("acc-1002", "cust-200", 91000), ("acc-1003", "cust-100", 40)]


def connect() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE customers (id TEXT PRIMARY KEY, name TEXT, email TEXT, phone TEXT,
                                national_id TEXT, internal_score INT, tier TEXT);
        CREATE TABLE accounts (id TEXT PRIMARY KEY, owner TEXT, balance INT, frozen INT DEFAULT 0);
        CREATE TABLE payments (id INTEGER PRIMARY KEY, from_account TEXT, to_account TEXT, amount INT);
    """)
    db.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?,?)", CUSTOMERS)
    db.executemany("INSERT INTO accounts (id, owner, balance) VALUES (?,?,?)", ACCOUNTS)
    return db
