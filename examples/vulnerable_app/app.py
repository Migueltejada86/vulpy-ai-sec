"""Intentionally vulnerable Python sample for demonstrating Vulpy v2.0 detection & patching."""

import hashlib
import os
import sqlite3
import subprocess
import yaml

# Intentional test fixture secret (non-real value)
API_SECRET_KEY = "demo_super_secret_token_987654321"


def run_ping(host: str) -> None:
    subprocess.run(f"ping -c 1 {host}", shell=True)


def get_user(conn: sqlite3.Connection, username: str):
    cursor = conn.cursor()
    return cursor.execute(f"SELECT id, email FROM users WHERE username = '{username}'").fetchall()


def parse_config(raw_yaml: str):
    return yaml.load(raw_yaml)


def legacy_hash(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def cleanup(path: str) -> None:
    os.system(f"rm -rf {path}")
