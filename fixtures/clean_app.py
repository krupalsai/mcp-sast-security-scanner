"""Clean test fixture — scanner must report ZERO findings here."""
import os

import requests

api_key = os.environ.get("API_KEY", "")


def get_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def fetch_status():
    return requests.get("https://api.example.com/status")


def render_greeting(name):
    from django.utils.html import escape
    return escape(name)
