"""Deliberately vulnerable test fixture — scanner must catch every line."""
import requests

api_key = "sk-live-1234567890abcdef"
DB_PASSWORD = "supersecretpassword1"


def get_user(cursor, user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchone()


def fetch_url(user_supplied_url):
    return requests.get(user_supplied_url)


def render_greeting(name):
    from django.utils.safestring import mark_safe
    return mark_safe(name)
