"""Local web walkthrough: runs the real flow and streams each audit-log entry to a page.

Glue zone, like `shield/cli.py`: it may import the trusted core and the agents layer, but
nothing in the trusted core imports it. It never holds an LLM key in a response, a log or a
page; it binds to loopback only.
"""
