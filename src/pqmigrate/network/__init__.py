"""Opt-in live TLS and SSH endpoint auditor.

The offline `scan` path must not import this package. Submodules that open
sockets are imported only by `pqmigrate audit-network`.
"""
