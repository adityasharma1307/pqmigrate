"""Re-export network rule loading from the bundled rules package."""

from pqmigrate.rules import load_network_rules

__all__ = ["load_network_rules"]
