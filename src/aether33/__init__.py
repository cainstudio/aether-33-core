"""AETHER-33: governed memory for AI agents.

Memory is evidence, never permission. AETHER-33 stores, retrieves, quarantines,
exports, and verifies agent memory without granting execution authority.
"""
from .engine import Aether33Engine, Aether33Config

__all__ = ["Aether33Engine", "Aether33Config"]
__version__ = "0.1.0"
