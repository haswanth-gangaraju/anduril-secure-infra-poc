"""Shared test fixtures for anduril-secure-infra-poc."""
import sys
import os

# Ensure src/ is importable from tests/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
