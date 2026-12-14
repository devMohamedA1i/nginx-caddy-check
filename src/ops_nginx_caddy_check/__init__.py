"""Reverse-proxy config linting."""

from .core import Finding, lint_file, lint_text

__version__ = "0.1.0"
__all__ = ["Finding", "lint_file", "lint_text"]
