#!/usr/bin/env python3
"""Atalho para rodar sem instalar: python3 osint.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from osintkit.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
