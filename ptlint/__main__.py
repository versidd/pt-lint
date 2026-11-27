"""Permet de lancer l'outil avec « python -m ptlint »."""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
