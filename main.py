"""CLI entry shim so `python main.py scan <path>` works directly."""

from vulpy.cli import cli

if __name__ == "__main__":
    cli()