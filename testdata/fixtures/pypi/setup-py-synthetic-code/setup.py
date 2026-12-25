# Synthetic setup.py that computes its dependencies. The scan never runs it.
from setuptools import setup

raise SystemExit("a scan must never run this file")

setup(
    name="antguard-fixture-app",
    install_requires=[line.strip() for line in open("deps.list")],
)
