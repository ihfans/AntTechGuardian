# Synthetic setup.py that adds an extension and declares no dependency.
from setuptools import Extension, setup

setup(ext_modules=[Extension("antguard_fixture", ["a.c"])], install_requires=[])
