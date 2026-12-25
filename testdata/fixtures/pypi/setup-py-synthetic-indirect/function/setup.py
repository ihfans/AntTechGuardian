# SPDX-License-Identifier: AGPL-3.0-or-later
import setuptools


def main():
    setuptools.setup(name="antguard-fixture-b", install_requires=["antguard-fixture-x"])


if __name__ == "__main__":
    main()
