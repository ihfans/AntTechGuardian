# SPDX-License-Identifier: AGPL-3.0-or-later
from build_helpers import run


def main():
    run(name="antguard-fixture-d", install_requires=["antguard-fixture-x"])


if __name__ == "__main__":
    main()
