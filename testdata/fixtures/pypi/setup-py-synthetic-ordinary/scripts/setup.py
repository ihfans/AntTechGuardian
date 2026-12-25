# SPDX-License-Identifier: AGPL-3.0-or-later
import subprocess
import sys


def main():
    return subprocess.call(["make", "env"])


if __name__ == "__main__":
    sys.exit(main())
