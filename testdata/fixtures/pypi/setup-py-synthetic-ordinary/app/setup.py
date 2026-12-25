# SPDX-License-Identifier: AGPL-3.0-or-later
import logging

from app.registry import register

log = logging.getLogger(__name__)
register("setup")


def setup(app):
    app.add_config_value("x", None, "env")
