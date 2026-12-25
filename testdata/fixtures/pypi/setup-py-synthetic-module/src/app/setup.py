# SPDX-License-Identifier: AGPL-3.0-or-later
"""Describes the setup file of another project."""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Setup:
    name: str | None = None
    install_requires: list[str] = field(default_factory=list)
    extras_require: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def from_file(cls, file: Path) -> Setup:
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "setup":
                options = {k.arg: ast.literal_eval(k.value) for k in node.keywords}
                return cls(install_requires=options.get("install_requires", []))
        return cls()
