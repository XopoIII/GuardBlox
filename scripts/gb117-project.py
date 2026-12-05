#!/usr/bin/env python3
"""Write a Rojo project, a sourcemap, and a GB117 config for an A-Chassis checkout.

The A-Chassis plugin layout is a folder per plugin with a `Server.luau` script.
In the built car the folder becomes the RemoteEvent, so the script's parent is the
remote and `script.Parent.OnServerEvent` names it indirectly. This helper maps each
`Scripts/Plugins/<Name>/Server.luau` to a `RemoteEvent` named `<Name>`.

The sourcemap is written directly, so the report does not need Rojo installed.

Usage: gb117-project.py <root> <remotes> <sanitizers>

`remotes` and `sanitizers` are comma-separated; `-` means "leave the default".
"""

import json
import sys
from pathlib import Path


def main() -> None:
    root = Path(sys.argv[1])
    remotes = [value for value in sys.argv[2].split(",") if value and value != "-"]
    sanitizers = [value for value in sys.argv[3].split(",") if value and value != "-"]

    plugins = root / "Scripts" / "Plugins"
    mapped = []
    if plugins.is_dir():
        for directory in sorted(plugins.iterdir()):
            server = directory / "Server.luau"
            if server.is_file():
                mapped.append((directory.name, server.relative_to(root)))

    rojo = {
        name: {
            "$className": "RemoteEvent",
            "Server": {"$path": str(relative)},
        }
        for name, relative in mapped
    }
    project = {
        "name": "A-Chassis",
        "tree": {
            "$className": "DataModel",
            "ServerScriptService": {
                "A-Chassis": {"$className": "Folder", **rojo},
            },
        },
    }
    (root / "default.project.json").write_text(json.dumps(project, indent=2) + "\n")

    sourcemap = {
        "name": "A-Chassis",
        "className": "DataModel",
        "children": [
            {
                "name": "ServerScriptService",
                "className": "ServerScriptService",
                "children": [
                    {
                        "name": "A-Chassis",
                        "className": "Folder",
                        "children": [
                            {
                                "name": name,
                                "className": "RemoteEvent",
                                "children": [
                                    {
                                        "name": "Server",
                                        "className": "Script",
                                        "filePaths": [str(relative)],
                                    }
                                ],
                            }
                            for name, relative in mapped
                        ],
                    }
                ],
            }
        ],
    }
    (root / "sourcemap.json").write_text(json.dumps(sourcemap, indent=2) + "\n")

    config = root / "plut.toml"
    lines = ["[rule.GB117]"]
    if remotes:
        lines.append("remotes = [" + ", ".join(json.dumps(value) for value in remotes) + "]")
    if sanitizers:
        lines.append(
            "sanitizers = [" + ", ".join(json.dumps(value) for value in sanitizers) + "]"
        )
    if len(lines) == 1:
        config.unlink(missing_ok=True)
    else:
        config.write_text("\n".join(lines) + "\n")


main()
