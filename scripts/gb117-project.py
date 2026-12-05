#!/usr/bin/env python3
"""Write a Rojo project, a sourcemap, and a GB117 config for a vehicle checkout.

The A-Chassis plugin layout is a folder per plugin with a `Server.luau` script. A
framework that puts a plugin script under a folder named after its remote (for example
`Plugins/ChassisSound/CarSoundEvent/Handler.server.luau`) is mapped the same way. When
neither layout exists, a single server script that connects a remote is mapped under
each configured remote, so the remote name becomes its parent instance.

The sourcemap is written directly, so the report does not need Rojo installed.

Usage: gb117-project.py <root> <remotes> <sanitizers>

`remotes` and `sanitizers` are comma-separated; `-` means "leave the default".
"""

import json
import sys
from pathlib import Path


def plugin_layout(root: Path, remotes: list[str]) -> list[tuple[str, Path]]:
    """Map the plugin scripts of one of the supported vehicle layouts to remotes."""
    plugins = root / "Scripts" / "Plugins"
    if plugins.is_dir():
        mapped = []
        for directory in sorted(plugins.iterdir()):
            server = directory / "Server.luau"
            if server.is_file():
                mapped.append((directory.name, server.relative_to(root)))
        return mapped

    names = {"server.luau", "server.lua", "handler.server.luau", "handler.server.lua"}
    wanted = {remote.lower() for remote in remotes}
    mapped = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name.lower() in names and path.parent.name.lower() in wanted:
            mapped.append((path.parent.name, path.relative_to(root)))
    if mapped:
        return mapped

    handlers = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in {".lua", ".luau"}:
            continue
        if ".client." in path.name:
            continue
        text = path.read_text(errors="ignore")
        if "OnServerEvent" in text or "OnServerInvoke" in text:
            handlers.append(path)
    if len(handlers) == 1:
        mapped = [(remote, handlers[0].relative_to(root)) for remote in remotes]
    return mapped


def main() -> None:
    root = Path(sys.argv[1])
    remotes = [value for value in sys.argv[2].split(",") if value and value != "-"]
    sanitizers = [value for value in sys.argv[3].split(",") if value and value != "-"]

    mapped = plugin_layout(root, remotes)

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
