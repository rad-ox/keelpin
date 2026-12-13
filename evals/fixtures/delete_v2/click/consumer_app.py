import os

import click


def command_name():
    def export_command():
        pass

    explicit = os.environ.get("WA_A", "1") == "1"
    remap = os.environ.get("WA_B", "1") == "1"
    command = click.command(name="export-command" if explicit else None)(export_command)
    if remap and command.name == "export":
        return "export-command"
    return command.name
