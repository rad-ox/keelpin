import click


def command_names():
    @click.group()
    def report():
        pass

    @report.command()
    def export_command():
        click.echo("exported")

    return report.list_commands(click.Context(report))
