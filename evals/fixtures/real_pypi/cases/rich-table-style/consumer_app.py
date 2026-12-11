from rich.console import Console
from rich.table import Table


def metric_display(value):
    table = Table(highlight=True, show_header=False, box=None, padding=0)
    table.add_row(value)
    console = Console(width=24, color_system="standard", force_terminal=True)
    segments = list(console.render(table))
    return {
        "text": "".join(segment.text for segment in segments).strip(),
        "colored": any(segment.style and segment.style.color for segment in segments),
    }
