import re
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_design_language_has_the_colors_of_the_app():
    theme = (ROOT / "src/hilait/static/theme.css").read_text(encoding="utf-8")
    dark, light = theme.split(':root[data-theme="light"]', 1)
    colors = [dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6});", part)) for part in (dark, light)]
    rows = re.findall(r"\| `--([\w-]+)` \| `(#\w+)` \| `(#\w+)` \|", (ROOT / "docs/DESIGN.md").read_text(encoding="utf-8"))
    assert {name: (a, b) for name, a, b in rows} == {name: (colors[0][name], colors[1][name]) for name in colors[0]}
