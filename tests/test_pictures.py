"""The pictures for the check of the design can still be taken, from the first state to the last."""
import pictures
from test_approve_in_browser import pytestmark as needs_chrome

pytestmark = needs_chrome


async def test_every_state_can_be_shown(tmp_path, monkeypatch):
    monkeypatch.setattr("test_approve_in_browser.PURPOSE", pictures.PURPOSE)  # take_all changes it; put it back afterwards
    monkeypatch.setitem(pictures.chrome.SCREENS, "phone", pictures.SCREENS["phone"])
    taken = await pictures.take_all(tmp_path, "phone", {"machines", "restarted"})
    assert [path.name for path in taken] == [f"{name}-390-{theme}.png" for name in ("machines", "restarted") for theme in ("dark", "light")]
    for path in taken:
        head = path.read_bytes()[:24]
        assert head[1:4] == b"PNG" and (int.from_bytes(head[16:20]), int.from_bytes(head[20:24])) == (390, 844)
