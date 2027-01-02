"""A machine can be found and checked with the keyboard alone, and what the page says about it can be read."""
import keyboard
from test_approve_in_browser import pytestmark as needs_chrome

pytestmark = needs_chrome


async def test_a_machine_can_be_checked_with_the_keyboard_alone(monkeypatch):
    monkeypatch.setitem(keyboard.chrome.SCREENS, "computer", keyboard.pictures.SCREENS["computer"])
    assert await keyboard.walk("computer") == []
