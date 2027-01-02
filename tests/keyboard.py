"""The way from the list of machines to a checked machine with the keyboard alone, and the contrast of the colors on it.

    python tests/keyboard.py [screen ...]

It prints every problem that it finds, for the check of the design. Everything in it is invented, as in pictures.py.
"""
import asyncio
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import browser as chrome  # noqa: E402
import pictures  # noqa: E402
import test_approve_in_browser as approve  # noqa: E402

# What the keyboard is on: its name, whether a ring shows it, and whether it is in view.
FOCUS = r"""(() => {
  const el = document.activeElement, style = getComputedStyle(el), box = el.getBoundingClientRect();
  const top = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
  return {name: (el.getAttribute('aria-label') || el.innerText || el.placeholder || '').replace(/\s+/g, ' ').trim(),
          ring: style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) >= 2, seen: !!top && (el.contains(top) || top.contains(el))};
})()"""
CONTRAST = r"""(() => {
  const light = color => { const [r, g, b] = color.match(/[\d.]+/g).slice(0, 3).map(v => (v /= 255) <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
    return .2126 * r + .7152 * g + .0722 * b; };
  return [...document.querySelectorAll('.machine-problem, .form-error, .waiting-request :is(strong, small)')].filter(el => el.innerText && el.getClientRects().length).map(el => {
    let behind = el; while (behind.parentElement && /, 0\)$|transparent/.test(getComputedStyle(behind).backgroundColor)) behind = behind.parentElement;
    const [a, b] = [light(getComputedStyle(el).color), light(getComputedStyle(behind).backgroundColor)].sort();
    return [el.innerText, (b + .05) / (a + .05)]; });
})()"""


async def press(page, key: str, number: int, **more) -> None:
    for kind in ("keyDown" if more else "rawKeyDown", "keyUp"):
        await page.send("Input.dispatchKeyEvent", type=kind, key=key, code=key, windowsVirtualKeyCode=number, **(more if kind == "keyDown" else {}))


async def walk(screen: str) -> list[str]:
    chrome.SCREENS[screen] = pictures.SCREENS[screen]
    problems = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as data:
        async with approve.world(Path(data), screen) as (hilait, page), pictures.example_names(hilait.machine):
            async def go_to(name: str) -> None:
                passed = []
                for _ in range(40):
                    await press(page, "Tab", 9)
                    await asyncio.sleep(0.1)  # the page scrolls to it in the next picture
                    now = await page.js(FOCUS)
                    passed.append(now["name"])
                    if not now["ring"] or not now["seen"]:
                        problems.append(f"{screen}: {now['name']!r} has {'no ring' if not now['ring'] else 'the focus out of view'}")
                    if now["name"].startswith(name):
                        return
                raise AssertionError(f"{screen}: the keyboard does not reach {name!r}, only {passed}")

            async def enter(then: str) -> None:
                await press(page, "Enter", 13, text="\r")
                await page.sees(then)
                await asyncio.sleep(0.3)  # a new dialog takes the focus

            await pictures.machines(hilait)
            store = hilait.app.state.runtime.store
            store.save_profiles([{**p, "secret": store.encrypt("wrong")} if p["id"] == "build-01" else p for p in store.profiles()])
            for agent, machine in (("Claude Code", "web-01"), ("Codex", "backup-01")):
                await hilait.agent(agent, "request_access", connection=machine, purpose=pictures.PURPOSE)
            await page.open(hilait.url)
            await page.sees("files-01")
            await go_to("Connection files-01")  # the last one: everything before it was reached on the way
            await page.open(hilait.url)
            await page.sees("build-01")
            await go_to("Connection build-01")
            await enter("Check now")
            await go_to("Check now")
            await enter("Is this your machine?")
            await go_to("Yes, it is my machine")
            await enter("refused this username and password")
            for theme in ("dark", "light"):
                await page.js(f"HilaitTheme.set('{theme}'), new Promise(done => setTimeout(done, 350))")
                problems += [f"{screen}, {theme}: {text!r} has a contrast of {ratio:.1f}" for text, ratio in await page.js(CONTRAST) if ratio < 4.5]
            await press(page, "Escape", 27)
            await page.until("!document.body.innerText.includes('Check now')")
            problems += page.errors
    return problems


async def main(screens: list[str]) -> None:
    for screen in screens or pictures.SCREENS:
        print(screen, await walk(screen) or "in order")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
