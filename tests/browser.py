"""A real browser for tests: Chrome over its DevTools protocol, with a passkey that needs no finger.

Uses `websockets`, which Hilait already needs for its own server.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import socket
import sys
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import uvicorn
import websockets

SCREENS = {"phone": (360, 640, True), "computer": (1440, 900, False)}


def chrome() -> str | None:
    return os.environ.get("CHROME") or next(filter(None, map(shutil.which, (
        "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"))), None)


class Page:
    """One tab. Everything is done the way a person does it: real clicks, at the place where something is."""

    def __init__(self, browser: "Browser", session: str) -> None:
        self.browser, self.session, self.errors = browser, session, []

    async def send(self, method: str, **params) -> dict:
        return await self.browser.send(method, params, self.session)

    async def js(self, code: str):
        answer = await self.send("Runtime.evaluate", expression=code, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in answer:
            raise AssertionError(answer["exceptionDetails"].get("exception", {}).get("description") or answer)
        return answer["result"].get("value")

    async def open(self, url: str) -> None:
        # Straight there, as a link does. After a detour over about:blank, Chrome sometimes brings back an older sessionStorage.
        target = json.dumps(url)
        if await self.js(f"window.left = true, location.href.split('#')[0] === {target}.split('#')[0]"):
            await self.js(f"location.href = {target}, location.reload()")  # only the part after # is new
        else:
            await self.send("Page.navigate", url=url)
        # Before its style has loaded, everything is somewhere else, and a press would miss.
        await self.until("!window.left && document.readyState === 'complete'")

    async def until(self, code: str, seconds: float = 15):
        """Wait until `code` is true in the page."""
        end, problem = asyncio.get_running_loop().time() + seconds, ""
        while asyncio.get_running_loop().time() < end:
            try:
                if value := await self.js(code):
                    return value
            except (AssertionError, RuntimeError) as exc:  # the page is just changing
                problem = str(exc)
            await asyncio.sleep(0.05)
        raise AssertionError(f"Waited {seconds} s for: {code}\n{problem}\nThe page shows:\n{await self.text()}\n{self.errors}")

    async def text(self) -> str:
        return await self.js("document.body?.innerText || ''")

    async def sees(self, *texts: str, seconds: float = 15) -> None:
        for text in texts:
            await self.until(f"document.body.innerText.replace(/\\s+/g, ' ').includes({json.dumps(text)})", seconds)

    async def click(self, label: str, within: str = "body") -> None:
        """Click the visible, enabled button or choice with exactly this text, where it can really be reached."""
        place = await self.place(label, within)
        for kind in ("mousePressed", "mouseReleased"):
            await self.send("Input.dispatchMouseEvent", type=kind, x=place[0], y=place[1], button="left", clickCount=1)

    async def press(self, label: str, within: str = "body", touch: bool = False):
        """Press like `click`, but let go only when the returned function is called, there or `away` from the button."""
        x, y = await self.place(label, within)
        if touch:
            await self.send("Input.dispatchTouchEvent", type="touchStart", touchPoints=[{"x": x, "y": y}])
        else:
            await self.send("Input.dispatchMouseEvent", type="mousePressed", x=x, y=y, button="left", clickCount=1)

        async def let_go(away: int = 0) -> None:
            if touch:
                if away:
                    await self.send("Input.dispatchTouchEvent", type="touchMove", touchPoints=[{"x": x, "y": y + away}])
                await self.send("Input.dispatchTouchEvent", type="touchEnd", touchPoints=[])
            else:
                await self.send("Input.dispatchMouseEvent", type="mouseReleased", x=x, y=y + away, button="left", clickCount=1)
        return let_go

    async def place(self, label: str, within: str) -> list:
        return await self.until(f"""(() => {{
          const wanted = {json.dumps(label)}, clean = el => (el.getAttribute('aria-label') || el.innerText).replace(/\\s+/g, ' ').trim();
          const el = [...document.querySelectorAll({json.dumps(within)} + ' :is(button,label,a,summary,[role=button])')]
            .find(el => (clean(el) === wanted || el.querySelector('strong')?.innerText.trim() === wanted) && !el.disabled && el.getClientRects().length);
          if (!el) return null;
          el.scrollIntoView({{block: 'nearest'}});
          const box = el.getBoundingClientRect(), x = box.left + Math.min(box.width / 2, 120), y = box.top + box.height / 2;
          const top = document.elementFromPoint(x, y);
          return top && (el.contains(top) || top.contains(el)) ? [x, y] : null;
        }})()""")

    async def type(self, selector: str, text: str) -> None:
        await self.until(f"(document.querySelector({json.dumps(selector)})?.focus(), document.activeElement?.matches({json.dumps(selector)}))")
        await self.send("Input.insertText", text=text)

    async def picture(self, path: Path) -> None:
        answer = await self.send("Page.captureScreenshot", format="png")
        path.write_bytes(base64.b64decode(answer["data"]))

    async def theme(self, name: str) -> None:
        await self.send("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": name}])

    async def size(self, width: int, height: int, touch: bool) -> None:
        await self.send("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=touch)
        await self.send("Emulation.setTouchEmulationEnabled", enabled=touch)


class Browser:
    def __init__(self, socket_) -> None:
        self.socket, self.number, self.waiting, self.pages = socket_, 0, {}, {}

    async def send(self, method: str, params: dict | None = None, session: str | None = None) -> dict:
        self.number += 1
        future = self.waiting[self.number] = asyncio.get_running_loop().create_future()
        await self.socket.send(json.dumps({"id": self.number, "method": method, "params": params or {},
                                           **({"sessionId": session} if session else {})}))
        return await asyncio.wait_for(future, 30)

    async def listen(self) -> None:
        async for raw in self.socket:
            message = json.loads(raw)
            if future := self.waiting.pop(message.get("id"), None):
                if not future.done():
                    if "error" in message:
                        future.set_exception(RuntimeError(message["error"]["message"]))
                    else:
                        future.set_result(message["result"])
            elif message.get("method") == "Runtime.exceptionThrown" and message.get("sessionId") in self.pages:
                details = message["params"]["exceptionDetails"]
                self.pages[message["sessionId"]].errors.append(details.get("exception", {}).get("description", details["text"]))

    async def page(self, screen: str = "computer") -> Page:
        target = (await self.send("Target.createTarget", {"url": "about:blank"}))["targetId"]
        session = (await self.send("Target.attachToTarget", {"targetId": target, "flatten": True}))["sessionId"]
        page = self.pages[session] = Page(self, session)
        for domain in ("Page", "Runtime"):
            await page.send(domain + ".enable")
        await page.size(*SCREENS[screen])
        await page.send("WebAuthn.enable")
        page.passkey = (await page.send("WebAuthn.addVirtualAuthenticator", options={
            "protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "hasPrf": True, "isUserVerified": True, "automaticPresenceSimulation": True}))["authenticatorId"]
        return page


@asynccontextmanager
async def open_browser():
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        process = await asyncio.create_subprocess_exec(
            chrome(), "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
            "--no-proxy-server", "--remote-debugging-port=0", f"--user-data-dir={profile}", "about:blank",
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        try:
            port_file = Path(profile, "DevToolsActivePort")
            for _ in range(600):
                if port_file.exists() and len(lines := port_file.read_text().split()) == 2:
                    break
                await asyncio.sleep(0.05)
            async with websockets.connect(f"ws://127.0.0.1:{lines[0]}{lines[1]}", max_size=None, proxy=None) as connection:
                browser = Browser(connection)
                listening = asyncio.create_task(browser.listen())
                try:
                    yield browser
                finally:
                    listening.cancel()
        finally:
            if process.returncode is None:
                process.terminate()
            await asyncio.wait_for(process.wait(), 15)


class Wire:
    """The way between the browser and Hilait. It can be cut without closing anything, as when a phone loses its network."""

    def __init__(self, target: int) -> None:
        self.target, self.whole, self.server = target, asyncio.Event(), None
        self.live, self.channels = True, set()
        self.whole.set()

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._carry, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def _carry(self, reader, writer) -> None:
        try:
            first = await reader.read(65536)
            if not self.whole.is_set():  # lost on the way: it does not arrive later either
                await self.whole.wait()
                writer.close()
                return
            if channel := first.startswith(b"GET /ws/"):
                if not self.live:
                    writer.close()
                    return
                self.channels.add(writer)
            there, back = await asyncio.open_connection("127.0.0.1", self.target)
            back.write(first)
        except OSError:
            writer.close()
            return

        async def pump(source, sink):
            try:
                while data := await source.read(65536):
                    if not self.whole.is_set():
                        return  # lost: nobody hears about it
                    sink.write(data)
                    await sink.drain()
                sink.close()
            except OSError:
                sink.close()
        await asyncio.gather(pump(reader, back), pump(there, writer))
        if channel:
            self.channels.discard(writer)

    def cut_live(self) -> None:
        """Only the live channel fails, as behind a proxy that lets requests pass but no WebSockets."""
        self.live = False
        for writer in list(self.channels):
            writer.close()

    def cut(self) -> None:
        self.whole.clear()

    def repair(self) -> None:
        self.live = True
        self.whole.set()


class Server:
    """Hilait on a real port, so that it can be stopped and started again with the same data."""

    def __init__(self, app, port: int | None = None) -> None:
        self.socket = socket.socket()  # kept from here on, so that nobody else gets the port
        if not sys.platform.startswith("win"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(("127.0.0.1", port or 0))
        self.port = self.socket.getsockname()[1]
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error",
                                                    timeout_graceful_shutdown=1))

    async def start(self) -> None:
        self.task = asyncio.create_task(self.server.serve(sockets=[self.socket]))
        async with httpx.AsyncClient(trust_env=False) as client:
            for _ in range(200):
                try:
                    await client.get(f"http://127.0.0.1:{self.port}/health")
                    return
                except httpx.HTTPError:
                    await asyncio.sleep(0.05)
        raise AssertionError("Hilait did not start.")

    async def stop(self) -> None:
        self.server.should_exit = True
        await asyncio.wait_for(self.task, 20)
