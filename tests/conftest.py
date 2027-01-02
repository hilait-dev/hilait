import pytest

from soft_authenticator import SoftAuthenticator, set_up


def pytest_configure(config):
    config.addinivalue_line("markers", "review_process: run reviews in their own process, as Hilait does")
    config.addinivalue_line("markers", "real_probe: use the real SSH reachability check for access requests")
    config.addinivalue_line("markers", "real_identity: use the saved fingerprints to decide whether a machine was checked")


@pytest.fixture(autouse=True)
def reachable_machines(request, monkeypatch):
    """Most tests save machines with no SSH server behind them; treat them as reachable."""
    if request.node.get_closest_marker("real_probe") is None:
        async def reachable(name, host, port, timeout=None):
            return None
        monkeypatch.setattr("hilait.agents.probe_ssh", reachable)


@pytest.fixture(autouse=True)
def checked_machines(request, monkeypatch):
    """Most tests never confirm a fingerprint; treat their machines as checked by the owner."""
    if request.node.get_closest_marker("real_identity") is None:
        monkeypatch.setattr("hilait.sessions.SessionManager.readiness", lambda self, profile, key=None, hosts=None: "ready",
                            raising=False)


@pytest.fixture(autouse=True)
def reviews_run_here(request, monkeypatch):
    """Tests replace the model inside this process. Those marked `review_process` start the real one."""
    if request.node.get_closest_marker("review_process") is None:
        from hilait import review

        async def score(job, records, update):
            return await review.score(job, records, update)
        monkeypatch.setattr("hilait.review_worker.score", score)


@pytest.fixture
def unlock():
    """Set up a runtime with a first passkey and return a signed-in session token.

    Approvals do not ask for a passkey unless a test turns that on; `runtime.authenticator` is the passkey.
    """
    def activate(runtime):
        runtime.authenticator = SoftAuthenticator()
        set_up(runtime.passkeys, runtime.authenticator)
        runtime.load_unlocked()
        runtime.passkeys.set_policy("off")
        return runtime.auth.create()
    return activate
