"""Machines for the tests."""


def allow_all(store):
    """Every agent that is connected now may ask for every account."""
    agents, profiles = sorted(agent["id"] for agent in store.agents() if agent["active"]), store.profiles()
    for profile in profiles:
        for row in profile["accounts"]:
            row["allowed_agent_ids"] = agents
    store.save_profiles(profiles)


def change_account(store, machine=None, **fields):
    """Save other values for the first account of a machine, or of the first machine."""
    profiles = store.profiles()
    row = next(p for p in profiles if machine in (None, p["id"]))["accounts"][0]
    row.update(fields)
    store.save_profiles(profiles)


def with_accounts(profile, *names, **more):
    """This machine with one account for each name, all with the login of its first one."""
    return {**profile, "default_account": names[0], "accounts": [{**profile["accounts"][0], "id": name, "username": name, **more} for name in names]}


async def add_machine(client, headers=None, **fields):
    """Add a machine like the page: look at its fingerprint, say yes, and save it."""
    asked = await client.post("/api/profiles", headers=headers, json=fields)
    assert asked.status_code == 409, asked.text
    saved = await client.post("/api/profiles", headers=headers, json={**fields, "fingerprint": asked.json()["fingerprint"]})
    assert saved.status_code == 200, saved.text
    return saved.json()["profile"]
