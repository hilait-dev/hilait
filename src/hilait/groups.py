"""Groups that sort the owner's saved connections. They say nothing about which agents may use a machine."""
from __future__ import annotations

import uuid

from .storage import Store

FILE = "connection-groups.json"
MAX_GROUPS, MAX_NAME = 50, 60


class Groups:
    """A connection is in one group at most (`group_id`). A group that no longer exists counts as none."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def all(self) -> list[dict]:
        return self.store.read(FILE, [])

    def known(self, group_id) -> str | None:
        """This group's id, or None for no group."""
        if not group_id:
            return None
        if not any(group["id"] == group_id for group in self.all()):
            raise KeyError("That group no longer exists.")
        return group_id

    def check_name(self, name, group_id: str | None = None) -> str:
        name = " ".join(str(name or "").split())
        if not name or len(name) > MAX_NAME:
            raise ValueError(f"Give the group a name of at most {MAX_NAME} characters.")
        if any(group["name"].casefold() == name.casefold() and group["id"] != group_id for group in self.all()):
            raise ValueError("There is already a group with that name.")
        if not group_id and len(self.all()) >= MAX_GROUPS:
            raise ValueError(f"Hilait keeps at most {MAX_GROUPS} groups.")
        return name

    def save(self, name, group_id: str | None = None) -> dict:
        """Add a group, or rename the one with this id."""
        name, groups = self.check_name(name, self.known(group_id)), self.all()
        if group_id:
            group = next(item for item in groups if item["id"] == group_id)
            group["name"] = name
        else:
            group = {"id": str(uuid.uuid4()), "name": name}
            groups.append(group)
        self.store.write(FILE, groups)
        return group

    def reorder(self, ids) -> None:
        groups = {group["id"]: group for group in self.all()}
        if not isinstance(ids, list) or len(ids) != len(groups) or set(ids) != set(groups):
            raise ValueError("Order must include each group exactly once.")
        self.store.write(FILE, [groups[group_id] for group_id in ids])

    def delete(self, group_id: str) -> str:
        """Remove the group only: its connections stay, without a group."""
        self.known(group_id)
        name = next(group["name"] for group in self.all() if group["id"] == group_id)
        self.place({profile["id"]: None for profile in self.store.profiles() if profile.get("group_id") == group_id})
        self.store.write(FILE, [group for group in self.all() if group["id"] != group_id])
        return name

    def place(self, places: dict) -> list[dict]:
        """Put connections in groups: {connection id: group id or None}. Returns the ones that moved."""
        if not isinstance(places, dict):
            raise ValueError("Say which group each connection belongs to.")
        profiles = self.store.profiles()
        if not set(places) <= {profile["id"] for profile in profiles}:
            raise KeyError("Connection not found.")
        places = {profile_id: self.known(group_id) for profile_id, group_id in places.items()}
        moved = [profile for profile in profiles
                 if profile["id"] in places and profile.get("group_id") != places[profile["id"]]]
        for profile in moved:
            profile["group_id"] = places[profile["id"]]
        if moved:
            self.store.save_profiles(profiles)
        return moved
