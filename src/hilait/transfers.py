"""Read-only discovery of the previous transfer folder for the owner."""
import os
from pathlib import Path


def previous_directory(store):
    saved = store.read("transfer-settings.json", {}).get("directory")
    root = Path(saved or os.environ.get("HILAIT_TRANSFER_DIR") or store.root.with_name(store.root.name + "-transfers"))
    if not root.is_absolute() or store.read_secure("previous-transfers.enc", {}).get("seen") == str(root):
        return None
    if root.is_symlink():
        return str(root)
    unknown = []
    for _, dirs, files in os.walk(root, onerror=unknown.append, followlinks=False):
        if files:
            return str(root)
    if any(not isinstance(error, FileNotFoundError) for error in unknown):
        return str(root)
    return None
