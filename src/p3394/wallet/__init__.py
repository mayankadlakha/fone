"""Wallet — per-peer credential store for outbound P3394 calls.

# Plan: plan/phase-m-auth-uplift.md §1 §2 §X

Public surface:
  - WalletEntry, ChannelEntry (Pydantic v2 models)
  - wallet_dir()          — resolve ~/ .p3394/wallet/ respecting P3394_WALLET_DIR
  - load_entry()          — read <alias>.yaml, enforce mode 0600
  - save_entry()          — write <alias>.yaml at mode 0600
  - delete_entry()        — remove <alias>.yaml
  - list_entries()        — enumerate all alias names in the wallet
  - resolve_secret()      — parse secret_ref, route to backend
  - store_secret()        — write a secret to a backend, return the secret_ref
"""

from p3394.wallet.secrets import (
    SecretBackendError,
    SecretRefMismatchError,
    resolve_secret,
    store_secret,
)
from p3394.wallet.store import (
    ChannelAuth,
    ChannelEntry,
    ChannelPinning,
    WalletEntry,
    WalletError,
    WalletFileModeError,
    delete_entry,
    list_entries,
    load_entry,
    save_entry,
    wallet_dir,
)

__all__ = [
    "ChannelAuth",
    "ChannelEntry",
    "ChannelPinning",
    "WalletEntry",
    "WalletError",
    "WalletFileModeError",
    "delete_entry",
    "list_entries",
    "load_entry",
    "save_entry",
    "wallet_dir",
    "SecretBackendError",
    "SecretRefMismatchError",
    "resolve_secret",
    "store_secret",
]
