"""Authorization gate.

This toolkit is a template meant to be shared and run by different people on
different networks. Scanning, fingerprinting and (later) probing devices is only
lawful on a network you own or have explicit written permission to assess.

So the tool refuses to do anything active until the operator records, once per
machine, that they are authorized for the target they name. The acknowledgement
is stored locally with a timestamp, the operator's label and the scope they
declared, so a shared copy carries no one else's authorization and there is a
plain-text record of who accepted responsibility for which network.
"""

import getpass
import json
import os
import socket
import time

STORE = os.path.join(os.path.expanduser("~"), ".wifirecon", "authorization.json")

NOTICE = """\
================================ AUTHORIZATION ================================
This tool performs active network reconnaissance and device auditing.

Run it ONLY against a network and devices that you own, or for which you hold
explicit permission from the owner. Scanning or probing someone else's network
or cameras without authorization is illegal in most countries and is not a use
this tool supports.

By continuing you confirm that the scope you enter below is yours to assess.
=============================================================================="""


def _load():
    try:
        with open(STORE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _save(record):
    os.makedirs(os.path.dirname(STORE), exist_ok=True)
    with open(STORE, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2)


def ensure_authorized(scope, *, assume_yes=False):
    """Return an authorization record for `scope` (e.g. a subnet), prompting the
    operator once and remembering their acknowledgement per scope on this machine.

    `assume_yes` records authorization without prompting; it exists for the
    operator's own unattended runs (a cron on their own network) and still writes
    the same accountable record. It never widens scope on its own."""
    store = _load()
    prior = store.get(scope)
    if prior:
        return prior

    print(NOTICE)
    print(f"\nDeclared scope: {scope}")
    if assume_yes:
        confirmed = True
    else:
        answer = input("Do you own this network or have explicit permission to "
                       "assess it? [y/N] ").strip().lower()
        confirmed = answer in ("y", "yes")
    if not confirmed:
        raise PermissionError("Authorization declined; nothing was scanned.")

    record = {
        "scope": scope,
        "operator": getpass.getuser(),
        "host": socket.gethostname(),
        "accepted_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    store[scope] = record
    _save(store)
    return record
