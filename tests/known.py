"""Known differences from the reference Nix in the differential tests.

tests/known-differences.txt lists them, one per line as `SUITE: CHECK  #ISSUE`,
where CHECK is a check's name, or its start followed by `...`, and ISSUE the
issue that fixes it. A known failing check is reported but does not fail the
suite; a check named in full that passes is reported so that its line can be
removed.
"""

import os
import re

_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known-differences.txt")


def _load():
    out = []
    with open(_FILE) as f:
        for line in f:
            m = re.match(r"^([\w-]+): (.*?)\s+(#\d+)\s*$", line)
            if m:
                out.append(m.groups())
    return out


_KNOWN = _load()


def known(suite, name):
    """The issue of a known difference that `name` falls under, or None."""
    for s, check, issue in _KNOWN:
        if s == suite and (name == check or check.endswith("...") and name.startswith(check[:-3])):
            return issue
    return None


def report(suite, name, ok):
    """Whether a failure of check `name` counts; prints known ones."""
    issue = known(suite, name)
    if issue and ok and (suite, name, issue) in _KNOWN:
        print(f"now passing, remove from known-differences.txt: {suite}: {name}")
    elif issue:
        print(f"known difference ({issue}): {name}")
    return not ok and issue is None


def guard(suite, name, fn):
    """fn(), or None when it exits with a failed command that is a known
    difference under `name`."""
    try:
        return fn()
    except SystemExit as e:
        issue = known(suite, name)
        if issue is None:
            raise
        print(f"known difference ({issue}): {name}: {str(e).splitlines()[0]}")
        return None
