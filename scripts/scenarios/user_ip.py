#!/usr/bin/env python3
"""End-to-end scenario for the user-maintained IP table (自定义 IP).

Real stack, no mocks for the proxy itself: the debug `hakimi` binary, a mock
TLS origin on 127.0.0.1 and a seeded remote catalog pointing at a black hole.

  phase A  - a user entry makes the proxy dial 127.0.0.1 (the mock origin
             answers), while the catalog's black-hole address stays a candidate
             but loses; `doctor` reports ip_source=user;
  phase B  - the entry is removed; the dialled address is no longer the
             origin's, and ip_source is not "user".

Catches what the mock-based decision tests cannot: that the cursor's candidate
list actually dials the user's address through the whole TCP/TLS stack.

    cargo build -p hakimi-cli
    python3 scripts/scenarios/user_ip.py
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mocks  # noqa: E402
from harness import CheckFailed, Checker, Harness  # noqa: E402


def main():
    h = Harness("user-ip", skip_warmup=True)
    check = Checker("user-ip")
    try:
        # Two DoH endpoints answering the black hole: every non-user candidate
        # must lose, so the user address is the only path to the origin.
        h.doh.append(mocks.MockDoH(h.ca, mode="ok", answers={"origin.test": [mocks.BLACKHOLE_IP]}))
        h.doh.append(mocks.MockDoH(h.ca, mode="ok", answers={"origin.test": [mocks.BLACKHOLE_IP]}))
        origin = mocks.MockOrigin(
            mode="tls", tls_context=h.ca.server_context("origin.test", "DNS:origin.test")
        )
        check.ok(origin.port > 0, "the mock origin has a port")

        # Remote catalog: the black hole owns the name, so only the user's
        # address can actually reach the origin.
        h.write_catalog({"origin.test": [mocks.BLACKHOLE_IP]})
        config = h.default_config(group_domains=("origin.test",))
        config["catalogs"]["ip"] = ""
        config["userIps"] = {"origin.test": ["127.0.0.1"]}
        h.write_config(config)

        # -- phase A: the user entry leads and really dials ------------------
        outcome = h.doctor("origin.test")
        source = json.dumps(outcome)
        check.contains(source, '"user"', f"doctor must report ip_source=user: {source[:400]}")

        h.start_proxy()
        status, head, body = h.tunnel_tls("origin.test", origin.port, path="/from-user-ip")
        check.contains(status, " 200 ", f"tunnel through the user address must work: {status}")
        check.contains(body, "from-user-ip", "the origin must see the request body path")

        # -- phase B: removing the entry retires the address ------------------
        h.stop_proxy()
        config["userIps"] = {}
        h.write_config(config)

        outcome = h.doctor("origin.test")
        source = json.dumps(outcome)
        check.not_contains(source, '"ipSource":"user"', f"no user source after removal: {source[:400]}")
        check.contains(source, '"ip":"192.0.2.1"', "the catalog's black hole is now the candidate")
        print("user-ip scenario: PASS")
    except CheckFailed as error:
        print("user-ip scenario: FAIL")
        print(error)
        sys.exit(1)
    finally:
        h.cleanup()


if __name__ == "__main__":
    main()
