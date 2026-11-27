"""The address trust chain: every step degrades, none of them is bypassable."""

import time

from app.client_ip import (
    EDGE_AUTH_HEADER,
    EDGE_CLIENT_IP_HEADER,
    PORTAL_CLIENT_IP_HEADER,
    PORTAL_CLIENT_IP_SIGNATURE_HEADER,
    edge_client_ip,
    forwarded_for_ip,
    portal_client_ip,
    rate_limit_key,
    sign_client_ip,
)

SECRET = "portal-secret"


def headers(**kwargs):
    return {k.replace("_", "-"): v for k, v in kwargs.items()}


def signed(ip, secret=SECRET, at=None):
    at = int(at if at is not None else time.time())
    return headers(
        **{
            PORTAL_CLIENT_IP_HEADER.replace("-", "_"): ip,
            PORTAL_CLIENT_IP_SIGNATURE_HEADER.replace("-", "_"): sign_client_ip(secret, ip, at),
        }
    )


def test_valid_signature_is_trusted():
    assert portal_client_ip(signed("203.0.113.7"), SECRET) == "203.0.113.7"


def test_unsigned_header_is_ignored():
    # Anyone can set X-Client-IP; without the HMAC it must count for nothing.
    assert portal_client_ip(headers(x_client_ip="203.0.113.7"), SECRET) is None


def test_signature_from_another_key_is_rejected():
    assert portal_client_ip(signed("203.0.113.7", secret="wrong"), SECRET) is None


def test_signature_does_not_transfer_to_another_address():
    h = signed("203.0.113.7")
    h[PORTAL_CLIENT_IP_HEADER] = "198.51.100.1"
    assert portal_client_ip(h, SECRET) is None


def test_stale_signature_is_rejected():
    assert portal_client_ip(signed("203.0.113.7", at=time.time() - 3600), SECRET) is None


def test_timestamp_cannot_be_moved_forward():
    # The timestamp is inside the signed payload, so replaying a captured
    # signature under a fresh `t` fails the comparison.
    old = int(time.time() - 3600)
    captured = sign_client_ip(SECRET, "203.0.113.7", old)
    mac = captured.split("v1=")[1]
    h = headers(
        x_client_ip="203.0.113.7",
        x_client_ip_signature=f"t={int(time.time())},v1={mac}",
    )
    assert portal_client_ip(h, SECRET) is None


def test_no_secret_means_no_trust():
    assert portal_client_ip(signed("203.0.113.7"), "") is None


def test_malformed_signature_is_rejected():
    for bad in ("", "garbage", "t=abc,v1=xx", "v1=only", "t=1"):
        h = headers(x_client_ip="203.0.113.7", x_client_ip_signature=bad)
        assert portal_client_ip(h, SECRET) is None


def test_non_ip_value_is_rejected():
    assert portal_client_ip(signed("not-an-ip"), SECRET) is None


def test_edge_ip_needs_the_edge_secret():
    good = {EDGE_AUTH_HEADER: "edge", EDGE_CLIENT_IP_HEADER: "203.0.113.9"}
    assert edge_client_ip(good, "edge") == "203.0.113.9"
    assert edge_client_ip({EDGE_CLIENT_IP_HEADER: "203.0.113.9"}, "edge") is None
    assert edge_client_ip({**good, EDGE_AUTH_HEADER: "wrong"}, "edge") is None
    assert edge_client_ip(good, "") is None


def test_forwarded_for_counts_from_the_right():
    # Each proxy appends; with one trusted hop the last entry is ours, and the
    # spoofed entry the client put first must not win.
    xff = "1.2.3.4, 203.0.113.7"
    assert forwarded_for_ip(xff, 1) == "203.0.113.7"
    assert forwarded_for_ip(xff, 2) == "1.2.3.4"


def test_forwarded_for_is_not_evidence_without_trusted_hops():
    assert forwarded_for_ip("1.2.3.4", 0) is None


def test_ipv6_is_limited_per_64():
    # A single customer gets a whole /64, so per-address limiting limits nothing.
    a = rate_limit_key("2001:db8:1:2:3:4:5:6")
    b = rate_limit_key("2001:db8:1:2:ffff:ffff:ffff:ffff")
    assert a == b == "2001:db8:1:2::/64"
    assert rate_limit_key("203.0.113.7") == "203.0.113.7"
