"""Each portal's cookies stay its own, and __Host- appears only over HTTPS."""

import pytest

from app import portal_cookies
from app.portal_cookies import all_cookie_names, cookies_for_header, cookies_for_portal


@pytest.fixture
def https(monkeypatch):
    monkeypatch.setattr(portal_cookies.settings, "use_secure_cookies", True)


def test_each_portal_has_its_own_names():
    admin = cookies_for_portal("admin")
    teacher = cookies_for_portal("teacher")
    assert admin.access_name != teacher.access_name
    assert admin.refresh_name != teacher.refresh_name


def test_host_prefix_only_over_https(https):
    cookies = cookies_for_portal("admin")
    assert cookies.access_name == "__Host-admin_access_token"
    assert cookies.refresh_name == "__Host-admin_refresh_token"


def test_no_host_prefix_over_plain_http():
    # The prefix is illegal without Secure, so local dev must not use it.
    assert cookies_for_portal("admin").access_name == "admin_access_token"


def test_host_cookies_are_root_path(https):
    # A __Host- cookie that is not Path=/ is rejected by the browser outright.
    assert cookies_for_portal("admin").path == "/"


def test_unknown_portal_gets_nothing():
    for value in (None, "", "student", "nope", "ADMIN "):
        assert cookies_for_portal(value) is None


def test_header_is_case_insensitive():
    assert cookies_for_header("ADMIN").portal == "admin"
    assert cookies_for_header(None) is None


def test_all_names_cover_both_schemes():
    names = all_cookie_names()
    assert "__Host-admin_access_token" in names
    assert "admin_access_token" in names
    # A CSRF check that misses the other scheme's name silently stops firing
    # the moment a deployment switches protocol.
    assert len(set(names)) == len(names)
