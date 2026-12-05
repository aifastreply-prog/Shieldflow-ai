import pytest

from shieldflow.url_safety import UnsafeURLError, is_public_ip, validate_url
from tests.conftest import PUBLIC_IP, fake_resolver

OK = fake_resolver({"example.com": [PUBLIC_IP], "www.example.ca": [PUBLIC_IP, "2606:2800:21f:cb07:6820:80da:af6b:8b2c"]})


def test_accepts_normal_public_domain():
    v = validate_url("https://example.com/", resolver=OK)
    assert v.hostname == "example.com" and v.port == 443 and v.addresses == [PUBLIC_IP]


def test_adds_https_when_scheme_missing_and_normalises():
    v = validate_url("WWW.Example.CA/path?q=1#frag", resolver=OK)
    assert v.url == "https://www.example.ca/path?q=1"


@pytest.mark.parametrize("url", [
    "ftp://example.com/", "file:///etc/passwd", "gopher://example.com", "javascript:alert(1)",
    "data:text/html,hi",
])
def test_rejects_bad_schemes(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url, resolver=OK)


@pytest.mark.parametrize("url", [
    "https://user:pass@example.com/", "https://user@example.com/", "https://example.com@evil.com/",
])
def test_rejects_credentials_in_url(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url, resolver=OK)


@pytest.mark.parametrize("url", ["https://example.com:8080/", "http://example.com:22/", "https://example.com:0/",
                                 "https://example.com:99999/"])
def test_rejects_odd_ports(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url, resolver=OK)


def test_allows_explicit_standard_ports():
    assert validate_url("https://example.com:443/", resolver=OK).url == "https://example.com/"
    assert validate_url("http://example.com:80/", resolver=OK).url == "http://example.com/"


@pytest.mark.parametrize("url", [
    "http://localhost/", "http://LOCALHOST./", "http://foo.localhost/", "http://printer.local/",
    "http://metadata.google.internal/", "http://db.internal/", "http://router.lan/",
])
def test_rejects_local_names(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url, resolver=OK)


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://10.0.0.5/", "http://192.168.1.1/", "http://172.16.0.1/",
    "http://169.254.169.254/latest/meta-data/",  # cloud metadata
    "http://0.0.0.0/", "http://100.64.0.1/", "http://8.8.8.8/",  # raw public IP also refused
    "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://[fe80::1]/", "http://[fd00::1]/",
    "http://2130706433/",       # decimal 127.0.0.1
    "http://0x7f000001/",       # hex 127.0.0.1
    "http://0177.0.0.1/",       # octal 127.0.0.1
    "http://127.1/",            # short form
    "http://0x7f.0.0.1/",       # mixed hex
    "http://1.2.3.4.5/",
])
def test_rejects_ip_literals_and_tricks(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url, resolver=OK)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.1.2.3", "172.31.255.255", "192.168.0.10", "169.254.169.254", "100.100.100.200",
    "0.0.0.0", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fc00::1",
    "::ffff:10.0.0.1", "::ffff:169.254.169.254", "2002:7f00:1::", "64:ff9b::a00:1", "ff02::1",
    "2001:db8::1",
])
def test_private_and_special_ips_are_not_public(ip):
    assert is_public_ip(ip) is False


@pytest.mark.parametrize("ip", ["8.8.8.8", "93.184.215.14", "2606:4700:4700::1111"])
def test_public_ips(ip):
    assert is_public_ip(ip) is True


@pytest.mark.parametrize("bad_ip", ["127.0.0.1", "10.0.0.8", "169.254.169.254", "::1", "fd12::1", "::ffff:192.168.1.1"])
def test_rejects_domain_resolving_to_private_address(bad_ip):
    resolver = fake_resolver({"evil.example.com": [bad_ip]})
    with pytest.raises(UnsafeURLError, match="private or internal"):
        validate_url("https://evil.example.com/", resolver=resolver)


def test_rejects_if_any_resolved_address_is_private():
    resolver = fake_resolver({"mixed.example.com": [PUBLIC_IP, "10.0.0.1"]})
    with pytest.raises(UnsafeURLError):
        validate_url("https://mixed.example.com/", resolver=resolver)


def test_rejects_unresolvable_domain():
    with pytest.raises(UnsafeURLError, match="DNS"):
        validate_url("https://does-not-exist.example.org/", resolver=fake_resolver({}))


@pytest.mark.parametrize("url", ["", "   ", "https://exa mple.com/", "https://example.com/\r\nX: y",
                                 "https://" + "a" * 3000 + ".com/", "https://nodot/", "https://-bad-.com/",
                                 "https://example.com\\@evil.com/"])
def test_rejects_malformed(url):
    with pytest.raises(UnsafeURLError):
        validate_url(url, resolver=OK)


def test_hex_looking_real_domain_is_allowed():
    resolver = fake_resolver({"cafe.be": [PUBLIC_IP]})
    assert validate_url("https://cafe.be/", resolver=resolver).hostname == "cafe.be"
