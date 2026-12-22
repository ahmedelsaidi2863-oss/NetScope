import pytest

from unittest.mock import Mock

from app.scanning import DNSGatherer


@pytest.fixture
def scanner():
    return DNSGatherer(timeout=3)


def test_validate_domain(scanner):
    assert scanner._validate_domain("Example.COM") == "example.com"


def test_reject_invalid_domain(scanner):
    with pytest.raises(ValueError):
        scanner.lookup("invalid domain", "A")


def test_reject_unsupported_record(scanner):
    with pytest.raises(ValueError):
        scanner.lookup("example.com", "SOA")


def test_reject_invalid_record_type(scanner):
    with pytest.raises(ValueError):
        scanner.lookup("example.com", 123)


def test_reject_invalid_timeout():
    with pytest.raises(ValueError):
        DNSGatherer(timeout=20)


def test_lookup_returns_records(scanner, monkeypatch):
    fake_answer = Mock()
    fake_answer.to_text.return_value = "192.0.2.10"

    fake_answers = Mock()
    fake_answers.rrset = True
    fake_answers.__iter__ = lambda self: iter([fake_answer])

    monkeypatch.setattr(
        scanner.resolver,
        "resolve",
        lambda *args, **kwargs: fake_answers,
    )

    result = scanner.lookup("example.com", "A")

    assert result["status"] == "SUCCESS"
    assert result["records"] == ["192.0.2.10"]


def test_reverse_lookup_rejects_invalid_ip(scanner):
    with pytest.raises(ValueError):
        scanner.reverse_lookup("999.999.999.999")


def test_gather_all_returns_supported_records(scanner, monkeypatch):
    monkeypatch.setattr(
        scanner,
        "lookup",
        lambda domain, record_type: {
            "domain": domain,
            "record_type": record_type,
            "records": [],
            "status": "NO_RECORDS",
            "error": None,
        },
    )

    result = scanner.gather_all("example.com")

    assert set(result["records"]) == {
        "A", "AAAA", "MX", "NS", "TXT", "CNAME"
    }

