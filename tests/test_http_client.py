import httpx
import pytest

from websec_audit.http_client import FetchError, fetch_target


def install_mock_transport(monkeypatch, handler):
    """
    Replace the HTTP client's transport with a mock transport.
    """

    real_client = httpx.Client

    def mock_client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(
        "websec_audit.http_client.httpx.Client",
        mock_client,
    )


def test_fetch_target_returns_successful_response(monkeypatch):
    def handler(request):
        return httpx.Response(
            200,
            text="Hello WebSec!",
        )

    install_mock_transport(monkeypatch, handler)

    response = fetch_target("https://example.test")

    assert response.status_code == 200
    assert response.text == "Hello WebSec!"


def test_fetch_target_follows_redirects(monkeypatch):
    def handler(request):
        if request.url.path == "/start":
            return httpx.Response(
                302,
                headers={"Location": "/final"},
            )

        return httpx.Response(
            200,
            text="Redirect successful",
        )

    install_mock_transport(monkeypatch, handler)

    response = fetch_target("https://example.test/start")

    assert response.status_code == 200
    assert response.url.path == "/final"
    assert response.text == "Redirect successful"


def test_fetch_target_handles_timeout(monkeypatch):
    def handler(request):
        raise httpx.ReadTimeout(
            "Request timed out",
            request=request,
        )

    install_mock_transport(monkeypatch, handler)

    with pytest.raises(
        FetchError,
        match="timed out",
    ):
        fetch_target("https://example.test")


def test_fetch_target_handles_connection_error(monkeypatch):
    def handler(request):
        raise httpx.ConnectError(
            "Connection refused",
            request=request,
        )

    install_mock_transport(monkeypatch, handler)

    with pytest.raises(
        FetchError,
        match="Could not connect",
    ):
        fetch_target("https://example.test")


def test_fetch_target_returns_http_error_responses(monkeypatch):
    def handler(request):
        return httpx.Response(
            404,
            text="Not Found",
        )

    install_mock_transport(monkeypatch, handler)

    response = fetch_target("https://example.test/missing")

    assert response.status_code == 404
    assert response.text == "Not Found"


def test_fetch_target_handles_too_many_redirects(monkeypatch):
    def handler(request):
        return httpx.Response(
            302,
            headers={"Location": "/loop"},
        )

    install_mock_transport(monkeypatch, handler)

    with pytest.raises(
        FetchError,
        match="Too many redirects",
    ):
        fetch_target("https://example.test/loop")
