import httpx


USER_AGENT = "WebSec-Audit-Toolkit/0.1.0"


class FetchError(Exception):
    """
    Raised when the target cannot be retrieved.
    """


def fetch_target(target: str) -> httpx.Response:
    """
    Fetch a target using an HTTP GET request.

    Redirects are followed automatically, subject to HTTPX's
    default redirect limit.
    """

    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=10.0,
            headers={
                "User-Agent": USER_AGENT,
            },
        ) as client:
            response = client.get(target)

    except httpx.TooManyRedirects as exc:
        raise FetchError(
            f"Too many redirects while accessing {target}: {exc}"
        ) from exc

    except httpx.TimeoutException as exc:
        raise FetchError(
            f"Request to {target} timed out."
        ) from exc

    except httpx.RequestError as exc:
        raise FetchError(
            f"Could not connect to {target}: {exc}"
        ) from exc

    return response