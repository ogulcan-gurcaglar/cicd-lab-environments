"""Register a provider-retained build report with the enrolled ZeroPath repository."""

import argparse
import json
import os
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID


class PublicationError(ValueError):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def destination(value: str) -> tuple[str, str]:
    page = urlsplit(value)
    match = re.fullmatch(r"/api/cicd/runner/([0-9a-f-]{36})", page.path)
    if (
        page.scheme != "https"
        or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", page.netloc)
        or page.query
        or page.fragment
        or not match
    ):
        raise PublicationError(
            "Use the HTTPS enrollment URL from Runner setup → Build history settings for this repository"
        )
    return value, "urn:zeropath:runner:" + str(UUID(match[1]))


def required_environment(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise PublicationError(f"Missing provider environment variable {name}")
    return value


def read_object(response, limit: int, source: str) -> dict:
    body = response.read(limit + 1)
    if len(body) > limit:
        raise PublicationError(f"{source} returned an oversized response")
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise PublicationError(f"{source} returned invalid JSON") from error
    if not isinstance(data, dict):
        raise PublicationError(f"{source} returned an invalid response object")
    return data


def github_token(audience: str, opener) -> str:
    page = urlsplit(required_environment("ACTIONS_ID_TOKEN_REQUEST_URL"))
    if (
        page.scheme != "https"
        or not (page.hostname or "").endswith(".actions.githubusercontent.com")
        or page.username
        or page.password
    ):
        raise PublicationError("Expected the GitHub Actions identity endpoint")
    params = [(k, v) for k, v in parse_qsl(page.query) if k != "audience"]
    url = urlunsplit(page._replace(query=urlencode([*params, ("audience", audience)])))
    req = Request(url, headers={"Authorization": "Bearer " + required_environment("ACTIONS_ID_TOKEN_REQUEST_TOKEN")})
    with opener.open(req, timeout=12) as response:
        data = read_object(response, 32768, "GitHub")
    value = data.get("value")
    if not isinstance(value, str) or not 0 < len(value) <= 16384:
        raise PublicationError("GitHub returned an invalid job identity")
    return value


def publish_receipt(opener, request: Request) -> None:
    for attempt in range(3):
        delay = 2 ** (attempt + 1)
        try:
            with opener.open(request, timeout=18) as response:
                result = read_object(response, 4096, "ZeroPath")
            if result.get("state") not in ("recorded", "recorded_previously"):
                raise PublicationError("ZeroPath did not acknowledge the build report")
            return
        except HTTPError as error:
            if attempt == 2 or error.code not in {404, 429, 502, 503, 504}:
                raise
            retry_after = error.headers.get("Retry-After") if error.code == 429 and error.headers else None
            if retry_after and re.fullmatch(r"[0-9]{1,8}", retry_after):
                delay = max(delay, int(retry_after))
                if delay > 60:
                    raise
        except (TimeoutError, URLError):
            if attempt == 2:
                raise
        time.sleep(delay)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("enrollment_url")
    parser.add_argument("receipt_ids", nargs="+")
    args = parser.parse_args()
    try:
        url, audience = destination(args.enrollment_url)
        if not all(re.fullmatch(r"[1-9][0-9]{0,15}", n) for n in args.receipt_ids):
            raise PublicationError("Expected provider artifact or job IDs")
        opener = build_opener(NoRedirect())
        token = (
            github_token(audience, opener)
            if os.environ.get("GITHUB_ACTIONS") == "true"
            else required_environment("ZEROPATH_RUNNER_ID_TOKEN")
        )
        failed = False
        receipts = dict.fromkeys(args.receipt_ids)
        for number in receipts:
            req = Request(
                url + "/" + number,
                method="POST",
                headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                data=b"",
            )
            try:
                publish_receipt(opener, req)
            except (HTTPError, PublicationError, URLError, TimeoutError) as error:
                if len(receipts) == 1:
                    raise
                if isinstance(error, HTTPError):
                    print(f"Build report {number} could not be recorded (HTTP {error.code}).", file=sys.stderr)
                elif isinstance(error, PublicationError):
                    print(f"Build report {number}: {error}.", file=sys.stderr)
                else:
                    print(f"Build report {number} could not reach ZeroPath.", file=sys.stderr)
                failed = True
            else:
                print(f"Recorded provider report {number}")
        if failed:
            parser.exit(1)
    except HTTPError as error:
        parser.exit(1, f"Build history request failed (HTTP {error.code}).\n")
    except PublicationError as error:
        parser.exit(1, f"{error}.\n")
    except ValueError:
        parser.exit(1, "Invalid enrollment URL or provider request.\n")
    except (URLError, TimeoutError):
        parser.exit(1, "Build history could not reach the identity provider or the ZeroPath instance.\n")
    return 0
