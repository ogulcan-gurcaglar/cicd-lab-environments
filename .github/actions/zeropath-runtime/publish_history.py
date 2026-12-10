"""Register provider-retained run reports with the enrolled ZeroPath repository."""

import argparse
import http.client
import io
import json
import os
import re
import sys
import time
import zipfile
from collections.abc import Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID

# ZeroPath's edge rejects urllib's default "Python-urllib/x.y" user agent before the request reaches
# the enrollment endpoint, so the publisher always identifies itself.
USER_AGENT = "zeropath-runner"


class PublicationError(ValueError):
    pass


MONITORING_FAILURES = (
    OSError,
    http.client.HTTPException,
    PublicationError,
    ValueError,
    zipfile.BadZipFile,
)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


MAX_REPORT_BYTES = 2_000_000
MAX_ARTIFACT_PAGES = 10


def destination(value: str, kinds: tuple[str, ...] = ("runner", "runtime")) -> tuple[str, str]:
    page = urlsplit(value)
    match = re.fullmatch(r"/api/cicd/(?:" + "|".join(kinds) + r")/([0-9a-f-]{36})", page.path)
    if (
        page.scheme != "https"
        or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", page.netloc)
        or page.query
        or page.fragment
        or not match
    ):
        raise PublicationError("Use the HTTPS URL that ZeroPath shows for this repository under Runtime")
    return value, "urn:zeropath:runner:" + str(UUID(match[1]))


def required_environment(name: str, env: Mapping[str, str] = os.environ) -> str:
    value = env.get(name)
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


def github_token(audience: str, opener, env: Mapping[str, str] = os.environ) -> str:
    page = urlsplit(required_environment("ACTIONS_ID_TOKEN_REQUEST_URL", env))
    if (
        page.scheme != "https"
        or not (page.hostname or "").endswith(".actions.githubusercontent.com")
        or page.username
        or page.password
    ):
        raise PublicationError("Expected the GitHub Actions identity endpoint")
    params = [(k, v) for k, v in parse_qsl(page.query) if k != "audience"]
    url = urlunsplit(page._replace(query=urlencode([*params, ("audience", audience)])))
    req = Request(
        url, headers={"Authorization": "Bearer " + required_environment("ACTIONS_ID_TOKEN_REQUEST_TOKEN", env)}
    )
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
                raise PublicationError("ZeroPath did not acknowledge the report")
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


def github_json(opener, url: str, token: str) -> dict:
    req = Request(url, headers={"Authorization": "Bearer " + token, "User-Agent": USER_AGENT})
    with opener.open(req, timeout=18) as response:
        return read_object(response, 4_000_000, "GitHub")


def list_run_artifacts(opener, env: Mapping[str, str]) -> list[dict]:
    api = required_environment("GITHUB_API_URL", env).rstrip("/")
    repository = required_environment("GITHUB_REPOSITORY", env)
    run = required_environment("GITHUB_RUN_ID", env)
    attempt = required_environment("GITHUB_RUN_ATTEMPT", env)
    token = required_environment("GH_TOKEN", env)
    name = re.compile(r"zeropath-.+-" + re.escape(attempt) + r"-zeropath\.[A-Za-z0-9]{8}")
    found = []
    for page in range(1, MAX_ARTIFACT_PAGES + 1):
        listing = github_json(
            opener, f"{api}/repos/{repository}/actions/runs/{run}/artifacts?per_page=100&page={page}", token
        )
        artifacts = listing.get("artifacts")
        if not isinstance(artifacts, list):
            raise PublicationError("GitHub returned an invalid artifact list")
        found.extend(
            a
            for a in artifacts
            if isinstance(a, dict)
            and isinstance(a.get("name"), str)
            and name.fullmatch(a["name"])
            and a.get("expired") is False
            and isinstance(a.get("id"), int)
        )
        if len(artifacts) < 100:
            break
    return found


def download_report(opener, env: Mapping[str, str], artifact_id: int) -> bytes:
    api = required_environment("GITHUB_API_URL", env).rstrip("/")
    repository = required_environment("GITHUB_REPOSITORY", env)
    req = Request(
        f"{api}/repos/{repository}/actions/artifacts/{artifact_id}/zip",
        headers={"Authorization": "Bearer " + required_environment("GH_TOKEN", env), "User-Agent": USER_AGENT},
    )
    try:
        with opener.open(req, timeout=18) as response:
            archive = response.read(MAX_REPORT_BYTES + 1)
    except HTTPError as error:
        location = error.headers.get("Location") if error.code in {301, 302, 303, 307, 308} and error.headers else None
        if not location or urlsplit(location).scheme != "https":
            raise
        blob = Request(location, headers={"User-Agent": USER_AGENT})
        with opener.open(blob, timeout=30) as response:
            archive = response.read(MAX_REPORT_BYTES + 1)
    if len(archive) > MAX_REPORT_BYTES:
        raise PublicationError("The run report archive is oversized")
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        entries = zipped.infolist()
        if [entry.filename for entry in entries] != ["step.json"] or entries[0].file_size > MAX_REPORT_BYTES:
            raise PublicationError("The run report archive does not contain exactly step.json")
        with zipped.open(entries[0]) as report:
            data = report.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise PublicationError("The run report is oversized")
    return data


def publish_run(history_url: str, env: Mapping[str, str], opener) -> int:
    if not env.get("ACTIONS_ID_TOKEN_REQUEST_URL"):
        if env.get("GITHUB_EVENT_NAME") == "pull_request":
            print("::warning::ZeroPath runtime monitoring does not record pull requests from forks.")
        else:
            print("::warning::ZeroPath runtime monitoring could not record this run: the job has no identity token.")
        return 0
    try:
        url, audience = destination(history_url, ("runtime",))
        token = github_token(audience, opener, env)
        artifacts = list_run_artifacts(opener, env)
    except MONITORING_FAILURES as error:
        print(f"::warning::ZeroPath runtime monitoring could not record this run: {_failure(error)}.")
        return 0
    for artifact in artifacts:
        try:
            req = Request(
                f"{url}/{artifact['id']}",
                method="POST",
                headers={
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                    "User-Agent": USER_AGENT,
                },
                data=download_report(opener, env, artifact["id"]),
            )
            publish_receipt(opener, req)
        except MONITORING_FAILURES as error:
            print(f"::warning::ZeroPath runtime monitoring could not record {artifact['name']}: {_failure(error)}.")
    return 0


def _failure(error: Exception) -> str:
    if isinstance(error, HTTPError):
        return f"HTTP {error.code}"
    if isinstance(error, (URLError, OSError, http.client.HTTPException)):
        return "the service could not be reached"
    return str(error)


def publish_run_main() -> int:
    parser = argparse.ArgumentParser(description="Record every report of the current run attempt in ZeroPath.")
    parser.add_argument("history_url")
    args = parser.parse_args()
    return publish_run(args.history_url, os.environ, build_opener(NoRedirect()))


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
                headers={
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                    "User-Agent": USER_AGENT,
                },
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
