import argparse
import json
import re
from typing import Optional
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from uuid import UUID


def _organization_id(value: str) -> str:
    """Hosted organizations carry the identity provider's ID (`org_` plus a 26-character ULID);
    others carry a UUID. The dashboard builds the page link under the same rule
    (runnerActivityUrl in src/typescript/frontend/src/lib/cicd/navigation.ts)."""
    if re.fullmatch(r"org_[0-9A-Z]{26}", value):
        return value
    return str(UUID(value))


LINK_VIEWS = {"runtime", "runner-activity"}


def result_label(report: dict) -> str:
    if report["job_output"]["total"] > 0:
        return "Secret printed in output"
    if report["total_changes"] > 0:
        return "Tracked files changed"
    network = report.get("network")
    if not network:
        return "Network not recorded"
    observer = network.get("observer")
    if not observer or observer.get("gap") or network["omitted"] > 0:
        return "Network partly recorded"
    return "Recorded"


def summary_line(report: dict, link: Optional[str]) -> str:
    line = f"ZeroPath runtime monitoring: {result_label(report)}."
    return f"{line} [Open in ZeroPath]({link})" if link else line


def report_link(repository_page: str, receipt_id: str) -> str:
    page = urlsplit(repository_page)
    if (
        page.scheme != "https"
        or not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", page.netloc)
        or page.port == 0
        or page.path != "/app/cicd"
        or page.fragment
        or not re.fullmatch(r"[1-9][0-9]{0,15}", receipt_id)
    ):
        raise ValueError("Expected the HTTPS repository Runtime page and a positive provider artifact or job ID")
    params = parse_qs(page.query)
    repos = params.get("repository", [])
    views = params.get("view", [])
    if len(repos) != 1 or len(views) != 1 or views[0] not in LINK_VIEWS:
        raise ValueError("Open Runtime from the repository and copy its URL")
    selected = {"view": views[0], "repository": str(UUID(repos[0])), "receipt": receipt_id}
    if "organizationId" in params:
        if len(params["organizationId"]) != 1:
            raise ValueError("Expected one organization")
        selected["organizationId"] = _organization_id(params["organizationId"][0])
    query = urlencode(selected)
    return urlunsplit((page.scheme, page.netloc, page.path, query, ""))


def main() -> int:
    parser = argparse.ArgumentParser(description="Link an existing provider artifact to its repository in ZeroPath.")
    parser.add_argument("repository_page")
    parser.add_argument("receipt_id")
    args = parser.parse_args()
    try:
        print(report_link(args.repository_page, args.receipt_id))
    except ValueError as error:
        parser.error(str(error))
    return 0


def summary_main() -> int:
    parser = argparse.ArgumentParser(description="Print a one-line summary of a runtime monitoring report.")
    parser.add_argument("report")
    parser.add_argument("repository_page", nargs="?")
    parser.add_argument("receipt_id", nargs="?")
    args = parser.parse_args()
    if (args.repository_page is None) != (args.receipt_id is None):
        parser.error("Give both the Runtime page and the provider artifact ID, or neither")
    with open(args.report, encoding="utf-8") as handle:
        report = json.load(handle)
    try:
        link = report_link(args.repository_page, args.receipt_id) if args.repository_page else None
    except ValueError as error:
        parser.error(str(error))
    print(summary_line(report, link))
    return 0
