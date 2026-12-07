import argparse
import re
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from uuid import UUID


def _organization_id(value: str) -> str:
    """Hosted organizations carry the identity provider's ID (`org_` plus a 26-character ULID);
    others carry a UUID. The dashboard builds the page link under the same rule
    (runnerActivityUrl in src/typescript/frontend/src/lib/cicd/navigation.ts)."""
    if re.fullmatch(r"org_[0-9A-Z]{26}", value):
        return value
    return str(UUID(value))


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
        raise ValueError(
            "Expected the HTTPS repository Runner activity page and a positive provider artifact or job ID"
        )
    params = parse_qs(page.query)
    repos = params.get("repository", [])
    if len(repos) != 1 or params.get("view") != ["runner-activity"]:
        raise ValueError("Open Runner activity from the repository and copy its URL")
    selected = {"view": "runner-activity", "repository": str(UUID(repos[0])), "receipt": receipt_id}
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
