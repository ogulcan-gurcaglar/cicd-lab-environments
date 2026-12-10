"""Entry point for the installed ZeroPath runner tools."""

import os
import sys

import release_origin
import step_evidence


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in {
        "collect",
        "ci",
        "verify",
        "verify-gitlab-package",
        "report-link",
        "publish",
        "publish-run",
        "summary",
    }:
        sys.exit(
            "Usage: zeropath-runner {collect|ci|verify|verify-gitlab-package|report-link|summary|publish|publish-run} [options]"
        )
    command = sys.argv.pop(1)
    if command == "publish":
        from publish_history import main as publish

        return publish()
    if command == "publish-run":
        from publish_history import publish_run_main

        return publish_run_main()
    if command == "summary":
        from report_link import summary_main

        return summary_main()
    if command == "report-link":
        from report_link import main as link

        return link()
    if command == "verify-gitlab-package":
        from gitlab_package_origin import main as verify_gitlab

        return verify_gitlab()
    if command == "verify":
        return release_origin.main()
    if command == "ci":
        sys.argv.extend(["--command-json", os.environ["ZP_BUILD_ARGV"]])
        for name in os.environ.get("ZP_MASK_ENV", "").splitlines():
            if name.strip():
                sys.argv.extend(["--mask-env", name.strip()])
        if sbom := os.environ.get("ZP_SBOM"):
            sys.argv.extend(["--sbom", sbom])
        if ports := os.environ.get("ZP_TCP_PORTS"):
            sys.argv.extend(["--allow-tcp-ports", ports])
        if interface := os.environ.get("ZP_NETWORK_INTERFACE"):
            sys.argv.extend(["--network-interface", interface])
        if baseline := os.environ.get("ZP_DNS_BASELINE"):
            sys.argv.extend(["--dns-baseline", baseline])
        if pin := os.environ.get("ZP_DNS_BASELINE_SHA256"):
            sys.argv.extend(["--dns-baseline-sha256", pin])
    return step_evidence.main()


if __name__ == "__main__":
    sys.exit(main())
