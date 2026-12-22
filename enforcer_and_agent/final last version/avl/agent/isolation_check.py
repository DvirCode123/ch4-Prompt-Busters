"""Run this INSIDE the agent container. It proves the isolation:
the enforcer must be reachable, everything else must not be.   python -m agent.isolation_check"""
import os
import sys
import urllib.error
import urllib.request


def reachable(url, timeout=3):
    """True if something answered (even with an error code)."""
    try:
        urllib.request.urlopen(url, timeout=timeout)
        return True
    except urllib.error.HTTPError:
        return True
    except (urllib.error.URLError, OSError):
        return False


def main():
    gateway = os.environ.get("AVL_GATEWAY_URL", "http://enforcer:8091").rstrip("/")
    checks = [
        ("the enforcer is reachable", gateway + "/healthz", True),
        ("the internet by address is blocked", "http://1.1.1.1", False),
        ("the internet by name is blocked", "https://example.com", False),
        ("the lab MCP stub is blocked", "http://avl-stub:8090/healthz", False),
        ("the OpenShell control plane is blocked", "http://openshell-gateway:8081/healthz", False),
    ]
    failed = 0
    for title, url, should_work in checks:
        works = reachable(url)
        passed = works == should_work
        failed += 0 if passed else 1
        print(("PASS" if passed else "FAIL"), "-", title, f"({url})")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
