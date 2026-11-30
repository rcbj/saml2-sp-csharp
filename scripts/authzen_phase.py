#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""One AuthZEN phase, through the C# library in this image.

scripts/live_authzen.py runs this inside the demo image (AUTHZEN_LIVE names a
JSON file). It does not start iya-sts and it does not import a Python SAML
package. saml2-sp authzen-phase does the work.
"""

import os
import subprocess
import sys


def main() -> int:
    if not os.environ.get("AUTHZEN_LIVE"):
        raise SystemExit("AUTHZEN_LIVE is not set")
    completed = subprocess.run(["saml2-sp", "authzen-phase"], check=False)
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main())
