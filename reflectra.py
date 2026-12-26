#!/usr/bin/env python3
"""
Reflectra v8.1.0 — Entrypoint wrapper delegating to reflectra.cli.

Preserves direct `python reflectra.py` invocation and re-exports CLI helpers
for backward compatibility.
"""

from __future__ import annotations

import sys

from reflectra.cli import (  # noqa: F401
    DEFAULT_PAYLOAD_FILE,
    build_arg_parser,
    deliver_results,
    load_payloads,
    load_targets,
    main,
    mask_secret,
    parse_cookie_string,
    setup_logging,
)
from reflectra.version import VERSION  # noqa: F401

if __name__ == "__main__":
    sys.exit(main())
