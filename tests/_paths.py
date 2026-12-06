"""Shared test setup: make the skill's scripts importable."""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SKILL = os.path.join(REPO, "skills", "pq-ready")
SCRIPTS = os.path.join(SKILL, "scripts")
FIXTURES = os.path.join(HERE, "fixtures")

if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
