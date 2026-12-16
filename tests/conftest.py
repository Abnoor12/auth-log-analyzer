from pathlib import Path

import pytest

from logan.parser import parse_lines

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "auth.log"


@pytest.fixture
def sample_events():
    with SAMPLE.open() as fh:
        return list(parse_lines(fh, year=2026))
