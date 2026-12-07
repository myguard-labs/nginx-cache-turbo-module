# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    'coverage_baseline', Path(__file__).parents[1] / 'coverage/gate/baseline.py'
)
assert SPEC is not None and SPEC.loader is not None
baseline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(baseline)

LINE = ('src/sample.c', 1, None)
BRANCH = ('src/sample.c', 1, 0)
OTHER = ('src/sample.c', 2, None)


def assert_no_loss(base, candidate):
    losses = baseline.lost_coverage(base, candidate)
    assert not losses, f'lost unchanged coverage: {losses}'


@pytest.mark.parametrize('site', [LINE, BRANCH], ids=['line', 'branch'])
def test_unchanged_covered_site_red_then_restored_green(site):
    base = {site: 1, OTHER: 0}
    candidate = dict(base)
    assert_no_loss(base, candidate)

    candidate[site], candidate[OTHER] = 0, 1
    assert sum(count > 0 for count in base.values()) == 1
    assert sum(count > 0 for count in candidate.values()) == 1
    with pytest.raises(AssertionError, match='lost unchanged coverage'):
        assert_no_loss(base, candidate)
    assert baseline.lost_coverage(base, candidate) == {site}

    candidate[site], candidate[OTHER] = 1, 0
    assert_no_loss(base, candidate)


def test_improvement_and_nonzero_count_changes_are_not_losses():
    assert_no_loss({LINE: 7, BRANCH: 0}, {LINE: 1, BRANCH: 2})
    assert_no_loss({}, {})


def test_unmatched_sites_cannot_be_compared():
    with pytest.raises(ValueError, match='site sets differ'):
        baseline.lost_coverage({LINE: 1}, {OTHER: 1})


@pytest.mark.parametrize(
    ('base_count', 'candidate_count'), [(-1, 0), (1, -1), (True, 1), (1, False)]
)
def test_invalid_counts_cannot_be_compared(base_count, candidate_count):
    with pytest.raises(ValueError, match='invalid execution count'):
        baseline.lost_coverage({LINE: base_count}, {LINE: candidate_count})
