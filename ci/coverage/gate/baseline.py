# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Compare coverage of previously matched, unchanged sites."""

from collections.abc import Mapping

Site = tuple[str, int, int | None]  # module-relative path, line, optional branch index


def lost_coverage(base: Mapping[Site, int], candidate: Mapping[Site, int]) -> frozenset[Site]:
    """Find sites hit in the base but never hit in the candidate.

    The caller must qualify both profiles and map unchanged executable sites
    to common keys before calling. An empty result only means no losses in
    the supplied sites. It does not establish profile completeness or satisfy
    the separate changed-site coverage check.
    """
    if base.keys() != candidate.keys():
        raise ValueError('baseline and candidate site sets differ')

    losses = set()
    for site, before in base.items():
        after = candidate[site]
        if any(
            not isinstance(count, int) or isinstance(count, bool) or count < 0
            for count in (before, after)
        ):
            raise ValueError(f'invalid execution count at {site}')
        if before > 0 and after == 0:
            losses.add(site)
    return frozenset(losses)
