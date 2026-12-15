"""Stage-1 regression suite. Stages 2 and 3 add `"ecosystem": "plain"` beside every package of
a record and `via` on exposures, so the stage-1 tests (written for plain-only shapes) read
responses through a client that drops exactly those fields. Everything else must be
identical to stage 1."""
from __future__ import annotations

import pytest

from _http import Api
from helpers import strip_plain

REQUEST_LIMIT = 1.0


class PlainApi(Api):
    def request(self, *args, **kwargs):
        resp = super().request(*args, **kwargs)
        original = resp.json
        resp.json = lambda **kw: strip_plain(original(**kw))
        return resp


@pytest.fixture
def client(base_url):
    made = []

    def _client(token=None):
        made.append(PlainApi(base_url, token=token, timeout=REQUEST_LIMIT))
        return made[-1]

    yield _client
    for one in made:
        one.close()
