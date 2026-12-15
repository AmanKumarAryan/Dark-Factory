"""Stage-2 public suite, carried forward. Stage 3 adds exactly one field to stage 2's shapes
(`via` on every exposure), so these tests read responses through a client that drops it.
Everything else must be identical to stage 2."""
from __future__ import annotations

import pytest

from _http import Api
from helpers import strip_via

REQUEST_LIMIT = 1.0


class ViaFreeApi(Api):
    def request(self, *args, **kwargs):
        resp = super().request(*args, **kwargs)
        original = resp.json
        resp.json = lambda **kw: strip_via(original(**kw))
        return resp


@pytest.fixture
def client(base_url):
    made = []

    def _client(token=None):
        made.append(ViaFreeApi(base_url, token=token, timeout=REQUEST_LIMIT))
        return made[-1]

    yield _client
    for one in made:
        one.close()
