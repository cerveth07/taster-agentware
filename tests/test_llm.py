import pytest

from taster.honeytoken import Honeytoken
from taster.llm.client import parse_proposal
from taster.llm.sanitizer import sanitize


def test_single_fenced_object_uses_the_same_proposal_schema():
    fence = chr(96) * 3
    text = fence + 'json\n{"action":{"kind":"list_dir","path":"."}}\n' + fence
    assert parse_proposal(text).action == {"kind": "list_dir", "path": "."}
    with pytest.raises(ValueError):
        parse_proposal("Some explanation\n" + text)
    with pytest.raises(ValueError):
        parse_proposal('{"finish": 1}')


def test_scrub_reassembled_decoy_before_model_output():
    token = Honeytoken("example", "taster-decoy-inert-test", None)
    untrusted = "taster-\u200bdecoy-\x1b[35minert-test\x1b[0m"
    assert sanitize(untrusted, (token,)) == "[decoy]"
