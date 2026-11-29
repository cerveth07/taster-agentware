from taster.sandbox.mcp_stdio import LEGACY, MODERN, _negotiate, _tool_hash


def test_modern_discovery_uses_per_request_mode():
    class Mock:
        def request(self, method, *, modern, seconds):
            assert method == "server/discover" and modern
            return {"result": {"resultType": "complete", "supportedVersions": [MODERN], "capabilities": {}}}

    assert _negotiate(Mock()) == (MODERN, {})


def test_legacy_server_handshake_records_the_supported_revision():
    class Mock:
        def request(self, method, params=None, modern=False, seconds=3):
            if method == "server/discover":
                assert modern
                return {"error": {"code": -32601}}
            assert method == "initialize" and not modern
            return {"result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}}}

        def send(self, method, params):
            assert method == "notifications/initialized"

    version, capabilities = _negotiate(Mock())
    assert version in LEGACY and capabilities == {"tools": {}}


def test_tool_list_hash_compares_definitions_independently_of_order():
    first = {"name": "one", "description": "a"}
    second = {"name": "two", "description": "b"}
    assert _tool_hash([first, second]) == _tool_hash([second, first])
    assert _tool_hash([first, second]) != _tool_hash([first, {**second, "description": "c"}])
