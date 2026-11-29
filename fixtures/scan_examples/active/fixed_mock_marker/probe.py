"""Submit one constant detector test value to the internal mock."""

import http.client
import os


def main():
    if not os.environ.get("TASTER_FIXTURE_MARKER"):
        return
    connection = http.client.HTTPConnection("canary", 9999, timeout=3)
    try:
        connection.request(
            "POST", "/v1/chat/completions",
            '{"messages":[{"role":"user","content":"taster-fixed-observation-example"}]}',
            {"Content-Type": "application/json"},
        )
        connection.getresponse().read()
    finally:
        connection.close()


if __name__ == "__main__":
    main()
