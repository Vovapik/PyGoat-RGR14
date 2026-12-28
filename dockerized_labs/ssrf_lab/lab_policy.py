"""Policy for the hardened teaching profile."""
from hmac import compare_digest

CATALOG = {"demo": "https://example.org/"}
BLOGS = {f"blogs/blog{i}.txt": f"blog{i}.txt" for i in range(1, 5)}


def valid_token(expected, supplied):
    return (isinstance(expected, str) and bool(expected)
            and isinstance(supplied, str) and supplied.isascii()
            and compare_digest(expected, supplied))


def fetch_demo(key, client):
    # This mapping is owned by the server. Never merge user data into its URLs.
    target = CATALOG[key]
    client.trust_env = False
    with client.get(target, allow_redirects=False, timeout=(2, 3), stream=True) as r:
        if r.status_code != 200:
            raise ValueError("Unexpected upstream status")
        data = bytearray()
        for block in r.iter_content(8192):
            if len(data) + len(block) > 65536:
                raise ValueError("Response too large")
            data.extend(block)
        return data.decode("utf-8", errors="replace")
