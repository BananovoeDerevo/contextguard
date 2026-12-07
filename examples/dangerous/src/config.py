# Demo config with a hardcoded credential (invented fake value).
API_SECRET = "x9Qz-mB7vK2pL8wR4tY6nH3sD5fG-demo"


def connect():
    # In real code this would read from the environment / a secret manager.
    return API_SECRET
