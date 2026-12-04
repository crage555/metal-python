import hmac
import logging
import random
import wrapt
import os

from hashlib import sha256
from datetime import datetime
from urllib.parse import urlparse

from metal_python.api_client import ApiClient
from metal_python.configuration import Configuration

logger = logging.getLogger(__name__)


class Driver:
    HMAC_BYTES_ENCODING = "utf-8"
    SALT_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    SENSITIVE_HEADERS = ("Authorization", "X-Data-Salt")
    REDACTED_HEADER_VALUE = "***"

    def __init__(self, url, bearer, hmac_key, hmac_user="Metal-Admin"):
        self.config = Configuration()
        self.config.host = url

        debug_enabled = os.environ.get("DEBUG", "0") == "1"

        proxy = os.environ.get("HTTPS_PROXY")
        if proxy and not self._matches_no_proxy(url, os.environ.get("NO_PROXY", "")):
            self.config.proxy = proxy

        if bearer:
            self.config.api_key["Authorization"] = bearer
            self.config.api_key_prefix["Authorization"] = "Bearer"
            self.client = ApiClient(configuration=self.config)

        elif hmac_key:
            self.client = ApiClient(configuration=self.config)

            # unfortunately, the generated swagger client does not allow adding specific authorization headers
            # dynamically before a request (it only allows refreshing the auth token, but for calculating the token
            # we also need the request method, which is not passed into the refresh function callback)
            # therefore, we wrap the client and intercept the request method and add headers this way
            class RequestWrapper(wrapt.ObjectProxy):
                def __call__(self, method, u, **kwargs):
                    t = datetime.utcnow().isoformat().split(".")[0] + "Z"
                    salt = Driver.random_string()

                    key = bytes(hmac_key, Driver.HMAC_BYTES_ENCODING)
                    msg = bytes(t + method + salt, Driver.HMAC_BYTES_ENCODING)
                    signature = hmac.new(key=key, msg=msg, digestmod=sha256).hexdigest()

                    current_headers = kwargs.get("headers", dict())
                    auth_headers = {
                        "X-Data-Salt": salt,
                        "X-Date": t,
                        "Authorization": hmac_user + " " + signature,
                    }
                    kwargs["headers"] = {**current_headers, **auth_headers}

                    if debug_enabled:
                        logger.debug("%s %s headers=%s",
                                     method, u, Driver.redact_headers(kwargs["headers"]))

                    return self.__wrapped__(method, u, **kwargs)

            self.client.request = RequestWrapper(self.client.request)

        else:
            raise RuntimeError("either hmac_key or bearer must be provided")

    @staticmethod
    def random_string(length=24):
        return ''.join(random.choice(Driver.SALT_LETTERS) for _ in range(length))

    @staticmethod
    def redact_headers(headers):
        redacted = dict(headers or {})
        for name in Driver.SENSITIVE_HEADERS:
            if name in redacted:
                redacted[name] = Driver.REDACTED_HEADER_VALUE
        return redacted

    @staticmethod
    def _matches_no_proxy(url, no_proxy):
        if no_proxy.strip() == "*":
            return True
        if "://" not in url:
            url = "http://" + url
        host = (urlparse(url).hostname or "").lower()
        if not host:
            return False
        for entry in no_proxy.split(","):
            entry = entry.strip().lower().lstrip(".")
            if not entry:
                continue
            if host == entry or host.endswith("." + entry):
                return True
        return False
