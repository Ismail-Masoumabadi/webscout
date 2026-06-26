"""A thin wrapper around requests.

Everything the checks need from the network goes through here, so rate limiting,
timeouts and the user agent live in one place. The polite delay is on by default
because hammering a target you do not own is both rude and a good way to get
your IP blocked.
"""

from __future__ import annotations

import time
from typing import Optional

import requests
from requests import Response


class HttpClient:
    def __init__(
        self,
        timeout: int = 10,
        user_agent: str = "webscout/1.0 (+https://github.com)",
        verify_tls: bool = True,
        delay: float = 0.3,
    ) -> None:
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.delay = delay

    def _wait(self) -> None:
        if self.delay:
            time.sleep(self.delay)

    def get(self, url: str, allow_redirects: bool = True, **kwargs) -> Optional[Response]:
        self._wait()
        try:
            return self.session.get(
                url,
                timeout=self.timeout,
                verify=self.verify_tls,
                allow_redirects=allow_redirects,
                **kwargs,
            )
        except requests.RequestException:
            return None

    def options(self, url: str, **kwargs) -> Optional[Response]:
        self._wait()
        try:
            return self.session.options(
                url, timeout=self.timeout, verify=self.verify_tls, **kwargs
            )
        except requests.RequestException:
            return None

    def head(self, url: str, allow_redirects: bool = True, **kwargs) -> Optional[Response]:
        self._wait()
        try:
            return self.session.head(
                url,
                timeout=self.timeout,
                verify=self.verify_tls,
                allow_redirects=allow_redirects,
                **kwargs,
            )
        except requests.RequestException:
            return None
