"""Talks to the enforcer. This is the agent's only way to use a tool."""
import json
import urllib.error
import urllib.request


class GatewayTools:
    def __init__(self, base_url, token, timeout=30):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base_url + path, data=data, method=method, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + self.token})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.status, json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as error:
            try:
                return error.code, json.loads(error.read() or b"{}")
            except json.JSONDecodeError:
                return error.code, {}
        except (urllib.error.URLError, OSError, json.JSONDecodeError):
            return 0, {}

    def list(self):
        status, data = self._request("GET", "/tools")
        if status == 401:
            raise PermissionError("the login is not valid (expired, revoked or wrong)")
        return data.get("tools", []) if status == 200 else []

    def raw_call(self, body):
        """Sends exactly this JSON to /tools/call. Returns (http status, answer). For testing the enforcement."""
        return self._request("POST", "/tools/call", body)

    def call(self, name, arguments):
        """Returns (ok, data). ok is True only if the tool really ran."""
        status, data = self._request("POST", "/tools/call", {"tool": name, "args": arguments})
        return status == 200 and data.get("ok") is True, data
