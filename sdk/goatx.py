"""GOATX SDK (Windows): app = Goatx(1); app.license(key) / app.register(u, p, key) / app.login(u, p)"""
import json, urllib.request, winreg

class Goatx:
    def __init__(self, program_id, version="1.0.0", host="https://gen-keys-dekking-8ujo.vercel.app"):
        self.program_id, self.version, self.host = program_id, version, host

    def hwid(self):
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, "MachineGuid")[0]

    def _post(self, action, body):
        url = f"{self.host}/client/{action}/{self.program_id}"
        req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return json.load(r)
        except (OSError, ValueError):
            return {"valid": False, "reason": "connection_error"}

    def license(self, key):
        return self._post("verify", {"key": key.strip().upper(), "hwid": self.hwid(), "app_version": self.version})

    def register(self, username, password, key):
        return self._post("register", {"username": username, "password": password, "key": key.strip().upper()})

    def login(self, username, password):
        return self._post("login", {"username": username, "password": password, "hwid": self.hwid(), "app_version": self.version})
