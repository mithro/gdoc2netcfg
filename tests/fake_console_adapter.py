"""An in-process stand-in for a console adapter's ``/cm`` HTTP endpoint.

Behaves the way the firmware sources say the real one does (Tasmota
16.1.0 ``HandleHttpCommand`` / ``HttpCheckPriviledgedAccess`` and the
console-bridge driver's command handlers):

* a request whose Referer is not ``http://<ip>/`` is dropped;
* once a WebPassword is set, a request without matching HTTP Basic
  credentials for user ``admin`` gets 401;
* the command is the ``cmnd`` argument, from the URL's query or from a
  POSTed ``application/x-www-form-urlencoded`` body (the web server
  library puts both into the same argument list); with neither, the
  answer is ``{"WARNING":"Enter command cmnd="}``;
* ``ConName``/``ConAllow``/``ConPort``/``ConProtocol``/``ConSyslog`` answer
  ``{"<Command>": value}`` (number or string), ``ConAllow`` reporting an
  empty list as ``"none"``;
* ``ConConfig`` (firmware with ``CmndConConfig``) answers every console
  setting under the name of its command, ``ConAllow`` again as ``"none"``
  when empty: ``{"ConConfig":{"ConName":"...","ConAllow":"none",
  "ConPort":4001,"ConProtocol":1,"ConWrite":1,"ConReplay":0,"ConSyslog":1,
  "ConBaud":115200,"ConSerial":"8N1","ConFlow":0,"ConResetMode":0}}``;
* ``WebPassword2``/``MqttPassword2`` answer asterisks; the plain forms
  answer with the password (the tests assert they are never used);
* Hostname, Topic and the Mqtt* settings restart the device, and so does
  ``Restart 1``. The restart is over when the next ``Status 0`` is
  answered: uptime starts again and the log buffer is empty;
* ``StatusPRM.BootCount`` goes up by one per boot, but only once the boot
  is 10 seconds old (``BOOT_LOOP_TIME`` in ``PerformEverySecond``): a
  ``Status 0`` from a younger boot still shows the count before it.
  ``sleep`` (what the tests put in place of ``time.sleep``) lets the
  uptime advance, and each ``Status 0`` advances it by a second;
* every command is logged at debug level WITH its argument (Tasmota's
  ``CMD: ... Data '<data>'`` line), a password being set included. The
  line goes to syslog when ``SysLog`` is 3 or more. Otherwise it stays in
  the log buffer, and here raising ``SysLog`` to 3 or more sends
  everything still buffered: the worst case of the real device, whose
  syslog sender filters by the level of the moment it runs. ``syslog``
  holds every line sent.

``install(monkeypatch)`` routes ``tasmota_http``'s ``_open`` here, so the
code under test runs unmodified down to the HTTP call.
"""

from __future__ import annotations

import base64
import io
import json
import urllib.error
import urllib.parse

RESTARTING = {"hostname", "topic", "mqtthost", "mqttport", "mqttuser", "mqttpassword"}


class FakeAdapter:
    def __init__(self, ip="10.1.90.41", mac="02:00:00:00:5A:29", *,
                 web_password="", conconfig=False, firmware=True):
        self.ip = ip
        self.mac = mac
        self.web_password = web_password
        self.conconfig = conconfig      # firmware that has the ConConfig command
        self.firmware = firmware        # False: stock Tasmota, no Con* commands
        self.online = True
        self.http_error = None          # an HTTP status to answer everything with
        self.con = {"ConName": "tasmota-5A29", "ConAllow": "", "ConPort": 4001,
                    "ConProtocol": 1, "ConSyslog": 1}
        self.settings = {
            "DeviceName": "Tasmota", "FriendlyName1": "Tasmota",
            "Hostname": "tasmota-5A29", "Topic": "tasmota_5A29",
            "MqttHost": "", "MqttPort": 1883, "MqttUser": "DVES_USER",
            "SysLog": 0, "LogHost": "", "LogPort": 514,
        }
        self.mqtt_password = ""
        self.restarts = 0
        self.restart_pending = False
        self.uptime = 600
        self.boot_count = 41            # boots counted so far, this one included
        self.boot_counted = True        # False until this boot is 10 s old
        self.log_buffer: list[str] = []  # debug lines not sent to syslog
        self.syslog: list[str] = []      # lines sent to syslog
        self.lose_after_restart: set[str] = set()   # settings a restart drops
        self.requests: list[tuple[str, bool]] = []  # (command, authenticated)
        self.urls: list[str] = []
        self.posted: list[str] = []     # command words that came in a body
        self.plain_password_commands: list[str] = []

    # -- wiring -----------------------------------------------------------

    def install(self, monkeypatch):
        monkeypatch.setattr(
            "gdoc2netcfg.supplements.tasmota_http._open", self.urlopen)
        return self

    def urlopen(self, request, timeout=None):
        url = request.full_url
        self.urls.append(url)
        parsed = urllib.parse.urlsplit(url)
        if not self.online or parsed.hostname != self.ip:
            raise urllib.error.URLError("no route to host")
        if request.get_header("Referer") != f"http://{self.ip}/":
            raise urllib.error.URLError("connection reset")  # referer denied
        authenticated = self._authenticated(request)
        query = parsed.query
        if request.data is not None:
            content_type = request.get_header("Content-type", "")
            if content_type.startswith("application/x-www-form-urlencoded"):
                query += "&" + request.data.decode()
        command = urllib.parse.parse_qs(query).get("cmnd", [""])[0]
        if request.data is not None:
            self.posted.append(command.split(" ", 1)[0])
        self.requests.append((command, authenticated))
        if self.http_error is not None:
            raise urllib.error.HTTPError(url, self.http_error, "Error", None, None)
        if self.web_password and not authenticated:
            raise urllib.error.HTTPError(url, 401, "Unauthorized", None, None)
        if not command:
            return io.BytesIO(b'{"WARNING":"Enter command cmnd="}')
        return io.BytesIO(json.dumps(self._run(command)).encode())

    def _authenticated(self, request) -> bool:
        header = request.get_header("Authorization")
        if not header or not header.startswith("Basic "):
            return False
        user, _, password = base64.b64decode(header[6:]).decode().partition(":")
        return bool(self.web_password) and (user, password) == (
            "admin", self.web_password)

    # -- commands ---------------------------------------------------------

    def commands(self) -> list[str]:
        """Command words received, in order (arguments dropped)."""
        return [command.split(" ", 1)[0] for command, _auth in self.requests]

    def _run(self, command: str) -> dict:
        word, _, arg = command.partition(" ")
        low = word.lower()
        line = f"CMD: Grp 0, Cmd '{word.upper()}', Idx 1, Len {len(arg)}, Data '{arg}'"
        if self.settings["SysLog"] >= 3:
            self.syslog.append(line)
        else:
            self.log_buffer.append(line)
        if low == "restart" and arg == "1":
            self._restart()
            return {"Restart": "Restarting"}
        if command == "Status 0":
            return self.status0()
        if low == "status":
            return {"StatusSNS": {"Time": "2026-12-26T10:00:00"}}
        if low in ("webpassword", "webpassword2"):
            if low == "webpassword" and arg:
                self.plain_password_commands.append(word)
            if arg:
                self.web_password = arg
            masked = low.endswith("2") or not arg
            return {"WebPassword": "****" if masked else self.web_password}
        if low in ("mqttpassword", "mqttpassword2"):
            if low == "mqttpassword" and arg:
                self.plain_password_commands.append(word)
            if arg:
                self.mqtt_password = arg
                self._restart()
            masked = low.endswith("2") or not arg
            return {"MqttPassword": "****" if masked else self.mqtt_password}
        if low == "conconfig" and self.conconfig and self.firmware:
            return {"ConConfig": {
                "ConName": self.con["ConName"],
                "ConAllow": self.con["ConAllow"] or "none",
                "ConPort": self.con["ConPort"],
                "ConProtocol": self.con["ConProtocol"],
                "ConWrite": 1, "ConReplay": 0,
                "ConSyslog": self.con["ConSyslog"],
                "ConBaud": 115200, "ConSerial": "8N1", "ConFlow": 0,
                "ConResetMode": 0,
            }}
        for name in self.con:
            if low == name.lower() and self.firmware:
                return self._con(name, arg)
        for name in self.settings:
            if low == name.lower():
                if arg:
                    kind = type(self.settings[name])
                    self.settings[name] = kind(arg)
                    if low in RESTARTING:
                        self._restart()
                    if name == "SysLog" and self.settings["SysLog"] >= 3:
                        self.syslog += self.log_buffer
                        self.log_buffer.clear()
                return {name: self.settings[name]}
        return {"Command": "Unknown"}

    def _con(self, name: str, arg: str) -> dict:
        if arg:
            if name == "ConAllow":
                if arg == "bad":
                    return {name: "Error"}
                self.con[name] = "" if arg.lower() == "none" else arg
            elif name == "ConName":
                self.con[name] = arg
            else:
                self.con[name] = int(arg)
        value = self.con[name]
        if name == "ConAllow" and not value:
            value = "none"
        return {name: value}

    def sleep(self, seconds: float) -> None:
        """Stands in for ``time.sleep``: the adapter's clock runs on."""
        self.uptime += int(seconds)

    def boot(self, uptime: int) -> None:
        """Put the adapter *uptime* seconds into a new boot."""
        self.uptime = uptime
        self.boot_counted = False
        self.log_buffer.clear()

    def _restart(self) -> None:
        self.restarts += 1
        self.restart_pending = True
        for name in self.lose_after_restart:
            self.settings[name] = "lost"

    def status0(self) -> dict:
        s = self.settings
        if self.restart_pending:        # back from the restart
            self.restart_pending = False
            self.boot(5)
        else:
            self.uptime += 1
        if not self.boot_counted and self.uptime >= 10:
            self.boot_counted = True
            self.boot_count += 1
        return {
            "Status": {"DeviceName": s["DeviceName"],
                       "FriendlyName": [s["FriendlyName1"]],
                       "Topic": s["Topic"], "Module": 0},
            "StatusPRM": {"RestartReason": "Software reset CPU",
                          "BootCount": self.boot_count},
            "StatusNET": {"Hostname": s["Hostname"], "Mac": self.mac,
                          "IPAddress": self.ip},
            "StatusMQT": {"MqttHost": s["MqttHost"], "MqttPort": s["MqttPort"],
                          "MqttClient": "DVES_5A29", "MqttUser": s["MqttUser"]},
            "StatusFWR": {"Version": "16.1.0(uart)"},
            "StatusSTS": {"Uptime": "0T00:10:00", "UptimeSec": self.uptime,
                          "MqttCount": 1,
                          "Wifi": {"SSId": "iot", "RSSI": 80, "Signal": -60}},
            "StatusLOG": {"SysLog": s["SysLog"], "LogHost": s["LogHost"],
                          "LogPort": s["LogPort"]},
        }
