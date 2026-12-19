"""Check the dispatcher's use of the meshtastic library against the REAL installed library.

The other tests replace meshtastic with stand-ins, and a stand-in once defined
meshtastic.MeshtasticException, which the real library does not have: every send error then
crashed the error handler. This test runs in a separate Python process (no stand-ins) and fails
if code uses a library name, class or argument that does not exist.
"""
import ast
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = sorted((ROOT / "dispatcher").glob("*.py")) + [ROOT / "meshtastic_dispatcher.py"]
CANDIDATE_PYTHONS = ["/opt/GuardianBridge/.venv/bin/python", str(ROOT / ".venv" / "bin" / "python"), sys.executable]


def _real_python():
    for py in CANDIDATE_PYTHONS:
        if py and os.path.exists(py):
            ok = subprocess.run([py, "-I", "-c", "import meshtastic.mesh_interface"], capture_output=True, timeout=60)
            if ok.returncode == 0:
                return py
    return None


def _used_names():
    """Attribute chains used on the meshtastic module and modules imported from it."""
    module_attrs, from_imports = set(), set()
    for path in SOURCES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("meshtastic"):
                for alias in node.names:
                    from_imports.add((node.module, alias.name))
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "meshtastic":
                module_attrs.add(node.attr)
    return module_attrs, from_imports


CHECK_SCRIPT = r"""
import importlib, inspect, json, sys
module_attrs, from_imports = json.loads(sys.argv[1])
problems = []
import meshtastic
for attr in module_attrs:
    if not hasattr(meshtastic, attr):
        problems.append(f"meshtastic.{attr} does not exist")
for module, name in from_imports:
    try:
        mod = importlib.import_module(module)
    except Exception as e:
        problems.append(f"cannot import {module}: {e}")
        continue
    if not hasattr(mod, name):
        try:
            importlib.import_module(f"{module}.{name}")
        except Exception:
            problems.append(f"{module}.{name} does not exist")

from meshtastic.mesh_interface import MeshInterface
from meshtastic.node import Node
from meshtastic.protobuf import config_pb2, mesh_pb2, portnums_pb2

def needs(func, *params):
    sig = inspect.signature(func).parameters
    for p in params:
        if p not in sig:
            problems.append(f"{func.__qualname__} has no argument {p!r}")

needs(MeshInterface.sendData, "data", "destinationId", "portNum", "wantAck", "onResponse",
      "onResponseAckPermitted", "channelIndex")
needs(MeshInterface.sendText, "text", "destinationId", "wantAck", "channelIndex")
needs(MeshInterface.sendData, "wantResponse")
from meshtastic.serial_interface import SerialInterface
needs(SerialInterface.__init__, "devPath", "timeout")
needs(Node.getURL, "includeAll")
for name in ("getLongName", "getShortName", "getMyNodeInfo", "close"):
    if not hasattr(MeshInterface, name):
        problems.append(f"MeshInterface.{name} missing")
err = getattr(MeshInterface, "MeshInterfaceError", None)
if err is None:
    problems.append("MeshInterface.MeshInterfaceError missing")
elif err.__name__ != "MeshInterfaceError":
    problems.append(f"library error class is now named {err.__name__}")
for name in ("TEXT_MESSAGE_APP", "PRIVATE_APP"):
    if not hasattr(portnums_pb2.PortNum, name):
        problems.append(f"PortNum.{name} missing")
config_pb2.Config.DeviceConfig.Role.Name(0)
config_pb2.Config.LoRaConfig.RegionCode.Name(0)
config_pb2.Config.LoRaConfig.ModemPreset.Name(0)
# Delivery tracking (dispatcher/messaging.py) relies on how the library hands out reports:
# sendData returns the packet (its id is saved for restarts), the first report removes the
# handler, and _addResponseHandler can register it again for the destination's own ACK.
needs(MeshInterface._addResponseHandler, "requestId", "callback", "ackPermitted")
try:
    import logging
    logging.disable(logging.CRITICAL)
    iface = MeshInterface(noProto=True)
    iface.myInfo = mesh_pb2.MyNodeInfo(my_node_num=4)
    calls = []
    def onAckNak(packet):
        calls.append(packet["from"])
    sent = iface.sendData(b"x", destinationId=5, portNum=portnums_pb2.PortNum.TEXT_MESSAGE_APP,
                          wantAck=True, onResponse=onAckNak, onResponseAckPermitted=True)
    if getattr(sent, "id", None) not in iface.responseHandlers:
        problems.append("sendData no longer returns the packet whose id carries the response handler")
    def routing_from(sender):
        p = mesh_pb2.MeshPacket()
        setattr(p, "from", sender)
        p.to, p.id = 4, 9000 + sender
        p.decoded.portnum = portnums_pb2.PortNum.ROUTING_APP
        p.decoded.request_id = sent.id
        p.decoded.payload = mesh_pb2.Routing(error_reason=mesh_pb2.Routing.Error.NONE).SerializeToString()
        iface._handlePacketFromRadio(p)
    routing_from(4)
    if calls != [4] or sent.id in iface.responseHandlers:
        problems.append(f"relay ACK handling changed: calls={calls}")
    iface._addResponseHandler(sent.id, onAckNak, ackPermitted=True)
    routing_from(5)
    if calls != [4, 5]:
        problems.append(f"re-registered handler did not get the destination's ACK: calls={calls}")
    iface.close()
except Exception as e:
    problems.append(f"delivery report check failed: {e!r}")
limit = mesh_pb2.Constants.DATA_PAYLOAD_LEN
print(json.dumps({"problems": problems, "payload_limit": limit}))
"""


class RealMeshtasticApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.python = _real_python()
        if cls.python is None:
            raise unittest.SkipTest("real meshtastic library not installed")

    def test_dispatcher_uses_only_names_the_library_has(self):
        import json

        module_attrs, from_imports = _used_names()
        result = subprocess.run(
            [self.python, "-I", "-c", CHECK_SCRIPT, json.dumps([sorted(module_attrs), sorted(from_imports)])],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        report = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(report["problems"], [])
        # Our split size plus the 16 bytes encrypted DMs need must fit in one packet.
        text_limit = 200
        src = (ROOT / "dispatcher" / "messaging.py").read_text()
        self.assertIn(f"MESH_TEXT_MAX_BYTES = {text_limit}", src)
        self.assertLessEqual(text_limit + 16, report["payload_limit"])

    def test_modem_settings_match_the_library(self):
        """Airtime pacing reads the radio's LoRa settings; every preset needs an airtime entry."""
        script = (
            "import json, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from meshtastic.protobuf import config_pb2 as cfg, portnums_pb2\n"
            "from dispatcher import airtime\n"
            "lora = cfg.Config.LoRaConfig()\n"
            "names = [cfg.Config.LoRaConfig.ModemPreset.Name(v) for v in cfg.Config.LoRaConfig.ModemPreset.values()]\n"
            "print(json.dumps({'missing_presets': sorted(set(names) - set(airtime.PRESETS)),\n"
            "  'fields': all(hasattr(lora, f) for f in ('use_preset', 'modem_preset', 'spread_factor', 'bandwidth', 'coding_rate')),\n"
            "  'routing': 'ROUTING_APP' in portnums_pb2.PortNum.keys()}))\n"
        )
        import json

        result = subprocess.run([self.python, "-I", "-c", script, str(ROOT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        report = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertEqual(report, {"missing_presets": [], "fields": True, "routing": True})

    def test_scan_finds_library_names(self):
        module_attrs, from_imports = _used_names()
        self.assertIn(("meshtastic.serial_interface", "SerialInterface"), from_imports)
        self.assertNotIn("MeshtasticException", module_attrs)


if __name__ == "__main__":
    unittest.main()
