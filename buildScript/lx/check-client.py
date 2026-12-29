"""Check opt-in configuration with the actual CLI. No server is started."""

import base64
import json
import subprocess
import sys


def key(value):
    return base64.b64encode(bytes([value]) + bytes(31)).decode()


endpoint = {
    "type": "wireguard",
    "tag": "fixture",
    "private_key": key(9),
    "address": ["10.80.0.1/32"],
    "peers": [
        {
            "address": "127.0.0.1",
            "port": 4444,
            "public_key": key(17),
            "allowed_ips": ["10.80.0.2/32"],
        }
    ],
}
lazy = {"nf_lazy_build": True}
client = lazy | {"nf_managed_client": True}
suspend = client | {"nf_idle_suspend": "3m"}
teardown = suspend | {"nf_idle_teardown": "15m"}
cases = [
    ({}, None, None),
    (lazy, 1, None),
    (client, None, None),
    (suspend, None, None),
    (teardown, 1, None),
    (teardown, 0, None),
    (suspend, 2, "nf_idle_teardown"),
    (client | {"nf_idle_teardown": "5m"}, None, "nf_idle_suspend"),
    (lazy | {"nf_idle_suspend": "1m"}, None, "nf_managed_client"),
    (teardown | {"listen_port": 1234}, 1, "nf_lazy_build"),
    (teardown | {"transport": "proton_tcp"}, 1, "nf_lazy_build"),
    # The existing CLI normalizes an empty Amnezia object to no settings.
    (lazy | {"amnezia": {}}, None, None),
    (teardown | {"amnezia": {"jc": 1, "jmin": 15, "jmax": 50}}, 1, "nf_lazy_build"),
    (teardown | {"nf_awg_adaptive_recovery": True}, 1, "nf_lazy_build"),
    (teardown | {"nf_idle_suspend": "-1s"}, 1, "nf_idle_suspend"),
    (teardown | {"nf_unknown": True}, 1, "nf_unknown"),
]
for index, (options, limit, error) in enumerate(cases):
    config = {"endpoints": [endpoint | options]}
    if limit is not None:
        config["experimental"] = {"nf_managed_wireguard_limit": limit}
    result = subprocess.run(
        [sys.argv[1], "check", "-c", "stdin"],
        input=json.dumps(config),
        text=True,
        capture_output=True,
        timeout=15,
    )
    output = result.stdout + result.stderr
    if (result.returncode == 0) != (error is None) or (error and error not in output):
        raise SystemExit(f"case {index} failed, expected {error!r}, got {output}")
print(f"Passed {len(cases)} WireGuard configuration checks")


# Ephemeral, unregistered fixture keys. The CLI checks configuration only.
def p256_key(public):
    private = subprocess.check_output(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"])
    command = ["openssl", "ec", "-outform", "DER"]
    if public:
        command.append("-pubout")
    der = subprocess.check_output(command, input=private, stderr=subprocess.PIPE)
    return base64.b64encode(der).decode()


masque = {
    "type": "masque",
    "tag": "fixture",
    "address": "192.0.2.1",
    "port": 443,
    "credentials": {"private_key": p256_key(False), "public_key": p256_key(True), "ipv4": "192.0.2.2"},
}
managed = {"nf_managed_client": True}
idle = managed | {"nf_idle_suspend": "3m", "nf_idle_teardown": "15m"}
masque_cases = [
    ({}, None),
    ({"use_http2": True}, None),
    (managed, None),
    (idle, None),
    (idle | {"use_http2": True}, None),
    ({"nf_idle_suspend": "3m"}, "nf_managed_client"),
    (managed | {"nf_idle_teardown": "1m"}, "nf_idle_suspend"),
    (idle | {"system": True}, "nf_managed_client"),
    (idle | {"use_l4_proxy": True}, "nf_managed_client"),
    (idle | {"auto_http2": True}, "nf_managed_client"),
    (idle | {"detour": "bottom"}, "nf_managed_client"),
    (idle | {"nf_unknown": True}, "nf_unknown"),
]
for index, (options, error) in enumerate(masque_cases):
    result = subprocess.run(
        [sys.argv[1], "check", "-c", "stdin"],
        input=json.dumps({"outbounds": [masque | options, {"type": "direct", "tag": "bottom"}]}),
        text=True,
        capture_output=True,
        timeout=15,
    )
    if (result.returncode == 0) != (error is None) or (error and error not in result.stdout + result.stderr):
        raise SystemExit(f"MASQUE case {index} failed, expected {error!r}")
print(f"Passed {len(masque_cases)} MASQUE configuration checks")
