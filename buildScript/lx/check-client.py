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

# HD2 checks the reference and the complete exit/DNS policy before startup.
hd = {"helper": "temp", "timeout": "10s", "on_failure": "stop", "probe_dns": "10.80.0.2"}
dns = {"type": "udp", "tag": "inner", "server": hd["probe_dns"], "detour": "fixture"}
hd_cases = [
    ({}, {}, {}, {}, None),
    ({}, {}, {"use_http2": True}, {}, None),
    ({}, {}, idle, {}, None),
    ({"timeout": "31s"}, {}, {}, {}, "timeout"),
    ({"helper": "missing"}, {}, {}, {}, "helper"),
    ({"on_failure": "direct"}, {}, {}, {}, "on_failure"),
    ({}, {"detour": "temp"}, {}, {}, "detour"),
    ({}, lazy, {}, {}, "lazy"),
    ({}, {"system": True}, {}, {}, "userspace"),
    ({}, {"transport": "proton_tcp"}, {}, {}, "WireGuard"),
    ({}, {"peers": endpoint["peers"] * 2}, {}, {}, "one plain"),
    ({}, {"peers": [endpoint["peers"][0] | {"address": "peer.invalid"}]}, {}, {}, "IPv4"),
    ({}, {"peers": [endpoint["peers"][0] | {"reserved": [1, 2, 3]}]}, {}, {}, "reserved"),
    ({}, {}, {"auto_http2": True}, {}, "helper"),
    ({}, {}, {"detour": "fixture"}, {}, "helper"),
    ({}, {}, {}, {"dns": {}}, "DNS"),
    ({}, {}, {}, {"dns": {"servers": [dns | {"detour": "temp"}]}}, "DNS"),
    ({}, {}, {}, {"route": {"final": "temp"}}, "route.final"),
    ({}, {}, {}, {"route": {"final": "fixture", "rules": [{"network": "udp", "outbound": "temp"}]}}, "route rules"),
    ({}, {}, {}, {"experimental": {"nf_managed_wireguard_limit": 1}}, "budget"),
]
for index, (settings, wg, helper, extra, error) in enumerate(hd_cases):
    profile = {
        "endpoints": [endpoint | wg | {"nf_handshake_detour": hd | settings}],
        "outbounds": [masque | helper | {"tag": "temp"}],
        "route": {"final": "fixture"},
        "dns": {"servers": [dns]},
    } | extra
    result = subprocess.run([sys.argv[1], "check", "-c", "stdin"], input=json.dumps(profile),
                            text=True, capture_output=True, timeout=15)
    if (result.returncode == 0) != (error is None) or (error and error not in result.stdout + result.stderr):
        raise SystemExit(f"HD2 case {index} failed, expected {error!r}")
print(f"Passed {len(hd_cases)} HD2 configuration checks")
