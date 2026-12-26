"""Read-only rc.8 reference for differential tests and the observer cost benchmark.
Never included in the installer. No worker, network writes or listener.
"""

import re

import game_state

IFACE = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}")


def program(table, paths, iface, loopback=False, devices=()):
    """Match the receiving socket at input and the final output device after rerouting."""
    if (
        not re.fullmatch(r"[a-zA-Z0-9_]{1,60}", table)
        or any(not game_state.valid_path(path, 15) for path, _ in paths.values())
        or len(devices) > 8
        or any(not IFACE.fullmatch(name) for name in devices)
    ):
        raise ValueError("invalid scope or interface")
    text = [f"table inet {table}", f"delete table inet {table}", f"table inet {table} {{"]
    indexed = sorted(enumerate(sorted(paths.items())), key=lambda pair: -pair[1][1][0].count("/"))
    # socket cgroupv2 is available at OUTPUT. After a reroute, OUTPUT can
    # still report the original device. Carry only a short-lived connection
    # ID in our own bounded set and count the chosen device at POSTROUTING.
    # No address, port, payload or packet/connection mark is stored or changed.
    for index, _ in indexed:
        # Listing named counters avoids resolving the entire cgroup hierarchy
        # and serialising connection sets on every sample.
        counters = ["rx", "tx", "wan", "other", *(f"dev{i}_" for i in range(len(devices)))]
        for field in counters:
            text.append(f" counter {field}{index} {{ }}")
        text.append(f" set seen{index} {{ typeof ct id; flags dynamic,timeout; size 4096; timeout 4s; }}")
        text.append(f" chain ports{index} {{")
        if IFACE.fullmatch(iface):
            text.append(f'  oifname "{iface}" counter name "wan{index}" return')
        for slot, device in enumerate(devices):
            text.append(f'  oifname "{device}" counter name "dev{slot}_{index}" return')
        text.append(f'  counter name "other{index}"')
        text.append(" }")
    for direction, hook, dev in [
        ("rx", "input", "iifname"),
        ("tx", "output", "oifname"),
        ("ports", "postrouting", "oifname"),
    ]:
        text += [
            f" chain {direction} {{",
            f"  type filter hook {hook} priority filter + 20; policy accept;",
        ]
        if not loopback:
            text.append(f'  {dev} "lo" return')
        for index, (_, (path, _)) in indexed:
            if direction == "ports":
                text.append(f"  ct id @seen{index} goto ports{index}")
                continue
            match = f'socket cgroupv2 level {len(path.split("/"))} "{path}"'
            if direction == "tx":
                text.append(f"  {match} ct id != 0 update @seen{index} {{ ct id timeout 4s }}")
            text.append(f'  {match} counter name "{direction}{index}" return')
        text.append(" }")
    return "\n".join([*text, "}", ""])


def counters(doc, paths, *, devices=None):
    names = sorted(paths)
    readings = {name: {} for name in names}
    for record in doc.get("nftables", []):
        rule = record.get("rule", {})
        counter = record.get("counter", {})
        label = counter.get("name") or rule.get("comment", "")
        key = re.fullmatch(r"(rx|tx|wan|other|dev[0-7]_)([0-9]+)", label)
        if not key or int(key[2]) >= len(names):
            continue
        if "bytes" not in counter:
            counter = next(
                (x["counter"] for x in rule.get("expr", []) if isinstance(x.get("counter"), dict)), {}
            )
        if "bytes" in counter:
            readings[names[int(key[2])]][key[1]] = int(counter["bytes"])
    if devices is not None:
        required = {"rx", "tx", "wan", "other", *(f"dev{i}_" for i in range(len(devices)))}
        if any(not required.issubset(fields) for fields in readings.values()):
            raise ValueError("Отсутствуют счётчики группы. Повторяю подключение.")
    return readings
