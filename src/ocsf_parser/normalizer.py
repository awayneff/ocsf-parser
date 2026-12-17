# src/ocsf_parser/classifier.py

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime

import yaml

with open("yaml/openssh.yaml", "r", encoding="utf-8") as f:
    openssh_yaml = yaml.safe_load(f)["events"]

EXTRACTORS = {
    "username": lambda v: v.strip(),
    "ip": lambda v: str(ipaddress.ip_address(v.strip())),
    "port": lambda v: int(v),
    "hostname": lambda v: v.strip().rstrip("."),
    "int": lambda v: int(v),
    "text": lambda v: v.strip(),
}


@dataclass
class SSHMapResult:
    event_id: str
    event_template: str
    class_uid: int
    category_uid: int
    activity_id: int


@dataclass
class SSHInOCSF:
    event_id: str
    event_template: str
    class_uid: int
    category_uid: int
    activity_id: int
    type_uid: int
    actor_user_name: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    message: str | None = None


def event_template_to_regex(tmpl: str) -> re.Pattern:
    parts = re.split(r"<\*>", tmpl)
    pattern = r"^" + r"(.+?)".join(re.escape(p) for p in parts) + r"$"
    return re.compile(pattern)


def extract_specs():
    specs = {}
    for eid, spec in openssh_yaml.items():
        specs[eid] = {**spec, "regex": event_template_to_regex(spec["event_template"])}
    return specs


def extract_slots(spec: dict, groups: tuple) -> dict:
    out = {}
    for slot in spec.get("slots", []):
        raw = groups[slot["index"]]
        try:
            out[slot["to"]] = EXTRACTORS[slot["type"]](raw)
        except (ValueError, KeyError):
            continue
    return out


def set_path(d: dict, path: str, value):
    keys = path.split(".")
    for k in keys[:-1]:
        d = d.setdefault(k, {})
    d[keys[-1]] = value


def match_event(content: str):
    for eid, spec in extract_specs().items():
        m = spec["regex"].match(content)
        if m:
            return eid, spec, m.groups()
    return None, None, None


def normalize(content: str, event_time: datetime | None = None) -> dict | None:
    _eid, spec, groups = match_event(content)
    if spec is None:
        return None

    class_uid = int(spec["class_uid"])
    activity_id = int(spec["activity_id"])

    event = {
        "class_uid": class_uid,
        "category_uid": int(spec["category_uid"]),
        "activity_id": activity_id,
        "type_uid": class_uid * 100 + activity_id,
        "time": int((event_time or datetime.now(UTC)).timestamp() * 1000),
        "message": content,
        "metadata": {
            "version": "1.10.0",
            "product": {"name": "openssh-normalizer"},
        },
    }

    for k, v in extract_slots(spec, groups).items():
        set_path(event, k, v)

    return event


if __name__ == "__main__":
    tests = [
        "Invalid user webmaster from 173.234.31.186",
        "Failed password for root from 112.95.230.3 port 45378 ssh2",
        "Received disconnect from 52.80.34.196: 11: Bye Bye [preauth]",
    ]

    for t in tests:
        eid, spec, groups = match_event(t)
        print(f"{t!r} -> {eid} {spec['event_template'] if spec else None} {groups}")
        if spec:
            print("  OCSF:", normalize(t))
