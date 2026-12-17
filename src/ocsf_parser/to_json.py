# src/ocsf_parser/to_json.py
import json


def to_json(data: dict[str, any], *, file_path: str) -> None:
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
