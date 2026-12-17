# src/ocsf_parser/parser.py

import pandas as pd

from ocsf_parser.normalizer import normalize
from ocsf_parser.to_json import to_json


if __name__ == "__main__":
    openssh_test_logs_url = "https://raw.githubusercontent.com/logpai/loghub/refs/heads/master/OpenSSH/OpenSSH_2k.log_structured.csv"
    df = pd.read_csv(openssh_test_logs_url)
    logs = df["Content"].tolist()

    normalized = []
    for log in logs:
        normalized.append(normalize(log))

    to_json(normalized, file_path="_json/openssh_normalized.json")
