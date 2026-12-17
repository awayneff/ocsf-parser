# OCSF Parser

Maps log lines to OCSF events using YAML templates.
Currently implemented only for OpenSSH logs.

The tests are bundled – 11 "golden" pairs and 11 normalized events against OCSF official validate API.

## Usage

### Single normalization
```python
from ocsf_parser.normalizer import normalize

normalize("Failed password for root from 112.95.230.3 port 45378 ssh2")
```

### Batched normalization
```python
openssh_logs_url = "..."
df = pd.read_csv(openssh_logs_url)
logs = df["Content"].tolist()

normalized = []
for log in logs:
    normalized.append(normalize(log))
```

### Save normalized events to json
```python
from ocsf_parser.to_json import to_json

to_json(normalized, file_path="_json/openssh_normalized.json")
```

## Layout

- `yaml/openssh.yaml` — event templates and field mappings
- `src/ocsf_parser/normalizer.py` — template matching and normalization
- `src/ocsf_parser/parser.py` — log reader (_not implemented_)

## Things to keep in mind
The time field is not being parsed if not specified explicitly on normalize() call.