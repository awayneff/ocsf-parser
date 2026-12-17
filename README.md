# ocsf-parser

Maps log lines to OCSF events using YAML templates.
Currently implemented only for OpenSSH logs.

## Usage

```python
from ocsf_parser.normalizer import normalize

normalize("Failed password for root from 112.95.230.3 port 45378 ssh2")
```

## Layout

- `yaml/openssh.yaml` — event templates and field mappings
- `src/ocsf_parser/normalizer.py` — template matching and normalization
- `src/ocsf_parser/parser.py` — log reader (_not implemented_)
