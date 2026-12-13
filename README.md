# RemoteFraudApps

This repository provides core feature extraction code for offline static analysis of Android financial fraud applications. Security-sensitive implementation details are withheld to reduce misuse and evasion risks.

## Usage

Requires Python 3.10 or later.

```bash
python -m pip install -e .
python examples/static_analysis_example.py
```

For analysis of existing decompiled Android artifacts, see [analysis documentation](docs/analysis.md).

## Data availability

Aggregate statistics are provided in [dataset/](dataset/). Sample-level data and associated research artifacts are available upon reasonable request, subject to review for research purposes. See [data access instructions](dataset/README.md).
