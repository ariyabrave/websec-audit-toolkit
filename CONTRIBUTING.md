# Contributing to WebSec Audit Toolkit

Thanks for your interest! Here's how to get started.

## Development setup

```bash
git clone https://github.com/ariyabrave/websec-audit-toolkit.git
cd websec-audit-toolkit
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"     # adjust if you have a dev extra
```
Running tests
```bash

pytest
