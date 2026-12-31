```markdown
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

## Running tests

```bash
pytest
```

## Submitting changes

1. Fork the repo and create a branch: `git checkout -b feat/your-feature`
2. Make your change, add tests if applicable
3. Run `pytest` and make sure everything passes
4. Open a Pull Request describing **what** and **why**

## What we welcome

- New security header checks (see `src/websec_audit/` for existing examples)
- Bug fixes with a reproducible test case
- Documentation improvements
- Test coverage improvements

## What to avoid

- Changes that break the "authorized testing only" scope
- Large refactors without a prior issue discussion
```

Then `pip install -e ".[dev]"` works as documented. If you already have this, verify it's correct.
