# WebSec Audit Toolkit — Project Status

Last updated: 2027-01-01

## 1. Project Overview

**Project:** WebSec Audit Toolkit
**Repository:** https://github.com/ariyabrave/websec-audit-toolkit
**Package:** websec-audit-toolkit
**Python module:** websec_audit
**CLI command:** websec
**License:** MIT

WebSec Audit Toolkit is a modular Python-based tool for web application
security assessment and defensive security auditing.

The objective is to develop a reliable, practical, extensible, and
well-tested toolkit for authorized security assessments.

The project prioritizes:

- Accuracy and reliability.
- Clear and actionable security findings.
- Modular architecture.
- Responsible and authorized security testing.
- Good documentation.
- Automated testing.
- Maintainable code.

## 2. Development Environment

Current development environment:

- Operating system: Ubuntu
- Python: 3.14.4
- Virtual environment: `.venv`
- Editor: Visual Studio Code
- HTTP library: HTTPX
- CLI framework: Typer
- Terminal reporting: Rich
- Testing framework: pytest
- Build system: setuptools

Main dependencies:

- httpx >= 0.27
- typer >= 0.12
- rich >= 13.8

Development dependency:

- pytest >= 8

Python requirement declared by the project: >= 3.10.

## 3. Local Repository

Project directory:

`~/Hacking/personal/Coding Projects/websec-audit-toolkit`

Source directory:

`src/websec_audit/`

Tests directory:

`tests/`

## 4. Current Architecture and Features

### CLI

The project provides the following command structure:

`websec scan TARGET`

JSON output can be requested using:

`websec scan TARGET --json output.json`

The CLI currently supports target normalization, including:

- Adding HTTPS when a scheme is omitted.
- Preserving HTTP and HTTPS schemes.
- Removing trailing slashes.
- Stripping surrounding whitespace.
- Rejecting unsupported schemes.
- Rejecting empty targets.

### HTTP Client

The HTTP client is implemented in:

`src/websec_audit/http_client.py`

Current behavior:

- Performs HTTP GET requests.
- Uses HTTPX.
- Follows redirects automatically.
- Uses a 10-second timeout.
- Sends a custom User-Agent.
- Handles timeout exceptions.
- Handles connection and request errors.
- Handles excessive redirects separately through FetchError.
- Returns HTTP error responses such as 404 instead of treating them
  as transport exceptions.

### Security Headers

The toolkit currently checks security-related HTTP response headers.

Existing checks include:

- Content-Security-Policy
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy
- Strict-Transport-Security

The HSTS check is appropriately skipped for plain HTTP.

Findings include structured information, unique identifiers,
severity, and evidence.

### TLS

The project includes TLS information collection.

Current tests cover:

- Skipping TLS checks for plain HTTP.
- Including TLS information in JSON reports.
- Recording TLS errors in JSON reports.

### Reporting

The project supports:

- Structured findings.
- Terminal reporting using Rich.
- Finding summaries.
- JSON report generation.
- Writing JSON reports to disk.

## 5. Current Test Status

Last verified: 2027-01-01

Command:

`python -m pytest -v`

Result:

**25 tests passed.**

Test modules:

- `tests/test_cli.py`
- `tests/test_headers.py`
- `tests/test_http_client.py`
- `tests/test_json_report.py`
- `tests/test_reporting.py`
- `tests/test_scanner.py`
- `tests/test_tls.py`
- `tests/test_tls_json.py`

HTTP client tests currently cover:

1. Successful responses.
2. Redirect following.
3. Timeout handling.
4. Connection error handling.
5. HTTP error responses.
6. Excessive redirect handling.

The test suite uses mocked HTTP transports where appropriate,
avoiding unnecessary external network dependencies.

## 6. Git Status and Recent History

Current development branch:

`test/http-client-coverage`

Latest relevant commits:

- `4b42d3d` — fix: handle too many redirects accurately
- `d6c5ad1` — test: add HTTP client behavior coverage
- `c74a0b6` — Update CONTRIBUTING.md

The two latest commits cover HTTP client testing and redirect
exception handling.

The implementation and test changes have been committed locally.

GitHub synchronization must be verified separately.

## 7. Known Limitations and Outstanding Work

The project is still under active development.

Areas requiring further investigation:

### HTTP Client Security

- Redirect security and cross-origin redirects.
- Redirects to internal or otherwise sensitive network destinations.
- URL validation and normalization.
- Scheme handling.
- Safe handling of malformed or unusual targets.
- Configurable and predictable request behavior.

Redirect restrictions must be designed carefully so that legitimate
authorized assessments and local testing environments remain usable.

Do not introduce simplistic hostname restrictions without first
examining the requirements and threat model.

### Security Checks

Potential future improvements:

- More detailed security-header value validation.
- Cookie security analysis.
- CORS configuration analysis.
- DNS-related checks.
- Information disclosure detection.
- Additional API security checks.

### Reliability

Further work is needed on:

- Edge cases.
- Error handling.
- HTTP response handling.
- Consistent result structures.
- Test coverage.
- Compatibility across supported Python versions.

These are planned investigation areas, not claims that the features
have already been implemented.

## 8. Development Roadmap

Recommended next milestones:

### Milestone 1 — HTTP Client Hardening

- Review redirect behavior.
- Investigate cross-origin redirects.
- Investigate redirects to private and internal network destinations.
- Review URL validation.
- Improve HTTP client test coverage.
- Document intended behavior.

### Milestone 2 — URL Validation

- Validate URL structure.
- Handle malformed URLs.
- Handle unsupported schemes.
- Review hostname and port parsing.
- Add comprehensive tests.

### Milestone 3 — Security Header Improvements

- Validate header values, not just their presence.
- Improve evidence and finding descriptions.
- Add edge-case tests.

### Milestone 4 — Additional Security Modules

Evaluate and implement additional modules individually:

- Cookie security.
- CORS.
- DNS security.
- Information disclosure.
- API security checks.

### Milestone 5 — Architecture and Reliability

- Review module boundaries.
- Improve exception consistency.
- Review configuration.
- Expand test coverage.
- Check Python version compatibility.

### Milestone 6 — Documentation and Release Preparation

- Improve README documentation.
- Add practical usage examples.
- Document limitations.
- Review installation instructions.
- Verify GitHub Actions.
- Prepare a stable release.

## 9. Development Workflow and Rules

The following practices should be maintained:

1. Work on dedicated Git branches for individual changes.
2. Understand existing code before modifying it.
3. Prefer small, focused changes.
4. Provide complete replacement files when editing existing files.
5. Explain terminal commands and their expected results.
6. Add tests for new behavior and bug fixes.
7. Run the complete test suite before committing.
8. Run `git diff --check` before committing.
9. Review changes before committing.
10. Use meaningful commit messages.
11. Avoid unnecessary dependencies.
12. Preserve compatibility with the declared Python requirement.
13. Keep security testing authorized and non-destructive.
14. Do not implement security restrictions without considering
    legitimate assessment use cases.

### Standard verification commands

Run the full test suite:

`python -m pytest -v`

Check whitespace errors:

`git diff --check`

Check working tree:

`git status`

Inspect recent commits:

`git log --oneline -5`

## 10. Instructions for Resuming Development

When continuing this project in a new ChatGPT conversation:

1. Read this file first.
2. Inspect the current Git branch.
3. Inspect the latest commits.
4. Check whether the working tree is clean.
5. Run the test suite.
6. Inspect relevant source files before proposing changes.
7. Continue from the next unfinished milestone.

Do not assume the repository is identical to the state described here.
Verify the actual local Git state before making modifications.

### Immediate Next Task

Review HTTP redirect security and URL validation.

Start by inspecting:

- `src/websec_audit/http_client.py`
- `src/websec_audit/cli.py`
- `src/websec_audit/scanner.py`
- `tests/test_http_client.py`
- `tests/test_cli.py`

Understand the current architecture before changing implementation.

The objective is to improve security without breaking legitimate
authorized scanning workflows.
