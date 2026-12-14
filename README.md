# ops-nginx-caddy-check

Reverse-proxy config linter catching open redirects, duplicate routes, and missing timeouts.
Built with Python for DevOps, observability, and release operations, it is designed to run locally and be exercised entirely offline in tests.

## Problem

Proxy configs fail open: duplicate locations silently shadow routes, proxy_pass without timeouts hangs workers, and redirects embedding `$request_uri` become open redirects. This linter flags those patterns.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Lint an nginx config:

```bash
ops-nginx-caddy-check /etc/nginx/conf.d/site.conf --fail-on-findings
```

3. Lint a directory as JSON:

```bash
ops-nginx-caddy-check ./nginx --format json
```

## Architecture

Checks cover duplicate `location` and `server_name` values, proxy destinations lacking `proxy_*_timeout` directives, redirects embedding request data or fixed external hosts, weak TLS protocols, `try_files` without `$uri`, and plain-HTTP default servers.

## Usage

```python
from ops_nginx_caddy_check import lint_file

for finding in lint_file("site.conf"):
    print(finding.rule, finding.message)
```

CLI flags: positional `paths` (files or directories), `--format {text,json}`, and `--fail-on-findings`.

## License

Apache-2.0. See [LICENSE](LICENSE).
