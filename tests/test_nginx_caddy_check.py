from ops_nginx_caddy_check import lint_text
from ops_nginx_caddy_check.cli import main

BAD = """server {
    listen 80;
    server_name example.com;
    location /api/ {
        proxy_pass http://127.0.0.1:9000;
    }
    location /api/ {
        proxy_pass http://127.0.0.1:9001;
    }
    location /redir/ {
        return 302 https://other.example.net$request_uri;
    }
}
server {
    listen 80;
    server_name example.com;
}
"""

GOOD = """server {
    listen 443 ssl;
    server_name app.example.com;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_read_timeout 30s;
        proxy_connect_timeout 5s;
        proxy_send_timeout 30s;
    }
}
"""


def rules(text):
    return {f.rule for f in lint_text(text)}


def test_bad_config():
    found = rules(BAD)
    assert "duplicate_location" in found
    assert "duplicate_server_name" in found
    assert "missing_proxy_timeouts" in found
    assert "open_redirect_risk" in found


def test_good_config():
    found = rules(GOOD)
    assert found == set()


def test_cli(tmp_path, capsys):
    conf = tmp_path / "site.conf"
    conf.write_text(BAD)
    assert main([str(conf), "--format", "json", "--fail-on-findings"]) == 1
    assert '"rule"' in capsys.readouterr().out
