import io
import json

import pytest

from conftest import FAKE_AWS, FAKE_GITHUB, FAKE_SLACK


def run(hook, payload):
    out, err = io.StringIO(), io.StringIO()
    assert hook.main(io.StringIO(json.dumps(payload)), out, err) == 0
    text = out.getvalue()
    return (json.loads(text) if text else None), err.getvalue()


def replacement(result):
    assert result is not None
    spec = result["hookSpecificOutput"]
    assert spec["hookEventName"] == "PostToolUse"
    return spec["updatedToolOutput"]


TOOL_SHAPES = {
    "Bash": lambda s: {"stdout": f"key={s}\n", "stderr": "", "interrupted": False, "isImage": False},
    "Read": lambda s: {"type": "text", "file": {"filePath": "/tmp/x.env", "content": f"AWS_KEY={s}\n",
                                                "numLines": 1, "startLine": 1, "totalLines": 1}},
    "Grep": lambda s: {"mode": "content", "numFiles": 1, "filenames": ["x.env"],
                       "content": f"x.env:1:{s}", "numLines": 1},
    "WebFetch": lambda s: {"bytes": 100, "code": 200, "codeText": "OK", "result": f"token {s}",
                           "durationMs": 5, "url": "https://example.com/"},
    "mcp__example__read": lambda s: [{"type": "text", "text": f"secret: {s}"}],
}


@pytest.mark.parametrize("tool", sorted(TOOL_SHAPES))
@pytest.mark.parametrize("secret", [FAKE_AWS, FAKE_GITHUB, FAKE_SLACK])
def test_each_tool_shape_is_redacted(hook, tool, secret):
    original = TOOL_SHAPES[tool](secret)
    result, _ = run(hook, {"tool_name": tool, "tool_response": original})
    value = replacement(result)
    assert hook.same_shape(original, value)
    dumped = json.dumps(value)
    assert secret not in dumped
    assert "[redacted: " in dumped


def test_mcp_string_output_is_redacted(hook):
    result, _ = run(hook, {"tool_name": "mcp__example__get", "tool_response": f"value {FAKE_AWS}"})
    value = replacement(result)
    assert isinstance(value, str) and FAKE_AWS not in value and "[redacted: " in value


@pytest.mark.parametrize("tool", sorted(TOOL_SHAPES))
def test_no_match_passes_output_through(hook, tool):
    result, err = run(hook, {"tool_name": tool, "tool_response": TOOL_SHAPES[tool]("nothing secret here")})
    assert result is None
    assert err == ""


def test_other_tools_are_ignored(hook):
    result, _ = run(hook, {"tool_name": "Write", "tool_response": {"content": FAKE_AWS}})
    assert result is None


def test_image_output_is_skipped(hook):
    result, _ = run(hook, {"tool_name": "Read", "tool_response": {"type": "image", "file": {"base64": FAKE_AWS}}})
    assert result is None


def test_bad_stdin_prints_nothing(hook):
    out, err = io.StringIO(), io.StringIO()
    assert hook.main(io.StringIO("not json"), out, err) == 0
    assert out.getvalue() == ""


class ShapeChangingShapes:
    """Pretends redaction turned a string into a list."""

    @staticmethod
    def redact_text(text):
        return ([text], ["fake-rule"]) if "secret" in text else (text, [])


def test_wrong_shape_is_not_returned(hook, monkeypatch):
    original = TOOL_SHAPES["Bash"]("secret " + FAKE_AWS)
    value, rules, status = hook.updated_output({"tool_name": "Bash", "tool_response": original},
                                               shapes=ShapeChangingShapes)
    assert status == "wrong-shape"
    assert hook.same_shape(original, value)
    assert value["stdout"] == hook.WITHHELD

    monkeypatch.setattr(hook, "_shapes", lambda: ShapeChangingShapes)
    result, err = run(hook, {"tool_name": "Bash", "tool_response": original})
    returned = replacement(result)
    assert returned["stdout"] == hook.WITHHELD
    assert FAKE_AWS not in json.dumps(returned)
    assert "changed shape" in err


def test_crash_fails_closed(hook, monkeypatch):
    def boom():
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(hook, "_shapes", boom)
    original = TOOL_SHAPES["Read"](FAKE_AWS)
    result, err = run(hook, {"tool_name": "Read", "tool_response": original})
    value = replacement(result)
    assert hook.same_shape(original, value)
    assert value["file"]["content"] == hook.WITHHELD
    assert value["file"]["filePath"] == hook.WITHHELD
    assert value["file"]["numLines"] == 1
    assert FAKE_AWS not in json.dumps(value)
    assert "withheld" in err


def test_log_is_off_by_default(hook, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    run(hook, {"tool_name": "Bash", "tool_response": TOOL_SHAPES["Bash"](FAKE_AWS)})
    assert list(tmp_path.iterdir()) == []


def test_log_holds_rule_ids_not_matched_text(hook, tmp_path, monkeypatch):
    path = tmp_path / "redactions.jsonl"
    monkeypatch.setenv("GITLEAKS_REDACT_LOG", str(path))
    run(hook, {"tool_name": "Bash", "tool_response": TOOL_SHAPES["Bash"](FAKE_AWS), "session_id": "s1"})
    text = path.read_text()
    assert FAKE_AWS not in text
    rec = json.loads(text)
    assert rec["tool"] == "Bash" and rec["status"] == "redacted" and rec["rules"]


def test_shapes_pin_gitleaks_version(shapes):
    assert shapes.VERSION == "v8.30.1"


def context(result):
    assert result is not None
    return result["hookSpecificOutput"]["additionalContext"]


def test_redaction_tells_the_model(hook):
    result, _ = run(hook, {"tool_name": "Bash", "tool_response": TOOL_SHAPES["Bash"](FAKE_AWS)})
    text = context(result)
    assert "replaced 1 secret value(s) in this Bash output" in text
    assert "aws-access-key" in text
    assert "Do not try to recover" in text
    assert "Do not write the redacted text back to a file" in text
    assert "Tell the user which tool call exposed a secret" in text
    assert FAKE_AWS not in text


def test_withheld_output_tells_the_model(hook, monkeypatch):
    def boom():
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(hook, "_shapes", boom)
    result, _ = run(hook, {"tool_name": "Read", "tool_response": TOOL_SHAPES["Read"](FAKE_AWS)})
    text = context(result)
    assert "failed while scanning this Read output" in text
    assert "It may hold no secret" in text
    assert "exposed a secret" not in text


def test_notice_error_falls_back(hook, monkeypatch):
    def broken(*_):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(hook, "notice", broken)
    result, _ = run(hook, {"tool_name": "Bash", "tool_response": TOOL_SHAPES["Bash"](FAKE_AWS)})
    assert context(result) == hook.NOTICE_FALLBACK
    assert FAKE_AWS not in json.dumps(result)


def test_clean_output_adds_no_context(hook):
    result, _ = run(hook, {"tool_name": "Bash", "tool_response": TOOL_SHAPES["Bash"]("nothing here")})
    assert result is None


FAKE_PW = "Zr8Kq2" + "Lm9Vx4Tn7Wp3Bd"


@pytest.mark.parametrize("url", [
    f"postgresql://aptible:{FAKE_PW}@db-1.example.internal:5432/db",
    f"DATABASE_URL=postgres://app_user:{FAKE_PW}@10.0.0.5/app",
    f"REDIS_URL=redis://:{FAKE_PW}@redis.example.internal:6379",
    f"amqps://guest:{FAKE_PW}@mq.example.internal/vhost",
    f'{{"url": "mysql://root:{FAKE_PW}@db:3306/x"}}',
    f"postgres://u:ab/{FAKE_PW}+/=@host/db",
    f"postgres://u:{FAKE_PW}@x@host/db",
    f"postgres://u:ab@cd{FAKE_PW}@host/db",
    f"postgres://u:{FAKE_PW}@/db?host=/var/run/pg",
    f"redis://:{FAKE_PW}@/tmp/redis.sock",
    f"mongodb+srv://u:{FAKE_PW}@cluster0.example.net",
    f"postgres://u:{FAKE_PW}@[::1]:5432/db",
    f"postgres://app:${FAKE_PW}@db/app",
    f"postgres://app:{{{FAKE_PW}@db/app",
    f'{{"url":"postgres:\\/\\/u:{FAKE_PW}@h\\/db"}}',
])
def test_connection_string_password_is_redacted(shapes, url):
    text, rules = shapes.redact_text(url)
    assert FAKE_PW not in text
    assert "connection-string-password" in rules
    assert "@" in text


@pytest.mark.parametrize("line", [
    f"DBS=postgres://u:${{A}}@h1/db,postgres://u:{FAKE_PW}@h2/db",
    f"postgres://u:${{A}}@h1;postgres://u:{FAKE_PW}@h2",
    f"postgres://u:pw1secret@h1/db,postgres://u2:{FAKE_PW}@h2/db",
])
def test_second_url_on_a_line_is_checked(shapes, line):
    text, _ = shapes.redact_text(line)
    assert FAKE_PW not in text
    assert "@h2" in text and "h1" in text


@pytest.mark.parametrize("url", ["redis://:83920@redis.internal:6379", "postgres://app:83920@db/app"])
def test_short_numeric_password_is_redacted(shapes, url):
    text, rules = shapes.redact_text(url)
    assert "83920" not in text and "connection-string-password" in rules


def test_password_with_at_signs_is_fully_redacted(shapes):
    text, _ = shapes.redact_text(f"postgres://u:{FAKE_PW}@x@host/db")
    assert text == "postgres://u:[redacted: connection-string-password]@host/db"


@pytest.mark.parametrize("placeholder", [
    "postgres://postgres:postgres@localhost:5432/app",
    "postgres://user:password@localhost/app",
    "postgres://app:${DB_PASSWORD}@db/app",
    "postgresql://{user}:{password}@{host}:{port}/{db}",
    "postgres://u:****@db/app",
    "postgres://u:xxx@db/app",
    "postgres://u:changeme@db/app",
    "postgresql://user:<password>@host",
    "postgres://app:$DB_PASSWORD@db/app",
    "postgres://app:{{ db_password }}@db/app",
    "postgres://app:%(password)s@db/app",
    "postgres://u:[redacted: generic-api-key]@db/app",
])
def test_placeholder_passwords_pass(shapes, placeholder):
    text, rules = shapes.redact_text(placeholder)
    assert text == placeholder and "connection-string-password" not in rules


def test_connection_string_keeps_user_and_host(shapes):
    text, _ = shapes.redact_text(f"postgresql://aptible:{FAKE_PW}@db-1.example.internal:5432/db")
    assert text == "postgresql://aptible:[redacted: connection-string-password]@db-1.example.internal:5432/db"


@pytest.mark.parametrize("plain", [
    "https://example.com/path?a=1",
    "https://user@example.com/repo.git",
    "ssh://git@github.com:22/org/repo.git",
    "see http://example.com:8080/ for details",
    "curl http://host:8080?next=a@b.com",
    "http://example.com:8080#frag@x",
    "GET http://api:9000;user=a@b.com",
    "http://localhost:3000,admin@example.com",
    "[link](http://localhost:3000)@foo",
    "http://[fe80::1%eth0]:80@x",
    "docker://registry:5000@sha256:abcd",
    "https://registry.npmjs.org:443/@scope/pkg",
    "docker-image://alpine:3.18@sha256:abcd",
    "docker-image://alpine:latest@sha256:abcd",
])
def test_urls_without_a_password_pass(shapes, plain):
    text, rules = shapes.redact_text(plain)
    assert text == plain and not rules


@pytest.mark.parametrize("text", [
    "ab://x:yyy" * 100_000,
    ("a." * 15 + "a://:") * 30_000,
])
def test_connection_string_rule_is_linear_on_long_tokens(shapes, text):
    import time
    start = time.time()
    shapes.redact_text(text)
    assert time.time() - start < 5


FAKE_HEX = "3f9a1c7e0b5d2468" + "ace1357bdf024689" + "7d2e9b4c6a1f8035" + "c4e6a8b0d2f13579"
FAKE_AWS_SECRET = "wJ4lrXUt" + "nFQMI7K8MDZNG4bPxRfiCY2vHq9TzLKE"
FAKE_BEARER = "Qm9 7x".replace(" ", "") + "T2pLw4Zs8Nc1Vh6Rg3Yk5Du0Fa"
FAKE_SESSION = "IQoJb3JpZ2lu" + "X2VjE" + "A1b2C3d4E5f6G7h8" * 12
FAKE_OPS = "ops" + "_eyJ" + "zaWduSW5BZGRyZXNzIjoibXkuMXBhc3N3b3JkLmNvbSIsInVzZXJB"


@pytest.mark.parametrize("text, secret", [
    (f"USER=root\0AWS_SECRET_ACCESS_KEY={FAKE_AWS_SECRET}\0STACK=x\0", FAKE_AWS_SECRET),
    (f"USER=root\0APP_ENCRYPTION_KEY={FAKE_HEX}\0STACK=x\0", FAKE_HEX),
    (json.dumps({"data": f"USER=root\0AWS_SECRET_ACCESS_KEY={FAKE_AWS_SECRET}\0STACK=x\0"}), FAKE_AWS_SECRET),
    (json.dumps({"a": json.dumps({"data": f"A=1\0APP_ENCRYPTION_KEY={FAKE_HEX}\0B=2"})}), FAKE_HEX),
    (json.dumps({"text": json.dumps({"password": FAKE_PW, "user": "admin"})}), FAKE_PW),
    (json.dumps({"a": json.dumps({"b": json.dumps({"password": FAKE_PW})})}), FAKE_PW),
    (f"INFLUXDB_ADMIN_PW={FAKE_PW}\n", FAKE_PW),
    (f'PW = "{FAKE_PW}"\n', FAKE_PW),
    (f"db_pass: {FAKE_PW}\n", FAKE_PW),
    (f"redis-cli -h redis.example.internal -a {FAKE_PW} DBSIZE\n", FAKE_PW),
    (f"redis-cli --pass '{FAKE_PW}' ping\n", FAKE_PW),
    (f"AUTH {FAKE_PW}\n", FAKE_PW),
    (f"AUTH default {FAKE_PW}\n", FAKE_PW),
    (f"Authorization: Bearer {FAKE_BEARER}\n", FAKE_BEARER),
    (f'{{"authorization": "Bearer {FAKE_BEARER}"}}', FAKE_BEARER),
    (f"AWS_SESSION_TOKEN={FAKE_SESSION}\n", FAKE_SESSION),
    (f'"SessionToken": "{FAKE_SESSION}"', FAKE_SESSION),
    (f"OP_SERVICE_ACCOUNT_TOKEN={FAKE_OPS}\n", FAKE_OPS),
])
def test_agent_run_shapes_are_redacted(shapes, text, secret):
    out, rules = shapes.redact_text(text)
    assert rules
    for n in range(0, len(secret) - 7, 4):
        assert secret[n:n + 8] not in out


@pytest.mark.parametrize("plain", [
    "def test_drops_unknown_tool_names_from_list(hook):",
    "tests/test_proxy.py::test_ops_metrics_are_counted_per_client PASSED",
    "redis-cli -h redis.example.internal -a $REDIS_PASSWORD DBSIZE",
    'redis-cli -a "${REDIS_PASSWORD}" ping',
    "AUTH failed: WRONGPASS invalid username-password pair",
    "AUTH required",
    "Authorization: Bearer <token>",
    "Authorization: Bearer $TOKEN",
    "pass: function_under_test",
    "PW=changeme",
    "bypass = compute_value_2()",
    "3 passed, 2 warnings in 0.52s",
    "USER=root\0HOME=/root\0PATH=/usr/local/bin:/usr/bin\0",
    'he said \\"hello there\\" twice',
])
def test_ordinary_text_passes(shapes, plain):
    text, rules = shapes.redact_text(plain)
    assert text == plain and not rules


def test_redaction_keeps_the_text_around_a_nul_separated_value(shapes):
    text, _ = shapes.redact_text(f"USER=root\0APP_ENCRYPTION_KEY={FAKE_HEX}\0STACK=x\0")
    assert text == "USER=root\0APP_ENCRYPTION_KEY=[redacted: hex-key-assignment]\0STACK=x\0"


@pytest.mark.parametrize("text", [
    "\\" * 200_000,
    "\\\"" * 100_000,
    "pw=" * 100_000,
    "redis-cli " * 50_000,
    "AUTH " * 100_000,
    "Authorization: Bearer " * 20_000,
])
def test_added_rules_are_linear_on_long_input(shapes, text):
    import time
    start = time.time()
    shapes.redact_text(text)
    assert time.time() - start < 5


FAKE_PW8 = "Zq7vK2" + "mR"
FAKE_PUNCT = "Tr0ub4dor;3x," + "mpleZq9!"


@pytest.mark.parametrize("text, secret", [
    (json.dumps({"a": json.dumps({"PW": FAKE_PW})}), FAKE_PW),
    (json.dumps({"a": json.dumps({"db_pass": FAKE_PW})}), FAKE_PW),
    (json.dumps({"a": json.dumps({"Authorization": "Bearer " + FAKE_BEARER})}), FAKE_BEARER),
    (json.dumps({"a": json.dumps({"b": json.dumps({"PW": FAKE_PW})})}), FAKE_PW),
    (f"DB_PW={FAKE_PW8}\n", FAKE_PW8),
    (f"redis-cli -a {FAKE_PW8} ping\n", FAKE_PW8),
    (f"DB_PW={FAKE_PW * 12}\n", FAKE_PW * 12),
    (f"PW='{FAKE_PUNCT}'\n", FAKE_PUNCT),
    (f'{{"db_pass": "{FAKE_PUNCT}"}}', FAKE_PUNCT),
    (f"DB_PASS={FAKE_PW},{FAKE_PW8}\n", FAKE_PW8),
    (f"pw => '{FAKE_PW}'\n", FAKE_PW),
    (f"127.0.0.1:6379> AUTH {FAKE_PW}\n", FAKE_PW),
    (f'AUTH "default" "{FAKE_PW}"\n', FAKE_PW),
    (json.dumps({"out": f"OK\nAUTH default {FAKE_PW}\n"}), FAKE_PW),
    (f"redis-cli -h redis.example.internal AUTH default {FAKE_PW}\n", FAKE_PW),
    (f"aws s3 ls --session-token {FAKE_SESSION}\n", FAKE_SESSION),
    (f"https://b.s3.amazonaws.com/k?X-Amz-Security-Token={FAKE_SESSION}&X-Amz-Expires=60", FAKE_SESSION),
])
def test_variants_of_agent_run_shapes_are_redacted(shapes, text, secret):
    out, rules = shapes.redact_text(text)
    assert rules and secret not in out
    for n in range(0, len(secret) - 7, 4):
        assert secret[n:n + 8] not in out


@pytest.mark.parametrize("plain", [
    "--- PASS: TestRedisCluster2 (0.01s)",
    "PASS: tests/test_parser2.sh",
    "PWD=/srv/app/releases/20261216",
    "OLDPWD=/home/deploy/app2",
    "/etc/passwd:deploy:x:1001:1001:Deploy User:/home/deploy:/bin/bash",
    'cfg = {"pass": get_secret(user_id2)}',
    "UPDATE users SET pass = md5(concat(salt, input2))",
    "pw = hashlib.sha256(data).hexdigest()",
    "PW=$DB_PASSWORD_2",
    "pass: {{ vault_password_2 }}",
    "  --pass: #1b7a43;",
])
def test_ordinary_assignments_pass(shapes, plain):
    text, rules = shapes.redact_text(plain)
    assert text == plain and not rules


@pytest.mark.parametrize("text", [
    "LOG_ENCRYPTION_KEYS={}\n",
    'encryption_key: "{}"\n',
    "USER=root\0APP_SECRET={}\0",
])
def test_low_variety_hex_keys_are_redacted(shapes, text):
    low = "00112233" * 4
    out, rules = shapes.redact_text(text.format(low))
    assert low not in out and rules == ["hex-key-assignment"]


def test_hex_that_is_not_assigned_to_a_key_passes(shapes):
    plain = "commit 0011223300112233001122330011223300112233\nsha256: " + "00112233" * 8
    assert shapes.redact_text(plain) == (plain, [])


@pytest.mark.parametrize("text, secret", [
    (f"DB_PASS={FAKE_PW8};{FAKE_PW}\n", FAKE_PW8 + ";" + FAKE_PW),
    (f"DB_PASS={FAKE_PW8}`{FAKE_PW}\n", FAKE_PW),
    (f"DB_PASS={FAKE_PW8}\\{FAKE_PW}\n", FAKE_PW),
    (f"DB_PASS=~{FAKE_PW}\n", FAKE_PW),
    (f"DB_PASS=<{FAKE_PW}\n", FAKE_PW),
    ('"SessionToken": "' + FAKE_SESSION + "\\/" + FAKE_SESSION + '"', FAKE_SESSION),
])
def test_values_with_punctuation_are_redacted_whole(shapes, text, secret):
    out, rules = shapes.redact_text(text)
    assert rules
    for n in range(0, len(secret) - 7, 4):
        assert secret[n:n + 8] not in out


def test_nested_json_keeps_its_escapes_around_the_placeholder(shapes):
    inner = json.dumps({"PW": FAKE_PW})
    for text in (json.dumps({"a": inner}), json.dumps({"a": json.dumps({"b": inner})})):
        out, rules = shapes.redact_text(text)
        assert rules == ["generic-password-assignment"]
        assert out == text.replace(FAKE_PW, "[redacted: generic-password-assignment]")
