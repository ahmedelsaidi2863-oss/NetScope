import json

from app.cli import run_cli


def test_cli_env_outputs_json(capsys):
    rc = run_cli(["env"])
    assert rc == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert "python_version" in data
    assert "capabilities" in data


def test_cli_discover_rejects_public_target(capsys):
    rc = run_cli(["discover", "8.8.8.0/24"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "outside authorized private ranges" in captured.err
