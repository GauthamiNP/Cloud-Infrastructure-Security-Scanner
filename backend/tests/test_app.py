"""End to end tests through the API and the command line, with the real Checkov."""

import json
import time

import pytest
from fastapi.testclient import TestClient

from app import cli
from app.main import create_app
from app.models import SourceFile
from app.scanner import checkov, engine

from .helpers import SAMPLES


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    with TestClient(create_app(tmp_path_factory.mktemp("data"))) as client:
        yield client


@pytest.fixture(scope="module")
def insecure(client):
    return client.post("/api/samples/insecure/scan").json()


@pytest.fixture(scope="module")
def secure(client):
    return client.post("/api/samples/secure/scan").json()


def test_insecure_sample_triggers_every_planted_problem(insecure):
    rules = {f["rule_id"] for f in insecure["findings"] if f["engine"] == "custom"}
    # IAM-007 and NET-004 have no example in the sample. The unit tests cover them.
    assert rules == {
        *(f"IAM-00{n}" for n in range(1, 7)),
        *(f"STO-00{n}" for n in range(1, 6)),
        *("NET-001", "NET-002", "NET-003", "NET-005", "NET-006", "NET-007"),
        *("SEC-001", "SEC-002"),
    }
    assert insecure["score"]["value"] < 20
    assert not insecure["warnings"]


def test_secure_sample_has_nothing_above_low(secure):
    counts = secure["score"]["counts"]
    assert (counts["critical"], counts["high"], counts["medium"]) == (0, 0, 0)
    assert secure["score"]["value"] > 90


def test_every_finding_has_advice_and_a_valid_location(insecure):
    lengths = {f["path"]: len(f["content"].splitlines()) for f in insecure["files"]}
    for f in insecure["findings"]:
        assert f["fix"]
        assert 1 <= f["start_line"] <= f["line"] <= f["end_line"] <= lengths[f["file"]]


def test_the_same_problem_is_not_listed_twice(insecure):
    checkov_ids = {f["rule_id"] for f in insecure["findings"] if f["engine"] == "checkov"}
    assert not checkov_ids & {"CKV_AWS_24", "CKV_AWS_62", "CKV_AWS_57", "CKV_AWS_17", "CKV2_AWS_6", "CKV_AWS_79"}
    ssh = next(f for f in insecure["findings"] if f["rule_id"] == "NET-001")
    assert ssh["also_flagged_by"] == ["CKV_AWS_24"]


def test_compare(client, insecure, secure):
    result = client.get("/api/compare", params={"before": insecure["id"], "after": secure["id"]}).json()
    assert result["score_change"] == secure["score"]["value"] - insecure["score"]["value"] > 70
    assert len(result["fixed"]) + len(result["remaining"]) == len(insecure["findings"])
    assert len(result["new"]) + len(result["remaining"]) == len(secure["findings"])
    assert not [f for f in result["new"] if f["severity"] not in ("low", "info")]


@pytest.mark.parametrize("kind", ["pdf", "json", "sarif", "md"])
def test_reports_do_not_leak_the_password(client, insecure, secure, kind):
    url = f"/api/scans/{insecure['id']}/report.{kind}"
    response = client.get(url, params={"baseline": secure["id"]})
    assert response.status_code == 200
    assert f"security-report-example-shop-before-fixes.{kind}" in response.headers["content-disposition"]
    assert b"example-Passw0rd" not in response.content
    if kind == "pdf":
        assert response.content.startswith(b"%PDF")
    if kind == "sarif":
        assert len(json.loads(response.content)["runs"][0]["results"]) == len(insecure["findings"])


def test_upload_history_and_delete(client):
    code = b'module "m" {\n source = "./m"\n}\n'
    bucket = b'resource "aws_s3_bucket" "x" {}\n'
    form = [("files", ("app/main.tf", code)), ("files", ("app/m/main.tf", bucket))]
    created = client.post("/api/scans", files=form, data={"name": "mine"})
    assert created.status_code == 201
    scan = created.json()
    # Checkov sees this bucket through the module, and it still counts once.
    keys = [(f["rule_id"], f["resource"]) for f in scan["findings"]]
    assert len(keys) == len(set(keys))
    assert ("STO-003", "aws_s3_bucket.x") in keys
    assert not any(rule == "CKV2_AWS_6" for rule, _ in keys)

    assert client.get("/api/scans").json()[0]["name"] == "mine"
    assert client.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404


def test_errors_are_readable(client):
    def post(name: str, content: bytes):
        return client.post("/api/scans", files=[("files", (name, content))])

    assert "No Terraform files" in post("a.txt", b"").json()["detail"]
    assert "do not contain any" in post("a.tf", b"# nothing here").json()["detail"]
    assert "a.tf could not be read" in post("a.tf", b'resource "x" {{{').json()["detail"]
    assert client.post("/api/samples/other/scan").status_code == 404
    assert client.post("/api/scans", content=b"", headers={"content-length": "99000000"}).status_code == 413


def test_a_broken_file_does_not_hide_the_others():
    files = [
        SourceFile(path="bad.tf", content='resource "x" {{{'),
        SourceFile(path="good.tf", content='resource "aws_s3_bucket" "x" {}'),
    ]
    result = engine.scan(files, "x")
    assert "bad.tf could not be read" in result.warnings[0]
    assert any(f.rule_id == "STO-003" for f in result.findings)


def test_scan_continues_and_says_so_without_checkov(monkeypatch):
    monkeypatch.setattr(checkov.sys, "executable", "/nonexistent/python")
    result = engine.scan([SourceFile(path="a.tf", content='resource "aws_s3_bucket" "x" {}')], "x")
    assert result.warnings == ["Checkov could not run, so only the custom rules were applied."]
    assert result.checkov_version is None


def test_cli_exit_codes(tmp_path, capsys):
    report = tmp_path / "out" / "report.sarif"
    assert cli.main([str(SAMPLES / "insecure"), "--format", "sarif", "--output", str(report)]) == 1
    assert json.loads(report.read_text())["version"] == "2.1.0"
    assert cli.main([str(SAMPLES / "secure")]) == 0
    assert "Score 9" in capsys.readouterr().out
    assert cli.main([str(tmp_path / "missing")]) == 2


def test_pathological_input_finishes_quickly():
    started = time.monotonic()
    nested = "x = " + "[" * 400 + "]" * 400
    engine_config = engine.parser.parse([SourceFile(path="a.tf", content=f"locals {{\n {nested}\n}}")])
    assert time.monotonic() - started < 10
    assert not engine_config.blocks
