"""Part A tooling (experiments/datalense_context/part_a.py) against a simulated provisioned stick: a start script with
a random context, as the current provisioner writes it."""

import secrets
import shutil

import pytest

from experiments.datalense_context import part_a


@pytest.mark.skipif(shutil.which("dotnet") is None, reason="needs the .NET 8 SDK")
def test_part_a_steps_on_a_simulated_stick(tmp_path, capsys):
    stick = tmp_path / "stick"
    (stick / "start").mkdir(parents=True)
    ctx = secrets.token_hex(28).upper()
    (stick / "start" / "DataLense-VSEC-only.cmd").write_text(f'@echo off\r\nset "VSEC_DATALENSE_HARDWARE_CONTEXT_HEX={ctx}"\r\n')
    op, copies = tmp_path / "operator", tmp_path / "copies"
    run = lambda *a: part_a.main([str(x) for x in a])
    run("prepare", "--carrier", stick, "--operator", op)
    run("copy", "--carrier", stick, "--dest", copies, "--phase", "before")
    run("release", "--carrier", stick, "--operator", op)
    run("copy", "--carrier", stick, "--dest", copies, "--phase", "after")
    (tmp_path / "stick.txt").write_text(ctx)
    run("observe", "--copies", copies, "--stick-context", tmp_path / "stick.txt", "--out", tmp_path / "obs")
    run("score", "--observations", tmp_path / "obs", "--operator", op, "--out", tmp_path / "runs")
    import json
    result = json.loads(next((tmp_path / "runs").glob("*/stdout.json")).read_text())
    assert result["expectations_met"] == result["expectations_total"] == 4, result["situations"]
