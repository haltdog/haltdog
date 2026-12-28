"""A command Haltdog does not have (R4-01): it names the one that was probably meant and does nothing else."""

import pytest

from haltdog import __main__ as cli


@pytest.fixture(autouse=True)
def _as_installed(monkeypatch):
    monkeypatch.setattr(cli.brand, "command", lambda words, env=None: f"haltdog {words}")


@pytest.mark.parametrize(("typed", "meant"), [
    ("status", "doctor"), ("undo", "setup --undo"), ("uninstall", "setup --undo"), ("start", "run"),
    ("dashboard", "open"), ("upgrade", "update"), ("version", "--version"), ("STATUS", "doctor"),
    # slips of the finger, in the real names and in the others
    ("docter", "doctor"), ("setpu", "setup"), ("updaet", "update"), ("migrat", "migrate"), ("stauts", "doctor"),
])
def test_the_command_that_was_meant_is_named(capsys, typed, meant):
    with pytest.raises(SystemExit) as stop:
        cli.main([typed])
    said = capsys.readouterr()
    assert stop.value.code == 2 and not said.out
    assert f"There is no `haltdog {typed}`. Did you mean `haltdog {meant}`?" in said.err
    assert "haltdog --help" in said.err


def test_nothing_is_guessed_for_a_word_like_none_of_them(capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["xyzzy", "--port", "1"])
    said = capsys.readouterr().err
    assert stop.value.code == 2 and "xyzzy" in said and "Did you mean" not in said


def test_a_long_word_is_cut(capsys):
    with pytest.raises(SystemExit):
        cli.main(["x" * 5000])
    assert len(capsys.readouterr().err) < 300


def test_no_command_still_runs_haltdog_and_help_shows_the_list(monkeypatch, capsys):
    ran = []
    monkeypatch.setattr(cli, "_run", ran.append)
    monkeypatch.setattr("sys.argv", ["haltdog"])
    cli.main([])
    cli.main(["run"])
    assert [a.cmd for a in ran] == ["run", "run"]
    cli.main(["help"])
    assert "doctor" in capsys.readouterr().out and len(ran) == 2


def test_every_other_name_leads_to_a_command_that_exists(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    listed = capsys.readouterr().out
    for word, meant in cli._OTHER_NAMES.items():
        assert meant.split()[0] in listed, word
