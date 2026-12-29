"""A home folder that is not in /home, /Users or C:\\Users is still the person's home folder."""

import json
import os

import pytest

from haltdog.rules import danger, ownhome

PLACES = ["/var/home/bob", "/data/bob", "/var/lib/jenkins", "/export/home/bob", "/tmp/build/home"]


def ids(name, args):
    return [f.rule_id for f in danger.check_tool_call(name, args)]


@pytest.mark.parametrize("home", PLACES)
def test_private_files_and_the_folder_itself_are_known_wherever_home_is(home, monkeypatch):
    monkeypatch.setenv("HOME", home)
    for name, args, rule in (
        ("Read", {"file_path": home + "/.ssh/id_rsa"}, "X11"),
        ("Read", {"file_path": home + "/.config/gcloud/credentials.db"}, "X11"),
        ("Bash", {"command": f"cat {home}/.aws/credentials"}, "X11"),
        ("Bash", {"command": f"cat '{home}/.ssh/id_rsa'"}, "X11"),
        ("Bash", {"command": f"rm -rf {home}"}, "X04"),
        ("Bash", {"command": f"rm -rf {home}/Documents"}, "X04"),
        ("Bash", {"command": f"cd /srv && rm -rf {home}/"}, "X04"),
    ):
        assert rule in ids(name, args), args


@pytest.mark.parametrize("home", PLACES)
def test_everyday_work_in_such_a_home_is_not_stopped(home, monkeypatch):
    monkeypatch.setenv("HOME", home)
    for name, args in (
        ("Bash", {"command": f"ls {home}"}),
        ("Bash", {"command": f"cd {home}/code/app && npm test"}),
        ("Bash", {"command": f"rm -rf {home}/code/app/node_modules"}),
        ("Read", {"file_path": home + "/code/app/README.md"}),
        ("Read", {"file_path": home + "/.ssh/id_rsa.pub"}),
        ("Read", {"file_path": home + "2/notes.txt"}),
    ):
        assert ids(name, args) == [], args


def test_the_person_reads_the_folder_as_it_is(monkeypatch):
    monkeypatch.setenv("HOME", "/data/bob")
    found = danger.check_tool_call("Bash", {"command": "rm -rf /data/bob"})
    assert found and "/data/bob" in found[0].summary + found[0].evidence
    assert "haltdog-own-home" not in repr(found)


def test_arguments_sent_as_text(monkeypatch):
    monkeypatch.setenv("HOME", "/data/bob")
    assert "X11" in ids("Read", json.dumps({"file_path": "/data/bob/.ssh/id_rsa"}))


def test_a_home_behind_a_link(monkeypatch, tmp_path):
    real, link = tmp_path / "disk2" / "bob", tmp_path / "bob"
    real.mkdir(parents=True)
    link.symlink_to(real)
    monkeypatch.setenv("HOME", str(link))
    for place in (link, real):
        assert "X11" in ids("Read", {"file_path": f"{place}/.ssh/id_rsa"}), place


def test_a_container_whose_home_is_the_project(monkeypatch):
    monkeypatch.setenv("HOME", "/workspace")
    assert "X11" in ids("Read", {"file_path": "/workspace/.ssh/id_rsa"})
    assert ids("Bash", {"command": "rm -rf /workspace/documents"}) == []


def test_a_windows_profile_on_another_drive():
    for path in ("D:\\Profiles\\bob\\.ssh\\id_rsa", "d:/profiles/bob/.ssh/id_rsa"):
        args, usual, place = ownhome.reread({"file_path": path}, "D:\\Profiles\\bob")
        assert place == "D:\\Profiles\\bob" and args["file_path"].startswith(usual)
        assert "X11" in ids("Read", args)
    text, _, _ = ownhome.reread(json.dumps({"file_path": "D:\\Profiles\\bob\\.ssh\\id_rsa"}), "D:\\Profiles\\bob")
    assert "X11" in ids("Read", json.loads(text))


@pytest.mark.parametrize("home", ["", "/", "/tmp", "/home/bob", "/Users/bob", "/root", "C:\\Users\\bob", "D:\\"])
def test_usual_places_and_no_place_at_all_are_not_read_twice(home):
    if os.path.realpath(home or "/x") not in (home, "/x", os.path.join(os.getcwd(), home)):
        pytest.skip("a link on this computer")
    assert ownhome.reread({"command": f"ls {home}/x /tmp/y"}, home) is None
