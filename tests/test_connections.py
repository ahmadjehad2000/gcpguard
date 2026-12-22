from dataclasses import fields, replace
from pathlib import Path

import pytest

from gcpguard.app import Options
from gcpguard.connections import Connection, ConnectionFile
from gcpguard.review.lines import FileMistake
from gcpguard.scan.auth import Way

SHOP = Connection("Shop", "organizations/12", Way.GCLOUD, account="ann@x.test", label="قسم الأمن")


@pytest.fixture
def file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ConnectionFile:
    monkeypatch.setenv("GCPGUARD_HOME", str(tmp_path))
    return ConnectionFile()


def test_everything_comes_back_as_it_was_saved(file: ConnectionFile, tmp_path: Path) -> None:
    full = Connection(
        "Everything", "projects/my-app", Way.KEY_FILE, "", tmp_path / "k.json", True,
        "s@p.iam.gserviceaccount.com", "pay", False, 12.5, ("x.test", "y.test"), "Label",
        tmp_path / "l.png", tmp_path / "out", tmp_path / "r.yaml", tmp_path / "e.yaml",
    )  # fmt: skip
    saved = [file.save(SHOP), file.save(full)]
    assert file.read() == saved
    assert all(
        getattr(full, f.name)
        for f in fields(Connection)
        if f.name not in ("id", "account", "prowler")
    )
    assert file.find("Everything").options().key_file == tmp_path / "k.json"


def test_the_options_say_how_to_sign_in(file: ConnectionFile, tmp_path: Path) -> None:
    app = file.save(replace(SHOP, name="App", sign_in=Way.OAUTH_APP, file=tmp_path / "client.json"))
    options = app.options()
    assert options.folder == tmp_path / "signin" / app.id
    assert options.key_file is None, "a client file is not a sign-in"
    assert isinstance(options, Options) and options.connection == "App"
    assert SHOP.options().folder is None


def test_changing_keeps_the_id_and_the_place(file: ConnectionFile) -> None:
    one, two = file.save(SHOP), file.save(replace(SHOP, name="Two"))
    file.save(replace(one, name="Shop 2", prowler=False))
    assert [c.name for c in file.read()] == ["Shop 2", "Two"]
    file.delete(two)
    assert [c.id for c in file.read()] == [one.id]


@pytest.mark.parametrize(
    ("change", "words"),
    [
        ({"name": " "}, "name"),
        ({"scope": "projects/"}, "scope"),
        ({"scope": "projects/a b"}, "scope"),
        ({"sign_in": Way.KEY_FILE}, "file"),
        ({"sign_in": Way.KEY_FILE, "file": Path("k.json")}, "confirmation"),
        ({"max_minutes": 0.01}, "time limit"),
        ({"max_minutes": float("nan")}, "time limit"),
        ({"max_minutes": float("inf")}, "time limit"),
    ],
)
def test_what_cannot_work_is_not_saved(file: ConnectionFile, change: dict, words: str) -> None:
    with pytest.raises(FileMistake, match=words):
        file.save(replace(SHOP, **change))
    assert not file.path.exists()


def test_two_connections_cannot_share_a_name(file: ConnectionFile) -> None:
    file.save(SHOP)
    with pytest.raises(FileMistake, match="already"):
        file.save(SHOP)
    with pytest.raises(FileMistake, match="Known: Shop"):
        file.find("Shoop")


@pytest.mark.parametrize(
    ("text", "words"),
    [
        ("- name: a\n    token: x\n", "line 3.*token is not known"),
        ("- name: a\n    sign_in: magic\n", "line 3.*one of"),
        ("- name: a\n    id: ../../x\n    scope: projects/p\n", "id must"),
        ("- name: a\n    id: 0123abcd\n    scope: nonsense\n", "scope"),
        ("- name: a\n    prowler: maybe\n", "line 3.*does not fit"),
    ],
)
def test_mistakes_in_the_file_name_their_line(file: ConnectionFile, text: str, words: str) -> None:
    file.path.write_text(f"connections:\n  {text}", encoding="utf-8")
    with pytest.raises(FileMistake, match=words):
        file.read()


def test_no_field_could_hold_a_secret() -> None:
    names = {f.name for f in fields(Connection)}
    assert not [n for n in names if any(w in n for w in ("token", "secret", "password", "private"))]


def test_only_old_sign_ins_without_a_connection_are_forgotten(file: ConnectionFile) -> None:
    import os
    import time

    used = file.save(replace(SHOP, sign_in=Way.BROWSER))
    folders = [used.folder.with_name(name) for name in (used.id, "0000aaaa", "0000bbbb", "notes")]
    for folder in folders:
        folder.mkdir(parents=True)
        if folder.name != "0000bbbb":  # this one is being made right now
            os.utime(folder, (time.time() - 9000, time.time() - 9000))
    assert file.forgotten_sign_ins() == [folders[1]]
