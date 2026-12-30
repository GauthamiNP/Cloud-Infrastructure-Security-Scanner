import io
import zipfile

import pytest

from app import files


def archive(**members: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in members.items():
            z.writestr(name.replace("__", "/").replace("_dot_", "."), content)
    return buffer.getvalue()


def test_zip_keeps_paths_and_ignores_other_files():
    data = archive(app__main_dot_tf="a", app__readme_dot_md="b", _dot_terraform__modules__x_dot_tf="c")
    assert [f.path for f in files.collect([("code.zip", data)])] == ["app/main.tf"]


@pytest.mark.parametrize("name", ["../main.tf", "a/../../main.tf", "a/\x00.tf", "C:\\main.tf"])
def test_unsafe_names_are_refused(name):
    with pytest.raises(files.UploadError):
        files.collect([(name, b"")])


def test_absolute_path_is_made_relative():
    assert files.collect([("/etc/main.tf", b"")])[0].path == "etc/main.tf"


def test_zip_bomb_is_refused():
    with pytest.raises(files.UploadError, match="larger than 1 MB"):
        files.collect([("bomb.zip", archive(main_dot_tf="0" * 50_000_000))])


@pytest.mark.parametrize(
    ("uploads", "message"),
    [
        ([], "No Terraform files"),
        ([("notes.txt", b"")], "No Terraform files"),
        ([("broken.zip", b"nope")], "not a readable"),
        ([("main.tf", b"\xff\xfe\x00")], "UTF-8"),
        ([("main.tf", b""), ("main.tf", b"")], "both named"),
        ([(f"{i}.tf", b"") for i in range(201)], "at most 200"),
    ],
)
def test_bad_uploads_explain_themselves(uploads, message):
    with pytest.raises(files.UploadError, match=message):
        files.collect(uploads)
