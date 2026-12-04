import json
from importlib.metadata import PackageNotFoundError

import pytest

from external_sandbox_quicksand import images


def test_default_and_explicit_packages_always_include_requirements():
    assert images.parse_packages(None) == ("bash", "git", "python3", "ripgrep")
    assert images.parse_packages("") == ("bash", "python3")
    assert images.parse_packages(" jq, nodejs ,jq") == ("bash", "jq", "nodejs", "python3")
    for bad in ("bash;rm -rf /", "-x", "UPPER", "a b"):
        with pytest.raises(ValueError, match="Invalid Alpine package"):
            images.parse_packages(bad)


def test_identity_tracks_quicksand_image_and_packages():
    identity = images.alpine_identity(images.parse_packages(None))
    assert identity["base"] == "alpine" and identity["buildhash"]
    assert identity["quicksandAlpine"] and identity["arch"] in ("arm64", "amd64")
    other = images.alpine_identity(images.parse_packages("jq"))
    assert images.alpine_key(identity) == images.alpine_key(dict(identity))
    assert images.alpine_key(identity) != images.alpine_key(other)


async def test_cached_alpine_save_is_reused_without_booting(tmp_path, monkeypatch):
    identity = {"base": "alpine", "distribution": "3.23", "arch": "arm64", "packages": ["bash", "python3"], "schema": 2}
    monkeypatch.setattr(images, "alpine_identity", lambda packages: identity)
    prepared = []

    async def prepare(found, target, accel):
        prepared.append(target)
        target.mkdir(parents=True)
        (target / images.METADATA).write_text(json.dumps(found))

    monkeypatch.setattr(images, "prepare_alpine", prepare)
    first = await images.resolve_image("alpine", "", tmp_path)
    second = await images.resolve_image("alpine", "", tmp_path)
    assert first == second and len(prepared) == 1
    assert first.reference.startswith(str(tmp_path / "images" / "alpine-3.23-arm64-"))
    assert first.label == "alpine-3.23+bash,python3"


async def test_cached_ubuntu_save_is_reused_without_booting(tmp_path, monkeypatch):
    import sys
    from types import SimpleNamespace

    identity = {"base": "ubuntu", "distribution": "24.04", "arch": "arm64", "packages": ["python3"], "schema": 2}
    monkeypatch.setattr(images, "version", lambda name: "0.11.1")
    monkeypatch.setattr(images, "host_image_arch", lambda: "arm64")
    fake_ubuntu = SimpleNamespace(image=SimpleNamespace(resolve=lambda arch, allow_auto_install=False: None))
    monkeypatch.setitem(sys.modules, "quicksand_ubuntu", fake_ubuntu)
    monkeypatch.setattr(images, "ubuntu_identity", lambda: identity)
    prepared = []

    async def prepare(found, target, accel):
        prepared.append(target)
        target.mkdir(parents=True)
        (target / images.METADATA).write_text(json.dumps(found))

    monkeypatch.setattr(images, "prepare_ubuntu", prepare)
    first = await images.resolve_image("ubuntu", None, tmp_path)
    second = await images.resolve_image("ubuntu", None, tmp_path)
    assert first == second and len(prepared) == 1
    assert first.reference.startswith(str(tmp_path / "images" / "ubuntu-24.04-arm64-"))
    assert first.label == "ubuntu-24.04+python3"


def test_read_image_digest_prefers_manifest_over_legacy_buildhash(tmp_path):
    base = tmp_path / "image.qcow2"
    base.write_bytes(b"")
    (tmp_path / "image.qcow2.buildhash").write_text("legacy-hash\n")
    assert images._read_image_digest(base, "arm64") == "legacy-hash"

    (tmp_path / "manifest-arm64.json").write_text(json.dumps({"image_sha256": "arch-hash"}))
    assert images._read_image_digest(base, "arm64") == "arch-hash"

    (tmp_path / "manifest.json").write_text(json.dumps({"image_sha256": "manifest-hash"}))
    assert images._read_image_digest(base, "arm64") == "manifest-hash"


async def test_ubuntu_is_optional_and_takes_no_packages(monkeypatch):
    with pytest.raises(ValueError, match="only to the prepared Alpine"):
        await images.resolve_image("ubuntu", "git")

    def missing(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr(images, "version", missing)
    with pytest.raises(ValueError, match=r"external-sandbox-quicksand\[ubuntu\]"):
        await images.resolve_image("ubuntu")


async def test_oci_and_pypi_image_refs_pass_through_and_reject_packages():
    for ref in ("python:3.12-slim", "docker://python:3.12-slim", "oci://ghcr.io/org/app:v1", "pypi://quicksand-ubuntu"):
        assert await images.resolve_image(ref) == images.GuestImage(ref, ref)
        with pytest.raises(ValueError, match="only to the prepared Alpine"):
            await images.resolve_image(ref, "git")


async def test_other_images_pass_through(tmp_path):
    assert (await images.resolve_image("my-save")).reference == "my-save"
    save = tmp_path / "save"
    save.mkdir()
    assert (await images.resolve_image(str(save))).reference == str(save)


def test_cache_root_honours_override_and_xdg(monkeypatch, tmp_path):
    assert images.cache_root(tmp_path) == tmp_path
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert images.cache_root() == tmp_path / "xdg" / "external-sandbox-quicksand"
