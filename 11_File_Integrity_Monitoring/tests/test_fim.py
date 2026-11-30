import pytest

from fim.hasher import calculate_file_hash, calculate_directory_hashes
from fim.baseline import create_baseline, load_baseline
from fim.monitor import compare_with_baseline


def test_file_hash_is_consistent(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("security test", encoding="utf-8")

    first = calculate_file_hash(file_path)
    second = calculate_file_hash(file_path)

    assert first == second
    assert len(first) == 64


def test_file_hash_changes_after_modification(tmp_path):
    file_path = tmp_path / "sample.txt"
    file_path.write_text("original", encoding="utf-8")

    original_hash = calculate_file_hash(file_path)

    file_path.write_text("modified", encoding="utf-8")
    modified_hash = calculate_file_hash(file_path)

    assert original_hash != modified_hash


def test_directory_hashes(tmp_path):
    (tmp_path / "one.txt").write_text("one", encoding="utf-8")
    (tmp_path / "two.txt").write_text("two", encoding="utf-8")

    hashes = calculate_directory_hashes(tmp_path)

    assert len(hashes) == 2
    assert "one.txt" in hashes
    assert "two.txt" in hashes


def test_create_and_load_baseline(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "sample.txt").write_text("original", encoding="utf-8")

    baseline_path = tmp_path / "baseline.json"

    baseline = create_baseline(target, baseline_path)
    loaded = load_baseline(baseline_path)

    assert baseline["total_files"] == 1
    assert loaded["total_files"] == 1
    assert "sample.txt" in loaded["files"]


def test_detect_unchanged_file(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "sample.txt").write_text("original", encoding="utf-8")

    baseline = create_baseline(target, tmp_path / "baseline.json")
    result = compare_with_baseline(target, baseline)

    assert result["summary"]["unchanged"] == 1
    assert result["summary"]["modified"] == 0


def test_detect_modified_file(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    sample = target / "sample.txt"
    sample.write_text("original", encoding="utf-8")

    baseline = create_baseline(target, tmp_path / "baseline.json")
    sample.write_text("changed", encoding="utf-8")

    result = compare_with_baseline(target, baseline)

    assert result["summary"]["modified"] == 1


def test_detect_new_file(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "sample.txt").write_text("original", encoding="utf-8")

    baseline = create_baseline(target, tmp_path / "baseline.json")
    (target / "new.txt").write_text("new file", encoding="utf-8")

    result = compare_with_baseline(target, baseline)

    assert result["summary"]["new"] == 1


def test_detect_deleted_file(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    sample = target / "sample.txt"
    sample.write_text("original", encoding="utf-8")

    baseline = create_baseline(target, tmp_path / "baseline.json")
    sample.unlink()

    result = compare_with_baseline(target, baseline)

    assert result["summary"]["deleted"] == 1


def test_missing_file_hash_raises_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        calculate_file_hash(tmp_path / "missing.txt")


def test_invalid_directory_raises_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        calculate_directory_hashes(tmp_path / "missing")

def test_directory_hashes_exclude_directory_and_file_patterns(tmp_path):
    from fim.hasher import calculate_directory_hashes

    visible_file = tmp_path / "visible.txt"
    visible_file.write_text("Monitor this file")

    ignored_file = tmp_path / "ignored.pyc"
    ignored_file.write_text("Ignore this file")

    excluded_directory = tmp_path / "skip_dir"
    excluded_directory.mkdir()
    (excluded_directory / "hidden.txt").write_text("Ignore this directory")

    hashes = calculate_directory_hashes(
        tmp_path,
        exclude_directories={"skip_dir"},
        exclude_files=["*.pyc"]
    )

    assert list(hashes.keys()) == ["visible.txt"]
