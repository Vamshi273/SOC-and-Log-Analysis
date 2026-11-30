import json
from datetime import datetime, timezone
from pathlib import Path

from .hasher import calculate_directory_hashes


def create_baseline(
    directory,
    baseline_file,
    algorithm="sha256",
    exclude_directories=None,
    exclude_files=None
):
    root = Path(directory).resolve()
    destination = Path(baseline_file)

    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")

    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    hashes = calculate_directory_hashes(
        root,
        algorithm=algorithm,
        exclude_directories=exclude_directories,
        exclude_files=exclude_files
    )

    files = {}

    for relative_path, file_hash in hashes.items():
        file_path = root / relative_path
        stat = file_path.stat()

        files[relative_path] = {
            "hash": file_hash,
            "size": stat.st_size,
            "modified_time": datetime.fromtimestamp(
                stat.st_mtime, timezone.utc
            ).isoformat()
        }

    baseline = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": algorithm,
        "root_directory": str(root),
        "total_files": len(files),
        "files": files
    }

    destination.parent.mkdir(parents=True, exist_ok=True)

    with destination.open("w", encoding="utf-8") as file:
        json.dump(baseline, file, indent=4)

    return baseline


def load_baseline(baseline_file):
    path = Path(baseline_file)

    if not path.exists():
        raise FileNotFoundError(f"Baseline not found: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        baseline = json.load(file)

    if not isinstance(baseline, dict) or not isinstance(
        baseline.get("files"), dict
    ):
        raise ValueError("Invalid baseline file format")

    return baseline
