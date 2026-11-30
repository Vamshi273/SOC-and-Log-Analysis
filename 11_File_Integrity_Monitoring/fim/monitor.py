from pathlib import Path

from .hasher import calculate_directory_hashes


def compare_with_baseline(
    directory,
    baseline,
    algorithm=None,
    exclude_directories=None,
    exclude_files=None
):
    root = Path(directory).resolve()

    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")

    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    algorithm = algorithm or baseline.get("algorithm", "sha256")
    baseline_files = baseline.get("files", {})

    if not isinstance(baseline_files, dict):
        raise ValueError("Invalid baseline files section")

    current_hashes = calculate_directory_hashes(
        root,
        algorithm=algorithm,
        exclude_directories=exclude_directories,
        exclude_files=exclude_files
    )

    baseline_paths = set(baseline_files)
    current_paths = set(current_hashes)

    results = []

    for relative_path in sorted(baseline_paths | current_paths):
        if relative_path not in baseline_paths:
            status = "NEW"
            old_hash = None
            new_hash = current_hashes[relative_path]

        elif relative_path not in current_paths:
            status = "DELETED"
            old_hash = baseline_files[relative_path].get("hash")
            new_hash = None

        else:
            old_hash = baseline_files[relative_path].get("hash")
            new_hash = current_hashes[relative_path]
            status = "UNCHANGED" if old_hash == new_hash else "MODIFIED"

        results.append({
            "file": relative_path,
            "status": status,
            "old_hash": old_hash,
            "new_hash": new_hash
        })

    summary = {
        "total_checked": len(results),
        "unchanged": sum(item["status"] == "UNCHANGED" for item in results),
        "modified": sum(item["status"] == "MODIFIED" for item in results),
        "new": sum(item["status"] == "NEW" for item in results),
        "deleted": sum(item["status"] == "DELETED" for item in results)
    }

    return {
        "root_directory": str(root),
        "algorithm": algorithm,
        "summary": summary,
        "results": results
    }
