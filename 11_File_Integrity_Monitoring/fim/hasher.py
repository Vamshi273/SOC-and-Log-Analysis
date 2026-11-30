import fnmatch
import hashlib
from pathlib import Path


def calculate_file_hash(file_path, algorithm="sha256", chunk_size=65536):
    """Calculate a file hash using chunk-based reading."""
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")

    if chunk_size <= 0:
        raise ValueError("Chunk size must be positive")

    try:
        hasher = hashlib.new(algorithm)
    except ValueError as exc:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}") from exc

    with path.open("rb") as file:
        while chunk := file.read(chunk_size):
            hasher.update(chunk)

    return hasher.hexdigest()


def calculate_directory_hashes(
    directory,
    algorithm="sha256",
    exclude_directories=None,
    exclude_files=None
):
    """Calculate hashes while skipping configured files and directories."""
    root = Path(directory)

    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")

    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    exclude_directories = set(exclude_directories or [])
    exclude_files = list(exclude_files or [])

    results = {}

    for current_root, directories, filenames in __import__("os").walk(root):
        directories[:] = sorted(
            name for name in directories
            if name not in exclude_directories
        )

        for filename in sorted(filenames):
            if any(fnmatch.fnmatch(filename, pattern) for pattern in exclude_files):
                continue

            file_path = Path(current_root) / filename
            relative_path = str(file_path.relative_to(root))

            results[relative_path] = calculate_file_hash(
                file_path,
                algorithm=algorithm
            )

    return results
