"""Create a portable Patchkite source/data release archive."""
from pathlib import Path
import zipfile


EXCLUDED_DIRS = {".git", ".pytest_cache", "__pycache__", "node_modules", "raw-input", "data", "dist", "verify", "verify2", "verify-build"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}


def build_archive(root: Path, output: Path) -> Path:
    """Build deterministic ZIP containing app sources and normalized assets."""
    root = Path(root).resolve()
    output = Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    files = []
    for path in root.rglob("*"):
        if not path.is_file() or path.resolve() == output:
            continue
        relative = path.relative_to(root)
        if any(part in EXCLUDED_DIRS for part in relative.parts):
            continue
        if path.suffix in EXCLUDED_SUFFIXES or path.name in {".DS_Store"}:
            continue
        files.append((relative.as_posix(), path))
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, path in sorted(files):
            archive.write(path, arcname=name)
    return output


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Build Patchkite release ZIP")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, default=Path("dist/patchkite-stage1.zip"))
    args = parser.parse_args()
    result = build_archive(args.root, args.output if args.output.is_absolute() else args.root / args.output)
    print(f"Wrote {result} ({result.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
