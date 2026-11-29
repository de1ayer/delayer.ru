"""Create a portable Patchkite source/data release archive."""
from pathlib import Path
import zipfile


EXCLUDED_DIRS = {".git", ".pytest_cache", "__pycache__", "node_modules", "raw-input", "data", "dist", "verify", "verify2", "verify-build", "_site"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".pem", ".key"}


def build_archive(root: Path, output: Path) -> Path:
    """Build deterministic ZIP containing app sources and normalized assets."""
    root = Path(root).resolve()
    output = Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    files = []
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file() or path.resolve() == output:
            continue
        relative = path.relative_to(root)
        if any(part in EXCLUDED_DIRS for part in relative.parts):
            continue
        if path.suffix in EXCLUDED_SUFFIXES or path.name.startswith('.env') or path.name in {".DS_Store", "id_rsa", "id_ed25519", "credentials.json"}:
            continue
        files.append((relative.as_posix(), path))
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, path in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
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
