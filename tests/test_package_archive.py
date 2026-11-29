import tempfile
import unittest
import zipfile
from pathlib import Path

from tools.package_archive import build_archive


class PackageArchiveTests(unittest.TestCase):
    def test_archive_preserves_app_paths_and_excludes_raw_and_generated_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'project'
            (root / 'assets/cve').mkdir(parents=True)
            (root / 'tools/__pycache__').mkdir(parents=True)
            (root / 'verify-build/cve').mkdir(parents=True)
            (root / 'raw-input').mkdir()
            (root / 'dist').mkdir()
            for rel in ['index.html', 'assets/cve/index.json', 'tools/build_assets.py', 'tools/__pycache__/x.pyc', 'raw-input/source.zip', 'dist/old.zip', 'verify-build/cve/old.json']:
                (root / rel).write_text(rel)
            output = Path(temp) / 'release.zip'
            build_archive(root, output)
            with zipfile.ZipFile(output) as archive:
                names = set(archive.namelist())
            self.assertIn('assets/cve/index.json', names)
            self.assertIn('tools/build_assets.py', names)
            self.assertNotIn('raw-input/source.zip', names)
            self.assertFalse(any('__pycache__' in name for name in names))
            self.assertFalse(any(name.startswith('dist/') for name in names))
            self.assertFalse(any(name.startswith('verify-build/') for name in names))


    def test_archive_does_not_follow_symlinks_outside_project(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'project'
            root.mkdir()
            private = Path(temp) / 'private.txt'
            private.write_text('private fixture, not a real secret')
            (root / 'linked.txt').symlink_to(private)
            (root / 'index.html').write_text('public')
            output = Path(temp) / 'release.zip'
            build_archive(root, output)
            with zipfile.ZipFile(output) as archive:
                self.assertEqual(archive.namelist(), ['index.html'])


    def test_archive_excludes_local_secrets_and_pages_staging(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'project'
            root.mkdir()
            for name in ['.env', '.env.local', 'private.pem', 'id_rsa', 'id_ed25519', 'server.key', 'credentials.json', '.github/workflows/pages.yml', '_site/index.html', 'index.html']:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('fixture')
            output = Path(temp) / 'release.zip'
            build_archive(root, output)
            with zipfile.ZipFile(output) as archive:
                self.assertEqual(archive.namelist(), ['.github/workflows/pages.yml', 'index.html'])


    def test_archive_bytes_ignore_source_mtime_and_permissions(self):
        import os
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / 'project'
            root.mkdir()
            source = root / 'index.html'
            source.write_text('public')
            first, second = Path(temp) / 'first.zip', Path(temp) / 'second.zip'
            os.utime(source, (946684800, 946684800))
            source.chmod(0o644)
            build_archive(root, first)
            os.utime(source, (1262304000, 1262304000))
            source.chmod(0o600)
            build_archive(root, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())


if __name__ == '__main__':
    unittest.main()
