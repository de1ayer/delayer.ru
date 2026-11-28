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


if __name__ == '__main__':
    unittest.main()
