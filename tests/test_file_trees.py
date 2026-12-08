"""Folder copy and recursive deletion keep the customer home boundary."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_PATH'), 'Linux file descriptors required')
class FileTreeTests(unittest.TestCase):
    def test_read_only_parent_refuses_before_recursive_delete(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home:
            root = Path(home)
            (root / 'contents').mkdir()
            (root / 'contents/keep.txt').write_text('keep', encoding='utf-8')
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                with mock.patch.object(fs_worker.os, 'access', return_value=False):
                    with self.assertRaisesRegex(fs_worker.Refused, 'cannot delete'):
                        fs_worker.operate(dict(home_fd=home_fd, action='fs-delete-tree',
                                               path='contents', confirm='contents'))
                    with self.assertRaisesRegex(fs_worker.Refused, 'cannot delete'):
                        fs_worker.operate(dict(home_fd=home_fd, action='fs-batch-delete',
                                               paths=['contents'], destination='',
                                               confirm='DELETE SELECTED', job_id='a' * 32))
                self.assertEqual((root / 'contents/keep.txt').read_text(encoding='utf-8'), 'keep')
            finally:
                os.close(home_fd)

    def test_read_only_nested_folder_preserves_earlier_siblings(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home:
            root = Path(home)
            (root / 'contents/nested').mkdir(parents=True)
            (root / 'contents/first.txt').write_text('first', encoding='utf-8')
            (root / 'contents/nested/last.txt').write_text('last', encoding='utf-8')
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                with mock.patch.object(fs_worker.os, 'access', side_effect=[True, True, False]):
                    with self.assertRaisesRegex(fs_worker.Refused, 'cannot delete'):
                        fs_worker.operate(dict(home_fd=home_fd, action='fs-delete-tree',
                                               path='contents', confirm='contents'))
                self.assertEqual((root / 'contents/first.txt').read_text(encoding='utf-8'), 'first')
                self.assertEqual((root / 'contents/nested/last.txt').read_text(encoding='utf-8'), 'last')
            finally:
                os.close(home_fd)

    def test_deep_tree_refuses_before_removing_root_file(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home:
            root = Path(home)
            tree = root / 'contents'
            tree.mkdir()
            (tree / 'keep.txt').write_text('keep', encoding='utf-8')
            cursor = tree
            for _ in range(fs_worker.MAX_DELETE_DEPTH):
                cursor = cursor / 'd'
                cursor.mkdir()
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                with self.assertRaisesRegex(fs_worker.Refused, 'nesting exceeds'):
                    fs_worker.operate(dict(home_fd=home_fd, action='fs-delete-tree',
                                           path='contents', confirm='contents'))
                self.assertEqual((tree / 'keep.txt').read_text(encoding='utf-8'), 'keep')
            finally:
                os.close(home_fd)

    def test_nested_copy_and_confirmed_delete(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home:
            root = Path(home)
            (root / 'source/sub').mkdir(parents=True)
            (root / 'source/sub/item.txt').write_text('kept', encoding='utf-8')
            os.chmod(root / 'source', 0o700)
            os.chmod(root / 'source/sub', 0o750)
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                with self.assertRaises(fs_worker.Refused):
                    fs_worker.operate(dict(home_fd=home_fd, action='fs-copy',
                                           path='source', destination='source/inside'))
                fs_worker.operate(dict(home_fd=home_fd, action='fs-copy',
                                       path='source', destination='copied'))
                self.assertEqual((root / 'copied/sub/item.txt').read_text(encoding='utf-8'), 'kept')
                self.assertEqual((root / 'copied').stat().st_mode & 0o777, 0o700)
                self.assertEqual((root / 'copied/sub').stat().st_mode & 0o777, 0o750)
                with self.assertRaises(fs_worker.Refused):
                    fs_worker.operate(dict(home_fd=home_fd, action='fs-delete-tree',
                                           path='source', confirm='wrong'))
                fs_worker.operate(dict(home_fd=home_fd, action='fs-delete-tree',
                                       path='source', confirm='source'))
                self.assertFalse((root / 'source').exists())
                self.assertEqual((root / 'copied/sub/item.txt').read_text(encoding='utf-8'), 'kept')
            finally:
                os.close(home_fd)

    def test_symlink_is_not_copied_or_followed_by_delete(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as outside:
            root = Path(home)
            foreign = Path(outside) / 'protected.txt'
            foreign.write_text('safe', encoding='utf-8')
            (root / 'source').mkdir()
            (root / 'source/good.txt').write_text('good', encoding='utf-8')
            (root / 'source/link').symlink_to(foreign)
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                with self.assertRaises(fs_worker.Refused):
                    fs_worker.operate(dict(home_fd=home_fd, action='fs-copy',
                                           path='source', destination='copied'))
                self.assertFalse((root / 'copied').exists())
                self.assertFalse(any(item.name.startswith('.reseller-copy-') for item in root.iterdir()))
                fs_worker.operate(dict(home_fd=home_fd, action='fs-delete-tree',
                                       path='source', confirm='source'))
                self.assertFalse((root / 'source').exists())
                self.assertEqual(foreign.read_text(encoding='utf-8'), 'safe')
            finally:
                os.close(home_fd)

    def test_confirmed_link_delete_removes_only_the_link(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as outside:
            root = Path(home)
            foreign = Path(outside) / 'protected.txt'
            foreign.write_text('safe', encoding='utf-8')
            (root / 'outside-link').symlink_to(foreign)
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                listing = fs_worker.operate(dict(home_fd=home_fd, action='fs-list', path=''))
                self.assertEqual(listing['entries'][0]['kind'], 'link')
                with self.assertRaises(fs_worker.Refused):
                    fs_worker.operate(dict(home_fd=home_fd, action='fs-delete',
                                           path='outside-link', confirm='wrong'))
                with self.assertRaises(fs_worker.Refused):
                    fs_worker.operate(dict(home_fd=home_fd, action='fs-delete-tree',
                                           path='outside-link', confirm='outside-link'))
                self.assertTrue((root / 'outside-link').is_symlink())
                fs_worker.operate(dict(home_fd=home_fd, action='fs-delete',
                                       path='outside-link', confirm='outside-link'))
                self.assertFalse((root / 'outside-link').is_symlink())
                self.assertEqual(foreign.read_text(encoding='utf-8'), 'safe')
            finally:
                os.close(home_fd)


if __name__ == '__main__':
    unittest.main()
