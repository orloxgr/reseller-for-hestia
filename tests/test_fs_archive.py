"""Archive boundary tests run on Linux, using the same dir-fd operations as the worker."""

import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_DIRECTORY'), 'Linux file descriptors required')
class ArchiveTests(unittest.TestCase):
    def setUp(self):
        module = Path(__file__).resolve().parents[1] / 'src/fs_worker.py'
        spec = importlib.util.spec_from_file_location('fs_worker', module)
        self.worker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.worker)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name) / 'home'
        self.home.mkdir()
        self.fd = os.open(self.home, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.fd)

    def request(self, action, path, destination):
        return self.worker.operate(dict(home_fd=self.fd, action=action, path=path,
                                        destination=destination))

    def test_selected_streamed_zip_has_no_customer_archive(self):
        (self.home / 'first.txt').write_text('one')
        folder = self.home / 'folder'
        folder.mkdir()
        (folder / 'second.txt').write_text('two')

        class NonSeekable(io.BytesIO):
            def seekable(self):
                return False
            def seek(self, *args):
                raise io.UnsupportedOperation()

        stream = NonSeekable()
        ready = []
        self.worker.selected_zip(self.fd, ['first.txt', 'folder'], stream,
                                 ready=lambda: ready.append(True))
        self.assertEqual(ready, [True])
        with zipfile.ZipFile(io.BytesIO(stream.getvalue())) as archive:
            self.assertEqual(archive.read('first.txt'), b'one')
            self.assertEqual(archive.read('folder/second.txt'), b'two')
        self.assertEqual(sorted(path.name for path in self.home.iterdir()), ['first.txt', 'folder'])

    def test_selected_stream_refuses_link_before_response(self):
        (self.home / 'real.txt').write_text('one')
        (self.home / 'linked.txt').symlink_to('real.txt')
        ready = []
        with self.assertRaises(self.worker.Refused):
            self.worker.selected_zip(self.fd, ['real.txt', 'linked.txt'], io.BytesIO(),
                                     ready=lambda: ready.append(True))
        self.assertEqual(ready, [])

    def test_selected_stream_does_not_finalize_a_changed_file(self):
        source = self.home / 'large.bin'

        for change in ('truncate', 'overwrite'):
            with self.subTest(change=change):
                source.write_bytes(os.urandom(3 * 1024 * 1024))

                class ChangingOutput(io.BytesIO):
                    changed = False

                    def seek(self, *args):
                        raise io.UnsupportedOperation()

                    def tell(self):
                        raise io.UnsupportedOperation()

                    def write(self, data):
                        count = super().write(data)
                        if len(data) > 500000 and not self.changed:
                            self.changed = True
                            with source.open('r+b') as handle:
                                if change == 'truncate':
                                    handle.truncate(1024 * 1024)
                                else:
                                    handle.seek(2 * 1024 * 1024)
                                    handle.write(b'changed' * 100)
                        return count

                output = ChangingOutput()
                with self.assertRaises((self.worker.Refused, BrokenPipeError)):
                    self.worker.selected_zip(self.fd, ['large.bin'], output)
                self.assertTrue(output.changed)
                with self.assertRaises(zipfile.BadZipFile):
                    zipfile.ZipFile(io.BytesIO(output.getvalue()))

    def test_round_trip_and_existing_destination(self):
        source = self.home / 'source'
        source.mkdir()
        (source / 'nested').mkdir()
        (source / 'nested' / 'hello.txt').write_text('hello')
        self.request('fs-archive-create', 'source', 'source.zip')
        self.request('fs-archive-extract', 'source.zip', 'unpacked')
        self.assertEqual((self.home / 'unpacked/source/nested/hello.txt').read_text(), 'hello')
        with self.assertRaises(self.worker.Refused):
            self.request('fs-archive-extract', 'source.zip', 'unpacked')
        self.assertEqual((self.home / 'unpacked/source/nested/hello.txt').read_text(), 'hello')

    def test_copy_refuses_same_size_source_change_and_removes_destination(self):
        source = self.home / 'source.bin'
        source.write_bytes(os.urandom(3 * 1024 * 1024))
        original_read = os.read
        changed = False

        def changing_read(fd, size):
            nonlocal changed
            data = original_read(fd, size)
            if not changed and len(data) == 1024 * 1024:
                changed = True
                before = source.stat()
                with source.open('r+b') as handle:
                    handle.seek(2 * 1024 * 1024)
                    handle.write(b'changed' * 100)
                os.utime(source, ns=(before.st_atime_ns,
                                     before.st_mtime_ns + 5_000_000_000))
            return data

        with mock.patch.object(self.worker.os, 'read', side_effect=changing_read):
            with self.assertRaisesRegex(self.worker.Refused, 'Copy source changed'):
                self.request('fs-copy', 'source.bin', 'copy.bin')
        self.assertTrue(changed)
        self.assertFalse((self.home / 'copy.bin').exists())

    def test_archive_refuses_same_size_source_change_and_removes_stage(self):
        source = self.home / 'source.bin'
        source.write_bytes(os.urandom(3 * 1024 * 1024))
        original_fdopen = os.fdopen
        changed = False

        class ChangingSource:
            def __init__(self, stream):
                self.stream = stream

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return self.stream.__exit__(*args)

            def read(self, size):
                nonlocal changed
                data = self.stream.read(size)
                if not changed and data:
                    changed = True
                    before = source.stat()
                    with source.open('r+b') as handle:
                        handle.seek(2 * 1024 * 1024)
                        handle.write(b'changed' * 100)
                    os.utime(source, ns=(before.st_atime_ns,
                                         before.st_mtime_ns + 5_000_000_000))
                return data

            def tell(self):
                return self.stream.tell()

        def changing_fdopen(fd, mode, *args, **kwargs):
            stream = original_fdopen(fd, mode, *args, **kwargs)
            return ChangingSource(stream) if mode == 'rb' else stream

        with mock.patch.object(self.worker.os, 'fdopen', side_effect=changing_fdopen):
            with self.assertRaisesRegex(self.worker.Refused, 'Archive source changed'):
                self.request('fs-archive-create', 'source.bin', 'changed.zip')
        self.assertTrue(changed)
        self.assertFalse((self.home / 'changed.zip').exists())
        self.assertEqual([item.name for item in self.home.iterdir()], ['source.bin'])

    def test_selected_files_and_folders_share_one_zip(self):
        (self.home / 'notes.txt').write_text('notes')
        folder = self.home / 'media'
        folder.mkdir()
        (folder / 'image.txt').write_text('image')
        request = dict(home_fd=self.fd, action='fs-archive-create', path='notes.txt',
                       paths=['notes.txt', 'media'], destination='selected.zip')
        self.worker.operate(request)
        with zipfile.ZipFile(self.home / 'selected.zip') as archive:
            self.assertEqual(set(archive.namelist()), {'notes.txt', 'media/', 'media/image.txt'})
            self.assertEqual(archive.read('notes.txt'), b'notes')
        self.request('fs-archive-extract', 'selected.zip', 'unpacked')
        self.assertEqual((self.home / 'unpacked/media/image.txt').read_text(), 'image')
        for paths, destination in ((['notes.txt', 'notes.txt'], 'duplicate.zip'),
                                   (['notes.txt', 'media'], 'media/inside.zip'),
                                   (['notes.txt', 'media/image.txt'], 'mixed.zip'),
                                   (['notes.txt', 'selected.zip'], 'selected.zip')):
            with self.subTest(paths=paths), self.assertRaises(self.worker.Refused):
                self.worker.operate(dict(request, paths=paths, destination=destination))
            if destination != 'selected.zip':
                self.assertFalse((self.home / destination).exists())
        self.assertEqual((self.home / 'selected.zip').is_file(), True)

    def test_one_full_list_page_can_be_selected(self):
        names = [f'item{number:03d}.txt' for number in range(self.worker.LIST_PAGE_SIZE)]
        for number, name in enumerate(names):
            (self.home / name).write_text(str(number))
        self.worker.operate(dict(home_fd=self.fd, action='fs-archive-create',
                                 path=names[0], paths=names, destination='all.zip'))
        with zipfile.ZipFile(self.home / 'all.zip') as archive:
            self.assertEqual(len(archive.namelist()), 200)
            self.assertEqual(archive.read(names[-1]), b'199')
        streamed = io.BytesIO()
        self.worker.selected_zip(self.fd, names, streamed)
        with zipfile.ZipFile(io.BytesIO(streamed.getvalue())) as archive:
            self.assertEqual(len(archive.namelist()), 200)
            self.assertEqual(archive.read(names[-1]), b'199')
        (self.home / 'copies').mkdir()
        copied = self.worker.operate(dict(home_fd=self.fd, action='fs-batch-copy',
                                          paths=names, destination='copies', job_id='a' * 32))
        self.assertEqual(copied, dict(completed=200, total=200))
        self.assertEqual((self.home / 'copies' / names[-1]).read_text(), '199')
        overflow = names + ['all.zip']
        with self.assertRaises(self.worker.Refused):
            self.worker.selected_zip(self.fd, overflow, io.BytesIO())
        with self.assertRaises(self.worker.Refused):
            self.worker.operate(dict(home_fd=self.fd, action='fs-archive-create',
                                     path=names[0], paths=overflow, destination='too-many.zip'))
        self.assertFalse((self.home / 'too-many.zip').exists())

    def test_batch_copy_move_and_confirmed_delete(self):
        (self.home / 'note.txt').write_text('note')
        (self.home / 'media').mkdir()
        (self.home / 'media/image.txt').write_text('image')
        (self.home / 'copies').mkdir()
        (self.home / 'moved').mkdir()
        job_id = 'b' * 32
        paths = ['note.txt', 'media']
        copied = self.worker.operate(dict(home_fd=self.fd, action='fs-batch-copy',
                                          paths=paths, destination='copies', job_id=job_id))
        self.assertEqual(copied, dict(completed=2, total=2))
        self.assertEqual((self.home / 'copies/media/image.txt').read_text(), 'image')
        self.assertFalse((self.home / 'copies' / ('.reseller-copy-' + job_id)).exists())
        moved = self.worker.operate(dict(home_fd=self.fd, action='fs-batch-move',
                                         paths=paths, destination='moved', job_id=job_id))
        self.assertEqual(moved['completed'], 2)
        self.assertFalse((self.home / 'note.txt').exists())
        self.assertEqual((self.home / 'moved/note.txt').read_text(), 'note')
        with self.assertRaises(self.worker.Refused):
            self.worker.operate(dict(home_fd=self.fd, action='fs-batch-delete',
                                     paths=['copies/note.txt', 'copies/media'],
                                     destination='', job_id=job_id, confirm='wrong'))
        self.assertTrue((self.home / 'copies/note.txt').exists())
        deleted = self.worker.operate(dict(home_fd=self.fd, action='fs-batch-delete',
                                           paths=['copies/note.txt', 'copies/media'],
                                           destination='', job_id=job_id,
                                           confirm='DELETE SELECTED'))
        self.assertEqual(deleted['completed'], 2)
        self.assertEqual(list((self.home / 'copies').iterdir()), [])

    def test_batch_preflight_refuses_links_and_nested_destination(self):
        (self.home / 'folder').mkdir()
        (self.home / 'folder/file.txt').write_text('safe')
        (self.home / 'link').symlink_to(self.home / 'folder', target_is_directory=True)
        (self.home / 'target').mkdir()
        for paths, destination in ((['link'], 'target'),
                                   (['folder', 'folder'], 'target'),
                                   (['folder'], 'folder'),
                                   (['folder/file.txt', 'folder'], 'target')):
            with self.subTest(paths=paths), self.assertRaises(self.worker.Refused):
                self.worker.operate(dict(home_fd=self.fd, action='fs-batch-preflight',
                                         batch_action='fs-batch-copy', paths=paths,
                                         destination=destination))
        self.assertEqual((self.home / 'folder/file.txt').read_text(), 'safe')

    def test_batch_copy_failure_reports_progress_and_cleans_stage(self):
        for name in ('one.txt', 'two.txt'):
            (self.home / name).write_text(name)
        (self.home / 'target').mkdir()
        job_id = 'c' * 32
        original = self.worker.copy_regular
        calls = 0
        def copy_once(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise self.worker.Refused('injected failure')
            return original(*args)
        with mock.patch.object(self.worker, 'copy_regular', side_effect=copy_once):
            with self.assertRaisesRegex(self.worker.Refused, 'after 1 of 2'):
                self.worker.operate(dict(home_fd=self.fd, action='fs-batch-copy',
                                         paths=['one.txt', 'two.txt'], destination='target',
                                         job_id=job_id))
        self.assertEqual((self.home / 'target/one.txt').read_text(), 'one.txt')
        self.assertFalse((self.home / 'target/two.txt').exists())
        stage = self.home / 'target' / ('.reseller-copy-' + job_id)
        self.assertFalse(stage.exists())
        stage.write_text('interrupted copy')
        cleaned = self.worker.operate(dict(home_fd=self.fd, action='fs-batch-cleanup',
                                           destination='target', job_id=job_id))
        self.assertTrue(cleaned['cleaned'])
        self.assertFalse(stage.exists())

    def test_symlink_and_traversal_are_refused(self):
        outside = Path(self.temporary.name) / 'outside'
        outside.mkdir()
        (self.home / 'linked').symlink_to(outside, target_is_directory=True)
        with self.assertRaises((self.worker.Refused, OSError)):
            self.request('fs-archive-create', 'linked', 'linked.zip')
        with self.assertRaises((self.worker.Refused, OSError)):
            self.request('fs-archive-extract', 'linked/archive.zip', 'out')
        nested = self.home / 'nested'
        nested.mkdir()
        (nested / 'linked').symlink_to(outside, target_is_directory=True)
        with self.assertRaises((self.worker.Refused, OSError)):
            self.request('fs-archive-create', 'nested', 'nested.zip')
        self.assertFalse((self.home / 'nested.zip').exists())
        self.assertEqual(list(self.home.glob('.reseller-archive-*')), [])
        archive = self.home / 'malicious.zip'
        with zipfile.ZipFile(archive, 'w') as stream:
            stream.writestr('../escape.txt', 'bad')
        with self.assertRaises(self.worker.Refused):
            self.request('fs-archive-extract', 'malicious.zip', 'out')
        self.assertFalse((Path(self.temporary.name) / 'escape.txt').exists())
        self.assertFalse((self.home / 'out').exists())

    def test_expansion_limit_and_cleanup(self):
        self.worker.MAX_ARCHIVE_BYTES = 1024 * 1024
        archive = self.home / 'bomb.zip'
        with zipfile.ZipFile(archive, 'w', compression=zipfile.ZIP_DEFLATED) as stream:
            stream.writestr('large.txt', b'x' * (1024 * 1024 + 1))
        with self.assertRaises(self.worker.Refused):
            self.request('fs-archive-extract', 'bomb.zip', 'out')
        self.assertFalse((self.home / 'out').exists())
        self.assertEqual(list(self.home.glob('.reseller-extract-*')), [])

    def test_round_trip_above_old_64_mib_limit(self):
        source = self.home / 'large.bin'
        size = 65 * 1024 * 1024 + 3
        with source.open('wb') as stream:
            for _ in range(65):
                stream.write(os.urandom(1024 * 1024))
            stream.write(b'end')
        self.request('fs-archive-create', 'large.bin', 'large.zip')
        self.assertGreater((self.home / 'large.zip').stat().st_size, 64 * 1024 * 1024)
        with zipfile.ZipFile(self.home / 'large.zip') as archive:
            self.assertIsNone(archive.testzip())
        self.request('fs-archive-extract', 'large.zip', 'unpacked')
        extracted = self.home / 'unpacked/large.bin'
        self.assertEqual(extracted.stat().st_size, size)
        with extracted.open('rb') as stream:
            stream.seek(size - 3)
            self.assertEqual(stream.read(), b'end')

    def test_job_staging_cleanup_is_scoped_and_does_not_follow_links(self):
        job_id = 'a' * 32
        unrelated = self.home / 'keep.txt'
        unrelated.write_text('keep')
        staged_file = self.home / ('.reseller-archive-' + job_id)
        staged_file.write_text('partial zip')
        result = self.worker.operate(dict(home_fd=self.fd, action='fs-archive-cleanup',
                                          archive_action='fs-archive-create',
                                          destination='result.zip', job_id=job_id))
        self.assertTrue(result['cleaned'])
        self.assertFalse(staged_file.exists())
        staged_dir = self.home / ('.reseller-extract-' + job_id)
        staged_dir.mkdir()
        (staged_dir / 'nested').mkdir()
        (staged_dir / 'nested/partial.txt').write_text('partial')
        outside = Path(self.temporary.name) / 'outside.txt'
        outside.write_text('outside')
        (staged_dir / 'linked').symlink_to(outside)
        result = self.worker.operate(dict(home_fd=self.fd, action='fs-archive-cleanup',
                                          archive_action='fs-archive-extract',
                                          destination='result', job_id=job_id))
        self.assertTrue(result['cleaned'])
        self.assertFalse(staged_dir.exists())
        self.assertEqual(outside.read_text(), 'outside')
        staged_file.symlink_to(outside)
        with self.assertRaises(self.worker.Refused):
            self.worker.operate(dict(home_fd=self.fd, action='fs-archive-cleanup',
                                     archive_action='fs-archive-create',
                                     destination='result.zip', job_id=job_id))
        self.assertEqual(unrelated.read_text(), 'keep')
        self.assertEqual(outside.read_text(), 'outside')

    def test_failed_extraction_cleans_staging_and_keeps_existing_files(self):
        archive = self.home / 'conflict.zip'
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(archive, 'w') as stream:
                stream.writestr('folder/a.txt', 'a')
                stream.writestr('folder/a.txt', 'b')
        (self.home / 'out').mkdir()
        (self.home / 'out' / 'keep.txt').write_text('keep')
        with self.assertRaises(self.worker.Refused):
            self.request('fs-archive-extract', 'conflict.zip', 'out')
        self.assertEqual((self.home / 'out' / 'keep.txt').read_text(), 'keep')
        self.assertEqual(list(self.home.glob('.reseller-extract-*')), [])

    def test_move_does_not_replace_existing_destination(self):
        (self.home / 'source.txt').write_text('source')
        (self.home / 'target.txt').write_text('target')
        with self.assertRaises(self.worker.Refused):
            self.request('fs-move', 'source.txt', 'target.txt')
        self.assertEqual((self.home / 'source.txt').read_text(), 'source')
        self.assertEqual((self.home / 'target.txt').read_text(), 'target')

    def test_chmod_recovers_unreadable_items_and_rejects_links(self):
        document = self.home / 'document.txt'
        document.write_text('content')
        folder = self.home / 'folder'
        folder.mkdir()
        for path, mode in (('document.txt', '000'), ('document.txt', '640'),
                           ('folder', '000'), ('folder', '750')):
            self.worker.operate(dict(home_fd=self.fd, action='fs-chmod', path=path,
                                     mode=mode))
            actual = document if path == 'document.txt' else folder
            self.assertEqual(actual.stat().st_mode & 0o777, int(mode, 8))
        listed = self.worker.operate(dict(home_fd=self.fd, action='fs-list', path=''))
        modes = {entry['name']: entry['mode'] for entry in listed['entries']}
        self.assertEqual(modes['document.txt'], '640')

        outside = Path(self.temporary.name) / 'outside.txt'
        outside.write_text('outside')
        (self.home / 'linked').symlink_to(outside)
        os.link(outside, self.home / 'hardlink')
        original = outside.stat().st_mode & 0o777
        for path, mode in (('linked', '777'), ('hardlink', '777'),
                           ('../outside.txt', '777'), ('document.txt', '4755')):
            with self.subTest(path=path, mode=mode), self.assertRaises((self.worker.Refused, OSError)):
                self.worker.operate(dict(home_fd=self.fd, action='fs-chmod', path=path,
                                         mode=mode))
        self.assertEqual(outside.stat().st_mode & 0o777, original)


if __name__ == '__main__':
    unittest.main()
