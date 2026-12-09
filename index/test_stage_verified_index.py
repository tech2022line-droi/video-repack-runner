import json
import unittest
from stage_verified_index import stage_index, PREFIX, COUNT, sha


class FakeReader:
    def __init__(self):
        self.s3 = self
        self.data = {}
        self.calls = []
        self.corrupt = False
        self.race = False

    def read(self, key, limit):
        return self.data.get(key)

    def put_object(self, **kw):
        self.calls.append(kw)
        if kw['IfNoneMatch'] != '*' or kw['Key'] in self.data:
            raise AssertionError('unsafe overwrite')
        self.data[kw['Key']] = b'wrong' if self.corrupt else kw['Body']
        if self.race:
            exc = RuntimeError('conditional conflict')
            exc.response = {'Error': {'Code': 'PreconditionFailed'}}
            raise exc


class StageTests(unittest.TestCase):
    def setUp(self):
        self.reader = FakeReader()
        self.mapping = {f'{i:032x}': 'v-'+f'{i:040x}' for i in range(1, COUNT+1)}
        self.index = json.dumps({'schema': 'tl-abr-move-index-v1', 'videos': self.mapping}, sort_keys=True, separators=(',', ':')).encode()
        self.report = {'ready': True, 'expected': COUNT, 'verified': COUNT, 'issues': [], 'index_sha256': sha(self.index)}
        self.key = PREFIX+sha(self.index)+'.json'

    def test_create_and_readback(self):
        self.assertEqual(stage_index(self.reader, self.report, self.index), sha(self.index))
        self.assertEqual(self.reader.data[self.key], self.index)
        self.assertEqual(len(self.reader.calls), 1)
        self.assertEqual(self.reader.calls[0]['CacheControl'], 'private, no-store')

    def test_idempotent(self):
        self.reader.data[self.key] = self.index
        stage_index(self.reader, self.report, self.index)
        self.assertEqual(self.reader.calls, [])

    def test_partial(self):
        self.report['verified'] = COUNT-1
        with self.assertRaises(ValueError):
            stage_index(self.reader, self.report, self.index)
        self.assertEqual(self.reader.calls, [])

    def test_wrong_digest(self):
        self.report['index_sha256'] = '0'*64
        with self.assertRaises(ValueError):
            stage_index(self.reader, self.report, self.index)
        self.assertEqual(self.reader.calls, [])

    def test_duplicate_asset(self):
        self.mapping[f'{COUNT:032x}'] = self.mapping[f'{1:032x}']
        bad = json.dumps({'schema': 'tl-abr-move-index-v1', 'videos': self.mapping}).encode()
        self.report['index_sha256'] = sha(bad)
        with self.assertRaises(ValueError):
            stage_index(self.reader, self.report, bad)
        self.assertEqual(self.reader.calls, [])

    def test_existing_mismatch(self):
        self.reader.data[self.key] = b'other'
        with self.assertRaises(ValueError):
            stage_index(self.reader, self.report, self.index)
        self.assertEqual(self.reader.calls, [])

    def test_readback_failure(self):
        self.reader.corrupt = True
        with self.assertRaises(ValueError):
            stage_index(self.reader, self.report, self.index)

    def test_conditional_conflict_same_bytes(self):
        self.reader.race = True
        self.assertEqual(stage_index(self.reader, self.report, self.index), sha(self.index))


if __name__ == '__main__':
    unittest.main(verbosity=2)
