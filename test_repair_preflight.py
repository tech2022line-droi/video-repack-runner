import unittest
from repair_preflight import preflight

class Tests(unittest.TestCase):
    def setUp(self):
        self.current = {'total_count': 1, 'workflow_runs': [{'id': 42, 'status': 'in_progress'}]}
        self.original = {'id': 48147417907, 'status': 'completed'}
        self.calls = []
    def api(self, path):
        self.calls.append(path)
        return self.original if path == '/actions/runs/48147417907' else self.current
    def go(self, targets='v-bfb709bdff'):
        return preflight(targets, 42, self.api)
    def test_deleted_intermediate_history_not_needed(self):
        self.assertEqual(self.go(), ['v-bfb709bdff'])
        self.assertEqual(self.calls, ['/actions/runs/48147417907','/actions/runs?status=in_progress&per_page=100'])
    def test_original_active(self):
        self.original['status'] = 'in_progress'
        with self.assertRaises(ValueError): self.go()
    def test_other_active(self):
        self.current['workflow_runs'].append({'id': 43, 'status': 'in_progress'})
        self.current['total_count'] = 2
        with self.assertRaises(ValueError): self.go()
    def test_missing_current(self):
        self.current = {'total_count': 0, 'workflow_runs': []}
        with self.assertRaises(ValueError): self.go()
    def test_incomplete_inventory(self):
        self.current['total_count'] = 101
        with self.assertRaises(ValueError): self.go()
    def test_bad_targets(self):
        for bad in ('', 'v-bfb709bdff,v-bfb709bdff', 'v-0000000000'):
            with self.assertRaises(ValueError): self.go(bad)
        self.assertEqual(self.calls, [])
    def test_api_error_fails_closed(self):
        def fail(_): raise OSError('API unavailable')
        with self.assertRaises(OSError): preflight('v-bfb709bdff',42,fail)

if __name__ == '__main__': unittest.main(verbosity=2)
