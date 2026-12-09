import unittest
from repair_preflight import preflight


class Tests(unittest.TestCase):
    def test_exact_target(self):
        self.assertEqual(preflight('v-bfb709bdff'), ['v-bfb709bdff'])

    def test_reject_other_targets(self):
        for value in ('', 'v-0b8bd8c56d', 'v-bfb709bdff,v-bfb709bdff',
                      'v-bfb709bdff,v-dd9938d14d', 'all', ' v-bfb709bdff',
                      'v-bfb709bdff\n', None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                preflight(value)


if __name__ == '__main__':
    unittest.main(verbosity=2)
