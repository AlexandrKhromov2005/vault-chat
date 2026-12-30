import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.monitoring import coturn_native as c


def sample(names=c.GAUGES):
    return ''.join(f'# TYPE {n} {c.TYPES[n]}\n{n} {4096 if n == c.GAUGES[1] else 0}\n' for n in names)


class CoturnNative(unittest.TestCase):
    def test_idle_only_gauges(self):
        self.assertEqual(set(c.parse_metrics(sample())), set(c.GAUGES))
        self.assertNotIn(c.EXPOSED_NAMES[c.TRAFFIC[0]], c.render(c.parse_metrics(sample()), 3, True))

    def test_aggregate_traffic_only(self):
        raw = sample((*c.GAUGES, *c.TRAFFIC)) + 'turn_traffic_rcvp{username="secret"} 3\n'
        self.assertEqual(set(c.parse_metrics(raw)), set(c.GAUGES + c.TRAFFIC))
        self.assertNotIn('secret', c.render(c.parse_metrics(raw), 3, True))

    def test_invalid_families_fail_closed(self):
        for raw in ('', sample() + f'{c.GAUGES[0]} 0\n', sample((*c.GAUGES, c.TRAFFIC[0])),
                    sample().replace(' 4096', ' NaN'), sample().replace(' gauge', ' counter'),
                    sample().replace(f'{c.GAUGES[0]} 0', f'{c.GAUGES[0]}{{username="secret"}} 0')):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                c.parse_metrics(raw)

    def test_failure_removes_stale_samples(self):
        with tempfile.TemporaryDirectory() as root:
            with mock.patch.object(c, 'fetch_metrics', return_value=sample((*c.GAUGES, *c.TRAFFIC))):
                self.assertTrue(c.collect(root, now=10))
            target = Path(root) / c.OUTPUT_NAME
            self.assertIn(c.EXPOSED_NAMES[c.TRAFFIC[0]], target.read_text())
            with mock.patch.object(c, 'fetch_metrics', side_effect=OSError('synthetic')):
                self.assertFalse(c.collect(root, now=20))
            self.assertNotIn(c.EXPOSED_NAMES[c.TRAFFIC[0]], target.read_text())
            self.assertIn('coturn_scrape_success 0', target.read_text())
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
            c.remove(root)
            self.assertFalse(target.exists())
