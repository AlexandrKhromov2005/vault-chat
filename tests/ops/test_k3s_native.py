import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.monitoring import k3s_native as k

SAMPLE = """# TYPE apiserver_current_inflight_requests gauge
apiserver_current_inflight_requests{request_kind="mutating"} 1
apiserver_current_inflight_requests{request_kind="readOnly"} 3
# TYPE apiserver_request_total counter
apiserver_request_total{code="200",resource="synthetic-resource"} 4
apiserver_request_total{code="201",resource="synthetic-resource"} 2
apiserver_request_total{code="500",resource="synthetic-resource"} 1
apiserver_request_total{code="0",resource="synthetic-resource"} 9
# TYPE process_cpu_seconds_total counter
process_cpu_seconds_total 12.5
# TYPE process_resident_memory_bytes gauge
process_resident_memory_bytes 5.86e+08
"""

class K3sNative(unittest.TestCase):
    def test_parse_whitelisted_aggregates(self):
        parsed = k.parse_metrics(SAMPLE)
        self.assertEqual(parsed['counts']['2xx'], 6)
        self.assertEqual(parsed['counts']['5xx'], 1)
        self.assertEqual(parsed['counts']['unknown'], 9)
        text = k.render(parsed, 10, True)
        self.assertNotIn('synthetic-resource', text)
        self.assertIn('k3s_api_requests_total{code_class="2xx"} 6', text)
        self.assertIn('k3s_process_resident_memory_bytes 586000000', text)

    def test_fail_closed_missing_duplicate_wrong_type(self):
        for bad in ('', SAMPLE.replace('code="200"', 'code="invalid"'), SAMPLE.replace(' gauge', ' counter', 1),
                    SAMPLE + 'process_cpu_seconds_total 13\n', SAMPLE.replace(' 12.5', ' NaN')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                k.parse_metrics(bad)

    def test_replaces_stale_samples(self):
        with tempfile.TemporaryDirectory() as root:
            with mock.patch.object(k, 'fetch_metrics', return_value=SAMPLE):
                self.assertTrue(k.collect(root, now=10))
            target = Path(root) / k.OUTPUT
            self.assertIn('k3s_api_requests_total', target.read_text())
            with mock.patch.object(k, 'fetch_metrics', side_effect=TimeoutError()):
                self.assertFalse(k.collect(root, now=20))
            self.assertNotIn('k3s_api_requests_total', target.read_text())
            self.assertIn('k3s_api_scrape_success 0', target.read_text())
            self.assertEqual(target.stat().st_mode & 0o777, 0o644)
            k.remove(root)
            self.assertFalse(target.exists())
