"""Synthetic RPC error handling checks. No network."""
import unittest
from unittest.mock import MagicMock
from urllib.error import HTTPError
from capture import Reader


class Transport(unittest.TestCase):
    def test_429_no_retry(self):
        reader = Reader()
        reader.client = MagicMock()
        reader.client.open.side_effect = HTTPError("https://eth.drpc.org", 429, "limited", {}, None)
        for k in ("chain", "later"):
            self.assertIsNone(reader.read(k, "eth_chainId", []))
        self.assertEqual(reader.records["chain"]["error"], "throttled")
        reader.client.open.assert_called_once()

    def test_null_and_truncation(self):
        reader = Reader()
        reader.client = MagicMock()
        response = reader.client.open.return_value.__enter__.return_value
        response.read.side_effect = [b'{"result": null}', b'{"result": ', b' ' * 2000001]
        for k in ("null", "malformed", "oversize"):
            self.assertIsNone(reader.read(k, "eth_chainId", []))
            self.assertIn("error", reader.records[k])


if __name__ == "__main__":
    unittest.main()
