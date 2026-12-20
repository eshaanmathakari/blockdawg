"""Offline regressions for reproducible partial-history reports."""
import tempfile
import unittest
from unittest.mock import patch
from fetch import Tape, Missing


class FailureReplay(unittest.TestCase):
    def test_capacity_failure_is_identical_on_replay(self):
        with tempfile.TemporaryDirectory() as path, patch('fetch.time.sleep'), patch('fetch.http.build_opener') as net:
            response=net.return_value.open.return_value
            response.code=529
            response.read.return_value=b''
            response.headers={'Retry-After':'10'}
            live=Tape(path,True)
            with self.assertRaises(Missing) as a:live.ask('SQD')
            replay=Tape(path)
            with self.assertRaises(Missing) as b:replay.ask('SQD')
            self.assertEqual((str(a.exception),str(b.exception)),('SQD HTTP 529',)*2)
            self.assertEqual(net.return_value.open.call_count,6)
            self.assertEqual((live.calls,replay.calls),(6,6))

    def test_exhausted_budget_reported_offline(self):
        with tempfile.TemporaryDirectory() as path, patch('fetch.http.build_opener') as net:
            for flag in (True,False):
                with self.assertRaisesRegex(Missing,'budget'):Tape(path,flag,budget=0).ask('SQD')
            net.assert_not_called()

    def test_selected_rpc_sample_is_not_completed_count(self):
        from normalize import Book
        from reporting import sample_counts
        from corroborate import annotate
        from test_tracer import seed,event,A,B
        b=Book()
        item=event(2,A,B,100)
        checks={item["tx"]:[item],seed["tx"]:[]}
        with patch("corroborate.corroborate",return_value=checks):
            for _ in range(2):
                self.assertEqual(annotate(None,seed,b,dict(flows=[item])),1)
        h=sample_counts(b,dict(note='Sample.',checkedTransactions=2))
        self.assertEqual((h['selectedTransactions'],h['checkedTransactions'],h['unavailableTransactions']),(2,1,1))
