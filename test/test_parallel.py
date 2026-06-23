import argparse
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'analysis'))

import angr
import claripy
import globals
import ioctlance
import techniques


class ParallelIoctlTests(unittest.TestCase):
    def test_ioctl_collector_reads_concrete_ioctl(self):
        old_ioctl = globals.IoControlCode
        state = angr.SimState(arch='AMD64')
        globals.IoControlCode = claripy.BVV(0x2420039, 32)
        try:
            self.assertEqual(techniques.IoctlCollector._state_ioctl(state), 0x2420039)
        finally:
            globals.IoControlCode = old_ioctl

    def test_parallel_worker_command_preserves_compatible_flags(self):
        args = argparse.Namespace(
            total_timeout=180,
            timeout=20,
            length=7,
            bound=3,
            global_var='20',
            exclude='140001000,140002000',
            recursion=True,
            complete=False,
            debug=True,
        )

        command = ioctlance.parallel_worker_command(
            'C:\\driver.sys',
            0x140009860,
            0x80002048,
            'C:\\out.json',
            args,
            script_path='analysis\\ioctlance.py',
        )

        self.assertEqual(command[0], sys.executable)
        self.assertIn('-o', command)
        self.assertIn('--output', command)
        self.assertIn('C:\\out.json', command)
        self.assertIn('-a', command)
        self.assertIn('0x140009860', command)
        self.assertIn('-i', command)
        self.assertIn('0x80002048', command)
        self.assertIn('-r', command)
        self.assertIn('-d', command)
        self.assertNotIn('--parallel-ioctls', command)

    def test_merge_parallel_results_dedupes_findings_and_preserves_errors(self):
        base_basic = {
            'path': 'driver.sys',
            'time': {'ioctl handler': 1},
            'memory': {'ioctl handler': 2},
            'unique addr': {'ioctl handler': 3},
            'ioctl handler': '0x1000',
            'IoControlCodes': [],
        }
        vuln = {
            'title': 'arbitrary out',
            'description': '',
            'state': '<state>',
            'parameters': {'Port': 'dx'},
            'others': {},
        }
        worker_docs = [
            {'_output_path': 'a.json', 'basic': {'IoControlCodes': ['0x1']}, 'vuln': [vuln], 'error': ['worker warning']},
            {'_output_path': 'b.json', 'basic': {'IoControlCodes': ['0x2']}, 'vuln': [dict(vuln)], 'error': []},
        ]
        worker_results = [
            {'ioctl': 1, 'returncode': 0, 'timed_out': False, 'output_path': 'a.json', 'seconds': 1, 'peak_memory_kb': 10},
            {'ioctl': 2, 'returncode': 0, 'timed_out': False, 'output_path': 'b.json', 'seconds': 1, 'peak_memory_kb': 20},
        ]

        merged = ioctlance.merge_parallel_results(
            base_basic,
            [1, 2],
            worker_docs,
            ['coordinator warning'],
            worker_results,
            0,
            ioctlance.current_memory_usage(),
            {'timed_out': False, 'state_exploded': False},
        )

        self.assertEqual(merged['basic']['IoControlCodes'], ['0x1', '0x2'])
        self.assertEqual(len(merged['vuln']), 1)
        self.assertIn('coordinator warning', merged['error'])
        self.assertIn('worker warning', merged['error'])
        self.assertEqual(merged['basic']['parallel']['peak_worker_memory_kb'], 20)


if __name__ == '__main__':
    unittest.main()
