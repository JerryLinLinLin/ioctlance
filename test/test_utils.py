import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'analysis'))

import angr
import claripy
import globals
import utils


class UtilsTests(unittest.TestCase):
    def test_decode_ioctl(self):
        decoded = utils.decode_ioctl(0x2420039)
        self.assertEqual(decoded['device_type'], '0x242')
        self.assertEqual(decoded['access_name'], 'FILE_ANY_ACCESS')
        self.assertEqual(decoded['function'], '0xe')
        self.assertEqual(decoded['method_name'], 'METHOD_IN_DIRECT')

    def test_method_buffer_mapping(self):
        self.assertEqual(utils.method_buffer_mapping(utils.METHOD_BUFFERED)['output'], 'IRP.AssociatedIrp.SystemBuffer')
        self.assertEqual(utils.method_buffer_mapping(utils.METHOD_NEITHER)['input'], 'IO_STACK_LOCATION.Parameters.DeviceIoControl.Type3InputBuffer')

    def test_taint_roots_from_expression(self):
        expr = claripy.BVS('SystemBuffer', 64) + claripy.BVV(8, 64)
        self.assertIn('SystemBuffer', utils.taint_roots(expr))
        self.assertTrue(utils.is_user_controlled(expr))

    def test_buffer_range_report(self):
        state = angr.SimState(arch='AMD64')
        state.globals['tainted_ProbeForRead'] = ()
        state.globals['tainted_ProbeForWrite'] = ()
        state.globals['tainted_MmIsAddressValid'] = ()
        globals.SystemBuffer = claripy.BVS('SystemBuffer', 64)
        globals.InputBufferLength = claripy.BVS('InputBufferLength', 32)
        globals.OutputBufferLength = claripy.BVS('OutputBufferLength', 32)

        seen = []
        old_print_vuln = utils.print_vuln
        utils.print_vuln = lambda *args, **kwargs: seen.append(args)
        try:
            handled = utils.report_buffer_access(state, 'read', globals.SystemBuffer + 8, 4)
        finally:
            utils.print_vuln = old_print_vuln

        self.assertTrue(handled)
        self.assertEqual(seen[0][0], 'undersized input buffer access')
        self.assertEqual(seen[0][3]['required_size'], '0xc')

    def test_handle_provenance(self):
        state = angr.SimState(arch='AMD64')
        handle = claripy.BVS('process_handle', 64)
        utils.record_handle(state, handle, 'process', 'unit', True)
        self.assertTrue(utils.handle_is_user_controlled(state, handle, 'process'))
        self.assertFalse(utils.handle_is_user_controlled(state, handle, 'file'))

    def test_object_provenance_requires_record_by_default(self):
        state = angr.SimState(arch='AMD64')
        obj = claripy.BVS('SystemBuffer_object', 64)
        self.assertFalse(utils.object_is_user_controlled(state, obj, 'process'))
        self.assertTrue(utils.object_is_user_controlled(state, obj, 'process', raw_ok=True))


if __name__ == '__main__':
    unittest.main()
