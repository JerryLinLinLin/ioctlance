import collections
import cle
from cle.backends.pe.relocation.generic import DllImport
from typing import Optional
import globals
import sys
import json

METHOD_BUFFERED = 0
METHOD_IN_DIRECT = 1
METHOD_OUT_DIRECT = 2
METHOD_NEITHER = 3

METHOD_NAMES = {
    METHOD_BUFFERED: 'METHOD_BUFFERED',
    METHOD_IN_DIRECT: 'METHOD_IN_DIRECT',
    METHOD_OUT_DIRECT: 'METHOD_OUT_DIRECT',
    METHOD_NEITHER: 'METHOD_NEITHER',
}

ACCESS_NAMES = {
    0: 'FILE_ANY_ACCESS',
    1: 'FILE_READ_ACCESS',
    2: 'FILE_WRITE_ACCESS',
    3: 'FILE_READ_WRITE_ACCESS',
}

OBJ_FORCE_ACCESS_CHECK = 0x400
FILE_DISPOSITION_INFORMATION = 13
USER_TAINT_ROOTS = (
    'SystemBuffer',
    'Type3InputBuffer',
    'UserBuffer',
    'InputBufferLength',
    'OutputBufferLength',
    'IoControlCode',
)

def normalize_capstone_operand(op_str):
    op_str = (op_str or '').lower().replace('0x', '').replace(' ', '')
    tokens = []
    for token in op_str.split(','):
        if token.endswith('h') and token[:-1] and token[0].isdigit() and all(c in '0123456789abcdef' for c in token[:-1]):
            token = token[:-1]
        tokens.append(token)
    return ','.join(tokens)

def tainted_buffer(s):
    roots = taint_roots(s)
    for root in USER_TAINT_ROOTS:
        if root in roots:
            return root
    return ''

def taint_roots(expr):
    roots = set()
    if expr is None:
        return roots

    for variable in getattr(expr, 'variables', set()) or set():
        for root in USER_TAINT_ROOTS:
            if root in variable:
                roots.add(root)

    expr_str = str(expr)
    for root in USER_TAINT_ROOTS:
        if root in expr_str:
            roots.add(root)
    return roots

def is_user_controlled(expr):
    return bool(taint_roots(expr))

def decode_ioctl(ioctl):
    value = int(ioctl)
    method = value & 0x3
    access = (value >> 14) & 0x3
    return {
        'value': hex(value),
        'device_type': hex((value >> 16) & 0xffff),
        'access': access,
        'access_name': ACCESS_NAMES.get(access, f'ACCESS_{access}'),
        'function': hex((value >> 2) & 0xfff),
        'method': method,
        'method_name': METHOD_NAMES.get(method, f'METHOD_{method}'),
    }

def current_ioctl_context(state):
    if globals.IoControlCode is None:
        return None

    try:
        ioctl = state.solver.eval(globals.IoControlCode)
    except Exception:
        return None

    context = decode_ioctl(ioctl)
    context['buffers'] = method_buffer_mapping(context['method'])
    return context

def method_buffer_mapping(method):
    if method == METHOD_BUFFERED:
        return {
            'input': 'IRP.AssociatedIrp.SystemBuffer',
            'output': 'IRP.AssociatedIrp.SystemBuffer',
        }
    if method in (METHOD_IN_DIRECT, METHOD_OUT_DIRECT):
        return {
            'input': 'IRP.AssociatedIrp.SystemBuffer',
            'output': 'IRP.MdlAddress mapped system address',
            'raw_output_pointer': 'IRP.UserBuffer',
        }
    return {
        'input': 'IO_STACK_LOCATION.Parameters.DeviceIoControl.Type3InputBuffer',
        'output': 'IRP.UserBuffer',
    }

def expr_key(state, expr):
    if expr is None:
        return ''
    variables = sorted(getattr(expr, 'variables', set()) or set())
    if variables:
        return '|'.join(variables)
    try:
        return hex(state.solver.eval(expr))
    except Exception:
        return str(expr)

def record_provenance(state, collection, expr, kind, source, user_controlled=False, details=None):
    entry = {
        'key': expr_key(state, expr),
        'expr': str(expr),
        'kind': kind,
        'source': source,
        'user_controlled': bool(user_controlled),
        'details': details or {},
    }
    state.globals[collection] = tuple(state.globals.get(collection, ())) + (entry,)
    return entry

def find_provenance(state, collection, expr, kind=None):
    key = expr_key(state, expr)
    expr_str = str(expr)
    matches = []
    for entry in tuple(state.globals.get(collection, ())):
        if kind is not None and entry.get('kind') != kind:
            continue
        if entry.get('key') == key or entry.get('expr') == expr_str:
            matches.append(entry)
    return matches

def record_handle(state, handle, kind, source, user_controlled=False, details=None):
    return record_provenance(state, 'handle_provenance', handle, kind, source, user_controlled, details)

def handle_is_user_controlled(state, handle, kind=None, raw_ok=False):
    if raw_ok and is_user_controlled(handle):
        return True
    return any(entry.get('user_controlled') for entry in find_provenance(state, 'handle_provenance', handle, kind))

def record_object(state, obj, kind, source, user_controlled=False, details=None):
    return record_provenance(state, 'object_provenance', obj, kind, source, user_controlled, details)

def object_is_user_controlled(state, obj, kind=None, raw_ok=False):
    if raw_ok and is_user_controlled(obj):
        return True
    return any(entry.get('user_controlled') for entry in find_provenance(state, 'object_provenance', obj, kind))

def object_attributes_info(state, ObjectAttributes):
    info = {
        'ObjectAttributes': str(ObjectAttributes),
        'ObjectName': '',
        'ObjectName.Buffer': '',
        'Attributes': '',
        'force_access_check_absent_possible': False,
        'user_controlled': False,
    }

    try:
        ObjectName = state.mem[ObjectAttributes].struct._OBJECT_ATTRIBUTES.ObjectName.resolved
        Attributes = state.mem[ObjectAttributes].struct._OBJECT_ATTRIBUTES.Attributes.resolved
        Buffer = state.mem[ObjectName].struct._UNICODE_STRING.Buffer.resolved
    except Exception:
        return info

    info['ObjectName'] = str(ObjectName)
    info['ObjectName.Buffer'] = str(Buffer)
    info['Attributes'] = str(Attributes)

    tmp_state = state.copy()
    try:
        tmp_state.solver.add(Attributes & OBJ_FORCE_ACCESS_CHECK == 0)
        info['force_access_check_absent_possible'] = tmp_state.satisfiable()
    except Exception:
        info['force_access_check_absent_possible'] = True

    try:
        object_name_value = state.memory.load(Buffer, 0x80, disable_actions=True, inspect=False)
        info['ObjectName.BufferValue'] = str(object_name_value.reversed)
    except Exception:
        object_name_value = None
        info['ObjectName.BufferValue'] = ''

    tainted_unicode_strings = tuple(state.globals.get('tainted_unicode_strings', ()))
    info['user_controlled'] = (
        str(Buffer) in tainted_unicode_strings
        or str(ObjectName) in tainted_unicode_strings
        or is_user_controlled(ObjectName)
        or is_user_controlled(Buffer)
        or is_user_controlled(object_name_value)
    )
    return info

def analyze_ObjectAttributes(func_name, state, ObjectAttributes):
    info = object_attributes_info(state, ObjectAttributes)

    # Check if the ObjectName is controllable and access checks are not forced.
    if info['force_access_check_absent_possible'] and info['user_controlled']:
        ret_addr = hex(state.callstack.ret_addr)
        print_vuln(f'ObjectName in ObjectAttributes controllable', func_name, state, {'ObjectAttributes': info}, {'return address': ret_addr})
    
    return info

def unicode_string_user_controlled(state, unicode_string_ptr):
    if is_user_controlled(unicode_string_ptr):
        return True

    try:
        buffer_ptr = state.mem[unicode_string_ptr].struct._UNICODE_STRING.Buffer.resolved
    except Exception:
        return False

    if str(buffer_ptr) in tuple(state.globals.get('tainted_unicode_strings', ())):
        return True

    try:
        data = state.memory.load(buffer_ptr, 0x80, disable_actions=True, inspect=False)
    except Exception:
        data = None

    return is_user_controlled(buffer_ptr) or is_user_controlled(data)

def _access_len_bytes(state, length):
    try:
        if isinstance(length, int):
            return max(1, length)
        if getattr(length, 'symbolic', False):
            return max(1, state.solver.min(length))
        return max(1, state.solver.eval(length))
    except Exception:
        return 1

def _offset_from_base(state, address, base):
    try:
        if str(address) == str(base):
            return 0
        diff = address - base
        value = state.solver.eval(diff)
        bits = diff.size()
        if value >= (1 << (bits - 1)):
            value -= 1 << bits
        if 0 <= value < 0x1000000:
            return value
    except Exception:
        return None
    return None

def _taint_base(expr):
    try:
        asts = [i for i in expr.children_asts()]
    except Exception:
        return expr

    for ast in asts:
        if tainted_buffer(ast):
            return ast
    return asts[0] if len(asts) > 1 else expr

def report_buffer_access(state, access, address, length):
    if state.globals.get('suppress_buffer_access_vulns', False):
        return True

    address_str = str(address)
    if 'SystemBuffer' not in address_str or '*' in address_str:
        return False

    base = _taint_base(address)
    if str(base) in state.globals.get('tainted_ProbeForRead', ()):
        return True
    if access == 'write' and str(base) in state.globals.get('tainted_ProbeForWrite', ()):
        return True
    if str(base) in state.globals.get('tainted_MmIsAddressValid', ()):
        return True

    offset = _offset_from_base(state, address, globals.SystemBuffer)
    if offset is None:
        return True

    access_len = _access_len_bytes(state, length)
    needed = offset + access_len
    limit = globals.InputBufferLength if access == 'read' else globals.OutputBufferLength
    limit_name = 'input' if access == 'read' else 'output'
    tmp_state = state.copy()

    try:
        tmp_state.solver.add(limit < needed)
        undersized_possible = tmp_state.satisfiable()
    except Exception:
        undersized_possible = False

    if undersized_possible:
        print_vuln(
            f'undersized {limit_name} buffer access',
            f'{access} {limit_name} buffer',
            state,
            {'buffer': 'SystemBuffer', 'offset': hex(offset), 'access_size': access_len, 'required_size': hex(needed)},
            {f'{access} from' if access == 'read' else f'{access} to': address_str},
        )
    return True

def next_base_addr(size=0x10000):
    v = globals.FIRST_ADDR
    globals.FIRST_ADDR += size
    return v


def print_eval(state, upto):
    # Evalute the target buffers and print.
    SystemBuffer = [hex(i) for i in state.solver.eval_upto(globals.SystemBuffer, upto)]
    InputBufferLength = [hex(i) for i in state.solver.eval_upto(globals.InputBufferLength, upto)]
    OutputBufferLength = [hex(i) for i in state.solver.eval_upto(globals.OutputBufferLength, upto)]
    IoControlCode = [hex(i) for i in state.solver.eval_upto(globals.IoControlCode, upto)]

    print(f'\teval (upto {upto}):\n\t\tIoControlCode: {IoControlCode}\n\t\tSystemBuffer: {SystemBuffer}\n\t\tInputBufferLength: {InputBufferLength}\n\t\tOutputBufferLength: {OutputBufferLength}')

def print_vuln(title, description, state, parameters, others):
    if getattr(globals, 'collecting_ioctls', False):
        return

    # Validate the address.
    if state.addr < 0x1337:
        return

    data = {}
    data['title'] = f'{title}'
    data['description'] = f'{description}'
    data['state'] = str(state)
    data['parameters'] = parameters

    IoControlCode = None 
    vuln_nnuple = None
    if (globals.IoControlCode is None):
        vuln_nnuple = (title, state.addr)
    else:
        IoControlCode = hex(state.solver.eval(globals.IoControlCode))
        vuln_nnuple = (title, state.addr, str(IoControlCode))
        # Evaluate the target buffers.
        SystemBuffer = hex(state.solver.eval(globals.SystemBuffer))
        Type3InputBuffer = hex(state.solver.eval(globals.Type3InputBuffer))
        UserBuffer = hex(state.solver.eval(globals.UserBuffer))
        InputBufferLength = hex(state.solver.eval(globals.InputBufferLength))
        OutputBufferLength = hex(state.solver.eval(globals.OutputBufferLength))
    
        # Set the information of the vulnerability.
        data['eval'] = {'IoControlCode': IoControlCode, 'SystemBuffer': SystemBuffer, 'Type3InputBuffer': Type3InputBuffer, 'UserBuffer': UserBuffer, 'InputBufferLength': InputBufferLength, 'OutputBufferLength': OutputBufferLength}
    
    
    if vuln_nnuple in globals.vulns_unique:
        return
    
    globals.vulns_unique.add(vuln_nnuple)
   
    data['others'] = others
    ioctl_context = current_ioctl_context(state)
    if ioctl_context:
        data['others']['ioctl_context'] = ioctl_context
    if globals.basic_info.get('reachability'):
        data['others']['reachability'] = globals.basic_info['reachability']
    if 'tainted_ProbeForRead' in state.globals and len(state.globals['tainted_ProbeForRead']) > 0:
        data['others']['ProbeForRead'] = state.globals['tainted_ProbeForRead']
    if 'tainted_ProbeForWrite' in state.globals and len(state.globals['tainted_ProbeForWrite']) > 0:
        data['others']['ProbeForWrite'] = state.globals['tainted_ProbeForWrite']
    if 'tainted_MmIsAddressValid' in state.globals and len(state.globals['tainted_MmIsAddressValid']) > 0:
        data['others']['MmIsAddressValid'] = state.globals['tainted_MmIsAddressValid']
    
    print(json.dumps(data, indent=4), '\n')
    globals.vulns_info.append(data)

def print_info(msg):
    print(f'[Info] {msg}\n')

def print_debug(msg):
    if globals.args.debug:
        print(f'[Debug] {msg}\n')

def print_error(msg):
    print(f'[Error] {msg}\n', file=sys.stderr)
    globals.error_msgs.append(msg)

def find_utf_16le_str(data, string):
    cursor = 0
    found = collections.deque()
    device_name = ""
    while cursor < len(data):
        cursor = data.find(string, cursor)
        if cursor == -1:
            break
        terminator = data.find(b'\x00\x00', cursor)
        if (terminator - cursor) % 2:
            terminator += 1
        match = data[cursor:terminator].decode('utf-16le')
        if match not in found:
            device_name = match
            found.append(match)
        cursor += len(string)

    return device_name

def read_buffer_from_unicode_string(state, unicode_string_pointer):
    us = state.mem[unicode_string_pointer].struct._UNICODE_STRING
    length_expr = us.Length.resolved
    max_length_expr = us.MaximumLength.resolved
    buffer_ptr_expr = us.Buffer.resolved

    length = state.solver.eval(length_expr)
    max_length = state.solver.eval(max_length_expr)
    buffer_addr = state.solver.eval(buffer_ptr_expr)

    if (length == 0) or (max_length == 0):
        return None
    
    raw_data = state.memory.load(buffer_addr, length, disable_actions=True, inspect=False)
    device_name_str = state.solver.eval(raw_data, cast_to=bytes).decode("utf-16le", errors="ignore")

    return device_name_str.strip() if device_name_str is not None else None

def find_driver_type():
    # Check if the driver is a WDM driver.
    driver_type = ''
    if globals.proj.loader.find_symbol('IoCreateDevice'):
        print_info(f'WDM driver: {globals.proj}')
        driver_type = 'wdm'
    else:
        print_info(f'Different driver type detected: {globals.proj}')

    return driver_type

def resolve_import_symbol_in_object(pe_object: cle.backends.pe.pe.PE, symbol_name: str) -> Optional[int]:
    if symbol_name not in pe_object.imports:
        return None
    
    sym_import: DllImport = pe_object.imports[symbol_name]
    return pe_object.min_addr + sym_import.relative_addr

def resolve_import_symbol(loader: cle.loader.Loader, symbol_name: str) -> Optional[int]:
    for obj in loader.all_objects:
       result = resolve_import_symbol_in_object(obj, symbol_name)
       if result:
            return result
    
    return None
