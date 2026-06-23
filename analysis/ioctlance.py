from importlib import reload
import utils
import globals
import hooks
import breakpoints
import opcodes
import techniques
import argparse
import time
import ipdb
try:
    import resource
except ImportError:
    resource = None
    import psutil
import IPython
import sys
import claripy
import json
import archinfo
import kernel_types
import angr
import subprocess
import logging
import os
import tempfile
from io import StringIO
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

from angr.exploration_techniques.director import ExecuteAddressGoal
import logging.config

logging.config.dictConfig({
    'version': 1,
    'disable_existing_loggers': True,
})
reload(logging)

def current_memory_usage():
    if resource is not None:
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return psutil.Process(os.getpid()).memory_info().rss // 1024


def stash_summary(simgr):
    return ', '.join(f'{name}={len(stash)}' for name, stash in simgr.stashes.items() if len(stash)) or 'empty'

def output_path_for_driver(driver_path):
    return globals.args.output if globals.args.output else driver_path + '.json'

def write_json_atomic(path, data):
    directory = os.path.dirname(os.path.abspath(path)) or '.'
    os.makedirs(directory, exist_ok=True)
    handle = tempfile.NamedTemporaryFile('w', delete=False, dir=directory, encoding='utf8')
    tmp_path = handle.name
    try:
        with handle:
            json.dump(data, handle, indent=4)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

def write_driver_info(driver_path):
    globals.driver_info['basic'] = globals.basic_info
    globals.driver_info['vuln'] = globals.vulns_info
    globals.driver_info['error'] = globals.error_msgs
    write_json_atomic(output_path_for_driver(driver_path), globals.driver_info)

def ordered_hex_union(*groups):
    seen = set()
    values = []
    for group in groups:
        for value in group or []:
            if isinstance(value, int):
                item = hex(value)
            else:
                item = str(value)
            if item not in seen:
                seen.add(item)
                values.append(item)
    return values

def normalized_json_key(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), default=str)

def merge_parallel_results(base_basic, discovered_ioctls, worker_docs, coordinator_errors, worker_results, start_time, start_memory, collection_info):
    merged_basic = json.loads(json.dumps(base_basic))
    worker_ioctl_groups = []
    for doc in worker_docs:
        worker_ioctl_groups.append(doc.get('basic', {}).get('IoControlCodes', []))

    merged_basic['IoControlCodes'] = ordered_hex_union([hex(i) for i in discovered_ioctls], *worker_ioctl_groups)
    merged_basic.setdefault('time', {})['hunting vulns'] = round(time.time() - start_time)
    merged_basic.setdefault('memory', {})['hunting vulns'] = current_memory_usage() - start_memory
    merged_basic.setdefault('unique addr', {})['hunting vulns'] = 0

    worker_metadata = []
    peak_memory = 0
    for result in worker_results:
        peak_memory = max(peak_memory, result.get('peak_memory_kb', 0) or 0)
        worker_metadata.append({
            'ioctl': hex(result['ioctl']) if isinstance(result.get('ioctl'), int) else str(result.get('ioctl')),
            'returncode': result.get('returncode'),
            'timed_out': bool(result.get('timed_out')),
            'output': result.get('output_path'),
            'seconds': result.get('seconds'),
            'peak_memory_kb': result.get('peak_memory_kb', 0),
        })

    merged_basic['parallel'] = {
        'enabled': True,
        'workers': worker_metadata,
        'timed_out_ioctls': [item['ioctl'] for item in worker_metadata if item['timed_out']],
        'collector': collection_info,
        'wall_time': merged_basic['time']['hunting vulns'],
        'peak_worker_memory_kb': peak_memory,
    }

    vulns = []
    seen_vulns = set()
    errors = list(coordinator_errors)
    for doc in worker_docs:
        for vuln in doc.get('vuln', []):
            key = normalized_json_key(vuln)
            if key in seen_vulns:
                continue
            seen_vulns.add(key)
            vulns.append(vuln)
        errors.extend(doc.get('error', []))

    for result in worker_results:
        if result.get('timed_out'):
            errors.append(f'parallel worker timeout for IoControlCode {hex(result["ioctl"])}')
        elif result.get('returncode') not in (0, None):
            errors.append(f'parallel worker failed for IoControlCode {hex(result["ioctl"])}: return code {result.get("returncode")}')
        elif result.get('missing_output'):
            errors.append(f'parallel worker produced no JSON for IoControlCode {hex(result["ioctl"])}')

    return {'basic': merged_basic, 'vuln': vulns, 'error': errors}

def parallel_worker_command(driver_path, ioctl_handler, ioctl, output_path, parsed_args, script_path=None):
    command = [sys.executable, script_path or __file__, '-o']

    command += ['-T', str(parsed_args.total_timeout)]
    command += ['-t', str(parsed_args.timeout)]
    if parsed_args.length:
        command += ['-l', str(parsed_args.length)]
    if parsed_args.bound:
        command += ['-b', str(parsed_args.bound)]
    if parsed_args.global_var != '0':
        command += ['-g', str(parsed_args.global_var)]
    if parsed_args.exclude:
        command += ['-e', parsed_args.exclude]
    if parsed_args.recursion:
        command.append('-r')
    if parsed_args.complete:
        command.append('-c')
    if parsed_args.debug:
        command.append('-d')

    command += ['-a', hex(ioctl_handler), '-i', hex(ioctl), '--output', output_path, driver_path]
    return command

def process_memory_kb(pid):
    try:
        import psutil as psutil_module
        return psutil_module.Process(pid).memory_info().rss // 1024
    except Exception:
        return 0

def run_parallel_workers(worker_specs, max_workers, worker_timeout):
    pending = list(worker_specs)
    running = []
    completed = []

    while pending or running:
        while pending and len(running) < max_workers:
            spec = pending.pop(0)
            stdout_handle = open(spec['stdout_path'], 'w', encoding='utf8')
            stderr_handle = open(spec['stderr_path'], 'w', encoding='utf8')
            proc = subprocess.Popen(spec['command'], stdout=stdout_handle, stderr=stderr_handle, encoding='utf8')
            running.append({
                **spec,
                'proc': proc,
                'stdout_handle': stdout_handle,
                'stderr_handle': stderr_handle,
                'started_at': time.time(),
                'peak_memory_kb': 0,
            })

        still_running = []
        for item in running:
            proc = item['proc']
            item['peak_memory_kb'] = max(item['peak_memory_kb'], process_memory_kb(proc.pid))
            timed_out = False
            if worker_timeout and time.time() - item['started_at'] > worker_timeout:
                proc.kill()
                timed_out = True

            returncode = proc.poll()
            if returncode is None and not timed_out:
                still_running.append(item)
                continue

            if returncode is None:
                returncode = proc.wait()

            item['stdout_handle'].close()
            item['stderr_handle'].close()
            completed.append({
                'ioctl': item['ioctl'],
                'command': item['command'],
                'output_path': item['output_path'],
                'returncode': returncode,
                'timed_out': timed_out,
                'seconds': round(time.time() - item['started_at'], 2),
                'peak_memory_kb': item['peak_memory_kb'],
                'missing_output': not os.path.isfile(item['output_path']),
            })

        running = still_running
        if running:
            time.sleep(0.25)

    return completed

def parallel_results_need_fallback(discovered_ioctls, worker_docs, worker_results):
    successful_results = [result for result in worker_results if result.get('returncode') == 0 and not result.get('timed_out') and not result.get('missing_output')]
    if not successful_results:
        return True

    docs_by_output = {doc.get('_output_path'): doc for doc in worker_docs}
    for result in successful_results:
        doc = docs_by_output.get(result['output_path'])
        ioctls = set(doc.get('basic', {}).get('IoControlCodes', [])) if doc else set()
        if hex(result['ioctl']) not in ioctls:
            return True

    return False

def worker_timeout_seconds():
    if not globals.args.total_timeout:
        return None
    return globals.args.total_timeout + 120

def ioctl_collection_timeout_seconds():
    if not globals.args.total_timeout:
        return 60
    return min(60, max(20, globals.args.total_timeout // 4))

def run_parallel_ioctl_analysis(driver_path, ioctl_handler, discovered_ioctls, base_basic, start_time, start_memory, collection_info):
    if not discovered_ioctls:
        return None

    max_workers = max(1, min(globals.args.parallel_ioctls, len(discovered_ioctls)))
    utils.print_info(f'starting {len(discovered_ioctls)} per-IOCTL workers with concurrency {max_workers}')

    output_dir = os.path.dirname(os.path.abspath(output_path_for_driver(driver_path))) or '.'
    os.makedirs(output_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ioctlance-workers-', dir=output_dir) as work_dir:
        worker_specs = []
        for ioctl in discovered_ioctls:
            output_path = os.path.join(work_dir, f'{ioctl:08x}.json')
            worker_specs.append({
                'ioctl': ioctl,
                'output_path': output_path,
                'stdout_path': os.path.join(work_dir, f'{ioctl:08x}.stdout.txt'),
                'stderr_path': os.path.join(work_dir, f'{ioctl:08x}.stderr.txt'),
                'command': parallel_worker_command(driver_path, ioctl_handler, ioctl, output_path, globals.args),
            })

        worker_results = run_parallel_workers(worker_specs, max_workers, worker_timeout_seconds())
        worker_docs = []
        for result in worker_results:
            if not os.path.isfile(result['output_path']):
                continue
            try:
                with open(result['output_path'], 'r', encoding='utf8') as f:
                    doc = json.load(f)
                    doc['_output_path'] = result['output_path']
                    worker_docs.append(doc)
            except (OSError, json.JSONDecodeError) as e:
                result['missing_output'] = True
                utils.print_error(f'cannot read worker JSON for IoControlCode {hex(result["ioctl"])}: {e}')

        if parallel_results_need_fallback(discovered_ioctls, worker_docs, worker_results):
            utils.print_error('parallel worker validation failed; falling back to monolithic analysis')
            return None

        return merge_parallel_results(
            base_basic,
            discovered_ioctls,
            worker_docs,
            list(globals.error_msgs),
            worker_results,
            start_time,
            start_memory,
            collection_info,
        )

def should_run_parallel_fanout(discovered_ioctls, collection_info):
    if collection_info.get('timed_out') or collection_info.get('state_exploded'):
        return True

    min_ioctl_count = max(16, globals.args.parallel_ioctls * 4)
    if len(discovered_ioctls) >= min_ioctl_count:
        return True

    utils.print_info(
        f'parallel IOCTL fanout skipped for {len(discovered_ioctls)} collected codes; '
        f'using monolithic analysis to avoid subprocess overhead'
    )
    return False

def likely_ioctl_value(value):
    value = int(value) & 0xffffffff
    if value == 0:
        return False
    try:
        obj = globals.proj.loader.main_object
        if obj.min_addr <= value <= obj.max_addr:
            return False
    except Exception:
        pass

    decoded = utils.decode_ioctl(value)
    return int(decoded['device_type'], 16) != 0 and int(decoded['function'], 16) != 0

def static_ioctl_candidates(ioctl_handler_addr):
    func = globals.cfg.kb.functions.get(ioctl_handler_addr)
    if not func:
        return []

    candidates = set()
    for block in func.blocks:
        for insn in block.capstone.insns:
            if insn.mnemonic.lower() not in ('cmp', 'sub'):
                continue
            for operand in insn.insn.operands:
                if operand.type != X86_OP_IMM:
                    continue
                value = operand.imm & 0xffffffff
                if likely_ioctl_value(value):
                    candidates.add(value)

    return sorted(candidates)

def strip_parallel_directory_args(argv):
    stripped = []
    skip_next = False
    for arg in argv:
        if skip_next:
            skip_next = False
            continue
        if arg in ('--parallel-ioctls', '--output'):
            skip_next = True
            continue
        if arg.startswith('--parallel-ioctls=') or arg.startswith('--output='):
            continue
        stripped.append(arg)
    return stripped

def fixup_import_symbols(state):
    globals.star_ps_process_type = fix_object_type_import(state, "PsProcessType", globals.ps_process_type)

def find_ioctl_handler():
    globals.phase = 1
    driver_object_addr = utils.next_base_addr()
    registry_path_addr = utils.next_base_addr()

    # Start from DriverEntry.
    state = globals.proj.factory.call_state(globals.proj.entry, driver_object_addr, registry_path_addr, cc=globals.mycc)
    
    # Here we cannot use list, or it will be passed by reference.
    state.globals['open_section_handles'] = ()
    state.globals['tainted_unicode_strings'] = ()
    state.globals['ioctl_handler'] = 0

    fixup_import_symbols(state)
    
    # Symbolize the data section to find the ioctl handler, but it increases the memory consumption.
    global_var = int(globals.args.global_var, 16)
    if global_var:
        for segment in globals.proj.loader.main_object.segments:
            if '.data' in segment.name:
                size = segment.memsize if segment.memsize <= global_var  else global_var
                data = claripy.BVS('.data', 8 * size).reversed
                state.memory.store(segment.vaddr, data, size)

    if globals.args.complete:
        driver_object = claripy.BVS('driver_object', 8 * 0x100)
        state.memory.store(driver_object_addr, driver_object)
        registry_path = claripy.BVS('registry_path', 8 * 0x100)
        state.memory.store(registry_path_addr, registry_path)

    # Detect IRP_MJ_DEVICE_CONTROL function pointer written.
    state.inspect.b('mem_write', mem_write_address=driver_object_addr + (0xe0 if globals.proj.arch.name == archinfo.ArchAMD64.name else 0x70), when=angr.BP_AFTER, action=breakpoints.b_mem_write_ioctl_handler)
    state.inspect.b('mem_write', mem_write_address=driver_object_addr + (0x60 if globals.proj.arch.name == archinfo.ArchAMD64.name else 0x30), when=angr.BP_AFTER, action=breakpoints.b_mem_write_DriverStartIo)
    state.inspect.b('call', when=angr.BP_BEFORE, action=breakpoints.b_call)

    globals.simgr = globals.proj.factory.simgr(state)
    globals.simgr.use_technique(angr.exploration_techniques.DFS())

    # Set loop bound.
    if globals.args.bound:
        globals.simgr.use_technique(angr.exploration_techniques.LoopSeer(cfg=globals.cfg, functions=None, bound=globals.args.bound))
        globals.simgr.use_technique(angr.exploration_techniques.LocalLoopSeer(bound=globals.args.bound))
    
    # Set length limit.
    if globals.args.length:
        globals.simgr.use_technique(angr.exploration_techniques.LengthLimiter(globals.args.length))

    # Set state explosion detection threshold.
    ed = techniques.ExplosionDetector(threshold=10000)
    globals.simgr.use_technique(ed)

    def filter_func(s):
        # Return false if ioctl handler not found.
        if not s.globals['ioctl_handler']:
            return False
        
        # If the complete mode on, we need to keep analyzing until the return value is STATUS_SUCCESS.
        if globals.args.complete:
            retval = globals.mycc.return_val(angr.types.BASIC_TYPES['long int']).get_value(s)
            return s.solver.satisfiable(extra_constraints=[retval == 0])
        else:
            return True

    # Start symbolic execution to find the ioctl handler.
    start_time = time.time()
    last_progress_elapsed = 0
    utils.print_info('start finding ioctl handler')
    for i in range(0x100000):
        elapsed = time.time() - start_time
        if globals.args.total_timeout and elapsed > globals.args.total_timeout:
            utils.print_info(f'reach total timeout while finding ioctl handler: {globals.args.total_timeout} seconds')
            break

        try:
            globals.simgr.step(num_inst=1)
        except Exception as e:
            utils.print_error(f'error on state {globals.simgr.active}: {str(e)}')
            globals.simgr.move(from_stash='active', to_stash='_Drop')

        utils.print_debug(f'simgr: {globals.simgr}\n\tactive: {globals.simgr.active}\n\tdeferred: {globals.simgr.deferred}\n\terrored: {globals.simgr.errored}\n\tdeadneded: {globals.simgr.deadended}')

        elapsed = time.time() - start_time
        if elapsed - last_progress_elapsed >= 30:
            utils.print_info(f'ioctl handler discovery progress: {i + 1} steps, {round(elapsed)} seconds, {stash_summary(globals.simgr)}')
            last_progress_elapsed = elapsed
        
        # If a state reach deadended, we check if the condition is satisfied with filter_func.
        globals.simgr.move(from_stash='deadended', to_stash='found', filter_func=filter_func)

        # Once there is a state in the found stash, or there is no active and deferred states, we break the loop.
        if len(globals.simgr.found) or (not len(globals.simgr.active) and not len(globals.simgr.deferred)):
            break
    else:
        utils.print_error('ioctl handler not found')
    
    if globals.simgr.errored:
        for s in globals.simgr.errored:
            utils.print_error(f'{repr(s)}')

    # Return the ioctl handler address and the state.
    if len(globals.simgr.found):
        success_state = globals.simgr.found[0]
        return globals.ioctl_handler, success_state
    else:
        utils.print_info(f'ioctl handler discovery ended with {stash_summary(globals.simgr)}')
        return globals.ioctl_handler, None

def fix_object_type_import(state: angr.SimState, object_type_name: str, object_type_import):    
    if not object_type_import:
        return None
    
    # An "object_type_import" points to a kernel memory containing our kernel-defined *ObjectType, which ioctlance intialize to 0
    ps_object_type = state.memory.load(object_type_import, state.arch.bytes, endness=state.arch.memory_endness)
    if not ps_object_type.concrete:
        utils.print_error(f"Unable to correctly evaluate {object_type_name} import")
        return None

    # We need to store a symbolic value to represent the *ObjectType to recognize it later inside a kernel function hook
    star_ps_object_type = claripy.BVS(f'*{object_type_name}', state.arch.bits)
    state.memory.store(ps_object_type, star_ps_object_type, state.arch.bytes, endness=state.arch.memory_endness, disable_actions=True, inspect=False)
    return star_ps_object_type

def prepare_hunting_state(driver_base_state: angr.SimState, ioctl_handler_addr, enable_vuln_breakpoints=True):
    if 'device_object_addr' in driver_base_state.globals:
        device_object_addr = claripy.BVV(driver_base_state.globals['device_object_addr'], driver_base_state.arch.bits)
    else:
        device_object_addr = claripy.BVS('device_object_addr', driver_base_state.arch.bits)
        driver_base_state.globals['open_section_handles'] = ()
        driver_base_state.globals['tainted_unicode_strings'] = ()

        global_var = int(globals.args.global_var, 16)
        if global_var:
            for segment in globals.proj.loader.main_object.segments:
                if '.data' in segment.name:
                    size = segment.memsize if segment.memsize <= global_var else global_var
                    data = claripy.BVS('.data', 8 * size).reversed
                    driver_base_state.memory.store(segment.vaddr, data, size)

    driver_base_state.globals['tainted_ProbeForRead'] = ()
    driver_base_state.globals['tainted_ProbeForWrite'] = ()
    driver_base_state.globals['tainted_MmIsAddressValid'] = ()
    driver_base_state.globals['tainted_eprocess'] = ()
    driver_base_state.globals['tainted_handles'] = ()
    driver_base_state.globals['tainted_objects'] = ()
    driver_base_state.globals['tainted_process_context_changing'] = ()
    driver_base_state.globals['handle_provenance'] = ()
    driver_base_state.globals['object_provenance'] = ()
    driver_base_state.globals['ioctl_context'] = {}
    
    state: angr.SimState = globals.proj.factory.call_state(ioctl_handler_addr, device_object_addr, globals.irp_addr, cc=globals.mycc,
                                                   base_state=driver_base_state)

    cr8 = claripy.BVS('cr8', state.arch.bits)
    state.registers.store('cr8', cr8)

    irp = claripy.BVS('irp_buf', 8 * 0x200)
    globals.SystemBuffer = claripy.BVS('SystemBuffer', state.arch.bits)
    globals.Type3InputBuffer = claripy.BVS('Type3InputBuffer', state.arch.bits)
    globals.UserBuffer = claripy.BVS('UserBuffer', state.arch.bits)
    globals.MdlAddress = claripy.BVS('MdlAddress', state.arch.bits)
    globals.DirectIoBuffer = claripy.BVS('DirectIoBuffer', state.arch.bits)
    
    while len(state.inspect._breakpoints['mem_write']) > 0:
        state.inspect._breakpoints['mem_write'].pop()
    while len(state.inspect._breakpoints['call']) > 0:
        state.inspect._breakpoints['call'].pop()
    if enable_vuln_breakpoints:
        state.inspect.b('mem_read', when=angr.BP_BEFORE, action=breakpoints.b_mem_read)
        state.inspect.b('mem_write', when=angr.BP_BEFORE, action=breakpoints.b_mem_write)
    state.inspect.b('call', when=angr.BP_BEFORE, action=breakpoints.b_call)

    state.memory.store(globals.irp_addr, irp)

    major_func, minor_func, globals.OutputBufferLength, globals.InputBufferLength, globals.IoControlCode = map(lambda x: claripy.BVS(*x), [
        ("MajorFunction", 8), ("MinorFunction", 8), ('OutputBufferLength', 32), ('InputBufferLength', 32),
        ('IoControlCode', 32)])
    
    fixup_import_symbols(state)

    # Set the initial value of the IRP.
    state.mem[globals.irp_addr].IRP.Tail.Overlay.s.u.CurrentStackLocation = globals.irsp_addr
    state.mem[globals.irp_addr].IRP.AssociatedIrp.SystemBuffer = globals.SystemBuffer
    state.mem[globals.irp_addr].IRP.UserBuffer = globals.UserBuffer
    state.mem[globals.irp_addr].IRP.MdlAddress = globals.MdlAddress
    state.mem[globals.irp_addr].IRP.RequestorMode = 1
    state.mem[globals.irsp_addr].IO_STACK_LOCATION.MajorFunction = 14
    state.mem[globals.irsp_addr].IO_STACK_LOCATION.MinorFunction = minor_func

    # Set the initial value of the IO_STACK_LOCATION.
    _params = state.mem[globals.irsp_addr].IO_STACK_LOCATION.Parameters
    _params.DeviceIoControl.OutputBufferLength.val = globals.OutputBufferLength
    _params.DeviceIoControl.InputBufferLength.val = globals.InputBufferLength
    _params.DeviceIoControl.Type3InputBuffer = globals.Type3InputBuffer
    
    # Set IoControlCode if specified.
    if globals.args.ioctlcode:
        _params.DeviceIoControl.IoControlCode.val = int(globals.args.ioctlcode, 16)
        state.add_constraints(globals.IoControlCode == int(globals.args.ioctlcode, 16))
    else:
        _params.DeviceIoControl.IoControlCode.val = globals.IoControlCode

    return state

def hunting(driver_base_state: angr.SimState, ioctl_handler_addr):
    globals.phase = 2
    state = prepare_hunting_state(driver_base_state, ioctl_handler_addr, enable_vuln_breakpoints=True)

    globals.simgr = globals.proj.factory.simgr(state)
    globals.simgr.populate('found', [])    
    globals.simgr.use_technique(angr.exploration_techniques.DFS())
        
    # Set loop bound.
    if globals.args.bound:
        globals.simgr.use_technique(angr.exploration_techniques.LoopSeer(cfg=globals.cfg, functions=None, bound=globals.args.bound))
        globals.simgr.use_technique(angr.exploration_techniques.LocalLoopSeer(bound=globals.args.bound))
    
    # Set length limit.
    if globals.args.length:
        globals.simgr.use_technique(angr.exploration_techniques.LengthLimiter(globals.args.length))

    # Set state explosion detection threshold.
    ed = techniques.ExplosionDetector(threshold=10000)
    globals.simgr.use_technique(ed)

    # Start symbolic execution to hunt vulnerabilities.
    while (len(globals.simgr.active) > 0 or len(globals.simgr.deferred) > 0) and not ed.state_exploded_bool:
        try:
            globals.simgr.step(num_inst=1)
        except Exception as e:
            utils.print_error(f'error on state {globals.simgr.active}: {str(e)}')
            globals.simgr.move(from_stash='active', to_stash='_Drop')
        utils.print_debug(f'simgr: {globals.simgr},\n\tactive: {globals.simgr.active}\n\tdeferred: {globals.simgr.deferred}\n\terrored: {globals.simgr.errored}\n\tdeadneded: {globals.simgr.deadended}')

    if ed.state_exploded_bool:
        utils.print_error('state explosion')

    if globals.simgr.errored:
        for s in globals.simgr.errored:
            utils.print_error(f'{repr(s)}')

def collect_ioctls(driver_base_state: angr.SimState, ioctl_handler_addr):
    globals.phase = 2
    old_collecting = globals.collecting_ioctls
    globals.collecting_ioctls = True
    start_time = time.time()
    try:
        state = prepare_hunting_state(driver_base_state, ioctl_handler_addr, enable_vuln_breakpoints=False)

        globals.simgr = globals.proj.factory.simgr(state)
        globals.simgr.use_technique(angr.exploration_techniques.DFS())

        if globals.args.bound:
            globals.simgr.use_technique(angr.exploration_techniques.LoopSeer(cfg=globals.cfg, functions=None, bound=globals.args.bound))
            globals.simgr.use_technique(angr.exploration_techniques.LocalLoopSeer(bound=globals.args.bound))

        if globals.args.length:
            globals.simgr.use_technique(angr.exploration_techniques.LengthLimiter(globals.args.length))

        collection_timeout = ioctl_collection_timeout_seconds()
        collector = techniques.IoctlCollector(threshold=10000, total_timeout=collection_timeout)
        globals.simgr.use_technique(collector)

        while (
            (len(globals.simgr.active) > 0 or len(globals.simgr.deferred) > 0)
            and not collector.state_exploded_bool
            and not collector.timed_out_bool
        ):
            try:
                globals.simgr.step(num_inst=1)
            except Exception as e:
                utils.print_error(f'error while collecting IOCTLs on state {globals.simgr.active}: {str(e)}')
                globals.simgr.move(from_stash='active', to_stash='_Drop')
            utils.print_debug(f'ioctl collector simgr: {globals.simgr}, {stash_summary(globals.simgr)}')

        if globals.simgr.errored:
            for s in globals.simgr.errored:
                utils.print_error(f'{repr(s)}')

        return collector.ioctls, {
            'timed_out': collector.timed_out_bool,
            'state_exploded': collector.state_exploded_bool,
            'seconds': round(time.time() - start_time),
            'timeout': collection_timeout,
        }
    finally:
        globals.collecting_ioctls = old_collecting


def find_hook_func():
    # Use signature to find memset and memcpy because they are not imported function in Windows kernel.
    memset_hook_address = None
    memcpy_hook_address = None

    for func_addr in globals.cfg.kb.functions:
        func = globals.cfg.kb.functions[func_addr]

        prefetchnta_count = 0
        for block in func.blocks:
            if len(block.capstone.insns) > 2:
                first = block.capstone.insns[0]
                second = block.capstone.insns[1]
                if first.mnemonic.lower() == 'movzx' and utils.normalize_capstone_operand(first.op_str) == 'edx,dl' and second.mnemonic.lower() in ('mov', 'movabs') and utils.normalize_capstone_operand(second.op_str) == 'r9,101010101010101':
                    memset_hook_address = func_addr
                    break

            for insn in block.capstone.insns:
                if insn.mnemonic.lower() == 'prefetchnta':
                    prefetchnta_count += 1
        
        if prefetchnta_count >= 2:
            memcpy_hook_address = func_addr

    # memset and memcpy are compiled as a function in a complicated way, so we have to find and hook them.
    if memset_hook_address:
        utils.print_debug(f'memset_hook_address: {hex(memset_hook_address)}')
        globals.proj.hook(memset_hook_address, hooks.HookMemset(cc=globals.mycc))
    if memcpy_hook_address:
        utils.print_debug(f'memcpy_hook_address: {hex(memcpy_hook_address)}')
        globals.proj.hook(memcpy_hook_address, hooks.HookMemcpy(cc=globals.mycc))


def capstone_disassembler():
    if globals.proj.arch.name == archinfo.ArchX86.name:
        disassembler = Cs(CS_ARCH_X86, CS_MODE_32)
        disassembler.skipdata = True
        return disassembler
    if globals.proj.arch.name == archinfo.ArchAMD64.name:
        disassembler = Cs(CS_ARCH_X86, CS_MODE_64)
        disassembler.skipdata = True
        return disassembler
    return None


def executable_regions():
    obj = globals.proj.loader.main_object
    regions = [r for r in obj.segments if getattr(r, 'is_executable', False)]
    if not regions and hasattr(obj, 'sections'):
        regions = [r for r in obj.sections if getattr(r, 'is_executable', False)]
    return regions


def executable_address(addr):
    return any(region.vaddr <= addr < region.vaddr + region.memsize for region in executable_regions())


def valid_handler_address(addr):
    obj = globals.proj.loader.main_object
    return obj.min_addr <= addr < obj.max_addr and executable_address(addr) and globals.cfg.kb.functions.get(addr) is not None


def reachable_function_addresses():
    try:
        entry_func = globals.cfg.kb.functions.floor_func(globals.proj.entry)
    except (KeyError, ValueError):
        return set(globals.cfg.kb.functions)

    if not entry_func:
        return set(globals.cfg.kb.functions)

    callgraph = globals.cfg.kb.functions.callgraph
    seen = set()
    stack = [entry_func.addr]

    while stack:
        func_addr = stack.pop()
        if func_addr in seen:
            continue
        seen.add(func_addr)

        if not callgraph.has_node(func_addr):
            continue
        for successor in callgraph.successors(func_addr):
            if successor not in seen and successor in globals.cfg.kb.functions:
                stack.append(successor)

    return seen or set(globals.cfg.kb.functions)


def register_name(insn, reg):
    return insn.insn.reg_name(reg).lower()


def memory_target(insn, mem):
    base = register_name(insn, mem.base) if mem.base else ''
    index = register_name(insn, mem.index) if mem.index else ''

    if base in ('rip', 'eip') and not index:
        return insn.address + insn.size + mem.disp
    if not base and not index:
        return mem.disp
    return None


def update_static_register_values(insn, register_values):
    mnemonic = insn.mnemonic.lower()
    operands = insn.insn.operands

    if mnemonic == 'call':
        register_values.clear()
        return

    if not operands or operands[0].type != X86_OP_REG:
        return

    dst = register_name(insn, operands[0].reg)
    value = None

    if len(operands) >= 2 and mnemonic == 'lea' and operands[1].type == X86_OP_MEM:
        value = memory_target(insn, operands[1].mem)
    elif len(operands) >= 2 and mnemonic in ('mov', 'movabs'):
        if operands[1].type == X86_OP_IMM:
            value = operands[1].imm
        elif operands[1].type == X86_OP_REG:
            value = register_values.get(register_name(insn, operands[1].reg))

    if value is not None:
        register_values[dst] = value
    elif mnemonic not in ('cmp', 'test'):
        register_values.pop(dst, None)


def static_dispatch_store_target(insn, ioctl_offset, register_values):
    mnemonic = insn.mnemonic.lower()
    operands = insn.insn.operands

    if mnemonic not in ('mov', 'movabs') or len(operands) < 2:
        return None

    dst, src = operands[0], operands[1]
    if dst.type != X86_OP_MEM:
        return None

    mem = dst.mem
    if not mem.base or mem.index or mem.disp != ioctl_offset:
        return None

    if src.type == X86_OP_IMM:
        target = src.imm
    elif src.type == X86_OP_REG:
        target = register_values.get(register_name(insn, src.reg))
    else:
        return None

    if target and valid_handler_address(target):
        return target
    return None


def find_static_ioctl_handler():
    ioctl_offset = 0xe0 if globals.proj.arch.name == archinfo.ArchAMD64.name else 0x70
    candidates = []

    for func_addr in reachable_function_addresses():
        func = globals.cfg.kb.functions.get(func_addr)
        if not func:
            continue

        for block in func.blocks:
            register_values = {}
            for insn in block.capstone.insns:
                target = static_dispatch_store_target(insn, ioctl_offset, register_values)
                if target:
                    candidates.append((target, insn.address, func_addr))
                update_static_register_values(insn, register_values)

    unique_handlers = sorted(set(candidate[0] for candidate in candidates))
    if len(unique_handlers) == 1:
        target, store_addr, func_addr = candidates[0]
        utils.print_info(f'statically recovered ioctl handler {hex(target)} from store {hex(store_addr)} in function {hex(func_addr)}')
        return target

    if len(unique_handlers) > 1:
        utils.print_info('static ioctl handler scan found multiple candidates: ' + ', '.join(hex(handler) for handler in unique_handlers))

    return 0


def format_instruction(insn):
    op_str = f' {insn.op_str}' if insn.op_str else ''
    return f'{insn.address:x}:\t{bytes(insn.bytes).hex(" ")}\t{insn.mnemonic}{op_str}'


def hook_target_instruction(insn):
    mnemonic = insn.mnemonic.lower()
    op_str = utils.normalize_capstone_operand(insn.op_str)
    addr = insn.address
    size = insn.size

    if mnemonic == 'out' and op_str.startswith('dx,'):
        globals.proj.hook(addr, opcodes.out_hook, size)
    elif mnemonic == 'in' and op_str.endswith(',dx'):
        globals.proj.hook(addr, opcodes.in_hook, size)
    elif mnemonic.startswith('int'):
        globals.proj.hook(addr, opcodes.int_hook, size)
    elif mnemonic == 'wrmsr':
        globals.proj.hook(addr, opcodes.wrmsr_hook, size)
    elif mnemonic == 'rdmsr':
        globals.proj.hook(addr, opcodes.rdmsr_hook, size)
    elif 'lock' in mnemonic and 'inc' not in mnemonic and 'dec' not in mnemonic:
        globals.proj.hook(addr, opcodes.lock_hook, size)
    elif mnemonic == 'rep movsb':
        globals.proj.hook(addr, opcodes.rep_movsb_hook, size)
    elif mnemonic == 'rep movsw':
        globals.proj.hook(addr, opcodes.rep_movsw_hook, size)
    elif mnemonic in ('rep movsd', 'rep movsl'):
        globals.proj.hook(addr, opcodes.rep_movsd_hook, size)
    elif mnemonic == 'rep stosb':
        globals.proj.hook(addr, opcodes.rep_stosb_hook, size)
    elif mnemonic == 'rep stosw':
        globals.proj.hook(addr, opcodes.rep_stosw_hook, size)
    elif mnemonic in ('rep stosd', 'rep stosl'):
        globals.proj.hook(addr, opcodes.rep_stosd_hook, size)
    elif mnemonic == 'rep stosq':
        globals.proj.hook(addr, opcodes.rep_stosq_hook, size)
    elif mnemonic == 'rdpmc':
        globals.proj.hook(addr, opcodes.rdpmc_hook, size)
    elif mnemonic.startswith('pushf'):
        globals.proj.hook(addr, opcodes.pushfw_hook, size)
    elif mnemonic.startswith('popf'):
        globals.proj.hook(addr, opcodes.popfw_hook, size)
    elif mnemonic in ('outsb', 'outsw', 'outsd', 'outsl'):
        globals.proj.hook(addr, opcodes.outs_hook, size)
    elif mnemonic in ('insb', 'insw', 'insd', 'insl'):
        globals.proj.hook(addr, opcodes.ins_hook, size)
    elif mnemonic == 'lfence':
        globals.proj.hook(addr, opcodes.lfence_hook, size)
    elif mnemonic == 'sidt':
        globals.proj.hook(addr, opcodes.sidt_hook, size)
    elif mnemonic == 'lidt':
        globals.proj.hook(addr, opcodes.lidt_hook, size)
    else:
        return False

    utils.print_debug(format_instruction(insn))
    return True


def find_targets(_driver_path):
    # Disassemble mapped executable regions with Capstone and hook opcodes that angr cannot model directly.
    disassembler = capstone_disassembler()
    if disassembler is None:
        utils.print_error(f'unsupported architecture for opcode scanning: {globals.proj.arch.name}')
        return

    hooked_count = 0
    for region in executable_regions():
        try:
            code = globals.proj.loader.memory.load(region.vaddr, region.memsize)
        except KeyError as e:
            utils.print_error(f'cannot read executable region at {hex(region.vaddr)}: {e}')
            continue

        for insn in disassembler.disasm(code, region.vaddr):
            if hook_target_instruction(insn):
                hooked_count += 1

    utils.print_info(f'hooked {hooked_count} target opcode instructions')

def _find_utf16_strings(data, prefix):
    found = []
    cursor = 0
    while True:
        cursor = data.find(prefix, cursor)
        if cursor == -1:
            break
        terminator = data.find(b'\x00\x00', cursor)
        if terminator == -1:
            break
        if (terminator - cursor) % 2:
            terminator += 1
        try:
            value = data[cursor:terminator].decode('utf-16le')
        except UnicodeDecodeError:
            cursor += len(prefix)
            continue
        if value and value not in found:
            found.append(value)
        cursor += len(prefix)
    return found

def collect_static_reachability(driver_path):
    reachability = globals.basic_info.setdefault('reachability', {})
    reachability['io_create_device_imported'] = bool(globals.proj.loader.find_symbol('IoCreateDevice'))
    reachability['io_create_device_secure_imported'] = bool(globals.proj.loader.find_symbol('IoCreateDeviceSecure'))
    if reachability['io_create_device_imported'] and not reachability['io_create_device_secure_imported']:
        reachability['missing_security_descriptor_likely'] = True

    try:
        with open(driver_path, 'rb') as f:
            data = f.read()
    except OSError:
        return

    device_names = _find_utf16_strings(data, '\\Device\\'.encode('utf-16le'))
    if device_names:
        globals.basic_info.setdefault('DeviceName', [])
        for name in device_names:
            if name not in globals.basic_info['DeviceName']:
                globals.basic_info['DeviceName'].append(name)

    symbolic_links = []
    for prefix in globals.DOS_DEVICES:
        symbolic_links.extend(_find_utf16_strings(data, prefix))
    if symbolic_links:
        reachability['symbolic_link_created'] = True
        reachability['symbolic_link_source'] = 'static_utf16_scan'
        globals.basic_info.setdefault('SymbolicLink', [])
        for name in symbolic_links:
            if name not in globals.basic_info['SymbolicLink']:
                globals.basic_info['SymbolicLink'].append(name)


def analyze_driver(driver_path):
    try:
        globals.proj = angr.Project(driver_path, auto_load_libs=False)
        utils.print_info(f'analyze driver {driver_path}')
    except:
        utils.print_error(f'cannot analyze {driver_path}')
        return
    utils.print_info(f'Driver loaded @ {hex(globals.proj.loader.main_object.min_addr)}')

    # Return 'wdm' if it is a WDM driver.
    driver_type = utils.find_driver_type()
    if driver_type != 'wdm':
        return

    # Get control flow graph.
    globals.cfg = globals.proj.analyses.CFGFast()

    # Customize calling convention for the SimProcs.
    if globals.proj.arch.name == archinfo.ArchX86.name:
        globals.mycc = angr.calling_conventions.SimCCStdcall(globals.proj.arch)
    else:
        globals.mycc = angr.calling_conventions.SimCCMicrosoftAMD64(globals.proj.arch)

    # Hook target kernel APIs.
    find_hook_func()
    collect_static_reachability(driver_path)
    
    if globals.args.exclude:
        for addr in [int(e, 16) for e in globals.args.exclude.split(',')]:
            utils.print_debug(f'exclude function address: {hex(addr)}')
            globals.proj.hook(addr, hooks.HookDoNothing(cc=globals.mycc))

    globals.DO_NOTHING = utils.next_base_addr()
    globals.proj.hook(globals.DO_NOTHING, hooks.HookDoNothing(cc=globals.mycc))
    globals.proj.hook_symbol('memset', hooks.HookMemset(cc=globals.mycc))
    globals.proj.hook_symbol('memmove', hooks.HookMemcpy(cc=globals.mycc))
    globals.proj.hook_symbol('memcpy', hooks.HookMemcpy(cc=globals.mycc))
    globals.proj.hook_symbol('ZwOpenSection', hooks.HookZwOpenSection(cc=globals.mycc))
    globals.proj.hook_symbol('RtlInitUnicodeString', hooks.HookRtlInitUnicodeString(cc=globals.mycc))
    globals.proj.hook_symbol('RtlCopyUnicodeString', hooks.HookRtlCopyUnicodeString(cc=globals.mycc))
    globals.proj.hook_symbol('IoStartPacket', hooks.HookIoStartPacket(cc=globals.mycc))
    globals.proj.hook_symbol('IoCreateDevice', hooks.HookIoCreateDevice(cc=globals.mycc))
    globals.proj.hook_symbol('IoCreateSymbolicLink', hooks.HookIoCreateSymbolicLink(cc=globals.mycc))
    globals.proj.hook_symbol('IoIs32bitProcess', hooks.HookIoIs32bitProcess(cc=globals.mycc))
    globals.proj.hook_symbol('RtlGetVersion', hooks.HookRtlGetVersion(cc=globals.mycc))
    globals.proj.hook_symbol('ExGetPreviousMode', hooks.HookExGetPreviousMode(cc=globals.mycc))
    globals.proj.hook_symbol('KeQueryActiveGroupCount', hooks.HookKeQueryActiveGroupCount(cc=globals.mycc))
    globals.proj.hook_symbol('KeQueryActiveProcessors', hooks.HookKeQueryActiveProcessors(cc=globals.mycc))
    globals.proj.hook_symbol('KeQueryActiveProcessorCountEx', hooks.HookKeQueryActiveProcessorCountEx(cc=globals.mycc))
    globals.proj.hook_symbol('ExInterlockedPopEntrySList', hooks.HookExInterlockedPopEntrySList(cc=globals.mycc))
    globals.proj.hook_symbol('ExQueryDepthSList', hooks.HookExQueryDepthSList(cc=globals.mycc))
    globals.proj.hook_symbol('ExpInterlockedPushEntrySList', hooks.HookExpInterlockedPushEntrySList(cc=globals.mycc))
    globals.proj.hook_symbol('ExpInterlockedPopEntrySList', hooks.HookExpInterlockedPopEntrySList(cc=globals.mycc))
    globals.proj.hook_symbol('PsGetVersion', hooks.HookPsGetVersion(cc=globals.mycc))
    globals.proj.hook_symbol('ExInitializeResourceLite', hooks.HookExInitializeResourceLite(cc=globals.mycc))
    globals.proj.hook_symbol('KeWaitForSingleObject', hooks.HookKeWaitForSingleObject(cc=globals.mycc))
    globals.proj.hook_symbol('RtlWriteRegistryValue', hooks.HookRtlWriteRegistryValue(cc=globals.mycc))
    globals.proj.hook_symbol('IoGetDeviceProperty', hooks.HookIoGetDeviceProperty(cc=globals.mycc))
    globals.proj.hook_symbol('KeReleaseMutex', hooks.HookKeReleaseMutex(cc=globals.mycc))
    globals.proj.hook_symbol('MmGetSystemRoutineAddress', hooks.HookMmGetSystemRoutineAddress(cc=globals.mycc))
    globals.proj.hook_symbol('FltGetRoutineAddress', hooks.HookFltGetRoutineAddress(cc=globals.mycc))
    globals.proj.hook_symbol('RtlGetElementGenericTable', hooks.HookDoNothing(cc=globals.mycc))
    globals.proj.hook_symbol('ExAcquireResourceExclusiveLite', hooks.HookDoNothing(cc=globals.mycc))
    globals.proj.hook_symbol('ProbeForRead', hooks.HookProbeForRead(cc=globals.mycc))
    globals.proj.hook_symbol('ProbeForWrite', hooks.HookProbeForWrite(cc=globals.mycc))
    globals.proj.hook_symbol('MmIsAddressValid', hooks.HookMmIsAddressValid(cc=globals.mycc))
    globals.proj.hook_symbol('ZwQueryInformationFile', hooks.HookZwQueryInformationFile(cc=globals.mycc))
    globals.proj.hook_symbol('ZwQueryInformationProcess', hooks.HookZwQueryInformationProcess(cc=globals.mycc))
    globals.proj.hook_symbol("ObReferenceObjectByHandle", hooks.HookObReferenceObjectByHandle(cc=globals.mycc))
    globals.proj.hook_symbol("ZwWriteFile", hooks.HookZwWriteFile(cc=globals.mycc))
    globals.proj.hook_symbol("ZwCreateKey", hooks.HookZwCreateKey(cc=globals.mycc))
    globals.proj.hook_symbol("ZwOpenKey", hooks.HookZwOpenKey(cc=globals.mycc))
    globals.proj.hook_symbol("ZwSetValueKey", hooks.HookZwSetValueKey(cc=globals.mycc))
    globals.proj.hook_symbol("ZwDeleteValueKey", hooks.HookZwDeleteValueKey(cc=globals.mycc))
    globals.proj.hook_symbol("ZwQueryValueKey", hooks.HookZwQueryValueKey(cc=globals.mycc))
    globals.proj.hook_symbol("NdisRegisterProtocolDriver", hooks.HookNdisRegisterProtocolDriver(cc=globals.mycc))
    globals.proj.hook_symbol("ZwTerminateProcess", hooks.HookZwTerminateProcess(cc=globals.mycc))
    globals.proj.hook_symbol("RtlQueryRegistryValues", hooks.HookRtlQueryRegistryValues(cc=globals.mycc))


    # Only hook for phase 2 to hunt vulnerabilities.
    globals.proj.hook_symbol("ExAllocatePool", hooks.HookExAllocatePool(cc=globals.mycc))
    globals.proj.hook_symbol("ExAllocatePool2", hooks.HookExAllocatePool2(cc=globals.mycc))
    globals.proj.hook_symbol("ExAllocatePool3", hooks.HookExAllocatePool3(cc=globals.mycc))
    globals.proj.hook_symbol("MmAllocateNonCachedMemory", hooks.HookMmAllocateNonCachedMemory(cc=globals.mycc))
    globals.proj.hook_symbol("ExAllocatePoolWithTag", hooks.HookExAllocatePoolWithTag(cc=globals.mycc))
    globals.proj.hook_symbol("MmAllocateContiguousMemorySpecifyCache", hooks.HookMmAllocateContiguousMemorySpecifyCache(cc=globals.mycc))
    globals.proj.hook_symbol('MmMapIoSpace', hooks.HookMmMapIoSpace(cc=globals.mycc))
    globals.proj.hook_symbol('MmMapIoSpaceEx', hooks.HookMmMapIoSpaceEx(cc=globals.mycc))
    globals.proj.hook_symbol('HalTranslateBusAddress', hooks.HookHalTranslateBusAddress(cc=globals.mycc))
    globals.proj.hook_symbol('ZwMapViewOfSection', hooks.HookZwMapViewOfSection(cc=globals.mycc))
    globals.proj.hook_symbol('ZwOpenProcess', hooks.HookZwOpenProcess(cc=globals.mycc))
    globals.proj.hook_symbol('PsLookupProcessByProcessId', hooks.HookPsLookupProcessByProcessId(cc=globals.mycc))
    globals.proj.hook_symbol('ObOpenObjectByPointer', hooks.HookObOpenObjectByPointer(cc=globals.mycc))
    globals.proj.hook_symbol('ZwDeleteFile', hooks.HookZwDeleteFile(cc=globals.mycc))
    globals.proj.hook_symbol('ZwOpenFile', hooks.HookZwOpenFile(cc=globals.mycc))
    globals.proj.hook_symbol('ZwCreateFile', hooks.HookZwCreateFile(cc=globals.mycc))
    globals.proj.hook_symbol('IoCreateFile', hooks.HookIoCreateFile(cc=globals.mycc))
    globals.proj.hook_symbol('IoCreateFileEx', hooks.HookIoCreateFileEx(cc=globals.mycc))
    globals.proj.hook_symbol('IoCreateFileSpecifyDeviceObjectHint', hooks.HookIoCreateFileSpecifyDeviceObjectHint(cc=globals.mycc))
    globals.proj.hook_symbol('ZwSetInformationFile', hooks.HookZwSetInformationFile(cc=globals.mycc))
    globals.proj.hook_symbol('ObCloseHandle', hooks.HookObCloseHandle(cc=globals.mycc))
    globals.proj.hook_symbol('KeStackAttachProcess', hooks.HookKeStackAttachProcess(cc=globals.mycc))
    globals.proj.hook_symbol('KeAttachProcess', hooks.HookKeAttachProcess(cc=globals.mycc))
    globals.proj.hook_symbol('ZwCreateJobObject', hooks.HookZwCreateJobObject(cc=globals.mycc))
    globals.proj.hook_symbol('ZwAssignProcessToJobObject', hooks.HookZwAssignProcessToJobObject(cc=globals.mycc))
    globals.proj.hook_symbol('ZwTerminateJobObject', hooks.HookZwTerminateJobObject(cc=globals.mycc))


    find_targets(driver_path)

    # Hook indirect jump.
    for indirect_jump in globals.cfg.indirect_jumps:
        indirect_jum_ins_addr = globals.cfg.indirect_jumps[indirect_jump].ins_addr
        if len(globals.proj.factory.block(indirect_jum_ins_addr).capstone.insns):
            op = utils.normalize_capstone_operand(globals.proj.factory.block(indirect_jum_ins_addr).capstone.insns[0].op_str)
            if op == 'rax' or op == 'rbx' or op == 'rcx' or op == 'rdx':
                utils.print_debug(f'indirect jmp {hex(globals.cfg.indirect_jumps[indirect_jump].ins_addr)}')
                globals.proj.hook(globals.cfg.indirect_jumps[indirect_jump].ins_addr, opcodes.indirect_jmp_hook, 0)

    if driver_type == 'wdm':
        # Parse the driver file and find device name by searching pattern.
        start_memory = current_memory_usage()
        start_time = time.time()

        globals.basic_info['time'] = {}
        globals.basic_info['memory'] = {}
        globals.basic_info['unique addr'] = {}

        # Resolve imported symbols addresses in driver memory
        globals.ps_process_type = utils.resolve_import_symbol_in_object(globals.proj.loader.main_object, "PsProcessType")

        # Find and return the address of ioctl handler by traversing DriverEntry and monitorirng ioctl handler.
        if globals.args.address:
            ioctl_handler, ioctl_handler_state = int(globals.args.address, 16), None
        elif not globals.args.complete:
            ioctl_handler = find_static_ioctl_handler()
            ioctl_handler_state = None
            if not ioctl_handler:
                ioctl_handler, ioctl_handler_state = find_ioctl_handler()
        else:
            ioctl_handler, ioctl_handler_state = find_ioctl_handler()

        globals.basic_info['ioctl handler'] = hex(ioctl_handler)
        globals.basic_info['time']['ioctl handler'] = round(time.time() - start_time)
        globals.basic_info['memory']['ioctl handler'] = current_memory_usage() - start_memory
        globals.basic_info['unique addr']['ioctl handler'] = len(set().union(*[list(l.history.bbl_addrs) for k in [globals.simgr.stashes[j] for j in [i for i in globals.simgr.stashes]] for l in k])) if globals.simgr else 0

        # If getting ioctl handler successfully, start hunting vulnerabilities.
        if ioctl_handler:
            utils.print_info(f'ioctl handler: {hex(ioctl_handler)}, ioctl handler state: {ioctl_handler_state}')
            
            if not ioctl_handler_state:
                utils.print_info(f'Use blank state to hunt vulnerabilities.')
                ioctl_handler_state = globals.proj.factory.blank_state()

            # Store the starting time, memory, history addresses.
            start_time = time.time()
            start_memory = current_memory_usage()
            start_unique_addr = len(set([i for i in ioctl_handler_state.history.bbl_addrs]))

            # Start hunting vulnerabilities.
            globals.basic_info['IoControlCodes'] = []
            parallel_result = None
            if globals.args.parallel_ioctls and not globals.args.ioctlcode:
                static_candidates = static_ioctl_candidates(ioctl_handler)
                static_collection_info = {
                    'timed_out': False,
                    'state_exploded': False,
                    'seconds': 0,
                    'source': 'static',
                    'candidate_count': len(static_candidates),
                }
                if static_candidates and not should_run_parallel_fanout(static_candidates, static_collection_info):
                    pass
                else:
                    collection_state = ioctl_handler_state.copy()
                    discovered_ioctls, collection_info = collect_ioctls(collection_state, ioctl_handler)
                    if discovered_ioctls and should_run_parallel_fanout(discovered_ioctls, collection_info):
                        base_basic = json.loads(json.dumps(globals.basic_info))
                        parallel_result = run_parallel_ioctl_analysis(
                            driver_path,
                            ioctl_handler,
                            discovered_ioctls,
                            base_basic,
                            start_time,
                            start_memory,
                            collection_info,
                        )
                    elif not discovered_ioctls:
                        utils.print_error('parallel IOCTL collection found no IoControlCodes; falling back to monolithic analysis')

            if parallel_result:
                globals.driver_info = parallel_result
                write_json_atomic(output_path_for_driver(driver_path), globals.driver_info)
                return

            hunting(ioctl_handler_state, ioctl_handler)

            # Store the ending time, memory, history addresses to get performance after hunting.
            globals.basic_info['time']['hunting vulns'] = round(time.time() - start_time)
            globals.basic_info['memory']['hunting vulns'] = current_memory_usage() - start_memory
            globals.basic_info['unique addr']['hunting vulns'] = len(set().union(*[list(l.history.bbl_addrs) for k in [globals.simgr.stashes[j] for j in [i for i in globals.simgr.stashes]] for l in k])) - start_unique_addr
        else:
            utils.print_error(f'ioctl handler: {hex(ioctl_handler)}, ioctl handler state: {ioctl_handler_state}\n')
        
        # Output the result to a json file.
        write_driver_info(driver_path)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('-i', '--ioctlcode', default=0, help='analyze specified IoControlCode (e.g. 22201c)')
    parser.add_argument('-T', '--total_timeout', type=int, default=1200, help='total timeout for the whole symbolic execution (default 1200, 0 to unlimited)')
    parser.add_argument('-t', '--timeout', type=int, default=40, help='timeout for analyze each IoControlCode (default 40, 0 to unlimited)')
    parser.add_argument('-l', '--length', type=int, default=0, help='the limit of number of instructions for technique LengthLimiter (default 0, 0 to unlimited)')
    parser.add_argument('-b', '--bound', type=int, default=0, help='the bound for technique LoopSeer (default 0, 0 to unlimited)')
    parser.add_argument('-g', '--global_var', default='0', help='symbolize how many bytes in .data section (default 0 hex)')
    parser.add_argument('-a', '--address', default=0, help='address of ioctl handler to directly start hunting with blank state (e.g. 140005c20)')
    parser.add_argument('-e', '--exclude', default='', help='exclude function address split with , (e.g. 140005c20,140006c20)')
    parser.add_argument('-o', '--overwrite', default=False, action='store_true', help='overwrite x.sys.json if x.sys has been analyzed (default False)')
    parser.add_argument('-r', '--recursion', default=False, action='store_true', help='do not kill state if detecting recursion (default False)')
    parser.add_argument('-c', '--complete', default=False, action='store_true', help='get complete base state (default False)')
    parser.add_argument('-d', '--debug', default=False, action='store_true', help='print debug info while analyzing (default False)')
    parser.add_argument('--parallel-ioctls', type=int, default=0, help='run discovered IoControlCodes in parallel subprocesses (default 0 disabled)')
    parser.add_argument('--output', default='', help=argparse.SUPPRESS)
    parser.add_argument('path', type=str, help='dir (including subdirectory) or file path to the driver(s) to analyze')
    globals.args = parser.parse_args()
    globals.args.parallel_ioctls = max(0, globals.args.parallel_ioctls)

    if os.path.isdir(globals.args.path):
        if globals.args.parallel_ioctls:
            utils.print_info('parallel IOCTL mode is disabled for directory traversal; child analyses will run serially')
        # If a directory given, analyze all the drivers in the directory.
        walks = [{'root': root, 'dirs': dirs, 'files': files} for root, dirs, files in os.walk(globals.args.path)]
        for walk in walks:
            root = walk['root']
            if root[-1] == '/':
                root = root[:-1]

            for f in walk['files']:
                if f.lower().endswith('.sys') or f.lower().endswith('.dll'):
                    driver_path = os.path.join(root, f)
                    if os.path.isfile(f'{driver_path}.json') and not globals.args.overwrite:
                        utils.print_info(f'{driver_path} had been analyzed.')
                        continue
                    globals.basic_info['path'] = driver_path
                    child_args = strip_parallel_directory_args(sys.argv[1:].copy())
                    try:
                        child_args[child_args.index(globals.args.path)] = driver_path
                    except ValueError:
                        child_args = [driver_path] + strip_parallel_directory_args(sys.argv[2:])
                    command = [sys.executable, __file__] + child_args
                    utils.print_info(f'{" ".join(command)}')
                    proc = subprocess.Popen(command, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, encoding='utf8')
                    timeout = globals.args.total_timeout * 3 if globals.args.total_timeout else None
                    try:
                        proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                        utils.print_error(f'total timeout while analyzing {driver_path}')
    elif os.path.isfile(globals.args.path):
        # Analyze the driver file if it is not analyzed before or overwrite specified.
        if not os.path.isfile(output_path_for_driver(globals.args.path)) or globals.args.overwrite:
            globals.basic_info['path'] = globals.args.path
            analyze_driver(globals.args.path)
        else:
            utils.print_info(f'{globals.args.path} had been analyzed.')
    else:
        utils.print_error(f'{globals.args.path} is not a dir or a file.')
