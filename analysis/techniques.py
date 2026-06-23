import angr
import utils
import ipdb
import time
import globals


class IoctlCollector(angr.exploration_techniques.ExplorationTechnique):
    def __init__(self, stashes=('active', 'deferred', 'errored'), threshold=10000, total_timeout=None):
        super(IoctlCollector, self).__init__()
        self._stashes = stashes
        self._threshold = threshold
        self._total_timeout = total_timeout
        self.total_time = time.time()
        self.ioctls = []
        self.state_exploded_bool = False
        self.timed_out_bool = False

    @staticmethod
    def _state_ioctl(state):
        if globals.IoControlCode is None:
            return None
        try:
            return state.solver.eval_one(globals.IoControlCode)
        except angr.errors.SimValueError:
            return None

    def _matches_ioctl(self, state, ioctl):
        found = state.globals.get('IoControlCode', None)
        if found == ioctl:
            return True

        concrete = self._state_ioctl(state)
        if concrete == ioctl:
            state.globals['IoControlCode'] = ioctl
            return True
        return False

    @staticmethod
    def _detect_recursion(state):
        callstack_func_addr = [c.func_addr for c in state.callstack]
        return len(callstack_func_addr) != len(set(callstack_func_addr))

    def step(self, simgr, stash='active', **kwargs):
        simgr = simgr.step(stash=stash, **kwargs)

        for state in list(simgr.active):
            ioctl = self._state_ioctl(state)
            if ioctl is None:
                continue

            state.globals['IoControlCode'] = ioctl
            if ioctl not in self.ioctls:
                self.ioctls.append(ioctl)
                utils.print_info(f'collected IoControlCode {hex(ioctl)}')

            for stash_name in ('active', 'deferred'):
                if hasattr(simgr, stash_name):
                    simgr.move(
                        from_stash=stash_name,
                        to_stash='_Drop',
                        filter_func=lambda s, current_ioctl=ioctl: self._matches_ioctl(s, current_ioctl),
                    )

        if not globals.args.recursion:
            for stash_name in self._stashes:
                if hasattr(simgr, stash_name):
                    simgr.move(from_stash=stash_name, to_stash='_Drop', filter_func=self._detect_recursion)

        if len(simgr.unconstrained) > 0:
            simgr.move(from_stash='unconstrained', to_stash='_Drop', filter_func=lambda _: True)

        total = 0
        for stash_name in self._stashes:
            if hasattr(simgr, stash_name):
                total += len(getattr(simgr, stash_name))

        if total >= self._threshold or (self._total_timeout and time.time() - self.total_time > self._total_timeout):
            if total >= self._threshold:
                utils.print_info(f'State explosion detected while collecting IOCTLs, over {total} states: {simgr}')
                self.state_exploded_bool = True
            else:
                utils.print_info(f'reach total timeout while collecting IOCTLs: {self._total_timeout} seconds')
                self.timed_out_bool = True

            for stash_name in self._stashes:
                if hasattr(simgr, stash_name):
                    simgr.move(from_stash=stash_name, to_stash='_Drop', filter_func=lambda _: True)

        return simgr


class ExplosionDetector(angr.exploration_techniques.ExplorationTechnique):
    def __init__(self, stashes=('active', 'deferred', 'errored'), threshold=1000):
        super(ExplosionDetector, self).__init__()
        self._stashes = stashes
        self._threshold = threshold
        self.total_time = time.time()
        self.ioctl_history = []
        self.ioctl_timer = {}
        self.state_exploded_bool = False

    def detect_recursion(self, state):
        # Kill the state if recursion detected.
        callstack_func_addr = [c.func_addr for c in state.callstack]
        if len(callstack_func_addr) != len(set(callstack_func_addr)):
            utils.print_debug(f'recursion detected {state}\n')
            return True
        return False

    def detect_timeout(self, state, ioctl):
        # Kill the state matching the IoControlCode.
        if 'IoControlCode' in state.globals:
            if state.globals['IoControlCode'] == ioctl:
                return True
        return False

    def step(self, simgr, stash='active', **kwargs):
        # Drop the states with specified IoControlCode if timeout.
        simgr = simgr.step(stash=stash, **kwargs)
        for state in simgr.active:
            if 'IoControlCode' not in state.globals and globals.IoControlCode != None:
                try:
                    # Evaluate an IoControlCode and store it in state.globals.
                    ioctl = state.solver.eval_one(globals.IoControlCode)
                    state.globals['IoControlCode'] = ioctl
                    if ioctl not in self.ioctl_history:
                        utils.print_info(f'start testing IoControlCode {hex(ioctl)}')
                        globals.basic_info['IoControlCodes'].append(hex(ioctl))
                        self.ioctl_timer[ioctl] = time.time()
                except angr.errors.SimValueError:
                    pass
            elif 'IoControlCode' in state.globals:
                # Drop the states if timeout.
                if globals.args.timeout and time.time() - self.ioctl_timer[state.globals['IoControlCode']] > globals.args.timeout:
                    for stash in self._stashes:
                        simgr.move(from_stash=stash, to_stash='_Drop', filter_func=lambda s: self.detect_timeout(s, state.globals['IoControlCode']))
                    utils.print_info(f'IoControlCode {hex(state.globals["IoControlCode"])} timeout: {globals.args.timeout} seconds')

        # Drop the states if recursion detected.
        if not globals.args.recursion:
            for stash in self._stashes:
                simgr.move(from_stash=stash, to_stash='_Drop', filter_func=self.detect_recursion)

        if len(simgr.unconstrained) > 0:
            simgr.move(from_stash='unconstrained', to_stash='_Drop', filter_func=lambda _: True)

        # Drop all states if the number of states more than the threshold.
        total = 0
        for st in self._stashes:
            if hasattr(simgr, st):
                total += len(getattr(simgr, st))

        # Drop all states if the total states more than the threshold or reaching timeout.
        if total >= self._threshold or (globals.args.total_timeout and time.time() - self.total_time > globals.args.total_timeout):
            if total >= self._threshold:
                utils.print_info(f'State explosion detected, over {total} states: {simgr}')
                self.state_exploded_bool = True
            elif time.time() - self.total_time > globals.args.total_timeout:
                utils.print_info(f'reach total timeout: {globals.args.total_timeout} seconds')
            
            for st in self._stashes:
                if hasattr(simgr, st):
                    simgr.move(from_stash=st, to_stash='_Drop', filter_func=lambda _: True)

        return simgr
