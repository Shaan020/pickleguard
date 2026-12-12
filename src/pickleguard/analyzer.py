"""
Core Static Analysis Engine - OpcodeAnalyzer

Uses pickletools.genops to iterate pickle opcodes WITHOUT executing them.
Detects dangerous patterns: GLOBAL/STACK_GLOBAL + REDUCE, INST, OBJ, NEWOBJ, BUILD.

Key concepts explained:
- GENERATORS (yield): Allow streaming processing without loading all opcodes into memory.
  The analyzer yields findings one at a time as it iterates through the pickle stream.
- DATACLASSES: Clean, type-safe data containers that auto-generate __init__, __repr__, etc.
- MEMO: Pickle's internal cache (dict: index -> object). Used for BINPUT/BINGET/MEMOIZE.
  For STACK_GLOBAL (protocol 4+), module and name are pushed onto stack as strings,
  then STACK_GLOBAL pops them. We track string pushes to recover the module+name.
"""

import pickletools
from dataclasses import dataclass, field
from typing import Iterator, Optional


# =============================================================================
# Finding Dataclass - Represents a single suspicious pattern detected
# =============================================================================

@dataclass
class Finding:
    """
    A single suspicious finding in the pickle stream.

    Attributes:
        opcode: The opcode name that triggered the finding (e.g., 'GLOBAL', 'REDUCE')
        position: Byte offset in the pickle stream where this opcode occurs
        module: Module name (e.g., 'os', 'subprocess', 'builtins')
        name: Function/class name (e.g., 'system', 'run', 'eval')
        severity: 'critical', 'high', 'medium', 'low', 'info'
        reason: Human-readable explanation of why this is suspicious
        arg_repr: String representation of the opcode argument (for debugging)
    """
    opcode: str
    position: int
    module: str
    name: str
    severity: str
    reason: str
    arg_repr: str = ''

    def __str__(self) -> str:
        return f"[{self.severity.upper()}] {self.opcode} {self.module}.{self.name} @ pos {self.position}: {self.reason}"


# =============================================================================
# Blocklist - Known dangerous globals that can execute code
# =============================================================================

# Blocklist of dangerous (module, name) pairs.
# If ANY of these appear with REDUCE/INST/OBJ/NEWOBJ/BUILD, it's a CRITICAL finding.
# Format: (module_name, function_name) -> severity_hint
BLOCKLIST: dict[tuple[str, str], str] = {
    # Shell command execution
    ('os', 'system'): 'critical',
    ('os', 'popen'): 'critical',
    ('nt', 'system'): 'critical',  # Windows alias for os
    ('nt', 'popen'): 'critical',   # Windows alias for os
    ('posix', 'system'): 'critical',
    ('posix', 'popen'): 'critical',
    ('commands', 'getstatusoutput'): 'critical',
    ('commands', 'getoutput'): 'critical',

    # Subprocess execution
    ('subprocess', 'run'): 'critical',
    ('subprocess', 'Popen'): 'critical',
    ('subprocess', 'call'): 'critical',
    ('subprocess', 'check_call'): 'critical',
    ('subprocess', 'check_output'): 'critical',
    ('subprocess', 'getstatusoutput'): 'critical',
    ('subprocess', 'getoutput'): 'critical',

    # Code execution / evaluation
    ('builtins', 'eval'): 'critical',
    ('builtins', 'exec'): 'critical',
    ('builtins', 'compile'): 'critical',
    ('__builtin__', 'eval'): 'critical',  # Python 2 name
    ('__builtin__', 'exec'): 'critical',
    ('__builtin__', 'compile'): 'critical',

    # Dynamic import
    ('builtins', '__import__'): 'critical',
    ('__builtin__', '__import__'): 'critical',
    ('importlib', 'import_module'): 'high',

    # File operations (can read/write files)
    ('builtins', 'open'): 'high',
    ('__builtin__', 'open'): 'high',
    ('io', 'open'): 'high',
    ('pathlib', 'Path'): 'medium',  # Can be used for file access

    # Network access
    ('socket', 'socket'): 'high',
    ('socket', 'create_connection'): 'high',
    ('urllib.request', 'urlopen'): 'high',
    ('urllib', 'urlopen'): 'high',
    ('http.client', 'HTTPConnection'): 'medium',
    ('requests', 'get'): 'high',
    ('requests', 'post'): 'high',
    ('requests', 'request'): 'high',

    # File system manipulation
    ('shutil', 'rmtree'): 'critical',
    ('shutil', 'copy'): 'medium',
    ('shutil', 'move'): 'medium',
    ('os', 'remove'): 'high',
    ('os', 'unlink'): 'high',
    ('os', 'rmdir'): 'high',
    ('os', 'mkdir'): 'medium',
    ('os', 'makedirs'): 'medium',
    ('os', 'rename'): 'medium',
    ('os', 'replace'): 'medium',
    ('os', 'chmod'): 'medium',
    ('os', 'chown'): 'medium',

    # Process/thread manipulation
    ('ctypes', 'CDLL'): 'critical',
    ('ctypes', 'WinDLL'): 'critical',
    ('ctypes', 'cdll'): 'critical',
    ('ctypes', 'windll'): 'critical',
    ('multiprocessing', 'Process'): 'high',
    ('threading', 'Thread'): 'medium',
    ('pty', 'spawn'): 'critical',
    ('pty', 'fork'): 'critical',

    # Pickle-specific dangerous classes
    ('pickle', 'Unpickler'): 'high',
    ('_pickle', 'Unpickler'): 'high',

    # Dangerous builtins for object manipulation
    ('builtins', 'getattr'): 'medium',
    ('builtins', 'setattr'): 'medium',
    ('builtins', 'delattr'): 'medium',
    ('builtins', 'globals'): 'medium',
    ('builtins', 'locals'): 'medium',
    ('builtins', 'vars'): 'medium',
    ('builtins', '__build_class__'): 'high',
}


# =============================================================================
# Allowlist - Known safe globals commonly used in ML models
# =============================================================================

# Allowlist of (module, name) pairs that are considered SAFE for ML models.
# In DEFAULT-DENY mode, anything NOT on this list is flagged as "unknown/suspicious".
# This is the key differentiator: blocklists miss unknown dangers; allowlists flag unknowns.
ALLOWLIST: set[tuple[str, str]] = {
    # Collections - very common in pickled ML objects
    ('collections', 'OrderedDict'),
    ('collections', 'defaultdict'),
    ('collections', 'Counter'),
    ('collections', 'deque'),
    ('collections', 'namedtuple'),
    ('collections', 'UserDict'),
    ('collections', 'UserList'),
    ('collections', 'UserString'),
    ('collections', 'ChainMap'),

    # Built-in types (safe constructors)
    ('builtins', 'dict'),
    ('builtins', 'list'),
    ('builtins', 'tuple'),
    ('builtins', 'set'),
    ('builtins', 'frozenset'),
    ('builtins', 'str'),
    ('builtins', 'bytes'),
    ('builtins', 'bytearray'),
    ('builtins', 'int'),
    ('builtins', 'float'),
    ('builtins', 'bool'),
    ('builtins', 'complex'),
    ('builtins', 'range'),
    ('builtins', 'slice'),
    ('builtins', 'property'),
    ('builtins', 'staticmethod'),
    ('builtins', 'classmethod'),
    ('builtins', 'super'),
    ('builtins', 'object'),
    ('builtins', 'type'),
    ('builtins', 'Exception'),
    ('builtins', 'BaseException'),

    # copyreg - used for pickling custom objects
    ('copyreg', '__newobj__'),
    ('copyreg', '__newobj_ex__'),
    ('copyreg', '__reduce_ex__'),

    # NumPy - extremely common in ML models
    ('numpy', 'ndarray'),
    ('numpy', 'dtype'),
    ('numpy.core.multiarray', '_reconstruct'),
    ('numpy.core.multiarray', 'scalar'),
    ('numpy.core', 'dtype'),
    ('numpy.core', 'ndarray'),
    ('numpy', 'array'),
    ('numpy', 'zeros'),
    ('numpy', 'ones'),
    ('numpy', 'empty'),
    ('numpy', 'arange'),
    ('numpy', 'linspace'),

    # PyTorch - very common in .pt/.pth files
    ('torch', 'Tensor'),
    ('torch', 'FloatTensor'),
    ('torch', 'DoubleTensor'),
    ('torch', 'HalfTensor'),
    ('torch', 'ByteTensor'),
    ('torch', 'CharTensor'),
    ('torch', 'ShortTensor'),
    ('torch', 'IntTensor'),
    ('torch', 'LongTensor'),
    ('torch', 'BoolTensor'),
    ('torch._utils', '_rebuild_tensor_v2'),
    ('torch._utils', '_rebuild_tensor'),
    ('torch.storage', 'FloatStorage'),
    ('torch.storage', 'DoubleStorage'),
    ('torch.storage', 'HalfStorage'),
    ('torch.storage', 'ByteStorage'),
    ('torch.storage', 'CharStorage'),
    ('torch.storage', 'ShortStorage'),
    ('torch.storage', 'IntStorage'),
    ('torch.storage', 'LongStorage'),
    ('torch.storage', 'BoolStorage'),
    ('torch.nn.modules.module', '_load_from_state_dict'),
    ('torch.nn', 'Module'),
    ('torch.optim', 'Optimizer'),

    # Python standard library - commonly pickled safe objects
    ('datetime', 'datetime'),
    ('datetime', 'date'),
    ('datetime', 'time'),
    ('datetime', 'timedelta'),
    ('datetime', 'timezone'),
    ('decimal', 'Decimal'),
    ('fractions', 'Fraction'),
    ('uuid', 'UUID'),
    ('pathlib', 'Path'),
    ('pathlib', 'PosixPath'),
    ('pathlib', 'WindowsPath'),
    ('enum', 'Enum'),
    ('enum', 'IntEnum'),
    ('enum', 'Flag'),
    ('enum', 'IntFlag'),
    ('types', 'SimpleNamespace'),
    ('typing', 'NamedTuple'),

    # scikit-learn
    ('sklearn.utils', '_joblib'),
    ('sklearn.tree', 'DecisionTreeClassifier'),
    ('sklearn.tree', 'DecisionTreeRegressor'),
    ('sklearn.ensemble', 'RandomForestClassifier'),
    ('sklearn.ensemble', 'RandomForestRegressor'),
    ('sklearn.linear_model', 'LogisticRegression'),
    ('sklearn.linear_model', 'LinearRegression'),
    ('sklearn.svm', 'SVC'),
    ('sklearn.svm', 'SVR'),
    ('sklearn.neighbors', 'KNeighborsClassifier'),
    ('sklearn.neighbors', 'KNeighborsRegressor'),
    ('sklearn.cluster', 'KMeans'),
    ('sklearn.preprocessing', 'StandardScaler'),
    ('sklearn.preprocessing', 'MinMaxScaler'),
    ('sklearn.pipeline', 'Pipeline'),
    ('sklearn.compose', 'ColumnTransformer'),

    # joblib (used by sklearn)
    ('joblib.numpy_pickle', 'load'),
    ('joblib', 'load'),

    # pandas
    ('pandas.core.frame', 'DataFrame'),
    ('pandas.core.series', 'Series'),
    ('pandas.core.indexes.base', 'Index'),
    ('pandas', 'DataFrame'),
    ('pandas', 'Series'),

    # xgboost / lightgbm
    ('xgboost.core', 'Booster'),
    ('xgboost', 'Booster'),
    ('lightgbm', 'Booster'),
    ('lightgbm.basic', 'Booster'),

    # transformers / huggingface
    ('transformers', 'PreTrainedModel'),
    ('transformers.modeling_utils', 'PreTrainedModel'),
}


# =============================================================================
# OpcodeAnalyzer - The Core Engine
# =============================================================================

class OpcodeAnalyzer:
    """
    Static analysis engine for pickle byte streams.

    Uses pickletools.genops to iterate opcodes WITHOUT executing the pickle.
    Tracks the memo (pickle's internal cache) to resolve STACK_GLOBAL arguments.

    Key opcodes we monitor:
    - GLOBAL (protocol 0-3): Pushes global by module+name from stream
    - STACK_GLOBAL (protocol 4+): Pops module+name from stack (dynamic)
    - INST (protocol 0): Old-style class instantiation (module+name from stream)
    - OBJ (protocol 1+): Build object from callable + args on stack
    - NEWOBJ (protocol 2+): New-style class instantiation
    - REDUCE: Calls callable(*args) - THE MOST DANGEROUS OPCODE
    - BUILD: Calls __setstate__ or sets attributes - can be dangerous
    - BINPUT/BINGET/MEMOIZE: Memo (cache) operations - needed for STACK_GLOBAL
    """

    # Opcodes that push a callable onto the stack (potential REDUCE targets)
    CALLABLE_OPCODES = {'GLOBAL', 'STACK_GLOBAL', 'INST', 'OBJ', 'NEWOBJ'}

    # Opcodes that EXECUTE code (the danger zones)
    EXECUTION_OPCODES = {'REDUCE', 'BUILD'}

    # Opcodes that push strings onto stack (for STACK_GLOBAL tracking)
    STRING_OPCODES = {
        'STRING', 'BINSTRING', 'SHORT_BINSTRING',
        'UNICODE', 'BINUNICODE', 'BINUNICODE8',
        'SHORT_BINUNICODE',
    }

    def __init__(
        self,
        allowlist_mode: bool = False,
        custom_blocklist: Optional[dict[tuple[str, str], str]] = None,
        custom_allowlist: Optional[set[tuple[str, str]]] = None,
    ):
        """
        Args:
            allowlist_mode: If True, use default-deny (allowlist) mode.
                           If False, use blocklist mode (default).
            custom_blocklist: Additional (module, name) -> severity pairs to block.
            custom_allowlist: Additional (module, name) pairs to allow.
        """
        self.allowlist_mode = allowlist_mode
        self.blocklist = dict(BLOCKLIST)
        self.allowlist = set(ALLOWLIST)

        if custom_blocklist:
            self.blocklist.update(custom_blocklist)
        if custom_allowlist:
            self.allowlist.update(custom_allowlist)

        # Internal state during analysis
        self._memo: dict[int, object] = {}  # Memo index -> object
        self._stack: list[object] = []      # Simulated pickle stack
        self._string_stack: list[tuple[int, str]] = []  # (position, string_value) for STACK_GLOBAL
        self._findings: list[Finding] = []
        self._current_pos: int = 0

    def analyze(self, pickle_bytes: bytes) -> list[Finding]:
        """
        Analyze a pickle byte stream and return all findings.

        Args:
            pickle_bytes: Raw pickle data.

        Returns:
            List of Finding objects (empty if clean).
        """
        # Reset state
        self._memo.clear()
        self._stack.clear()
        self._string_stack.clear()
        self._findings.clear()
        self._current_pos = 0

        try:
            # Iterate through all opcodes using pickletools.genops
            # genops yields (opcode_info, arg, position)
            for opcode_info, arg, pos in pickletools.genops(pickle_bytes):
                self._current_pos = pos
                self._process_opcode(opcode_info, arg, pos)

        except Exception as e:
            # Malformed/truncated pickle - return error finding but don't crash
            self._findings.append(Finding(
                opcode='ERROR',
                position=self._current_pos,
                module='',
                name='',
                severity='high',
                reason=f'Malformed or truncated pickle: {type(e).__name__}: {e}',
                arg_repr=str(e),
            ))

        return self._findings

    def _process_opcode(self, opcode_info: pickletools.OpcodeInfo, arg: object, pos: int) -> None:
        """
        Process a single opcode, updating internal state and checking for threats.

        This is where the magic happens - we simulate the pickle VM's stack/memo
        to track what callables are being pushed and when they're executed.
        """
        op_name = opcode_info.name

        # Track string pushes for STACK_GLOBAL resolution
        if op_name in self.STRING_OPCODES:
            # arg is the string value (bytes or str)
            str_val = arg.decode('utf-8', errors='replace') if isinstance(arg, bytes) else str(arg)
            self._string_stack.append((pos, str_val))
            self._stack.append(str_val)
            return

        # Memo operations - update our simulated memo
        if op_name in ('BINPUT', 'BINGET', 'MEMOIZE', 'LONG_BINPUT', 'LONG_BINGET'):
            self._handle_memo_op(op_name, arg, pos)
            return

        # Handle callable-pushing opcodes
        if op_name in self.CALLABLE_OPCODES:
            self._handle_callable_op(op_name, arg, pos)
            return

        # Handle execution opcodes (REDUCE, BUILD) - check what's on stack
        if op_name in self.EXECUTION_OPCODES:
            self._handle_execution_op(op_name, arg, pos)
            return

        # Handle stack manipulation opcodes that affect our tracking
        if op_name in ('MARK', 'POP', 'POP_MARK', 'DUP', 'GET', 'APPEND', 'APPENDS',
                       'SETITEM', 'SETITEMS', 'DICT', 'EMPTY_DICT', 'LIST', 'EMPTY_LIST',
                       'TUPLE', 'EMPTY_TUPLE', 'SET', 'FROZENSET'):
            self._handle_stack_op(op_name, arg, pos)
            return

        # For all other opcodes, just push a placeholder to maintain stack depth roughly
        # (We don't need perfect simulation, just enough to track callables)
        if opcode_info.arg is not None:
            self._stack.append(('opcode_arg', op_name, arg))

    def _handle_memo_op(self, op_name: str, arg: object, pos: int) -> None:
        """Handle memo (cache) operations: BINPUT, BINGET, MEMOIZE, etc."""
        if op_name in ('BINPUT', 'LONG_BINPUT'):
            # Store top of stack into memo at index arg
            if self._stack:
                self._memo[arg] = self._stack[-1]
        elif op_name in ('BINGET', 'LONG_BINGET'):
            # Push memo[arg] onto stack
            if arg in self._memo:
                self._stack.append(self._memo[arg])
        elif op_name == 'MEMOIZE':
            # Protocol 5: memoize the top of stack at next available index
            if self._stack:
                idx = len(self._memo)
                self._memo[idx] = self._stack[-1]

    def _handle_callable_op(self, op_name: str, arg: object, pos: int) -> None:
        """
        Handle opcodes that push a callable onto the stack.

        For GLOBAL/INST (protocol 0-3): arg is (module, name) tuple from stream
        For STACK_GLOBAL (protocol 4+): module and name are on stack as strings
        For OBJ/NEWOBJ: callable is already on stack, arg is not used
        """
        if op_name == 'GLOBAL':
            # Protocol 0-3: arg is (module_bytes, name_bytes)
            if isinstance(arg, tuple) and len(arg) == 2:
                module = arg[0].decode('utf-8', errors='replace') if isinstance(arg[0], bytes) else str(arg[0])
                name = arg[1].decode('utf-8', errors='replace') if isinstance(arg[1], bytes) else str(arg[1])
                callable_info = ('global', module, name)
                self._stack.append(callable_info)
                self._check_callable(module, name, pos, 'GLOBAL')

        elif op_name == 'STACK_GLOBAL':
            # Protocol 4+: pops name then module from stack (both should be strings)
            # Stack top is name, next is module (LIFO)
            name, module = self._pop_string_from_stack()
            if module is not None and name is not None:
                callable_info = ('stack_global', module, name)
                self._stack.append(callable_info)
                self._check_callable(module, name, pos, 'STACK_GLOBAL')
            else:
                # Could not resolve - track as unknown
                self._stack.append(('stack_global', '<unknown>', '<unknown>'))

        elif op_name == 'INST':
            # Protocol 0: old-style class instantiation
            # arg is (module, name), then pops args from stack, calls module.name(*args)
            if isinstance(arg, tuple) and len(arg) == 2:
                module = arg[0].decode('utf-8', errors='replace') if isinstance(arg[0], bytes) else str(arg[0])
                name = arg[1].decode('utf-8', errors='replace') if isinstance(arg[1], bytes) else str(arg[1])
                self._check_callable(module, name, pos, 'INST')

        elif op_name in ('OBJ', 'NEWOBJ', 'NEWOBJ_EX'):
            # These build objects from callable already on stack
            # The callable should be on stack below the args
            # We'll check at REDUCE time, but can also check here
            pass  # Handled at execution time

    def _handle_execution_op(self, op_name: str, arg: object, pos: int) -> None:
        """
        Handle opcodes that EXECUTE code: REDUCE, BUILD.

        REDUCE: pops callable + args tuple, calls callable(*args) -> pushes result
        BUILD:  pops callable + obj, calls callable(obj) or obj.__setstate__(callable)
        """
        if op_name == 'REDUCE':
            # Find the callable on stack (should be near top)
            callable_info = self._find_callable_on_stack()
            if callable_info:
                _, module, name = callable_info
                self._check_callable(module, name, pos, 'REDUCE')
            else:
                # REDUCE without identifiable callable - suspicious
                self._findings.append(Finding(
                    opcode='REDUCE',
                    position=pos,
                    module='<unknown>',
                    name='<unknown>',
                    severity='high',
                    reason='REDUCE executed but callable could not be identified (possible obfuscation)',
                    arg_repr='stack depth: ' + str(len(self._stack)),
                ))

        elif op_name == 'BUILD':
            # BUILD: pops callable and object, applies callable to object
            # Can be used for __setstate__ or attribute setting
            callable_info = self._find_callable_on_stack()
            if callable_info:
                _, module, name = callable_info
                self._check_callable(module, name, pos, 'BUILD')

    def _handle_stack_op(self, op_name: str, arg: object, pos: int) -> None:
        """Handle stack manipulation opcodes to maintain approximate stack state."""
        if op_name == 'MARK':
            self._stack.append(('mark',))
        elif op_name == 'POP':
            if self._stack:
                self._stack.pop()
        elif op_name == 'POP_MARK':
            # Pop until MARK
            while self._stack and self._stack[-1] != ('mark',):
                self._stack.pop()
            if self._stack and self._stack[-1] == ('mark',):
                self._stack.pop()
        elif op_name == 'DUP':
            if self._stack:
                self._stack.append(self._stack[-1])
        elif op_name in ('APPEND', 'APPENDS', 'SETITEM', 'SETITEMS'):
            # These consume items from stack - pop a few
            for _ in range(2):
                if self._stack:
                    self._stack.pop()
        elif op_name in ('DICT', 'EMPTY_DICT', 'LIST', 'EMPTY_LIST', 'TUPLE', 'EMPTY_TUPLE'):
            # These pop items to MARK and push result
            while self._stack and self._stack[-1] != ('mark',):
                self._stack.pop()
            if self._stack and self._stack[-1] == ('mark',):
                self._stack.pop()
            self._stack.append(('container', op_name))
        elif op_name == 'GET':
            # Push memo[arg] onto stack
            if isinstance(arg, int) and arg in self._memo:
                self._stack.append(self._memo[arg])

    def _pop_string_from_stack(self) -> Optional[str]:
        """
        Pop a string from the stack (for STACK_GLOBAL resolution).

        STACK_GLOBAL pops: name (top), then module (next).
        We need to find the two most recent string values on the stack.
        """
        # Look for strings on the main stack (most recent first)
        strings_found = []
        for item in reversed(self._stack):
            if isinstance(item, str):
                strings_found.append(item)
                if len(strings_found) == 2:
                    break
            # Also check memo entries that might be strings
            elif isinstance(item, tuple) and item[0] == 'memo' and isinstance(item[1], str):
                strings_found.append(item[1])
                if len(strings_found) == 2:
                    break

        if len(strings_found) >= 2:
            # STACK_GLOBAL pops name first, then module (LIFO)
            name = strings_found[0]
            module = strings_found[1]
            # Remove them from stack (rough removal)
            for _ in range(2):
                for i in range(len(self._stack) - 1, -1, -1):
                    if isinstance(self._stack[i], str) or (
                        isinstance(self._stack[i], tuple) and self._stack[i][0] == 'memo'
                    ):
                        self._stack.pop(i)
                        break
            return name, module

        return None, None

    def _find_callable_on_stack(self) -> Optional[tuple]:
        """
        Find a callable info tuple on the stack.

        Returns ('global'/'stack_global', module, name) or None.
        """
        for item in reversed(self._stack):
            if isinstance(item, tuple) and len(item) == 3 and item[0] in ('global', 'stack_global'):
                return item
        return None

    def _check_callable(self, module: str, name: str, pos: int, context_opcode: str) -> None:
        """
        Check if a (module, name) pair is dangerous and record a finding.

        This is the core detection logic:
        1. Check blocklist first (always checked)
        2. If allowlist_mode: check allowlist, flag unknowns
        """
        key = (module, name)

        # 1. Check blocklist - ALWAYS checked regardless of mode
        if key in self.blocklist:
            severity = self.blocklist[key]
            self._findings.append(Finding(
                opcode=context_opcode,
                position=pos,
                module=module,
                name=name,
                severity=severity,
                reason=f'Blocklisted dangerous callable: {module}.{name}',
                arg_repr=f'{module}.{name}',
            ))
            return

        # 2. If in allowlist mode, check allowlist
        if self.allowlist_mode:
            if key in self.allowlist:
                # Known safe - no finding
                return
            else:
                # UNKNOWN in allowlist mode = suspicious
                self._findings.append(Finding(
                    opcode=context_opcode,
                    position=pos,
                    module=module,
                    name=name,
                    severity='medium',
                    reason=f'Unknown callable not in allowlist (default-deny mode): {module}.{name}',
                    arg_repr=f'{module}.{name}',
                ))
                return

        # 3. Blocklist mode (default): not in blocklist = not flagged
        # Could optionally log as "info" for unknowns
        pass


# =============================================================================
# High-level Analysis Function
# =============================================================================

def analyze_pickle(
    pickle_bytes: bytes,
    allowlist_mode: bool = False,
    custom_blocklist: Optional[dict[tuple[str, str], str]] = None,
    custom_allowlist: Optional[set[tuple[str, str]]] = None,
) -> list[Finding]:
    """
    Convenience function to analyze pickle bytes.

    Args:
        pickle_bytes: Raw pickle data.
        allowlist_mode: If True, use default-deny (allowlist) mode.
        custom_blocklist: Additional blocklist entries.
        custom_allowlist: Additional allowlist entries.

    Returns:
        List of Finding objects.
    """
    analyzer = OpcodeAnalyzer(
        allowlist_mode=allowlist_mode,
        custom_blocklist=custom_blocklist,
        custom_allowlist=custom_allowlist,
    )
    return analyzer.analyze(pickle_bytes)


def analyze_file(
    file_path: str,
    allowlist_mode: bool = False,
    custom_blocklist: Optional[dict[tuple[str, str], str]] = None,
    custom_allowlist: Optional[set[tuple[str, str]]] = None,
) -> list[Finding]:
    """
    Analyze a pickle file directly.

    Args:
        file_path: Path to .pkl file.
        allowlist_mode: If True, use default-deny (allowlist) mode.
        custom_blocklist: Additional blocklist entries.
        custom_allowlist: Additional allowlist entries.

    Returns:
        List of Finding objects.
    """
    with open(file_path, 'rb') as f:
        data = f.read()
    return analyze_pickle(data, allowlist_mode, custom_blocklist, custom_allowlist)