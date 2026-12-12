#!/usr/bin/env python3
"""
Benign Pickle Sample Generator

Generates proof-of-concept pickle files for testing the scanner.
ALL PAYLOADS ARE HARMLESS - they only print/echo, never delete, download, or harm.

Files generated in tests/samples/:
- clean_dict.pkl                    : Normal dict, no __reduce__
- reduce_os_system_echo.pkl         : __reduce__ -> os.system("echo hi")
- reduce_eval_benign.pkl            : __reduce__ -> eval("print('hi')")
- reduce_subprocess_echo.pkl        : __reduce__ -> subprocess.run(["echo", "hi"])
- reduce_builtins_exec_print.pkl    : __reduce__ -> exec("print('hi')")
- protocol5_stackglobal.pkl         : Uses protocol 5 (STACK_GLOBAL opcode)
- README.md                         : Explains each file

Run: python scripts/make_samples.py
"""

import pickle
import os
import sys

# Ensure we're in the project root
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES_DIR = os.path.join(PROJECT_ROOT, "tests", "samples")

os.makedirs(SAMPLES_DIR, exist_ok=True)


# =============================================================================
# Benign Payload Classes
# =============================================================================

class CleanDict:
    """Just a normal object that pickles to a dict - no __reduce__"""
    def __reduce__(self):
        # Return a plain dict - no code execution
        return {"type": "clean", "message": "This is a harmless dictionary"}


class ReduceOsSystemEcho:
    """__reduce__ calls os.system('echo hi') - harmless"""
    def __reduce__(self):
        import os
        return (os.system, ("echo hi",))


class ReduceEvalBenign:
    """__reduce__ calls eval("print('hi')") - harmless"""
    def __reduce__(self):
        return (eval, ("print('hi from eval')",))


class ReduceSubprocessEcho:
    """__reduce__ calls subprocess.run(["echo", "hi"]) - harmless"""
    def __reduce__(self):
        import subprocess
        return (subprocess.run, (["echo", "hi"],))


class ReduceBuiltinsExecPrint:
    """__reduce__ calls exec("print('hi')") - harmless"""
    def __reduce__(self):
        return (exec, ("print('hi from exec')",))


class Protocol5StackGlobal:
    """Uses protocol 5 to demonstrate STACK_GLOBAL opcode.
    This class itself is harmless, but the pickle will use STACK_GLOBAL."""
    def __init__(self, value):
        self.value = value

    def __reduce__(self):
        # Return a tuple that will use STACK_GLOBAL in protocol 4+
        # (callable, args) - the callable will be looked up via STACK_GLOBAL
        return (self.__class__, (self.value,))


# =============================================================================
# Generation Functions
# =============================================================================

def generate_clean_dict():
    """Generate a simple clean dict pickle (protocol 4 for compatibility)"""
    obj = CleanDict()
    # We pickle the dict returned by __reduce__, not the object itself
    data = obj.__reduce__()
    return pickle.dumps(data, protocol=4)


def generate_reduce_os_system_echo():
    obj = ReduceOsSystemEcho()
    return pickle.dumps(obj, protocol=4)


def generate_reduce_eval_benign():
    obj = ReduceEvalBenign()
    return pickle.dumps(obj, protocol=4)


def generate_reduce_subprocess_echo():
    obj = ReduceSubprocessEcho()
    return pickle.dumps(obj, protocol=4)


def generate_reduce_builtins_exec_print():
    obj = ReduceBuiltinsExecPrint()
    return pickle.dumps(obj, protocol=4)


def generate_protocol5_stackglobal():
    """Generate a pickle using protocol 5 (shows STACK_GLOBAL)"""
    obj = Protocol5StackGlobal("test_value")
    return pickle.dumps(obj, protocol=5)


# =============================================================================
# Main
# =============================================================================

def main():
    print("=" * 60)
    print("  Generating Benign Pickle Samples")
    print("=" * 60)
    print(f"Output directory: {SAMPLES_DIR}\n")

    samples = [
        ("clean_dict.pkl", generate_clean_dict,
         "Clean dictionary - no __reduce__, no code execution"),
        ("reduce_os_system_echo.pkl", generate_reduce_os_system_echo,
         "__reduce__ -> os.system('echo hi') - harmless shell echo"),
        ("reduce_eval_benign.pkl", generate_reduce_eval_benign,
         "__reduce__ -> eval(\"print('hi from eval')\") - harmless"),
        ("reduce_subprocess_echo.pkl", generate_reduce_subprocess_echo,
         "__reduce__ -> subprocess.run(['echo', 'hi']) - harmless"),
        ("reduce_builtins_exec_print.pkl", generate_reduce_builtins_exec_print,
         "__reduce__ -> exec(\"print('hi from exec')\") - harmless"),
        ("protocol5_stackglobal.pkl", generate_protocol5_stackglobal,
         "Protocol 5 pickle - demonstrates STACK_GLOBAL opcode"),
    ]

    for filename, generator, description in samples:
        filepath = os.path.join(SAMPLES_DIR, filename)
        try:
            data = generator()
            with open(filepath, "wb") as f:
                f.write(data)
            size = len(data)
            print(f"  [OK] {filename:<40} ({size:>5} bytes) - {description}")
        except Exception as e:
            print(f"  [FAIL] {filename:<40} FAILED: {e}")
            sys.exit(1)

    # Generate README
    readme_path = os.path.join(SAMPLES_DIR, "README.md")
    with open(readme_path, "w") as f:
        f.write(generate_readme())
    print(f"\n  [OK] README.md generated")

    print("\n" + "=" * 60)
    print("  All samples generated successfully!")
    print("=" * 60)
    print("\nIMPORTANT: These are BENIGN samples for testing only.")
    print("They only print/echo - no network, no file deletion, no harm.")


def generate_readme():
    return """# Benign Pickle Samples for Testing

This directory contains proof-of-concept pickle files generated by `scripts/make_samples.py`.
**ALL PAYLOADS ARE HARMLESS** - they only print or echo, never delete, download, or harm.

## Files

| File | Description | Opcode Pattern |
|------|-------------|----------------|
| `clean_dict.pkl` | Plain dictionary, no `__reduce__`, no code execution | `MARK`, `STRING`, `BINPUT`, `DICT`, `STOP` |
| `reduce_os_system_echo.pkl` | `__reduce__` -> `os.system("echo hi")` | `GLOBAL` `os` `system`, `REDUCE` |
| `reduce_eval_benign.pkl` | `__reduce__` -> `eval("print('hi')")` | `GLOBAL` `builtins` `eval`, `REDUCE` |
| `reduce_subprocess_echo.pkl` | `__reduce__` -> `subprocess.run(["echo", "hi"])` | `GLOBAL` `subprocess` `run`, `REDUCE` |
| `reduce_builtins_exec_print.pkl` | `__reduce__` -> `exec("print('hi')")` | `GLOBAL` `builtins` `exec`, `REDUCE` |
| `protocol5_stackglobal.pkl` | Protocol 5 pickle showing `STACK_GLOBAL` opcode | `STACK_GLOBAL` (protocol 4+) |

## Opcode Patterns Explained

### Clean Dict (safe)
```
MARK           # Start dict
STRING "type"  # Key
STRING "clean" # Value
STRING "message"
STRING "This is a harmless dictionary"
DICT           # Build dict from stack
STOP
```

### Reduce Patterns (potentially dangerous)
All follow this structure:
```
GLOBAL <module> <name>   # Push callable (e.g., os.system)
<args>                   # Push argument tuple
REDUCE                   # Call callable(*args)  <- EXECUTES CODE
STOP
```

**Why these are detected:**
- `GLOBAL os system` + `REDUCE` = can run shell commands
- `GLOBAL builtins eval` + `REDUCE` = can eval arbitrary Python
- `GLOBAL subprocess run` + `REDUCE` = can run subprocesses
- `GLOBAL builtins exec` + `REDUCE` = can exec arbitrary Python
- `STACK_GLOBAL` (protocol 4+) = dynamic import, harder to statically analyze

## Safe to Run?

Yes! You can safely unpickle these:
```python
import pickle

with open("reduce_os_system_echo.pkl", "rb") as f:
    pickle.load(f)  # Prints "hi" to stdout
```

## For Scanner Testing

Run the scanner (once built):
```bash
pickleguard tests/samples/
```

Expected: All files except `clean_dict.pkl` should be flagged as Critical/High risk.
"""


if __name__ == "__main__":
    main()