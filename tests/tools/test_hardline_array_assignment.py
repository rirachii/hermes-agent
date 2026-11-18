"""Hardline floor: a quoted value inside a shell array assignment is data, not a command (#157490).

`name=('word')` stores a string and starts no process, so the dequoting pass must not turn the
first value into a command word. Shapes that do run something stay blocked: a subshell, a
substitution, a command after the array prefix, a ksh compound initializer that spans lines, and
PowerShell, where a parenthesised bare word is a pipeline.
"""
import time

import pytest

from tools.approval_detection import detect_dangerous_command, detect_hardline_command

_ALLOWED = [
    "x=('reboot')",
    'x=("reboot")',
    "x=( 'reboot' )",
    "x+=('reboot')",
    "x=('reboot' 'halt')",
    "declare -a arr=('reboot')",
    "local -a arr=('shutdown' 'halt')",
    "cd /tmp && arr=('reboot') && echo ${arr[0]}",
    "f() { arr=('reboot'); }",
    "pwsh -c \"@{ x=('Restart-Computer') }\"",
    "x=('reboot') # note",
    # Later words of a declaration builtin are more names, not a command.
    "declare -a x=('a') reboot",
    "typeset -a x=(a) reboot",
    "declare -a x=(a) y=(b) reboot",
    "local -a x=('a') y=('b') halt",
]

_BLOCKED = [
    # The issue's regressions: a quoted or wrapped command still runs.
    "ls; \"reboot\"",
    "sudo reboot",
    "bash -c \"reboot\"",
    # A real subshell runs its first word, quoted or not.
    "('reboot')",
    "(reboot)",
    "x=1; ('reboot')",
    # A command substitution inside the array still runs.
    "x=($(reboot))",
    "x=(`reboot`)",
    "x=( a $(reboot) )",
    "x=('a' $(reboot))",
    # A separator after the array starts a new command.
    "x=('a'); reboot",
    "x=('a') && 'reboot'",
    # A command after an array prefix runs, like one after `y=1`.
    "x=('reboot') reboot",
    "x=('reboot') 'reboot'",
    "x=(a) reboot",
    "x+=(a) sudo reboot",
    "declare x=1; y=(a) reboot",
    "x=(a) rm -rf /",
    # ksh runs the first word of a compound initializer that spans lines.
    "x=('reboot'\nfoo=bar)",
    "ksh -c \"x=('reboot'\nfoo=bar)\"",
    "x=(reboot\nfoo=bar)",
    "ksh -c \"x=('reboot' #)\nfoo=bar)\"",
    "x=('reboot' #)\nfoo=bar)",
    "x=('reboot' \\)\nfoo=bar)",
    "x=('reboot' a\\)\nfoo=bar)",
    "ksh -c \"x=('reboot' \\\\)\nfoo=bar)\"",
    "x=('reboot' a\r\nfoo=bar)",
    # An unquoted word or a pipe inside the parentheses can run in PowerShell.
    "x=(reboot)",
    "pwsh -c \"@{ x=(Restart-Computer) }\"",
    "Write-Output x=(Restart-Computer)",
    "x=('reboot' | sh)",
    # Shapes that are not a bare `name=(` or `name+=(` stay fail-closed.
    "=(reboot)",
    "x==('reboot')",
    "$x=('reboot')",
]


@pytest.mark.parametrize("command", _ALLOWED)
def test_quoted_array_value_is_not_hardline(command):
    assert detect_hardline_command(command) == (False, None)


@pytest.mark.parametrize("command", _BLOCKED)
def test_commands_beside_array_assignments_stay_hardline(command):
    is_hardline, _ = detect_hardline_command(command)
    assert is_hardline


@pytest.mark.parametrize("command", [
    "x=(a) mkfs /dev/sda",
    "x=()mkfs /dev/sda",
    "x=('a') 'git' reset --hard",
])
def test_command_after_array_prefix_reaches_dangerous_tier(command):
    is_dangerous, _, _ = detect_dangerous_command(command)
    assert is_dangerous


def test_deep_parentheses_scan_stays_linear():
    """Plain `(` openers must not re-read the command each (a quadratic scan took ~13 s here)."""
    command = ";" + "(" * 40000 + "true" + ")" * 40000
    started = time.perf_counter()
    detect_hardline_command(command)
    assert time.perf_counter() - started < 8.0
