# the single exception type, shared with natlab: natlab's own tools catch its class,
# so a second one of the same shape here makes every `except ProcessExecError` in the
# framework - allow_process_failure above all - silently miss
from natlab.process import (  # noqa: F401  # pylint: disable=unused-import
    Process,
    ProcessExecError,
    StreamCallback,
)
