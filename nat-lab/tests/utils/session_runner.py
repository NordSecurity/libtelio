"""A persistent asyncio runner compatible with Python 3.10."""

import asyncio
import contextvars
from typing import Coroutine, TypeVar

_T = TypeVar("_T")


class SessionRunner:
    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._context = contextvars.copy_context()

    def run(self, coroutine: Coroutine[object, object, _T]) -> _T:
        task = self._context.run(self._loop.create_task, coroutine)
        return self._loop.run_until_complete(task)

    def close(self) -> None:
        loop = self._loop
        if loop.is_closed():
            return
        try:
            tasks = asyncio.all_tasks(loop)
            for task in tasks:
                task.cancel()
            if tasks:
                loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
                for task in tasks:
                    if not task.cancelled() and task.exception() is not None:
                        loop.call_exception_handler(
                            {
                                "message": "unhandled exception during session runner shutdown",
                                "exception": task.exception(),
                                "task": task,
                            }
                        )
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.run_until_complete(loop.shutdown_default_executor())
        finally:
            loop.close()
