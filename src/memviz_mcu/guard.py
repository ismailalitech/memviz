"""Guard against DWARF that loops or is too big: a child list whose DW_AT_sibling points back makes pyelftools
yield for ever. Used by `tz` and by the DWARF reader of the default mode and `report`."""
from __future__ import annotations

import contextlib
import time


class DwarfBudgetError(Exception):
    """The DWARF is damaged (a child list that loops) or too big to read in the time that was allowed."""


class Budget:
    """Steps and wall-clock time that reading DWARF may use; `tick` raises DwarfBudgetError when they are used up."""

    def __init__(self, seconds: float = 30.0, steps: int = 20_000_000):
        self.deadline, self.steps, self.n = time.monotonic() + seconds, steps, 0

    def tick(self):
        self.n += 1
        if self.n > self.steps:
            raise DwarfBudgetError(f"more than {self.steps} DWARF entries read")
        if self.n % 512 == 0 and time.monotonic() > self.deadline:
            raise DwarfBudgetError("reading the DWARF took too long")


BUDGET: Budget | None = None                        # set by `guarded`; one command per process


def children(die):
    """die.iter_children() that cannot loop: the offsets of the children must grow. A DW_AT_sibling that points back
    (or to the entry itself) makes pyelftools yield the same entry for ever; that is damaged DWARF and raises."""
    last = die.offset
    for c in die.iter_children():
        if c.offset <= last:
            raise DwarfBudgetError(f"DIE list at 0x{die.offset:x} loops (DW_AT_sibling points back to 0x{c.offset:x})")
        last = c.offset
        if BUDGET is not None:
            BUDGET.tick()
        yield c



@contextlib.contextmanager
def guarded(seconds: float = 30.0, steps: int = 20_000_000):
    """Everything that reads DIE lists inside this block shares one step and time budget."""
    global BUDGET
    BUDGET = Budget(seconds, steps)
    try:
        yield BUDGET
    finally:
        BUDGET = None
