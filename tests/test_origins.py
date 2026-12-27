"""Where an argument comes from (ops.classify_varnode), on made-up values: Ghidra is not needed."""
from __future__ import annotations

from types import SimpleNamespace as Fake

from vh.ghidra import ops


def test_a_value_merged_from_many_is_followed_in_four_directions(monkeypatch):
    """A loop around a big switch merges very many values. Following them all takes effort without a useful end."""
    looked = 0

    class Merged:
        def isConstant(self) -> bool:
            nonlocal looked
            looked += 1
            return False

        isInput = isAddress = isConstant
        getHigh = staticmethod(lambda: None)
        getAddress = staticmethod(lambda: Fake(isMemoryAddress=lambda: False))
        getDef = staticmethod(lambda: Fake(getMnemonic=lambda: "MULTIEQUAL", getNumInputs=lambda: 9, getInput=lambda i: vn))

    vn = Merged()
    monkeypatch.setattr(ops, "_param_index", lambda high, v: None)
    monkeypatch.setattr(ops, "_stack_offset", lambda prog, v: None)
    got = ops.classify_varnode(Fake(progs={"p": None}), "p", None, vn, depth=4)
    assert (got["op"], len(got["from"]), len(got["from"][0]["from"])) == ("MULTIEQUAL", 4, 4)
    assert looked < 5000  # with all 9 followed: about 12,000
