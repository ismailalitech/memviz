"""Two classes of false "absent" from the second blind run (24 Dec 2026), now inconclusive. These images are
regression tests, not a measurement; presence stays experimental (README, "Honest limits")."""
import json
import os

import pytest

from helpers import FIXTURES
from memviz_mcu.cli import main

D = os.path.join(FIXTURES, "known-limits")


def ask(case, spec, capsys):
    main(["presence", "--elf", os.path.join(D, case, "app.elf"), "--map", os.path.join(D, case, "app.map"),
          "--function", spec, "--format", "json"])
    return json.loads(capsys.readouterr().out)["results"][0]


@pytest.mark.parametrize("spec", ["frame_decode:net/frame.c", "frame_crc:net/frame.c", "frame_len:frame.c"])
def test_renamed_file_is_not_absent(spec, capsys):
    """-ffile-prefix-map renamed the file and the object has a hash name: the function is linked under that name."""
    r = ask("P34-prefixmap2", spec, capsys)
    assert r["status"] == "inconclusive" and any("another name" in e for e in r["evidence"])


@pytest.mark.parametrize("spec", ["legacy_parse:net/legacy.c", "frame_dump:net/frame.c"])
def test_file_that_is_not_linked_stays_absent(spec, capsys):
    """Nothing of that name is linked from another file: the proof is kept."""
    assert ask("P34-prefixmap2", spec, capsys)["status"] == "absent"


@pytest.mark.parametrize("spec", ["isr_tail", "copy_slow:arch/copy.S"])
def test_asm_label_hidden_by_link_flag_x_is_not_absent(spec, capsys):
    """-Wl,-x removed the local labels of the assembly: a C function of the same name was discarded, the label is linked."""
    r = ask("P68-S-g-x", spec, capsys)
    assert r["status"] == "inconclusive" and any("no local symbols" in e for e in r["evidence"])


def test_c_file_question_is_not_blocked_by_asm(capsys):
    assert ask("P68-S-g-x", "isr_tail:arch/isr.c", capsys)["status"] == "absent"
