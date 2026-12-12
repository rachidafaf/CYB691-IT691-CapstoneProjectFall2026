"""The Graphviz sources of the report figures must be Graphviz sources.

img/fig2_evidence_boundary.dot was once committed as an empty Word document that had only been given a
.dot name (Word also uses .dot for its old templates), so the figure had no source. This test fails if
that happens again. Rendering needs Graphviz, so it is not tested here; the command is in each file's
header and in SECURITY.md.
"""
import os
import re

import pytest

IMG = os.path.join(os.path.dirname(__file__), "..", "img")


@pytest.mark.parametrize("name,graph", [("fig1_ot_boundary", "OT_Boundary"), ("fig2_evidence_boundary", "Evidence_Boundary")])
def test_dot_file_is_graphviz_text(name, graph):
    raw = open(os.path.join(IMG, name + ".dot"), "rb").read()
    assert not raw.startswith(b"PK"), "a zip container (Word document), not Graphviz text"
    text = raw.decode("utf-8")
    assert re.search(r"^digraph %s \{" % graph, text, re.M)
    assert text.count("{") == text.count("}")
    assert f"{name}.png" in text and "Render:" in text
    assert os.path.getsize(os.path.join(IMG, name + ".png")) > 0 and os.path.getsize(os.path.join(IMG, name + ".svg")) > 0
