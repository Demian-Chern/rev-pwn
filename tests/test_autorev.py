"""Test that autorev runs the rev chain in order."""
import ctfkit.autorev as AR


def test_autorev_sequences(make_elf, monkeypatch):
    calls = []
    import ctfkit.decompile as D
    import ctfkit.triage as T
    import ctfkit.xref as X
    monkeypatch.setattr(T, "cmd_triage", lambda p: calls.append("triage"))
    monkeypatch.setattr(D, "cmd_funcs", lambda p: calls.append("funcs"))
    monkeypatch.setattr(D, "cmd_decompile",
                        lambda p, auto=False: calls.append(("decompile", auto)))
    monkeypatch.setattr(X, "cmd_xref", lambda p, query=None: calls.append("xref"))
    AR.cmd_autorev(make_elf())
    assert calls[0] == "triage"
    assert "funcs" in calls
    assert ("decompile", True) in calls
    assert "xref" in calls
