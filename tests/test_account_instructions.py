from pathlib import Path


def test_account_instructions():
    text = (Path(__file__).resolve().parents[1] / "docs/account-instructions.md").read_text()
    assert text.count("APPROVE ONCE, CLAUDE OR GROK BOT") == 1
    assert "his personal login only" in text
    assert "still need one tap" in text
    assert "handles all deploys" in text
    assert "it doesn't merge or deploy by default" in text
    assert "Fallback: only if Grok Bot is unavailable" in text
    assert "MERGE / RELEASE / DEPLOY CHECK" not in text
