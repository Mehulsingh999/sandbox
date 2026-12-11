"""Find the Anthropic API key without fighting the terminal.

Looks in this order, and uses the first thing that looks like a real key:
  1. the ANTHROPIC_API_KEY environment variable
  2. a .env (or .env.txt) file in this folder
  3. the clipboard (copy the key, then run). Found keys are saved to .env,
     which .gitignore keeps out of GitHub.
The key is never printed, only its first 10 characters.
"""
import os
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
KEY_PATTERN = re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")


def _extract(text: str | None) -> str | None:
    match = KEY_PATTERN.search(text or "")
    return match.group(0) if match else None


def _from_files() -> str | None:
    for name in (".env", ".env.txt", "env.txt"):
        path = HERE / name
        if path.exists():
            key = _extract(path.read_text(encoding="utf-8-sig", errors="ignore"))
            if key:
                return key
    return None


def _from_clipboard() -> str | None:
    try:
        import tkinter
        root = tkinter.Tk()
        root.withdraw()
        text = root.clipboard_get()
        root.destroy()
        return _extract(text)
    except Exception:
        return None


def get_key(verbose: bool = True) -> str | None:
    sources = [
        ("environment variable", lambda: _extract(os.environ.get("ANTHROPIC_API_KEY"))),
        (".env file", _from_files),
        ("clipboard", _from_clipboard),
    ]
    for label, find in sources:
        key = find()
        if key:
            if label == "clipboard":
                (HERE / ".env").write_text(f"ANTHROPIC_API_KEY={key}\n", encoding="ascii")
                label += " (saved to .env for next time)"
            os.environ["ANTHROPIC_API_KEY"] = key
            if verbose:
                print(f"API key: found in {label}, starts {key[:10]}..., length {len(key)}")
            return key
    if verbose:
        print("API key: not found. Copy your key from console.anthropic.com, then run this again.")
    return None


if __name__ == "__main__":
    get_key()
