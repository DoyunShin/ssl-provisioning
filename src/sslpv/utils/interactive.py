"""Interactive console input helpers built on prompt_toolkit.

rclone-style sequential prompts: each question shows its default in brackets and an
empty answer accepts the default. All input flows through a single ``_prompt`` wrapper
so tests can substitute it without a real terminal.
"""

from typing import List

from prompt_toolkit import prompt as _pt_prompt

from sslpv.utils.logging import print_message


def _prompt(text: str) -> str:
    """Read one line of input (wrapper over prompt_toolkit for test substitution)."""
    return _pt_prompt(text)


def ask(question: str, default: str = "") -> str:
    """Ask a free-text question, returning the default on empty input.

    Args:
        question(str): The prompt text (without trailing punctuation).
        default(str): Value returned when the user enters nothing.

    Return:
        answer(str): The stripped user input, or the default when input is empty.
    """
    suffix = f" [{default}]" if default else ""
    try:
        answer = _prompt(f"{question}{suffix}: ").strip()
    except EOFError:
        return default
    return answer or default


def ask_yes_no(question: str, default: bool = True) -> bool:
    """Ask a yes/no question.

    Args:
        question(str): The prompt text.
        default(bool): Result returned when the user enters nothing.

    Return:
        result(bool): True for yes, False for no.
    """
    hint = "Y/n" if default else "y/N"
    while True:
        try:
            answer = _prompt(f"{question} [{hint}]: ").strip().lower()
        except EOFError:
            return default
        if not answer:
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print_message("Please answer 'y' or 'n'.", "fg:ansiyellow")


def ask_choice(question: str, options: List[str], default_index: int = 0) -> int:
    """Ask the user to pick one option from a numbered list.

    Args:
        question(str): The prompt text shown above the options.
        options(list[str]): Human-readable option labels.
        default_index(int): Index selected when the user enters nothing.

    Return:
        index(int): The chosen zero-based option index.
    """
    print_message(question)
    for i, opt in enumerate(options, start=1):
        marker = " (default)" if (i - 1) == default_index else ""
        print_message(f"  {i}. {opt}{marker}")
    while True:
        try:
            answer = _prompt(f"Choice [{default_index + 1}]: ").strip()
        except EOFError:
            return default_index
        if not answer:
            return default_index
        if answer.isdigit():
            idx = int(answer) - 1
            if 0 <= idx < len(options):
                return idx
        print_message(f"Enter a number between 1 and {len(options)}.", "fg:ansiyellow")
