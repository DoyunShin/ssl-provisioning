"""Tests for sslpv.utils.interactive."""

from typing import Callable, List

import pytest

import sslpv.utils.interactive as interactive
from sslpv.utils.interactive import ask, ask_choice, ask_yes_no


def make_fake_prompt(answers: List[str]) -> Callable[[str], str]:
    """Build a fake ``_prompt`` replacement that returns successive canned answers.

    Args:
        answers(list[str]): Canned answers returned in order, one per call.

    Return:
        fake_prompt(callable): A function with the same signature as ``_prompt``.
    """
    queue = iter(answers)

    def fake_prompt(text: str) -> str:
        return next(queue)

    return fake_prompt


class TestAsk:
    """Tests for ask()."""

    def test_returns_default_on_empty_input(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt([""]))
        assert ask("What is your name?", default="anonymous") == "anonymous"

    def test_returns_typed_value(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt(["Alice"]))
        assert ask("What is your name?", default="anonymous") == "Alice"

    def test_strips_surrounding_whitespace(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt(["  Alice  "]))
        assert ask("What is your name?", default="anonymous") == "Alice"


class TestAskYesNo:
    """Tests for ask_yes_no()."""

    @pytest.mark.parametrize("answer", ["y", "yes"])
    def test_yes_variants_return_true(
        self, monkeypatch: pytest.MonkeyPatch, answer: str
    ) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt([answer]))
        assert ask_yes_no("Proceed?") is True

    @pytest.mark.parametrize("answer", ["n", "no"])
    def test_no_variants_return_false(
        self, monkeypatch: pytest.MonkeyPatch, answer: str
    ) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt([answer]))
        assert ask_yes_no("Proceed?") is False

    def test_empty_returns_default_true(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt([""]))
        assert ask_yes_no("Proceed?", default=True) is True

    def test_empty_returns_default_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt([""]))
        assert ask_yes_no("Proceed?", default=False) is False

    def test_invalid_then_valid_loops_and_returns_true(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt(["maybe", "y"]))
        assert ask_yes_no("Proceed?") is True


class TestAskChoice:
    """Tests for ask_choice()."""

    def test_numeric_selection_returns_zero_based_index(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt(["2"]))
        index = ask_choice("Pick one:", ["first", "second", "third"])
        assert index == 1

    def test_empty_returns_default_index(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt([""]))
        index = ask_choice("Pick one:", ["first", "second", "third"], default_index=2)
        assert index == 2

    def test_out_of_range_then_valid_loops(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt(["9", "1"]))
        index = ask_choice("Pick one:", ["first", "second", "third"])
        assert index == 0

    def test_non_numeric_then_valid_loops(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(interactive, "_prompt", make_fake_prompt(["abc", "3"]))
        index = ask_choice("Pick one:", ["first", "second", "third"])
        assert index == 2
