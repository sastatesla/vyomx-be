"""Adaptive stochastic crawl frontier with attack-surface priority scoring."""

import random
import re
from typing import List, Tuple


class StochasticFrontier:
    """
    Adaptive, non-deterministic crawl frontier.
    Combines attack surface priority weights with stochastic Monte Carlo sampling
    to explore diverse SPA states, prevent deterministic loops, and maximize coverage.
    """

    def __init__(self) -> None:
        self._items: List[Tuple[str, int]] = []

    def push(self, url: str, depth: int) -> None:
        self._items.append((url, depth))

    def pop_next(self, exploration_temperature: float = 0.25) -> Tuple[str, int]:
        if not self._items:
            raise IndexError("pop from empty frontier")
        if len(self._items) == 1:
            return self._items.pop(0)

        if random.random() < exploration_temperature:
            idx = random.randrange(len(self._items))
            return self._items.pop(idx)

        def score(item: Tuple[str, int]) -> float:
            u, d = item
            u_lower = u.lower()
            base = 100.0 - (d * 12.0)
            if re.search(r"/[0-9a-f]{24}/", u_lower):
                base += 50.0
            if any(
                k in u_lower
                for k in ("accounts", "branch", "employees", "dashboard", "admin", "chat", "settings", "billing")
            ):
                base += 35.0
            if "/api/" in u_lower:
                base += 20.0
            if any(k in u_lower for k in ("login", "signin", "logout", "register")):
                base -= 30.0
            return max(1.0, base * random.uniform(0.75, 1.35))

        best_idx = max(range(len(self._items)), key=lambda i: score(self._items[i]))
        return self._items.pop(best_idx)

    def __len__(self) -> int:
        return len(self._items)

    def __bool__(self) -> bool:
        return bool(self._items)
