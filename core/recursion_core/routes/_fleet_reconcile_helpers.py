"""Residual graph for the minimum-cost pairing of streamed and final messages."""

from __future__ import annotations

from collections.abc import Callable, Iterable


class _ResidualGraph:
    """Node 0 supplies reports and node 1 receives messages. Link k uses node k + 2.
    Each even edge carries flow forward, and its odd partner can undo that flow.
    """

    def __init__(self, size: int, price: list[int], starts: list[int], ends: list[int], most: list[int],
                 check: Callable[[], None]) -> None:
        self.price, self.check = price, check
        self.to, self.room, self.cost = [0] * 2 * len(ends), [0] * 2 * len(ends), [0] * 2 * len(ends)
        self.to[::2], self.to[1::2], self.room[::2] = ends, starts, most
        self.paid_to = [0] * size
        self.leaving: list[list[int]] = [[] for _ in range(size)]
        self.entry: dict[int, int] = {}  # group of reports -> the edge from node 0 to it
        self.through: list[list[int]] = [[] for _ in price]
        for n, (start, end) in enumerate(zip(starts, ends)):
            if start == 0:
                self.entry[end] = 2 * n
            elif end == 1:
                self.leaving[start].append(2 * n)
            else:
                self.through[min(start, end) - 2].append(2 * n)

    def parts(self, links: Iterable[int]) -> list[list[int]]:
        """Open the links. Returns the nodes that hang together now, for each part that has reports."""
        for link in links:
            for e in self.through[link]:
                self.leaving[self.to[e ^ 1]].append(e)
                self.leaving[self.to[e]].append(e ^ 1)
        parts, met = [], {1}
        for group in self.entry:
            if group not in met:
                met.add(group)
                part = [group]
                for node in part:  # it grows on the way
                    for e in self.leaving[node]:
                        if self.to[e] not in met:
                            met.add(self.to[e])
                            part.append(self.to[e])
                parts.append(part)
        return parts

    def augment(self, final: dict[int, tuple[int, int]], loose: bool) -> None:
        """Fill the cheapest ways, each edge tried once. ``loose`` ones may have any number of edges, which
        mostly fills them all at once. The others have the fewest: that bounds how many turns there can be."""
        to, room, cost, paid_to = self.to, self.room, self.cost, self.paid_to
        tried: dict[int, int] = {}  # how many of the edges that leave each node are used up
        shut = {0}  # the nodes on the way, and those that lead nowhere
        path: list[int] = []
        at = 0
        while True:
            if at == 1:
                carried = min(room[e] for e in path)
                for e in path:
                    room[e] -= carried
                    room[e ^ 1] += carried
                full = next(k for k, e in enumerate(path) if not room[e])
                at = to[path[full] ^ 1]
                shut.difference_update([to[e] for e in path[full:]])
                del path[full:]
            edges, k = self.leaving[at], tried.get(at, 0)
            while k < len(edges):
                e, end = edges[k], to[edges[k]]
                if room[e] and paid_to[at] + cost[e] == paid_to[end] and (
                        end not in shut if loose else end in final and final[end][1] == final[at][1] + 1):
                    break
                k += 1
            tried[at] = k
            if k < len(edges):
                path.append(e)
                shut.add(end)
                at = end
            elif path:
                at = to[path.pop() ^ 1]
                tried[at] += 1
            else:
                return
