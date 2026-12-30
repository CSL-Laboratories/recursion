"""Reconcile what a CLI streamed with the messages its ``agent_end`` frame repeats.

A message may be reported twice: in the stream, and again in ``agent_end``. These helpers decide which final
messages the stream already carried, so that no text or usage is lost and none is counted twice. Message
text is only compared and joined, never interpreted.

A vendor chooses the size and shape of both sides, so every long loop calls ``check`` as it goes: the driver
passes one that raises when the request's deadline is past. Work too small to matter never calls it.
"""

from __future__ import annotations

import json
from bisect import bisect_left
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from functools import cache
from heapq import heappop, heappush
from itertools import count, islice
from typing import NamedTuple

from recursion_core.routes import usage as u

_TOOL_CALLS = frozenset({"toolCall", "tool_call", "toolUse", "tool_use", "functionCall", "function_call"})
_CHECK_EVERY = 256  # steps between two looks at the deadline
_FEW = 8  # offsets that are cheaper to compare one by one than all at once
_LOOSE_TURNS = 8  # searches that may take any cheapest way before only the shortest ones will do
_MEMO_BYTES = 4 << 20  # what the remembered comparisons of one piece may hold

_Keys = Callable[["_Report", bool], list[tuple]]


def _no_check() -> None:
    """The ``check`` of a caller that has no deadline."""


def _first_present(raw: Mapping, *keys: str) -> object:
    for key in keys:
        if key in raw and raw[key] is not None:
            return raw[key]
    return None


def _extract_content_text(content: object) -> list[str]:
    if isinstance(content, str):
        return [content] if content else []
    if isinstance(content, list):
        out: list[str] = []
        for block in content:
            if isinstance(block, Mapping) and block.get("type") == "text" and isinstance(block.get("text"), str):
                out.append(block["text"])
        return out
    return []


def _message_text(message: Mapping) -> str:
    return "".join(_extract_content_text(message.get("content")))


def _tool_calls(message: Mapping) -> tuple[str, ...]:
    """A fingerprint (id, name and arguments) of every tool call in a message."""
    content, listed = message.get("content"), message.get("tool_calls")
    calls = [block for block in content if isinstance(block, Mapping) and isinstance(block.get("type"), str)
             and block["type"] in _TOOL_CALLS] if isinstance(content, list) else []
    calls += [call for call in listed if isinstance(call, Mapping)] if isinstance(listed, list) else []
    out = []
    for call in calls:
        fields = [call.get(name) for name in ("id", "name", "arguments", "input", "args", "function")]
        try:
            out.append(json.dumps(fields, sort_keys=True))
        except (ValueError, RecursionError):  # arguments nested too deep to write: the id and name must do
            out.append(json.dumps([value if isinstance(value, str) else None for value in fields[:2]]))
    return tuple(out)


class _Report(NamedTuple):
    """One usage report and the message it is for. A ``usage`` frame names no message: ``frame`` is true.

    ``figures`` are the numbers of ``usage`` as the vendor gave them, ``None`` where it gave none. The usage, the
    id and the text are only compared, so ``_compact`` may put short stand-ins in their place.
    """

    usage: object
    message_id: object = ""
    text: object = ""
    tools: tuple[str, ...] = ()
    frame: bool = False
    figures: tuple = ()


def _figures(data: Mapping, raw: object = None) -> tuple:
    """The figures the vendor gave. The output count of a usage event holds the reasoning count, and stands in
    for an output count that was never given, so the one in the vendor's ``raw`` usage is taken instead.
    Without ``raw`` the two are taken apart again, and an output count that is only a lower bound is not one."""
    out: list[object] = []
    for payload in data["spans"].values():
        given = {name: payload[name]["value"] for name in (*u.COUNTS, "cost_usd")}
        total, reasoning = given["output_tokens"], given["reasoning_tokens"]
        if isinstance(raw, Mapping):
            given["output_tokens"] = u.whole(_first_present(raw, "output_tokens", "output"))
        elif total is not None and reasoning is not None:
            bound = payload["output_tokens"]["quality"] == "lower_bound"
            given["output_tokens"] = None if bound else total - reasoning
        out.extend(given.values())
    return tuple(out)


def _report(data: Mapping, message: Mapping | None = None) -> _Report:
    usage = tuple([(span, name, tuple(value.items()) if isinstance(value, dict) else value)
                   for span, payload in data["spans"].items() for name, value in payload.items()])
    if message is None:
        return _Report(usage, frame=True, figures=_figures(data))
    message_id = message.get("id")
    return _Report(usage, message_id if isinstance(message_id, str) else "", _message_text(message),
                   _tool_calls(message), figures=_figures(data, message.get("usage")))


def _message_keys(report: _Report, seen: bool) -> list[tuple]:
    """What a report and a final message share when they are one message, surest first.

    Text and tool calls must both agree. A side that lacks one of them is matched on the other: a final
    message files itself under what it has, and a seen report asks for what it lacks.
    """
    text, tools = report.text, report.tools
    keys: list[tuple] = [("whole", text, tools)] if text or tools else []
    if text:
        keys.append(("text", text, bool(tools) is not seen))
    if tools:
        keys.append(("tools", tools, bool(text) is not seen))
    return keys


def _call_keys(report: _Report, seen: bool) -> list[tuple]:
    """The message keys that hold a tool call, when the vendor gave every call an id: a sure identity."""
    if not all(call.startswith('["') and not call.startswith('["",') for call in report.tools):
        return []
    return [key for key in _message_keys(report, seen) if key[0] != "text" and report.tools]


def _id_keys(keys: list[tuple], report: _Report, seen: bool) -> list[tuple]:
    """The keys, each with a message id: two messages with different ids never share one."""
    if report.message_id:
        ids = (report.message_id, "") if seen else (None, report.message_id)
    else:
        ids = (None,) if seen else (None, "")
    return [(key, message_id) for key in keys for message_id in ids]


def _lone_keys(seen: list[_Report], finals: list[_Report],
               pairs: dict[int, int]) -> _Keys:
    """Message keys for the reports and messages that have exactly one possible partner left."""
    taken = set(pairs.values())
    asked = Counter(key for i, r in enumerate(seen) if i not in pairs
                    for key in _id_keys(_message_keys(r, True), r, True))
    filed = Counter(key for j, r in enumerate(finals) if j not in taken
                    for key in _id_keys(_message_keys(r, False), r, False))

    def keys(report: _Report, is_seen: bool) -> list[tuple]:
        found, others = _message_keys(report, is_seen), filed if is_seen else asked
        return found if sum(others[key] for key in _id_keys(found, report, is_seen)) == 1 else []

    return keys


def _usage_keys(report: _Report, seen: bool) -> list[tuple]:
    """Equal figures alone make a match only when one side has no text and no tool call to compare."""
    blank = not (report.text or report.tools)
    if seen:
        return [("any" if blank else "blank", report.usage)]
    return [("any", report.usage), *([("blank", report.usage)] if blank else [])]


def _pair_reports(seen: list[_Report], finals: list[_Report], pairs: dict[int, int], keys: _Keys, *,
                  in_order: bool, check: Callable[[], None] = _no_check) -> None:
    """Pair each seen report with the first free final message that shares a key, in ``O(N + M)``.

    Messages with different ids are never paired. The message is looked for after those of the reports
    before it. ``in_order`` also keeps it before those of the reports after it; otherwise an earlier free
    message is taken when there is no later one.
    """
    taken = set(pairs.values())
    if len(pairs) == len(seen) or len(taken) == len(finals):
        return
    keys_of = cache(lambda report, is_seen: _id_keys(keys(report, is_seen), report, is_seen))
    ahead: dict[tuple, deque[int]] = {}
    for j, final in enumerate(finals):
        if j % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        if j not in taken:
            for key in keys_of(final, False):
                ahead.setdefault(key, deque()).append(j)
    if not ahead:
        return
    passed: dict[tuple, deque[int]] = {}
    before = [len(finals)] * len(seen)  # the first message already paired with a later report
    for i in range(len(seen) - 1, 0, -1):
        before[i - 1] = min(before[i], pairs.get(i, len(finals)))
    last = -1
    for i, report in enumerate(seen):
        if i % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        for key in () if i in pairs else keys_of(report, True):
            if (later := ahead.get(key)) is None:
                continue
            earlier = passed.setdefault(key, deque())
            while later and (later[0] <= last or later[0] in taken):
                earlier.append(later.popleft())
            while earlier and earlier[0] in taken:
                earlier.popleft()
            if later and (not in_order or later[0] < before[i]):
                pairs[i] = later.popleft()
            elif earlier and not in_order:
                pairs[i] = earlier.popleft()
            else:
                continue
            taken.add(pairs[i])
            break
        last = max(last, pairs.get(i, -1))


def _shape(report: _Report) -> tuple[int, ...]:
    """Which figures a report gives."""
    return tuple([k for k, value in enumerate(report.figures) if value is not None])


def _known_keys(seen: list[_Report], pairs: dict[int, int], keys: _Keys) -> Iterator[_Keys]:
    """The keys with the figures that a seen report gave, for the reports that gave the most of them first.

    A final message is filed only under figures that a free report with its content asks for, so what is
    held grows with the reports and the messages, not with the combinations of their fields.
    """
    asked: dict[int, dict[tuple, dict[tuple, set[tuple]]]] = {}  # size -> key -> shape -> figures
    for report in dict.fromkeys(report for i, report in enumerate(seen) if i not in pairs):
        shape = _shape(report)
        for key in keys(report, True):
            shapes = asked.setdefault(len(shape), {}).setdefault(key, {})
            shapes.setdefault(shape, set()).add(tuple(report.figures[k] for k in shape))

    def sized(size: int) -> _Keys:
        def known(report: _Report, is_seen: bool) -> list[tuple]:
            if is_seen:
                shape = _shape(report)
                given = tuple(report.figures[k] for k in shape)
                return [(*key, shape, given) for key in keys(report, True)] if len(shape) == size else []
            return [(*key, shape, given) for key in keys(report, False)
                    for shape, wanted in asked[size].get(key, {}).items()
                    if (given := tuple(report.figures[k] for k in shape)) in wanted]

        return known

    return (sized(size) for size in sorted(asked, reverse=True))


def _pair_by_figures(seen: list[_Report], finals: list[_Report], pairs: dict[int, int], keys: _Keys,
                     check: Callable[[], None]) -> None:
    """Pair on the keys, preferring equal figures, then supplemented ones, then corrected ones.

    Figures are only equal when both sides gave the same ones. The usage is no sign of that: an output count
    that was never given reads like one of zero there. Together the figures decide the usage.
    """
    _pair_reports(seen, finals, pairs, lambda r, is_seen: [(*key, r.figures) for key in keys(r, is_seen)],
                  in_order=False, check=check)
    for known in _known_keys(seen, pairs, keys):
        _pair_reports(seen, finals, pairs, known, in_order=False, check=check)
    _pair_reports(seen, finals, pairs, keys, in_order=False, check=check)


def _links(seen: Iterable[_Report], finals: Iterable[_Report], step: int,
           check: Callable[[], None]) -> tuple[dict[_Report, tuple], dict[_Report, tuple], list[int]]:
    """What each report and each final message can be paired through, and what a pair made through it costs.

    A link is a key that both sides have, alone or with figures. An added figure costs 1, a corrected one
    ``step``, and content without the same identified tool calls ``step ** 2``. What only one side has is left
    out, so all the messages that can take the same partners at the same costs have the same links. A link is
    given as a number, which is its place in the list of costs.
    """
    # key -> its own link, the links it has with all figures, and shape -> those it has with the figures given
    asked: dict[tuple, tuple[int, dict[tuple, int], dict[tuple, dict[tuple, int]]]] = {}
    price: list[int] = []
    ours: dict[_Report, list[int]] = {}
    theirs: dict[_Report, tuple] = {}
    for report in seen:
        if report in ours:
            continue
        if len(ours) % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        shape, sure = _shape(report), _call_keys(report, True)
        given = tuple([report.figures[k] for k in shape])
        links = ours[report] = []
        for key in _id_keys(_message_keys(report, True), report, True):
            base = 0 if key[0] in sure else step * step
            if key not in asked:
                asked[key] = len(price), {}, {}
                price.append(base + step)
            alone, equal, added = asked[key]
            links.append(alone)
            for known, figures, cost in ((equal, report.figures, base), (added.setdefault(shape, {}), given, base + 1)):
                if figures not in known:
                    known[figures] = len(price)
                    price.append(cost)
                links.append(known[figures])
    shared: set[int] = set()
    wanted: dict[tuple, list[tuple]] = {}  # id, text and tool calls -> what is asked of a message with them
    for final in finals:
        if final in theirs:
            continue
        if len(theirs) % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        if (found := wanted.get(final[1:4])) is None:
            found = wanted[final[1:4]] = [
                asked[key] for key in _id_keys(_message_keys(final, False), final, False) if key in asked]
        links, figures = [], final.figures
        for alone, equal, added in found:
            links.append(alone)
            if figures in equal:
                links.append(equal[figures])
            for shape, known in added.items():
                if (at := known.get(tuple([figures[k] for k in shape]))) is not None:
                    links.append(at)
        shared.update(links)
        theirs[final] = tuple(links)
    return {report: tuple(sorted([link for link in links if link in shared], key=price.__getitem__))
            for report, links in ours.items()}, theirs, price


class _Flow:
    """The largest flow from node 0 to node 1, and among the largest ones the cheapest.

    Node ``k + 2`` is link ``k``; every other node is a group. Edge ``2 * n`` is the ``n``-th one given, and
    ``2 * n + 1`` undoes it. ``paid_to`` is a price for each node, such that no edge with room left is cheaper
    than the difference between its ends. That is why a search may stop at the first way it finds, and why
    only the nodes it came by need a new price.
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

    def run(self, step: int) -> list[int]:
        """How much each edge carries.

        Parts that share no link are filled one by one, so a long way in one of them costs the others nothing.
        A link that all messages share must not make one part of many: each part opens its links in up to
        three rounds, the cheapest first. ``step`` is so large that no cheaper links make up for a dearer one,
        so what the cheaper ones carry stays the best there is until the next round.
        """
        closed, every = self.leaving, range(len(self.price))
        parts: Iterable[Iterable[int]] = [range(2, len(self.price) + 2)]
        if min(self.price) < step * step <= max(self.price):  # some parts have a sure tool call, others may not
            self.leaving = [edges[:] for edges in closed]
            parts = self.parts(every)
            self.leaving = closed
        rounds: tuple[list[int], ...] = ([], [], [])
        added = [0] * len(self.paid_to)
        for part in parts:
            links = [node - 2 for node in part if node - 2 in every]
            least = min([self.price[link] for link in links], default=0)  # every pair of the part pays this
            for link in links:
                more = added[link + 2] = self.price[link] - least
                rounds[(more > 1) + (more > step)].append(link)
        self.cost[::2] = [added[node] for node in self.to[::2]]
        self.cost[1::2] = [-paid for paid in self.cost[::2]]
        start = 0  # the price of node 0, which all the parts share
        exits = [edges[0] for edges in closed if edges]
        for links in filter(None, rounds):
            if not all(any(self.room[e] for e in side) for side in (self.entry.values(), exits)):
                break  # a side has no one left, and no dearer link does better for the others
            ended = []
            for part in self.parts(links):
                self.paid_to[0] = start
                self.leaving[0] = [self.entry[node] for node in part if node in self.entry]
                final = self.fill()
                ended.append((self.paid_to[0], final))
            start = min(paid - max(final.values())[0] for paid, final in ended)
            for paid, final in ended:  # what no way leads on from is made cheaper, until node 0 costs the same
                for node, (more, _steps) in final.items():
                    if node:
                        self.paid_to[node] += more + start - paid
        return self.room[1::2]

    def fill(self) -> dict[int, tuple[int, int]]:
        """Fill the ways from node 0 until there is none. Returns the nodes that can still be reached."""
        for turn in count():
            self.check()
            final = self.nearest()
            if 1 not in final:
                return final
            for node, (added, _steps) in final.items():
                self.paid_to[node] += added - final[1][0]
            self.augment(final, turn < _LOOSE_TURNS)

    def nearest(self) -> dict[int, tuple[int, int]]:
        """The added cost and the number of edges of the best way to each node that is no farther than node 1."""
        to, room, cost, paid_to = self.to, self.room, self.cost, self.paid_to
        best = {0: (0, 0)}
        final: dict[int, tuple[int, int]] = {}
        waiting = [(0, 0, 0)]
        while waiting and 1 not in final:
            added, steps, at = heappop(waiting)
            if at in final:
                continue
            final[at] = (added, steps)
            if len(final) % _CHECK_EVERY == _CHECK_EVERY - 1:
                self.check()
            for e in self.leaving[at]:
                if room[e] and (end := to[e]) not in final:
                    way = (added + cost[e] + paid_to[at] - paid_to[end], steps + 1)
                    if end not in best or way < best[end]:
                        best[end] = way
                        heappush(waiting, (*way, end))
        return final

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


def _pair_best(seen: list[_Report], finals: list[_Report], pairs: dict[int, int], fixed: set[int],
               check: Callable[[], None]) -> None:
    """Change the pairs made on content where that pairs more reports, or as many on surer grounds.

    No larger pairing exists than the result. Among the largest ones it has the most pairs with the same
    identified tool calls, then the fewest with a corrected figure, then the fewest with an added one. Pairs
    that are that good already stay as they are, and the messages in ``fixed`` stay with their reports.

    Messages with the same links are one group, so the work grows with the number of different messages, and
    a payload that repeats itself takes linear time.
    """
    step = 16 * (min(len(seen), len(finals)) + 1)
    ours = {i: report for i, report in enumerate(seen) if pairs.get(i) not in fixed}
    theirs = {j: final for j, final in enumerate(finals) if j not in fixed}
    our_links, their_links, price = _links(ours.values(), theirs.values(), step, check)
    ours = {i: our_links[report] for i, report in ours.items()}
    theirs = {j: their_links[final] for j, final in theirs.items()}
    through = {i: next(link for link in links if link in theirs[pairs[i]]) for i, links in ours.items() if i in pairs}
    paid = sum(price[link] for link in through.values())
    able = [price[links[0]] for links in ours.values() if links], [
        min([price[link] for link in links]) for links in theirs.values() if links]
    if any((len(through), paid) == (len(side), sum(side)) for side in able):
        return  # as good as if no two messages wanted the same partner
    groups: list[tuple[int, tuple, list[int]]] = []  # side, links, and the reports or messages that have them
    place: tuple[dict[int, int], dict[int, int]] = ({}, {})  # report, or message -> its group
    for side, linked in enumerate((ours, theirs)):
        known: dict[tuple, int] = {}
        for k, links in linked.items():
            if links:
                group = place[side][k] = known.setdefault(links, len(groups))
                if group == len(groups):
                    groups.append((side, links, []))
                groups[group][2].append(k)
    edges: tuple[list[int], list[int], list[int]] = ([], [], [])
    starts, ends, most = edges  # from which node, to which, and for how many pairs
    for group, (side, links, members) in enumerate(groups, len(price) + 2):
        near, far = (ends, starts) if side else (starts, ends)
        near += [group] * len(links)
        far += [link + 2 for link in links]
        starts.append(group if side else 0)
        ends.append(1 if side else group)
        most += [len(members)] * (len(links) + 1)
    carried = iter(_Flow(len(price) + len(groups) + 2, price, *edges, check).run(step))
    left: list[dict[int, int]] = []  # how many of each group are paired through each link
    size = spent = 0
    for side, links, _members in groups:
        left.append(dict(zip(links, islice(carried, len(links)))))
        total = next(carried)
        if not side:
            size += total
            spent += sum([price[link] * amount for link, amount in left[-1].items() if amount])
    if (size, spent) == (len(through), paid):
        return
    kept: set[int] = set()
    for i, link in through.items():  # a pair stays where the best pairing has one like it
        ways = left[place[0][i]], left[place[1][pairs[i]]]
        if ways[0][link] and ways[1][link]:
            kept.add(i)
            ways[0][link] -= 1
            ways[1][link] -= 1
        else:
            del pairs[i]
    done = kept, {pairs[i] for i in kept}
    placed: tuple[dict, dict] = ({}, {})  # link -> the reports, and the messages, that are paired through it
    for (side, _links_of, members), amounts in zip(groups, left):
        free = iter([k for k in members if k not in done[side]])
        for link, amount in amounts.items():
            if amount:
                placed[side].setdefault(link, []).extend(islice(free, amount))
    for link, reports in placed[0].items():
        pairs.update(zip(sorted(reports), sorted(placed[1][link])))


def _compact(side: list[_Report], other: list[_Report], alone: int, numbers: dict[object, int]) -> list[_Report]:
    """The reports of one side with a number for each usage, and with ``alone`` (which must differ between the
    sides) for every id, text and list of tool calls that the other side does not have. That changes no match,
    and makes most of the messages that can match nothing of their own alike."""
    ids, texts, tools = ({"", ()}.union(report[k] for report in other) for k in (1, 2, 3))
    stranger = (str(alone),)  # no fingerprint of a tool call: those are JSON lists
    same: dict[_Report, _Report] = {}  # one object for all that are alike, which makes them fast to look up
    out = []
    for usage, message_id, text, calls, frame, figures in side:
        report = _Report(numbers.setdefault(usage, len(numbers)), message_id if message_id in ids else alone,
                         text if text in texts else alone, calls if calls in tools else stranger, frame, figures)
        out.append(same.setdefault(report, report))
    return out


def _unrecorded_usage(messages: list, recorded: list[_Report],
                      read: Callable[[object], dict | None], check: Callable[[], None] = _no_check) -> set[int]:
    """The indexes of the ``agent_end`` messages whose usage no earlier frame reported.

    ``read`` turns a raw usage object into a usage event. The surest matches are made first, as they bound
    where the others may be: one message id, then the same identified tool calls, then content that only one
    message on each side has, then repeated content, then equal figures alone. Repeated content prefers equal
    figures, then added ones, then corrected ones, but any free message of that content will do: the figures
    choose which message is left over, never whether a report has one. ``_pair_best`` then changes those choices
    where others serve all the reports better. A ``usage`` frame that matches no message may be a total of
    several, so then nothing is added: a count is never taken twice.
    """
    indexes: list[int] = []
    finals: list[_Report] = []
    for index, entry in enumerate(messages):
        if index % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        if isinstance(entry, Mapping) and entry.get("role") == "assistant":
            ev = read(entry.get("usage"))
            if ev is not None:
                indexes.append(index)
                finals.append(_report(ev["data"], entry))
    numbers: dict[object, int] = {}
    recorded, finals = _compact(recorded, finals, -1, numbers), _compact(finals, recorded, -2, numbers)
    pairs: dict[int, int] = {}  # seen report -> final message
    _pair_reports(recorded, finals, pairs, lambda r, _seen: [(r.message_id,)] if r.message_id else [],
                  in_order=False, check=check)
    fixed = set(pairs.values())
    _pair_by_figures(recorded, finals, pairs, _call_keys, check)
    _pair_reports(recorded, finals, pairs, _lone_keys(recorded, finals, pairs), in_order=False, check=check)
    _pair_by_figures(recorded, finals, pairs, _message_keys, check)
    _pair_best(recorded, finals, pairs, fixed, check)
    _pair_reports(recorded, finals, pairs, _usage_keys, in_order=True, check=check)
    figures = {final.usage for final in finals}
    if any(report.frame and i not in pairs and report.usage not in figures for i, report in enumerate(recorded)):
        return set()
    return set(indexes) - {indexes[j] for j in pairs.values()}


class _Piece:
    """A streamed piece as sets of its offsets, each set one integer: bit ``o`` stands for offset ``o``.

    One operation on such a set handles every offset at once, however many ways the piece repeats itself.
    """

    def __init__(self, piece: str, check: Callable[[], None]) -> None:
        self.piece, self.check = piece, check
        self.every = (1 << len(piece)) - 1
        self.memo: dict[str, int] = {}
        self.room = _MEMO_BYTES

    def agreeing(self, offsets: int, text: str) -> int:
        """The offsets from which the piece and the text are the same up to where the shorter one ends."""
        if offsets.bit_count() > _FEW:
            return offsets ^ (offsets & self._differing(text))
        piece, found = self.piece, 0
        while offsets:
            o = offsets.bit_length() - 1
            offsets ^= 1 << o
            fits = o + len(text) <= len(piece)
            if piece.startswith(text, o) if fits else text.startswith(piece[o:]):
                found |= 1 << o
        return found

    def _differing(self, text: str) -> int:
        """The offsets of the whole piece that do not agree with the text. Halves of a power of two in length
        are remembered: a repetitive text has few different ones, and any other text soon has few offsets left."""
        found = self.memo.get(text)
        if found is not None:
            return found
        self.check()
        if len(text) == 1:
            found = self._without(text)
        else:
            half = 1 << ((len(text) - 1).bit_length() - 1)
            found = self._differing(text[:half])
            left = self.every ^ found
            if left.bit_count() <= _FEW:
                found = self.every ^ self.agreeing(left, text)
            else:
                found |= self._differing(text[half:]) >> half
        self.room -= len(self.piece) // 7 + 4 * len(text) + 200
        if self.room < 0:
            self.memo.clear()
            self.room = _MEMO_BYTES
        self.memo[text] = found
        return found

    def _without(self, char: str) -> int:
        """The offsets that hold another character."""
        try:
            raw = self.piece.encode("latin-1")
        except UnicodeEncodeError:
            return int("0".join(["1" * len(gap) for gap in self.piece.split(char)])[::-1], 2)
        if ord(char) > 255:
            return self.every
        return int(raw.translate(b"1" * ord(char) + b"0" + b"1" * (255 - ord(char)))[::-1], 2)


class _FinalTexts:
    """The texts of the final messages, indexed so that a streamed piece is placed without trying them all."""

    def __init__(self, texts: list[str], check: Callable[[], None] = _no_check) -> None:
        self.texts, self.check = texts, check
        self.places: dict[str, list[int]] = {}
        for j, text in enumerate(texts):
            self.places.setdefault(text, []).append(j)
        self.lengths: dict[str, list[int]] = {}  # first character -> the lengths of the texts it begins
        for first, length in dict.fromkeys((text[:1], len(text)) for text in self.places):
            self.lengths.setdefault(first, []).append(length)
        # In steps of about 0.2 us: trying a text of each length at one offset, and every text's own offsets.
        self.trying = {first: sum(1 + length / 300 for length in lengths) for first, lengths in self.lengths.items()}
        self.most = max(self.trying.values(), default=0)
        self.ending = sum(len(text) * (1 + len(text) / 8000) for text in self.places)

    def following(self, text: str, at: int) -> int | None:
        """The first message from ``at`` on that has this text."""
        places = self.places.get(text, ())
        k = bisect_left(places, at)
        return places[k] if k < len(places) else None

    def reached(self, piece: str, at: int) -> dict[int, int]:
        """Every offset inside the piece that whole messages from ``at`` on can account for, in ascending
        order, with the first message that may come next."""
        found: dict[int, int] = {}
        earliest = {0: at}
        waiting = [0]
        while waiting:
            o = heappop(waiting)
            if len(found) % _CHECK_EVERY == _CHECK_EVERY - 1:
                self.check()
            after = found[o] = earliest.pop(o)  # final: every way to this offset is from a smaller one
            for length in self.lengths.get(piece[o], ()):
                end = o + length
                if end < len(piece) and (j := self.following(piece[o:end], after)) is not None:
                    if end not in earliest:
                        heappush(waiting, end)
                        earliest[end] = j + 1
                    elif j < earliest[end]:
                        earliest[end] = j + 1
        return found

    def after_piece(self, piece: str, at: int) -> int | None:
        """The message after the first one that can end the piece, which may be cut short in it.

        There are two exact ways. One goes by offset and is best for many messages of few lengths; the other
        goes by message and is best for many lengths. The one with the smaller bound is taken.
        """
        by_message = 10_000 + len(piece) + (len(self.texts) - at) * (8 + len(piece) / 2000)
        if self.ending + len(piece) * self.most > by_message:
            by_offset = self.ending + sum(n * self.trying.get(char, 0) for char, n in Counter(piece).items())
            if by_offset > by_message:
                return self.after_piece_by_message(piece, at)
        found = self.reached(piece, at)
        offsets = list(found)
        ready: dict[str, int] = {}  # text -> the first message from which it can end the piece
        for j in range(at, len(self.texts)):
            if j % _CHECK_EVERY == _CHECK_EVERY - 1:
                self.check()
            text = self.texts[j]
            if text not in ready:
                tail = offsets[bisect_left(offsets, len(piece) - len(text)):]
                ready[text] = min((found[o] for o in tail if text.startswith(piece[o:])), default=len(self.texts))
            if ready[text] <= j:
                return j + 1
        return None

    def after_piece_by_message(self, piece: str, at: int) -> int | None:
        """``after_piece``, with the set of reached offsets kept as one integer from message to message."""
        offsets, places = 1, _Piece(piece, self.check)
        for j in range(at, len(self.texts)):
            self.check()
            text = self.texts[j]
            agreeing = places.agreeing(offsets, text)
            if agreeing and agreeing.bit_length() + len(text) > len(piece):
                return j + 1
            offsets |= agreeing << len(text)
        return None


def _in_message_order(streamed: list[tuple[str, bool]], finals: list[str],
                      check: Callable[[], None] = _no_check) -> bool:
    """Whether every streamed piece is made of whole final messages, in order, whatever messages between
    them the stream lacked. A piece known to be one complete message must equal a final message; the last
    message of any other piece may be cut short.

    The answer is exact: every way to place the pieces is covered, without trying them one by one.
    """
    texts = _FinalTexts(finals, check)
    at: int | None = 0
    for piece, complete in streamed:
        if complete:
            whole = texts.following(piece, at)
            at = None if whole is None else whole + 1
        else:
            at = texts.after_piece(piece, at)
        if at is None:
            return False
    return True


def _message_bound(message: object, text_parts: list[str], bounds: list[tuple[int, bool]]) -> tuple[int, bool]:
    """Where the piece a finished message ends, and whether that piece is the complete message: it is not
    when the message is another role's, or its own text differs from what was streamed."""
    if not isinstance(message, Mapping) or message.get("role") != "assistant":
        return len(text_parts), False
    piece = "".join(text_parts[bounds[-1][0] if bounds else 0:])
    text = _message_text(message)
    return len(text_parts), not text or text == piece


def _reconcile_agent_end_text(messages: list, text_parts: list[str], bounds: list[tuple[int, bool]],
                              check: Callable[[], None] = _no_check) -> None:
    """Take the text of every assistant message in ``agent_end`` when it accounts for all streamed text.

    Streamed text is not repeated; text the stream lacked (all of it, or some messages) is added in its
    place. A payload that does not account for the streamed text leaves that text as it is. ``bounds``
    holds the positions in ``text_parts`` where a streamed piece ends, and whether it is a complete message.
    """
    finals = [text for entry in messages if isinstance(entry, Mapping) and entry.get("role") == "assistant"
              if (text := _message_text(entry))]
    streamed: list[tuple[str, bool]] = []
    start = 0
    for end, complete in (*bounds, (len(text_parts), False)):
        if piece := "".join(text_parts[start:end]):
            streamed.append((piece, complete))
        start = end
    loose = not any(complete for _piece, complete in streamed)
    if (loose and "".join(text_parts) in "".join(finals)) or _in_message_order(streamed, finals, check):
        text_parts[:] = ["".join(finals)]
