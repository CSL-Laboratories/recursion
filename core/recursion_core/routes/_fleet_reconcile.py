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
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from functools import cache
from heapq import heappop, heappush
from itertools import chain, count, islice
from json.encoder import encode_basestring_ascii
from operator import itemgetter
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
    if type(raw) is dict and len(keys) == 2:
        value = raw.get(keys[0])
        return raw.get(keys[1]) if value is None else value
    for key in keys:
        if key in raw and raw[key] is not None:
            return raw[key]
    return None


def _checked(items: Iterable, check: Callable[[], None]) -> Iterator:
    for i, item in enumerate(items, 1):
        if i % _CHECK_EVERY == 0:
            check()
        yield item


def _extract_content_text(content: object, check: Callable[[], None] = _no_check) -> list[str]:
    if isinstance(content, str):
        return [content] if content else []
    if isinstance(content, list):
        out: list[str] = []
        for block in _checked(content, check) if len(content) >= _CHECK_EVERY else content:
            if ((type(block) is dict or isinstance(block, Mapping)) and block.get("type") == "text"
                    and isinstance(block.get("text"), str)):
                out.append(block["text"])
        return out
    return []


def _message_text(message: Mapping, check: Callable[[], None] = _no_check) -> str:
    content = message.get("content")
    return content if type(content) is str else "".join(_extract_content_text(content, check))


def _tool_calls(message: Mapping) -> tuple[str, ...]:
    """A fingerprint (id, name and arguments) of every tool call in a message."""
    content, listed = message.get("content"), message.get("tool_calls")
    if not isinstance(content, list) and not isinstance(listed, list):
        return ()
    calls = [b for b in content if (type(b) is dict or isinstance(b, Mapping))
             and isinstance(b.get("type"), str) and b["type"] in _TOOL_CALLS] if isinstance(content, list) else []
    if isinstance(listed, list):
        calls += [call for call in listed if isinstance(call, Mapping)]
    if not calls:
        return ()
    out = []
    for call in calls:
        call_id, name, arguments = call.get("id"), call.get("name"), call.get("arguments")
        input_, args, function = call.get("input"), call.get("args"), call.get("function")
        if (type(call_id) is str and type(name) is str and type(arguments) is dict and not arguments
                and input_ is None and args is None and function is None):
            out.append(f"[{encode_basestring_ascii(call_id)}, {encode_basestring_ascii(name)}, {{}}, null, null, null]")
            continue
        fields = [call_id, name, arguments, input_, args, function]
        try:
            out.append(json.dumps(fields, sort_keys=True))
        except (ValueError, RecursionError):  # arguments nested too deep to write: the id and name must do
            out.append(json.dumps([value if isinstance(value, str) else None for value in fields[:2]]))
    return tuple(out)


class _Report(NamedTuple):
    """Usage for a message or a standalone frame. Figures retain missing values as None."""

    message_id: object = ""
    text: object = ""
    tools: tuple[str, ...] = ()
    frame: bool = False
    figures: tuple = ()


def _figures(data: Mapping, raw: Mapping) -> tuple:
    """Use raw output because event output includes reasoning even when output was absent."""
    spans = data["spans"]
    out = None if type(spans) is dict and len(spans) == 1 else []
    for payload in spans.values():
        first, _event_output = payload["input_tokens"]["value"], payload["output_tokens"]["value"]
        reasoning, read = payload["reasoning_tokens"]["value"], payload["cache_read_tokens"]["value"]
        write, cost = payload["cache_write_tokens"]["value"], payload["cost_usd"]["value"]
        figures = first, u.whole(_first_present(raw, "output_tokens", "output")), reasoning, read, write, cost
        if out is None:
            return figures
        out.extend(figures)
    return tuple(out)


def _report(data: Mapping, message: Mapping, *, frame: bool = False) -> _Report:
    """The report of a message, from the usage event ``data`` that its raw ``usage`` was turned into."""
    message_id, raw = message.get("id"), message.get("usage")
    return _Report(message_id if isinstance(message_id, str) else "", _message_text(message), _tool_calls(message),
                   frame, _figures(data, raw if type(raw) is dict or isinstance(raw, Mapping) else {}))


def _message_keys(report: _Report, seen: bool) -> list[tuple]:
    """Whole content first. Match on one part alone only if the other side lacks the second part."""
    text, tools = report.text, report.tools
    if not (text or tools):
        return []
    whole = ("whole", text, tools)
    if not tools:
        return [whole, ("text", text, bool(tools) is not seen)]
    by_tool = ("tools", tools, bool(text) is not seen)
    return [whole, ("text", text, bool(tools) is not seen), by_tool] if text else [whole, by_tool]


def _call_keys(report: _Report, seen: bool) -> list[tuple]:
    """The message keys that hold a tool call, when the vendor gave every call an id: a sure identity."""
    if not all(call.startswith('["') and not call.startswith('["",') for call in report.tools):
        return []
    return [key for key in _message_keys(report, seen) if key[0] != "text" and report.tools]


def _id_keys(keys: list[tuple], report: _Report, seen: bool) -> list[tuple]:
    """The keys, each with a message id: two messages with different ids never share one."""
    mid = report.message_id
    if seen and not mid:
        return [(key, None) for key in keys]
    ids = (mid, "") if seen else (None, mid or "")
    return [(key, message_id) for key in keys for message_id in ids]


def _lone_keys(seen: list[_Report], finals: list[_Report],
               pairs: dict[int, int]) -> _Keys:
    """Message keys for the reports and messages that have exactly one possible partner left."""
    def counts(side: list[_Report], taken: dict | set, is_seen: bool) -> Counter:
        totals = Counter()
        for report, n in Counter(r for i, r in enumerate(side) if i not in taken).items():
            for key in _id_keys(_message_keys(report, is_seen), report, is_seen):
                totals[key] += n
        return totals

    asked, filed = counts(seen, pairs, True), counts(finals, set(pairs.values()), False)

    def keys(report: _Report, is_seen: bool) -> list[tuple]:
        found, others = _message_keys(report, is_seen), filed if is_seen else asked
        return found if sum(others[key] for key in _id_keys(found, report, is_seen)) == 1 else []

    return keys


def _usage_keys(report: _Report, seen: bool) -> list[tuple]:
    """Equal figures alone make a match only when one side has no text and no tool call to compare."""
    blank = not (report.text or report.tools)
    if seen:
        return [("any" if blank else "blank", report.figures)]
    return [("any", report.figures), *([("blank", report.figures)] if blank else [])]


def _pair_reports(seen: list[_Report], finals: list[_Report], pairs: dict[int, int], keys: _Keys, *,
                  in_order: bool, check: Callable[[], None] = _no_check) -> None:
    """Pair on compatible ids and keys, preferring the first free final after prior matches.
    In order, also stay before later matches. Otherwise fall back to earlier free finals.
    """
    taken = set(pairs.values())
    if len(pairs) == len(seen) or len(taken) == len(finals):
        return
    keys_of = cache(lambda report, is_seen: _id_keys(keys(report, is_seen), report, is_seen))
    ahead = defaultdict(deque)
    previous = None
    for j, final in enumerate(finals):
        if j % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        if j not in taken:
            if final is not previous:
                previous, filed = final, keys_of(final, False)
            for key in filed:
                ahead[key].append(j)
    if not ahead:
        return
    passed = defaultdict(deque)
    if in_order:
        before = [len(finals)] * len(seen)
        for i in range(len(seen) - 1, 0, -1):
            before[i - 1] = min(before[i], pairs.get(i, len(finals)))
    last, previous = -1, None
    for i, report in enumerate(seen):
        if i % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        if i in pairs:
            last = max(last, pairs[i])
            continue
        if report is not previous:
            previous, asked = report, keys_of(report, True)
        for key in asked:
            if (later := ahead.get(key)) is None:
                continue
            earlier = passed[key]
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
            last = max(last, pairs[i])
            break


def _shape(report: _Report) -> tuple[int, ...]:
    """Which figures a report gives."""
    return tuple([k for k, value in enumerate(report.figures) if value is not None])


def _known_keys(seen: list[_Report], pairs: dict[int, int], keys: _Keys) -> Iterator[_Keys]:
    """Index only requested figure shapes, most complete reports first."""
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
    """Prefer equal figures, then supplemented ones, then corrected ones. Missing differs from zero."""
    _pair_reports(seen, finals, pairs, lambda r, is_seen: [(*key, r.figures) for key in keys(r, is_seen)],
                  in_order=False, check=check)
    for known in _known_keys(seen, pairs, keys):
        _pair_reports(seen, finals, pairs, known, in_order=False, check=check)
    _pair_reports(seen, finals, pairs, keys, in_order=False, check=check)


def _links(seen: Iterable[_Report], finals: Iterable[_Report], step: int,
           check: Callable[[], None]) -> tuple[dict[_Report, tuple], dict[_Report, tuple], list[int]]:
    """Number links and sort each report's shared links by cost. Added figures cost 1, corrections
    cost step, and content without matching identified tool calls adds step squared.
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
        if (found := wanted.get(final[:3])) is None:
            found = wanted[final[:3]] = [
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
    """Maximize pairs, then identified tool matches, then minimize corrections and additions in order.
    Keep fixed pairs and ties. Group messages with identical links so repeats cost linear work.
    """
    step = 16 * (min(len(seen), len(finals)) + 1)
    free = (r for i, r in enumerate(seen) if pairs.get(i) not in fixed) if fixed else seen
    available = (r for j, r in enumerate(finals) if j not in fixed) if fixed else finals
    our_links, their_links, price = _links(free, available, step, check)
    ours = [our_links[r] if pairs.get(i) not in fixed else () for i, r in enumerate(seen)]
    theirs = [their_links[r] if j not in fixed else () for j, r in enumerate(finals)]
    through = {i: next(link for link in links if link in theirs[pairs[i]])
               for i, links in enumerate(ours) if i in pairs and pairs[i] not in fixed}
    paid = sum(price[link] for link in through.values())
    least = {links: min(map(price.__getitem__, links)) for links in their_links.values() if links}
    able = [price[links[0]] for links in ours if links], [least[links] for links in theirs if links]
    if any((len(through), paid) == (len(side), sum(side)) for side in able):
        return  # as good as if no two messages wanted the same partner
    del able, least, our_links, their_links
    groups: list[tuple[int, tuple, list[int]]] = []  # side, links, and the reports or messages that have them
    place = [0] * len(ours), [0] * len(theirs)  # report, or message -> its group
    for side, linked in enumerate((ours, theirs)):
        known: dict[tuple, int] = {}
        for k, links in enumerate(linked):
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


def _compact(side: list[_Report], other: list[_Report], alone: int,
             check: Callable[[], None] = _no_check) -> list[_Report]:
    """Replace unshared fields by side-specific stand-ins and intern the resulting reports."""
    ids, texts, tools = ({"", ()}.union(map(itemgetter(k), _checked(other, check))) for k in (0, 1, 2))
    stranger = (str(alone),)  # no fingerprint of a tool call: those are JSON lists
    same: dict[tuple, _Report] = {}
    out = []
    for message_id, text, calls, frame, figures in _checked(side, check):
        key = (message_id if message_id in ids else alone, text if text in texts else alone,
               calls if calls in tools else stranger, frame, figures)
        if (report := same.get(key)) is None:
            report = _Report(*key)
            same[report] = report
        out.append(report)
    return out


def _unrecorded_usage(messages: list, recorded: list[_Report],
                      read: Callable[[object], dict | None], check: Callable[[], None] = _no_check) -> set[int]:
    """Indexes whose usage the stream lacks. Fix ids first, then prefer identified calls, unique
    content, repeated content and finally figures alone. An unmatched usage frame may be a total,
    in which case adding anything could double count.
    """
    indexes: list[int] = []
    finals: list[_Report] = []
    for index, entry in enumerate(messages):
        if index % _CHECK_EVERY == _CHECK_EVERY - 1:
            check()
        if (type(entry) is dict or isinstance(entry, Mapping)) and entry.get("role") == "assistant":
            ev = read(entry.get("usage"))
            if ev is not None:
                indexes.append(index)
                finals.append(_report(ev["data"], entry))
    recorded, finals = _compact(recorded, finals, -1, check), _compact(finals, recorded, -2, check)
    pairs: dict[int, int] = {}  # seen report -> final message
    _pair_reports(recorded, finals, pairs, lambda r, _seen: [(r.message_id,)] if r.message_id else [],
                  in_order=False, check=check)
    fixed = set(pairs.values())
    _pair_by_figures(recorded, finals, pairs, _call_keys, check)
    _pair_reports(recorded, finals, pairs, _lone_keys(recorded, finals, pairs), in_order=False, check=check)
    _pair_by_figures(recorded, finals, pairs, _message_keys, check)
    _pair_best(recorded, finals, pairs, fixed, check)
    _pair_reports(recorded, finals, pairs, _usage_keys, in_order=True, check=check)
    figures = {final.figures for final in finals}
    if any(report.frame and i not in pairs and report.figures not in figures for i, report in enumerate(recorded)):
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
        for j, text in enumerate(_checked(texts, check)):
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
    for piece, complete in _checked(streamed, check):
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
    finals = [text for entry in _checked(messages, check) if isinstance(entry, Mapping)
              and entry.get("role") == "assistant" and (text := _message_text(entry, check))]
    streamed: list[tuple[str, bool]] = []
    start = 0
    for end, complete in chain(_checked(bounds, check), [(len(text_parts), False)]):
        if piece := "".join(text_parts[start:end]):
            streamed.append((piece, complete))
        start = end
    loose = not any(complete for _piece, complete in streamed)
    if (loose and "".join(text_parts) in "".join(finals)) or _in_message_order(streamed, finals, check):
        text_parts[:] = ["".join(finals)]
