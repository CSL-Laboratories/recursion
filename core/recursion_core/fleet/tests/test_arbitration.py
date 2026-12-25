"""Oracle-first resolution, independent comparisons, fairness and alarm limits."""

import math
import unittest
from dataclasses import replace
from itertools import combinations
from unittest import mock

from recursion_core.fleet import arbitration as arb

TASK = "Choose the implementation that handles an empty input."
ARTIFACTS = {"a": "if not items: return 0", "b": "return items[0]"}
UNDECIDED = arb.OracleResult("build", "tests", True, False)

def judge(index, accuracy=0.75):
    # Each column of the six-bit truth table is balanced and independent.
    history = tuple((row >> index) & 1 for row in range(64))
    return arb.JudgeProfile(f"j{index}", accuracy, history)

PANEL = tuple(judge(i) for i in range(3))

def vote(winner="a", *, voter="j0", spans=("return 0",)):
    return arb.PairwiseVote(voter, "a", "b", winner, winner, spans)

class SchedulingTests(unittest.TestCase):
    def test_n50_starvation_and_alarm_ceiling(self):
        now = 3600.0
        scheduler = arb.FairArbitrationScheduler(clock=lambda: now)
        workers = [f"agent:{i}" for i in range(49)]
        for worker in workers:
            scheduler.enqueue(worker)
        served = {}
        # After eight rounds, each other agent can go first only once, even on immediate requeue.
        bound = 50 + 8
        for step in range(1, bound + 1):
            scheduler.enqueue("hog", priority=100)
            chosen = scheduler.pop_next()
            self.assertIsNotNone(chosen)
            if step == 1:
                self.assertEqual(chosen, "hog")
            if chosen != "hog":
                self.assertNotIn(chosen, served)
                served[chosen] = step
        self.assertEqual(set(served), set(workers))
        self.assertLessEqual(max(served.values()), bound)
        self.assertIsNone(scheduler.pop_next())

        for i in range(6):
            scheduler.record_alarm(workers[i], at_s=100 + i * 500)
        self.assertEqual(scheduler.check_alarm_rate(50, 3600), 0.12)
        scheduler.record_alarm("hog", at_s=now)
        with self.assertRaises(arb.ArbitrationError) as caught:
            scheduler.check_alarm_rate(50, 3600)
        self.assertEqual(caught.exception.code, arb.E_ARB_ALARM_CEILING)
        now += 100
        self.assertEqual(scheduler.check_alarm_rate(50, 3600), 0.12)

    def test_repeated_enqueues_preserve_age_and_single_slot(self):
        scheduler = arb.FairArbitrationScheduler()
        for _ in range(20):
            scheduler.enqueue("normal")
            scheduler.enqueue("urgent", priority=10_000)
            if scheduler.pop_next() == "normal":
                break
        else:
            self.fail("updating the pending item reset its age")
        self.assertEqual(scheduler.pop_next(), "urgent")
        self.assertIsNone(scheduler.pop_next())

    def test_alarm_window_uses_only_observed_events(self):
        scheduler = arb.FairArbitrationScheduler(clock=lambda: 10_000)
        for instant in (8199, 8200, 8201, 10_000, 10_001):
            scheduler.record_alarm("agent:a", instant)
        self.assertEqual(scheduler.check_alarm_rate(50, window_s=1800), 0.08)
        for count, width in ((0, 1), (10, 0), (1, float("inf"))):
            with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_ALARM_CEILING):
                scheduler.check_alarm_rate(count, width)
        with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_ALARM_CEILING):
            scheduler.record_alarm("a", float("nan"))

class CascadeTests(unittest.TestCase):
    def test_decisive_oracle_never_calls_review_or_panel(self):
        for passed in (True, False):
            savi = dict(schema="csl.savi-decision/v1", verdict="PASS" if passed else "FAIL", candidate_id="b")
            for record in (arb.OracleResult("verifier", "proof", passed, True, "b"), savi):
                with self.subTest(record=record):
                    reviewer = mock.Mock(side_effect=AssertionError("unnecessary review"))
                    with mock.patch.object(arb, "select_panel") as select, mock.patch.object(arb, "score_pairwise") as score:
                        candidates = ARTIFACTS if passed else {"b": ARTIFACTS["b"]}
                        result = arb.arbitrate(TASK, candidates, oracles=[UNDECIDED, record], reviewer=reviewer)
                    self.assertEqual(result.stage, 1)
                    self.assertTrue(result.decisive)
                    self.assertEqual(result.winner_id, "b" if passed else None)
                    self.assertEqual(result.scores, ())
                    reviewer.assert_not_called()
                    select.assert_not_called()
                    score.assert_not_called()

    def test_decisive_failure_eliminates_only_its_candidate(self):
        fail_a = arb.OracleResult("lint", "tests", False, True, "a")
        pass_b = arb.OracleResult("build", "tests", True, True, "b")
        self.assertFalse(arb.mechanical_oracles([fail_a], candidates=ARTIFACTS).decisive)
        self.assertFalse(arb.mechanical_oracles([fail_a]).decisive)
        pass_a = replace(pass_b, candidate_id="a")
        savi = dict(schema="csl.savi-decision/v1", candidate_id="a")
        for passed, failed in ((pass_a, fail_a), (dict(savi, verdict="PASS"), dict(savi, verdict="FAIL"))):
            for records in ([failed, pass_b], [passed, failed, pass_b], [passed, pass_b, failed]):
                result = arb.arbitrate(TASK, ARTIFACTS, oracles=records)
                self.assertEqual((result.stage, result.winner_id, result.decisive), (1, "b", True))
            for pair in ([passed, failed], [failed, passed]):
                self.assertEqual(arb.mechanical_oracles(pair, ARTIFACTS),
                                 arb.ArbitrationResult(1, None, False, (), reason="no decisive winner"))
                reviewer = mock.Mock(return_value=True)
                self.assertEqual(arb.arbitrate(TASK, ARTIFACTS, oracles=pair, reviewer=reviewer).winner_id, "b")
                reviewer.assert_called_once_with(TASK, ARTIFACTS["b"])
        result = arb.arbitrate(TASK, ARTIFACTS, oracles=[fail_a, pass_a, pass_b])
        self.assertEqual(result.winner_id, "b")
        only = arb.mechanical_oracles([pass_a, fail_a], {"a": ARTIFACTS["a"]})
        self.assertEqual(only, arb.ArbitrationResult(1, None, True, (), reason="all candidates eliminated"))
        rejected = arb.arbitrate(TASK, ARTIFACTS, oracles=[fail_a, replace(fail_a, candidate_id="b")])
        self.assertEqual(rejected.reason, "all candidates eliminated")
        global_fail = replace(fail_a, candidate_id=None)
        for records in ([global_fail, pass_b], [pass_a, global_fail], [global_fail, pass_a],
                        [pass_a, global_fail, replace(global_fail, detail="later failure")]):
            refused = arb.arbitrate(TASK, ARTIFACTS, oracles=records)
            self.assertTrue(refused.decisive)
            self.assertIsNone(refused.winner_id)
            self.assertEqual(refused.reason, "lint")
        for bad in (None, savi, dict(savi, verdict="INVALID"), replace(pass_a, passed=1),
                    replace(pass_a, candidate_id="c"), dict(savi, verdict="CONTINUE", candidate_id="c")):
            for first in (pass_a, global_fail):
                with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_PANEL_INVALID):
                    arb.mechanical_oracles([first, bad], ARTIFACTS)

    def test_reviewer_can_approve_second_candidate_after_rejecting_first(self):
        reviewer = mock.Mock(side_effect=[arb.OracleResult("check", "tests", False, True), True])
        result = arb.arbitrate(TASK, ARTIFACTS, reviewer=reviewer)
        self.assertEqual((result.stage, result.winner_id, result.decisive), (2, "b", True))
        self.assertEqual(reviewer.call_count, 2)

    def test_rejected_candidates_stay_out_of_later_stages(self):
        artifacts = dict(ARTIFACTS, c="third", d="fourth")
        first = arb.OracleResult("check", "tests", False, True, "a")
        reviewer = mock.Mock(side_effect=[first, UNDECIDED, UNDECIDED])
        votes = [vote(), arb.PairwiseVote("j0", "c", "d", "c", "c", ("third",))]
        result = arb.arbitrate(TASK, artifacts, oracles=[first], reviewer=reviewer, judges=PANEL, votes=votes)
        self.assertEqual(reviewer.call_args_list, [mock.call(TASK, artifacts[k]) for k in "bcd"])
        self.assertEqual((result.stage, result.winner_id, set(dict(result.scores))), (3, "c", {"c", "d"}))
        with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_PANEL_INVALID):
            arb.arbitrate(TASK, ARTIFACTS, oracles=[first], reviewer=lambda *_: dict(decisive=True, winner_id="a"))

    def test_task_first_review_never_sees_peer_answers(self):
        reviewer = mock.Mock(side_effect=[False, True])
        inconclusive = dict(schema="csl.savi-decision/v1", verdict="CONTINUE")
        result = arb.arbitrate(TASK, ARTIFACTS, oracles=[inconclusive], reviewer=reviewer)
        self.assertEqual(reviewer.call_args_list, [mock.call(TASK, ARTIFACTS[k]) for k in ("a", "b")])
        self.assertEqual((result.stage, result.winner_id, result.decisive), (2, "b", True))

    def test_independent_rejection_is_decisive_without_winner(self):
        rejection = arb.OracleResult("review", "checks", False, True)
        reviewer = mock.Mock(return_value=rejection)
        result = arb.arbitrate(TASK, ARTIFACTS, reviewer=reviewer)
        self.assertEqual((result.stage, result.decisive, result.winner_id), (2, True, None))
        self.assertEqual(reviewer.call_args_list, [mock.call(TASK, ARTIFACTS[k]) for k in "ab"])
        self.assertEqual(result.reason, "all candidates rejected")

    def test_reviewer_cannot_introduce_candidate(self):
        with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_PANEL_INVALID):
            arb.arbitrate(TASK, ARTIFACTS, reviewer=lambda *_: dict(decisive=True, winner_id="c"))

    def test_inconclusive_review_reaches_panel_once(self):
        reviewer = mock.Mock(return_value={"decisive": False})
        result = arb.arbitrate(TASK, ARTIFACTS, oracles=[UNDECIDED], reviewer=reviewer, judges=PANEL, votes=[vote()])
        self.assertEqual(reviewer.call_count, 2)
        self.assertEqual((result.stage, result.winner_id), (3, "a"))

    def test_debate_inputs_refused_before_reviewer(self):
        reviewer = mock.Mock()
        for options in (dict(peer_verdicts=[]), dict(peer_verdicts=["yes"]), dict(rounds=2), dict(max_rounds=2)):
            with self.subTest(options=options):
                with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_DEBATE):
                    arb.independent_review(TASK, ARTIFACTS["a"], reviewer, **options)
                with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_DEBATE):
                    arb.arbitrate(TASK, ARTIFACTS, reviewer=reviewer, **options)
        reviewer.assert_not_called()

    def test_no_debate_entry_point(self):
        for attempt in (arb.request_debate_round, arb.multi_round_revision):
            for args in ((), (TASK, ARTIFACTS)):
                with self.assertRaises(arb.ArbitrationError) as caught:
                    attempt(*args)
                self.assertEqual(caught.exception.code, arb.E_ARB_DEBATE)

class PanelTests(unittest.TestCase):
    def test_mutual_information_bits(self):
        xs, ys = (j.historical_verdicts for j in PANEL[:2])
        self.assertEqual(arb.mutual_information(xs, xs), 1)
        self.assertEqual(arb.mutual_information(xs, tuple(1 - x for x in xs)), 1)
        self.assertEqual(arb.mutual_information(xs, ys), 0)
        with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_PANEL_INVALID):
            arb.mutual_information(xs, ys[:-1])

    def test_correlated_judge_excluded_above_threshold(self):
        twin = replace(PANEL[0], judge_id="duplicate", accuracy=0.6)
        correlated = (*PANEL[:2], twin)
        with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_PANEL_INVALID):
            arb.select_panel(correlated, tau_mi=0.999)
        self.assertCountEqual(arb.select_panel(correlated, tau_mi=1), correlated)
        self.assertEqual(arb.select_panel((*PANEL, twin)), PANEL)

    def test_panel_size_is_three_to_five_and_order_is_stable(self):
        for size in range(3, 7):
            pool = tuple(judge(i) for i in range(size))
            panel = arb.select_panel(pool[::-1], tau_mi=0)
            self.assertEqual(panel, pool[:5])
            for left, right in combinations(panel, 2):
                self.assertEqual(arb.mutual_information(left.historical_verdicts, right.historical_verdicts), 0)
        for pool in (PANEL[:2], (*PANEL, PANEL[0])):
            with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_PANEL_INVALID):
                arb.select_panel(pool)

    def test_panel_search_can_drop_highest_accuracy_for_independence(self):
        # Joint history excludes the favorite from panels with j0 or j1. The other three are compatible.
        x, y = (p.historical_verdicts for p in PANEL[:2])
        history = tuple(2 * a + b for a, b in zip(x, y))
        favorite = arb.JudgeProfile("best", 0.95, history)
        self.assertEqual(arb.select_panel((favorite, *PANEL)), PANEL)

    def test_log_odds_clipping(self):
        for p in (-1, 0.0, 0.54, 0.55):
            self.assertAlmostEqual(arb.judge_weight(p), math.log(0.55 / 0.45))
        self.assertAlmostEqual(arb.judge_weight(0.75), math.log(3))
        for p in (0.95, 0.96, 1, 2):
            self.assertAlmostEqual(arb.judge_weight(p), math.log(0.95 / 0.05))
        with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_PANEL_INVALID):
            arb.judge_weight(float("nan"))

class ScoringTests(unittest.TestCase):
    def test_swap_consistency_gives_signed_weight(self):
        for winner, loser in (("a", "b"), ("b", "a")):
            result = arb.score_pairwise(ARTIFACTS, PANEL, [vote(winner)])
            self.assertEqual(result.winner_id, winner)
            self.assertAlmostEqual(dict(result.scores)[winner], math.log(3))
            self.assertAlmostEqual(dict(result.scores)[loser], -math.log(3))

    def test_inconsistent_swaps_split_borda_points(self):
        # Borda ranking flips at half ln(4) since c wins and loses once at weight ln(2).
        artifacts = dict(ARTIFACTS, c="third", d="fourth", e="fifth")
        votes = [replace(vote(), winner_ba="b"),
                 arb.PairwiseVote("j1", "c", "d", "c", "c", ("third",)),
                 arb.PairwiseVote("j1", "c", "e", "e", "e", ("fifth",))]
        for p, order in ((0.7999, ["c", "a", "b"]), (0.8001, ["a", "b", "c"])):
            panel = [judge(0, p), judge(1, 2 / 3), judge(2)]
            result = arb.score_pairwise(artifacts, panel, votes)
            self.assertEqual([key for key, value in result.scores if value == 0], order)

    def test_weighted_copeland_can_overrule_raw_majority(self):
        panel = (judge(0, 0.94), judge(1, 0.6), judge(2, 0.6))
        votes = [vote("b"), vote(voter="j1"), vote(voter="j2")]
        result = arb.score_pairwise(ARTIFACTS, panel, votes)
        self.assertEqual(result.winner_id, "b")
        margin = math.log(0.94 / 0.06) - 2 * math.log(1.5)
        self.assertAlmostEqual(dict(result.scores)["b"], margin)

    def test_borda_points_determine_winner_before_lexical_order(self):
        artifacts = dict(ARTIFACTS, c="third")
        tied = arb.PairwiseVote("j0", "b", "c", "b", "c", ("third",))
        result = arb.score_pairwise(artifacts, PANEL, [tied])
        self.assertEqual(result.scores, (("b", 0.0), ("c", 0.0), ("a", 0.0)))
        self.assertEqual(result.winner_id, "b")

    def test_candidate_id_breaks_exact_ties_in_either_input_order(self):
        votes = [vote("b"), vote(voter="j1")]
        for artifacts in (ARTIFACTS, dict(reversed(list(ARTIFACTS.items())))):
            for order in (votes, votes[::-1]):
                result = arb.score_pairwise(artifacts, PANEL, order)
                self.assertEqual(result.scores, (("a", 0.0), ("b", 0.0)))
                self.assertEqual(result.winner_id, "a")

    def test_cara_requires_every_span_verbatim_in_the_pair(self):
        bad = vote("b", spans=("return 0", "RETURN items[0]"))
        valid = vote(voter="j1", spans=("not items", "items[0]"))
        result = arb.score_pairwise(ARTIFACTS, PANEL, [bad, valid])
        self.assertEqual((result.discarded_votes, result.winner_id), (1, "a"))
        self.assertAlmostEqual(dict(result.scores)["a"], math.log(3))
        invalid = [bad, vote(voter="j1", spans=("",)), vote(voter="j2", spans=("else",))]
        result = arb.score_pairwise(ARTIFACTS, PANEL, invalid)
        self.assertFalse(result.decisive)
        self.assertIsNone(result.winner_id)
        self.assertEqual(result.discarded_votes, 3)
        self.assertEqual(result.reason, arb.E_ARB_CARA_UNGROUNDED)

    def test_vacuous_quotes_are_not_grounded(self):
        for spans in ((), (" ",), ("return 0", "   "), ("\t",), (1,)):
            result = arb.score_pairwise(ARTIFACTS, PANEL, [vote(spans=spans)])
            self.assertEqual((result.winner_id, result.discarded_votes), (None, 1))
            self.assertEqual(result.reason, arb.E_ARB_CARA_UNGROUNDED)

    def test_invalid_or_duplicate_unordered_pair_refused(self):
        for other in (replace(vote(), cand_a="b", cand_b="a"), replace(vote(), cand_b="a"),
                      replace(vote(), cand_b="missing"), vote(voter="outside")):
            with self.assertRaisesRegex(arb.ArbitrationError, arb.E_ARB_PANEL_INVALID):
                arb.score_pairwise(ARTIFACTS, PANEL, [vote(), other])

if __name__ == "__main__":
    unittest.main()
