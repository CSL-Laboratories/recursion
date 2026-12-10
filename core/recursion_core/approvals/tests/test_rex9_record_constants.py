"""Rex-9a: ``approvals.record`` reads the epoch day and the field name set from constants, never builds them again.

``milliseconds`` built ``datetime.date(1970, 1, 1)`` and ``shape_problem`` built ``set(RECORD_FIELDS)`` on every
call; both are now module constants with the same value.
"""

from __future__ import annotations

import datetime
import unittest
from unittest import mock

from recursion_core.approvals import record


def _every_field() -> dict:
    return {name: None for name in record.RECORD_FIELDS}


class RecordConstantTests(unittest.TestCase):
    def test_milliseconds_builds_no_epoch_date(self) -> None:
        stamp = "2026-12-10T12:34:56.789Z"
        moment = datetime.datetime(2026, 12, 10, 12, 34, 56, 789000, tzinfo=datetime.timezone.utc)
        expected = (moment - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)) // datetime.timedelta(
            milliseconds=1)
        with mock.patch.object(record, "datetime", wraps=datetime) as wrapped:
            self.assertEqual(record.milliseconds(stamp), expected)
        self.assertNotIn(mock.call(1970, 1, 1), wrapped.date.call_args_list)

    def test_shape_problem_builds_no_set_of_the_field_names(self) -> None:
        value = _every_field()
        real_set = set
        with mock.patch("builtins.set", wraps=real_set) as made:
            record.shape_problem(value)
        self.assertNotIn(mock.call(record.RECORD_FIELDS), made.call_args_list)

    def test_the_constants_are_what_they_name(self) -> None:
        self.assertEqual(record._EPOCH_ORDINAL, datetime.date(1970, 1, 1).toordinal())
        self.assertEqual(record._RECORD_FIELD_SET, frozenset(record.RECORD_FIELDS))


if __name__ == "__main__":
    unittest.main()
