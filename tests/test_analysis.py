from compiler.analysis import analyze
from compiler.ir import lower
from compiler.parser import parse


def warnings(src):
    return [(d.code, d.message) for d in analyze(lower(parse(src)))]


def test_independent_policies_are_quiet():
    assert warnings("""
        P1: ALLOW minion TO read avl_database ONLY WHEN TIME BETWEEN 08:00 AND 18:00
        P2: DENY minion TO write avl_database
        P3: ALLOW supervisor TO read avl_database
    """) == []


def test_partial_overlap_reports_the_exact_hours():
    assert warnings("""
        P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 18:00
        P2: DENY minion TO read avl_database WHEN TIME BETWEEN 16:00 AND 20:00
    """) == [("W302", "P1-A is overridden by P2-A during 16:00-18:00")]


def test_allow_fully_inside_a_deny_is_dead():
    assert warnings("""
        P1: DENY minion TO read avl_database
        P2: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 18:00
    """) == [("W301", "P2-A never takes effect: P1-A denies everything it allows")]


def test_only_kills_a_later_allow_outside_its_window():
    # This is the case ONLY exists for: P2 looks harmless but P1 forbids it.
    # The warning points at P1-B, the deny rule that ONLY generated.
    assert warnings("""
        P1: ALLOW minion TO read avl_database ONLY WHEN TIME BETWEEN 08:00 AND 18:00
        P2: ALLOW minion TO read avl_database WHEN TIME BETWEEN 20:00 AND 22:00
    """) == [("W301", "P2-A never takes effect: P1-B denies everything it allows")]


def test_several_denies_that_only_together_cover_an_allow():
    # No single deny rule covers P1, so a pairwise comparison would miss this.
    assert warnings("""
        P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 18:00
        P2: DENY minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 13:00
        P3: DENY minion TO read avl_database WHEN TIME BETWEEN 13:00 AND 18:00
    """) == [("W301", "P1-A never takes effect: P2-A, P3-A together deny everything it allows")]


def test_narrower_allow_is_redundant():
    assert warnings("""
        P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 18:00
        P2: ALLOW minion TO read avl_database WHEN TIME BETWEEN 10:00 AND 12:00
    """) == [("W303", "P2-A is redundant: P1-A already covers it")]


def test_redundant_allow_rule_does_not_make_an_only_policy_redundant():
    # P2's allow rule adds nothing, but its deny rule cuts P1 down to 10:00-12:00.
    # Both facts are reported, each about the rule it concerns.
    assert warnings("""
        P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 18:00
        P2: ALLOW minion TO read avl_database ONLY WHEN TIME BETWEEN 10:00 AND 12:00
    """) == [
        ("W303", "P2-A is redundant: P1-A already covers it"),
        ("W302", "P1-A is overridden by P2-B during 08:00-10:00, 12:00-18:00"),
    ]


def test_override_that_depends_on_approval_says_so():
    # P1 only blocks P2 while nobody has approved. With approval P2 works all day.
    assert warnings("""
        P1: ALLOW minion TO withdraw shrink_ray ONLY WHEN APPROVAL BY supervisor
        P2: ALLOW minion TO withdraw shrink_ray WHEN TIME BETWEEN 08:00 AND 18:00
    """) == [("W302", "P2-A is overridden by P1-B during 08:00-18:00 without approval by supervisor")]


def test_rule_that_needs_approval_is_not_blocked_by_a_no_approval_deny():
    assert warnings("""
        P1: ALLOW minion TO withdraw shrink_ray ONLY WHEN APPROVAL BY supervisor
        P2: ALLOW minion TO withdraw shrink_ray WHEN APPROVAL BY supervisor AND TIME BETWEEN 08:00 AND 18:00
    """) == [("W303", "P2-A is redundant: P1-A already covers it")]
