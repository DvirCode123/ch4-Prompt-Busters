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
    """) == [("W302", "P1 is overridden by P2 during 16:00-18:00")]


def test_allow_fully_inside_a_deny_is_dead():
    assert warnings("""
        P1: DENY minion TO read avl_database
        P2: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 18:00
    """) == [("W301", "P2 never takes effect: P1 denies everything it allows")]


def test_only_kills_a_later_allow_outside_its_window():
    # This is the case ONLY exists for: P2 looks harmless but P1 forbids it.
    assert warnings("""
        P1: ALLOW minion TO read avl_database ONLY WHEN TIME BETWEEN 08:00 AND 18:00
        P2: ALLOW minion TO read avl_database WHEN TIME BETWEEN 20:00 AND 22:00
    """) == [("W301", "P2 never takes effect: P1 denies everything it allows")]


def test_narrower_allow_is_redundant():
    assert warnings("""
        P1: ALLOW minion TO read avl_database WHEN TIME BETWEEN 08:00 AND 18:00
        P2: ALLOW minion TO read avl_database WHEN TIME BETWEEN 10:00 AND 12:00
    """) == [("W303", "P2 is redundant: P1 already covers it")]


def test_approval_is_taken_into_account():
    # P1 only denies when nobody approved, so an approved request still passes: no dead rule.
    src = """
        P1: ALLOW minion TO withdraw shrink_ray ONLY WHEN APPROVAL BY supervisor
        P2: ALLOW minion TO withdraw shrink_ray WHEN APPROVAL BY supervisor AND TIME BETWEEN 08:00 AND 18:00
    """
    assert warnings(src) == [("W303", "P2 is redundant: P1 already covers it")]

    # Without the approval condition P2 is only partly blocked: it works when approved.
    src = """
        P1: ALLOW minion TO withdraw shrink_ray ONLY WHEN APPROVAL BY supervisor
        P2: ALLOW minion TO withdraw shrink_ray WHEN TIME BETWEEN 08:00 AND 18:00
    """
    assert warnings(src) == [("W302", "P2 is overridden by P1 during 08:00-18:00")]
