from ml.rules import RuleEngine


def test_sql_quoted_tautology_is_detected():
    event = {
        "ip": "192.0.1.133",
        "url": "/orders",
        "payload": "id=25' OR 'a'='a",
        "status": 500,
    }

    attack_type, score, reason = RuleEngine().check(event, 1_000.0)

    assert attack_type == "sql_injection"
    assert score == 0.96
    assert "tautology" in reason


def test_non_matching_text_is_not_a_sql_rule_hit():
    event = {
        "ip": "192.0.1.134",
        "url": "/orders?query=books",
        "payload": "id=25",
        "status": 200,
    }

    assert RuleEngine().check(event, 1_000.0)[0] is None
