import unittest

from firmable.learned_rules import (
    _normalize_tls_version, canonical_condition_signature,
    discovery_candidates, validate_rule,
)


class LearnedRuleQualityTests(unittest.TestCase):
    def test_negative_shodan_tls_marker_is_not_advertised(self):
        obs = {"ssl": {"versions": ["-SSLv3", "-TLSv1.1", "TLSv1.2", "TLSv1.3"]}}
        self.assertNotIn("risk", discovery_candidates(obs))

    def test_positive_weak_tls_is_candidate(self):
        obs = {"ssl": {"versions": ["TLSv1.1", "TLSv1.2"]}}
        self.assertIn("risk", discovery_candidates(obs))

    def test_tls_alias_normalization(self):
        self.assertEqual(_normalize_tls_version("TLSv1.1"), "tls 1.1")
        self.assertEqual(_normalize_tls_version(" SSLv3 "), "ssl 3.0")

    def test_zero_confidence_rejected(self):
        rule = {
            "rule_type": "technology",
            "conditions": [{"field": "service.product", "operator": "equals", "value": "X"}],
            "result": {"technology": "X", "normalized_name": "x",
                       "category": "service", "confidence": 0.0},
        }
        with self.assertRaises(ValueError):
            validate_rule(rule)

    def test_condition_signature_ignores_case_and_order(self):
        a = {"rule_type": "technology", "conditions": [
            {"field": "service.product", "operator": "equals", "value": "Cisco"},
            {"field": "http.server", "operator": "contains", "value": "nginx"},
        ]}
        b = {"rule_type": "technology", "conditions": [
            {"field": "http.server", "operator": "contains", "value": "NGINX"},
            {"field": "service.product", "operator": "equals", "value": " cIsCo "},
        ]}
        self.assertEqual(canonical_condition_signature(a), canonical_condition_signature(b))


if __name__ == "__main__":
    unittest.main()
