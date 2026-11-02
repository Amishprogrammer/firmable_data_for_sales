import unittest
from learned_rules import evaluate_rule, rule_matches, validate_rule


class LearnedRuleTests(unittest.TestCase):
    def setUp(self):
        self.rule = {
            "rule_type": "technology",
            "conditions": [{"field": "http.server", "operator": "prefix", "value": "nginx/"}],
            "result": {"technology": "Nginx", "normalized_name": "nginx", "category": "web_server", "confidence": 0.95},
        }

    def test_rule_matches_similar_observation(self):
        self.assertTrue(rule_matches({"http": {"server": "nginx/1.25.3"}}, self.rule))
        self.assertFalse(rule_matches({"http": {"server": "Apache/2.4"}}, self.rule))

    def test_rejects_unapproved_field(self):
        bad = {**self.rule, "conditions": [{"field": "_id", "operator": "equals", "value": "x"}]}
        with self.assertRaises(ValueError):
            validate_rule(bad)

    def test_validation_requires_positive_and_negative_samples(self):
        examples = [
            {"label": "positive", "observation": {"http": {"server": "nginx/1"}}},
            {"label": "positive", "observation": {"http": {"server": "nginx/2"}}},
            {"label": "negative", "observation": {"http": {"server": "Apache"}}},
        ]
        metrics = evaluate_rule(self.rule, examples, min_positive=2, min_negative=1)
        self.assertTrue(metrics["passed"])
        self.assertEqual(metrics["false_positive"], 0)

    def test_false_positive_blocks_activation(self):
        examples = [
            *[{"label": "positive", "observation": {"http": {"server": f"nginx/{i}"}}} for i in range(5)],
            *[{"label": "negative", "observation": {"http": {"server": "nginx/unknown"}}} for _ in range(10)],
        ]
        metrics = evaluate_rule(self.rule, examples)
        self.assertFalse(metrics["passed"])
        self.assertEqual(metrics["false_positive"], 10)


if __name__ == "__main__":
    unittest.main()
